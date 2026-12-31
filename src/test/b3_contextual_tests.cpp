// Copyright (c) 2016 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
//
// B3 T-b3 — THE CONTEXTUAL LAYER (sheet rev 4 §10 row 3).
// DEMAND's two status-keyed modes, the pre-auth digest at demand time, the
// unilateral DISCHARGE (signature swap, exact-script payout, the D-iii floor,
// brassage incidence), PROTEST (window edge, priors, counter), and the D-v
// decrement. Every reject is asserted at its exact boundary.
//
// T-b4 (landed): the protest origin is WIRED - a protested house is
// effectively STRESSED from nProtestHeight and INSOLVENT at the window, an
// attestation clears only its own family, and a deferral episode that
// overlapped the protest re-arms the fuse at the recovery stamp. The
// derivation table at the bottom is the sheet's T-b4 gate.

#include <bill.h>   // BillHashOutputs - the outputs-hash every note sighash binds
#include <note.h>

#include <house.h>
#include <issued.h>
#include <houserate.h>      // CCharterToken, CHouseCharter, ChainClockKey (S1X-15)
#include <policy/policy.h> // IsStandard (S1X-15)
#include <random.h>
#include <units.h>         // CUnitsView (S1X-15)

#include <chainparams.h>
#include <coins.h>
#include <consensus/tx_verify.h>
#include <consensus/validation.h>
#include <consensus_ops.h>
#include <creditbind.h>
#include <key.h>
#include <script/standard.h>
#include <streams.h>
#include <test/damage_watch.h>
#include <test/family_rule_scope.h>
#include <test/test_bitcoin.h>
#include <tinyformat.h>
#include <utilstrencodings.h>
#include <version.h>

#include <functional>
#include <map>

#include <boost/test/unit_test.hpp>

// Contextual note-op validator (validation.cpp, external linkage; not in a
// public header) - the note_tests idiom.
bool CheckNoteOperation(const CTransaction& tx, CValidationState& state, int nHeight, uint64_t nNoteUnitsIn,
                        const std::function<bool(uint32_t, CHouse&)>& fnGetHouse,
                        const std::function<bool(const COutPoint&, Coin&)>& fnGetCoin,
                        const std::function<bool(const COutPoint&, Coin&)>& fnGetProofCoin,
                        const std::function<bool(uint32_t, uint256&)>& fnGetBlockHash,
                        CHouse& houseOut, bool& fHouseChanged, OpPath path);
// The J2 displacement whitelist (validation.cpp) - pinned structurally below.

// Stage 0 C1 test shim: the transaction with payload p serialized into its op field (a C1 digest takes the whole tx;
// the payload's signature fields are stripped, so it may be passed before or after they are filled).
template <typename T, typename P>
static CTransaction C1With(const T& tx, std::vector<unsigned char> CMutableTransaction::*field, const P& p)
{
    CMutableTransaction m(tx);
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << p;
    (m.*field).assign(ss.begin(), ss.end());
    return CTransaction(m);
}

// The same transaction with another note payload (a mutable copy, for the shape checks).
template <typename P>
static CMutableTransaction C1WithM(const CMutableTransaction& tx, const P& p)
{
    CMutableTransaction m(tx);
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << p;
    m.vchNotePayload.assign(ss.begin(), ss.end());
    return m;
}

BOOST_FIXTURE_TEST_SUITE(b3_contextual_tests, CsMainTestingSetup)

namespace {

const auto fnNoCoin = [](const COutPoint&, Coin&) { return false; };
const auto fnNoBlock = [](uint32_t, uint256&) { return false; };

// A healthy effectively-OPEN house: fresh cadence, fully-reserved (no spread).
CHouse MakeOpenHouse(uint32_t nHouseID, int nHeight, uint64_t nMinted)
{
    CHouse house;
    house.nHouseID = nHouseID;
    house.houseID = uint256S("b3c0");
    house.nTier = HOUSE_TIER_MULTI_PARTNER;
    house.nThresholdM = 1;
    house.strClassID = "b3ctx";
    house.nDenomMgGold = 1000;
    house.status = HOUSE_STATUS_OPEN;
    house.nRegisteredHeight = 1000;
    house.nMintedUnits = nMinted;
    house.nLastAttestHeight = (uint32_t)nHeight - 1;
    house.amountLastAttestReserves = (CAmount)nMinted;   // ratio 10000 bps
    return house;
}

std::string CtxReject(const CMutableTransaction& mtx, int nHeight, uint64_t nUnitsIn,
                      const CHouse& house,
                      const std::function<bool(const COutPoint&, Coin&)>& fnGetCoin,
                      CHouse* pHouseOut = nullptr, bool* pfChanged = nullptr)
{
    auto fnGetHouse = [&](uint32_t id, CHouse& out) {
        if (id == house.nHouseID) { out = house; return true; }
        return false;
    };
    CValidationState state; CHouse houseOut; bool fChanged = false;
    const bool fOK = CheckNoteOperation(CTransaction(mtx), state, nHeight, nUnitsIn,
                                        fnGetHouse, fnGetCoin, fnGetCoin, fnNoBlock,
                                        houseOut, fChanged, OpPath::BLOCK);
    if (pHouseOut) *pHouseOut = houseOut;
    if (pfChanged) *pfChanged = fChanged;
    return fOK ? "" : state.GetRejectReason();
}

// S1X-14: a pre-auth note demand's custody script and pre-auth digest carry its demand id (S1X-42: NoteDemandId of the
// DEMAND, its prevouts with its vector and payout). The discharge helpers default to DemandIdFor(), an opaque id
// standing for "this demand's coins"; MakeDemandTx computes its own.
uint256 DemandIdFor(const uint256& prevHash = uint256S("de3a"))
{
    CMutableTransaction m;
    m.vin.push_back(CTxIn(COutPoint(prevHash, 0)));
    return NoteHashPrevouts(CTransaction(m));
}
CScript TestCustody(const std::vector<unsigned char>& vchKey, const uint256& demandId = DemandIdFor())
{
    return NoteDemandCustodyScript(vchKey, demandId);
}

// A fully-signed DEMAND. Outputs are built FIRST (custody or P2PKH by mode),
// then both signatures are made over the finished tx - exactly the wallet's
// build order, because both digests are checked at connect.
CMutableTransaction MakeDemandTx(uint32_t nHouseID, uint64_t nUnits, const CKey& keyHolder,
                                 bool fPreAuth, const std::vector<unsigned char>& vchPayoutScript,
                                 bool fCustodyOutputs = true, bool fValidPreAuthSig = true,
                                 bool fQueue = false, const uint256& prevHash = uint256S("de3a"))
{
    const CPubKey pub = keyHolder.GetPubKey();
    const std::vector<unsigned char> vchKey(pub.begin(), pub.end());

    NoteDemand d;
    d.nHouseID = nHouseID;
    d.vUnits.push_back(nUnits);
    d.vchHolderPubKey = vchKey;
    d.fPreAuth = fPreAuth ? (fQueue ? NOTE_DEMAND_MODE_PREAUTH_QUEUE : NOTE_DEMAND_MODE_PREAUTH)
                          : NOTE_DEMAND_MODE_PLAIN;

    CMutableTransaction mtx;
    mtx.nVersion = TRANSACTION_NOTE_VERSION;
    mtx.nNoteOp = NOTE_OP_DEMAND;
    mtx.vin.push_back(CTxIn(COutPoint(prevHash, 0)));
    if (fPreAuth)
        d.vchPayoutScript = vchPayoutScript;
    const uint256 demandId = NoteDemandId(CTransaction(mtx), d.vUnits, d.vchPayoutScript);   // S1X-42
    mtx.vout.push_back(CTxOut(NOTE_DUST_VALUE,
        (fPreAuth && fCustodyOutputs) ? TestCustody(vchKey, demandId) : NoteScriptForPubKey(vchKey)));

    if (fPreAuth) {
        keyHolder.Sign(NotePreAuthSigHash(nHouseID, d.vUnits, d.vchPayoutScript, demandId), d.vchPreAuthSig);
        if (!fValidPreAuthSig)
            keyHolder.Sign(NotePreAuthSigHash(nHouseID + 1, d.vUnits, d.vchPayoutScript, demandId), d.vchPreAuthSig);
    }
    { CDataStream sC1(SER_NETWORK, PROTOCOL_VERSION); sC1 << d; mtx.vchNotePayload.assign(sC1.begin(), sC1.end()); }   // Stage 0 C1
    keyHolder.Sign(NoteDemandSigHash(CTransaction(mtx)), d.vchHolderSig);
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION); ss << d;
    mtx.vchNotePayload = std::vector<unsigned char>(ss.begin(), ss.end());
    return mtx;
}

// A DISCHARGE (REDEEM with fPreAuthDischarge): no fresh holder signature -
// the demand-time pre-auth is re-supplied and re-verified. vout[0] pays the
// payout script; vout[1] (optional) the brassage spread to escrow.
CMutableTransaction MakeDischargeTx(uint32_t nHouseID, uint64_t nUnits, const CKey& keyHolder,
                                    const std::vector<unsigned char>& vchPayoutScript,
                                    CAmount amountPayout, CAmount amountSpread,
                                    const uint256& houseID256, const uint256& demandId = DemandIdFor())
{
    const CPubKey pub = keyHolder.GetPubKey();

    NoteRedeem redeem;
    redeem.nHouseID = nHouseID;
    redeem.fBrassage = amountSpread > 0 ? 1 : 0;
    redeem.fPreAuthDischarge = 1;
    NoteDischargeEntry e;
    e.demandId = demandId;   // the id the custody coins carry
    e.vchHolderPubKey = std::vector<unsigned char>(pub.begin(), pub.end());
    e.vPreAuthUnits.push_back(nUnits);
    e.vchPayoutScript = vchPayoutScript;
    keyHolder.Sign(NotePreAuthSigHash(nHouseID, e.vPreAuthUnits, e.vchPayoutScript, demandId), e.vchPreAuthSig);
    redeem.vDischarge.push_back(e);
    // No holder key or signature at the top - that is the entire point of the variant.

    CMutableTransaction mtx;
    mtx.nVersion = TRANSACTION_NOTE_VERSION;
    mtx.nNoteOp = NOTE_OP_REDEEM;
    mtx.vin.push_back(CTxIn(COutPoint(uint256S("d15c"), 0)));
    mtx.vout.push_back(CTxOut(amountPayout, CScript(vchPayoutScript.begin(), vchPayoutScript.end())));
    if (amountSpread > 0)
        mtx.vout.push_back(CTxOut(amountSpread, HouseEscrowScript(houseID256)));

    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION); ss << redeem;
    mtx.vchNotePayload = std::vector<unsigned char>(ss.begin(), ss.end());
    return mtx;
}

// The same discharge naming another demand id for entry k (its signature unchanged): the id the coins carry, with a
// signature found over some other id.
CMutableTransaction WithEntryId(const CMutableTransaction& mtxIn, size_t k, const uint256& demandId)
{
    CMutableTransaction mtx(mtxIn);
    NoteRedeem redeem;
    { CDataStream ss(mtx.vchNotePayload, SER_NETWORK, PROTOCOL_VERSION); ss >> redeem; }
    redeem.vDischarge.at(k).demandId = demandId;
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION); ss << redeem;
    mtx.vchNotePayload.assign(ss.begin(), ss.end());
    return mtx;
}

// A PLAIN redeem of nUnits paying amountPayout to the holder's own P2PKH -
// the voluntary path, which must keep working on pre-auth coins.
CMutableTransaction MakePlainRedeemTx(uint32_t nHouseID, uint64_t nUnits, const CKey& keyHolder,
                                      CAmount amountPayout)
{
    const CPubKey pub = keyHolder.GetPubKey();
    NoteRedeem redeem;
    redeem.nHouseID = nHouseID;
    redeem.fBrassage = 0;
    redeem.vchHolderPubKey = std::vector<unsigned char>(pub.begin(), pub.end());

    CMutableTransaction mtx;
    mtx.nVersion = TRANSACTION_NOTE_VERSION;
    mtx.nNoteOp = NOTE_OP_REDEEM;
    mtx.vin.push_back(CTxIn(COutPoint(uint256S("p1a1"), 0)));
    mtx.vout.push_back(CTxOut(amountPayout, NoteScriptForPubKey(redeem.vchHolderPubKey)));

    { CDataStream sC1(SER_NETWORK, PROTOCOL_VERSION); sC1 << redeem; mtx.vchNotePayload.assign(sC1.begin(), sC1.end()); }   // Stage 0 C1
    keyHolder.Sign(NoteRedeemSigHash(CTransaction(mtx)), redeem.vchHolderSig);
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION); ss << redeem;
    mtx.vchNotePayload = std::vector<unsigned char>(ss.begin(), ss.end());
    return mtx;
}

// A fully-signed PROTEST re-issuing one marked coin. nDemandTag is the OUTPUT
// tag (input | PROTESTED) exactly as tx_verify pins it.
CMutableTransaction MakeProtestTx(uint32_t nHouseID, uint64_t nUnits, const CKey& keyHolder,
                                  uint32_t nDemandTagOut, const CHouse& housePriors,
                                  bool fCustodyOutputs = true, const uint256& demandId = DemandIdFor())
{
    const CPubKey pub = keyHolder.GetPubKey();
    const std::vector<unsigned char> vchKey(pub.begin(), pub.end());

    NoteProtest p;
    p.nHouseID = nHouseID;
    p.vUnits.push_back(nUnits);
    p.vchHolderPubKey = vchKey;
    p.nDemandTag = nDemandTagOut;
    p.nPrevProtestOpen = housePriors.nProtestOpen;
    p.nPrevProtestHeight = housePriors.nProtestHeight;
    p.nPrevProtestDemandHeight = housePriors.nProtestDemandHeight;

    CMutableTransaction mtx;
    mtx.nVersion = TRANSACTION_NOTE_VERSION;
    mtx.nNoteOp = NOTE_OP_PROTEST;
    mtx.vin.push_back(CTxIn(COutPoint(uint256S("9707"), 0)));
    mtx.vout.push_back(CTxOut(NOTE_DUST_VALUE,
        fCustodyOutputs ? TestCustody(vchKey, demandId) : NoteScriptForPubKey(vchKey)));

    { CDataStream sC1(SER_NETWORK, PROTOCOL_VERSION); sC1 << p; mtx.vchNotePayload.assign(sC1.begin(), sC1.end()); }   // Stage 0 C1
    keyHolder.Sign(NoteProtestSigHash(CTransaction(mtx)), p.vchHolderSig);
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION); ss << p;
    mtx.vchNotePayload = std::vector<unsigned char>(ss.begin(), ss.end());
    return mtx;
}

// Serve one note coin with the given tag on the given script.
std::function<bool(const COutPoint&, Coin&)> ServeCoin(uint32_t nHouseID, uint64_t nUnits,
                                                       uint32_t nTag, const CScript& script)
{
    return [=](const COutPoint&, Coin& coin) {
        coin = Coin(CTxOut(NOTE_DUST_VALUE, script), 100, false, false, false, uint256());
        coin.SetNote(nHouseID, nUnits, nTag);
        return true;
    };
}

// Interest over k blocks at the network's schedule (one 10%/yr step from 0 on
// every network, so any k-block range gives the same amount).
CAmount Interest(uint64_t nUnits, uint32_t k)
{
    return NoteDeferralInterest(nUnits, 0, k, Params().GetConsensus().vDeferInterestSchedule);
}

// A PLAIN (holder-signed) redeem with an optional brassage output at vout[1].
CMutableTransaction MakePlainRedeemSpreadTx(uint32_t nHouseID, uint64_t nUnits, const CKey& keyHolder,
                                            CAmount amountPayout, CAmount amountSpread,
                                            const uint256& houseID256)
{
    const CPubKey pub = keyHolder.GetPubKey();
    NoteRedeem redeem;
    redeem.nHouseID = nHouseID;
    redeem.fBrassage = amountSpread > 0 ? 1 : 0;
    redeem.vchHolderPubKey = std::vector<unsigned char>(pub.begin(), pub.end());

    CMutableTransaction mtx;
    mtx.nVersion = TRANSACTION_NOTE_VERSION;
    mtx.nNoteOp = NOTE_OP_REDEEM;
    mtx.vin.push_back(CTxIn(COutPoint(uint256S("p1a2"), 0)));
    mtx.vout.push_back(CTxOut(amountPayout, NoteScriptForPubKey(redeem.vchHolderPubKey)));
    if (amountSpread > 0)
        mtx.vout.push_back(CTxOut(amountSpread, HouseEscrowScript(houseID256)));

    { CDataStream sC1(SER_NETWORK, PROTOCOL_VERSION); sC1 << redeem; mtx.vchNotePayload.assign(sC1.begin(), sC1.end()); }   // Stage 0 C1
    keyHolder.Sign(NoteRedeemSigHash(CTransaction(mtx)), redeem.vchHolderSig);
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION); ss << redeem;
    mtx.vchNotePayload = std::vector<unsigned char>(ss.begin(), ss.end());
    return mtx;
}

} // namespace

// --------------------------------------------------------------- DEMAND
BOOST_AUTO_TEST_CASE(demand_status_matrix)
{
    const int H = 5000;
    const uint64_t U = 1000000;
    CKey key; key.MakeNewKey(true);
    const std::vector<unsigned char> payout = ParseHex("76a914aabbccddeeff0011223344556677889900aabbcc88ac");

    // DEFERRED (v0.2.18 "a"): plain accepted, PRE-AUTH QUEUE accepted (the
    // house can pay it alone), the B3 lapse-start mode 1 refused.
    {
        CHouse house = MakeOpenHouse(1, H, 2 * U);
        house.nDeferInvokedHeight = (uint32_t)H - 10;
        BOOST_REQUIRE_EQUAL(HouseEffectiveStatus(house, H), HOUSE_STATUS_DEFERRED);
        BOOST_CHECK_EQUAL(CtxReject(MakeDemandTx(1, U, key, false, {}), H, U, house, fnNoCoin), "");
        BOOST_CHECK_EQUAL(CtxReject(MakeDemandTx(1, U, key, true, payout, true, true, true), H, U, house,
                                    fnNoCoin), "");
        BOOST_CHECK_EQUAL(CtxReject(MakeDemandTx(1, U, key, true, payout), H, U, house, fnNoCoin),
                          "bad-note-demand-preauth-queue-required");
    }
    // OPEN: pre-auth REQUIRED - a plain demand is the old "interest clock the
    // house never agreed to"; the pre-auth demand IS the B3 formal demand.
    {
        CHouse house = MakeOpenHouse(1, H, 2 * U);
        BOOST_REQUIRE_EQUAL(HouseEffectiveStatus(house, H), HOUSE_STATUS_OPEN);
        BOOST_CHECK_EQUAL(CtxReject(MakeDemandTx(1, U, key, false, {}), H, U, house, fnNoCoin),
                          "bad-note-demand-preauth-required");
        // a fresh queue-mode demand is only for a suspended house
        BOOST_CHECK_EQUAL(CtxReject(MakeDemandTx(1, U, key, true, payout, true, true, true), H, U, house,
                                    fnNoCoin), "bad-note-demand-queue-not-deferred");
        bool fChanged = true;
        BOOST_CHECK_EQUAL(CtxReject(MakeDemandTx(1, U, key, true, payout), H, U, house,
                                    fnNoCoin, nullptr, &fChanged), "");
        // a demand writes NOTHING onto the house - it takes no slot, so any
        // number of holders can queue in one block (both modes).
        BOOST_CHECK(!fChanged);
    }
    // STRESSED: same rule as Open (the demand is how a worried holder makes
    // the house's obligation formal while it still can pay).
    {
        CHouse house = MakeOpenHouse(1, H, 2 * U);
        house.status = HOUSE_STATUS_STRESSED;
        house.nStressSinceHeight = (uint32_t)H - 1;
        BOOST_REQUIRE_EQUAL(HouseEffectiveStatus(house, H), HOUSE_STATUS_STRESSED);
        BOOST_CHECK_EQUAL(CtxReject(MakeDemandTx(1, U, key, true, payout), H, U, house, fnNoCoin), "");
        BOOST_CHECK_EQUAL(CtxReject(MakeDemandTx(1, U, key, false, {}), H, U, house, fnNoCoin),
                          "bad-note-demand-preauth-required");
    }
    // INSOLVENT: nothing to demand - the waterfall has it.
    {
        CHouse house = MakeOpenHouse(1, H, 2 * U);
        house.status = HOUSE_STATUS_INSOLVENT;
        BOOST_REQUIRE_EQUAL(HouseEffectiveStatus(house, H), HOUSE_STATUS_INSOLVENT);
        BOOST_CHECK_EQUAL(CtxReject(MakeDemandTx(1, U, key, true, payout), H, U, house, fnNoCoin),
                          "bad-note-demand-house-closed");
        BOOST_CHECK_EQUAL(CtxReject(MakeDemandTx(1, U, key, false, {}), H, U, house, fnNoCoin),
                          "bad-note-demand-house-closed");
    }
}

BOOST_AUTO_TEST_CASE(demand_preauth_digest_and_custody_pins)
{
    const int H = 5000;
    const uint64_t U = 1000000;
    CKey key; key.MakeNewKey(true);
    const std::vector<unsigned char> payout = ParseHex("76a914aabbccddeeff0011223344556677889900aabbcc88ac");
    CHouse house = MakeOpenHouse(1, H, 2 * U);

    // A demand whose standing authorisation does not verify is a claim the
    // house could never discharge - the teeth would fire unjustly. Reject NOW.
    BOOST_CHECK_EQUAL(CtxReject(MakeDemandTx(1, U, key, true, payout, true, /*fValidPreAuthSig=*/false),
                                H, U, house, fnNoCoin), "bad-note-demand-preauth-sig-invalid");

    // A payout script equal to THIS house's escrow script makes the discharge
    // UNBUILDABLE (the stray-escrow rule would reject it) - poison at the door.
    {
        const CScript scriptEscrow = HouseEscrowScript(house.houseID);
        const std::vector<unsigned char> vchEscrow(scriptEscrow.begin(), scriptEscrow.end());
        BOOST_CHECK_EQUAL(CtxReject(MakeDemandTx(1, U, key, true, vchEscrow), H, U, house, fnNoCoin),
                          "bad-note-demand-preauth-script-escrow");
    }

    // The custody re-issue must embed the DEMANDING holder's keyid: shape only
    // proved custody-SHAPED, and a stranger's keyid would strand the coins
    // (protest pin and discharge digest both resolve through it).
    {
        CMutableTransaction mtx = MakeDemandTx(1, U, key, true, payout);
        CKey stranger; stranger.MakeNewKey(true);
        const CPubKey pubS = stranger.GetPubKey();
        mtx.vout[0].scriptPubKey = TestCustody(std::vector<unsigned char>(pubS.begin(), pubS.end()));   // only the keyid differs
        // re-sign the demand digest over the altered outputs so ONLY the
        // custody pin can be the reject
        NoteDemand d;
        {
            CDataStream ss(mtx.vchNotePayload, SER_NETWORK, PROTOCOL_VERSION); ss >> d;
        }
        { CDataStream sC1(SER_NETWORK, PROTOCOL_VERSION); sC1 << d; mtx.vchNotePayload.assign(sC1.begin(), sC1.end()); }   // Stage 0 C1
        key.Sign(NoteDemandSigHash(CTransaction(mtx)), d.vchHolderSig);
        CDataStream ss2(SER_NETWORK, PROTOCOL_VERSION); ss2 << d;
        mtx.vchNotePayload = std::vector<unsigned char>(ss2.begin(), ss2.end());
        BOOST_CHECK_EQUAL(CtxReject(mtx, H, U, house, fnNoCoin), "bad-note-demand-custody-script");
    }
}

// ------------------------------------------------------------- DISCHARGE
BOOST_AUTO_TEST_CASE(discharge_floor_and_diii_boundary)
{
    // D-iii (signed): "pay in a week and it costs you par". Demand at D; the
    // 5%/yr clock starts at D + W, not D. Window-1 pays par EXACTLY; at
    // W + k the floor accrues over k blocks only.
    const uint32_t D = 10000;
    const uint32_t W = Params().GetConsensus().nDemandWindow;
    const uint64_t U = 1000000;
    CKey key; key.MakeNewKey(true);
    const CPubKey pub = key.GetPubKey();
    const std::vector<unsigned char> vchKey(pub.begin(), pub.end());
    const std::vector<unsigned char> payout = ParseHex("76a914aabbccddeeff0011223344556677889900aabbcc88ac");
    const auto fnCoin = ServeCoin(1, U, NoteDemandTag(D, true), TestCustody(vchKey));

    // Inside the window: par exactly. One sat under par is short.
    {
        const int H = (int)(D + W - 1);
        CHouse house = MakeOpenHouse(1, H, 2 * U);
        BOOST_CHECK_EQUAL(CtxReject(MakeDischargeTx(1, U, key, payout, (CAmount)U, 0, house.houseID),
                                    H, U, house, fnCoin), "");
        BOOST_CHECK_EQUAL(CtxReject(MakeDischargeTx(1, U, key, payout, (CAmount)U - 1, 0, house.houseID),
                                    H, U, house, fnCoin), "bad-note-redeem-interest-short");
    }
    // Past lapse: interest over exactly (H - (D + W)) blocks. The pre-fix code
    // read the tag RAW here - bit 31 made the "height" ~2^31 and the floor
    // silently vanished on exactly these coins. The masked read is the fix.
    {
        const uint32_t k = 5256;   // 0.1yr at mainnet cadence
        const int H = (int)(D + W + k);
        CHouse house = MakeOpenHouse(1, H, 2 * U);
        const CAmount amountInterest = Interest(U, k);
        BOOST_REQUIRE(amountInterest > 0);
        BOOST_CHECK_EQUAL(CtxReject(MakeDischargeTx(1, U, key, payout, (CAmount)U + amountInterest, 0, house.houseID),
                                    H, U, house, fnCoin), "");
        BOOST_CHECK_EQUAL(CtxReject(MakeDischargeTx(1, U, key, payout, (CAmount)U + amountInterest - 1, 0, house.houseID),
                                    H, U, house, fnCoin), "bad-note-redeem-interest-short");
    }
    // The PLAIN (Deferred-era) clock is untouched: an unmarked plain-demanded
    // coin still accrues FROM D - that clock belongs to the option clause.
    {
        const uint32_t k = 5256;
        const int H = (int)(D + k);
        CHouse house = MakeOpenHouse(1, H, 2 * U);
        const auto fnPlain = ServeCoin(1, U, D, NoteScriptForPubKey(vchKey));
        const CAmount amountInterest = Interest(U, k);
        BOOST_CHECK_EQUAL(CtxReject(MakePlainRedeemTx(1, U, key, (CAmount)U + amountInterest),
                                    H, U, house, fnPlain), "");
        BOOST_CHECK_EQUAL(CtxReject(MakePlainRedeemTx(1, U, key, (CAmount)U + amountInterest - 1),
                                    H, U, house, fnPlain), "bad-note-redeem-interest-short");
    }
}

BOOST_AUTO_TEST_CASE(discharge_signature_and_payout_rules)
{
    const uint32_t D = 10000;
    const uint32_t W = Params().GetConsensus().nDemandWindow;
    const uint64_t U = 1000000;
    const int H = (int)(D + W - 1);
    CKey key; key.MakeNewKey(true);
    const CPubKey pub = key.GetPubKey();
    const std::vector<unsigned char> vchKey(pub.begin(), pub.end());
    const std::vector<unsigned char> payout = ParseHex("76a914aabbccddeeff0011223344556677889900aabbcc88ac");
    CHouse house = MakeOpenHouse(1, H, 2 * U);
    const auto fnCoin = ServeCoin(1, U, NoteDemandTag(D, true), TestCustody(vchKey));

    // A pre-auth signature by the WRONG key (or over the wrong material) is
    // not an authorisation.
    {
        CMutableTransaction mtx = MakeDischargeTx(1, U, key, payout, (CAmount)U, 0, house.houseID);
        NoteRedeem r;
        { CDataStream ss(mtx.vchNotePayload, SER_NETWORK, PROTOCOL_VERSION); ss >> r; }
        CKey wrong; wrong.MakeNewKey(true);
        wrong.Sign(NotePreAuthSigHash(1, r.vDischarge[0].vPreAuthUnits, r.vDischarge[0].vchPayoutScript, DemandIdFor()),
                   r.vDischarge[0].vchPreAuthSig);
        CDataStream ss2(SER_NETWORK, PROTOCOL_VERSION); ss2 << r;
        mtx.vchNotePayload = std::vector<unsigned char>(ss2.begin(), ss2.end());
        BOOST_CHECK_EQUAL(CtxReject(mtx, H, U, house, fnCoin), "bad-note-redeem-discharge-sig-invalid");
    }
    // The burn may not exceed the re-supplied vector's sum (S1X-32: it may fall short of it - the rest of a demand the
    // holder partly redeemed itself).
    {
        CMutableTransaction mtx = MakeDischargeTx(1, U / 2, key, payout, (CAmount)U, 0, house.houseID);
        BOOST_CHECK_EQUAL(CtxReject(mtx, H, U, house, fnCoin), "bad-note-redeem-discharge-sum");
    }
    // vout[0] must BE the pre-authorised script.
    {
        CMutableTransaction mtx = MakeDischargeTx(1, U, key, payout, (CAmount)U, 0, house.houseID);
        mtx.vout[0].scriptPubKey = NoteScriptForPubKey(vchKey);   // holder's P2PKH is NOT the deal
        BOOST_CHECK_EQUAL(CtxReject(mtx, H, U, house, fnCoin), "bad-note-redeem-discharge-payout-script");
    }
    // The voluntary path survives: a plain redeem of the same custody coin,
    // holder present and signing, at the same D-iii floor.
    {
        BOOST_CHECK_EQUAL(CtxReject(MakePlainRedeemTx(1, U, key, (CAmount)U), H, U, house, fnCoin), "");
    }
}

BOOST_AUTO_TEST_CASE(discharge_brassage_incidence)
{
    // Below rho the RUNNER bears the spread (sheet delta-2): floor to the
    // pre-authorised script drops by the spread and the spread lands in the
    // pot at vout[1] - same total house outlay as a plain below-rho redeem,
    // so demand-then-discharge is NOT a brassage bypass.
    const uint32_t D = 10000;
    const uint32_t W = Params().GetConsensus().nDemandWindow;
    const uint64_t U = 1000000;
    const int H = (int)(D + W - 1);   // inside the window: interest 0, spread only
    CKey key; key.MakeNewKey(true);
    const CPubKey pub = key.GetPubKey();
    const std::vector<unsigned char> vchKey(pub.begin(), pub.end());
    const std::vector<unsigned char> payout = ParseHex("76a914aabbccddeeff0011223344556677889900aabbcc88ac");

    CHouse house = MakeOpenHouse(1, H, 2 * U);
    house.amountLastAttestReserves = (CAmount)(U / 20);   // 250 bps <= theta: full spread
    house.status = HOUSE_STATUS_STRESSED;                 // what a below-floor attest produces
    house.nStressSinceHeight = (uint32_t)H - 1;
    BOOST_REQUIRE_EQUAL(HouseEffectiveStatus(house, H), HOUSE_STATUS_STRESSED);
    const CAmount amountSpread = GoldBrassageAmount(house, H, U);   // S1X-8: the consensus amount (rounded up once)
    BOOST_REQUIRE(amountSpread > 0);
    const auto fnCoin = ServeCoin(1, U, NoteDemandTag(D, true), TestCustody(vchKey));

    // floor = U - spread to the payout script, spread to escrow: accepted.
    BOOST_CHECK_EQUAL(CtxReject(MakeDischargeTx(1, U, key, payout, (CAmount)U - amountSpread,
                                                amountSpread, house.houseID),
                                H, U, house, fnCoin), "");
    // one sat under the reduced floor is short
    BOOST_CHECK_EQUAL(CtxReject(MakeDischargeTx(1, U, key, payout, (CAmount)U - amountSpread - 1,
                                                amountSpread, house.houseID),
                                H, U, house, fnCoin), "bad-note-redeem-interest-short");
    // and the spread itself is not optional
    BOOST_CHECK_EQUAL(CtxReject(MakeDischargeTx(1, U, key, payout, (CAmount)U, 0, house.houseID),
                                H, U, house, fnCoin), "bad-note-redeem-brassage-missing");
}

// --------------------------------------------------------------- PROTEST
BOOST_AUTO_TEST_CASE(protest_window_priors_and_effects)
{
    const uint32_t D = 10000;
    const uint32_t W = Params().GetConsensus().nDemandWindow;
    const uint64_t U = 1000000;
    CKey key; key.MakeNewKey(true);
    const uint32_t tagOut = NoteDemandTag(D, true) | NOTE_DEMAND_PROTESTED_BIT;
    // S1X-14: the protest reads the demand id from the custody coins it re-issues.
    const CPubKey pubKey = key.GetPubKey();
    const auto fnCustody = ServeCoin(1, U, NoteDemandTag(D, true), TestCustody(std::vector<unsigned char>(pubKey.begin(), pubKey.end())));

    // W-1: one block early is EARLY. W: the sheet's "sat undischarged for
    // HOUSE_DEMAND_WINDOW blocks" is first true - accepted, and the effects
    // land exactly.
    {
        CHouse house = MakeOpenHouse(1, (int)(D + W), 2 * U);
        BOOST_CHECK_EQUAL(CtxReject(MakeProtestTx(1, U, key, tagOut, house), (int)(D + W - 1), U,
                                    house, fnCustody), "bad-note-protest-early");
        CHouse houseOut; bool fChanged = false;
        BOOST_CHECK_EQUAL(CtxReject(MakeProtestTx(1, U, key, tagOut, house), (int)(D + W), U,
                                    house, fnCustody, &houseOut, &fChanged), "");
        BOOST_CHECK(fChanged);
        BOOST_CHECK_EQUAL(houseOut.nProtestOpen, 1u);            // one marked coin re-issued
        BOOST_CHECK_EQUAL(houseOut.nProtestHeight, D + W);
        BOOST_CHECK_EQUAL(houseOut.nProtestDemandHeight, D);
        BOOST_CHECK(houseOut.ProtestLive());

        // T-b4 (flipped from the T-b3 boundary pin): the origin is wired -
        // the protest makes the house effectively STRESSED on the spot, and
        // the insolvency fuse burns from the protest height.
        BOOST_CHECK_EQUAL(HouseEffectiveStatus(houseOut, (int)(D + W)), HOUSE_STATUS_STRESSED);
        BOOST_CHECK_EQUAL(HouseStressOrigin(houseOut, (int)(D + W)), D + W);
        BOOST_CHECK_EQUAL(HouseEffectiveStatus(houseOut, (int)(D + W + HOUSE_STRESSED_WINDOW - 1)),
                          HOUSE_STATUS_STRESSED);
        BOOST_CHECK_EQUAL(HouseEffectiveStatus(houseOut, (int)(D + W + HOUSE_STRESSED_WINDOW)),
                          HOUSE_STATUS_INSOLVENT);

        // STICKY-EARLIEST: a second protest (later demand D2, later height)
        // raises the counter but moves NEITHER height forward. Its coins carry
        // D2's tag (the protest's tag is pinned to them).
        const uint32_t D2 = D + 500;
        const uint32_t tag2 = NoteDemandTag(D2, true) | NOTE_DEMAND_PROTESTED_BIT;
        const auto fnCustody2 = ServeCoin(1, U, NoteDemandTag(D2, true),
                                          TestCustody(std::vector<unsigned char>(pubKey.begin(), pubKey.end())));
        CHouse houseOut2; bool fChanged2 = false;
        BOOST_CHECK_EQUAL(CtxReject(MakeProtestTx(1, U, key, tag2, houseOut), (int)(D2 + W), U,
                                    houseOut, fnCustody2, &houseOut2, &fChanged2), "");
        BOOST_CHECK_EQUAL(houseOut2.nProtestOpen, 2u);
        BOOST_CHECK_EQUAL(houseOut2.nProtestHeight, D + W);      // unchanged
        BOOST_CHECK_EQUAL(houseOut2.nProtestDemandHeight, D);    // unchanged
    }
    // FRESH EPISODE (T-b5): a fully-discharged queue leaves the heights
    // INERT; the next protest OVERWRITES them - a sticky-min against a dead
    // episode's clock would hand the new episode a pre-burnt fuse.
    {
        CHouse house = MakeOpenHouse(1, (int)(D + W), 2 * U);
        house.nProtestOpen = 0;            // queue clear...
        house.nProtestHeight = 100;        // ...heights inert from a dead episode
        house.nProtestDemandHeight = 50;
        BOOST_REQUIRE(!house.ProtestLive());
        BOOST_REQUIRE_EQUAL(HouseEffectiveStatus(house, (int)(D + W)), HOUSE_STATUS_OPEN);
        CHouse houseOut; bool fChanged = false;
        BOOST_CHECK_EQUAL(CtxReject(MakeProtestTx(1, U, key, tagOut, house), (int)(D + W), U,
                                    house, fnCustody, &houseOut, &fChanged), "");
        BOOST_CHECK_EQUAL(houseOut.nProtestOpen, 1u);
        BOOST_CHECK_EQUAL(houseOut.nProtestHeight, D + W);       // overwritten, not min'd
        BOOST_CHECK_EQUAL(houseOut.nProtestDemandHeight, D);     // overwritten, not min'd
    }
    // Priors are the undo contract: a stale prior is a protest that cannot be
    // disconnected exactly.
    {
        CHouse house = MakeOpenHouse(1, (int)(D + W), 2 * U);
        CHouse wrongPriors = house;
        wrongPriors.nProtestOpen = 7;
        BOOST_CHECK_EQUAL(CtxReject(MakeProtestTx(1, U, key, tagOut, wrongPriors), (int)(D + W), U,
                                    house, fnCustody), "bad-note-protest-prior");
    }
    // Status gates: at Deferred the clause governs; at Insolvent the waterfall.
    {
        CHouse house = MakeOpenHouse(1, (int)(D + W), 2 * U);
        house.nDeferInvokedHeight = D + W - 10;
        BOOST_REQUIRE_EQUAL(HouseEffectiveStatus(house, (int)(D + W)), HOUSE_STATUS_DEFERRED);
        BOOST_CHECK_EQUAL(CtxReject(MakeProtestTx(1, U, key, tagOut, house), (int)(D + W), U,
                                    house, fnCustody), "bad-note-protest-status");
    }
    {
        CHouse house = MakeOpenHouse(1, (int)(D + W), 2 * U);
        house.status = HOUSE_STATUS_INSOLVENT;
        BOOST_CHECK_EQUAL(CtxReject(MakeProtestTx(1, U, key, tagOut, house), (int)(D + W), U,
                                    house, fnCustody), "bad-note-protest-status");
    }
    // Custody preserved to the SAME holder; a bad signature is not a protest.
    {
        CHouse house = MakeOpenHouse(1, (int)(D + W), 2 * U);
        BOOST_CHECK_EQUAL(CtxReject(MakeProtestTx(1, U, key, tagOut, house, /*fCustodyOutputs=*/false),
                                    (int)(D + W), U, house, fnCustody), "bad-note-protest-custody-script");
        CMutableTransaction mtx = MakeProtestTx(1, U, key, tagOut, house);
        NoteProtest p;
        { CDataStream ss(mtx.vchNotePayload, SER_NETWORK, PROTOCOL_VERSION); ss >> p; }
        p.vchHolderSig[10] ^= 0x01;
        CDataStream ss2(SER_NETWORK, PROTOCOL_VERSION); ss2 << p;
        mtx.vchNotePayload = std::vector<unsigned char>(ss2.begin(), ss2.end());
        BOOST_CHECK_EQUAL(CtxReject(mtx, (int)(D + W), U, house, fnNoCoin), "bad-note-protest-sig");
    }
}

// ---------------------------------------------------------- D-v DECREMENT
BOOST_AUTO_TEST_CASE(redeem_decrements_the_protest_counter)
{
    // Two marked coins live (two protests); burning one decrements to 1 with
    // the heights INTACT - one continuous clock - and burning the last clears
    // the origin fields at exactly zero. An UNMARKED pre-auth coin's discharge
    // must not decrement anything.
    const uint32_t D = 10000;
    const uint32_t W = Params().GetConsensus().nDemandWindow;
    const uint64_t U = 1000000;
    const int H = (int)(D + W - 1);   // inside the window: floors are par
    CKey key; key.MakeNewKey(true);
    const CPubKey pub = key.GetPubKey();
    const std::vector<unsigned char> vchKey(pub.begin(), pub.end());
    const std::vector<unsigned char> payout = ParseHex("76a914aabbccddeeff0011223344556677889900aabbcc88ac");

    CHouse house = MakeOpenHouse(1, H, 4 * U);
    house.nProtestOpen = 2;
    house.nProtestHeight = D + 100;
    house.nProtestDemandHeight = D;

    const uint32_t tagMarked = NoteDemandTag(D, true) | NOTE_DEMAND_PROTESTED_BIT;
    const auto fnMarked = ServeCoin(1, U, tagMarked, TestCustody(vchKey));
    const auto fnUnmarked = ServeCoin(1, U, NoteDemandTag(D, true), TestCustody(vchKey));

    // 2 -> 1: heights stay (the clock never resets without a real recovery).
    CHouse houseMid;
    {
        bool fChanged = false;
        BOOST_CHECK_EQUAL(CtxReject(MakeDischargeTx(1, U, key, payout, (CAmount)U, 0, house.houseID),
                                    H, U, house, fnMarked, &houseMid, &fChanged), "");
        BOOST_CHECK(fChanged);
        BOOST_CHECK_EQUAL(houseMid.nProtestOpen, 1u);
        BOOST_CHECK_EQUAL(houseMid.nProtestHeight, D + 100);
        BOOST_CHECK_EQUAL(houseMid.nProtestDemandHeight, D);
        BOOST_CHECK(houseMid.ProtestLive());
    }
    // T-b4: while the queue is live the house is STRESSED through the actual
    // REDEEM effects path, not just on hand-built fixtures.
    BOOST_CHECK_EQUAL(HouseEffectiveStatus(houseMid, H), HOUSE_STATUS_STRESSED);
    // 1 -> 0: the DERIVED origin vanishes at zero and the house is OPEN the
    // moment the last protested claim is paid - discharge, and nothing else,
    // ends a protest. The height fields go INERT rather than cleared (T-b5):
    // every consumer gates on the counter, and leaving them is what makes
    // the reorg path exact (no height restore exists in the clearing tx's
    // undo data).
    {
        CHouse houseOut; bool fChanged = false;
        BOOST_CHECK_EQUAL(CtxReject(MakeDischargeTx(1, U, key, payout, (CAmount)U, 0, houseMid.houseID),
                                    H, U, houseMid, fnMarked, &houseOut, &fChanged), "");
        BOOST_CHECK_EQUAL(houseOut.nProtestOpen, 0u);
        BOOST_CHECK_EQUAL(houseOut.nProtestHeight, D + 100);     // inert, not cleared
        BOOST_CHECK_EQUAL(houseOut.nProtestDemandHeight, D);     // inert, not cleared
        BOOST_CHECK(!houseOut.ProtestLive());
        BOOST_CHECK_EQUAL(HouseEffectiveStatus(houseOut, H), HOUSE_STATUS_OPEN);
    }
    // Unmarked pre-auth coin: no decrement (a discharge of a never-protested
    // demand has nothing to retire).
    {
        CHouse houseOut; bool fChanged = false;
        BOOST_CHECK_EQUAL(CtxReject(MakeDischargeTx(1, U, key, payout, (CAmount)U, 0, house.houseID),
                                    H, U, house, fnUnmarked, &houseOut, &fChanged), "");
        BOOST_CHECK_EQUAL(houseOut.nProtestOpen, 2u);
        BOOST_CHECK_EQUAL(houseOut.nProtestHeight, D + 100);
    }
    // And the VOLUNTARY path decrements identically: a holder-signed redeem of
    // a marked coin satisfies the demand just as fully as a discharge.
    {
        CHouse houseOut; bool fChanged = false;
        BOOST_CHECK_EQUAL(CtxReject(MakePlainRedeemTx(1, U, key, (CAmount)U),
                                    H, U, house, fnMarked, &houseOut, &fChanged), "");
        BOOST_CHECK_EQUAL(houseOut.nProtestOpen, 1u);
    }
}

// ---------------------------------------------- T-b4 STRESS-ORIGIN TABLE
// The sheet's T-b4 gate: attest-family x protest across every clear
// combination, on the pure derivation functions. The cells a FLAG would
// fail are (d) - an attestation "recovers" but the protest holds the house
// stressed - and (f) - the house pays one holder per window and the clock
// does not move.
BOOST_AUTO_TEST_CASE(b4_stress_origin_derivation_table)
{
    const uint32_t W = HOUSE_STRESSED_WINDOW;
    const uint64_t U = 1000000;   // divisible by 100: pct fixtures are exact
    const int H = 20000;

    const CAmount amountFloor    = (CAmount)((uint64_t)HOUSE_RESERVE_FLOOR_PCT * 2 * U / 100);
    const CAmount amountRecovery = (CAmount)((uint64_t)(HOUSE_RESERVE_FLOOR_PCT + HOUSE_RESTORE_BUFFER_PCT) * 2 * U / 100);

    // (a) no origins -> OPEN. Protest fields are v9 zero-default, so every
    // pre-B3 history derives bit-identically to the two-origin machine.
    {
        CHouse house = MakeOpenHouse(1, H, 2 * U);
        BOOST_CHECK_EQUAL(HouseStressOrigin(house, H), 0u);
        BOOST_CHECK_EQUAL(HouseEffectiveStatus(house, H), HOUSE_STATUS_OPEN);
    }
    // (b) protest only: the origin IS the protest height; STRESSED for the
    // window, INSOLVENT at exactly P + W.
    {
        CHouse house = MakeOpenHouse(1, H, 2 * U);
        house.nProtestOpen = 1;
        house.nProtestHeight = (uint32_t)H;
        house.nProtestDemandHeight = (uint32_t)H - 200;
        BOOST_CHECK_EQUAL(HouseStressOrigin(house, H), (uint32_t)H);
        BOOST_CHECK_EQUAL(HouseEffectiveStatus(house, H), HOUSE_STATUS_STRESSED);
        BOOST_CHECK_EQUAL(HouseEffectiveStatus(house, H + (int)W - 1), HOUSE_STATUS_STRESSED);
        BOOST_CHECK_EQUAL(HouseEffectiveStatus(house, H + (int)W), HOUSE_STATUS_INSOLVENT);
    }
    // (c) earliest-wins against a stored breach, both ways.
    {
        CHouse house = MakeOpenHouse(1, H, 2 * U);
        house.nStressSinceHeight = (uint32_t)H - 50;
        house.nProtestOpen = 1;
        house.nProtestHeight = (uint32_t)H - 10;
        BOOST_CHECK_EQUAL(HouseStressOrigin(house, H), (uint32_t)H - 50);   // breach earlier
        house.nStressSinceHeight = (uint32_t)H - 10;
        house.nProtestHeight = (uint32_t)H - 50;
        BOOST_CHECK_EQUAL(HouseStressOrigin(house, H), (uint32_t)H - 50);   // protest earlier
    }
    // (c') earliest-wins against a stored origin, both ways (gram-notes release: the missed-cadence origin no longer
    // derives, so the same earliest-wins merge is shown against a stored one).
    {
        CHouse house = MakeOpenHouse(1, H, 2 * U);
        const uint32_t nCadenceOrigin = 1000 + HOUSE_ATTEST_MISS_N * HOUSE_ATTEST_CADENCE + 1;
        house.nStressSinceHeight = nCadenceOrigin;
        house.nProtestOpen = 1;
        house.nProtestHeight = nCadenceOrigin - 100;
        BOOST_CHECK_EQUAL(HouseStressOrigin(house, H), nCadenceOrigin - 100);
        house.nProtestHeight = nCadenceOrigin + 100;
        BOOST_CHECK_EQUAL(HouseStressOrigin(house, H), nCadenceOrigin);
    }
    // (d) THE ASYMMETRY CELL. Breach + live protest; a recovery attestation
    // computes a ZERO family origin (it may clear only its own family, and
    // must - the recovery test in the ATTEST arm lifts deferrals on it), yet
    // after the write the house is STILL stressed from the protest height.
    // Reserves are not redemption.
    {
        CHouse house = MakeOpenHouse(1, H, 2 * U);
        house.nStressSinceHeight = (uint32_t)H - 300;
        house.nProtestOpen = 2;
        house.nProtestHeight = (uint32_t)H - 100;
        house.nProtestDemandHeight = (uint32_t)H - 900;
        BOOST_CHECK_EQUAL(HouseAttestNewStressOrigin(house, amountRecovery, H), 0u);
        house.nStressSinceHeight = 0;                    // the ATTEST arm's write
        house.nLastAttestHeight = (uint32_t)H;
        house.amountLastAttestReserves = amountRecovery;
        BOOST_CHECK_EQUAL(HouseStressOrigin(house, H), (uint32_t)H - 100);
        BOOST_CHECK_EQUAL(HouseEffectiveStatus(house, H), HOUSE_STATUS_STRESSED);
        // The SAME write with the queue cleared is a full recovery.
        house.nProtestOpen = 0;
        house.nProtestHeight = 0;
        house.nProtestDemandHeight = 0;
        BOOST_CHECK_EQUAL(HouseEffectiveStatus(house, H), HOUSE_STATUS_OPEN);
    }
    // (e) cross-contamination guard: no attest branch ever returns the
    // protest height, so it can never be written into nStressSinceHeight.
    {
        CHouse house = MakeOpenHouse(1, H, 2 * U);
        house.nProtestOpen = 1;
        house.nProtestHeight = (uint32_t)H - 500;
        // T2 below floor with no stored breach: stamps its OWN height.
        BOOST_CHECK_EQUAL(HouseAttestNewStressOrigin(house, amountFloor - 1, H), (uint32_t)H);
        // In-band: preserves the (empty) family, NOT the protest.
        BOOST_CHECK_EQUAL(HouseAttestNewStressOrigin(house, amountFloor, H), 0u);
        // ... while the merged origin still carries the protest.
        BOOST_CHECK_EQUAL(HouseStressOrigin(house, H), (uint32_t)H - 500);
    }
    // (f) THE COUNTER CELL a flag fails: three holders protested; paying one
    // at a time never moves the clock - the origin holds at the EARLIEST
    // until the queue is genuinely clear, then the DERIVED origin vanishes
    // at zero even though the height fields stay behind INERT (T-b5: the
    // REDEEM arm never clears them; ProtestLive() is the gate).
    {
        CHouse house = MakeOpenHouse(1, H, 2 * U);
        house.nProtestOpen = 3;
        house.nProtestHeight = (uint32_t)H - 400;
        house.nProtestDemandHeight = (uint32_t)H - 1200;
        BOOST_CHECK_EQUAL(HouseStressOrigin(house, H), (uint32_t)H - 400);
        house.nProtestOpen = 2;   // paid one (the REDEEM arm's decrement)
        BOOST_CHECK_EQUAL(HouseStressOrigin(house, H), (uint32_t)H - 400);
        house.nProtestOpen = 1;   // paid another
        BOOST_CHECK_EQUAL(HouseStressOrigin(house, H), (uint32_t)H - 400);
        house.nProtestOpen = 0;   // the last - heights left INERT, not cleared
        BOOST_CHECK_EQUAL(HouseStressOrigin(house, H), 0u);
        BOOST_CHECK_EQUAL(HouseEffectiveStatus(house, H), HOUSE_STATUS_OPEN);
    }
    // (g) deferral overlap: discharge is impossible while DEFERRED, so a
    // protest that rode through a lawful episode re-arms at the recovery
    // stamp - the house gets a full window from nDeferEndedHeight, not a
    // pre-burnt fuse (the teeth are only just if the house can always
    // discharge). An episode that ended BEFORE the protest extends nothing.
    {
        CHouse house = MakeOpenHouse(1, H, 2 * U);
        house.nProtestOpen = 1;
        house.nProtestHeight = (uint32_t)H - 5000;       // fuse would be long burnt...
        house.nDeferEndedHeight = (uint32_t)H;           // ...but recovery just landed
        BOOST_CHECK_EQUAL(HouseStressOrigin(house, H), (uint32_t)H);
        BOOST_CHECK_EQUAL(HouseEffectiveStatus(house, H), HOUSE_STATUS_STRESSED);
        BOOST_CHECK_EQUAL(HouseEffectiveStatus(house, H + (int)W - 1), HOUSE_STATUS_STRESSED);
        BOOST_CHECK_EQUAL(HouseEffectiveStatus(house, H + (int)W), HOUSE_STATUS_INSOLVENT);
        // stale episode, protest younger: the protest height governs
        house.nProtestHeight = (uint32_t)H - 100;
        house.nDeferEndedHeight = (uint32_t)H - 3000;
        BOOST_CHECK_EQUAL(HouseStressOrigin(house, H), (uint32_t)H - 100);
    }
    // (h) a RUNNING episode masks the protest (the clause governs; PROTEST
    // itself is rejected at Deferred). v0.2.18: there is no expiry - only
    // silence (missed cadences + nDeferSilenceWindow) turns it INSOLVENT,
    // regardless of the queue.
    {
        CHouse house = MakeOpenHouse(1, H, 2 * U);
        house.nProtestOpen = 1;
        house.nProtestHeight = (uint32_t)H - 5000;
        house.nDeferInvokedHeight = (uint32_t)H - 10;
        BOOST_CHECK_EQUAL(HouseEffectiveStatus(house, H), HOUSE_STATUS_DEFERRED);
        BOOST_CHECK_EQUAL(HouseEffectiveStatus(house, (int)HouseDeferSilenceInsolventHeight(house) - 1),
                          HOUSE_STATUS_DEFERRED);
        BOOST_CHECK_EQUAL(HouseEffectiveStatus(house, (int)HouseDeferSilenceInsolventHeight(house)),
                          HOUSE_STATUS_INSOLVENT);
    }
}

// T-b6 DISPLACEMENT WHITELIST: retired in plain v1.2.2 with J2 itself (UR-ext-2). House-slot conflicts are settled by
// fee now; no op type is displaceable for free. The slot gates (slot_fee_priority, mempool_slot_matrix) pin the rule.

// ------------------------------------------- v0.2.18 SUSPENSION (Q6/Q7/Q8)
// A suspended house may pay DEMANDED notes (from new money; the till stays
// locked - a redeem cannot spend escrow, tx_verify), at least principal +
// interest at the scheduled 10%/yr less the brassage the RUNNER bears.
// Undemanded notes still cannot redeem while suspended.

// A house suspended at S, attesting on cadence (so not silent), ratio as given.
static CHouse MakeSuspendedHouse(uint32_t nHouseID, int nHeight, uint64_t nMinted, CAmount amountReserves, uint32_t S)
{
    CHouse house = MakeOpenHouse(nHouseID, nHeight, nMinted);
    house.amountLastAttestReserves = amountReserves;
    house.nStressSinceHeight = S - 1;
    house.nDeferInvokedHeight = S;
    house.nDeferActivations = 1;
    house.nDeferLastActivation = S;
    return house;
}

BOOST_AUTO_TEST_CASE(suspended_redeem_demanded_only_at_floor)
{
    const uint32_t S = 9000, D = 10000;
    const uint32_t W = Params().GetConsensus().nDemandWindow;
    const uint64_t U = 1000000;
    const int H = (int)(D + 26280);                 // half a year after the demand
    CKey key; key.MakeNewKey(true);
    const CPubKey pub = key.GetPubKey();
    const std::vector<unsigned char> vchKey(pub.begin(), pub.end());

    // Fully reserved suspended house -> no spread; the floor is U + interest.
    CHouse house = MakeSuspendedHouse(1, H, 2 * U, (CAmount)(2 * U), S);
    BOOST_REQUIRE_EQUAL(HouseEffectiveStatus(house, H), HOUSE_STATUS_DEFERRED);
    BOOST_REQUIRE_EQUAL(GoldBrassageBps(house, H), 0u);

    // Rate check: 10%/yr on 1e6 units for exactly half a year = 50,000 sats.
    const CAmount I = Interest(U, (uint32_t)H - D);
    BOOST_CHECK_EQUAL(I, 50000);

    // A plain (suspension-queue) demanded note: paid at the floor - accepted,
    // the units retire; one sat short - rejected.
    const auto fnDemanded = ServeCoin(1, U, D, NoteScriptForPubKey(vchKey));
    {
        CHouse houseOut; bool fChanged = false;
        BOOST_CHECK_EQUAL(CtxReject(MakePlainRedeemTx(1, U, key, (CAmount)U + I), H, U, house, fnDemanded,
                                    &houseOut, &fChanged), "");
        BOOST_CHECK(fChanged);
        BOOST_CHECK_EQUAL(houseOut.nMintedUnits, U);
        BOOST_CHECK_EQUAL(houseOut.nDeferInvokedHeight, S);       // still suspended
        BOOST_CHECK(houseOut.EscrowListLoad(HOUSE_ESCROW_LIST_RESERVE) == house.EscrowListLoad(HOUSE_ESCROW_LIST_RESERVE));   // the till is untouched
        BOOST_CHECK_EQUAL(CtxReject(MakePlainRedeemTx(1, U, key, (CAmount)U + I - 1), H, U, house, fnDemanded),
                          "bad-note-redeem-interest-short");
        // Par (the pre-v0.2.18 Open-house habit) is far short.
        BOOST_CHECK_EQUAL(CtxReject(MakePlainRedeemTx(1, U, key, (CAmount)U), H, U, house, fnDemanded),
                          "bad-note-redeem-interest-short");
    }
    // An UNDEMANDED note cannot redeem while suspended - at any payout.
    {
        const auto fnPlain = ServeCoin(1, U, 0, NoteScriptForPubKey(vchKey));
        BOOST_CHECK_EQUAL(CtxReject(MakePlainRedeemTx(1, U, key, (CAmount)U + I), H, U, house, fnPlain),
                          "bad-note-redeem-deferred");
        BOOST_CHECK_EQUAL(CtxReject(MakePlainRedeemTx(1, U, key, 10 * (CAmount)U), H, U, house, fnPlain),
                          "bad-note-redeem-deferred");
    }
    // A B3 pre-auth demand lodged BEFORE the suspension (at Open) can be
    // DISCHARGED by the suspended house, its clock from window lapse (D-iii).
    {
        const uint32_t D0 = S - 500;
        const std::vector<unsigned char> payout = ParseHex("76a914aabbccddeeff0011223344556677889900aabbcc88ac");
        const auto fnPreAuth = ServeCoin(1, U, NoteDemandTag(D0, true), TestCustody(vchKey));
        const CAmount I0 = Interest(U, (uint32_t)H - (D0 + W));
        BOOST_CHECK_EQUAL(CtxReject(MakeDischargeTx(1, U, key, payout, (CAmount)U + I0, 0, house.houseID),
                                    H, U, house, fnPreAuth), "");
        BOOST_CHECK_EQUAL(CtxReject(MakeDischargeTx(1, U, key, payout, (CAmount)U + I0 - 1, 0, house.houseID),
                                    H, U, house, fnPreAuth), "bad-note-redeem-interest-short");
    }
    // Once SILENT past the clock the house is Insolvent: no redemption at all.
    {
        CHouse hSilent = house;
        hSilent.nLastAttestHeight = (uint32_t)H - HOUSE_ATTEST_MISS_N * HOUSE_ATTEST_CADENCE - 1
                                  - Params().GetConsensus().nDeferSilenceWindow;
        BOOST_REQUIRE_EQUAL(HouseEffectiveStatus(hSilent, H), HOUSE_STATUS_INSOLVENT);
        BOOST_CHECK_EQUAL(CtxReject(MakePlainRedeemTx(1, U, key, (CAmount)U + I), H, U, hSilent, fnDemanded),
                          "bad-note-redeem-house-closed");
    }
}

BOOST_AUTO_TEST_CASE(suspended_redeem_runner_bears_brassage)
{
    // Q7: brassage unchanged, and BOTH redeem paths put it on the runner: the
    // holder-signed floor is U + interest - spread, exactly the discharge
    // floor (until v0.2.17 it was U + interest with the spread on top).
    const uint32_t S = 9000, D = 10000;
    const uint64_t U = 1000000;
    const int H = (int)(D + 5256);
    CKey key; key.MakeNewKey(true);
    const CPubKey pub = key.GetPubKey();
    const std::vector<unsigned char> vchKey(pub.begin(), pub.end());

    CHouse house = MakeSuspendedHouse(1, H, 2 * U, (CAmount)(U / 10), S);   // 500 bps < rho
    BOOST_REQUIRE_EQUAL(HouseEffectiveStatus(house, H), HOUSE_STATUS_DEFERRED);
    const CAmount amountSpread = GoldBrassageAmount(house, H, U);   // S1X-8: the consensus amount (rounded up once)
    BOOST_REQUIRE(amountSpread > 0);
    const CAmount I = Interest(U, (uint32_t)H - D);
    BOOST_REQUIRE(I > 0);
    const auto fnDemanded = ServeCoin(1, U, D, NoteScriptForPubKey(vchKey));

    BOOST_CHECK_EQUAL(CtxReject(MakePlainRedeemSpreadTx(1, U, key, (CAmount)U + I - amountSpread, amountSpread, house.houseID),
                                H, U, house, fnDemanded), "");
    BOOST_CHECK_EQUAL(CtxReject(MakePlainRedeemSpreadTx(1, U, key, (CAmount)U + I - amountSpread - 1, amountSpread, house.houseID),
                                H, U, house, fnDemanded), "bad-note-redeem-interest-short");
    // The house may still pay the full U + interest with the spread on top
    // (what the v0.2.17 wallet builds) - the floor is a minimum.
    BOOST_CHECK_EQUAL(CtxReject(MakePlainRedeemSpreadTx(1, U, key, (CAmount)U + I, amountSpread, house.houseID),
                                H, U, house, fnDemanded), "");
    // The spread itself is not optional.
    BOOST_CHECK_EQUAL(CtxReject(MakePlainRedeemSpreadTx(1, U, key, (CAmount)U + I, 0, house.houseID),
                                H, U, house, fnDemanded), "bad-note-redeem-brassage-missing");
}

BOOST_AUTO_TEST_CASE(demand_accrual_reopen_rule)
{
    // Q8: a demanded note accrues until PAID; it stops at the reopen height E
    // only if paid while the house is open AND within W of E.
    const uint32_t D = 10000, E = 15256;
    const uint32_t W = Params().GetConsensus().nDemandWindow;
    const uint64_t U = 1000000;
    CKey key; key.MakeNewKey(true);
    const CPubKey pub = key.GetPubKey();
    const std::vector<unsigned char> vchKey(pub.begin(), pub.end());
    const auto fnDemanded = ServeCoin(1, U, D, NoteScriptForPubKey(vchKey));
    const CAmount ICapped = Interest(U, E - D);
    BOOST_REQUIRE_EQUAL(ICapped, 10000);    // 10%/yr x 0.1yr

    auto Reopened = [&](int H) {
        CHouse house = MakeOpenHouse(1, H, 2 * U);
        house.nDeferEndedHeight = E;
        house.nDeferActivations = 1;
        house.nDeferLastActivation = D - 100;
        return house;
    };
    // Paid AT the last in-window height E + W (inclusive): stops at E.
    {
        const int H = (int)(E + W);
        CHouse house = Reopened(H);
        BOOST_REQUIRE_EQUAL(HouseEffectiveStatus(house, H), HOUSE_STATUS_OPEN);
        BOOST_CHECK_EQUAL(CtxReject(MakePlainRedeemTx(1, U, key, (CAmount)U + ICapped), H, U, house, fnDemanded), "");
        BOOST_CHECK_EQUAL(CtxReject(MakePlainRedeemTx(1, U, key, (CAmount)U + ICapped - 1), H, U, house, fnDemanded),
                          "bad-note-redeem-interest-short");
        uint32_t a = 0, b = 0;
        NoteDemandAccrualWindow(house, D, (uint32_t)H, W, a, b);
        BOOST_CHECK_EQUAL(a, D);
        BOOST_CHECK_EQUAL(b, E);
    }
    // Paid later (this is a PLAIN demand): v0.2.18 "b" - the clock stopped at
    // E + W, the end of the holder's week to cash in. More than the in-time
    // amount, and nothing for the holder's own delay after E + W.
    {
        const int H = (int)(E + W + 50);
        CHouse house = Reopened(H);
        const CAmount ICap = Interest(U, E + W - D);
        BOOST_REQUIRE(ICap > ICapped);
        BOOST_REQUIRE(Interest(U, (uint32_t)H - D) > ICap);
        BOOST_CHECK_EQUAL(CtxReject(MakePlainRedeemTx(1, U, key, (CAmount)U + ICap), H, U, house, fnDemanded), "");
        BOOST_CHECK_EQUAL(CtxReject(MakePlainRedeemTx(1, U, key, (CAmount)U + ICap - 1), H, U, house, fnDemanded),
                          "bad-note-redeem-interest-short");
        BOOST_CHECK_EQUAL(CtxReject(MakePlainRedeemTx(1, U, key, (CAmount)U + ICapped), H, U, house, fnDemanded),
                          "bad-note-redeem-interest-short");
    }
    // THE TRICK Q8 CLOSES: reopen at E, re-suspend at E + 5, pay while
    // suspended at E + 10 (well inside the window). Interest runs D -> payment.
    {
        const int H = (int)(E + 10);
        CHouse house = Reopened(H);
        house.nDeferInvokedHeight = E + 5;
        house.nDeferActivations = 2;
        house.nDeferLastActivation = E + 5;
        BOOST_REQUIRE_EQUAL(HouseEffectiveStatus(house, H), HOUSE_STATUS_DEFERRED);
        const CAmount IFull = Interest(U, (uint32_t)H - D);
        BOOST_REQUIRE(IFull > ICapped);
        BOOST_CHECK_EQUAL(CtxReject(MakePlainRedeemTx(1, U, key, (CAmount)U + IFull), H, U, house, fnDemanded), "");
        BOOST_CHECK_EQUAL(CtxReject(MakePlainRedeemTx(1, U, key, (CAmount)U + ICapped), H, U, house, fnDemanded),
                          "bad-note-redeem-interest-short");
    }
    // ...and when that second episode reopens at E2 (overwriting E) and the
    // note is paid within W of E2, it has accrued continuously D -> E2 (both
    // episodes AND the gap between them), not just from the second episode.
    {
        const uint32_t E2 = E + 20000;
        const int H = (int)(E2 + 3);
        CHouse house = MakeOpenHouse(1, H, 2 * U);
        house.nDeferEndedHeight = E2;
        house.nDeferActivations = 2;
        house.nDeferLastActivation = E + 5;
        BOOST_REQUIRE_EQUAL(HouseEffectiveStatus(house, H), HOUSE_STATUS_OPEN);
        const CAmount ITo2 = Interest(U, E2 - D);
        BOOST_CHECK_EQUAL(CtxReject(MakePlainRedeemTx(1, U, key, (CAmount)U + ITo2), H, U, house, fnDemanded), "");
        BOOST_CHECK_EQUAL(CtxReject(MakePlainRedeemTx(1, U, key, (CAmount)U + ITo2 - 1), H, U, house, fnDemanded),
                          "bad-note-redeem-interest-short");
    }
    // A demand in the SAME block as the reopen (D == E): zero window, par.
    {
        const int H = (int)(D + 5);
        CHouse house = MakeOpenHouse(1, H, 2 * U);
        house.nDeferEndedHeight = D;
        BOOST_CHECK_EQUAL(CtxReject(MakePlainRedeemTx(1, U, key, (CAmount)U), H, U, house, fnDemanded), "");
        BOOST_CHECK_EQUAL(CtxReject(MakePlainRedeemTx(1, U, key, (CAmount)U - 1), H, U, house, fnDemanded),
                          "bad-note-redeem-interest-short");
    }
    // A reopen BEFORE the demand caps nothing: accrual from D to payment.
    {
        const int H = (int)(D + 500);
        CHouse house = MakeOpenHouse(1, H, 2 * U);
        house.nDeferEndedHeight = D - 1;
        const CAmount I = Interest(U, (uint32_t)H - D);
        BOOST_CHECK_EQUAL(CtxReject(MakePlainRedeemTx(1, U, key, (CAmount)U + I - 1), H, U, house, fnDemanded),
                          "bad-note-redeem-interest-short");
        BOOST_CHECK_EQUAL(CtxReject(MakePlainRedeemTx(1, U, key, (CAmount)U + I), H, U, house, fnDemanded), "");
    }
}

BOOST_AUTO_TEST_CASE(protest_queue_demand_window_starts_at_reopen)
{
    // v0.2.18: a QUEUE demand (filed while suspended) gets its week to be paid
    // from the REOPEN, not from the demand - otherwise every queue holder could
    // protest the block the house recovers.
    const uint32_t D = 10000, E = 15000;
    const uint32_t W = Params().GetConsensus().nDemandWindow;
    const uint64_t U = 1000000;
    CKey key; key.MakeNewKey(true);
    const uint32_t tagQueueOut = NoteDemandTag(D, NOTE_DEMAND_MODE_PREAUTH_QUEUE) | NOTE_DEMAND_PROTESTED_BIT;
    const uint32_t tagB3Out = NoteDemandTag(D, NOTE_DEMAND_MODE_PREAUTH) | NOTE_DEMAND_PROTESTED_BIT;

    CHouse house = MakeOpenHouse(1, (int)(E + W), 2 * U);
    house.nDeferEndedHeight = E;                       // reopened at E
    BOOST_REQUIRE_EQUAL(HouseEffectiveStatus(house, (int)(E + W)), HOUSE_STATUS_OPEN);
    const CPubKey pub = key.GetPubKey();
    const std::vector<unsigned char> vchKey(pub.begin(), pub.end());
    auto fnCoinAt = [&](uint32_t nCoinHeight) {
        return [=](const COutPoint&, Coin& coin) {
            coin = Coin(CTxOut(NOTE_DUST_VALUE, TestCustody(vchKey)), (int)nCoinHeight, false, false, false, uint256());
            coin.SetNote(1, U, NoteDemandTag(D, NOTE_DEMAND_MODE_PREAUTH_QUEUE));
            return true;
        };
    };
    // Long past D + W, but inside the week after the reopen: early.
    BOOST_CHECK_EQUAL(CtxReject(MakeProtestTx(1, U, key, tagQueueOut, house), (int)(E + W - 1), U,
                                house, fnCoinAt(D)), "bad-note-protest-early");
    // The week after the reopen has run: accepted.
    BOOST_CHECK_EQUAL(CtxReject(MakeProtestTx(1, U, key, tagQueueOut, house), (int)(E + W), U,
                                house, fnCoinAt(D)), "");
    // A Δ1b UPGRADE at U2 > E (the tag keeps D, the coin is created at U2): the
    // house could not pay alone before U2, so the week starts there.
    const uint32_t U2 = E + 3 * W;
    CHouse houseLate = house;
    houseLate.nLastAttestHeight = U2 + W - 2;          // still attesting: Open at these heights
    BOOST_REQUIRE_EQUAL(HouseEffectiveStatus(houseLate, (int)(U2 + W)), HOUSE_STATUS_OPEN);
    BOOST_CHECK_EQUAL(CtxReject(MakeProtestTx(1, U, key, tagQueueOut, houseLate), (int)(U2 + W - 1), U,
                                houseLate, fnCoinAt(U2)), "bad-note-protest-early");
    BOOST_CHECK_EQUAL(CtxReject(MakeProtestTx(1, U, key, tagQueueOut, houseLate), (int)(U2 + W), U,
                                houseLate, fnCoinAt(U2)), "");
    // An input the checker can't resolve moves no start (a fee coin from a pooled parent at the door); with none
    // resolvable, the custody check refuses it.
    BOOST_CHECK_EQUAL(CtxReject(MakeProtestTx(1, U, key, tagQueueOut, houseLate), (int)(U2 + W), U,
                                houseLate, fnNoCoin), "bad-note-protest-custody-script");
    // A B3 formal demand's week restarts at the reopen too (as deposits do): early at E + W - 1, accepted at E + W.
    BOOST_CHECK_EQUAL(CtxReject(MakeProtestTx(1, U, key, tagB3Out, house), (int)(E + W - 1), U,
                                house, ServeCoin(1, U, tagB3Out & ~NOTE_DEMAND_PROTESTED_BIT, TestCustody(vchKey))),
                      "bad-note-protest-early");
    BOOST_CHECK_EQUAL(CtxReject(MakeProtestTx(1, U, key, tagB3Out, house), (int)(E + W), U,
                                house, ServeCoin(1, U, tagB3Out & ~NOTE_DEMAND_PROTESTED_BIT, TestCustody(vchKey))), "");
}

// RS-W1 notes #5 (rs wave 1 pass 1, notes slice #5, 2026-12-30; security: Low, fixed now at Michael's yes 12-30). A
// QUEUE demand's window loop refuses on ANY input fnGetCoin can't resolve, plain fee inputs included, though only note
// coins can move the window start. ATMP resolves from the tip only, so a protest whose fee comes from unconfirmed change
// (the wallet's ProtestNote uses trusted 0-conf change) is refused bad-note-protest-coin at the door, though the same tx
// is valid in a block. The fee input unresolved must neither refuse the protest nor shorten the window: early at
// U2 + W - 1, accepted at U2 + W, as with every input resolved.
BOOST_AUTO_TEST_CASE(rsw1_notes5_queue_protest_fee_from_unconfirmed_change)
{
    const uint32_t D = 10000, E = 15000;
    const uint32_t W = Params().GetConsensus().nDemandWindow;
    const uint64_t U = 1000000;
    const uint32_t U2 = E + 3 * W;   // a plain demand at D, the house reopened at E, upgraded to QUEUE at U2
    CKey key; key.MakeNewKey(true);
    const CPubKey pub = key.GetPubKey();
    const std::vector<unsigned char> vchKey(pub.begin(), pub.end());
    const uint32_t tagQueue = NoteDemandTag(D, NOTE_DEMAND_MODE_PREAUTH_QUEUE);
    CHouse house = MakeOpenHouse(1, (int)(E + W), 2 * U);
    house.nDeferEndedHeight = E;
    house.nLastAttestHeight = U2 + W - 2;
    BOOST_REQUIRE_EQUAL(HouseEffectiveStatus(house, (int)(U2 + W)), HOUSE_STATUS_OPEN);

    // MakeProtestTx's protest, with a plain fee input beside the note coin, signed after it is added
    NoteProtest p;
    p.nHouseID = 1;
    p.vUnits.push_back(U);
    p.vchHolderPubKey = vchKey;
    p.nDemandTag = tagQueue | NOTE_DEMAND_PROTESTED_BIT;
    p.nPrevProtestOpen = house.nProtestOpen;
    p.nPrevProtestHeight = house.nProtestHeight;
    p.nPrevProtestDemandHeight = house.nProtestDemandHeight;
    const COutPoint outNote(uint256S("9707"), 0), outChange(uint256S("c4a9e"), 1);
    CMutableTransaction mtx;
    mtx.nVersion = TRANSACTION_NOTE_VERSION;
    mtx.nNoteOp = NOTE_OP_PROTEST;
    mtx.vin.push_back(CTxIn(outNote));
    mtx.vin.push_back(CTxIn(outChange));   // the fee, from the wallet's unconfirmed change
    mtx.vout.push_back(CTxOut(NOTE_DUST_VALUE, TestCustody(vchKey)));
    { CDataStream s1(SER_NETWORK, PROTOCOL_VERSION); s1 << p; mtx.vchNotePayload.assign(s1.begin(), s1.end()); }
    BOOST_REQUIRE(key.Sign(NoteProtestSigHash(CTransaction(mtx)), p.vchHolderSig));
    { CDataStream s2(SER_NETWORK, PROTOCOL_VERSION); s2 << p; mtx.vchNotePayload.assign(s2.begin(), s2.end()); }

    auto fnGetHouse = [&](uint32_t id, CHouse& out) { if (id != house.nHouseID) return false; out = house; return true; };
    // The tip's coins: the queue note coin, created at the upgrade; the change is still in the pool, so not there.
    auto fnTip = [&](const COutPoint& o, Coin& coin) {
        if (!(o == outNote)) return false;
        coin = Coin(CTxOut(NOTE_DUST_VALUE, TestCustody(vchKey)), (int)U2, false, false, false, uint256());
        coin.SetNote(1, U, tagQueue);
        return true;
    };
    // A block's view: the change confirmed too.
    auto fnBlock = [&](const COutPoint& o, Coin& coin) {
        if (fnTip(o, coin)) return true;
        if (!(o == outChange)) return false;
        coin = Coin(CTxOut(50000, CScript() << OP_TRUE), (int)(U2 + W - 5), false, false, false, uint256());
        return true;
    };
    auto Run = [&](int nHeight, const std::function<bool(const COutPoint&, Coin&)>& fnGetCoin, OpPath path) {
        CValidationState state; CHouse houseOut; bool fChanged = false;
        return CheckNoteOperation(CTransaction(mtx), state, nHeight, U, fnGetHouse, fnGetCoin, fnGetCoin, fnNoBlock,
                                  houseOut, fChanged, path) ? std::string("") : state.GetRejectReason();
    };
    // In a block: early at U2 + W - 1, valid at U2 + W.
    BOOST_CHECK_EQUAL(Run((int)(U2 + W - 1), fnBlock, OpPath::BLOCK), "bad-note-protest-early");
    BOOST_CHECK_EQUAL(Run((int)(U2 + W), fnBlock, OpPath::BLOCK), "");
    // At the door, the fee input unresolved: the same answers.
    BOOST_CHECK_EQUAL(Run((int)(U2 + W - 1), fnTip, OpPath::ATMP), "bad-note-protest-early");
    BOOST_CHECK_MESSAGE(Run((int)(U2 + W), fnTip, OpPath::ATMP) == "",
                        "RS-W1 notes #5: a QUEUE protest funded by unconfirmed change is refused at the door: " +
                        Run((int)(U2 + W), fnTip, OpPath::ATMP));
}

// v0.2.19 members-only houses: a PLAIN demand re-issues notes to a P2PKH the holder names (shape only), so it is held
// to the members-only rule (spec 4.1; the draft-1 review blocker). The wallet always re-issues to the holder's own key,
// so only a hand-built demand reaches the refusal. No member records exist here (no HouseDB in this suite): only the
// holder's own key and the house's redemption key are allowed.
static CMutableTransaction MakePlainDemandTo(uint32_t nHouseID, uint64_t nUnits, const CKey& keyHolder, const CScript& scriptTo)
{
    const CPubKey pub = keyHolder.GetPubKey();
    NoteDemand d;
    d.nHouseID = nHouseID;
    d.vUnits.push_back(nUnits);
    d.vchHolderPubKey = std::vector<unsigned char>(pub.begin(), pub.end());
    d.fPreAuth = NOTE_DEMAND_MODE_PLAIN;
    CMutableTransaction mtx;
    mtx.nVersion = TRANSACTION_NOTE_VERSION;
    mtx.nNoteOp = NOTE_OP_DEMAND;
    mtx.vin.push_back(CTxIn(COutPoint(uint256S("de3a"), 0)));
    mtx.vout.push_back(CTxOut(NOTE_DUST_VALUE, scriptTo));
    { CDataStream sC1(SER_NETWORK, PROTOCOL_VERSION); sC1 << d; mtx.vchNotePayload.assign(sC1.begin(), sC1.end()); }   // Stage 0 C1
    keyHolder.Sign(NoteDemandSigHash(CTransaction(mtx)), d.vchHolderSig);
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION); ss << d;
    mtx.vchNotePayload = std::vector<unsigned char>(ss.begin(), ss.end());
    return mtx;
}

BOOST_AUTO_TEST_CASE(demand_plain_members_only_rule)
{
    const int H = 5000;
    const uint64_t U = 1000000;
    CKey key; key.MakeNewKey(true);
    CKey other; other.MakeNewKey(true);
    const CScript scriptOwn = GetScriptForDestination(key.GetPubKey().GetID());
    const CScript scriptOther = GetScriptForDestination(other.GetPubKey().GetID());

    CHouse house = MakeOpenHouse(1, H, 2 * U);
    house.nDeferInvokedHeight = (uint32_t)H - 10;
    BOOST_REQUIRE_EQUAL(HouseEffectiveStatus(house, H), HOUSE_STATUS_DEFERRED);
    const CScript scriptHouse = GetScriptForDestination(CPubKey(house.vchRedemptionDestPK).GetID());

    // An open house: any P2PKH, as before
    BOOST_CHECK_EQUAL(CtxReject(MakePlainDemandTo(1, U, key, scriptOther), H, U, house, fnNoCoin), "");
    // Members-only: the holder's own key and the house's key, not another key
    house.nFlags = HOUSE_FLAG_MEMBERS_ONLY;
    BOOST_CHECK_EQUAL(CtxReject(MakePlainDemandTo(1, U, key, scriptOwn), H, U, house, fnNoCoin), "");
    BOOST_CHECK_EQUAL(CtxReject(MakePlainDemandTo(1, U, key, scriptHouse), H, U, house, fnNoCoin), "");
    BOOST_CHECK_EQUAL(CtxReject(MakePlainDemandTo(1, U, key, scriptOther), H, U, house, fnNoCoin), "bad-house-not-member");
    // Redeem-only: the same, refused as passing on between holders
    house.nFlags = HOUSE_FLAG_MEMBERS_ONLY | HOUSE_FLAG_REDEEM_ONLY;
    BOOST_CHECK_EQUAL(CtxReject(MakePlainDemandTo(1, U, key, scriptOwn), H, U, house, fnNoCoin), "");
    BOOST_CHECK_EQUAL(CtxReject(MakePlainDemandTo(1, U, key, scriptOther), H, U, house, fnNoCoin), "bad-house-redeem-only");
    // The pre-auth modes re-issue into custody pinned to the holder: not this rule's business
    BOOST_CHECK_EQUAL(CtxReject(MakeDemandTx(1, U, key, true, std::vector<unsigned char>(scriptOther.begin(), scriptOther.end()),
                                             true, true, true), H, U, house, fnNoCoin), "");
}

// S1X-14 (security 2026-11-24: Medium). A pre-auth signature covers
// only (house, unit vector, payout script), so nothing ties it to ONE demand. A discharge needs no holder signature
// and the custody script is open, so anyone holding an OLD discharged demand's pre-auth (it is public once that
// discharge confirms) can discharge a LATER pre-auth demand by the same key, at the same house, for the same total -
// paying the OLD payee. The old payee (or a house that controls it) funds the floor to itself and the new demand's
// notes are burned without paying its own payee.
// The test takes the old signature out of the old DEMAND's payload, so it holds whatever the fix binds the digest to.
// Any refusal passes; the check is at CheckNoteOperation, which reads the custody coins' tags.
namespace {
// The pre-auth signature a DEMAND carries (what a third party reads from the chain).
std::vector<unsigned char> PreAuthSigOf(const CMutableTransaction& mtxDemand)
{
    NoteDemand d;
    CDataStream ss(mtxDemand.vchNotePayload, SER_NETWORK, PROTOCOL_VERSION);
    ss >> d;
    return d.vchPreAuthSig;
}
// A DISCHARGE built by someone WITHOUT the holder's key: it re-supplies a signature it found.
CMutableTransaction ReplayDischargeTx(uint32_t nHouseID, uint64_t nUnits, const CPubKey& pubHolder,
                                      const std::vector<unsigned char>& vchPayoutScript,
                                      const std::vector<unsigned char>& vchFoundSig, CAmount amountPayout,
                                      const uint256& demandId = DemandIdFor())
{
    NoteRedeem redeem;
    redeem.nHouseID = nHouseID;
    redeem.fBrassage = 0;
    redeem.fPreAuthDischarge = 1;
    NoteDischargeEntry e;
    e.demandId = demandId;   // the id the custody coins carry: the replay must name it to reach them
    e.vchHolderPubKey = std::vector<unsigned char>(pubHolder.begin(), pubHolder.end());
    e.vPreAuthUnits.push_back(nUnits);
    e.vchPayoutScript = vchPayoutScript;
    e.vchPreAuthSig = vchFoundSig;
    redeem.vDischarge.push_back(e);
    CMutableTransaction mtx;
    mtx.nVersion = TRANSACTION_NOTE_VERSION;
    mtx.nNoteOp = NOTE_OP_REDEEM;
    mtx.vin.push_back(CTxIn(COutPoint(uint256S("d15c"), 0)));
    mtx.vout.push_back(CTxOut(amountPayout, CScript(vchPayoutScript.begin(), vchPayoutScript.end())));
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION); ss << redeem;
    mtx.vchNotePayload = std::vector<unsigned char>(ss.begin(), ss.end());
    return mtx;
}
} // namespace

BOOST_AUTO_TEST_CASE(s1x_14a_an_old_preauth_cannot_discharge_a_later_demand)
{
    const uint32_t W = Params().GetConsensus().nDemandWindow;
    const uint32_t D1 = 10000, D2 = 20000;        // two demands by one key, same house, same total
    const uint64_t U = 1000000;
    const int H = (int)(D2 + W - 1);              // inside D2's window: par exactly
    CKey key; key.MakeNewKey(true);
    const CPubKey pub = key.GetPubKey();
    const std::vector<unsigned char> vchKey(pub.begin(), pub.end());
    const std::vector<unsigned char> vchPayeeA = ParseHex("76a914aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa88ac");
    const std::vector<unsigned char> vchPayeeB = ParseHex("76a914bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb88ac");
    CHouse house = MakeOpenHouse(1, H, 4 * U);

    // D1 named payee A and was discharged long ago: its pre-auth is public.
    // (S1X-14 fix: D1 spent other coins than D2, so it has its own demand id.)
    const std::vector<unsigned char> vchSigA =
        PreAuthSigOf(MakeDemandTx(1, U, key, true, vchPayeeA, true, true, false, uint256S("d1d1")));
    BOOST_REQUIRE(!vchSigA.empty());
    // D2's custody coins: demanded at D2, pre-auth, the holder's custody script.
    const auto fnCoinD2 = ServeCoin(1, U, NoteDemandTag(D2, true), TestCustody(vchKey));

    // Control: D2's own pre-auth (payee B) discharges D2.
    BOOST_REQUIRE_EQUAL(CtxReject(MakeDischargeTx(1, U, key, vchPayeeB, (CAmount)U, 0, house.houseID),
                                  H, U, house, fnCoinD2), "");

    // The replay: payee A spends D2's coins with D1's signature and pays itself.
    const std::string strReplay = CtxReject(ReplayDischargeTx(1, U, pub, vchPayeeA, vchSigA, (CAmount)U),
                                            H, U, house, fnCoinD2);
    BOOST_CHECK_MESSAGE(!strReplay.empty(),
        "S1X-14 (a): a discharge of the demand made at height " << D2 << " (payee B) was accepted with the pre-auth "
        "of an earlier demand made at height " << D1 << " (payee A), paying A; nothing binds a pre-auth to its demand");
}

BOOST_AUTO_TEST_CASE(s1x_14b_two_demands_in_one_block_cannot_swap_preauths)
{
    // The residual a height-only binding would leave: two pre-auth demands by one key, at one house, for one total,
    // filed in the SAME block to different payees (two payments the same day). Their coins carry the same tag, so
    // binding the demand height alone does not tell them apart. security decides whether this case must hold or the
    // wallet guards it instead (one pre-auth demand per key, house and total per block); kept separate for that.
    const uint32_t W = Params().GetConsensus().nDemandWindow;
    const uint32_t D = 20000;
    const uint64_t U = 1000000;
    const int H = (int)(D + W - 1);
    CKey key; key.MakeNewKey(true);
    const CPubKey pub = key.GetPubKey();
    const std::vector<unsigned char> vchKey(pub.begin(), pub.end());
    const std::vector<unsigned char> vchPayeeA = ParseHex("76a914aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa88ac");
    const std::vector<unsigned char> vchPayeeB = ParseHex("76a914bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb88ac");
    CHouse house = MakeOpenHouse(1, H, 4 * U);

    const std::vector<unsigned char> vchSigA =
        PreAuthSigOf(MakeDemandTx(1, U, key, true, vchPayeeA, true, true, false, uint256S("a1a1")));   // its own coins
    const auto fnCoinB = ServeCoin(1, U, NoteDemandTag(D, true), TestCustody(vchKey));   // demand B's coins

    BOOST_REQUIRE_EQUAL(CtxReject(MakeDischargeTx(1, U, key, vchPayeeB, (CAmount)U, 0, house.houseID),
                                  H, U, house, fnCoinB), "");
    const std::string strReplay = CtxReject(ReplayDischargeTx(1, U, pub, vchPayeeA, vchSigA, (CAmount)U),
                                            H, U, house, fnCoinB);
    BOOST_CHECK_MESSAGE(!strReplay.empty(),
        "S1X-14 (b): two pre-auth demands filed at height " << D << " by one key for one total: payee A discharged "
        "payee B's demand with A's pre-auth, paying A");
}

// S1X-15 (Claude max s1 run 1, #2/#3; testing reads High): a payout script the house must pay later is chosen by the
// holder alone, so the chain must refuse at the door any script the house cannot pay. Otherwise one holder with a few
// notes makes a demand or swap the house cannot discharge; the window lapses, a protest follows, and the house fails
// with no cure. Two ways a script is unpayable:
// - (b) non-standard: the discharge REDEEM / SWAP_PAY must pay it exactly at vout[0], policy refuses the output
//   (policy.cpp, "scriptpubkey") and main refuses -acceptnonstdtxn, so no stock node relays or mines the payment;
// - (a) the noteholders' fund script: tx_verify refuses every swap-op output to it (bad-note-swap-stray-escrow), but the
//   SWAP open check (IsGoldUnpayableScript) leaves it out.
// The test asserts only that each is refused at the door (any reason), with an accepted P2PKH control each time.
BOOST_AUTO_TEST_CASE(s1x_15_payouts_the_house_cannot_pay_are_refused_at_the_door)
{
    const int H = 5000;
    const uint64_t U = 1000000;
    CKey key; key.MakeNewKey(true);
    const CPubKey pub = key.GetPubKey();
    const std::vector<unsigned char> vchKey(pub.begin(), pub.end());
    const CHouse house = MakeOpenHouse(1, H, 2 * U);

    const std::vector<unsigned char> vchP2PKH = ParseHex("76a914aabbccddeeff0011223344556677889900aabbcc88ac");
    const std::vector<unsigned char> vchWitV2 =
        ParseHex("5220" "1111111111111111111111111111111111111111111111111111111111111111");   // OP_2 <32 bytes>
    const std::vector<unsigned char> vchBareTrue = {0x51};                                     // OP_TRUE
    const CScript scriptFund = MutualFundScript();
    const std::vector<unsigned char> vchFund(scriptFund.begin(), scriptFund.end());

    // The premise, checked against the node's own policy: the P2PKH control is standard, the two bad scripts are not.
    {
        txnouttype t;
        BOOST_REQUIRE(::IsStandard(CScript(vchP2PKH.begin(), vchP2PKH.end()), t, true));
        BOOST_REQUIRE(!::IsStandard(CScript(vchWitV2.begin(), vchWitV2.end()), t, true));
        BOOST_REQUIRE(!::IsStandard(CScript(vchBareTrue.begin(), vchBareTrue.end()), t, true));
    }

    // (b) A pre-auth DEMAND at an Open house. The discharge must pay the payout script at vout[0] (validation.cpp,
    // bad-note-redeem-discharge-payout-script), so a non-standard one makes the house's only cure unminable.
    BOOST_REQUIRE_EQUAL(CtxReject(MakeDemandTx(1, U, key, true, vchP2PKH), H, U, house, fnNoCoin), "");
    for (const auto& bad : {vchWitV2, vchBareTrue}) {
        const std::string strReason = CtxReject(MakeDemandTx(1, U, key, true, bad), H, U, house, fnNoCoin);
        BOOST_CHECK_MESSAGE(!strReason.empty(),
                            "S1X-15 (b): a pre-auth DEMAND naming the non-standard payout " + HexStr(bad) +
                            " was accepted; its discharge could never be relayed or mined on main");
    }

    // (a)+(b) A SWAP (holder-unilateral). The holder never reveals the preimage, so SWAP_PAY to the payout script is the
    // house's only way to settle; to the fund it is refused by tx_verify, to a non-standard script by policy.
    {
        CUnitsView units(nullptr);
        CHouseCharter charter;
        CCharterToken tok;
        tok.nChainID = 1;
        tok.vchContract = std::vector<unsigned char>(20, 0xc0);
        tok.nDecimals = 18;
        tok.nGramsNum = 1;
        tok.nGramsDen = 1;
        tok.nAddedTime = 1;
        charter.vToken.push_back(tok);
        units.Put(HouseCharterKey(1), charter);
        CChainClock clock;
        clock.nHeight = (uint32_t)(H - 1);
        clock.nMonoTime = clock.nActiveTime = (int64_t)H * 600;
        units.Put(ChainClockKey(), clock);
        ReadViewScope scope(&units);

        auto swapReject = [&](const std::vector<unsigned char>& vchPayout) {
            NoteSwap sw;
            sw.nHouseID = 1;
            sw.nUnits = U;
            sw.vchHolderPubKey = vchKey;
            sw.nChainID = 1;
            sw.vchContract = tok.vchContract;
            sw.vchEthAddress = std::vector<unsigned char>(20, 0xe7);
            sw.hashLock = uint256S("51015");
            sw.nRateNamed = 0;   // the unit tests' rate override names the bid
            sw.vchPayoutScript = vchPayout;
            CMutableTransaction mtx;
            mtx.nVersion = TRANSACTION_NOTE_VERSION;
            mtx.nNoteOp = NOTE_OP_SWAP;
            mtx.vin.push_back(CTxIn(COutPoint(uint256S("5a0b"), 0)));
            mtx.vout.push_back(CTxOut(10000, CScript(vchP2PKH.begin(), vchP2PKH.end())));   // fee change
            BOOST_REQUIRE(key.Sign(NoteSwapSigHash(C1With(mtx, &CMutableTransaction::vchNotePayload, sw)), sw.vchHolderSig));
            CDataStream ss(SER_NETWORK, PROTOCOL_VERSION); ss << sw;
            mtx.vchNotePayload = std::vector<unsigned char>(ss.begin(), ss.end());
            return CtxReject(mtx, H, U, house, fnNoCoin);
        };
        BOOST_REQUIRE_EQUAL(swapReject(vchP2PKH), "");   // control: the open reaches the end of its checks
        for (const auto& bad : {vchFund, vchWitV2}) {
            const std::string strReason = swapReject(bad);
            BOOST_CHECK_MESSAGE(!strReason.empty(),
                                "S1X-15 (a/b): a SWAP naming the payout " + HexStr(bad) +
                                " was accepted; no SWAP_PAY to it can confirm, so the house can only be protested");
        }
    }
}

// S1X-15, security's extra case (2026-11-24): with a payable (whitelisted) payout the house's cure works. A swap to a
// P2PKH, unpaid a day past its deadline, can be protested (control: the protest path is live in this fixture); the house
// can pay it with a SWAP_PAY to that script; and once it is PAID, no protest can be built against it. Holds on master
// and after the fix (it pins that the whitelist keeps the cure, and that a paid swap closes the protest path).
BOOST_AUTO_TEST_CASE(s1x_15_a_paid_whitelisted_payout_cannot_be_protested)
{
    const uint64_t U = 1000000;
    const int64_t DEADLINE = 4000 * 600;
    const Consensus::GramParams& gpSwap = Params().GetConsensus().GramAt(4000);
    const int64_t nProtestAt = DEADLINE + (int64_t)gpSwap.nSwapPayWindowSecs;   // the first protestable active time
    const int H = (int)(nProtestAt / 600) + 1;
    const CHouse house = MakeOpenHouse(1, H, 2 * U);
    const std::vector<unsigned char> vchP2PKH = ParseHex("76a914aabbccddeeff0011223344556677889900aabbcc88ac");
    const uint256 hashLock = uint256S("51015b");

    CSwapRecord rec;
    rec.nHouseID = 1;
    rec.nUnits = U;
    rec.nBid0 = 1000;
    rec.nDemandHeight = 3500;
    rec.nDeadlineActive = DEADLINE;
    rec.vchPayoutScript = vchP2PKH;

    auto run = [&](const CMutableTransaction& mtx, uint8_t nSettled) {
        CUnitsView units(nullptr);
        SwapOpen(units, hashLock, rec);
        if (nSettled != SWAP_PENDING)
            SwapSettle(units, hashLock, nSettled, 1000, nProtestAt, H - 1, 12960);
        CChainClock clock;
        clock.nHeight = (uint32_t)(H - 1);
        clock.nMonoTime = clock.nActiveTime = nProtestAt;
        units.Put(ChainClockKey(), clock);
        ReadViewScope scope(&units);
        return CtxReject(mtx, H, 0, house, fnNoCoin);
    };
    auto protestTx = [&]() {
        NoteSwapProtest pro;
        pro.nHouseID = 1;
        pro.hashLock = hashLock;
        pro.nPrevProtestOpen = house.nProtestOpen;
        pro.nPrevProtestHeight = house.nProtestHeight;
        pro.nPrevProtestDemandHeight = house.nProtestDemandHeight;
        CMutableTransaction mtx;
        mtx.nVersion = TRANSACTION_NOTE_VERSION;
        mtx.nNoteOp = NOTE_OP_SWAP_PROTEST;
        mtx.vin.push_back(CTxIn(COutPoint(uint256S("9a0b"), 0)));
        CDataStream ss(SER_NETWORK, PROTOCOL_VERSION); ss << pro;
        mtx.vchNotePayload = std::vector<unsigned char>(ss.begin(), ss.end());
        return mtx;
    };
    auto payTx = [&]() {
        NoteSwapPay pay;
        pay.nHouseID = 1;
        pay.hashLock = hashLock;
        pay.nRateNamed = 0;   // the unit tests' rate override names the bid
        CMutableTransaction mtx;
        mtx.nVersion = TRANSACTION_NOTE_VERSION;
        mtx.nNoteOp = NOTE_OP_SWAP_PAY;
        mtx.vin.push_back(CTxIn(COutPoint(uint256S("9a0c"), 0)));
        mtx.vout.push_back(CTxOut(100 * COIN, CScript(vchP2PKH.begin(), vchP2PKH.end())));   // well over what is owed
        CDataStream ss(SER_NETWORK, PROTOCOL_VERSION); ss << pay;
        mtx.vchNotePayload = std::vector<unsigned char>(ss.begin(), ss.end());
        return mtx;
    };

    BOOST_REQUIRE_EQUAL(run(protestTx(), SWAP_PENDING), "");   // control: unpaid past the pay window, protestable
    BOOST_CHECK_EQUAL(run(payTx(), SWAP_PENDING), "");          // the house can cure it: SWAP_PAY to the P2PKH
    const std::string strPaid = run(protestTx(), SWAP_PAID);
    BOOST_CHECK_MESSAGE(!strPaid.empty(), "S1X-15: a SWAP_PROTEST was accepted against a swap the house had already "
                        "PAID to its whitelisted payout");
}


// S1X-14 (security's checks): the demand id travels with the coins. A DEMAND puts its own id on its custody output; a
// discharge refuses burned coins of mixed demands; the 57-byte custody form stays standard to create and to spend. (A
// PROTEST copying the id is exercised by the protest cases above: their inputs and outputs carry one id, and the
// check refuses any other.)
// S1X-42 (testing: Low; Michael 2026-11-26 "Yes, build all 6"): a replaced DEMAND over the same inputs (another payout)
// has another id, so the replaced one's pre-auth signature can't discharge the confirmed demand's coins to its payout.
BOOST_AUTO_TEST_CASE(s1x_42_a_replaced_demands_signature_does_not_discharge_the_confirmed_one)
{
    const uint32_t W = Params().GetConsensus().nDemandWindow;
    const uint32_t D = 20000;
    const uint64_t U = 1000000;
    const int H = (int)(D + W - 1);
    CKey key; key.MakeNewKey(true);
    const std::vector<unsigned char> payout1 = ParseHex("76a914cccccccccccccccccccccccccccccccccccccccc88ac");
    const std::vector<unsigned char> payout2 = ParseHex("76a914dddddddddddddddddddddddddddddddddddddddd88ac");
    CHouse house = MakeOpenHouse(1, H, 4 * U);

    // Same inputs, different payouts (and vectors): different ids.
    CMutableTransaction dem1 = MakeDemandTx(1, U, key, true, payout1);
    CMutableTransaction dem2 = MakeDemandTx(1, U, key, true, payout2);
    BOOST_CHECK(NoteHashPrevouts(CTransaction(dem1)) == NoteHashPrevouts(CTransaction(dem2)));
    uint256 id1, id2;
    BOOST_REQUIRE(NoteCustodyDemandId(dem1.vout[0].scriptPubKey, id1));
    BOOST_REQUIRE(NoteCustodyDemandId(dem2.vout[0].scriptPubKey, id2));
    BOOST_CHECK(id1 != id2);
    BOOST_CHECK(NoteDemandId(CTransaction(dem1), std::vector<uint64_t>{U}, payout1) !=
                NoteDemandId(CTransaction(dem1), std::vector<uint64_t>{U + 1}, payout1));

    // DEMAND2 confirmed (its coins carry id2). A discharge carrying DEMAND1's signature (payout1, signed over id1) is
    // refused; DEMAND2's own (payout2, over id2) is accepted.
    const CPubKey pubHolder = key.GetPubKey();   // one object: begin() and end() of two temporaries is UB (libc++ threw)
    const std::vector<unsigned char> vchHolder(pubHolder.begin(), pubHolder.end());
    auto fnCoins = [&](const COutPoint&, Coin& coin) {
        coin = Coin(CTxOut(NOTE_DUST_VALUE, TestCustody(vchHolder, id2)), (int)D, false, false, false, uint256());
        coin.SetNote(1, U, NoteDemandTag(D, true));
        return true;
    };
    // Each entry names its demand id: naming id1 (the signature's) reaches no coin of DEMAND2's; naming id2 (the
    // coins') fails the signature, which is over id1.
    CMutableTransaction disOld = MakeDischargeTx(1, U, key, payout1, (CAmount)U, 0, house.houseID, id1);
    BOOST_CHECK_EQUAL(CtxReject(disOld, H, U, house, fnCoins), "bad-note-redeem-discharge-custody");
    BOOST_CHECK_EQUAL(CtxReject(WithEntryId(disOld, 0, id2), H, U, house, fnCoins), "bad-note-redeem-discharge-sig-invalid");
    CMutableTransaction disNew = MakeDischargeTx(1, U, key, payout2, (CAmount)U, 0, house.houseID, id2);
    BOOST_CHECK_EQUAL(CtxReject(disNew, H, U, house, fnCoins), "");
}

BOOST_AUTO_TEST_CASE(s1x_14_the_demand_id_travels_with_the_coins)
{
    const uint32_t W = Params().GetConsensus().nDemandWindow;
    const uint32_t D = 20000;
    const uint64_t U = 1000000;
    const int H = (int)(D + W - 1);
    CKey key; key.MakeNewKey(true);
    const CPubKey pub = key.GetPubKey();
    const std::vector<unsigned char> vchKey(pub.begin(), pub.end());
    const std::vector<unsigned char> payout = ParseHex("76a914cccccccccccccccccccccccccccccccccccccccc88ac");
    CHouse house = MakeOpenHouse(1, H, 4 * U);

    // A DEMAND's custody output carries its own id (S1X-42: NoteDemandId) and pins the holder's key.
    CMutableTransaction dem = MakeDemandTx(1, U, key, true, payout);
    BOOST_CHECK(IsNoteDemandCustodyScript(dem.vout[0].scriptPubKey));
    uint256 id;
    BOOST_REQUIRE(NoteCustodyDemandId(dem.vout[0].scriptPubKey, id));
    BOOST_CHECK(id == NoteDemandId(CTransaction(dem), std::vector<uint64_t>{U}, payout));
    BOOST_CHECK(NoteCustodyKeyIs(dem.vout[0].scriptPubKey, vchKey));

    // A discharge burning a coin of a demand it doesn't name is refused (one served per input: alternate ids). Each
    // coin belongs to the entry its id names, so coins of two demands can't pool under one entry's signature.
    {
        const CScript scriptA = TestCustody(vchKey, DemandIdFor());
        const CScript scriptB = TestCustody(vchKey, DemandIdFor(uint256S("b2b2")));
        CMutableTransaction dis = MakeDischargeTx(1, U, key, payout, (CAmount)U, 0, house.houseID);
        dis.vin.push_back(CTxIn(COutPoint(uint256S("d15d"), 0)));
        auto fnMixed = [&](const COutPoint& op, Coin& coin) {
            coin = Coin(CTxOut(NOTE_DUST_VALUE, op.hash == uint256S("d15c") ? scriptA : scriptB), (int)D, false, false,
                        false, uint256());
            coin.SetNote(1, U / 2, NoteDemandTag(D, true));
            return true;
        };
        BOOST_CHECK_EQUAL(CtxReject(dis, H, U, house, fnMixed), "bad-note-redeem-discharge-custody");
    }

    // The custody form is standard to create (the DEMAND) and to spend (a discharge burning a tagged custody coin).
    std::string reason;
    BOOST_CHECK_MESSAGE(IsStandardTx(CTransaction(dem), reason, true), "DEMAND not standard: " << reason);
    {
        CCoinsView base;
        CCoinsViewCache view(&base);
        CMutableTransaction dis = MakeDischargeTx(1, U, key, payout, (CAmount)U, 0, house.houseID);
        Coin coin(CTxOut(NOTE_DUST_VALUE, TestCustody(vchKey)), (int)D, false, false, false, uint256());
        coin.SetNote(1, U, NoteDemandTag(D, true));
        view.AddCoin(dis.vin[0].prevout, std::move(coin), false);
        BOOST_CHECK(AreInputsStandard(CTransaction(dis), view));
    }
}

// S1X-14 (security's integration ask, as a unit case): a queue demand UPGRADED (Delta-1b, mode 2) gets a fresh id from
// the upgrade's own inputs; a PROTEST of the upgraded coins must carry that id onward, and the discharge then verifies
// the UPGRADE's pre-auth over it - not the original demand's id. The house here is synthetic (reopened with no earlier
// episode, which a real chain can't produce: DEFER needs a protest); the id checks don't read the episode. testing's
// gate runs the reachable path: the first protest still open at the recovery, the upgraded demand's protest joining it.
BOOST_AUTO_TEST_CASE(s1x_14_an_upgraded_demand_keeps_its_id_through_protest_and_discharge)
{
    const uint32_t D = 10000, E = 15000;
    const uint32_t W = Params().GetConsensus().nDemandWindow;
    const uint64_t U = 1000000;
    const uint32_t U2 = E + 3 * W;                         // the upgrade's block (the tag keeps D)
    CKey key; key.MakeNewKey(true);
    const CPubKey pub = key.GetPubKey();
    const std::vector<unsigned char> vchKey(pub.begin(), pub.end());
    const std::vector<unsigned char> payout = ParseHex("76a914dddddddddddddddddddddddddddddddddddddddd88ac");
    const uint32_t tagQueue = NoteDemandTag(D, NOTE_DEMAND_MODE_PREAUTH_QUEUE);
    const uint32_t tagQueueOut = tagQueue | NOTE_DEMAND_PROTESTED_BIT;

    CHouse house = MakeOpenHouse(1, (int)(U2 + W), 2 * U);
    house.nDeferEndedHeight = E;
    house.nLastAttestHeight = U2 + W - 2;                  // still attesting: Open at these heights
    BOOST_REQUIRE_EQUAL(HouseEffectiveStatus(house, (int)(U2 + W)), HOUSE_STATUS_OPEN);

    // The upgrade spent its own coins: its id, and the pre-auth it signed over that id.
    const CMutableTransaction upgrade = MakeDemandTx(1, U, key, true, payout, true, true, true, uint256S("a9a9"));
    uint256 idUp;
    BOOST_REQUIRE(NoteCustodyDemandId(upgrade.vout[0].scriptPubKey, idUp));
    BOOST_REQUIRE(idUp != DemandIdFor());
    auto fnUpgraded = [&](uint32_t nTag) {
        return [=](const COutPoint&, Coin& coin) {
            coin = Coin(CTxOut(NOTE_DUST_VALUE, TestCustody(vchKey, idUp)), (int)U2, false, false, false, uint256());
            coin.SetNote(1, U, nTag);
            return true;
        };
    };

    // PROTEST: re-issued onto the upgrade's id - accepted; onto any other id - refused.
    BOOST_CHECK_EQUAL(CtxReject(MakeProtestTx(1, U, key, tagQueueOut, house, true, idUp), (int)(U2 + W), U, house,
                                fnUpgraded(tagQueue)), "");
    BOOST_CHECK_EQUAL(CtxReject(MakeProtestTx(1, U, key, tagQueueOut, house, true, DemandIdFor()), (int)(U2 + W), U,
                                house, fnUpgraded(tagQueue)), "bad-note-protest-custody-script");

    // Discharge of the protested coins (still on the upgrade's id): the upgrade's pre-auth verifies; a pre-auth over
    // another id (an earlier demand by the same key for the same units) does not.
    const std::vector<unsigned char> vchSigUp = PreAuthSigOf(upgrade);
    const std::vector<unsigned char> vchSigOld =
        PreAuthSigOf(MakeDemandTx(1, U, key, true, payout, true, true, true, uint256S("de3a")));
    const std::string strUp = CtxReject(ReplayDischargeTx(1, U, pub, payout, vchSigUp, (CAmount)U, idUp), (int)(U2 + W), U,
                                        house, fnUpgraded(tagQueueOut));
    BOOST_CHECK_MESSAGE(strUp != "bad-note-redeem-discharge-sig-invalid" && strUp != "bad-note-redeem-discharge-custody" &&
                        strUp != "bad-note-redeem-discharge-mixed-demand",
                        "S1X-14: the upgrade's own pre-auth was refused on its protested coins: " << strUp);
    BOOST_CHECK_EQUAL(CtxReject(ReplayDischargeTx(1, U, pub, payout, vchSigOld, (CAmount)U, idUp), (int)(U2 + W), U, house,
                                fnUpgraded(tagQueueOut)), "bad-note-redeem-discharge-sig-invalid");
}

namespace {
// Since S1X-14's fix (13503d2) each demand's coins sit on their own custody script (the demand id). Demand A is the
// helpers' default id (MakeProtestTx's); demand B spent other coins, so it has its own.
const uint256 S1X21_ID_B = DemandIdFor(uint256S("b0b0"));
CScript S1X21CustodyB(const std::vector<unsigned char>& vchKey) { return TestCustody(vchKey, S1X21_ID_B); }
CMutableTransaction S1X21HolderProtestB(const CKey& key, uint32_t nTagOut, const CHouse& house)
{
    return MakeProtestTx(1, 1000000, key, nTagOut, house, true, S1X21_ID_B);
}
} // namespace

// S1X-21 (Claude /code-review max run 2, candidate A2-4, 2026-11-24). NoteProtestSigHash covers
// (network, house, unit vector, outputs) only: not the demand tag and no prevout. A holder's protest of demand A is
// public once mined, so anyone can replay its signature against the same holder's OTHER lapsed pre-auth demand B of the
// same size at the same house: copy A's outputs byte for byte (the change goes back to the holder) and write B's tag.
// Within 180 days of the house's last episode the protest finds no cure, so the house is Insolvent at once
// (HouseProtestEpisodeStart). The test takes the protest A as built and signed by the holder, changes only the tag in
// its payload, and spends B's coins. Any refusal passes.
BOOST_AUTO_TEST_CASE(s1x_21_a_protest_signature_cannot_be_replayed_onto_another_demand)
{
    const uint32_t W = Params().GetConsensus().nDemandWindow;
    const uint32_t DA = 20000, DB = 20010;       // two lapsed pre-auth demands, one key, one house, one size
    const uint64_t U = 1000000;
    const int H = (int)(DB + W + 1);
    CKey key; key.MakeNewKey(true);
    const CPubKey pub = key.GetPubKey();
    const std::vector<unsigned char> vchKey(pub.begin(), pub.end());
    CHouse house = MakeOpenHouse(1, H, 4 * U);
    house.nEpisodeEndHeight = (uint32_t)H - 100;   // an earlier episode ended 100 blocks ago: no cure inside 180 days
    BOOST_REQUIRE_EQUAL(HouseEffectiveStatus(house, H), HOUSE_STATUS_OPEN);
    const uint32_t tagA = NoteDemandTag(DA, true), tagB = NoteDemandTag(DB, true);

    const auto fnCoinB = ServeCoin(1, U, tagB, S1X21CustodyB(vchKey));
    // Control: the holder's own protest of B is accepted (the protest path is live in this fixture).
    BOOST_REQUIRE_EQUAL(CtxReject(S1X21HolderProtestB(key, tagB | NOTE_DEMAND_PROTESTED_BIT, house), H, U, house,
                                  fnCoinB), "");

    // The replay: the holder's protest of A, with only the payload's tag changed to B's.
    CMutableTransaction replay = MakeProtestTx(1, U, key, tagA | NOTE_DEMAND_PROTESTED_BIT, house);
    NoteProtest p;
    { CDataStream ss(replay.vchNotePayload, SER_NETWORK, PROTOCOL_VERSION); ss >> p; }
    p.nDemandTag = tagB | NOTE_DEMAND_PROTESTED_BIT;
    { CDataStream ss(SER_NETWORK, PROTOCOL_VERSION); ss << p; replay.vchNotePayload.assign(ss.begin(), ss.end()); }
    CHouse houseOut;
    const std::string strReplay = CtxReject(replay, H, U, house, fnCoinB, &houseOut);
    BOOST_CHECK_MESSAGE(!strReplay.empty(),
        "S1X-21: the holder's protest signature for demand A protested demand B without the holder; the house is now "
        << (HouseEffectiveStatus(houseOut, H) == HOUSE_STATUS_INSOLVENT ? "Insolvent at once (no cure: an episode ended "
            "100 blocks before)" : "protested"));
}

// S1X-32 (testing 2026-11-26; security 11-26: High). A holder must not be able to leave part of its own pre-auth
// demand undischargeable. A DEMAND re-issues custody coins under ONE pre-auth signature over its whole unit vector. The
// holder alone may plain-REDEEM some of those coins (legal: the voluntary path, tx_verify). The house holds only the
// demand's pre-auth, and the discharge must burn exactly the signed vector's sum, so the rest can never be discharged;
// the holder protests it after the window, only a REDEEM of marked coins lowers nProtestOpen, and the house runs out its
// cure (or is insolvent at once with no cure left). Cost: a few mg of notes, against any Open house.
// PASS (security's suggestion, not yet agreed: a discharge burns any coins carrying the demand id, at most the signed
// total, the floor priced on the units burned): the house discharges the protested remainder with the demand's own
// pre-auth and the protest clears; a 100-coin demand discharges in two txs. FAIL on master c53f2e6:
// bad-note-redeem-discharge-sum at each discharge.
namespace {
// A discharge burning vIn (each a custody coin of the demand) under the demand's pre-auth over vDemandUnits.
CMutableTransaction MakeDischargeOf(uint32_t nHouseID, const std::vector<uint64_t>& vDemandUnits,
                                    const std::vector<unsigned char>& vchPreAuthSig, const CKey& keyHolder,
                                    const std::vector<unsigned char>& vchPayoutScript, const std::vector<COutPoint>& vIn,
                                    CAmount amountPayout)
{
    const CPubKey pub = keyHolder.GetPubKey();
    NoteRedeem redeem;
    redeem.nHouseID = nHouseID;
    redeem.fBrassage = 0;
    redeem.fPreAuthDischarge = 1;
    NoteDischargeEntry e;
    e.demandId = DemandIdFor();   // the id the custody coins carry
    e.vchHolderPubKey = std::vector<unsigned char>(pub.begin(), pub.end());
    e.vPreAuthUnits = vDemandUnits;
    e.vchPayoutScript = vchPayoutScript;
    e.vchPreAuthSig = vchPreAuthSig;
    redeem.vDischarge.push_back(e);
    CMutableTransaction mtx;
    mtx.nVersion = TRANSACTION_NOTE_VERSION;
    mtx.nNoteOp = NOTE_OP_REDEEM;
    for (const COutPoint& o : vIn)
        mtx.vin.push_back(CTxIn(o));
    mtx.vout.push_back(CTxOut(amountPayout, CScript(vchPayoutScript.begin(), vchPayoutScript.end())));
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION); ss << redeem;
    mtx.vchNotePayload = std::vector<unsigned char>(ss.begin(), ss.end());
    return mtx;
}
COutPoint CustodyCoin(int i) { return COutPoint(uint256S(strprintf("%x", 0x5320 + i)), 0); }
}

BOOST_AUTO_TEST_CASE(s1x_32_a_holder_cannot_strand_part_of_its_own_preauth_demand)
{
    const uint32_t D = 10000;
    const uint32_t W = Params().GetConsensus().nDemandWindow;
    const uint64_t U1 = 400000, U2 = 600000;
    CKey key; key.MakeNewKey(true);
    const CPubKey pub = key.GetPubKey();
    const std::vector<unsigned char> vchKey(pub.begin(), pub.end());
    const std::vector<unsigned char> payout = ParseHex("76a914aabbccddeeff0011223344556677889900aabbcc88ac");
    const uint256 id = DemandIdFor();
    const CScript custody = TestCustody(vchKey, id);
    const std::vector<uint64_t> vDemand{U1, U2};
    std::vector<unsigned char> vchPreAuth;
    BOOST_REQUIRE(key.Sign(NotePreAuthSigHash(1, vDemand, payout, id), vchPreAuth));
    const uint32_t nTag = NoteDemandTag(D, NOTE_DEMAND_MODE_PREAUTH);
    const uint32_t nTagProtested = nTag | NOTE_DEMAND_PROTESTED_BIT;

    // Control: inside the window the house discharges both coins together with the demand's pre-auth (par).
    {
        const int H = (int)(D + W - 1);
        CHouse house = MakeOpenHouse(1, H, 2 * (U1 + U2));
        BOOST_CHECK_EQUAL(CtxReject(MakeDischargeOf(1, vDemand, vchPreAuth, key, payout, {CustodyCoin(1), CustodyCoin(2)},
                                                    (CAmount)(U1 + U2)),
                                    H, U1 + U2, house, ServeCoin(1, U1, nTag, custody)), "");
    }

    // The split: the holder alone plain-REDEEMs c1 (its own fresh signature over the burn and the outputs). It stays
    // legal (the voluntary path); the defect is what it leaves behind.
    {
        const int H = (int)(D + W - 1);
        CHouse house = MakeOpenHouse(1, H, 2 * (U1 + U2));
        BOOST_CHECK_EQUAL(CtxReject(MakePlainRedeemTx(1, U1, key, (CAmount)U1), H, U1, house,
                                    ServeCoin(1, U1, nTag, custody)), "");
    }

    // After the window the holder protests c2: the house is Stressed and its cure runs.
    const int P = (int)(D + W);
    CHouse houseProtested;
    {
        CHouse house = MakeOpenHouse(1, P, 2 * (U1 + U2) - U1);
        bool fChanged = false;
        BOOST_REQUIRE_EQUAL(CtxReject(MakeProtestTx(1, U2, key, nTagProtested, house, true, id), P, U2, house,
                                      ServeCoin(1, U2, nTag, custody), &houseProtested, &fChanged), "");
        BOOST_REQUIRE_EQUAL(houseProtested.nProtestOpen, 1u);
        BOOST_REQUIRE_EQUAL(HouseEffectiveStatus(houseProtested, P + 1), HOUSE_STATUS_STRESSED);
    }

    // The house pays c2 with the only authorisation it holds, the demand's pre-auth, at the floor on c2's units. It must
    // be accepted and clear the protest; otherwise only the holder can ever lift it.
    {
        const int Hd = P + 1;
        const CAmount amountFloor = (CAmount)U2 + Interest(U2, (uint32_t)(Hd - (int)(D + W)));
        CHouse houseOut; bool fChanged = false;
        const std::string strReason = CtxReject(MakeDischargeOf(1, vDemand, vchPreAuth, key, payout, {CustodyCoin(2)},
                                                                amountFloor),
                                                Hd, U2, houseProtested, ServeCoin(1, U2, nTagProtested, custody),
                                                &houseOut, &fChanged);
        BOOST_CHECK_MESSAGE(strReason.empty(), "S1X-32: the house cannot discharge the protested remainder of a split "
                            "pre-auth demand: " << strReason << " (the protest can then only be lifted by the holder)");
        if (strReason.empty())
            BOOST_CHECK_EQUAL(houseOut.nProtestOpen, 0u);
        // The other encoding the house could try (the remainder's own vector) is not the holder's signature.
        BOOST_CHECK_EQUAL(CtxReject(MakeDischargeOf(1, {U2}, vchPreAuth, key, payout, {CustodyCoin(2)}, amountFloor),
                                    Hd, U2, houseProtested, ServeCoin(1, U2, nTagProtested, custody)),
                          "bad-note-redeem-discharge-sig-invalid");
        // A discharge still can't burn more than the holder authorised.
        BOOST_CHECK(!CtxReject(MakeDischargeOf(1, vDemand, vchPreAuth, key, payout, {CustodyCoin(2), CustodyCoin(3)},
                                               (CAmount)(U1 + U2 + U2) * 2),
                               Hd, U1 + U2 + U2, houseProtested, ServeCoin(1, U2, nTagProtested, custody)).empty());
    }

    // Fan-out: a 100-coin demand (MAX_NOTE_OUTPUTS) discharged in two txs of 50 coins, inside the window (par).
    {
        const int H = (int)(D + W - 1);
        CHouse house = MakeOpenHouse(1, H, 200000);
        const std::vector<uint64_t> vFan(MAX_NOTE_OUTPUTS, 1000);
        std::vector<unsigned char> vchFanSig;
        BOOST_REQUIRE(key.Sign(NotePreAuthSigHash(1, vFan, payout, id), vchFanSig));
        for (int half = 0; half < 2; half++) {
            std::vector<COutPoint> vIn;
            for (int i = 0; i < 50; i++)
                vIn.push_back(CustodyCoin(100 + 50 * half + i));
            const std::string strReason = CtxReject(MakeDischargeOf(1, vFan, vchFanSig, key, payout, vIn, 50000), H, 50000,
                                                    house, ServeCoin(1, 1000, nTag, custody));
            BOOST_CHECK_MESSAGE(strReason.empty(), "S1X-32 fan-out: half " << half << " of a 100-coin pre-auth demand "
                                "can't be discharged on its own: " << strReason);
        }
    }
}

// ===========================================================================
// testing (2026-11-26): S1X-42 (Claude max run 4 #10; testing Low; fixed in consensus batch 2 with S1X-32, Michael
// 2026-11-26 "Yes, build all 6"). The holder relays DEMAND1 (inputs X, payout P1, pre-auth signature S1); it stalls and
// they replace it with DEMAND2 (the same inputs X, payout P2), which confirms. With the demand id a hash of the inputs
// alone, both have the same id, so a discharge carrying DEMAND1's vector, payout P1 and S1 burns DEMAND2's coins and
// pays P1, the payout the holder replaced. Version-free: the DEMANDs come from MakeDemandTx, which computes the id the
// way its branch does, and the ids are read back from their custody scripts.
// FAILS on master 7f65d2e (the old signature discharges the confirmed demand to P1); passes on mb/consensus-batch-2.
// ===========================================================================
BOOST_AUTO_TEST_CASE(s1x_42_a_replaced_demand_does_not_pay_its_old_payout)
{
    const uint32_t W = Params().GetConsensus().nDemandWindow;
    const uint32_t D = 20000;
    const uint64_t U = 1000000;
    const int H = (int)(D + W - 1);
    CKey key;
    key.MakeNewKey(true);
    const std::vector<unsigned char> vchKey = [&] { const CPubKey p = key.GetPubKey(); return std::vector<unsigned char>(p.begin(), p.end()); }();
    const std::vector<unsigned char> payout1 = ParseHex("76a914a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a188ac");
    const std::vector<unsigned char> payout2 = ParseHex("76a914b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b288ac");
    const CHouse house = MakeOpenHouse(1, H, 4 * U);

    const CMutableTransaction dem1 = MakeDemandTx(1, U, key, true, payout1);   // relayed, stalled, replaced
    const CMutableTransaction dem2 = MakeDemandTx(1, U, key, true, payout2);   // the same input; confirmed at D
    BOOST_REQUIRE(dem1.vin[0].prevout == dem2.vin[0].prevout);
    uint256 id1, id2;
    BOOST_REQUIRE(NoteCustodyDemandId(dem1.vout[0].scriptPubKey, id1));
    BOOST_REQUIRE(NoteCustodyDemandId(dem2.vout[0].scriptPubKey, id2));

    // DEMAND2's custody coin, as the chain holds it.
    const CScript scriptCoin2 = dem2.vout[0].scriptPubKey;
    auto fnCoin2 = [&](const COutPoint&, Coin& coin) {
        coin = Coin(CTxOut(NOTE_DUST_VALUE, scriptCoin2), (int)D, false, false, false, uint256());
        coin.SetNote(1, U, NoteDemandTag(D, true));
        return true;
    };

    // The discharge a stranger builds from DEMAND1's public payload: its vector, its payout P1 and its signature over id1.
    // Naming id1 (the signature's) reaches no coin of DEMAND2's; naming id2 (the coins') fails the signature.
    const CMutableTransaction disOld = MakeDischargeTx(1, U, key, payout1, (CAmount)U, 0, house.houseID, id1);
    BOOST_CHECK_EQUAL(CtxReject(disOld, H, U, house, fnCoin2), "bad-note-redeem-discharge-custody");
    const std::string rOld = CtxReject(WithEntryId(disOld, 0, id2), H, U, house, fnCoin2);
    BOOST_CHECK_MESSAGE(!rOld.empty(),
                        std::string("S1X-42: DEMAND1's pre-auth signature (payout P1) discharged the confirmed DEMAND2's coins ") +
                        "to P1, the payout the holder replaced (ids " + (id1 == id2 ? "equal" : "different") + ")");
    BOOST_CHECK_MESSAGE(rOld.empty() || rOld == "bad-note-redeem-discharge-sig-invalid",
                        "S1X-42: refused, but not for its signature: " + rOld);
    // Control: DEMAND2's own authorisation (payout P2, over id2) discharges it.
    const std::string rNew = CtxReject(MakeDischargeTx(1, U, key, payout2, (CAmount)U, 0, house.houseID, id2), H, U, house, fnCoin2);
    BOOST_CHECK_MESSAGE(rNew.empty(), "S1X-42 control: DEMAND2's own discharge was refused: " + rNew);
}

// NT1-2 (notes max pass 1 #2; security 12-18: High). A FORMAL (mode-1, pre-auth) demand filed while the house was Open
// or Stressed keeps the window from its own height: only a QUEUE demand restarts at the reopen (validation_note.cpp:856-861).
// So a demand that lapsed while the house was suspended is protestable the block after the recovery ATTEST. DEFER is
// Stressed-only, so the suspension usually sits inside a protest episode; the recovery that ends it stamps
// nEpisodeEndHeight (validation_house.cpp:904-916), and the protest the next block is a fresh episode inside the 180-day
// spacing: nNoCureHeight = h + 1, Insolvent at once (house.cpp:575-591). The rule asserted is the one the code already
// promises elsewhere: deposits restart every demand at max(demand, reopen) (validation_deposit.cpp:346); the interest
// rule counts payment within W of the reopen as on time (note.cpp:258-264); the QUEUE comment (validation_note.cpp:
// 852-855): "otherwise every queue holder could protest the block the house recovers, and a recovery would trigger the
// stress cascade". FAILS on testing/notes-pass1 (= master 65082192).
BOOST_AUTO_TEST_CASE(nt1_2_a_formal_demand_window_restarts_at_the_reopen)
{
    const uint32_t W = Params().GetConsensus().nDemandWindow;
    const uint32_t P = 10000;                 // an earlier protest opened the episode (Stressed)
    const uint32_t D = P + 10;                // our holder's formal demand, filed while the house was Stressed
    const uint32_t S = P + 20;                // DEFER (Stressed-only): suspended inside the episode
    const uint32_t E = D + W + 500;           // recovery ATTEST, long after D + W: the demand lapsed while suspended
    const uint64_t U = 1000000;
    CKey key; key.MakeNewKey(true);
    const CPubKey pub = key.GetPubKey();
    const std::vector<unsigned char> vchKey(pub.begin(), pub.end());
    const uint32_t tagIn = NoteDemandTag(D, NOTE_DEMAND_MODE_PREAUTH);
    const uint32_t tagOut = tagIn | NOTE_DEMAND_PROTESTED_BIT;

    // The house the block after the recovery: the episode's protests were paid while suspended, so the recovery ended
    // the episode (nEpisodeEndHeight = E) and the suspension (nDeferEndedHeight = E).
    CHouse house = MakeOpenHouse(1, (int)(E + 1), 2 * U);
    house.nProtestHeight = P;
    house.nProtestDemandHeight = P - W;
    house.nProtestOpen = 0;
    house.nEpisodeEndHeight = E;
    house.nDeferEndedHeight = E;
    house.nDeferActivations = 1;
    house.nDeferLastActivation = S;
    BOOST_REQUIRE_EQUAL(HouseEffectiveStatus(house, (int)(E + 1)), HOUSE_STATUS_OPEN);
    const auto fnCoin = ServeCoin(1, U, tagIn, TestCustody(vchKey));

    // The block after the recovery: the house has had no block to pay since it reopened.
    CHouse houseOut;
    const std::string strNext = CtxReject(MakeProtestTx(1, U, key, tagOut, house), (int)(E + 1), U, house, fnCoin,
                                          &houseOut);
    BOOST_CHECK_MESSAGE(strNext == "bad-note-protest-early",
        "NT1-2: a formal demand that lapsed while the house was suspended was protestable the block after the recovery ("
        << (strNext.empty() ? "accepted" : strNext) << ")"
        << (strNext.empty() ? strprintf("; the protest opened a fresh episode inside the cure spacing: nNoCureHeight %u, "
                                        "status at %u '%c'", houseOut.nNoCureHeight, E + 2,
                                        HouseEffectiveStatus(houseOut, (int)(E + 2)))
                            : std::string()));
    // Still inside the week after the reopen: early.
    BOOST_CHECK_EQUAL(CtxReject(MakeProtestTx(1, U, key, tagOut, house), (int)(E + W - 1), U, house, fnCoin),
                      "bad-note-protest-early");
    // Control: a full window after the reopen, unpaid, it is protestable (the house had its week).
    BOOST_CHECK_EQUAL(CtxReject(MakeProtestTx(1, U, key, tagOut, house), (int)(E + W), U, house, fnCoin), "");
    // Control: a house never suspended keeps the demand's own window (D + W).
    CHouse houseNever = MakeOpenHouse(1, (int)(D + W), 2 * U);
    BOOST_CHECK_EQUAL(CtxReject(MakeProtestTx(1, U, key, tagOut, houseNever), (int)(D + W - 1), U, houseNever, fnCoin),
                      "bad-note-protest-early");
    BOOST_CHECK_EQUAL(CtxReject(MakeProtestTx(1, U, key, tagOut, houseNever), (int)(D + W), U, houseNever, fnCoin), "");
}

// NT1-2, the swap twin (security 12-18: "Include SWAP_PROTEST: its active-time deadline doesn't pause during a
// suspension"). A SWAP whose deadline and pay window ran out while the house was suspended (SWAP_PAY needs the house
// Open or Stressed) is protestable the block after the recovery (validation_note.cpp:310-317). The house must get its
// pay window after the reopen, as for demands. The test asserts the refusal the block after the reopen (for the window,
// not for a missing clock record), with a control: the same swap at the same clock against a house never suspended is
// protestable. FAILS on testing/notes-pass1.
BOOST_AUTO_TEST_CASE(nt1_2_a_swap_protest_waits_for_the_reopen)
{
    const uint64_t U = 1000000;
    const int64_t DEADLINE = 4000 * 600;
    const Consensus::GramParams& gpSwap = Params().GetConsensus().GramAt(4000);
    const int64_t nProtestAt = DEADLINE + (int64_t)gpSwap.nSwapPayWindowSecs;    // first protestable active time
    const int H = (int)(nProtestAt / 600) + 2000;                                   // long after: the swap lapsed
    const uint32_t E = (uint32_t)H - 1;                                             // ...while suspended; reopened at E
    const uint256 hashLock = uint256S("27a2");

    CSwapRecord rec;
    rec.nHouseID = 1;
    rec.nUnits = U;
    rec.nBid0 = 1000;
    rec.nDemandHeight = 3500;
    rec.nDeadlineActive = DEADLINE;
    rec.vchPayoutScript = ParseHex("76a914aabbccddeeff0011223344556677889900aabbcc88ac");

    auto run = [&](const CHouse& house) {
        CUnitsView units(nullptr);
        SwapOpen(units, hashLock, rec);
        CChainClock clock;
        clock.nHeight = (uint32_t)(H - 1);
        clock.nMonoTime = clock.nActiveTime = (int64_t)(H - 1) * 600;
        units.Put(ChainClockKey(), clock);
        // The clock the reopen's block (E) was judged on: the record a fix reads for the reopen's active time (keyed by
        // the height before, as ClockAt records are). Without it a fix would refuse for the missing record instead.
        CClockAt at;
        at.nActive = at.nMono = (int64_t)(E - 1) * 600;
        units.Put(ClockAtKey(E - 1), at);
        ReadViewScope scope(&units);
        NoteSwapProtest pro;
        pro.nHouseID = 1;
        pro.hashLock = hashLock;
        pro.nPrevProtestOpen = house.nProtestOpen;
        pro.nPrevProtestHeight = house.nProtestHeight;
        pro.nPrevProtestDemandHeight = house.nProtestDemandHeight;
        CMutableTransaction mtx;
        mtx.nVersion = TRANSACTION_NOTE_VERSION;
        mtx.nNoteOp = NOTE_OP_SWAP_PROTEST;
        mtx.vin.push_back(CTxIn(COutPoint(uint256S("27a3"), 0)));
        CDataStream ss(SER_NETWORK, PROTOCOL_VERSION); ss << pro;
        mtx.vchNotePayload = std::vector<unsigned char>(ss.begin(), ss.end());
        return CtxReject(mtx, H, 0, house, fnNoCoin);
    };

    const CHouse houseNever = MakeOpenHouse(1, H, 2 * U);
    BOOST_REQUIRE_EQUAL(run(houseNever), "");   // control: a house that could pay all along

    CHouse houseReopened = MakeOpenHouse(1, H, 2 * U);
    houseReopened.nDeferEndedHeight = E;        // suspended through the deadline and the pay window; reopened at E
    houseReopened.nDeferActivations = 1;
    houseReopened.nDeferLastActivation = 3600;
    BOOST_REQUIRE_EQUAL(HouseEffectiveStatus(houseReopened, H), HOUSE_STATUS_OPEN);
    TestDamageWatch watch;
    const std::string strNext = run(houseReopened);
    BOOST_CHECK_MESSAGE(!strNext.empty(), "NT1-2: a SWAP whose pay window ran out while the house was suspended was "
                        "protestable the block after the recovery");
    // Refused for the window, not for a missing clock record (freebankd 12-18: the first version of this case had no
    // ClockAt record, so a fix refused it with bad-note-swap-protest-clock and set the global).
    BOOST_CHECK_MESSAGE(strNext != "bad-note-swap-protest-clock", "NT1-2: refused only for a missing clock record");
    BOOST_CHECK(!watch.Seen());
}

// The swap's day to pay restarts at a recovery from suspension, from the clock the reopen block was judged on (the
// record of E - 1, as a block's transactions see their parent's clock): early one second before that day has run,
// accepted at it. A missing record for a connected block fails closed (and raises the damaged-DB flag).
BOOST_AUTO_TEST_CASE(swap_protest_pay_window_restarts_at_reopen_clock)
{
    const uint64_t U = 1000000;
    const int64_t DEADLINE = 4000 * 600;
    const int64_t PAY = (int64_t)Params().GetConsensus().GramAt(4000).nSwapPayWindowSecs;
    const uint32_t E = 9000;                           // the reopen, long after the deadline and its day to pay
    const int64_t REOPEN = 7777 * 600;                 // the active time block E was judged on (record E - 1)
    const int H = (int)E + 500;                        // the protest's block
    const uint256 hashLock = uint256S("27b2");

    CSwapRecord rec;
    rec.nHouseID = 1;
    rec.nUnits = U;
    rec.nBid0 = 1000;
    rec.nDemandHeight = 3500;
    rec.nDeadlineActive = DEADLINE;
    rec.vchPayoutScript = ParseHex("76a914aabbccddeeff0011223344556677889900aabbcc88ac");

    CHouse house = MakeOpenHouse(1, H, 2 * U);
    house.nDeferEndedHeight = E;
    house.nDeferActivations = 1;
    house.nDeferLastActivation = 3600;
    BOOST_REQUIRE_EQUAL(HouseEffectiveStatus(house, H), HOUSE_STATUS_OPEN);

    auto run = [&](int64_t nActiveNow, bool fRecord) {
        CUnitsView units(nullptr);
        SwapOpen(units, hashLock, rec);
        CChainClock clock;
        clock.nHeight = (uint32_t)(H - 1);
        clock.nMonoTime = clock.nActiveTime = nActiveNow;
        units.Put(ChainClockKey(), clock);
        if (fRecord) {
            CClockAt at;
            at.nActive = at.nMono = REOPEN;
            units.Put(ClockAtKey(E - 1), at);
        }
        ReadViewScope scope(&units);
        NoteSwapProtest pro;
        pro.nHouseID = 1;
        pro.hashLock = hashLock;
        pro.nPrevProtestOpen = house.nProtestOpen;
        pro.nPrevProtestHeight = house.nProtestHeight;
        pro.nPrevProtestDemandHeight = house.nProtestDemandHeight;
        CMutableTransaction mtx;
        mtx.nVersion = TRANSACTION_NOTE_VERSION;
        mtx.nNoteOp = NOTE_OP_SWAP_PROTEST;
        mtx.vin.push_back(CTxIn(COutPoint(uint256S("27b3"), 0)));
        CDataStream ss(SER_NETWORK, PROTOCOL_VERSION); ss << pro;
        mtx.vchNotePayload = std::vector<unsigned char>(ss.begin(), ss.end());
        return CtxReject(mtx, H, 0, house, fnNoCoin);
    };

    TestDamageWatch watch;
    BOOST_CHECK_EQUAL(run(REOPEN + PAY - 1, true), "bad-note-swap-protest-early");
    BOOST_CHECK_EQUAL(run(REOPEN + PAY, true), "");
    BOOST_CHECK(!watch.Seen());
    BOOST_CHECK_EQUAL(run(REOPEN + PAY, false), "bad-note-swap-protest-clock");
    BOOST_CHECK(watch.Seen());
}

// D-2026-12-18-1: one pre-auth discharge retires many demands. A house can change its state once a block while holders
// can file any number of demands, so with one demand per discharge a backlog lapses and the next protest makes a solvent
// house Insolvent. Each entry keeps its own signature (bound to its own demand id), its own payout output and its own
// floor; its coins are the ones whose custody carries its id and its key.
namespace {
struct BatchDemand {
    CKey key;
    std::vector<unsigned char> vchKey;
    uint256 id;
    std::vector<unsigned char> payout;
    uint64_t U = 0;
    uint32_t nDemandH = 0;
    COutPoint coin;
    BatchDemand(int i, uint64_t nUnits, uint32_t nDemandHeight) : U(nUnits), nDemandH(nDemandHeight)
    {
        key.MakeNewKey(true);
        const CPubKey pub = key.GetPubKey();
        vchKey.assign(pub.begin(), pub.end());
        id = DemandIdFor(uint256S(strprintf("%x", 0xbac0 + i)));
        payout = ParseHex(strprintf("76a914%s88ac", HexStr(std::vector<unsigned char>(20, (unsigned char)(0x40 + i)))));
        coin = COutPoint(uint256S(strprintf("%x", 0xbad0 + i)), 0);
    }
    uint32_t Tag(bool fProtested = false) const
    {
        return NoteDemandTag(nDemandH, NOTE_DEMAND_MODE_PREAUTH) | (fProtested ? NOTE_DEMAND_PROTESTED_BIT : 0);
    }
    NoteDischargeEntry Entry(const CKey* pSigner = nullptr) const
    {
        NoteDischargeEntry e;
        e.demandId = id;
        e.vchHolderPubKey = vchKey;
        e.vPreAuthUnits.push_back(U);
        e.vchPayoutScript = payout;
        BOOST_REQUIRE((pSigner ? *pSigner : key).Sign(NotePreAuthSigHash(1, e.vPreAuthUnits, payout, id), e.vchPreAuthSig));
        return e;
    }
    Coin CoinWith(uint32_t nTag) const
    {
        Coin c(CTxOut(NOTE_DUST_VALUE, TestCustody(vchKey, id)), 100, false, false, false, uint256());
        c.SetNote(1, U, nTag);
        return c;
    }
};
// A discharge of vEntries (sorted by id here unless fKeepOrder), burning vIn, paying vPay[k] to entry k's script at
// NoteDischargePayoutVout(k) (vPay in the sorted order).
CMutableTransaction MakeBatchDischarge(std::vector<NoteDischargeEntry> vEntries, const std::vector<COutPoint>& vIn,
                                       const std::vector<CAmount>& vPay, bool fKeepOrder = false)
{
    if (!fKeepOrder)
        std::sort(vEntries.begin(), vEntries.end(),
                  [](const NoteDischargeEntry& x, const NoteDischargeEntry& y) { return x.demandId < y.demandId; });
    NoteRedeem redeem;
    redeem.nHouseID = 1;
    redeem.fPreAuthDischarge = 1;
    redeem.vDischarge = vEntries;
    CMutableTransaction mtx;
    mtx.nVersion = TRANSACTION_NOTE_VERSION;
    mtx.nNoteOp = NOTE_OP_REDEEM;
    for (const COutPoint& o : vIn)
        mtx.vin.push_back(CTxIn(o));
    for (size_t k = 0; k < vEntries.size(); k++)
        mtx.vout.push_back(CTxOut(k < vPay.size() ? vPay[k] : 0,
                                  CScript(vEntries[k].vchPayoutScript.begin(), vEntries[k].vchPayoutScript.end())));
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION); ss << redeem;
    mtx.vchNotePayload = std::vector<unsigned char>(ss.begin(), ss.end());
    return mtx;
}
std::function<bool(const COutPoint&, Coin&)> ServeCoins(const std::map<COutPoint, Coin>& m)
{
    return [m](const COutPoint& o, Coin& coin) {
        const auto it = m.find(o);
        if (it == m.end()) return false;
        coin = it->second;
        return true;
    };
}
} // namespace

BOOST_AUTO_TEST_CASE(nt1_1_one_discharge_pays_many_demands_each_at_its_own_floor)
{
    const uint32_t W = Params().GetConsensus().nDemandWindow;
    // Three formal demands: two long lapsed (interest from each one's own lapse), one still inside its window (par).
    std::vector<BatchDemand> v;
    v.emplace_back(0, 400000, 10000);
    v.emplace_back(1, 250000, 12000);
    const int P = (int)(12000 + W + 5);    // the protest of demand 1
    const int Hd = P + 1;                  // the discharge
    v.emplace_back(2, 90000, (uint32_t)(Hd - (int)W / 2));
    uint64_t nTotal = 0;
    for (const BatchDemand& d : v) nTotal += d.U;

    // Demand 1 is protested first: the house is Stressed with one open protest.
    CHouse houseProtested;
    {
        CHouse house = MakeOpenHouse(1, P, 2 * nTotal);
        BOOST_REQUIRE_EQUAL(CtxReject(MakeProtestTx(1, v[1].U, v[1].key, v[1].Tag(true), house, true, v[1].id), P, v[1].U,
                                      house, ServeCoin(1, v[1].U, v[1].Tag(), TestCustody(v[1].vchKey, v[1].id)),
                                      &houseProtested), "");
        BOOST_REQUIRE_EQUAL(houseProtested.nProtestOpen, 1u);
    }
    std::map<COutPoint, Coin> mapCoins;
    for (size_t i = 0; i < v.size(); i++)
        mapCoins[v[i].coin] = v[i].CoinWith(v[i].Tag(i == 1));
    const auto fnCoins = ServeCoins(mapCoins);
    // Each demand's floor: its units plus its interest from its own lapse (none for the one inside its window).
    auto fnFloor = [&](const BatchDemand& d) {
        const int nLapse = (int)(d.nDemandH + W);
        return (CAmount)d.U + (Hd > nLapse ? Interest(d.U, (uint32_t)(Hd - nLapse)) : 0);
    };
    // The entries and floors in id order (the payload's order).
    std::vector<const BatchDemand*> vSorted;
    for (const BatchDemand& d : v) vSorted.push_back(&d);
    std::sort(vSorted.begin(), vSorted.end(), [](const BatchDemand* x, const BatchDemand* y) { return x->id < y->id; });
    std::vector<NoteDischargeEntry> vEntries;
    std::vector<CAmount> vFloor;
    for (const BatchDemand* d : vSorted) {
        vEntries.push_back(d->Entry());
        vFloor.push_back(fnFloor(*d));
    }
    std::vector<COutPoint> vIn;
    for (const BatchDemand& d : v) vIn.push_back(d.coin);

    // Every floor met, each at its own output: one op retires all three and the protest.
    {
        CHouse houseOut; bool fChanged = false;
        BOOST_CHECK_EQUAL(CtxReject(MakeBatchDischarge(vEntries, vIn, vFloor), Hd, nTotal, houseProtested, fnCoins,
                                    &houseOut, &fChanged), "");
        BOOST_CHECK(fChanged);
        BOOST_CHECK_EQUAL(houseOut.nMintedUnits, houseProtested.nMintedUnits - nTotal);
        BOOST_CHECK_EQUAL(houseOut.nProtestOpen, 0u);
    }
    // One entry a mg short, another far over: no output meets another entry's floor.
    for (size_t k = 0; k < vFloor.size(); k++) {
        std::vector<CAmount> vPay = vFloor;
        vPay[k] -= 1;
        vPay[(k + 1) % vPay.size()] += 1000000;
        BOOST_CHECK_EQUAL(CtxReject(MakeBatchDischarge(vEntries, vIn, vPay), Hd, nTotal, houseProtested, fnCoins),
                          "bad-note-redeem-interest-short");
    }
    // Two entries' outputs swapped: each must be at its own position.
    {
        CMutableTransaction mtx = MakeBatchDischarge(vEntries, vIn, vFloor);
        std::swap(mtx.vout[0], mtx.vout[1]);
        BOOST_CHECK_EQUAL(CtxReject(mtx, Hd, nTotal, houseProtested, fnCoins), "bad-note-redeem-discharge-payout-script");
    }
    // A coin whose demand the batch doesn't name: strangers' coins can't ride the batch.
    {
        const BatchDemand x(9, 5000, 11000);
        std::map<COutPoint, Coin> m = mapCoins;
        m[x.coin] = x.CoinWith(x.Tag());
        std::vector<COutPoint> vInX = vIn;
        vInX.push_back(x.coin);
        BOOST_CHECK_EQUAL(CtxReject(MakeBatchDischarge(vEntries, vInX, vFloor), Hd, nTotal + x.U, houseProtested, ServeCoins(m)),
                          "bad-note-redeem-discharge-custody");
    }
    // A coin carrying a named demand's id but another key's keyid.
    {
        std::map<COutPoint, Coin> m = mapCoins;
        CKey other; other.MakeNewKey(true);
        const CPubKey pubOther = other.GetPubKey();
        m[v[0].coin].out.scriptPubKey = TestCustody(std::vector<unsigned char>(pubOther.begin(), pubOther.end()), v[0].id);
        BOOST_CHECK_EQUAL(CtxReject(MakeBatchDischarge(vEntries, vIn, vFloor), Hd, nTotal, houseProtested, ServeCoins(m)),
                          "bad-note-redeem-discharge-custody");
    }
    // An entry with no coin of its demand.
    {
        std::vector<COutPoint> vInLess(vIn.begin(), vIn.end() - 1);
        BOOST_CHECK_EQUAL(CtxReject(MakeBatchDischarge(vEntries, vInLess, vFloor), Hd, nTotal - v.back().U, houseProtested,
                                    fnCoins), "bad-note-redeem-discharge-sum");
    }
    // One entry's signature by another key.
    {
        CKey other; other.MakeNewKey(true);
        std::vector<NoteDischargeEntry> vBad = vEntries;
        const BatchDemand* d1 = vSorted[1];
        vBad[1] = d1->Entry(&other);
        BOOST_CHECK_EQUAL(CtxReject(MakeBatchDischarge(vBad, vIn, vFloor), Hd, nTotal, houseProtested, fnCoins),
                          "bad-note-redeem-discharge-sig-invalid");
    }
}

BOOST_AUTO_TEST_CASE(nt1_1_batch_discharge_shape)
{
    auto shape = [](const CMutableTransaction& mtx) {
        CValidationState state;
        return CheckNoteTransactionShape(CTransaction(mtx), state) ? std::string("OK") : state.GetRejectReason();
    };
    const BatchDemand a(0, 1000, 10000), b(1, 2000, 10000);
    std::vector<NoteDischargeEntry> vAB{a.Entry(), b.Entry()};
    std::sort(vAB.begin(), vAB.end(), [](const NoteDischargeEntry& x, const NoteDischargeEntry& y) { return x.demandId < y.demandId; });
    const CMutableTransaction good = MakeBatchDischarge(vAB, {a.coin, b.coin}, {1000, 2000}, true);
    BOOST_CHECK_EQUAL(shape(good), "OK");
    // Ids strictly ascending: out of order, or the same demand twice, is refused before anything is read.
    BOOST_CHECK_EQUAL(shape(MakeBatchDischarge({vAB[1], vAB[0]}, {a.coin, b.coin}, {1000, 2000}, true)),
                      "bad-note-redeem-discharge-order");
    BOOST_CHECK_EQUAL(shape(MakeBatchDischarge({vAB[0], vAB[0]}, {a.coin, b.coin}, {1000, 2000}, true)),
                      "bad-note-redeem-discharge-order");
    // The count: 1 to MAX_NOTE_DISCHARGE_ENTRIES.
    BOOST_CHECK_EQUAL(shape(MakeBatchDischarge({}, {a.coin}, {1000}, true)), "bad-note-redeem-discharge-count");
    {
        std::vector<NoteDischargeEntry> vMany;
        for (size_t i = 0; i <= MAX_NOTE_DISCHARGE_ENTRIES; i++) {
            NoteDischargeEntry e = vAB[0];
            e.demandId = uint256();
            e.demandId.begin()[0] = (unsigned char)((i + 1) >> 8);   // ascending in byte order (uint256's operator<)
            e.demandId.begin()[1] = (unsigned char)((i + 1) & 0xff);
            vMany.push_back(e);
        }
        BOOST_CHECK_EQUAL(shape(MakeBatchDischarge(vMany, {a.coin}, {}, true)), "bad-note-redeem-discharge-count");
        vMany.pop_back();
        BOOST_CHECK_EQUAL(shape(MakeBatchDischarge(vMany, {a.coin}, {}, true)), "OK");   // 400 fit the payload cap
    }
    // One output per entry (plus the brassage output when flagged).
    {
        CMutableTransaction m = good;
        m.vout.pop_back();
        BOOST_CHECK_EQUAL(shape(m), "bad-note-redeem-vout");
    }
    // The top-level holder fields in a discharge are the house's authorisation: both or neither (NT3-2); each entry's
    // fields bounded.
    {
        NoteRedeem r;
        { CDataStream ss(good.vchNotePayload, SER_NETWORK, PROTOCOL_VERSION); ss >> r; }
        NoteRedeem r1 = r; r1.vchHolderPubKey = a.vchKey;
        BOOST_CHECK_EQUAL(shape(C1WithM(good, r1)), "bad-note-redeem-discharge-house-auth");
        NoteRedeem r2 = r; r2.vDischarge[1].vPreAuthUnits.assign(MAX_NOTE_OUTPUTS + 1, 1);
        BOOST_CHECK_EQUAL(shape(C1WithM(good, r2)), "bad-note-redeem-discharge-units");
        NoteRedeem r3 = r; r3.vDischarge[1].vchPreAuthSig.clear();
        BOOST_CHECK_EQUAL(shape(C1WithM(good, r3)), "bad-note-redeem-discharge-sig");
        NoteRedeem r4 = r; r4.vDischarge[0].vchHolderPubKey = {0x02};
        BOOST_CHECK_EQUAL(shape(C1WithM(good, r4)), "bad-note-redeem-auth");
        // A plain redeem carries no entries.
        NoteRedeem r5 = r; r5.fPreAuthDischarge = 0; r5.vchHolderPubKey = a.vchKey; r5.vchHolderSig.assign(70, 0x30);
        BOOST_CHECK_EQUAL(shape(C1WithM(good, r5)), "bad-note-redeem-discharge-unexpected");
    }
}

BOOST_AUTO_TEST_CASE(nt1_1_batch_discharge_input_layer)
{
    // tx_verify pins each burned coin to the entry its custody id names, by that entry's key, holds the demand tag
    // uniform per entry (not across the batch), and wants every entry to burn a coin.
    const BatchDemand a(0, 1000, 10000), b(1, 2000, 11000);
    auto inputs = [&](const CMutableTransaction& mtxIn, const std::map<COutPoint, Coin>& m) {
        CMutableTransaction mtx = mtxIn;
        mtx.vin.push_back(CTxIn(COutPoint(uint256S("fee0"), 0)));
        CCoinsView base; CCoinsViewCache cache(&base);
        for (const auto& kv : m) cache.AddCoin(kv.first, Coin(kv.second), false);
        cache.AddCoin(COutPoint(uint256S("fee0"), 0),
                      Coin(CTxOut(10 * COIN, NoteScriptForPubKey(a.vchKey)), 60, false, false, false, uint256()), false);
        CValidationState state; CAmount fee = 0;
        return Consensus::CheckTxInputs(CTransaction(mtx), state, cache, 20000, fee) ? std::string("OK") : state.GetRejectReason();
    };
    const std::vector<NoteDischargeEntry> vAB{a.Entry(), b.Entry()};
    std::map<COutPoint, Coin> m{{a.coin, a.CoinWith(a.Tag())}, {b.coin, b.CoinWith(b.Tag())}};
    // Two demands with different tags in one batch: fine.
    BOOST_CHECK_EQUAL(inputs(MakeBatchDischarge(vAB, {a.coin, b.coin}, {1000, 2000}), m), "OK");
    // A second coin of demand a carrying another tag: mixed within that entry.
    {
        std::map<COutPoint, Coin> m2 = m;
        const COutPoint a2(uint256S("bae0"), 0);
        Coin c = a.CoinWith(NoteDemandTag(10001, NOTE_DEMAND_MODE_PREAUTH));
        m2[a2] = c;
        BOOST_CHECK_EQUAL(inputs(MakeBatchDischarge(vAB, {a.coin, b.coin, a2}, {1000, 2000}), m2), "bad-note-inputs-mixed-demand");
    }
    // A coin of a named demand id on another key's custody.
    {
        std::map<COutPoint, Coin> m2 = m;
        m2[b.coin].out.scriptPubKey = TestCustody(a.vchKey, b.id);
        BOOST_CHECK_EQUAL(inputs(MakeBatchDischarge(vAB, {a.coin, b.coin}, {1000, 2000}), m2), "bad-note-input-not-holder");
    }
    // A coin of a demand the batch doesn't name.
    {
        const BatchDemand x(9, 500, 10000);
        std::map<COutPoint, Coin> m2 = m;
        m2[x.coin] = x.CoinWith(x.Tag());
        BOOST_CHECK_EQUAL(inputs(MakeBatchDischarge(vAB, {a.coin, b.coin, x.coin}, {1000, 2000}), m2),
                          "bad-note-redeem-discharge-custody");
    }
    // An entry that burns nothing.
    BOOST_CHECK_EQUAL(inputs(MakeBatchDischarge(vAB, {a.coin}, {1000, 2000}), m), "bad-note-redeem-discharge-entry-unused");
    // A plain (not pre-auth) coin in a discharge.
    {
        std::map<COutPoint, Coin> m2 = m;
        Coin c = m2[b.coin];
        c.SetNote(1, b.U, 11000);
        m2[b.coin] = c;
        BOOST_CHECK_EQUAL(inputs(MakeBatchDischarge(vAB, {a.coin, b.coin}, {1000, 2000}), m2),
                          "bad-note-redeem-discharge-not-preauth");
    }
}

BOOST_AUTO_TEST_CASE(nt1_1_a_full_batch_fits_one_standard_transaction)
{
    // MAX_NOTE_DISCHARGE_ENTRIES is sized so a house's batch of typical demands (one coin each, a P2PKH payout) fits
    // one standard transaction: one funding input and a change output beside them. A demand burning many coins or
    // paying a P2WSH weighs more per entry, and the wallet takes fewer (the weight check in DischargeDemands).
    auto fnWeight = [](size_t nEntries, size_t nCoinsPerEntry, size_t nScript) {
        NoteRedeem r;
        r.nHouseID = 1;
        r.fPreAuthDischarge = 1;
        CMutableTransaction m;
        m.nVersion = TRANSACTION_NOTE_VERSION;
        m.nNoteOp = NOTE_OP_REDEEM;
        for (size_t i = 0; i < nEntries; i++) {
            NoteDischargeEntry e;
            e.demandId = GetRandHash();
            e.vchHolderPubKey.assign(33, 0x02);
            e.vPreAuthUnits.assign(nCoinsPerEntry, 1000000);
            e.vchPayoutScript.assign(nScript, 0x51);
            e.vchPreAuthSig.assign(72, 0x30);
            r.vDischarge.push_back(e);
            for (size_t c = 0; c < nCoinsPerEntry; c++)
                m.vin.push_back(CTxIn(COutPoint(GetRandHash(), 0)));   // a custody coin: empty scriptSig
            m.vout.push_back(CTxOut(1000000, CScript(e.vchPayoutScript.begin(), e.vchPayoutScript.end())));
        }
        CTxIn fund(COutPoint(GetRandHash(), 1));
        fund.scriptSig = CScript() << std::vector<unsigned char>(72, 0x30) << std::vector<unsigned char>(33, 0x02);
        m.vin.push_back(fund);
        m.vout.push_back(CTxOut(COIN, CScript() << OP_DUP << OP_HASH160 << std::vector<unsigned char>(20, 0) << OP_EQUALVERIFY
                                                 << OP_CHECKSIG));
        CDataStream ss(SER_NETWORK, PROTOCOL_VERSION); ss << r;
        m.vchNotePayload.assign(ss.begin(), ss.end());
        return GetTransactionWeight(CTransaction(m));
    };
    const int64_t nFull = fnWeight(MAX_NOTE_DISCHARGE_ENTRIES, 1, 25);
    BOOST_TEST_MESSAGE(strprintf("NT1-1 weights: %u typical entries %d WU (%d WU/entry); a 100-coin P2WSH entry %d WU",
                                 MAX_NOTE_DISCHARGE_ENTRIES, nFull, (nFull - fnWeight(1, 1, 25)) / (MAX_NOTE_DISCHARGE_ENTRIES - 1),
                                 fnWeight(2, 100, 34) - fnWeight(1, 100, 34)));
    BOOST_CHECK_LE(nFull, (int64_t)MAX_STANDARD_TX_WEIGHT);
    // The cap isn't loose either: half again as many would not fit.
    BOOST_CHECK_GT(fnWeight(MAX_NOTE_DISCHARGE_ENTRIES * 3 / 2, 1, 25), (int64_t)MAX_STANDARD_TX_WEIGHT);
}

// NT2-4 (notes pass 2 #4; fixed 12-18): a discharge's entry keys are bytes only at shape. CheckTransaction runs
// the shape check on up to MAX_NOTE_DISCHARGE_ENTRIES keys before any input, fee or signature is checked, so parsing each
// point there is free work for any peer (S1X-36's rule: IsNotePubKeyShape). The point is still parsed where the entry is
// paid for: the contextual check verifies each entry's signature against its key, so an off-curve key is refused there.
// Fails before the fix: note.cpp's entry loop runs IsFullyValid and refuses the off-curve key at shape.
BOOST_AUTO_TEST_CASE(nt2_4_discharge_entry_keys_are_bytes_only_at_shape)
{
    // 0x02 || x with x = 5: 5^3 + 7 is not a square mod p, so no point has this x. Well-formed bytes, not a key.
    std::vector<unsigned char> vchOffCurve(CPubKey::COMPRESSED_PUBLIC_KEY_SIZE, 0);
    vchOffCurve[0] = 0x02;
    vchOffCurve.back() = 0x05;
    BOOST_REQUIRE(!CPubKey(vchOffCurve).IsFullyValid());

    auto shape = [](const CMutableTransaction& mtx) {
        CValidationState state;
        return CheckNoteTransactionShape(CTransaction(mtx), state) ? std::string("OK") : state.GetRejectReason();
    };
    const uint32_t W = Params().GetConsensus().nDemandWindow;
    const BatchDemand a(0, 400000, 10000), b(1, 250000, 12000);   // two lapsed demands; b's protest opened the episode
    const int P = (int)(12000 + W + 5);
    const int Hd = P + 1;
    CHouse houseProtested;
    {
        CHouse house = MakeOpenHouse(1, P, 2 * (a.U + b.U));
        BOOST_REQUIRE_EQUAL(CtxReject(MakeProtestTx(1, b.U, b.key, b.Tag(true), house, true, b.id), P, b.U, house,
                                      ServeCoin(1, b.U, b.Tag(), TestCustody(b.vchKey, b.id)), &houseProtested), "");
    }
    auto fnFloor = [&](const BatchDemand& d) {
        const int nLapse = (int)(d.nDemandH + W);
        return (CAmount)d.U + (Hd > nLapse ? Interest(d.U, (uint32_t)(Hd - nLapse)) : 0);
    };
    std::vector<NoteDischargeEntry> vEntries{a.Entry(), b.Entry()};
    std::vector<CAmount> vFloor{fnFloor(a), fnFloor(b)};
    if (b.id < a.id) std::swap(vFloor[0], vFloor[1]);   // MakeBatchDischarge sorts the entries by id
    const size_t kA = (a.id < b.id) ? 0 : 1;             // a's position after the sort
    std::map<COutPoint, Coin> mapCoins;
    mapCoins[a.coin] = a.CoinWith(a.Tag());
    mapCoins[b.coin] = b.CoinWith(b.Tag(true));
    const CMutableTransaction good = MakeBatchDischarge(vEntries, {a.coin, b.coin}, vFloor);
    BOOST_REQUIRE_EQUAL(shape(good), "OK");
    BOOST_REQUIRE_EQUAL(CtxReject(good, Hd, a.U + b.U, houseProtested, ServeCoins(mapCoins)), "");

    // a's entry names the off-curve bytes; a's coin is in custody of the same bytes, so the entry reaches its signature.
    std::vector<NoteDischargeEntry> vBad = vEntries;
    vBad[0].vchHolderPubKey = vchOffCurve;   // vEntries[0] is a's entry (unsorted)
    const CMutableTransaction bad = MakeBatchDischarge(vBad, {a.coin, b.coin}, vFloor);
    BOOST_REQUIRE(bad.vout.size() == 2 && kA < 2);

    // Shape: bytes only.
    BOOST_CHECK_EQUAL(shape(bad), "OK");
    // Still refused at shape: not 33 bytes, or not a compressed prefix.
    {
        std::vector<NoteDischargeEntry> v = vEntries;
        v[0].vchHolderPubKey.resize(CPubKey::COMPRESSED_PUBLIC_KEY_SIZE - 1);
        BOOST_CHECK_EQUAL(shape(MakeBatchDischarge(v, {a.coin, b.coin}, vFloor)), "bad-note-redeem-auth");
        v = vEntries;
        v[0].vchHolderPubKey[0] = 0x04;
        BOOST_CHECK_EQUAL(shape(MakeBatchDischarge(v, {a.coin, b.coin}, vFloor)), "bad-note-redeem-auth");
    }
    // Contextual: refused at the entry's signature, the check that parses the point.
    {
        std::map<COutPoint, Coin> m = mapCoins;
        m[a.coin].out.scriptPubKey = TestCustody(vchOffCurve, a.id);
        BOOST_CHECK_EQUAL(CtxReject(bad, Hd, a.U + b.U, houseProtested, ServeCoins(m)),
                          "bad-note-redeem-discharge-sig-invalid");
    }
}

// NT2-6 (notes pass 2 #6; security: Low, fixed with NT2-4 at security's suggestion): a plain DEMAND's holder signature
// is checked before the members-only rule, which reads one house-member record per output; MINT, TRANSFER and SWAP
// already check the signature first. A demand with a bad signature is refused at the signature, before any member read.
// Fails before the fix: the members-only check runs first and refuses bad-house-not-member.
BOOST_AUTO_TEST_CASE(nt2_6_plain_demand_checks_the_signature_before_member_reads)
{
    const int H = 5000;
    const uint64_t U = 1000000;
    CKey key; key.MakeNewKey(true);
    CKey other; other.MakeNewKey(true);
    const CScript scriptOwn = GetScriptForDestination(key.GetPubKey().GetID());
    const CScript scriptOther = GetScriptForDestination(other.GetPubKey().GetID());
    CHouse house = MakeOpenHouse(1, H, 2 * U);
    house.nDeferInvokedHeight = (uint32_t)H - 10;
    house.nFlags = HOUSE_FLAG_MEMBERS_ONLY;
    BOOST_REQUIRE_EQUAL(HouseEffectiveStatus(house, H), HOUSE_STATUS_DEFERRED);
    // The holder's signature, spoiled inside r (the DER shape and low S are kept, so only the verify fails).
    auto spoil = [](const CMutableTransaction& mtx) {
        NoteDemand d;
        { CDataStream ss(mtx.vchNotePayload, SER_NETWORK, PROTOCOL_VERSION); ss >> d; }
        BOOST_REQUIRE(d.vchHolderSig.size() > 12);
        d.vchHolderSig[10] ^= 0x01;
        CMutableTransaction m = mtx;
        CDataStream ss(SER_NETWORK, PROTOCOL_VERSION); ss << d;
        m.vchNotePayload.assign(ss.begin(), ss.end());
        return m;
    };
    // Controls: signed, own key passes and another key is refused by the members-only rule; spoiled, own key is
    // refused at the signature.
    BOOST_REQUIRE_EQUAL(CtxReject(MakePlainDemandTo(1, U, key, scriptOwn), H, U, house, fnNoCoin), "");
    BOOST_REQUIRE_EQUAL(CtxReject(MakePlainDemandTo(1, U, key, scriptOther), H, U, house, fnNoCoin), "bad-house-not-member");
    BOOST_REQUIRE_EQUAL(CtxReject(spoil(MakePlainDemandTo(1, U, key, scriptOwn)), H, U, house, fnNoCoin), "bad-note-demand-sig");
    // Spoiled and paying a non-member: the signature first.
    BOOST_CHECK_EQUAL(CtxReject(spoil(MakePlainDemandTo(1, U, key, scriptOther)), H, U, house, fnNoCoin), "bad-note-demand-sig");
}


// NT2-4 (testing's suggestion 12-18): a full batch, MAX_NOTE_DISCHARGE_ENTRIES entries each naming an off-curve key, passes
// CheckTransaction, so no step of the context-free checks parses an entry key (the contextual signature check does, per
// entry: nt2_4_discharge_entry_keys_are_bytes_only_at_shape). Prints the median time; before the fix the 400 parses cost
// ~2.8 ms (S1X-36's ~7 us a parse).
BOOST_AUTO_TEST_CASE(nt2_4_full_batch_of_off_curve_keys_passes_checktransaction)
{
    std::vector<unsigned char> vchOffCurve(CPubKey::COMPRESSED_PUBLIC_KEY_SIZE, 0);   // 0x02 || 5: no point has x = 5
    vchOffCurve[0] = 0x02;
    vchOffCurve.back() = 0x05;
    BOOST_REQUIRE(!CPubKey(vchOffCurve).IsFullyValid());
    const CScript payout = GetScriptForDestination(CKeyID(uint160(std::vector<unsigned char>(20, 0x11))));
    std::vector<NoteDischargeEntry> vEntries;
    for (size_t i = 0; i < MAX_NOTE_DISCHARGE_ENTRIES; i++) {
        NoteDischargeEntry e;
        e.demandId = uint256S("01");
        e.demandId.begin()[0] = (unsigned char)(i >> 8);   // the leading bytes, big-endian: ascending as blobs compare
        e.demandId.begin()[1] = (unsigned char)(i & 0xff);
        e.vchHolderPubKey = vchOffCurve;
        e.vPreAuthUnits = {1000};
        e.vchPayoutScript.assign(payout.begin(), payout.end());
        e.vchPreAuthSig.assign(71, 0x30);
        vEntries.push_back(e);
    }
    const CTransaction tx(MakeBatchDischarge(vEntries, {COutPoint(uint256S("ab01"), 0)},
                                             std::vector<CAmount>(MAX_NOTE_DISCHARGE_ENTRIES, 1000), true));
    std::vector<int64_t> vT;
    std::string strReason;
    for (int i = 0; i < 9; i++) {
        CValidationState state;
        const int64_t t0 = GetTimeMicros();
        const bool fOk = CheckTransaction(tx, state);
        vT.push_back(GetTimeMicros() - t0);
        strReason = fOk ? "passes" : state.GetRejectReason();
    }
    std::sort(vT.begin(), vT.end());
    BOOST_TEST_MESSAGE(strprintf("NT2-4 note discharge: CheckTransaction on %u off-curve entry keys (%u bytes, %s): median %d us",
                                 (unsigned)MAX_NOTE_DISCHARGE_ENTRIES,
                                 (unsigned)::GetSerializeSize(tx, SER_NETWORK, PROTOCOL_VERSION), strReason, vT[vT.size() / 2]));
    BOOST_CHECK_EQUAL(strReason, "passes");
}

// ===========================================================================
// testing (2026-12-19), NT3-1 (notes max pass 3 #1; security 12-19: Medium, docs/security/reviews/2026-12-19-notes-run3-
// ratings.md). A burn of PROTESTED coins lowers nProtestOpen in BOTH redeem modes, and at zero ends the episode
// (validation_note.cpp:698-701, HouseDischargeMaybeEndsEpisode). The holder pays for a plain REDEEM itself, and anyone
// may build a pre-auth discharge. So a holder with one lapsed formal demand of two coins protests one coin (a fresh
// episode, the 7-day cure), pays that coin itself (the episode ends), then protests the other coin: a fresh episode inside
// HOUSE_CURE_SPACING_BLOCKS of that end arms no-cure (house.cpp:575-590), and the house is Insolvent the next block.
// One lapse costs the house its cure, against D-2026-11-07-2 ("is protested, has 7 days to cure").
// The case FAILS on master b352b3ac (nNoCureHeight = h3 + 1, Insolvent at h3 + 1); the house must stay Stressed with no
// no-cure height, in both forms of the self-payment (the holder's plain REDEEM, the holder's own pre-auth discharge).
// The two guards pass on master and must still pass after the fix (security's two cases): a house that pays only the
// protested coins and lets another lapsed demand wait past the first protest's cure window is Insolvent at that protest;
// a claim that lapsed AFTER the episode's end still arms no-cure.
// The swap form (SWAP_PROTEST, a self-paid SWAP_PAY, SWAP_PROTEST) is the same mechanism; freebankd's fix tests add it.
// ===========================================================================
namespace {
struct Nt31Demand {
    CKey key;
    std::vector<unsigned char> vchKey;
    uint256 id;
    std::vector<unsigned char> payout;
    uint64_t nCoin = 0;        // units per custody coin; the demand's vector is {nCoin, nCoin}
    uint32_t nDemandH = 0;
    Nt31Demand(int i, uint64_t nCoinUnits, uint32_t nDemandHeight) : nCoin(nCoinUnits), nDemandH(nDemandHeight)
    {
        key.MakeNewKey(true);
        const CPubKey pub = key.GetPubKey();
        vchKey.assign(pub.begin(), pub.end());
        id = DemandIdFor(uint256S(strprintf("%x", 0x31d0 + i)));
        payout = ParseHex(strprintf("76a914%s88ac", HexStr(std::vector<unsigned char>(20, (unsigned char)(0x70 + i)))));
    }
    uint32_t Lapse() const { return nDemandH + Params().GetConsensus().nDemandWindow; }
    uint32_t Tag(bool fProtested = false) const
    {
        return NoteDemandTag(nDemandH, NOTE_DEMAND_MODE_PREAUTH) | (fProtested ? NOTE_DEMAND_PROTESTED_BIT : 0);
    }
    CScript Custody() const { return TestCustody(vchKey, id); }
    std::function<bool(const COutPoint&, Coin&)> Coin_(bool fProtested) const { return ServeCoin(1, nCoin, Tag(fProtested), Custody()); }
    /** The PROTEST of one of the demand's coins (a subset protest: tx_verify.cpp:799-811). */
    CMutableTransaction Protest(const CHouse& priors) const { return MakeProtestTx(1, nCoin, key, Tag(true), priors, true, id); }
    /** The floor for one coin paid at nHeight: its units plus its interest from the lapse (no spread: fully reserved). */
    CAmount Floor(int nHeight) const
    {
        return (CAmount)nCoin + ((uint32_t)nHeight > Lapse() ? Interest(nCoin, (uint32_t)nHeight - Lapse()) : 0);
    }
    /** The holder pays one protested coin itself: its own pre-auth discharge (the standing signature over the full
     *  vector, burning one coin: a discharge burns AT MOST each vector's sum, validation_note.cpp:514-518), or its own
     *  plain REDEEM paying its own script. Either way the payout is the holder's own money. */
    CMutableTransaction SelfPayOne(bool fDischarge, int nHeight, const CHouse& house) const
    {
        if (!fDischarge)
            return MakePlainRedeemSpreadTx(1, nCoin, key, Floor(nHeight), 0, house.houseID);
        NoteDischargeEntry e;
        e.demandId = id;
        e.vchHolderPubKey = vchKey;
        e.vPreAuthUnits = {nCoin, nCoin};
        e.vchPayoutScript = payout;
        BOOST_REQUIRE(key.Sign(NotePreAuthSigHash(1, e.vPreAuthUnits, payout, id), e.vchPreAuthSig));
        // From the family rules' switch a discharge entry's floor is the interest rounded for the holder (the demand's
        // signed total is at least 1 g), and its output also carries the burned custody coin's sats.
        const CAmount amountPay = Params().GetConsensus().FamilyRulesOn(nHeight)
            ? (CAmount)nCoin + NoteDemandInterestOwed(house, Tag(true), nCoin, (uint32_t)nHeight, Params().GetConsensus(),
                                                      NoteDemandRoundsUp(2 * nCoin)) + NOTE_DUST_VALUE
            : Floor(nHeight);
        return MakeBatchDischarge({e}, {COutPoint(uint256S("31c1"), 0)}, {amountPay});
    }
};

/** Steps 1-2: the PROTEST of one coin at h1 (a fresh episode at a house with none before), then the holder's own payment
 *  of that coin at h1 + 1. Returns the house after the payment (nProtestOpen 0). */
/** The family rules' switch for one block of a test: on from nHeight, restored after. */
struct Nt31FamilyScope {
    const int nBefore;
    explicit Nt31FamilyScope(int nHeight) : nBefore(Params().GetConsensus().nFamilyRuleHeight) { UpdateFamilyRuleHeight(nHeight); }
    ~Nt31FamilyScope() { UpdateFamilyRuleHeight(nBefore); }
};

CHouse Nt31ProtestThenSelfPay(const Nt31Demand& d, bool fDischarge, int h1, CHouse* pHouseAfterProtest = nullptr)
{
    const CHouse house0 = MakeOpenHouse(1, h1, 100 * d.nCoin);
    BOOST_REQUIRE_EQUAL(house0.nEpisodeEndHeight, 0u);
    CHouse houseA, houseB;
    BOOST_REQUIRE_EQUAL(CtxReject(d.Protest(house0), h1, d.nCoin, house0, d.Coin_(false), &houseA), "");
    BOOST_REQUIRE_EQUAL(houseA.nProtestOpen, 1u);
    BOOST_REQUIRE_EQUAL(houseA.nNoCureHeight, 0u);
    BOOST_REQUIRE_EQUAL(HouseEffectiveStatus(houseA, h1 + 1), HOUSE_STATUS_STRESSED);
    BOOST_REQUIRE_EQUAL(CtxReject(d.SelfPayOne(fDischarge, h1 + 1, houseA), h1 + 1, d.nCoin, houseA, d.Coin_(true), &houseB), "");
    BOOST_REQUIRE_EQUAL(houseB.nProtestOpen, 0u);
    if (pHouseAfterProtest) *pHouseAfterProtest = houseA;
    return houseB;
}
} // namespace

BOOST_AUTO_TEST_CASE(nt3_1_a_holder_paying_its_own_protested_coin_keeps_the_house_its_cure)
{
    for (const bool fDischarge : {false, true}) {
        const std::string strForm = fDischarge ? "its own pre-auth discharge" : "its own plain REDEEM";
        const Nt31Demand d(fDischarge ? 1 : 0, 1000, 10000);
        const int h1 = (int)d.Lapse() + 5, h3 = h1 + 2;
        const CHouse houseB = Nt31ProtestThenSelfPay(d, fDischarge, h1);
        // Step 3: the holder protests the demand's other coin, which lapsed with the first (before the episode's end).
        CHouse houseC;
        BOOST_REQUIRE_EQUAL(CtxReject(d.Protest(houseB), h3, d.nCoin, houseB, d.Coin_(false), &houseC), "");
        BOOST_CHECK_MESSAGE(houseC.nNoCureHeight == 0,
                            "NT3-1 (" + strForm + "): the holder's second protest armed no-cure at " +
                            std::to_string(houseC.nNoCureHeight) + " after it paid its own protested coin");
        const char ch = HouseEffectiveStatus(houseC, h3 + 1);
        BOOST_CHECK_MESSAGE(ch == HOUSE_STATUS_STRESSED,
                            std::string("NT3-1 (") + strForm + "): the house is '" + ch + "' the block after the holder's "
                            "second protest; one lapse must leave it Stressed, with its cure");
        // freebankd (security 12-19): unpaid, it is insolvent at the cure's end, after the protests, never before
        const int hEnd = h1 + (int)HOUSE_STRESSED_WINDOW;
        BOOST_CHECK_EQUAL(HouseInsolventSince(houseC, hEnd + 1), (uint32_t)hEnd);
        BOOST_CHECK_GT(hEnd, h3);
    }
}

// Guard (security): the house pays only the protested coin and leaves another demand unpaid that lapsed before the
// episode's end; that demand is protested after the first protest's cure window has run. Insolvent at once, before and
// after the fix (master: no-cure; the fix: the earlier episode's cure has run out).
BOOST_AUTO_TEST_CASE(nt3_1_guard_another_lapsed_demand_protested_after_the_cure_window_is_insolvent)
{
    const Nt31Demand d(2, 1000, 10000), f(3, 1000, 10100);
    const int h1 = (int)f.Lapse() + 5;                       // both lapsed before the first protest
    const CHouse houseB = Nt31ProtestThenSelfPay(d, true, h1);
    const int hF = h1 + (int)HOUSE_STRESSED_WINDOW + 1;      // past the first protest's cure window
    CHouse houseF;
    BOOST_REQUIRE_EQUAL(CtxReject(f.Protest(houseB), hF, f.nCoin, houseB, f.Coin_(false), &houseF), "");
    BOOST_CHECK_EQUAL(HouseEffectiveStatus(houseF, hF + 1), HOUSE_STATUS_INSOLVENT);
    // freebankd (security 12-19): dated from the protest's next block, not back to the first protest's cure
    BOOST_CHECK_EQUAL(houseF.nNoCureHeight, (uint32_t)hF + 1);
    BOOST_CHECK_EQUAL(HouseInsolventSince(houseF, hF + 1), (uint32_t)hF + 1);
}

// Guard (security), narrowed with the family rules (step L2, HFM-I3-1): a claim that lapsed after the episode's end AND
// is protested after the old cure ran out, inside the spacing, still arms no-cure, on both sides of the switch. (With the
// switch on, a protest while the old cure runs continues it whatever the claim: nt3_1_swap_form's switch-on half.) On
// main's windows a note demand filed after the end can't lapse while the old cure runs, so this case keeps its verdict.
BOOST_AUTO_TEST_CASE(nt3_1_guard_a_claim_lapsed_after_the_end_and_the_cure_arms_no_cure)
{
    for (const bool fFamily : {false, true}) {
        Nt31FamilyScope family(fFamily ? 0 : Consensus::FAMILY_RULE_HEIGHT_NEVER);
        const Nt31Demand d(4, 1000, 10000);
        const int h1 = (int)d.Lapse() + 5, h2 = h1 + 1;
        const CHouse houseB = Nt31ProtestThenSelfPay(d, true, h1);
        const Nt31Demand g(5, 1000, (uint32_t)(h2 + 1));          // filed after the end; lapses W later
        const int hG = (int)g.Lapse() + 1;
        BOOST_REQUIRE_GT(hG, h1 + (int)HOUSE_STRESSED_WINDOW);    // the old cure (from h1) has run out
        BOOST_REQUIRE_LT(hG - h2, (int)HOUSE_CURE_SPACING_BLOCKS);
        CHouse houseG;
        BOOST_REQUIRE_EQUAL(CtxReject(g.Protest(houseB), hG, g.nCoin, houseB, g.Coin_(false), &houseG), "");
        BOOST_CHECK_EQUAL(houseG.nNoCureHeight, (uint32_t)hG + 1);
        BOOST_CHECK_EQUAL(HouseEffectiveStatus(houseG, hG + 1), HOUSE_STATUS_INSOLVENT);
    }
}

// freebankd (2026-12-19), the continuation's bound (testing's question, security's change 12-19): a claim owed in the
// last episode continues it only while that episode's cure still runs at the protest's block, so the insolvency it may
// lead to dates from a later block (D-2026-11-27-2 (3)). One block before the cure's end it continues (insolvent at the
// cure's end, the next block). At the cure's end it takes the fresh-episode rule: inside the spacing no cure, insolvent
// from the next block, dated there; past the spacing a fresh episode with its own cure, as before the fix.
BOOST_AUTO_TEST_CASE(nt3_1_a_claim_owed_in_the_last_episode_continues_it_only_while_its_cure_runs)
{
    const Nt31Demand d(7, 1000, 10000);
    const int h1 = (int)d.Lapse() + 5, h2 = h1 + 1;
    const CHouse houseB = Nt31ProtestThenSelfPay(d, true, h1);
    BOOST_REQUIRE_EQUAL(houseB.nEpisodeEndHeight, (uint32_t)h2);
    const int hEnd = h1 + (int)HOUSE_STRESSED_WINDOW;   // the first cure ends (the unit tests' clock is the height)

    CHouse houseIn;
    BOOST_REQUIRE_EQUAL(CtxReject(d.Protest(houseB), hEnd - 1, d.nCoin, houseB, d.Coin_(false), &houseIn), "");
    BOOST_CHECK_EQUAL(houseIn.nNoCureHeight, 0u);
    BOOST_CHECK_EQUAL(houseIn.nProtestHeight, (uint32_t)h1);
    BOOST_CHECK_EQUAL(HouseEffectiveStatus(houseIn, hEnd - 1), HOUSE_STATUS_STRESSED);
    BOOST_CHECK_EQUAL(HouseInsolventSince(houseIn, hEnd), (uint32_t)hEnd);   // the protest's next block

    CHouse houseRun;
    BOOST_REQUIRE_EQUAL(CtxReject(d.Protest(houseB), hEnd, d.nCoin, houseB, d.Coin_(false), &houseRun), "");
    BOOST_CHECK_EQUAL(houseRun.nNoCureHeight, (uint32_t)hEnd + 1);
    BOOST_CHECK_EQUAL(houseRun.nProtestHeight, (uint32_t)hEnd);
    BOOST_CHECK_EQUAL(HouseEffectiveStatus(houseRun, hEnd), HOUSE_STATUS_STRESSED);
    BOOST_CHECK_EQUAL(HouseInsolventSince(houseRun, hEnd + 1), (uint32_t)hEnd + 1);

    const int hFar = h2 + (int)HOUSE_CURE_SPACING_BLOCKS;
    CHouse houseFar;
    BOOST_REQUIRE_EQUAL(CtxReject(d.Protest(houseB), hFar, d.nCoin, houseB, d.Coin_(false), &houseFar), "");
    BOOST_CHECK_EQUAL(houseFar.nNoCureHeight, 0u);
    BOOST_CHECK_EQUAL(houseFar.nProtestHeight, (uint32_t)hFar);
    BOOST_CHECK_EQUAL(HouseEffectiveStatus(houseFar, hFar + 1), HOUSE_STATUS_STRESSED);
}

// freebankd (2026-12-19), NT3-1's swap form (testing's ask; security: "the swap form the same"). A holder with two swaps
// a day past their deadlines protests one (a fresh episode, the cure), pays it itself with a SWAP_PAY (anyone may fund
// one; the last protest paid ends the episode), then protests the other. Its day to pay ran out by the episode's end, so
// the protest continues that episode: no no-cure, Stressed, the cure still from the first protest. A swap whose day ran
// out after the end still arms no-cure, and a missing clock record for the end's block refuses (fail closed). Each step
// sees the chain clock and the ClockAt records at 600 s a block. Past the cure spacing a fresh episode has its cure.
BOOST_AUTO_TEST_CASE(nt3_1_swap_form_a_self_paid_swap_keeps_the_house_its_cure)
{
    const uint64_t U = 1000000;
    const int64_t DEADLINE = 4000 * 600;
    const int64_t PAY = (int64_t)Params().GetConsensus().GramAt(4000).nSwapPayWindowSecs;
    const int h1 = (int)((DEADLINE + PAY) / 600) + 5, h2 = h1 + 1, h3 = h1 + 2;
    const std::vector<unsigned char> vchP2PKH = ParseHex("76a914aabbccddeeff0011223344556677889900aabbcc88ac");
    const uint256 lockA = uint256S("31a1"), lockB = uint256S("31a2"), lockC = uint256S("31a3");
    CSwapRecord recA;
    recA.nHouseID = 1;
    recA.nUnits = U;
    recA.nBid0 = 1000;
    recA.nDemandHeight = 3500;
    recA.nDeadlineActive = DEADLINE;
    recA.vchPayoutScript = vchP2PKH;
    CSwapRecord recC = recA;
    recC.nDeadlineActive = (int64_t)(h3 - 1) * 600 - PAY;   // its day runs out on h3's clock: after the end (h2)

    auto run = [&](const CMutableTransaction& mtx, int nHeight, const CHouse& house, bool fAProtested, CHouse* pOut,
                   int nNoRecord = -1) {
        CUnitsView units(nullptr);
        SwapOpen(units, lockA, recA);
        SwapOpen(units, lockB, recA);
        SwapOpen(units, lockC, recC);
        if (fAProtested)
            SwapMarkProtested(units, lockA);
        CChainClock clock;
        clock.nHeight = (uint32_t)(nHeight - 1);
        clock.nMonoTime = clock.nActiveTime = (int64_t)(nHeight - 1) * 600;
        units.Put(ChainClockKey(), clock);
        // Every record from the swaps' demand (a swap protest's lapse search reads down to it), as a chain holds them.
        for (int h = std::min(h1 - 3, (int)recA.nDemandHeight - 1); h < nHeight; h++) {
            if (h == nNoRecord)
                continue;
            CClockAt at;
            at.nActive = at.nMono = (int64_t)h * 600;
            units.Put(ClockAtKey((uint32_t)h), at);
        }
        ReadViewScope scope(&units);
        return CtxReject(mtx, nHeight, 0, house, fnNoCoin, pOut);
    };
    auto protestTx = [&](const uint256& hashLock, const CHouse& priors) {
        NoteSwapProtest pro;
        pro.nHouseID = 1;
        pro.hashLock = hashLock;
        pro.nPrevProtestOpen = priors.nProtestOpen;
        pro.nPrevProtestHeight = priors.nProtestHeight;
        pro.nPrevProtestDemandHeight = priors.nProtestDemandHeight;
        CMutableTransaction mtx;
        mtx.nVersion = TRANSACTION_NOTE_VERSION;
        mtx.nNoteOp = NOTE_OP_SWAP_PROTEST;
        mtx.vin.push_back(CTxIn(COutPoint(uint256S("31a4"), 0)));
        CDataStream ss(SER_NETWORK, PROTOCOL_VERSION); ss << pro;
        mtx.vchNotePayload = std::vector<unsigned char>(ss.begin(), ss.end());
        return mtx;
    };
    NoteSwapPay pay;
    pay.nHouseID = 1;
    pay.hashLock = lockA;
    pay.nRateNamed = 0;   // the unit tests' rate override names the bid
    pay.fWasProtested = 1;
    CMutableTransaction payTx;
    payTx.nVersion = TRANSACTION_NOTE_VERSION;
    payTx.nNoteOp = NOTE_OP_SWAP_PAY;
    payTx.vin.push_back(CTxIn(COutPoint(uint256S("31a5"), 0)));   // the holder's own coin
    payTx.vout.push_back(CTxOut(100 * COIN, CScript(vchP2PKH.begin(), vchP2PKH.end())));
    { CDataStream ss(SER_NETWORK, PROTOCOL_VERSION); ss << pay; payTx.vchNotePayload.assign(ss.begin(), ss.end()); }

    const CHouse house0 = MakeOpenHouse(1, h1, 2 * U);
    CHouse houseA, houseB, houseC;
    BOOST_REQUIRE_EQUAL(run(protestTx(lockA, house0), h1, house0, false, &houseA), "");
    BOOST_REQUIRE_EQUAL(houseA.nProtestOpen, 1u);
    BOOST_REQUIRE_EQUAL(houseA.nNoCureHeight, 0u);
    BOOST_REQUIRE_EQUAL(run(payTx, h2, houseA, true, &houseB), "");
    BOOST_REQUIRE_EQUAL(houseB.nProtestOpen, 0u);
    BOOST_REQUIRE_EQUAL(houseB.nEpisodeEndHeight, (uint32_t)h2);

    TestDamageWatch watch;
    BOOST_REQUIRE_EQUAL(run(protestTx(lockB, houseB), h3, houseB, false, &houseC), "");
    BOOST_CHECK_MESSAGE(houseC.nNoCureHeight == 0, "NT3-1 (swap): the second protest armed no-cure after the holder paid "
                        "its own protested swap");
    BOOST_CHECK_EQUAL(houseC.nProtestHeight, (uint32_t)h1);   // the cure runs from the first protest
    BOOST_CHECK_EQUAL(HouseEffectiveStatus(houseC, h3 + 1), HOUSE_STATUS_STRESSED);
    BOOST_CHECK_EQUAL(HouseInsolventSince(houseC, h1 + (int)HOUSE_STRESSED_WINDOW + 1),
                      (uint32_t)h1 + HOUSE_STRESSED_WINDOW);
    BOOST_CHECK_GT(h1 + (int)HOUSE_STRESSED_WINDOW, h3);   // after the protests, never before

    CHouse houseLate;
    BOOST_REQUIRE_EQUAL(run(protestTx(lockC, houseB), h3, houseB, false, &houseLate), "");
    BOOST_CHECK_EQUAL(houseLate.nNoCureHeight, (uint32_t)h3 + 1);
    BOOST_CHECK_EQUAL(HouseEffectiveStatus(houseLate, h3 + 1), HOUSE_STATUS_INSOLVENT);
    BOOST_CHECK(!watch.Seen());

    BOOST_CHECK_EQUAL(run(protestTx(lockB, houseB), h3, houseB, false, nullptr, h2 - 1), "bad-note-swap-protest-clock");
    BOOST_CHECK(watch.Seen());
    watch.Reset();

    // With the family rules on (step L2, HFM-I3-1): swap C, whose day ran out after the end (as one demanded after the
    // end would), protested while the first cure runs, continues the episode; and the end's record isn't read, so its
    // absence no longer refuses.
    {
        Nt31FamilyScope family(0);
        CHouse houseOn;
        BOOST_REQUIRE_EQUAL(run(protestTx(lockC, houseB), h3, houseB, false, &houseOn), "");
        BOOST_CHECK_EQUAL(houseOn.nNoCureHeight, 0u);
        BOOST_CHECK_EQUAL(houseOn.nProtestHeight, (uint32_t)h1);   // the first cure, not a second one
        BOOST_CHECK_EQUAL(HouseEffectiveStatus(houseOn, h3 + 1), HOUSE_STATUS_STRESSED);
        BOOST_CHECK_EQUAL(HouseInsolventSince(houseOn, h1 + (int)HOUSE_STRESSED_WINDOW + 1), (uint32_t)h1 + HOUSE_STRESSED_WINDOW);
        CHouse houseNoRecord;
        BOOST_CHECK_EQUAL(run(protestTx(lockB, houseB), h3, houseB, false, &houseNoRecord, h2 - 1), "");
        BOOST_CHECK_EQUAL(houseNoRecord.nNoCureHeight, 0u);
        BOOST_CHECK(!watch.Seen());
    }

    // Past the cure spacing: a fresh episode with its own cure, as before the fix (the first cure has run, so the end's
    // record isn't read).
    const int hFar = h2 + (int)HOUSE_CURE_SPACING_BLOCKS;
    CHouse houseFar;
    BOOST_REQUIRE_EQUAL(run(protestTx(lockB, houseB), hFar, houseB, false, &houseFar, h2 - 1), "");
    BOOST_CHECK_EQUAL(houseFar.nNoCureHeight, 0u);
    BOOST_CHECK_EQUAL(houseFar.nProtestHeight, (uint32_t)hFar);
    BOOST_CHECK(!watch.Seen());
}

// freebankd (2026-12-19), NT3-2's fix: the house's authorisation on a discharge. Valid: no holder fields (anyone's
// discharge, non-protective in the mempool), or the house's rate key as of the block's start with its signature over the
// whole transaction. Refused: another key or a key when the house has none (-house-key: stale state, 0 in the mempool),
// the rate key signed by another or over another transaction (-house-auth). The key is bound (an input signature
// commits to it); the signature is not.
BOOST_AUTO_TEST_CASE(nt3_2_a_discharges_house_authorisation_is_the_rate_key)
{
    const Nt31Demand d(6, 1000, 10000);
    const int H = (int)d.Lapse() - 2;   // inside the window
    const CHouse house = MakeOpenHouse(1, H, 100 * d.nCoin);
    CKey keyRate, keyOther;
    keyRate.MakeNewKey(true);
    keyOther.MakeNewKey(true);
    const CPubKey pubRate = keyRate.GetPubKey(), pubOther = keyOther.GetPubKey();
    const std::vector<unsigned char> vchRate(pubRate.begin(), pubRate.end()), vchOther(pubOther.begin(), pubOther.end());
    const CMutableTransaction base = d.SelfPayOne(true, H, house);
    auto authed = [&](const std::vector<unsigned char>& vchNamed, const CKey& keySigns, bool fSignOther) {
        NoteRedeem r;
        BOOST_REQUIRE(DecodeNotePayload(base.vchNotePayload, r));
        r.vchHolderPubKey = vchNamed;
        CMutableTransaction m = base;
        { CDataStream ss(SER_NETWORK, PROTOCOL_VERSION); ss << r; m.vchNotePayload.assign(ss.begin(), ss.end()); }
        CMutableTransaction mSigned = m;
        if (fSignOther)
            mSigned.nLockTime = 7;
        BOOST_REQUIRE(keySigns.Sign(NoteDischargeHouseSigHash(CTransaction(mSigned), house.houseID), r.vchHolderSig));
        { CDataStream ss(SER_NETWORK, PROTOCOL_VERSION); ss << r; m.vchNotePayload.assign(ss.begin(), ss.end()); }
        return m;
    };
    auto run = [&](const CMutableTransaction& m, bool fHouseHasKey) {
        CUnitsView units(nullptr);
        if (fHouseHasKey)
            units.Put(RateKeyKey(1), vchRate);
        ReadViewScope scope(&units);
        return CtxReject(m, H, d.nCoin, house, d.Coin_(false));
    };
    const CMutableTransaction good = authed(vchRate, keyRate, false);
    BOOST_CHECK_EQUAL(run(base, true), "");
    BOOST_CHECK_EQUAL(run(good, true), "");
    BOOST_CHECK_EQUAL(run(authed(vchOther, keyOther, false), true), "bad-note-redeem-discharge-house-key");
    BOOST_CHECK_EQUAL(run(authed(vchRate, keyOther, false), true), "bad-note-redeem-discharge-house-auth");
    BOOST_CHECK_EQUAL(run(authed(vchRate, keyRate, true), true), "bad-note-redeem-discharge-house-auth");
    BOOST_CHECK_EQUAL(run(good, false), "bad-note-redeem-discharge-house-key");
    // The binding: the key is in it, the signature is not.
    NoteRedeem r;
    BOOST_REQUIRE(DecodeNotePayload(good.vchNotePayload, r));
    r.vchHolderSig.clear();
    CMutableTransaction mStripped = good;
    { CDataStream ss(SER_NETWORK, PROTOCOL_VERSION); ss << r; mStripped.vchNotePayload.assign(ss.begin(), ss.end()); }
    BOOST_CHECK(CreditBindingHash(CTransaction(good)) == CreditBindingHash(CTransaction(mStripped)));
    BOOST_CHECK(CreditBindingHash(CTransaction(good)) != CreditBindingHash(CTransaction(authed(vchOther, keyOther, false))));
    BOOST_CHECK(CreditBindingHash(CTransaction(good)) != CreditBindingHash(CTransaction(base)));
}

// ===========================================================================
// GU-1 (D-2026-12-23-3), design draft 4 A: the holder names the token. A pre-auth note DEMAND may carry the kind it asks
// for (gold or USD) and the native charter tokens it accepts (modes 3 and 4); the choice is in its id and its pre-auth
// digest only when present, and the discharge restates it (fPreAuthDischarge 2). From the gold and USD switch.
// ===========================================================================
namespace {
struct GuSwitch {
    const int nBefore;
    explicit GuSwitch(int nHeight) : nBefore(Params().GetConsensus().nNativeTokenHeight) { UpdateNativeTokenHeight(nHeight); }
    ~GuSwitch() { UpdateNativeTokenHeight(nBefore); }
};

const uint256 GU_GOLD = uint256S("901d"), GU_USD = uint256S("05d0"), GU_GEN = uint256S("6e0e"),
              GU_GOLD2 = uint256S("901e");
const int64_t GU_DAY = 86400;
const int64_t GU_ADDED = 1000 * GU_DAY;   // when house 1's native entries were added (chain-clock monotone time)

// House 1's native charter (gold and USD entries added at GU_ADDED; GU_GOLD2 is a gold token it never chartered), the
// token records (and a general one), and the chain clock the block at nHeight reads (its parent's), at monotone time nNow.
void GuUnits(CUnitsView& units, int nHeight, int64_t nNow)
{
    CHouseCharter charter;
    for (const uint256& id : {GU_GOLD, GU_USD}) {
        CCharterToken t;
        t.nChainID = CHARTER_CHAIN_NATIVE;
        t.vchContract.assign(id.begin(), id.end());
        t.nAddedTime = GU_ADDED;
        charter.vToken.push_back(t);
    }
    units.Put(HouseCharterKey(1), charter);
    const std::vector<std::pair<uint256, uint8_t>> vTok = {{GU_GOLD, ISSUED_KIND_GOLD_MG}, {GU_USD, ISSUED_KIND_USD_CENTS},
                                                           {GU_GEN, ISSUED_KIND_GENERAL}, {GU_GOLD2, ISSUED_KIND_GOLD_MG}};
    for (const auto& k : vTok) {
        CIssuedToken t;
        t.tokenID = k.first;
        t.nKind = k.second;
        units.Put(IssuedTokenKey(k.first), t);
    }
    CChainClock clock;
    clock.nHeight = (uint32_t)(nHeight - 1);
    clock.nMonoTime = clock.nActiveTime = nNow;
    units.Put(ChainClockKey(), clock);
}

// The house's USD bid, posted at block nPostHeight (in effect from the next block).
void GuUsdRate(CUnitsView& units, uint32_t nPostHeight, uint64_t nCentsPerGram)
{
    Consensus::GramParams gp;
    std::string strReject;
    BOOST_REQUIRE_MESSAGE(ApplyHouseRatePost(units, 1, nCentsPerGram, nCentsPerGram, nPostHeight, GU_ADDED, gp, strReject,
                                             -1, RATE_SERIES_USD), strReject);
}

DemandTokenChoice GuChoice(uint8_t nKind, const std::vector<uint256>& vID)
{
    DemandTokenChoice c;
    c.nKind = nKind;
    c.vTokenID = vID;
    std::sort(c.vTokenID.begin(), c.vTokenID.end());
    return c;
}

// A fully-signed choice DEMAND (MakeDemandTx with the choice in the payload, the id and the pre-auth).
CMutableTransaction MakeChoiceDemandTx(uint32_t nHouseID, uint64_t nUnits, const CKey& keyHolder,
                                       const std::vector<unsigned char>& vchPayoutScript, const DemandTokenChoice& choice,
                                       uint8_t nMode = NOTE_DEMAND_MODE_PREAUTH_CHOICE,
                                       const uint256& prevHash = uint256S("de3a"), uint32_t nBidHeight = 0)
{
    const CPubKey pub = keyHolder.GetPubKey();
    const std::vector<unsigned char> vchKey(pub.begin(), pub.end());
    NoteDemand d;
    d.nHouseID = nHouseID;
    d.vUnits.push_back(nUnits);
    d.vchHolderPubKey = vchKey;
    d.fPreAuth = nMode;
    d.vchPayoutScript = vchPayoutScript;
    d.choice = choice;
    d.nBidHeight = nBidHeight;   // S (D-2026-12-23-9): needed from the switch
    CMutableTransaction mtx;
    mtx.nVersion = TRANSACTION_NOTE_VERSION;
    mtx.nNoteOp = NOTE_OP_DEMAND;
    mtx.vin.push_back(CTxIn(COutPoint(prevHash, 0)));
    const uint256 demandId = NoteDemandId(CTransaction(mtx), d.vUnits, d.vchPayoutScript, choice, nBidHeight);
    mtx.vout.push_back(CTxOut(NOTE_DUST_VALUE, TestCustody(vchKey, demandId)));
    keyHolder.Sign(NotePreAuthSigHash(nHouseID, d.vUnits, d.vchPayoutScript, demandId, choice), d.vchPreAuthSig);
    { CDataStream s0(SER_NETWORK, PROTOCOL_VERSION); s0 << d; mtx.vchNotePayload.assign(s0.begin(), s0.end()); }
    keyHolder.Sign(NoteDemandSigHash(CTransaction(mtx)), d.vchHolderSig);
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION); ss << d;
    mtx.vchNotePayload.assign(ss.begin(), ss.end());
    return mtx;
}

// The id a choice demand's custody carries (MakeChoiceDemandTx's).
uint256 ChoiceDemandId(uint64_t nUnits, const std::vector<unsigned char>& vchPayoutScript, const DemandTokenChoice& choice,
                       const uint256& prevHash = uint256S("de3a"))
{
    CMutableTransaction m;
    m.vin.push_back(CTxIn(COutPoint(prevHash, 0)));
    return NoteDemandId(CTransaction(m), {nUnits}, vchPayoutScript, choice);
}

// A one-entry discharge of a choice demand. The holder's pre-auth signs choiceSigned; the payload restates
// choiceRestated (form 2), or none (form 1 when fForm is 1). vout[0] pays amountPayout to the payout script.
CMutableTransaction MakeChoiceDischargeTx(uint32_t nHouseID, uint64_t nUnits, const CKey& keyHolder,
                                          const std::vector<unsigned char>& vchPayoutScript, CAmount amountPayout,
                                          const uint256& demandId, const DemandTokenChoice& choiceSigned,
                                          const DemandTokenChoice& choiceRestated, uint8_t fForm = NOTE_DISCHARGE_CHOICE)
{
    const CPubKey pub = keyHolder.GetPubKey();
    NoteRedeem redeem;
    redeem.nHouseID = nHouseID;
    redeem.fPreAuthDischarge = fForm;
    NoteDischargeEntry e;
    e.demandId = demandId;
    e.vchHolderPubKey = std::vector<unsigned char>(pub.begin(), pub.end());
    e.vPreAuthUnits.push_back(nUnits);
    e.vchPayoutScript = vchPayoutScript;
    keyHolder.Sign(NotePreAuthSigHash(nHouseID, e.vPreAuthUnits, e.vchPayoutScript, demandId, choiceSigned), e.vchPreAuthSig);
    redeem.vDischarge.push_back(e);
    if (fForm == NOTE_DISCHARGE_CHOICE)
        redeem.vDischargeChoice.push_back(choiceRestated);
    CMutableTransaction mtx;
    mtx.nVersion = TRANSACTION_NOTE_VERSION;
    mtx.nNoteOp = NOTE_OP_REDEEM;
    mtx.vin.push_back(CTxIn(COutPoint(uint256S("d15c"), 0)));
    mtx.vout.push_back(CTxOut(amountPayout, CScript(vchPayoutScript.begin(), vchPayoutScript.end())));
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION); ss << redeem;
    mtx.vchNotePayload.assign(ss.begin(), ss.end());
    return mtx;
}

std::string GuShape(const CMutableTransaction& mtx)
{
    CValidationState state;
    return CheckNoteTransactionShape(CTransaction(mtx), state) ? "" : state.GetRejectReason();
}
} // namespace

// Old forms keep their bytes, ids and digests; the choice enters each only when set, and another kind or set is another
// id and another digest.
BOOST_AUTO_TEST_CASE(gu_choice_binding_keeps_old_ids_and_moves_new_ones)
{
    CMutableTransaction m;
    m.vin.push_back(CTxIn(COutPoint(uint256S("de3a"), 0)));
    const CTransaction tx(m);
    const std::vector<uint64_t> vUnits = {20000};
    const std::vector<unsigned char> payout = ParseHex("76a914aabbccddeeff0011223344556677889900aabbcc88ac");
    // The old preimages, written out.
    CHashWriter hid(SER_GETHASH, 0);
    hid << std::string("FreeBankNote/demandid") << NoteHashPrevouts(tx) << vUnits << payout;
    const uint256 idOld = hid.GetHash();
    BOOST_CHECK(NoteDemandId(tx, vUnits, payout) == idOld);
    BOOST_CHECK(NoteDemandId(tx, vUnits, payout, DemandTokenChoice()) == idOld);
    CHashWriter hpa(SER_GETHASH, 0);
    hpa << std::string("FreeBankNote/preauth");
    HashNetworkTag(hpa);
    hpa << (uint32_t)1 << vUnits << payout << idOld;
    const uint256 paOld = hpa.GetHash();   // GetHash finalises: once
    BOOST_CHECK(NotePreAuthSigHash(1, vUnits, payout, idOld) == paOld);
    BOOST_CHECK(NotePreAuthSigHash(1, vUnits, payout, idOld, DemandTokenChoice()) == paOld);

    const DemandTokenChoice gold = GuChoice(ISSUED_KIND_GOLD_MG, {GU_GOLD});
    const DemandTokenChoice gold2 = GuChoice(ISSUED_KIND_GOLD_MG, {GU_GOLD, GU_GOLD2});
    const DemandTokenChoice usd = GuChoice(ISSUED_KIND_USD_CENTS, {GU_GOLD});   // the same id, another kind
    const uint256 idGold = NoteDemandId(tx, vUnits, payout, gold);
    BOOST_CHECK(idGold != idOld);
    BOOST_CHECK(NoteDemandId(tx, vUnits, payout, gold2) != idGold);
    BOOST_CHECK(NoteDemandId(tx, vUnits, payout, usd) != idGold);
    BOOST_CHECK(NotePreAuthSigHash(1, vUnits, payout, idGold, gold) != NotePreAuthSigHash(1, vUnits, payout, idGold));
    BOOST_CHECK(NotePreAuthSigHash(1, vUnits, payout, idGold, gold) != NotePreAuthSigHash(1, vUnits, payout, idGold, gold2));
    BOOST_CHECK(NotePreAuthSigHash(1, vUnits, payout, idGold, gold) != NotePreAuthSigHash(1, vUnits, payout, idGold, usd));

    // Modes 0 to 2 serialize as before (no choice bytes, whatever the struct holds); 3 and 4 carry the choice.
    NoteDemand d;
    d.nHouseID = 1; d.vUnits = vUnits; d.vchHolderPubKey.assign(33, 0x02); d.vchHolderSig.assign(70, 0x30);
    d.fPreAuth = NOTE_DEMAND_MODE_PREAUTH; d.vchPayoutScript = payout; d.vchPreAuthSig.assign(70, 0x30);
    CDataStream sOld(SER_NETWORK, PROTOCOL_VERSION);
    sOld << d.nHouseID << d.vUnits << d.vchHolderPubKey << d.vchHolderSig << d.fPreAuth << d.nPriorDemandHeight
         << d.vchPayoutScript << d.vchPreAuthSig;
    d.choice = gold;   // ignored by mode 1
    CDataStream sNew(SER_NETWORK, PROTOCOL_VERSION);
    sNew << d;
    BOOST_CHECK(std::vector<char>(sNew.begin(), sNew.end()) == std::vector<char>(sOld.begin(), sOld.end()));
    d.fPreAuth = NOTE_DEMAND_MODE_PREAUTH_CHOICE;
    CDataStream sChoice(SER_NETWORK, PROTOCOL_VERSION);
    sChoice << d;
    NoteDemand back;
    BOOST_REQUIRE(DecodeNotePayload(std::vector<unsigned char>(sChoice.begin(), sChoice.end()), back));
    BOOST_CHECK(back.choice == gold);
    // A discharge's form 1 keeps its bytes; form 2 carries one choice per entry.
    NoteRedeem r;
    r.nHouseID = 1; r.fPreAuthDischarge = NOTE_DISCHARGE_PREAUTH; r.vDischargeChoice = {gold};
    CDataStream sR(SER_NETWORK, PROTOCOL_VERSION);
    sR << r;
    CDataStream sROld(SER_NETWORK, PROTOCOL_VERSION);
    sROld << r.nHouseID << r.fBrassage << r.vchHolderPubKey << r.vchHolderSig << r.fPreAuthDischarge << r.vDischarge
          << r.nRateNamed;
    BOOST_CHECK(std::vector<char>(sR.begin(), sR.end()) == std::vector<char>(sROld.begin(), sROld.end()));
    BOOST_CHECK_EQUAL(NoteDemandTag(77, NOTE_DEMAND_MODE_PREAUTH_CHOICE), NoteDemandTag(77, NOTE_DEMAND_MODE_PREAUTH));
    BOOST_CHECK_EQUAL(NoteDemandTag(77, NOTE_DEMAND_MODE_PREAUTH_QUEUE_CHOICE), NoteDemandTag(77, NOTE_DEMAND_MODE_PREAUTH_QUEUE));
}

// The choice's form and the 10 g minimum (shape), and mode 5 is no mode.
BOOST_AUTO_TEST_CASE(gu_choice_demand_shape_and_minimum)
{
    CKey key; key.MakeNewKey(true);
    const std::vector<unsigned char> payout = ParseHex("76a914aabbccddeeff0011223344556677889900aabbcc88ac");
    const DemandTokenChoice gold = GuChoice(ISSUED_KIND_GOLD_MG, {GU_GOLD});
    BOOST_CHECK_EQUAL(GuShape(MakeChoiceDemandTx(1, NOTE_SWAP_MIN_MG, key, payout, gold)), "");
    BOOST_CHECK_EQUAL(GuShape(MakeChoiceDemandTx(1, NOTE_SWAP_MIN_MG - 1, key, payout, gold)), "bad-note-demand-choice-small");
    BOOST_CHECK_EQUAL(GuShape(MakeChoiceDemandTx(1, NOTE_SWAP_MIN_MG, key, payout, gold, NOTE_DEMAND_MODE_PREAUTH_QUEUE_CHOICE)), "");
    const DemandTokenChoice usd = GuChoice(ISSUED_KIND_USD_CENTS, {GU_USD});
    BOOST_CHECK_EQUAL(GuShape(MakeChoiceDemandTx(1, NOTE_SWAP_MIN_MG, key, payout, usd)), "");
    BOOST_CHECK_EQUAL(GuShape(MakeChoiceDemandTx(1, NOTE_SWAP_MIN_MG - 1, key, payout, usd)), "bad-note-demand-choice-small");
    // A smaller demand without a choice is as before.
    BOOST_CHECK_EQUAL(GuShape(MakeDemandTx(1, NOTE_SWAP_MIN_MG - 1, key, true, payout)), "");

    const auto bad = [&](const DemandTokenChoice& c) { return GuShape(MakeChoiceDemandTx(1, 20000, key, payout, c)); };
    BOOST_CHECK_EQUAL(bad(DemandTokenChoice()), "bad-note-demand-choice");                     // mode 3 with no kind
    BOOST_CHECK_EQUAL(bad(GuChoice(ISSUED_KIND_GENERAL, {GU_GEN})), "bad-note-demand-choice"); // general counts nowhere
    BOOST_CHECK_EQUAL(bad(GuChoice(ISSUED_KIND_POOL_LP, {GU_GOLD})), "bad-note-demand-choice");
    BOOST_CHECK_EQUAL(bad(GuChoice(ISSUED_KIND_GOLD_MG, {})), "bad-note-demand-choice");
    BOOST_CHECK_EQUAL(bad(GuChoice(ISSUED_KIND_GOLD_MG, {uint256()})), "bad-note-demand-choice");
    std::vector<uint256> v9;
    for (int i = 1; i <= 9; i++)
        v9.push_back(uint256S(strprintf("%02x", i)));
    BOOST_CHECK_EQUAL(bad(GuChoice(ISSUED_KIND_GOLD_MG, std::vector<uint256>(v9.begin(), v9.begin() + 8))), "");
    BOOST_CHECK_EQUAL(bad(GuChoice(ISSUED_KIND_GOLD_MG, v9)), "bad-note-demand-choice");
    DemandTokenChoice unsorted = GuChoice(ISSUED_KIND_GOLD_MG, {GU_GOLD, GU_GOLD2});
    std::swap(unsorted.vTokenID[0], unsorted.vTokenID[1]);
    BOOST_CHECK_EQUAL(bad(unsorted), "bad-note-demand-choice");
    BOOST_CHECK_EQUAL(bad(GuChoice(ISSUED_KIND_GOLD_MG, {GU_GOLD, GU_GOLD})), "bad-note-demand-choice");   // a repeat
    // Mode 5 is no mode; mode 3 with no choice bytes doesn't decode.
    CMutableTransaction m5 = MakeChoiceDemandTx(1, 20000, key, payout, gold);
    NoteDemand d5;
    { CDataStream ss(m5.vchNotePayload, SER_NETWORK, PROTOCOL_VERSION); ss >> d5; }
    d5.fPreAuth = 5;
    BOOST_CHECK_EQUAL(GuShape(C1WithM(m5, d5)), "bad-note-demand-flag");
    {
        NoteDemand d3 = d5;
        d3.fPreAuth = NOTE_DEMAND_MODE_PREAUTH;
        CDataStream ss(SER_NETWORK, PROTOCOL_VERSION); ss << d3;
        std::vector<unsigned char> v(ss.begin(), ss.end());
        v[4 + 1 + 8 + 1 + 33 + 1 + d3.vchHolderSig.size()] = NOTE_DEMAND_MODE_PREAUTH_CHOICE;   // the mode byte
        CMutableTransaction mtx(m5);
        mtx.vchNotePayload = v;
        BOOST_CHECK_EQUAL(GuShape(mtx), "bad-note-demand-payload");
    }
}

// Every new form is refused before the switch: a choice demand and the discharge that restates choices.
BOOST_AUTO_TEST_CASE(gu_choice_forms_refused_before_the_switch)
{
    const int H = 5000;
    const uint64_t U = 20000;
    CKey key; key.MakeNewKey(true);
    const std::vector<unsigned char> payout = ParseHex("76a914aabbccddeeff0011223344556677889900aabbcc88ac");
    const CHouse house = MakeOpenHouse(1, H, 2 * U);
    const DemandTokenChoice gold = GuChoice(ISSUED_KIND_GOLD_MG, {GU_GOLD});
    CUnitsView units(nullptr);
    GuUnits(units, H, GU_ADDED + 31 * GU_DAY);
    ReadViewScope scope(&units);
    const CPubKey pub = key.GetPubKey();
    const uint256 id = ChoiceDemandId(U, payout, gold);
    const auto fnCoin = ServeCoin(1, U, NoteDemandTag(4990, true),
                                  TestCustody(std::vector<unsigned char>(pub.begin(), pub.end()), id));
    {
        GuSwitch sw(H + 1);
        BOOST_CHECK_EQUAL(CtxReject(MakeChoiceDemandTx(1, U, key, payout, gold), H, U, house, fnNoCoin),
                          "bad-note-demand-choice-not-yet");
        BOOST_CHECK_EQUAL(CtxReject(MakeChoiceDischargeTx(1, U, key, payout, (CAmount)U, id, gold, gold), H, U, house, fnCoin),
                          "bad-note-redeem-discharge-choice-not-yet");
        // The old forms are untouched.
        BOOST_CHECK_EQUAL(CtxReject(MakeDemandTx(1, U, key, true, payout), H, U, house, fnNoCoin), "");
    }
    GuSwitch sw(H);
    BOOST_CHECK_EQUAL(CtxReject(MakeChoiceDemandTx(1, U, key, payout, gold, NOTE_DEMAND_MODE_PREAUTH_CHOICE,
                                                   uint256S("de3a"), H), H, U, house, fnNoCoin), "");
    BOOST_CHECK_EQUAL(CtxReject(MakeChoiceDischargeTx(1, U, key, payout, (CAmount)U, id, gold, gold), H, U, house, fnCoin), "");
}

// The tokens named are native charter entries of the house, live for 30 days or more at the block's start and of the
// choice's kind; a USD choice needs the house's USD bid in effect.
BOOST_AUTO_TEST_CASE(gu_choice_demand_names_aged_charter_tokens)
{
    const int H = 5000;
    const uint64_t U = 20000;
    CKey key; key.MakeNewKey(true);
    const std::vector<unsigned char> payout = ParseHex("76a914aabbccddeeff0011223344556677889900aabbcc88ac");
    const CHouse house = MakeOpenHouse(1, H, 2 * U);
    GuSwitch sw(0);
    const auto run = [&](CUnitsView& units, const DemandTokenChoice& c, uint8_t nMode = NOTE_DEMAND_MODE_PREAUTH_CHOICE) {
        ReadViewScope scope(&units);
        return CtxReject(MakeChoiceDemandTx(1, U, key, payout, c, nMode, uint256S("de3a"), H), H, U, house, fnNoCoin);
    };
    const DemandTokenChoice gold = GuChoice(ISSUED_KIND_GOLD_MG, {GU_GOLD});
    // The 30-day boundary on the chain clock: 29 days 23 hours is young, 30 days is old enough.
    {
        CUnitsView units(nullptr);
        GuUnits(units, H, GU_ADDED + 30 * GU_DAY - 3600);
        BOOST_CHECK_EQUAL(run(units, gold), "bad-note-demand-choice-young");
        GuUnits(units, H, GU_ADDED + 30 * GU_DAY);
        BOOST_CHECK_EQUAL(run(units, gold), "");
    }
    CUnitsView units(nullptr);
    GuUnits(units, H, GU_ADDED + 31 * GU_DAY);
    // Not chartered; chartered but of the other kind; not a token at all.
    BOOST_CHECK_EQUAL(run(units, GuChoice(ISSUED_KIND_GOLD_MG, {GU_GOLD2})), "bad-note-demand-choice-token");
    BOOST_CHECK_EQUAL(run(units, GuChoice(ISSUED_KIND_GOLD_MG, {GU_GOLD, GU_GOLD2})), "bad-note-demand-choice-token");
    BOOST_CHECK_EQUAL(run(units, GuChoice(ISSUED_KIND_GOLD_MG, {GU_USD})), "bad-note-demand-choice-token");
    BOOST_CHECK_EQUAL(run(units, GuChoice(ISSUED_KIND_USD_CENTS, {GU_GOLD})), "bad-note-demand-choice-token");
    // An entry whose removal has taken effect is no entry; one still waiting to go is live.
    {
        CUnitsView u2(nullptr);
        GuUnits(u2, H, GU_ADDED + 31 * GU_DAY);
        CHouseCharter ch;
        BOOST_REQUIRE(u2.Get(HouseCharterKey(1), ch));
        ch.vToken[0].nRemoveAt = GU_ADDED + 31 * GU_DAY;
        u2.Put(HouseCharterKey(1), ch);
        BOOST_CHECK_EQUAL(run(u2, gold), "bad-note-demand-choice-token");
        ch.vToken[0].nRemoveAt = GU_ADDED + 31 * GU_DAY + 1;
        u2.Put(HouseCharterKey(1), ch);
        BOOST_CHECK_EQUAL(run(u2, gold), "");
    }
    // Another house's charter names nothing for house 1.
    {
        CUnitsView u3(nullptr);
        GuUnits(u3, H, GU_ADDED + 31 * GU_DAY);
        u3.Erase(HouseCharterKey(1));
        BOOST_CHECK_EQUAL(run(u3, gold), "bad-note-demand-choice-token");
    }
    // USD: no USD rate, a rate posted in the demand's own block (in effect from the next), a rate in effect.
    const DemandTokenChoice usd = GuChoice(ISSUED_KIND_USD_CENTS, {GU_USD});
    BOOST_CHECK_EQUAL(run(units, usd), "bad-note-demand-choice-no-usd-rate");
    {
        CUnitsView u4(nullptr);
        GuUnits(u4, H, GU_ADDED + 31 * GU_DAY);
        GuUsdRate(u4, H, 7500);
        BOOST_CHECK_EQUAL(run(u4, usd), "bad-note-demand-choice-no-usd-rate");
    }
    GuUsdRate(units, H - 1, 7500);
    BOOST_CHECK_EQUAL(run(units, usd), "");
    BOOST_CHECK_EQUAL(run(units, usd, NOTE_DEMAND_MODE_PREAUTH_QUEUE_CHOICE), "bad-note-demand-queue-not-deferred");
    // Read as of the block's start (draft 4 J): an entry added in the block so far doesn't count, and the age is the
    // block start's clock.
    {
        CUnitsView start(nullptr), sofar(nullptr);
        GuUnits(start, H, GU_ADDED + 31 * GU_DAY);
        start.Erase(HouseCharterKey(1));
        GuUnits(sofar, H, GU_ADDED + 31 * GU_DAY);
        ReadViewScope scope(&sofar, &start);
        BOOST_CHECK_EQUAL(CtxReject(MakeChoiceDemandTx(1, U, key, payout, gold, NOTE_DEMAND_MODE_PREAUTH_CHOICE,
                                                       uint256S("de3a"), H), H, U, house, fnNoCoin),
                          "bad-note-demand-choice-token");
    }
}

// The discharge restates the choice its demand signed: dropping it or relabelling the kind or the set fails the
// holder's pre-auth; the form's shape.
BOOST_AUTO_TEST_CASE(gu_choice_discharge_restates_the_signed_choice)
{
    const uint32_t D = 4990;
    const int H = 5000;
    const uint64_t U = 20000;
    CKey key; key.MakeNewKey(true);
    const CPubKey pub = key.GetPubKey();
    const std::vector<unsigned char> payout = ParseHex("76a914aabbccddeeff0011223344556677889900aabbcc88ac");
    const CHouse house = MakeOpenHouse(1, H, 2 * U);
    GuSwitch sw(0);
    CUnitsView units(nullptr);
    GuUnits(units, H, GU_ADDED + 31 * GU_DAY);
    ReadViewScope scope(&units);
    const DemandTokenChoice gold = GuChoice(ISSUED_KIND_GOLD_MG, {GU_GOLD});
    const DemandTokenChoice gold2 = GuChoice(ISSUED_KIND_GOLD_MG, {GU_GOLD, GU_GOLD2});
    const DemandTokenChoice usd = GuChoice(ISSUED_KIND_USD_CENTS, {GU_GOLD});
    const uint256 id = ChoiceDemandId(U, payout, gold);
    const auto fnCoin = ServeCoin(1, U, NoteDemandTag(D, true), TestCustody(std::vector<unsigned char>(pub.begin(), pub.end()), id));
    const auto run = [&](const CMutableTransaction& mtx) { return CtxReject(mtx, H, U, house, fnCoin); };
    BOOST_CHECK_EQUAL(run(MakeChoiceDischargeTx(1, U, key, payout, (CAmount)U, id, gold, gold)), "");
    // Form 1 (no choice restated), another set, another kind: the holder signed none of these.
    BOOST_CHECK_EQUAL(run(MakeChoiceDischargeTx(1, U, key, payout, (CAmount)U, id, gold, gold, NOTE_DISCHARGE_PREAUTH)),
                      "bad-note-redeem-discharge-sig-invalid");
    BOOST_CHECK_EQUAL(run(MakeChoiceDischargeTx(1, U, key, payout, (CAmount)U, id, gold, gold2)),
                      "bad-note-redeem-discharge-sig-invalid");
    BOOST_CHECK_EQUAL(run(MakeChoiceDischargeTx(1, U, key, payout, (CAmount)U, id, gold, usd)),
                      "bad-note-redeem-discharge-sig-invalid");
    // A demand without a choice still discharges by form 1, and by form 2 only beside an entry that has one (shape).
    {
        const uint256 idOld = ChoiceDemandId(U, payout, DemandTokenChoice());
        const auto fnOld = ServeCoin(1, U, NoteDemandTag(D, true), TestCustody(std::vector<unsigned char>(pub.begin(), pub.end()), idOld));
        BOOST_CHECK_EQUAL(CtxReject(MakeChoiceDischargeTx(1, U, key, payout, (CAmount)U, idOld, DemandTokenChoice(),
                                                          DemandTokenChoice(), NOTE_DISCHARGE_PREAUTH), H, U, house, fnOld), "");
    }
    // Shape of form 2: one choice per entry, each none or well formed, at least one set; flag 3 is no form.
    const CMutableTransaction good = MakeChoiceDischargeTx(1, U, key, payout, (CAmount)U, id, gold, gold);
    BOOST_CHECK_EQUAL(GuShape(good), "");
    NoteRedeem r;
    { CDataStream ss(good.vchNotePayload, SER_NETWORK, PROTOCOL_VERSION); ss >> r; }
    {
        NoteRedeem x = r; x.vDischargeChoice.clear();
        BOOST_CHECK_EQUAL(GuShape(C1WithM(good, x)), "bad-note-redeem-discharge-choice");
        x = r; x.vDischargeChoice.push_back(gold);
        BOOST_CHECK_EQUAL(GuShape(C1WithM(good, x)), "bad-note-redeem-discharge-choice");
        x = r; x.vDischargeChoice[0] = DemandTokenChoice();
        BOOST_CHECK_EQUAL(GuShape(C1WithM(good, x)), "bad-note-redeem-discharge-choice");   // none set
        x = r; x.vDischargeChoice[0].nKind = 0;
        BOOST_CHECK_EQUAL(GuShape(C1WithM(good, x)), "bad-note-redeem-discharge-choice");   // ids with no kind
        x = r; x.vDischargeChoice[0].nKind = ISSUED_KIND_GENERAL;
        BOOST_CHECK_EQUAL(GuShape(C1WithM(good, x)), "bad-note-redeem-discharge-choice");
        x = r; x.fPreAuthDischarge = 3;
        BOOST_CHECK_EQUAL(GuShape(C1WithM(good, x)), "bad-note-redeem-discharge-flag");
    }
}

// A USD-choice demand records the house's USD bid at its block (once per house and height); a gold one doesn't.
BOOST_AUTO_TEST_CASE(gu_usd_choice_demand_records_the_usd_bid)
{
    const int H = 5000;
    CKey key; key.MakeNewKey(true);
    const std::vector<unsigned char> payout = ParseHex("76a914aabbccddeeff0011223344556677889900aabbcc88ac");
    GuSwitch sw(0);
    CUnitsView units(nullptr);
    GuUnits(units, H, GU_ADDED + 31 * GU_DAY);
    GuUsdRate(units, H - 1, 7500);
    CCoinsView viewDummy;
    CCoinsViewCache view(&viewDummy);
    CValidationState state;
    BOOST_CHECK(ConnectIssuedTx(CTransaction(MakeChoiceDemandTx(1, 20000, key, payout, GuChoice(ISSUED_KIND_GOLD_MG, {GU_GOLD}))),
                                view, units, H, state, OpPath::BLOCK));
    BOOST_CHECK(!units.Have(DemandUsdBidKey(1, H)));
    BOOST_CHECK(ConnectIssuedTx(CTransaction(MakeChoiceDemandTx(1, 20000, key, payout, GuChoice(ISSUED_KIND_USD_CENTS, {GU_USD}))),
                                view, units, H, state, OpPath::BLOCK));
    uint64_t n = 0;
    BOOST_CHECK(units.Get(DemandUsdBidKey(1, H), n));
    BOOST_CHECK_EQUAL(n, 7500U);
    {
        ReadViewScope scope(&units);
        BOOST_CHECK_EQUAL(DemandUsdBidForChecks(ReadView::SoFar, 1, H), 7500U);
        BOOST_CHECK_EQUAL(DemandUsdBidForChecks(ReadView::SoFar, 1, H + 1), 0U);
    }
    // Recorded once: a later rate doesn't overwrite it.
    GuUsdRate(units, H, 8000);
    BOOST_CHECK(ConnectIssuedTx(CTransaction(MakeChoiceDemandTx(1, 20000, key, payout, GuChoice(ISSUED_KIND_USD_CENTS, {GU_USD}))),
                                view, units, H, state, OpPath::BLOCK));
    BOOST_CHECK(units.Get(DemandUsdBidKey(1, H), n));
    BOOST_CHECK_EQUAL(n, 7500U);
}

// ===========================================================================
// GU-1 draft 4 A, B, G and H: a form-2 discharge may deliver the tokens its holders named, in an issued annex on each
// entry's payout output; they count at their grams (gold: units; USD: at the USD bid recorded at the demand) beside the
// output's sECX, only within 6 clock blocks of the demand, unfrozen, never the house's own.
// ===========================================================================
namespace {
const COutPoint GU_TOKEN_IN(uint256S("70c0"), 0);

// The payer's token coin, and the discharge spending it with an annex delivering nUnits of token at vout[nOut].
Coin GuTokenCoin(const uint256& token, uint64_t nUnits, uint64_t nFrozen = 0)
{
    Coin c(CTxOut(ISSUED_COIN_VALUE, CScript() << OP_TRUE), 100, false, false, false, uint256());
    c.SetIssued(token, nUnits, nFrozen);
    return c;
}
CMutableTransaction GuDeliver(CMutableTransaction mtx, const uint256& token, uint64_t nUnits, uint32_t nOut = 0)
{
    mtx.vin.push_back(CTxIn(GU_TOKEN_IN));
    CIssuedOut o;
    o.nOut = nOut;
    o.tokenID = token;
    o.nUnits = nUnits;
    mtx.vIssuedOut.push_back(o);
    return mtx;
}

// One choice demand on house 1 made at D, discharged at H: its custody coin at "d15c":0, a token coin at GU_TOKEN_IN.
struct GuDischargeScene {
    static const int H = 5000;
    static const uint64_t U = 20000;
    CKey key;
    std::vector<unsigned char> vchKey;
    const std::vector<unsigned char> payout = ParseHex("76a914aabbccddeeff0011223344556677889900aabbcc88ac");
    CHouse house = MakeOpenHouse(1, H, 2 * U);
    GuDischargeScene() { key.MakeNewKey(true); const CPubKey pub = key.GetPubKey(); vchKey.assign(pub.begin(), pub.end()); }
    // A discharge of the demand made with `choice` paying amount sats at vout[0], delivering nUnits of token (0: none).
    CMutableTransaction Tx(const DemandTokenChoice& choice, CAmount amount, const uint256& token = uint256(),
                           uint64_t nUnits = 0, uint8_t fForm = NOTE_DISCHARGE_CHOICE) const
    {
        const CMutableTransaction m = MakeChoiceDischargeTx(1, U, key, payout, amount, ChoiceDemandId(U, payout, choice),
                                                            choice, choice, fForm);
        return nUnits ? GuDeliver(m, token, nUnits) : m;
    }
    std::string Run(const CMutableTransaction& mtx, uint32_t D, const DemandTokenChoice& choice, const Coin& tokenCoin,
                    int nHeight = H, CHouse* pOut = nullptr) const
    {
        const Coin custody = [&] {
            Coin c(CTxOut(NOTE_DUST_VALUE, TestCustody(vchKey, ChoiceDemandId(U, payout, choice))), 100, false, false,
                   false, uint256());
            c.SetNote(1, U, NoteDemandTag(D, NOTE_DEMAND_MODE_PREAUTH));
            return c;
        }();
        const auto fnCoin = [&](const COutPoint& o, Coin& c) {
            if (o == GU_TOKEN_IN) { c = tokenCoin; return true; }
            c = custody;
            return true;
        };
        return CtxReject(mtx, nHeight, U, house, fnCoin, pOut);
    }
};
} // namespace

// The annex is allowed on the form-2 discharge only (a note REDEEM of another form, any other note op: refused), with
// nothing frozen; its token inputs pass the coloured-input guard and the flow rule there only.
BOOST_AUTO_TEST_CASE(gu_token_discharge_annex_and_inputs)
{
    const GuDischargeScene sc;
    const DemandTokenChoice gold = GuChoice(ISSUED_KIND_GOLD_MG, {GU_GOLD});
    const auto shape = [](const CMutableTransaction& m) {
        std::string str;
        return CheckIssuedShape(CTransaction(m), str) ? std::string("OK") : str;
    };
    const CMutableTransaction t2 = sc.Tx(gold, 0, GU_GOLD, sc.U);
    BOOST_CHECK_EQUAL(shape(t2), "OK");
    BOOST_CHECK_EQUAL(shape(sc.Tx(gold, 0, GU_GOLD, sc.U, NOTE_DISCHARGE_PREAUTH)), "bad-issued-annex-op");
    {
        CMutableTransaction m = t2;
        m.vIssuedOut[0].nFrozen = 1;
        BOOST_CHECK_EQUAL(shape(m), "bad-issued-annex-frozen");
        m.nVersion = TRANSACTION_TOKEN_VERSION;   // a v18 annex may still carry frozen units (a FREEZE moves them)
        m.nIssuedOp = ISSUED_OP_TRANSFER;
        BOOST_CHECK(shape(m) != "bad-issued-annex-frozen");
    }
    {
        CMutableTransaction m = GuDeliver(MakeChoiceDemandTx(1, sc.U, sc.key, sc.payout, gold), GU_GOLD, 5);
        BOOST_CHECK_EQUAL(shape(m), "bad-issued-annex-op");   // a DEMAND
    }
    // The flow: units in, units out, per token; a token coin only into a form-2 discharge.
    const Coin tok = GuTokenCoin(GU_GOLD, sc.U);
    const Coin plain(CTxOut(10 * COIN, CScript() << OP_TRUE), 60, false, false, false, uint256());
    const auto flow = [&](const CMutableTransaction& m, const Coin& coinTok) {
        std::vector<const Coin*> vSpent;
        for (const CTxIn& in : m.vin)
            vSpent.push_back(in.prevout == GU_TOKEN_IN ? &coinTok : &plain);
        std::string str;
        return CheckIssuedFlow(CTransaction(m), vSpent, str) ? std::string("OK") : str;
    };
    BOOST_CHECK_EQUAL(flow(t2, tok), "OK");
    BOOST_CHECK_EQUAL(flow(t2, GuTokenCoin(GU_GOLD, sc.U + 1)), "bad-issued-flow");
    {
        CMutableTransaction m = sc.Tx(gold, 0, GU_GOLD, sc.U, NOTE_DISCHARGE_PREAUTH);
        m.vIssuedOut.clear();
        BOOST_CHECK_EQUAL(flow(m, tok), "bad-issued-input-op");
    }
    // tx_verify: the token coin passes the note coloured-input guard in a form-2 discharge only.
    const auto inputs = [&](const CMutableTransaction& mIn) {
        CMutableTransaction m = mIn;
        m.vin.push_back(CTxIn(COutPoint(uint256S("fee0"), 0)));
        CCoinsView base;
        CCoinsViewCache cache(&base);
        Coin custody(CTxOut(NOTE_DUST_VALUE, TestCustody(sc.vchKey, ChoiceDemandId(sc.U, sc.payout, gold))), 100, false,
                     false, false, uint256());
        custody.SetNote(1, sc.U, NoteDemandTag(4990, NOTE_DEMAND_MODE_PREAUTH));
        cache.AddCoin(COutPoint(uint256S("d15c"), 0), std::move(custody), false);
        cache.AddCoin(GU_TOKEN_IN, Coin(tok), false);
        cache.AddCoin(COutPoint(uint256S("fee0"), 0), Coin(plain), false);
        CValidationState state;
        CAmount fee = 0;
        return Consensus::CheckTxInputs(CTransaction(m), state, cache, sc.H, fee) ? std::string("OK") : state.GetRejectReason();
    };
    BOOST_CHECK_EQUAL(inputs(t2), "OK");
    {
        CMutableTransaction m = sc.Tx(gold, 0, GU_GOLD, sc.U, NOTE_DISCHARGE_PREAUTH);
        m.vIssuedOut.clear();
        BOOST_CHECK_EQUAL(inputs(m), "bad-note-colored-input");
    }
    // Frozen units can't ride it: a frozen coin's units would have to leave frozen, and its annex carries none.
    {
        CCoinsView base;
        CCoinsViewCache view(&base);
        view.AddCoin(GU_TOKEN_IN, GuTokenCoin(GU_GOLD, sc.U, 5), false);
        CUnitsView units(nullptr);
        CValidationState state;
        BOOST_CHECK(!ConnectIssuedTx(CTransaction(t2), view, units, sc.H, state, OpPath::BLOCK));
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-issued-frozen-flow");
    }
}

// What the tokens count for, and when they may come: a gold token at its units, a USD token at the USD bid recorded at
// the demand; the sECX on the same output makes up the rest; within 6 clock blocks of the demand only.
BOOST_AUTO_TEST_CASE(gu_token_discharge_value_and_window)
{
    const GuDischargeScene sc;
    const int H = sc.H;
    const uint64_t U = sc.U;
    GuSwitch sw(0);
    CUnitsView units(nullptr);
    GuUnits(units, H, GU_ADDED + 31 * GU_DAY);
    ReadViewScope scope(&units);
    const DemandTokenChoice gold = GuChoice(ISSUED_KIND_GOLD_MG, {GU_GOLD});
    const DemandTokenChoice usd = GuChoice(ISSUED_KIND_USD_CENTS, {GU_USD});
    const uint32_t D = H - 3;
    const Coin tok = GuTokenCoin(GU_GOLD, U);
    // At an Open house within the window the floor is U (no interest yet, no spread); 1 sat = 1 mg here.
    BOOST_CHECK_EQUAL(sc.Run(sc.Tx(gold, 0, GU_GOLD, U), D, gold, tok), "");
    BOOST_CHECK_EQUAL(sc.Run(sc.Tx(gold, 0, GU_GOLD, U - 1), D, gold, tok), "bad-note-redeem-interest-short");
    // Mixed: the tokens and the output's sECX add up.
    BOOST_CHECK_EQUAL(sc.Run(sc.Tx(gold, 1000, GU_GOLD, U - 1000), D, gold, tok), "");
    BOOST_CHECK_EQUAL(sc.Run(sc.Tx(gold, 999, GU_GOLD, U - 1000), D, gold, tok), "bad-note-redeem-interest-short");
    // No tokens: sECX alone, as before.
    BOOST_CHECK_EQUAL(sc.Run(sc.Tx(gold, (CAmount)U), D, gold, tok), "");
    BOOST_CHECK_EQUAL(sc.Run(sc.Tx(gold, (CAmount)U - 1), D, gold, tok), "bad-note-redeem-interest-short");
    // USD: floor(cents x 1000 / the bid recorded at the demand), 7,500 cents a gram here: 150,000 cents = 20 g.
    const Coin tokUsd = GuTokenCoin(GU_USD, 150000);
    BOOST_CHECK_EQUAL(sc.Run(sc.Tx(usd, 0, GU_USD, 150000), D, usd, tokUsd), "bad-note-redeem-interest-short");   // none recorded
    units.Put(DemandUsdBidKey(1, D), (uint64_t)7500);
    BOOST_CHECK_EQUAL(sc.Run(sc.Tx(usd, 0, GU_USD, 150000), D, usd, tokUsd), "");
    BOOST_CHECK_EQUAL(sc.Run(sc.Tx(usd, 0, GU_USD, 149999), D, usd, tokUsd), "bad-note-redeem-interest-short");   // 19,999 mg
    BOOST_CHECK_EQUAL(sc.Run(sc.Tx(usd, 1, GU_USD, 149999), D, usd, tokUsd), "");
    // The window: 6 clock blocks after the demand, tokens; 7, sECX only (the clock is the height in unit tests).
    BOOST_CHECK_EQUAL(sc.Run(sc.Tx(gold, 0, GU_GOLD, U), H - 6, gold, tok), "");
    BOOST_CHECK_EQUAL(sc.Run(sc.Tx(gold, 0, GU_GOLD, U), H - 7, gold, tok), "bad-note-redeem-discharge-token-late");
    BOOST_CHECK_EQUAL(sc.Run(sc.Tx(gold, (CAmount)U), H - 7, gold, tok), "");
    // Before the switch the form itself is refused.
    {
        GuSwitch before(H + 1);
        BOOST_CHECK_EQUAL(sc.Run(sc.Tx(gold, 0, GU_GOLD, U), D, gold, tok), "bad-note-redeem-discharge-choice-not-yet");
    }
}

// The token delivered: one the holder named, of the kind it named, not the house's own, unfrozen at the parent block.
BOOST_AUTO_TEST_CASE(gu_token_discharge_delivers_the_named_token_unfrozen)
{
    const GuDischargeScene sc;
    const int H = sc.H;
    const uint64_t U = sc.U;
    GuSwitch sw(0);
    CUnitsView units(nullptr);
    GuUnits(units, H, GU_ADDED + 31 * GU_DAY);
    ReadViewScope scope(&units);
    const DemandTokenChoice gold = GuChoice(ISSUED_KIND_GOLD_MG, {GU_GOLD});
    const uint32_t D = H - 3;
    BOOST_CHECK_EQUAL(sc.Run(sc.Tx(gold, 0, GU_GOLD2, U), D, gold, GuTokenCoin(GU_GOLD2, U)),
                      "bad-note-redeem-discharge-token-not-chosen");
    BOOST_CHECK_EQUAL(sc.Run(sc.Tx(gold, 0, GU_USD, U), D, gold, GuTokenCoin(GU_USD, U)),
                      "bad-note-redeem-discharge-token-not-chosen");
    // A choice its holder signed that names a token of another kind (refused at DEMAND; the discharge checks it too).
    const DemandTokenChoice mislabelled = GuChoice(ISSUED_KIND_GOLD_MG, {GU_USD});
    BOOST_CHECK_EQUAL(sc.Run(sc.Tx(mislabelled, 0, GU_USD, U), D, mislabelled, GuTokenCoin(GU_USD, U)),
                      "bad-note-redeem-discharge-token-not-chosen");
    // The house's own token (no token has an issuer house today: CREATE refuses one; set here by hand).
    {
        CUnitsView own(nullptr);
        GuUnits(own, H, GU_ADDED + 31 * GU_DAY);
        CIssuedToken t;
        BOOST_REQUIRE(own.Get(IssuedTokenKey(GU_GOLD), t));
        t.nIssuerHouseID = 1;
        own.Put(IssuedTokenKey(GU_GOLD), t);
        ReadViewScope s2(&own);
        BOOST_CHECK_EQUAL(sc.Run(sc.Tx(gold, 0, GU_GOLD, U), D, gold, GuTokenCoin(GU_GOLD, U)),
                          "bad-note-redeem-discharge-token-own");
        t.nIssuerHouseID = 2;
        own.Put(IssuedTokenKey(GU_GOLD), t);
        BOOST_CHECK_EQUAL(sc.Run(sc.Tx(gold, 0, GU_GOLD, U), D, gold, GuTokenCoin(GU_GOLD, U)), "");
    }
    // Frozen: as the coin was made, or by a FREEZE record at the block's start (which wins either way).
    BOOST_CHECK_EQUAL(sc.Run(sc.Tx(gold, 0, GU_GOLD, U), D, gold, GuTokenCoin(GU_GOLD, U, 1)),
                      "bad-note-redeem-discharge-token-frozen");
    {
        CUnitsView start(nullptr);
        GuUnits(start, H, GU_ADDED + 31 * GU_DAY);
        start.Put(IssuedFrozenKey(GU_TOKEN_IN.hash, GU_TOKEN_IN.n), (uint64_t)1);
        ReadViewScope s2(&units, &start);
        BOOST_CHECK_EQUAL(sc.Run(sc.Tx(gold, 0, GU_GOLD, U), D, gold, GuTokenCoin(GU_GOLD, U)),
                          "bad-note-redeem-discharge-token-frozen");
        start.Put(IssuedFrozenKey(GU_TOKEN_IN.hash, GU_TOKEN_IN.n), (uint64_t)0);   // unfrozen since it was made
        BOOST_CHECK_EQUAL(sc.Run(sc.Tx(gold, 0, GU_GOLD, U), D, gold, GuTokenCoin(GU_GOLD, U, 1)), "");
    }
}

// GU1-P5-t (READ-VIEW): a FREEZE or UNFREEZE of the coin a discharge delivers, or the CREATE of the token it delivers,
// in one block with the discharge, both orders. The discharge reads the frozen record and the token record as of the
// block's start (IssuedFrozenForChecks, IssuedTokenForChecks at BlockStart), so the other op's place in the block
// doesn't change its verdict: each order is the block so far with the other op's write or without it, against the same
// block start. (In a block, CheckBlockCreditSlots also refuses a FREEZE or UNFREEZE with a spend of its target in
// either order, bad-blk-freeze-spend, before any transaction's check.)
BOOST_AUTO_TEST_CASE(gu1_p5_t_freeze_and_discharge_in_both_orders)
{
    const GuDischargeScene sc;
    const int H = sc.H;
    const uint64_t U = sc.U;
    const uint32_t D = H - 3;
    GuSwitch sw(0);
    const DemandTokenChoice gold = GuChoice(ISSUED_KIND_GOLD_MG, {GU_GOLD});
    const UnitsKey keyFrozen = IssuedFrozenKey(GU_TOKEN_IN.hash, GU_TOKEN_IN.n);
    const auto run = [&](const CUnitsView& start, const CUnitsView& sofar) {
        ReadViewScope scope(&sofar, &start);
        return sc.Run(sc.Tx(gold, 0, GU_GOLD, U), D, gold, GuTokenCoin(GU_GOLD, U));
    };
    // The block's start; the block so far with the other op before the discharge; the same with it after.
    struct Orders {
        CUnitsView start{nullptr}, otherFirst{nullptr}, dischargeFirst{nullptr};
        explicit Orders(int nHeight)
        {
            for (CUnitsView* u : {&start, &otherFirst, &dischargeFirst})
                GuUnits(*u, nHeight, GU_ADDED + 31 * GU_DAY);
        }
    };
    {   // FREEZE of the delivered coin: not frozen at the block's start, so good in both orders.
        Orders o(H);
        o.otherFirst.Put(keyFrozen, (uint64_t)1);
        BOOST_CHECK_EQUAL(run(o.start, o.otherFirst), "");
        BOOST_CHECK_EQUAL(run(o.start, o.dischargeFirst), "");
    }
    {   // UNFREEZE of a coin frozen at the block's start: refused in both orders.
        Orders o(H);
        o.start.Put(keyFrozen, (uint64_t)1);
        o.dischargeFirst.Put(keyFrozen, (uint64_t)1);
        o.otherFirst.Put(keyFrozen, (uint64_t)0);
        BOOST_CHECK_EQUAL(run(o.start, o.otherFirst), "bad-note-redeem-discharge-token-frozen");
        BOOST_CHECK_EQUAL(run(o.start, o.dischargeFirst), "bad-note-redeem-discharge-token-frozen");
    }
    {   // CREATE of the delivered token: no token at the block's start, so not the one chosen, in both orders.
        Orders o(H);
        o.start.Erase(IssuedTokenKey(GU_GOLD));
        o.dischargeFirst.Erase(IssuedTokenKey(GU_GOLD));
        BOOST_CHECK_EQUAL(run(o.start, o.otherFirst), "bad-note-redeem-discharge-token-not-chosen");
        BOOST_CHECK_EQUAL(run(o.start, o.dischargeFirst), "bad-note-redeem-discharge-token-not-chosen");
    }
}

// Draft 4 B: the public count per kind rises with each choice demand discharged short of its payable amount in the
// named tokens (sECX after the hour, or tokens worth less); tokens in full leave it; a demand without a choice never
// moves it. A disconnect restores it with the house record (sidedb_undo_tests gu_choice_counts_undone_on_disconnect).
BOOST_AUTO_TEST_CASE(gu_token_discharge_counts_paid_short)
{
    const GuDischargeScene sc;
    const int H = sc.H;
    const uint64_t U = sc.U;
    GuSwitch sw(0);
    CUnitsView units(nullptr);
    GuUnits(units, H, GU_ADDED + 31 * GU_DAY);
    ReadViewScope scope(&units);
    const DemandTokenChoice gold = GuChoice(ISSUED_KIND_GOLD_MG, {GU_GOLD});
    const DemandTokenChoice usd = GuChoice(ISSUED_KIND_USD_CENTS, {GU_USD});
    const uint32_t D = H - 3;
    const Coin tok = GuTokenCoin(GU_GOLD, U);
    const auto counts = [&](const CMutableTransaction& m, uint32_t nD, const DemandTokenChoice& c, const Coin& coinTok) {
        CHouse out;
        BOOST_REQUIRE_EQUAL(sc.Run(m, nD, c, coinTok, H, &out), "");
        return std::make_pair(out.nGoldChoicePaidShort, out.nUsdChoicePaidShort);
    };
    const std::pair<uint32_t, uint32_t> none(0, 0), oneGold(1, 0), oneUsd(0, 1);
    BOOST_CHECK(counts(sc.Tx(gold, 0, GU_GOLD, U), D, gold, tok) == none);                 // the tokens in full
    BOOST_CHECK(counts(sc.Tx(gold, 0, GU_GOLD, U + 5), D, gold, tok) == none);             // more than owed
    BOOST_CHECK(counts(sc.Tx(gold, 1, GU_GOLD, U - 1), D, gold, tok) == oneGold);          // a mg short, made up in sECX
    BOOST_CHECK(counts(sc.Tx(gold, (CAmount)U), D, gold, tok) == oneGold);                 // sECX in the hour
    BOOST_CHECK(counts(sc.Tx(gold, (CAmount)U), H - 7, gold, tok) == oneGold);             // sECX after it
    BOOST_CHECK(counts(sc.Tx(usd, (CAmount)U), D, usd, tok) == oneUsd);
    units.Put(DemandUsdBidKey(1, D), (uint64_t)7500);
    BOOST_CHECK(counts(sc.Tx(usd, 0, GU_USD, 150000), D, usd, GuTokenCoin(GU_USD, 150000)) == none);
    BOOST_CHECK(counts(sc.Tx(usd, 1, GU_USD, 149999), D, usd, GuTokenCoin(GU_USD, 150000)) == oneUsd);
    // A demand without a choice, discharged in sECX: no count.
    {
        const uint256 idOld = ChoiceDemandId(U, sc.payout, DemandTokenChoice());
        Coin c(CTxOut(NOTE_DUST_VALUE, TestCustody(sc.vchKey, idOld)), 100, false, false, false, uint256());
        c.SetNote(1, U, NoteDemandTag(D, NOTE_DEMAND_MODE_PREAUTH));
        const auto fnOld = [&](const COutPoint&, Coin& out) { out = c; return true; };
        CHouse out;
        BOOST_CHECK_EQUAL(CtxReject(MakeChoiceDischargeTx(1, U, sc.key, sc.payout, (CAmount)U, idOld, DemandTokenChoice(),
                                                          DemandTokenChoice(), NOTE_DISCHARGE_PREAUTH), H, U, sc.house,
                                    fnOld, &out), "");
        BOOST_CHECK(std::make_pair(out.nGoldChoicePaidShort, out.nUsdChoicePaidShort) == none);
    }
}

// ===========================================================================
// D-2026-12-23-9 (the expiry half): from the gold and USD switch every note DEMAND carries S, the height whose bid its
// holder saw, and confirms only at S <= h <= S + 11. Only its own confirmation: nothing later is refused for its age.
// ===========================================================================
namespace {
// A fully-signed DEMAND in any mode carrying S = nBidHeight (0: none); nPrior > 0 makes it an upgrade (mode 2).
CMutableTransaction MakeWindowDemandTx(uint64_t nUnits, const CKey& key, const std::vector<unsigned char>& vchPayout,
                                       uint8_t nMode, const DemandTokenChoice& choice, uint32_t nBidHeight,
                                       uint32_t nPrior = 0)
{
    const CPubKey pub = key.GetPubKey();
    NoteDemand d;
    d.nHouseID = 1;
    d.vUnits.push_back(nUnits);
    d.vchHolderPubKey.assign(pub.begin(), pub.end());
    d.fPreAuth = nMode;
    d.nPriorDemandHeight = nPrior;
    d.choice = choice;
    d.nBidHeight = nBidHeight;
    const bool fPreAuth = nMode != NOTE_DEMAND_MODE_PLAIN;
    if (fPreAuth)
        d.vchPayoutScript = vchPayout;
    CMutableTransaction mtx;
    mtx.nVersion = TRANSACTION_NOTE_VERSION;
    mtx.nNoteOp = NOTE_OP_DEMAND;
    mtx.vin.push_back(CTxIn(COutPoint(uint256S("de3a"), 0)));
    const uint256 id = NoteDemandId(CTransaction(mtx), d.vUnits, d.vchPayoutScript, choice, nBidHeight);
    mtx.vout.push_back(CTxOut(NOTE_DUST_VALUE, fPreAuth ? TestCustody(d.vchHolderPubKey, id) : NoteScriptForPubKey(d.vchHolderPubKey)));
    if (fPreAuth)
        BOOST_REQUIRE(key.Sign(NotePreAuthSigHash(1, d.vUnits, d.vchPayoutScript, id, choice), d.vchPreAuthSig));
    { CDataStream s0(SER_NETWORK, PROTOCOL_VERSION); s0 << d; mtx.vchNotePayload.assign(s0.begin(), s0.end()); }
    BOOST_REQUIRE(key.Sign(NoteDemandSigHash(CTransaction(mtx)), d.vchHolderSig));
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION); ss << d;
    mtx.vchNotePayload.assign(ss.begin(), ss.end());
    return mtx;
}

// The verdict and its DoS score, in a block or on the mempool path.
std::pair<std::string, int> CtxVerdict(const CMutableTransaction& mtx, int nHeight, uint64_t nUnitsIn, const CHouse& house,
                                       bool fMempool)
{
    auto fnGetHouse = [&](uint32_t id, CHouse& out) { if (id == house.nHouseID) { out = house; return true; } return false; };
    CValidationState state; CHouse houseOut; bool fChanged = false;
    const bool fOK = CheckNoteOperation(CTransaction(mtx), state, nHeight, nUnitsIn, fnGetHouse, fnNoCoin, fnNoCoin,
                                        fnNoBlock, houseOut, fChanged, fMempool ? OpPath::ATMP : OpPath::BLOCK);
    int nDoS = 0;
    state.IsInvalid(nDoS);
    return {fOK ? "" : state.GetRejectReason(), nDoS};
}

const std::vector<unsigned char> GUW_PAYOUT = ParseHex("76a914aabbccddeeff0011223344556677889900aabbcc88ac");
} // namespace

// Security's condition 1: h = S - 1 refused, h = S and h = S + 11 accepted, h = S + 12 refused, with and without a
// choice, in every mode; no S from the switch, S before it; DoS 100 in a block, 0 on the mempool path.
BOOST_AUTO_TEST_CASE(gu_note_demand_window_both_ends)
{
    const uint32_t S = 5000;
    const uint64_t U = 20000;
    CKey key; key.MakeNewKey(true);
    GuSwitch sw(0);
    const DemandTokenChoice gold = GuChoice(ISSUED_KIND_GOLD_MG, {GU_GOLD});
    const DemandTokenChoice usd = GuChoice(ISSUED_KIND_USD_CENTS, {GU_USD});
    const auto at = [&](const CMutableTransaction& mtx, int h, bool fDeferred = false) {
        CHouse house = MakeOpenHouse(1, h, 2 * U);
        if (fDeferred)
            house.nDeferInvokedHeight = (uint32_t)h - 10;
        CUnitsView units(nullptr);
        GuUnits(units, h, GU_ADDED + 31 * GU_DAY);
        GuUsdRate(units, S - 100, 7500);
        ReadViewScope scope(&units);
        return CtxReject(mtx, h, U, house, fnNoCoin);
    };
    struct Case { uint8_t nMode; DemandTokenChoice choice; bool fDeferred; };
    const std::vector<Case> vCase = {
        {NOTE_DEMAND_MODE_PREAUTH, DemandTokenChoice(), false},
        {NOTE_DEMAND_MODE_PREAUTH_CHOICE, gold, false},
        {NOTE_DEMAND_MODE_PREAUTH_CHOICE, usd, false},
        {NOTE_DEMAND_MODE_PLAIN, DemandTokenChoice(), true},
        {NOTE_DEMAND_MODE_PREAUTH_QUEUE, DemandTokenChoice(), true},
        {NOTE_DEMAND_MODE_PREAUTH_QUEUE_CHOICE, gold, true},
    };
    for (const Case& c : vCase) {
        const CMutableTransaction mtx = MakeWindowDemandTx(U, key, GUW_PAYOUT, c.nMode, c.choice, S);
        const std::string strCase = strprintf("mode %d", (int)c.nMode);
        BOOST_CHECK_MESSAGE(at(mtx, S - 1, c.fDeferred) == "bad-note-demand-bid-height", strCase);
        BOOST_CHECK_MESSAGE(at(mtx, S, c.fDeferred) == "", strCase + ": " + at(mtx, S, c.fDeferred));
        BOOST_CHECK_MESSAGE(at(mtx, S + 11, c.fDeferred) == "", strCase + ": " + at(mtx, S + 11, c.fDeferred));
        BOOST_CHECK_MESSAGE(at(mtx, S + 12, c.fDeferred) == "bad-note-demand-expired", strCase);
        // No S from the switch
        BOOST_CHECK_MESSAGE(at(MakeWindowDemandTx(U, key, GUW_PAYOUT, c.nMode, c.choice, 0), S, c.fDeferred) ==
                            "bad-note-demand-no-bid-height", strCase);
    }
    BOOST_CHECK_EQUAL(DEMAND_PRICE_WINDOW_BLOCKS, 12U);
    // DoS: 100 in a block, 0 on the mempool path, for each refusal of the rule.
    {
        const CHouse house = MakeOpenHouse(1, S + 12, 2 * U);
        const CMutableTransaction mtx = MakeWindowDemandTx(U, key, GUW_PAYOUT, NOTE_DEMAND_MODE_PREAUTH, DemandTokenChoice(), S);
        BOOST_CHECK(CtxVerdict(mtx, S + 12, U, house, false) == std::make_pair(std::string("bad-note-demand-expired"), 100));
        BOOST_CHECK(CtxVerdict(mtx, S + 12, U, house, true) == std::make_pair(std::string("bad-note-demand-expired"), 0));
        BOOST_CHECK(CtxVerdict(mtx, S - 1, U, house, false) == std::make_pair(std::string("bad-note-demand-bid-height"), 100));
        BOOST_CHECK(CtxVerdict(mtx, S - 1, U, house, true) == std::make_pair(std::string("bad-note-demand-bid-height"), 0));
        const CMutableTransaction none = MakeWindowDemandTx(U, key, GUW_PAYOUT, NOTE_DEMAND_MODE_PREAUTH, DemandTokenChoice(), 0);
        BOOST_CHECK(CtxVerdict(none, S, U, house, false) == std::make_pair(std::string("bad-note-demand-no-bid-height"), 100));
        BOOST_CHECK(CtxVerdict(none, S, U, house, true) == std::make_pair(std::string("bad-note-demand-no-bid-height"), 0));
    }
    // Before the switch: S is refused, its absence is the old rule.
    {
        GuSwitch off(S + 1);
        const CHouse house = MakeOpenHouse(1, S, 2 * U);
        const CMutableTransaction mtx = MakeWindowDemandTx(U, key, GUW_PAYOUT, NOTE_DEMAND_MODE_PREAUTH, DemandTokenChoice(), S);
        BOOST_CHECK(CtxVerdict(mtx, S, U, house, false) == std::make_pair(std::string("bad-note-demand-bid-height-not-yet"), 100));
        BOOST_CHECK(CtxVerdict(mtx, S, U, house, true) == std::make_pair(std::string("bad-note-demand-bid-height-not-yet"), 0));
        BOOST_CHECK_EQUAL(CtxReject(MakeWindowDemandTx(U, key, GUW_PAYOUT, NOTE_DEMAND_MODE_PREAUTH, DemandTokenChoice(), 0),
                                    S, U, house, fnNoCoin), "");
    }
    // The pure rule
    BOOST_CHECK(DemandBidHeightRefusal(0, 100, false) == nullptr);
    BOOST_CHECK_EQUAL(DemandBidHeightRefusal(0, 100, true), std::string("no-bid-height"));
    BOOST_CHECK_EQUAL(DemandBidHeightRefusal(100, 100, false), std::string("bid-height-not-yet"));
    BOOST_CHECK_EQUAL(DemandBidHeightRefusal(100, 99, true), std::string("bid-height"));
    BOOST_CHECK(DemandBidHeightRefusal(100, 100, true) == nullptr);
    BOOST_CHECK(DemandBidHeightRefusal(100, 111, true) == nullptr);
    BOOST_CHECK_EQUAL(DemandBidHeightRefusal(100, 112, true), std::string("expired"));
    BOOST_CHECK(!DemandBidWindowPassed(100, 111) && DemandBidWindowPassed(100, 112) && !DemandBidWindowPassed(0, 1000000));
}

// S is in the demand id (so in the pre-auth digest, which signs the id) and in the holder's signature over the demand:
// re-dated, it fails. Without S the bytes and the id are the old ones; one encoding.
BOOST_AUTO_TEST_CASE(gu_note_demand_bid_height_binding_and_bytes)
{
    const uint32_t S = 5000;
    const uint64_t U = 20000;
    CKey key; key.MakeNewKey(true);
    CMutableTransaction m;
    m.vin.push_back(CTxIn(COutPoint(uint256S("de3a"), 0)));
    const CTransaction tx(m);
    const DemandTokenChoice gold = GuChoice(ISSUED_KIND_GOLD_MG, {GU_GOLD});
    for (const DemandTokenChoice& c : {DemandTokenChoice(), gold}) {
        BOOST_CHECK(NoteDemandId(tx, {U}, GUW_PAYOUT, c, 0) == NoteDemandId(tx, {U}, GUW_PAYOUT, c));
        BOOST_CHECK(NoteDemandId(tx, {U}, GUW_PAYOUT, c, S) != NoteDemandId(tx, {U}, GUW_PAYOUT, c));
        BOOST_CHECK(NoteDemandId(tx, {U}, GUW_PAYOUT, c, S) != NoteDemandId(tx, {U}, GUW_PAYOUT, c, S + 1));
    }
    // The bytes: none, the old ones; S, four more at the end, read back
    NoteDemand d;
    d.nHouseID = 1; d.vUnits = {U}; d.vchHolderPubKey.assign(33, 0x02); d.vchHolderSig.assign(70, 0x30);
    d.fPreAuth = NOTE_DEMAND_MODE_PREAUTH_CHOICE; d.vchPayoutScript = GUW_PAYOUT; d.vchPreAuthSig.assign(70, 0x30);
    d.choice = gold;
    CDataStream sOld(SER_NETWORK, PROTOCOL_VERSION);
    sOld << d;
    d.nBidHeight = S;
    CDataStream sNew(SER_NETWORK, PROTOCOL_VERSION);
    sNew << d;
    std::vector<unsigned char> vOld(sOld.begin(), sOld.end()), vNew(sNew.begin(), sNew.end());
    BOOST_REQUIRE_EQUAL(vNew.size(), vOld.size() + 4);
    BOOST_CHECK(std::equal(vOld.begin(), vOld.end(), vNew.begin()));
    NoteDemand back;
    BOOST_REQUIRE(DecodeNotePayload(vNew, back));
    BOOST_CHECK_EQUAL(back.nBidHeight, S);
    BOOST_CHECK(back.choice == gold);
    NoteDemand old;
    BOOST_REQUIRE(DecodeNotePayload(vOld, old));
    BOOST_CHECK_EQUAL(old.nBidHeight, 0U);
    // One encoding: a trailer of 0, or a short one, doesn't decode
    {
        std::vector<unsigned char> v0 = vOld;
        v0.insert(v0.end(), 4, 0x00);
        NoteDemand x;
        BOOST_CHECK(!DecodeNotePayload(v0, x));
        std::vector<unsigned char> v3(vNew.begin(), vNew.end() - 1);
        BOOST_CHECK(!DecodeNotePayload(v3, x));
    }
    // Re-dated by a relayer (the signatures kept): the holder's signature over the demand fails, and with it re-made the
    // id no longer matches the custody (nor the pre-auth)
    GuSwitch sw(0);
    const CHouse house = MakeOpenHouse(1, S, 2 * U);
    const CMutableTransaction good = MakeWindowDemandTx(U, key, GUW_PAYOUT, NOTE_DEMAND_MODE_PREAUTH, DemandTokenChoice(), S);
    BOOST_CHECK_EQUAL(CtxReject(good, S, U, house, fnNoCoin), "");
    NoteDemand g;
    BOOST_REQUIRE(DecodeNotePayload(good.vchNotePayload, g));
    g.nBidHeight = S - 1;
    BOOST_CHECK_EQUAL(CtxReject(C1WithM(good, g), S, U, house, fnNoCoin), "bad-note-demand-sig");
    CMutableTransaction resigned = C1WithM(good, g);
    BOOST_REQUIRE(key.Sign(NoteDemandSigHash(CTransaction(resigned)), g.vchHolderSig));
    resigned = C1WithM(resigned, g);
    BOOST_CHECK_EQUAL(CtxReject(resigned, S, U, house, fnNoCoin), "bad-note-demand-preauth-sig-invalid");
}

// Security's condition 2: the window binds only the demand's own confirmation. A discharge 500 blocks after it, a
// protest after the week, and an upgrade of a plain demand 500 blocks old are never refused for the demand's age.
BOOST_AUTO_TEST_CASE(gu_note_demand_expiry_binds_only_its_confirmation)
{
    const uint32_t S = 5000;
    const uint32_t W = Params().GetConsensus().nDemandWindow;
    const uint64_t U = 1000000;
    CKey key; key.MakeNewKey(true);
    const CPubKey pub = key.GetPubKey();
    const std::vector<unsigned char> vchKey(pub.begin(), pub.end());
    GuSwitch sw(0);
    CUnitsView units(nullptr);
    GuUnits(units, (int)S + 1, GU_ADDED + 31 * GU_DAY);
    ReadViewScope scope(&units);
    // The demand confirmed at S, carrying S: its id
    const CMutableTransaction demand = MakeWindowDemandTx(U, key, GUW_PAYOUT, NOTE_DEMAND_MODE_PREAUTH, DemandTokenChoice(), S);
    NoteDemand d;
    BOOST_REQUIRE(DecodeNotePayload(demand.vchNotePayload, d));
    const uint256 id = NoteDemandId(CTransaction(demand), d.vUnits, d.vchPayoutScript, DemandTokenChoice(), S);
    BOOST_CHECK(id != NoteDemandId(CTransaction(demand), d.vUnits, d.vchPayoutScript));
    const auto fnCustody = ServeCoin(1, U, NoteDemandTag(S, true), TestCustody(vchKey, id));
    BOOST_REQUIRE(S + 500 < S + W);   // inside the week: par
    {
        const int h = (int)S + 500;
        const CHouse house = MakeOpenHouse(1, h, 2 * U);
        BOOST_CHECK_EQUAL(CtxReject(MakeDischargeTx(1, U, key, GUW_PAYOUT, (CAmount)U, 0, house.houseID, id), h, U, house,
                                    fnCustody), "");
    }
    {
        const int h = (int)(S + W);
        const CHouse house = MakeOpenHouse(1, h, 2 * U);
        const uint32_t tagOut = NoteDemandTag(S, true) | NOTE_DEMAND_PROTESTED_BIT;
        BOOST_CHECK_EQUAL(CtxReject(MakeProtestTx(1, U, key, tagOut, house, true, id), h, U, house, fnCustody), "");
    }
    {
        // An upgrade (mode 2, the plain demand's height kept) carries its own S; its window is its own confirmation's.
        const int h = (int)S + 500;
        const CHouse house = MakeOpenHouse(1, h, 2 * U);
        BOOST_CHECK_EQUAL(CtxReject(MakeWindowDemandTx(U, key, GUW_PAYOUT, NOTE_DEMAND_MODE_PREAUTH_QUEUE, DemandTokenChoice(),
                                                       (uint32_t)h, S), h, U, house, fnNoCoin), "");
        BOOST_CHECK_EQUAL(CtxReject(MakeWindowDemandTx(U, key, GUW_PAYOUT, NOTE_DEMAND_MODE_PREAUTH_QUEUE, DemandTokenChoice(),
                                                       S, S), h, U, house, fnNoCoin), "bad-note-demand-expired");
    }
}

namespace {
/** The family rules' switch at nHeight for one scope; never again after it. */
struct FamilyRuleHeight {
    explicit FamilyRuleHeight(int nHeight) { UpdateFamilyRuleHeight(nHeight); }
    ~FamilyRuleHeight() { UpdateFamilyRuleHeight(Consensus::FAMILY_RULE_HEIGHT_NEVER); }
};

/** What a discharge entry's output carries on top of its floor at nHeight: from the family rules' switch the sats of
 *  the nCoins custody coins it burns (R6-G part 2; ServeCoin serves each at NOTE_DUST_VALUE), below it nothing. The
 *  floors these tests name are what the entry counts toward its floor. */
CAmount BurnedCustodySats(int nHeight, size_t nCoins)
{
    return Params().GetConsensus().FamilyRulesOn(nHeight) ? (CAmount)nCoins * NOTE_DUST_VALUE : 0;
}
} // namespace

// FR-1 package 1, BINDING step B4, NT3-12: from the family rules' switch a pre-auth discharge entry whose demand was
// made from the switch pays only a script DEMAND accepts. A second pre-auth its holder signs over the same id to this
// house's escrow script, the fund, or a script no stock node relays a payment to is refused. A demand from before the
// switch may predate DEMAND's checks, so its payout still discharges (BA-9).
BOOST_AUTO_TEST_CASE(nt3_12_a_discharge_pays_only_a_payout_demand_accepts)
{
    const uint32_t D = 10000;
    const uint32_t W = Params().GetConsensus().nDemandWindow;
    const uint64_t U = 1000000;
    const int H = (int)(D + W - 1);
    CKey key; key.MakeNewKey(true);
    const CPubKey pub = key.GetPubKey();
    const std::vector<unsigned char> vchKey(pub.begin(), pub.end());
    const CHouse house = MakeOpenHouse(1, H, 2 * U);
    const auto fnCoin = ServeCoin(1, U, NoteDemandTag(D, true), TestCustody(vchKey));
    const std::vector<unsigned char> vchP2PKH = ParseHex("76a914aabbccddeeff0011223344556677889900aabbcc88ac");
    const CScript scriptEscrow = HouseEscrowScript(house.houseID);
    const CScript scriptFund = MutualFundScript();
    // Each bad payout, and its verdict off the rule: the house's escrow script is refused anyway, later, by the
    // redeem's stray-escrow rule (no output but the spread's may carry it); the others discharge today.
    struct Bad { std::string strName; std::vector<unsigned char> vchScript; std::string strOff; };
    const std::vector<Bad> vBad = {
        {"the house's escrow", std::vector<unsigned char>(scriptEscrow.begin(), scriptEscrow.end()),
         "bad-note-redeem-stray-escrow"},
        {"the fund", std::vector<unsigned char>(scriptFund.begin(), scriptFund.end()), ""},
        {"a witness v2 program",
         ParseHex("5220" "1111111111111111111111111111111111111111111111111111111111111111"), ""},
        {"a bare OP_TRUE", {0x51}, ""},
    };
    auto Discharge = [&](const std::vector<unsigned char>& vchPayout) {
        return CtxReject(MakeDischargeTx(1, U, key, vchPayout, (CAmount)U + BurnedCustodySats(H, 1), 0,
                                         house.houseID), H, U, house, fnCoin);
    };
    auto Check = [&](const Bad& bad, const std::string& strWant, const std::string& strWhen) {
        const std::string strGot = Discharge(bad.vchScript);
        BOOST_CHECK_MESSAGE(strGot == strWant, strWhen + ": a pre-auth to " + bad.strName + " got \"" + strGot +
                            "\", want \"" + strWant + "\"");
    };

    BOOST_CHECK_EQUAL(Discharge(vchP2PKH), "");
    for (const Bad& bad : vBad)
        Check(bad, bad.strOff, "never (today's)");
    {
        FamilyRuleHeight sw((int)D + 1);   // on at the discharge; the demand is from before it
        BOOST_CHECK_EQUAL(Discharge(vchP2PKH), "");
        for (const Bad& bad : vBad)
            Check(bad, bad.strOff, "a demand from before the switch");
    }
    FamilyRuleHeight sw((int)D);           // the demand is from the switch
    BOOST_CHECK_EQUAL(Discharge(vchP2PKH), "");
    for (const Bad& bad : vBad)
        Check(bad, "bad-note-redeem-discharge-payout-script", "a demand from the switch");
}

// FR-1 package 1, BINDING step B4, R6-7: SWAP_PAY and SWAP_EXPIRE name the house's bid in effect only to gate freshness
// (the payment is at SwapPayRate, the bid at T_f comes from the rate history). Today they bind it exactly; from the
// family rules' switch it is a floor, so a bid below the current one is valid and one above it is still refused.
BOOST_AUTO_TEST_CASE(r6_7_swap_pay_and_expire_name_a_floor_on_the_bid)
{
    const uint64_t U = 1000000;
    const int64_t DEADLINE = 4000 * 600;
    const Consensus::GramParams& gpSwap = Params().GetConsensus().GramAt(4000);
    const int64_t nNow = DEADLINE + (int64_t)gpSwap.nSwapPayWindowSecs;
    const int H = (int)(nNow / 600) + 1;
    const CHouse house = MakeOpenHouse(1, H, 2 * U);
    const std::vector<unsigned char> vchP2PKH = ParseHex("76a914aabbccddeeff0011223344556677889900aabbcc88ac");
    const uint256 hashLock = uint256S("5167");
    const uint64_t nBid = g_nHouseRateTestOverride;   // the unit tests' bid, every house
    BOOST_REQUIRE(nBid > 1);

    CSwapRecord rec;
    rec.nHouseID = 1;
    rec.nUnits = U;
    rec.nBid0 = nBid;
    rec.nDemandHeight = 3500;
    rec.nDeadlineActive = DEADLINE;
    rec.vchPayoutScript = vchP2PKH;
    auto run = [&](const CMutableTransaction& mtx, int nHeight) {
        CUnitsView units(nullptr);
        SwapOpen(units, hashLock, rec);
        CChainClock clock;
        clock.nHeight = (uint32_t)(nHeight - 1);
        clock.nMonoTime = clock.nActiveTime = nNow;
        units.Put(ChainClockKey(), clock);
        ReadViewScope scope(&units);
        return CtxReject(mtx, nHeight, 0, house, fnNoCoin);
    };
    auto payTx = [&](uint64_t nRateNamed) {
        NoteSwapPay pay;
        pay.nHouseID = 1;
        pay.hashLock = hashLock;
        pay.nRateNamed = nRateNamed;
        CMutableTransaction mtx;
        mtx.nVersion = TRANSACTION_NOTE_VERSION;
        mtx.nNoteOp = NOTE_OP_SWAP_PAY;
        mtx.vin.push_back(CTxIn(COutPoint(uint256S("9a0c"), 0)));
        mtx.vout.push_back(CTxOut(100 * COIN, CScript(vchP2PKH.begin(), vchP2PKH.end())));   // well over what is owed
        CDataStream ss(SER_NETWORK, PROTOCOL_VERSION); ss << pay;
        mtx.vchNotePayload = std::vector<unsigned char>(ss.begin(), ss.end());
        return mtx;
    };
    auto expireTx = [&](uint64_t nRateNamed) {
        NoteSwapExpire ex;
        ex.nHouseID = 1;
        ex.hashLock = hashLock;
        ex.nRateNamed = nRateNamed;
        CMutableTransaction mtx;
        mtx.nVersion = TRANSACTION_NOTE_VERSION;
        mtx.nNoteOp = NOTE_OP_SWAP_EXPIRE;
        mtx.vin.push_back(CTxIn(COutPoint(uint256S("9a0d"), 0)));
        CDataStream ss(SER_NETWORK, PROTOCOL_VERSION); ss << ex;
        mtx.vchNotePayload = std::vector<unsigned char>(ss.begin(), ss.end());
        return mtx;
    };

    // Never (and below a configured switch): the bid binds exactly.
    for (const int nSwitch : {Consensus::FAMILY_RULE_HEIGHT_NEVER, H + 1}) {
        FamilyRuleHeight sw(nSwitch);
        BOOST_CHECK_EQUAL(run(payTx(nBid), H), "");
        BOOST_CHECK_EQUAL(run(payTx(nBid - 1), H), "bad-note-swap-pay-rate");
        BOOST_CHECK_EQUAL(run(payTx(nBid + 1), H), "bad-note-swap-pay-rate");
        BOOST_CHECK_EQUAL(run(expireTx(nBid), H), "");
        BOOST_CHECK_EQUAL(run(expireTx(nBid - 1), H), "bad-note-swap-expire-rate");
        BOOST_CHECK_EQUAL(run(expireTx(nBid + 1), H), "bad-note-swap-expire-rate");
    }
    // From the switch: a floor.
    FamilyRuleHeight sw(H);
    BOOST_CHECK_EQUAL(run(payTx(nBid), H), "");
    BOOST_CHECK_EQUAL(run(payTx(nBid - 1), H), "");
    BOOST_CHECK_EQUAL(run(payTx(nBid + 1), H), "bad-note-swap-pay-rate");
    BOOST_CHECK_EQUAL(run(expireTx(nBid), H), "");
    BOOST_CHECK_EQUAL(run(expireTx(nBid - 1), H), "");
    BOOST_CHECK_EQUAL(run(expireTx(nBid + 1), H), "bad-note-swap-expire-rate");
}

namespace {
/** The unit tests' house rate (sats per gram, bid and ask) set to another value for one scope. */
struct HouseRateScope {
    uint64_t nPrev;
    explicit HouseRateScope(uint64_t nRate) : nPrev(g_nHouseRateTestOverride) { g_nHouseRateTestOverride = nRate; }
    ~HouseRateScope() { g_nHouseRateTestOverride = nPrev; }
};
} // namespace

// FR-1 package 1, ARITH step A2, R5-32: a plain REDEEM of demanded notes sums what it pays the holder unclamped from
// the family rules' switch. Below it the sum is held to MAX_MONEY first, so a floor past MAX_MONEY (all of a house's
// units plus their interest) can never be met, though at 500 sats per gram a payment within the money range is worth
// twice MAX_MONEY mg.
BOOST_AUTO_TEST_CASE(r5_32_a_redeem_floor_past_max_money_compares_the_whole_payment)
{
    HouseRateScope rate(500);   // 2 mg a sat
    const uint32_t D = 10000, k = 5256;
    const int H = (int)(D + k);
    const uint64_t U = (uint64_t)MAX_MONEY;
    CKey key; key.MakeNewKey(true);
    const CPubKey pub = key.GetPubKey();
    const std::vector<unsigned char> vchKey(pub.begin(), pub.end());
    const CHouse house = MakeOpenHouse(1, H, U);
    const auto fnPlain = ServeCoin(1, U, D, NoteScriptForPubKey(vchKey));   // a plain demand: accrues from D
    const CAmount amountInterest = Interest(U, k);
    BOOST_REQUIRE(amountInterest > 0);
    const unsigned __int128 nDueMg = (unsigned __int128)U + (unsigned __int128)amountInterest;   // past MAX_MONEY
    const CAmount amountPay = (CAmount)((nDueMg + 1) / 2);   // in sats, at 2 mg a sat: the floor, rounded up
    BOOST_REQUIRE(amountPay <= MAX_MONEY);

    BOOST_CHECK_EQUAL(CtxReject(MakePlainRedeemTx(1, U, key, amountPay), H, U, house, fnPlain),
                      "bad-note-redeem-interest-short");
    FamilyRuleHeight sw(H);
    BOOST_CHECK_EQUAL(CtxReject(MakePlainRedeemTx(1, U, key, amountPay), H, U, house, fnPlain), "");
    BOOST_CHECK_EQUAL(CtxReject(MakePlainRedeemTx(1, U, key, amountPay - 1), H, U, house, fnPlain),
                      "bad-note-redeem-interest-short");
}

// FR-1 package 1, ARITH step A2, NT1-4: a plain REDEEM's spread in sats is held to MAX_MONEY from the family rules'
// switch (MgToSats). Below it, at 2^62 sats per gram, the full spread on 100 g (4,000 mg) is
// (4,000 x 2^62 + 999) / 1000 = 2^64 sats, which the cast wraps to 0, so a 1-sat pot passes.
BOOST_AUTO_TEST_CASE(nt1_4_a_redeem_spread_in_sats_is_held_to_the_money_range)
{
    HouseRateScope rate((uint64_t)1 << 62);
    const int H = 20000;
    const uint64_t U = 100000;
    CKey key; key.MakeNewKey(true);
    const CPubKey pub = key.GetPubKey();
    const std::vector<unsigned char> vchKey(pub.begin(), pub.end());
    CHouse house = MakeOpenHouse(1, H, 2 * U);
    house.amountLastAttestReserves = (CAmount)(U / 20);   // worth nothing at this rate: the full spread
    house.status = HOUSE_STATUS_STRESSED;
    house.nStressSinceHeight = (uint32_t)H - 1;
    BOOST_REQUIRE_EQUAL(HouseEffectiveStatus(house, H), HOUSE_STATUS_STRESSED);
    BOOST_REQUIRE_EQUAL(GoldBrassageAmount(house, H, U), (CAmount)(U * HOUSE_BRASSAGE_MAX_BPS / 10000));
    BOOST_REQUIRE_EQUAL(U * HOUSE_BRASSAGE_MAX_BPS / 10000, 4000U);
    const auto fnCoin = ServeCoin(1, U, 0, NoteScriptForPubKey(vchKey));   // not demanded: no floor to the holder

    BOOST_CHECK_EQUAL(CtxReject(MakePlainRedeemSpreadTx(1, U, key, 0, 1, house.houseID), H, U, house, fnCoin), "");
    FamilyRuleHeight sw(H);
    BOOST_CHECK_EQUAL(CtxReject(MakePlainRedeemSpreadTx(1, U, key, 0, 1, house.houseID), H, U, house, fnCoin),
                      "bad-note-redeem-brassage-short");
    BOOST_CHECK_EQUAL(CtxReject(MakePlainRedeemSpreadTx(1, U, key, 0, MAX_MONEY, house.houseID), H, U, house, fnCoin),
                      "");
}

// ---------------------------------------------------------------------------------------------------------------------
// FR-1 package 1, ARITH step A2: the rounding rule (BA-1's, D-2026-12-24-3 item 6). From the family rules' switch a
// demanded note payment of at least 1 g - a discharge entry measured by its demand's signed total, a plain REDEEM by
// the units it redeems - is owed its interest rounded up (one division over every window) and bears the spread
// rounded down; a smaller one is owed the interest rounded down (one division) and bears the spread rounded up; a
// pre-authorised demand under 1 g is one coin. The pot takes the spread rounded up throughout.
namespace {
// The schedule's one step, and the exact interest and spread as numerators over their denominators.
struct A2Rates {
    uint64_t nBps = 0;
    unsigned __int128 den = (unsigned __int128)10000 * BLOCKS_PER_YEAR;
    A2Rates()
    {
        const auto& v = Params().GetConsensus().vDeferInterestSchedule;
        BOOST_REQUIRE(v.size() == 1 && v[0].nHeight == 0);
        nBps = v[0].nBps;
    }
    unsigned __int128 Num(uint64_t nUnits, uint64_t nBlocks) const
    {
        return (unsigned __int128)nUnits * nBps * nBlocks;
    }
    CAmount Down(uint64_t nUnits, uint64_t nBlocks) const { return (CAmount)(Num(nUnits, nBlocks) / den); }
    CAmount Up(uint64_t nUnits, uint64_t nBlocks) const { return (CAmount)((Num(nUnits, nBlocks) + den - 1) / den); }
    // The full spread (a till at or below a quarter of the floor), rounded each way.
    static CAmount SpreadUp(uint64_t nUnits) { return (CAmount)((nUnits * HOUSE_BRASSAGE_MAX_BPS + 9999) / 10000); }
    static CAmount SpreadDown(uint64_t nUnits) { return (CAmount)(nUnits * HOUSE_BRASSAGE_MAX_BPS / 10000); }
};

// A Stressed house whose till is 250 bps of its notes: at or below a quarter of the floor, so the full spread.
CHouse A2StressedHouse(int nHeight, uint64_t nMinted)
{
    CHouse house = MakeOpenHouse(1, nHeight, nMinted);
    house.amountLastAttestReserves = (CAmount)(nMinted / 40);
    house.status = HOUSE_STATUS_STRESSED;
    house.nStressSinceHeight = (uint32_t)nHeight - 1;
    return house;
}

// A discharge of one entry whose demand signed vAuthUnits, burning nInputs of its coins (ServeCoin serves each).
CMutableTransaction A2Discharge(const std::vector<uint64_t>& vAuthUnits, size_t nInputs, const CKey& key,
                                const std::vector<unsigned char>& vchPayout, CAmount amountPayout, CAmount amountSpread,
                                const uint256& houseID256)
{
    const CPubKey pub = key.GetPubKey();
    NoteRedeem redeem;
    redeem.nHouseID = 1;
    redeem.fBrassage = amountSpread > 0 ? 1 : 0;
    redeem.fPreAuthDischarge = 1;
    NoteDischargeEntry e;
    e.demandId = DemandIdFor();
    e.vchHolderPubKey = std::vector<unsigned char>(pub.begin(), pub.end());
    e.vPreAuthUnits = vAuthUnits;
    e.vchPayoutScript = vchPayout;
    key.Sign(NotePreAuthSigHash(1, e.vPreAuthUnits, e.vchPayoutScript, e.demandId), e.vchPreAuthSig);
    redeem.vDischarge.push_back(e);
    CMutableTransaction mtx;
    mtx.nVersion = TRANSACTION_NOTE_VERSION;
    mtx.nNoteOp = NOTE_OP_REDEEM;
    for (size_t i = 0; i < nInputs; i++)
        mtx.vin.push_back(CTxIn(COutPoint(uint256S("a2d5"), (uint32_t)i)));
    mtx.vout.push_back(CTxOut(amountPayout, CScript(vchPayout.begin(), vchPayout.end())));
    if (amountSpread > 0)
        mtx.vout.push_back(CTxOut(amountSpread, HouseEscrowScript(houseID256)));
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << redeem;
    mtx.vchNotePayload.assign(ss.begin(), ss.end());
    return mtx;
}

// A pre-authorised DEMAND (mode 1) re-issuing vUnits into custody, both signatures over the finished tx.
CMutableTransaction A2Demand(const std::vector<uint64_t>& vUnits, const CKey& key,
                             const std::vector<unsigned char>& vchPayout)
{
    const CPubKey pub = key.GetPubKey();
    const std::vector<unsigned char> vchKey(pub.begin(), pub.end());
    NoteDemand d;
    d.nHouseID = 1;
    d.vUnits = vUnits;
    d.vchHolderPubKey = vchKey;
    d.fPreAuth = NOTE_DEMAND_MODE_PREAUTH;
    d.vchPayoutScript = vchPayout;
    CMutableTransaction mtx;
    mtx.nVersion = TRANSACTION_NOTE_VERSION;
    mtx.nNoteOp = NOTE_OP_DEMAND;
    mtx.vin.push_back(CTxIn(COutPoint(uint256S("a2de"), 0)));
    const uint256 demandId = NoteDemandId(CTransaction(mtx), d.vUnits, d.vchPayoutScript);
    for (size_t i = 0; i < vUnits.size(); i++)
        mtx.vout.push_back(CTxOut(NOTE_DUST_VALUE, TestCustody(vchKey, demandId)));
    key.Sign(NotePreAuthSigHash(1, d.vUnits, d.vchPayoutScript, demandId), d.vchPreAuthSig);
    { CDataStream s0(SER_NETWORK, PROTOCOL_VERSION); s0 << d; mtx.vchNotePayload.assign(s0.begin(), s0.end()); }
    key.Sign(NoteDemandSigHash(CTransaction(mtx)), d.vchHolderSig);
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << d;
    mtx.vchNotePayload.assign(ss.begin(), ss.end());
    return mtx;
}

// The floor of a payment: `fnTx(amountFloor)` passes and `fnTx(amountFloor - 1)` is short.
void A2CheckFloor(const std::function<CMutableTransaction(CAmount)>& fnTx, CAmount amountFloor, int nHeight,
                  uint64_t nUnitsIn, const CHouse& house, const std::function<bool(const COutPoint&, Coin&)>& fnCoin,
                  const std::string& strWhat)
{
    const std::string strAt = CtxReject(fnTx(amountFloor), nHeight, nUnitsIn, house, fnCoin);
    BOOST_CHECK_MESSAGE(strAt.empty(), strWhat + ": paying the floor " + std::to_string(amountFloor) +
                        " was refused: " + strAt);
    if (amountFloor > 0) {
        const std::string strBelow = CtxReject(fnTx(amountFloor - 1), nHeight, nUnitsIn, house, fnCoin);
        BOOST_CHECK_MESSAGE(strBelow == "bad-note-redeem-interest-short", strWhat + ": a mg under the floor " +
                            std::to_string(amountFloor) + " got \"" + strBelow + "\"");
    }
}
} // namespace

// The helpers: one division over both windows of a queue demand paid in a later suspension (R6-B), held to MAX_MONEY
// once (NT3-18); the spread rounded down; the threshold.
BOOST_AUTO_TEST_CASE(a2_interest_owed_is_one_division_held_to_the_money_range)
{
    const A2Rates r;
    const Consensus::Params& cp = Params().GetConsensus();
    const uint32_t W = cp.nDemandWindow, D = 10000;
    // A plain demand (accrues from D) at D; reopened at E; suspended again at I > E + W; paid at P: the windows are
    // [D, E + W) and [I, P), each L blocks.
    auto fnScene = [&](uint32_t L, CHouse& house, uint32_t& nPay) {
        const uint32_t E = D + L - W, I = D + L + 100;
        BOOST_REQUIRE(L >= W);
        house = MakeOpenHouse(1, (int)I, 1000);
        house.nDeferEndedHeight = E;
        house.nDeferInvokedHeight = I;
        nPay = I + L;
    };
    // R6-B: each window's interest on 1 g with a fraction of at least a half, so two floors lose a mg against one.
    const uint64_t U = 1000;
    uint32_t L = W;
    while ((r.Num(U, L) % r.den) * 2 < r.den)
        L++;
    CHouse house;
    uint32_t nPay = 0;
    fnScene(L, house, nPay);
    const CAmount amountTwoFloors = 2 * r.Down(U, L);
    const CAmount amountOneFloor = (CAmount)(2 * r.Num(U, L) / r.den);
    const CAmount amountOneCeil = (CAmount)((2 * r.Num(U, L) + r.den - 1) / r.den);
    BOOST_REQUIRE(amountOneFloor == amountTwoFloors + 1);
    BOOST_CHECK_EQUAL(NoteDemandInterest(house, D, U, nPay, cp), amountTwoFloors);
    BOOST_CHECK_EQUAL(NoteDemandInterestOwed(house, D, U, nPay, cp, false), amountOneFloor);
    BOOST_CHECK_EQUAL(NoteDemandInterestOwed(house, D, U, nPay, cp, true), amountOneCeil);
    // Not demanded: nothing, every way.
    BOOST_CHECK_EQUAL(NoteDemandInterestOwed(house, 0, U, nPay, cp, true), 0);

    // NT3-18: all of the money range in notes over two windows each worth 0.6 of it in interest. Today's sum of two
    // clamped floors passes MAX_MONEY; the one division is held to it.
    const uint64_t UMax = (uint64_t)MAX_MONEY;
    const uint32_t LMax = (uint32_t)(r.den * 3 / 5 / r.nBps);
    fnScene(LMax, house, nPay);
    BOOST_REQUIRE(r.Down(UMax, LMax) < MAX_MONEY && 2 * r.Down(UMax, LMax) > MAX_MONEY);
    BOOST_CHECK(NoteDemandInterest(house, D, UMax, nPay, cp) > MAX_MONEY);
    BOOST_CHECK_EQUAL(NoteDemandInterestOwed(house, D, UMax, nPay, cp, false), MAX_MONEY);
    BOOST_CHECK_EQUAL(NoteDemandInterestOwed(house, D, UMax, nPay, cp, true), MAX_MONEY);

    // The spread rounded down, and the threshold.
    const uint32_t nRho = 2000;
    BOOST_CHECK_EQUAL(BrassageAmountAt(1001, 0, nRho), A2Rates::SpreadUp(1001));
    BOOST_CHECK_EQUAL(BrassageAmountAt(1001, 0, nRho, false), A2Rates::SpreadDown(1001));
    BOOST_CHECK_EQUAL(A2Rates::SpreadUp(1001), A2Rates::SpreadDown(1001) + 1);
    BOOST_CHECK_EQUAL(BrassageAmountAt(1000, 0, nRho, false), BrassageAmountAt(1000, 0, nRho));
    BOOST_CHECK(!NoteDemandRoundsUp(NOTE_DEMAND_ROUND_UP_MIN_MG - 1));
    BOOST_CHECK(NoteDemandRoundsUp(NOTE_DEMAND_ROUND_UP_MIN_MG));
}

// R5-31: a discharge of a demand of 1 g paying the interest rounded down discharges below the switch and is short from
// it; 999 mg paying it rounded down discharges on both sides.
BOOST_AUTO_TEST_CASE(r5_31_a_discharge_of_a_gram_or_more_is_owed_its_interest_rounded_up)
{
    const A2Rates r;
    const uint32_t D = 10000, W = Params().GetConsensus().nDemandWindow;
    uint32_t k = 5257;   // blocks past lapse; the interest on 1 g and on 999 mg each with a fraction
    while (r.Num(1000, k) % r.den == 0 || r.Num(999, k) % r.den == 0)
        k++;
    const int H = (int)(D + W + k);
    CKey key; key.MakeNewKey(true);
    const CPubKey pub = key.GetPubKey();
    const std::vector<unsigned char> vchKey(pub.begin(), pub.end());
    const std::vector<unsigned char> payout = ParseHex("76a914aabbccddeeff0011223344556677889900aabbcc88ac");
    for (const uint64_t U : {(uint64_t)1000, (uint64_t)999}) {
        const CHouse house = MakeOpenHouse(1, H, 2 * U);
        const auto fnCoin = ServeCoin(1, U, NoteDemandTag(D, true), TestCustody(vchKey));
        auto fnTx = [&](CAmount amount) {
            return MakeDischargeTx(1, U, key, payout, amount + BurnedCustodySats(H, 1), 0, house.houseID);
        };
        const std::string strU = std::to_string(U) + " mg";
        A2CheckFloor(fnTx, (CAmount)U + r.Down(U, k), H, U, house, fnCoin, strU + " below the switch");
        FamilyRuleHeight sw(H);
        A2CheckFloor(fnTx, (CAmount)U + (U >= 1000 ? r.Up(U, k) : r.Down(U, k)), H, U, house, fnCoin,
                     strU + " from the switch");
    }
}

// R6-B and R5-31b: a plain REDEEM of plainly demanded notes at a house suspended again after an open gap (two windows).
// Below the switch it owes a floor per window; from it one division, up at 1 g, down at 999 mg.
BOOST_AUTO_TEST_CASE(r6_b_a_redeem_over_two_windows_rounds_once)
{
    const A2Rates r;
    const uint32_t D = 10000, W = Params().GetConsensus().nDemandWindow;
    uint32_t L = W;   // each window's interest on 1 g and on 999 mg with a fraction of at least a half
    while ((r.Num(1000, L) % r.den) * 2 < r.den || (r.Num(999, L) % r.den) * 2 < r.den)
        L++;
    const uint32_t E = D + L - W, I = D + L + 100;
    const int H = (int)(I + L);
    CKey key; key.MakeNewKey(true);
    const CPubKey pub = key.GetPubKey();
    const std::vector<unsigned char> vchKey(pub.begin(), pub.end());
    for (const uint64_t U : {(uint64_t)1000, (uint64_t)999}) {
        CHouse house = MakeOpenHouse(1, H, 2 * U);
        house.nStressSinceHeight = I - 1;
        house.nDeferInvokedHeight = I;
        house.nDeferEndedHeight = E;
        house.nDeferActivations = 2;
        house.nDeferLastActivation = I;
        BOOST_REQUIRE_EQUAL(HouseEffectiveStatus(house, H), HOUSE_STATUS_DEFERRED);
        const auto fnPlain = ServeCoin(1, U, D, NoteScriptForPubKey(vchKey));
        auto fnTx = [&](CAmount amount) { return MakePlainRedeemTx(1, U, key, amount); };
        const std::string strU = std::to_string(U) + " mg";
        const unsigned __int128 n2 = 2 * r.Num(U, L);
        A2CheckFloor(fnTx, (CAmount)U + 2 * r.Down(U, L), H, U, house, fnPlain, strU + " below the switch");
        FamilyRuleHeight sw(H);
        A2CheckFloor(fnTx, (CAmount)U + (CAmount)(U >= 1000 ? (n2 + r.den - 1) / r.den : n2 / r.den), H, U, house,
                     fnPlain, strU + " from the switch");
    }
}

// BA-3 and R5-31b: one whole pre-authorised demand owes the same floor on both paths - the holder's plain REDEEM and
// the house's discharge. At a Stressed house with a thin till, past lapse: 1,001 mg is owed the interest up less the
// spread down from the switch, 999 mg the interest down less the spread up (today's on both sides).
BOOST_AUTO_TEST_CASE(ba_3_a_whole_demand_owes_the_same_on_both_paths)
{
    const A2Rates r;
    const uint32_t D = 10000, W = Params().GetConsensus().nDemandWindow;
    uint32_t k = 5257;
    while (r.Num(1001, k) % r.den == 0 || r.Num(999, k) % r.den == 0)
        k++;
    const int H = (int)(D + W + k);
    CKey key; key.MakeNewKey(true);
    const CPubKey pub = key.GetPubKey();
    const std::vector<unsigned char> vchKey(pub.begin(), pub.end());
    const std::vector<unsigned char> payout = ParseHex("76a914aabbccddeeff0011223344556677889900aabbcc88ac");
    for (const uint64_t U : {(uint64_t)1001, (uint64_t)999}) {
        const CHouse house = A2StressedHouse(H, 2 * U);
        BOOST_REQUIRE_EQUAL(HouseEffectiveStatus(house, H), HOUSE_STATUS_STRESSED);
        BOOST_REQUIRE_EQUAL(GoldBrassageAmount(house, H, U), A2Rates::SpreadUp(U));
        BOOST_REQUIRE(A2Rates::SpreadUp(U) == A2Rates::SpreadDown(U) + 1);
        const CAmount amountPot = A2Rates::SpreadUp(U);   // sats at 1,000 sats per gram
        const auto fnCoin = ServeCoin(1, U, NoteDemandTag(D, true), TestCustody(vchKey));
        auto fnPlain = [&](CAmount amount) {
            return MakePlainRedeemSpreadTx(1, U, key, amount, amountPot, house.houseID);
        };
        auto fnDischarge = [&](CAmount amount) {
            return MakeDischargeTx(1, U, key, payout, amount + BurnedCustodySats(H, 1), amountPot, house.houseID);
        };
        const std::string strU = std::to_string(U) + " mg";
        const CAmount amountToday = (CAmount)U + r.Down(U, k) - A2Rates::SpreadUp(U);
        A2CheckFloor(fnPlain, amountToday, H, U, house, fnCoin, strU + " plain, below the switch");
        A2CheckFloor(fnDischarge, amountToday, H, U, house, fnCoin, strU + " discharged, below the switch");
        FamilyRuleHeight sw(H);
        const CAmount amountRule = U >= 1000 ? (CAmount)U + r.Up(U, k) - A2Rates::SpreadDown(U) : amountToday;
        A2CheckFloor(fnPlain, amountRule, H, U, house, fnCoin, strU + " plain, from the switch");
        A2CheckFloor(fnDischarge, amountRule, H, U, house, fnCoin, strU + " discharged, from the switch");
    }
}

// R7-12: a demand of 2,002 mg in two coins, made before the switch and paid coin by coin from it, costs the house at
// least what one entry for the whole costs: each piece is measured by the demand's signed total (2,002 mg), so the
// ceilings of the pieces' interest add to at least the ceiling of the sum and the floors of their spread to at most
// the floor of the sum.
BOOST_AUTO_TEST_CASE(r7_12_a_demand_paid_in_pieces_costs_at_least_one_entry)
{
    const A2Rates r;
    const uint32_t D = 10000, W = Params().GetConsensus().nDemandWindow;
    uint32_t k = 5257;
    while (r.Num(1001, k) % r.den == 0)
        k++;
    const int H = (int)(D + W + k);
    const uint64_t C = 1001;
    CKey key; key.MakeNewKey(true);
    const CPubKey pub = key.GetPubKey();
    const std::vector<unsigned char> vchKey(pub.begin(), pub.end());
    const std::vector<unsigned char> payout = ParseHex("76a914aabbccddeeff0011223344556677889900aabbcc88ac");
    const CHouse house = A2StressedHouse(H, 4 * C);
    BOOST_REQUIRE_EQUAL(GoldBrassageAmount(house, H, C), A2Rates::SpreadUp(C));
    const auto fnCoin = ServeCoin(1, C, NoteDemandTag(D, true), TestCustody(vchKey));
    FamilyRuleHeight sw(H);   // the demand at D is from before it
    const CAmount amountPiece = (CAmount)C + r.Up(C, k) - A2Rates::SpreadDown(C);
    const CAmount amountWhole = (CAmount)(2 * C) + r.Up(2 * C, k) - A2Rates::SpreadDown(2 * C);
    auto fnPiece = [&](CAmount a) {
        return A2Discharge({C, C}, 1, key, payout, a + BurnedCustodySats(H, 1), A2Rates::SpreadUp(C), house.houseID);
    };
    auto fnWhole = [&](CAmount a) {
        return A2Discharge({C, C}, 2, key, payout, a + BurnedCustodySats(H, 2), A2Rates::SpreadUp(2 * C),
                           house.houseID);
    };
    A2CheckFloor(fnPiece, amountPiece, H, C, house, fnCoin, "one coin of the two");
    A2CheckFloor(fnWhole, amountWhole, H, 2 * C, house, fnCoin, "both coins in one entry");
    BOOST_CHECK_MESSAGE(2 * amountPiece >= amountWhole, "two pieces cost the house " + std::to_string(2 * amountPiece) +
                        ", less than the whole demand's " + std::to_string(amountWhole));
}

// BA-1: from the switch, 1,000 demands of 1 mg at a Stressed house past lapse are owed at most the exact total between
// them (each is owed nothing: 1 mg plus its interest rounded down less a 1 mg spread rounded up), so cutting notes into
// small demands only loses. N demands of exactly 1 g are owed between the exact total and 2N mg more. A pre-authorised
// DEMAND under 1 g in two coins is refused from the switch; at 1 g it may be two coins; one coin under 1 g is fine.
BOOST_AUTO_TEST_CASE(ba_1_small_demands_only_lose_and_one_coin_under_a_gram)
{
    const A2Rates r;
    const uint32_t D = 10000, W = Params().GetConsensus().nDemandWindow;
    uint32_t k = 5257;
    while (r.Num(1000, k) % r.den == 0)
        k++;
    const int H = (int)(D + W + k);
    CKey key; key.MakeNewKey(true);
    const CPubKey pub = key.GetPubKey();
    const std::vector<unsigned char> vchKey(pub.begin(), pub.end());
    const std::vector<unsigned char> payout = ParseHex("76a914aabbccddeeff0011223344556677889900aabbcc88ac");
    const CHouse house = A2StressedHouse(H, 1000000);
    BOOST_REQUIRE_EQUAL(GoldBrassageAmount(house, H, 1000), A2Rates::SpreadUp(1000));
    FamilyRuleHeight sw(H);
    {
        const auto fnCoin = ServeCoin(1, 1, NoteDemandTag(D, true), TestCustody(vchKey));
        const CAmount amountOne = std::max<CAmount>(1 + r.Down(1, k) - A2Rates::SpreadUp(1), 0);
        BOOST_REQUIRE_EQUAL(amountOne, 0);
        BOOST_CHECK_EQUAL(CtxReject(MakeDischargeTx(1, 1, key, payout, BurnedCustodySats(H, 1), A2Rates::SpreadUp(1),
                                                    house.houseID),
                                    H, 1, house, fnCoin), "");
        // 1,000 of them: nothing, against an exact 1,000 mg + interest - 40 mg.
        const unsigned __int128 nExactNum = (unsigned __int128)1000 * r.den + r.Num(1000, k) -
                                            (unsigned __int128)40 * r.den;
        BOOST_CHECK((unsigned __int128)(1000 * amountOne) * r.den <= nExactNum);
    }
    {
        const auto fnCoin = ServeCoin(1, 1000, NoteDemandTag(D, true), TestCustody(vchKey));
        const CAmount amountGram = 1000 + r.Up(1000, k) - A2Rates::SpreadDown(1000);
        auto fnTx = [&](CAmount a) {
            return MakeDischargeTx(1, 1000, key, payout, a + BurnedCustodySats(H, 1), A2Rates::SpreadUp(1000),
                                   house.houseID);
        };
        A2CheckFloor(fnTx, amountGram, H, 1000, house, fnCoin, "a demand of 1 g");
        // Exact: 1,000 + i - 40, i = Num / den. One demand is owed at least that and under 2 mg more, so N are owed
        // between N times it and 2N mg more.
        const unsigned __int128 nExactNum = (unsigned __int128)960 * r.den + r.Num(1000, k);
        BOOST_CHECK((unsigned __int128)amountGram * r.den >= nExactNum);
        BOOST_CHECK((unsigned __int128)amountGram * r.den < nExactNum + 2 * r.den);
    }
    // The one-coin rule, at an Open house (the formal demand).
    const int HD = 5000;
    const CHouse houseOpen = MakeOpenHouse(1, HD, 1000000);
    auto fnDemand = [&](const std::vector<uint64_t>& vUnits) {
        uint64_t nTotal = 0;
        for (const uint64_t u : vUnits) nTotal += u;
        return CtxReject(A2Demand(vUnits, key, payout), HD, nTotal, houseOpen, fnNoCoin);
    };
    {
        FamilyRuleHeight off(Consensus::FAMILY_RULE_HEIGHT_NEVER);
        BOOST_CHECK_EQUAL(fnDemand({400, 500}), "");
    }
    {
        FamilyRuleHeight on(HD);
        BOOST_CHECK_EQUAL(fnDemand({400, 500}), "bad-note-demand-preauth-coins");
        BOOST_CHECK_EQUAL(fnDemand({499, 500}), "bad-note-demand-preauth-coins");
        BOOST_CHECK_EQUAL(fnDemand({500, 500}), "");
        BOOST_CHECK_EQUAL(fnDemand({999}), "");   // as the wallet builds it: one coin
        BOOST_CHECK_EQUAL(fnDemand({1}), "");
    }
}

// The wallet's measure (D2-BA-a): a demand of 1 mg + 999 mg in two coins, made before the switch; its holder redeemed
// the 1 mg coin, and the house discharges the 999 mg left. The wallet measures the demand's signed total (1,000 mg), as
// consensus does: the interest up and the spread down. That payment discharges below the switch and from it. Measured
// by the 999 mg burned instead (interest down, spread up), it discharges below the switch only.
BOOST_AUTO_TEST_CASE(a2_the_discharge_builder_measures_the_signed_total)
{
    const A2Rates r;
    const uint32_t D = 10000, W = Params().GetConsensus().nDemandWindow;
    uint32_t k = 5257;
    while (r.Num(999, k) % r.den == 0)
        k++;
    const int H = (int)(D + W + k);
    CKey key; key.MakeNewKey(true);
    const CPubKey pub = key.GetPubKey();
    const std::vector<unsigned char> vchKey(pub.begin(), pub.end());
    const std::vector<unsigned char> payout = ParseHex("76a914aabbccddeeff0011223344556677889900aabbcc88ac");
    const CHouse house = A2StressedHouse(H, 1000000);
    const uint64_t U = 999;
    BOOST_REQUIRE(A2Rates::SpreadUp(U) == A2Rates::SpreadDown(U) + 1);
    const auto fnCoin = ServeCoin(1, U, NoteDemandTag(D, true), TestCustody(vchKey));
    const CAmount amountPot = A2Rates::SpreadUp(U);
    const CAmount amountWallet = (CAmount)U + r.Up(U, k) - A2Rates::SpreadDown(U);
    const CAmount amountBurned = (CAmount)U + r.Down(U, k) - A2Rates::SpreadUp(U);
    auto fnTx = [&](CAmount a) {
        return A2Discharge({1, U}, 1, key, payout, a + BurnedCustodySats(H, 1), amountPot, house.houseID);
    };
    BOOST_CHECK_EQUAL(CtxReject(fnTx(amountWallet), H, U, house, fnCoin), "");
    BOOST_CHECK_EQUAL(CtxReject(fnTx(amountBurned), H, U, house, fnCoin), "");
    FamilyRuleHeight sw(H);
    BOOST_CHECK_EQUAL(CtxReject(fnTx(amountWallet), H, U, house, fnCoin), "");
    BOOST_CHECK_EQUAL(CtxReject(fnTx(amountWallet - 1), H, U, house, fnCoin), "bad-note-redeem-interest-short");
    BOOST_CHECK_EQUAL(CtxReject(fnTx(amountBurned), H, U, house, fnCoin), "bad-note-redeem-interest-short");
}

// ===========================================================================
// Family refactor OP-3 (optable.md 3.1d): the note halves of R6-G part 2, BL2-3 and R7-20.
// ===========================================================================
namespace {
/** CheckNoteOperation's verdict and score on a path ("" when it passes). */
std::pair<std::string, int> NoteVerdict(const CMutableTransaction& mtx, int nHeight, uint64_t nUnitsIn, const CHouse& house,
                                        const std::function<bool(const COutPoint&, Coin&)>& fnGetCoin, OpPath path)
{
    auto fnGetHouse = [&](uint32_t id, CHouse& out) { if (id == house.nHouseID) { out = house; return true; } return false; };
    CValidationState state; CHouse houseOut; bool fChanged = false;
    if (CheckNoteOperation(CTransaction(mtx), state, nHeight, nUnitsIn, fnGetHouse, fnGetCoin, fnGetCoin, fnNoBlock, houseOut,
                           fChanged, path))
        return {"", 0};
    int nDoS = -1;
    state.IsInvalid(nDoS);
    return {state.GetRejectReason(), nDoS};
}
const std::vector<OpPath> OP3_PATHS{OpPath::BLOCK, OpPath::ATMP, OpPath::SWEEP};
} // namespace

// R6-G part 2 (note): from the family rules' switch a discharge entry's payout also carries the sats of the custody
// coins it burns, on top of its floor (anyone may build a discharge, and the dust was the builder's to spend). One coin
// is 1,000 sats, two are 2,000; "bad-note-redeem-interest-short" as before.
BOOST_AUTO_TEST_CASE(op3_r6g_note_discharge_pays_the_burned_custody_sats)
{
    const uint32_t D = 10000;
    const uint32_t W = Params().GetConsensus().nDemandWindow;
    const uint64_t U = 1000000;
    CKey key; key.MakeNewKey(true);
    const CPubKey pub = key.GetPubKey();
    const std::vector<unsigned char> vchKey(pub.begin(), pub.end());
    const std::vector<unsigned char> payout = ParseHex("76a914aabbccddeeff0011223344556677889900aabbcc88ac");
    const int H = (int)(D + W - 1);   // inside the window: the floor is par, U sats at this house's price
    const CHouse house = MakeOpenHouse(1, H, 2 * U);
    const auto fnCoin = ServeCoin(1, U, NoteDemandTag(D, true), TestCustody(vchKey));
    const auto one = [&](CAmount amount, int nHeight) {
        return CtxReject(MakeDischargeTx(1, U, key, payout, amount, 0, house.houseID), nHeight, U, house, fnCoin);
    };
    BOOST_CHECK_EQUAL(one((CAmount)U, H), "");   // the switch never set: the floor alone, as today
    {
        {
            FamilyRuleScope swNext(H + 1);
            BOOST_CHECK_EQUAL(one((CAmount)U, H), "");   // the block before the switch
        }
        FamilyRuleScope sw(H);
        BOOST_CHECK_EQUAL(one((CAmount)U, H), "bad-note-redeem-interest-short");
        BOOST_CHECK_EQUAL(one((CAmount)U + NOTE_DUST_VALUE - 1, H), "bad-note-redeem-interest-short");
        BOOST_CHECK_EQUAL(one((CAmount)U + NOTE_DUST_VALUE, H), "");
        BOOST_CHECK_EQUAL(one(NOTE_DUST_VALUE - 1, H), "bad-note-redeem-interest-short");   // less than the dust itself
    }

    // Two custody coins in one entry (the demand's two outputs): both coins' sats are on top of the floor.
    {
        const uint64_t U1 = 400000, U2 = 600000;
        const uint256 id = DemandIdFor();
        const CScript custody = TestCustody(vchKey, id);
        const std::vector<uint64_t> vDemand{U1, U2};
        std::vector<unsigned char> vchPreAuth;
        BOOST_REQUIRE(key.Sign(NotePreAuthSigHash(1, vDemand, payout, id), vchPreAuth));
        std::map<COutPoint, Coin> mapCoin;
        for (int i : {1, 2}) {
            Coin c(CTxOut(NOTE_DUST_VALUE, custody), 100, false, false, false, uint256());
            c.SetNote(1, i == 1 ? U1 : U2, NoteDemandTag(D, NOTE_DEMAND_MODE_PREAUTH));
            mapCoin[CustodyCoin(i)] = c;
        }
        const CHouse house2 = MakeOpenHouse(1, H, 2 * (U1 + U2));
        const auto two = [&](CAmount amount) {
            return CtxReject(MakeDischargeOf(1, vDemand, vchPreAuth, key, payout, {CustodyCoin(1), CustodyCoin(2)}, amount),
                             H, U1 + U2, house2, ServeCoins(mapCoin));
        };
        BOOST_CHECK_EQUAL(two((CAmount)(U1 + U2)), "");
        FamilyRuleScope sw(H);
        BOOST_CHECK_EQUAL(two((CAmount)(U1 + U2)), "bad-note-redeem-interest-short");
        BOOST_CHECK_EQUAL(two((CAmount)(U1 + U2) + 2 * NOTE_DUST_VALUE - 1), "bad-note-redeem-interest-short");
        BOOST_CHECK_EQUAL(two((CAmount)(U1 + U2) + 2 * NOTE_DUST_VALUE), "");
    }

    // A token-choice discharge delivering the tokens: the custody coin's sats ride as sECX beside them, and the sECX
    // that makes up a token shortfall is counted net of them.
    {
        const GuDischargeScene sc;
        GuSwitch gsw(0);
        CUnitsView units(nullptr);
        GuUnits(units, sc.H, GU_ADDED + 31 * GU_DAY);
        ReadViewScope scope(&units);
        const DemandTokenChoice gold = GuChoice(ISSUED_KIND_GOLD_MG, {GU_GOLD});
        const uint32_t Dg = sc.H - 3;
        const Coin tok = GuTokenCoin(GU_GOLD, sc.U);
        BOOST_CHECK_EQUAL(sc.Run(sc.Tx(gold, 0, GU_GOLD, sc.U), Dg, gold, tok), "");
        FamilyRuleScope sw(sc.H);
        BOOST_CHECK_EQUAL(sc.Run(sc.Tx(gold, 0, GU_GOLD, sc.U), Dg, gold, tok), "bad-note-redeem-interest-short");
        BOOST_CHECK_EQUAL(sc.Run(sc.Tx(gold, NOTE_DUST_VALUE - 1, GU_GOLD, sc.U), Dg, gold, tok),
                          "bad-note-redeem-interest-short");
        BOOST_CHECK_EQUAL(sc.Run(sc.Tx(gold, NOTE_DUST_VALUE, GU_GOLD, sc.U), Dg, gold, tok), "");
        BOOST_CHECK_EQUAL(sc.Run(sc.Tx(gold, NOTE_DUST_VALUE, GU_GOLD, sc.U - 1), Dg, gold, tok),
                          "bad-note-redeem-interest-short");
        BOOST_CHECK_EQUAL(sc.Run(sc.Tx(gold, NOTE_DUST_VALUE + 1, GU_GOLD, sc.U - 1), Dg, gold, tok), "");
    }
}

// BL2-3 (note): a PROTEST's restated tag and an upgrade's prior height are pinned to the spent coins by the contextual
// check too, which the mempool's tip sweep re-runs: coins a reorg re-tagged (their DEMAND now at another height) evict
// the pooled child at 0 on the mempool's paths, 100 in a block, with the reason CheckTxInputs gives.
BOOST_AUTO_TEST_CASE(op3_bl2_3_note_terms_pinned_by_the_contextual_check)
{
    const uint32_t D = 10000;
    const uint32_t W = Params().GetConsensus().nDemandWindow;
    const uint64_t U = 1000000;
    CKey key; key.MakeNewKey(true);
    const CPubKey pub = key.GetPubKey();
    const std::vector<unsigned char> vchKey(pub.begin(), pub.end());
    const int nAt = (int)(D + W);
    const CHouse house = MakeOpenHouse(1, nAt, 2 * U);

    // PROTEST: the coins as demanded at D, and as re-tagged to D - 1.
    const CMutableTransaction pro = MakeProtestTx(1, U, key, NoteDemandTag(D, true) | NOTE_DEMAND_PROTESTED_BIT, house);
    const auto fnDemanded = ServeCoin(1, U, NoteDemandTag(D, true), TestCustody(vchKey));
    const auto fnMoved = ServeCoin(1, U, NoteDemandTag(D - 1, true), TestCustody(vchKey));
    for (const OpPath path : OP3_PATHS)
        BOOST_CHECK_EQUAL(NoteVerdict(pro, nAt, U, house, fnDemanded, path).first, "");
    for (const OpPath path : OP3_PATHS) {
        const auto v = NoteVerdict(pro, nAt, U, house, fnMoved, path);
        BOOST_CHECK_EQUAL(v.first, "bad-note-protest-tag-mismatch");
        BOOST_CHECK_EQUAL(v.second, path == OpPath::BLOCK ? 100 : 0);
    }

    // An upgrade of a plain demand made at P: the coins as demanded at P, and as re-tagged to P + 1.
    const uint32_t P = D - 500;
    const CMutableTransaction up = MakeWindowDemandTx(U, key, GUW_PAYOUT, NOTE_DEMAND_MODE_PREAUTH_QUEUE, DemandTokenChoice(),
                                                      0, P);
    const auto fnPlain = ServeCoin(1, U, NoteDemandTag(P, NOTE_DEMAND_MODE_PLAIN), NoteScriptForPubKey(vchKey));
    const auto fnPlainMoved = ServeCoin(1, U, NoteDemandTag(P + 1, NOTE_DEMAND_MODE_PLAIN), NoteScriptForPubKey(vchKey));
    for (const OpPath path : OP3_PATHS)
        BOOST_CHECK_EQUAL(NoteVerdict(up, nAt, U, house, fnPlain, path).first, "");
    for (const OpPath path : OP3_PATHS) {
        const auto v = NoteVerdict(up, nAt, U, house, fnPlainMoved, path);
        BOOST_CHECK_EQUAL(v.first, "bad-note-demand-upgrade-prior");
        BOOST_CHECK_EQUAL(v.second, path == OpPath::BLOCK ? 100 : 0);
    }
}

// R7-20 (note): a pre-auth DEMAND's or a PROTEST's custody outputs take the form that carries the demand id at shape.
// The 23-byte form, which the contextual check never accepted, is refused there: "bad-note-output-script", 100.
BOOST_AUTO_TEST_CASE(op3_r7_20_note_custody_outputs_carry_the_demand_id_at_shape)
{
    CKey key; key.MakeNewKey(true);
    const CPubKey pub = key.GetPubKey();
    const std::vector<unsigned char> vchKey(pub.begin(), pub.end());
    const std::vector<unsigned char> payout = ParseHex("76a914aabbccddeeff0011223344556677889900aabbcc88ac");
    const auto shape = [](const CMutableTransaction& m) {
        CValidationState state;
        if (CheckNoteTransactionShape(CTransaction(m), state))
            return std::make_pair(std::string(), 0);
        int nDoS = -1;
        state.IsInvalid(nDoS);
        return std::make_pair(state.GetRejectReason(), nDoS);
    };
    const std::pair<std::string, int> refused("bad-note-output-script", 100);
    CMutableTransaction dem = MakeDemandTx(1, 1000000, key, true, payout);
    BOOST_CHECK_EQUAL(shape(dem).first, "");
    dem.vout[0].scriptPubKey = NotePreAuthScript(vchKey);
    BOOST_CHECK(shape(dem) == refused);
    CMutableTransaction pro = MakeProtestTx(1, 1000000, key, NoteDemandTag(10000, true) | NOTE_DEMAND_PROTESTED_BIT,
                                            MakeOpenHouse(1, 20000, 2000000));
    BOOST_CHECK_EQUAL(shape(pro).first, "");
    pro.vout[0].scriptPubKey = NotePreAuthScript(vchKey);
    BOOST_CHECK(shape(pro) == refused);
    // A plain demand keeps its P2PKH outputs.
    BOOST_CHECK_EQUAL(shape(MakeDemandTx(1, 1000000, key, false, payout)).first, "");
}

// OP-3 part 4b: part 1's custody bound changes no block verdict for notes. A pre-auth DEMAND or a PROTEST whose custody
// output takes the 23-byte form (re-signed by its holder, whose signature covers the outputs), run through the checks a
// block runs after shape (CheckTxInputs, then CheckNoteOperation on the block path), is refused there too: 100, with
// each op's custody reason. Each mutant differs from a tx the same checks take in that one output.
namespace {
template <typename Op>
CMutableTransaction WithCustodyForm(CMutableTransaction m, const CScript& script, const CKey& key,
                                    uint256 (*fnSigHash)(const CTransaction&))
{
    Op op;
    BOOST_REQUIRE(DecodeNotePayload(m.vchNotePayload, op));
    m.vout[0].scriptPubKey = script;
    op.vchHolderSig.clear();
    { CDataStream s0(SER_NETWORK, PROTOCOL_VERSION); s0 << op; m.vchNotePayload.assign(s0.begin(), s0.end()); }
    BOOST_REQUIRE(key.Sign(fnSigHash(CTransaction(m)), op.vchHolderSig));
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION); ss << op;
    m.vchNotePayload.assign(ss.begin(), ss.end());
    return m;
}
} // namespace

BOOST_AUTO_TEST_CASE(op3_p4b_part1_note_custody_form_was_refused_in_blocks)
{
    CKey key; key.MakeNewKey(true);
    const CPubKey pub = key.GetPubKey();
    const std::vector<unsigned char> vchKey(pub.begin(), pub.end());
    const std::vector<unsigned char> payout = ParseHex("76a914aabbccddeeff0011223344556677889900aabbcc88ac");
    const uint64_t U = 1000000;
    const auto block = [&](const CMutableTransaction& m, int nAt, const CHouse& house, const COutPoint& out,
                           const Coin& coin) {
        CCoinsView base;
        CCoinsViewCache view(&base);
        view.AddCoin(out, Coin(coin), false);
        CValidationState state;
        CAmount nFee = 0;
        if (!Consensus::CheckTxInputs(CTransaction(m), state, view, nAt, nFee)) {
            int nDoS = -1;
            state.IsInvalid(nDoS);
            return std::make_pair(state.GetRejectReason(), nDoS);
        }
        const auto fnGetCoin = [&](const COutPoint& o, Coin& c) { if (o != out) return false; c = coin; return true; };
        return NoteVerdict(m, nAt, U, house, fnGetCoin, OpPath::BLOCK);
    };
    const auto noteCoin = [](uint64_t nUnits, uint32_t nTag, const CScript& script) {
        Coin c(CTxOut(NOTE_DUST_VALUE, script), 100, false, false, false, uint256());
        c.SetNote(1, nUnits, nTag);
        return c;
    };
    const std::pair<std::string, int> ok("", 0);
    // A pre-auth DEMAND of the holder's plain note, at an Open house.
    {
        const int H = 5000;
        const CHouse house = MakeOpenHouse(1, H, 2 * U);
        const COutPoint out(uint256S("de3a"), 0);
        const Coin note = noteCoin(U, 0, NoteScriptForPubKey(vchKey));
        const CMutableTransaction dem = MakeDemandTx(1, U, key, true, payout);
        BOOST_CHECK(block(dem, H, house, out, note) == ok);
        BOOST_CHECK(block(WithCustodyForm<NoteDemand>(dem, NotePreAuthScript(vchKey), key, NoteDemandSigHash), H, house,
                          out, note) == std::make_pair(std::string("bad-note-demand-custody-script"), 100));
    }
    // A PROTEST of a pre-auth demand made at D, its window lapsed.
    {
        const uint32_t D = 10000;
        const int nAt = (int)(D + Params().GetConsensus().nDemandWindow);
        const CHouse house = MakeOpenHouse(1, nAt, 2 * U);
        const COutPoint out(uint256S("9707"), 0);
        const Coin demanded = noteCoin(U, NoteDemandTag(D, true), TestCustody(vchKey));
        const CMutableTransaction pro = MakeProtestTx(1, U, key, NoteDemandTag(D, true) | NOTE_DEMAND_PROTESTED_BIT,
                                                      house);
        BOOST_CHECK(block(pro, nAt, house, out, demanded) == ok);
        BOOST_CHECK(block(WithCustodyForm<NoteProtest>(pro, NotePreAuthScript(vchKey), key, NoteProtestSigHash), nAt,
                          house, out, demanded) == std::make_pair(std::string("bad-note-protest-custody-script"), 100));
    }
}

// ===========================================================================
// FR-1 RULE-A S3 (gateway docs/freebank/fr1/rulea_ban.md 3.1.5, 3.1.6): the note arms' stages. Each arm decodes in
// BYTES, reads its authorizer's key and verifies it in AUTH, reads status, clock and records in GUARD, and walks state
// in WORK, so a check that read the house's status or the clock before the authorizer now comes after it. Verdicts
// don't change; a tx failing two checks now reports the first in the new order. One double-failure tx per moved reason,
// on the block and the mempool path, with both reasons' wallet classes (wallet.cpp LASTING_REFUSALS, CURABLE_REFUSALS;
// wallet_tests' rulea_s3_moved_pairs_wallet_classes asserts them). The stage gate asserts every read's stage in the unit
// tests, so each call here also proves its arm reads nothing out of stage.
// ===========================================================================
namespace {
struct S3Verdict {
    std::string strReason;
    int nDoS = 0;
    OpStageCounts counts = {};
};
S3Verdict S3Check(const CMutableTransaction& mtx, int nHeight, uint64_t nUnitsIn, const CHouse& house,
                  const std::function<bool(const COutPoint&, Coin&)>& fnGetCoin, OpPath path)
{
    auto fnGetHouse = [&](uint32_t id, CHouse& out) {
        if (id != house.nHouseID) return false;
        out = house;
        return true;
    };
    CValidationState state;
    CHouse houseOut;
    bool fChanged = false;
    S3Verdict v;
    const bool fOk = CheckNoteOperation(CTransaction(mtx), state, nHeight, nUnitsIn, fnGetHouse, fnGetCoin, fnGetCoin,
                                        fnNoBlock, houseOut, fChanged, path);
    v.strReason = fOk ? "" : state.GetRejectReason();
    state.IsInvalid(v.nDoS);
    v.counts = OpStageLast();
    return v;
}
template <typename P>
CMutableTransaction S3Edit(const CMutableTransaction& mtxIn, const std::function<void(P&)>& fnEdit)
{
    P p;
    BOOST_REQUIRE(DecodeNotePayload(mtxIn.vchNotePayload, p));
    fnEdit(p);
    return C1WithM(mtxIn, p);
}
const std::vector<unsigned char> S3_JUNK_SIG(70, 0x30);
std::vector<unsigned char> S3Key(const CKey& key)
{
    const CPubKey pub = key.GetPubKey();
    return std::vector<unsigned char>(pub.begin(), pub.end());
}
CKey S3NewKey()
{
    CKey key;
    key.MakeNewKey(true);
    return key;
}
const char* S3StageName(OpStage s)
{
    static const char* const NAME[] = {"OUTSIDE", "BYTES", "AUTH", "GUARD", "WORK"};
    return NAME[(int)s];
}
/** One moved pair: mtxBoth fails both checks and mtxSecond only the displaced one. Before S3 mtxBoth was refused with
 *  strDisplaced; now with strFirst, in stageFirst, on both paths. pszClasses names both reasons' wallet classes. */
void S3Pair(const std::string& strCase, const char* pszClasses, const CMutableTransaction& mtxBoth,
            const CMutableTransaction& mtxSecond, int nHeight, uint64_t nUnitsIn, const CHouse& house,
            const std::function<bool(const COutPoint&, Coin&)>& fnGetCoin, const std::string& strFirst,
            OpStage stageFirst, const std::string& strDisplaced)
{
    for (const OpPath path : {OpPath::BLOCK, OpPath::ATMP}) {
        const std::string strPath = path == OpPath::BLOCK ? "block" : "mempool";
        const S3Verdict v = S3Check(mtxBoth, nHeight, nUnitsIn, house, fnGetCoin, path);
        BOOST_CHECK_MESSAGE(v.strReason == strFirst, "S3 " + strCase + " (" + strPath + "): refused " + v.strReason +
                            ", want " + strFirst + " (before S3: " + strDisplaced + "; " + pszClasses + ")");
        BOOST_CHECK_MESSAGE(v.counts.refusedAt == stageFirst, "S3 " + strCase + " (" + strPath + "): refused in " +
                            S3StageName(v.counts.refusedAt) + ", want " + S3StageName(stageFirst));
    }
    BOOST_CHECK_MESSAGE(S3Check(mtxSecond, nHeight, nUnitsIn, house, fnGetCoin, OpPath::BLOCK).strReason == strDisplaced,
                        "S3 " + strCase + ": the displaced check alone must refuse " + strDisplaced);
}
CHouse S3With(CHouse house, char chStatus, uint32_t nDeferredAt = 0)
{
    if (chStatus == HOUSE_STATUS_DEFERRED)
        house.nDeferInvokedHeight = nDeferredAt;
    else
        house.status = chStatus;
    return house;
}
} // namespace

BOOST_AUTO_TEST_CASE(rulea_s3_moved_status_reads_follow_the_authorizer)
{
    const int H = 5000;
    const uint64_t U = 1000000;
    const CKey keyHolder = S3NewKey(), keyOther = S3NewKey(), keyApprover = S3NewKey();
    const CHouse open = MakeOpenHouse(1, H, 2 * U);
    const CHouse insolvent = S3With(open, HOUSE_STATUS_INSOLVENT);
    const CHouse deferred = S3With(open, HOUSE_STATUS_DEFERRED, (uint32_t)H - 10);
    BOOST_REQUIRE_EQUAL(HouseEffectiveStatus(insolvent, H), HOUSE_STATUS_INSOLVENT);
    BOOST_REQUIRE_EQUAL(HouseEffectiveStatus(deferred, H), HOUSE_STATUS_DEFERRED);
    HousePartner partner;
    partner.vchPubKey = S3Key(keyApprover);
    partner.amountPledge = COIN;
    partner.status = HOUSE_PARTNER_ACTIVE;

    // MINT: the approvers (CURABLE) before the status (-house-not-open, CURABLE).
    {
        CHouse house = insolvent;
        house.vPartner.Add(partner);
        auto mint = [&](const CKey& keySigns) {
            NoteMint m;
            m.nHouseID = 1;
            m.vUnits = {100};
            CMutableTransaction mtx;
            mtx.nVersion = TRANSACTION_NOTE_VERSION;
            mtx.nNoteOp = NOTE_OP_MINT;
            mtx.vin.push_back(CTxIn(COutPoint(uint256S("5301"), 0)));
            mtx.vout.push_back(CTxOut(NOTE_DUST_VALUE, NoteScriptForPubKey(S3Key(keyHolder))));
            mtx = C1WithM(mtx, m);
            m.vApproverIndex = {0};
            m.vApproverSig.resize(1);
            BOOST_REQUIRE(keySigns.Sign(NoteMintSigHash(CTransaction(mtx), house.houseID), m.vApproverSig[0]));
            return C1WithM(mtx, m);
        };
        S3Pair("MINT", "CURABLE before CURABLE", mint(keyOther), mint(keyApprover), H, 0, house, fnNoCoin,
               "bad-note-mint-approver", OpStage::AUTH, "bad-note-mint-house-not-open");
    }

    // CLAIM: the holder signature (LASTING) before the status and the collection gates.
    {
        auto claim = [&](bool fSigned) {
            NoteClaim c;
            c.nHouseID = 1;
            c.vchHolderPubKey = S3Key(keyHolder);
            c.vchHolderSig = S3_JUNK_SIG;
            CMutableTransaction mtx;
            mtx.nVersion = TRANSACTION_NOTE_VERSION;
            mtx.nNoteOp = NOTE_OP_CLAIM;
            mtx.vin.push_back(CTxIn(COutPoint(uint256S("5302"), 0)));
            mtx.vout.push_back(CTxOut(100, NoteScriptForPubKey(c.vchHolderPubKey)));
            mtx = C1WithM(mtx, c);
            if (fSigned) {
                BOOST_REQUIRE(keyHolder.Sign(NoteClaimSigHash(CTransaction(mtx)), c.vchHolderSig));
                mtx = C1WithM(mtx, c);
            }
            return mtx;
        };
        CHouse failed = insolvent;
        failed.nInsolventHeight = (uint32_t)H - 100;
        failed.vPartner.Add(partner);
        CHouse collecting = failed;
        collecting.nLoanBookFace = 5000;   // a bill still in the book, inside the window
        CHouse closed = failed;
        closed.vPartner.Edit(0).status = HOUSE_PARTNER_SETTLED;
        S3Pair("CLAIM at an Open house", "LASTING before CURABLE", claim(false), claim(true), H, 100, open, fnNoCoin,
               "bad-note-claim-sig", OpStage::AUTH, "bad-note-claim-not-insolvent");
        S3Pair("CLAIM while collecting", "LASTING before CURABLE", claim(false), claim(true), H, 100, collecting,
               fnNoCoin, "bad-note-claim-sig", OpStage::AUTH, "bad-note-claim-collecting");
        S3Pair("CLAIM at a closed house", "LASTING before LASTING", claim(false), claim(true), H, 100, closed, fnNoCoin,
               "bad-note-claim-sig", OpStage::AUTH, "bad-note-claim-house-closed");
    }

    // REDEEM (plain): the holder signature (LASTING) before the status (-house-closed, LASTING).
    {
        const CMutableTransaction good = MakePlainRedeemTx(1, U, keyHolder, (CAmount)U);
        const CMutableTransaction bad = S3Edit<NoteRedeem>(good, [](NoteRedeem& r) { r.vchHolderSig = S3_JUNK_SIG; });
        S3Pair("REDEEM", "LASTING before LASTING", bad, good, H, U, insolvent, fnNoCoin, "bad-note-redeem-sig",
               OpStage::AUTH, "bad-note-redeem-house-closed");
    }

    // DEMAND: the holder signature (LASTING) before the status (-house-closed, LASTING).
    {
        const std::vector<unsigned char> payout = ParseHex("76a914aabbccddeeff0011223344556677889900aabbcc88ac");
        const CMutableTransaction good = MakeDemandTx(1, U, keyHolder, true, payout);
        const CMutableTransaction bad = S3Edit<NoteDemand>(good, [](NoteDemand& d) { d.vchHolderSig = S3_JUNK_SIG; });
        S3Pair("DEMAND", "LASTING before LASTING", bad, good, H, U, insolvent, fnNoCoin, "bad-note-demand-sig",
               OpStage::AUTH, "bad-note-demand-house-closed");
    }

    // LOCK: the holder signature (LASTING) before the status (-lock-house-status, CURABLE).
    {
        CHouse house = deferred;
        house.vPartner.Add(partner);
        auto lock = [&](bool fSigned) {
            NoteLock l;
            l.nHouseID = 1;
            l.nUnits = 100;
            l.vchHolderPubKey = S3Key(keyHolder);
            l.vchHolderSig = S3_JUNK_SIG;
            CMutableTransaction mtx;
            mtx.nVersion = TRANSACTION_NOTE_VERSION;
            mtx.nNoteOp = NOTE_OP_LOCK;
            mtx.vin.push_back(CTxIn(COutPoint(uint256S("5303"), 0)));
            mtx.vout.push_back(CTxOut(NOTE_DUST_VALUE, CScript() << OP_TRUE));
            mtx = C1WithM(mtx, l);
            if (fSigned) {
                BOOST_REQUIRE(keyHolder.Sign(NoteLockSigHash(CTransaction(mtx), house.houseID), l.vchHolderSig));
                mtx = C1WithM(mtx, l);
            }
            return mtx;
        };
        S3Pair("LOCK", "LASTING before CURABLE", lock(false), lock(true), H, 100, house, fnNoCoin, "bad-note-lock-sig",
               OpStage::AUTH, "bad-note-lock-house-status");
    }

    // UNLOCK: the approvers (CURABLE) before the status (-unlock-house-status, CURABLE). Its members-only rule moved
    // behind the approvers too; no pair: a members-only house never locks (LOCK refuses it), so -over-locked comes first.
    {
        CHouse house = deferred;
        house.vPartner.Add(partner);
        house.nTokenUnits = 1000;
        auto unlock = [&](const CKey& keySigns) {
            NoteUnlock u;
            u.nHouseID = 1;
            u.vUnits = {100};
            CMutableTransaction mtx;
            mtx.nVersion = TRANSACTION_NOTE_VERSION;
            mtx.nNoteOp = NOTE_OP_UNLOCK;
            mtx.vin.push_back(CTxIn(COutPoint(uint256S("5304"), 0)));
            mtx.vout.push_back(CTxOut(NOTE_DUST_VALUE, NoteScriptForPubKey(S3Key(keyHolder))));
            mtx = C1WithM(mtx, u);
            u.vApproverIndex = {0};
            u.vApproverSig.resize(1);
            BOOST_REQUIRE(keySigns.Sign(NoteUnlockSigHash(CTransaction(mtx), house.houseID), u.vApproverSig[0]));
            return C1WithM(mtx, u);
        };
        S3Pair("UNLOCK", "CURABLE before CURABLE", unlock(keyOther), unlock(keyApprover), H, 0, house, fnNoCoin,
               "bad-note-unlock-approver", OpStage::AUTH, "bad-note-unlock-house-status");
    }

    // SWAP: the holder signature (LASTING) before the clock, the status (-house-closed, LASTING) and the units
    // (-units, CURABLE), which moved with the status: a closed house's swap is refused for good, whatever its units.
    {
        CUnitsView units(nullptr);
        CChainClock clock;
        clock.nHeight = (uint32_t)H - 1;
        clock.nMonoTime = clock.nActiveTime = 1000 * 86400;
        units.Put(ChainClockKey(), clock);
        ReadViewScope scope(&units);
        auto swap = [&](bool fSigned, uint64_t nUnits) {
            NoteSwap sw;
            sw.nHouseID = 1;
            sw.nUnits = nUnits;
            sw.vchHolderPubKey = S3Key(keyHolder);
            sw.vchHolderSig = S3_JUNK_SIG;
            sw.hashLock = uint256S("5a");
            CMutableTransaction mtx;
            mtx.nVersion = TRANSACTION_NOTE_VERSION;
            mtx.nNoteOp = NOTE_OP_SWAP;
            mtx.vin.push_back(CTxIn(COutPoint(uint256S("5305"), 0)));
            mtx = C1WithM(mtx, sw);
            if (fSigned) {
                BOOST_REQUIRE(keyHolder.Sign(NoteSwapSigHash(CTransaction(mtx)), sw.vchHolderSig));
                mtx = C1WithM(mtx, sw);
            }
            return mtx;
        };
        S3Pair("SWAP at a closed house", "LASTING before LASTING", swap(false, U), swap(true, U), H, U, insolvent,
               fnNoCoin, "bad-note-swap-sig", OpStage::AUTH, "bad-note-swap-house-closed");
        S3Pair("SWAP of the wrong units", "LASTING before CURABLE", swap(false, U + 1), swap(true, U + 1), H, U, open,
               fnNoCoin, "bad-note-swap-sig", OpStage::AUTH, "bad-note-swap-units");
    }

    // The swap records' ops read the clock after their decode (each arm's GUARD), not before it.
    {
        CUnitsView units(nullptr);   // no clock record
        ReadViewScope scope(&units);
        NoteSwapDone d;
        d.nHouseID = 1;
        d.hashLock = uint256S("5a");
        CMutableTransaction good;
        good.nVersion = TRANSACTION_NOTE_VERSION;
        good.nNoteOp = NOTE_OP_SWAP_DONE;
        good.vin.push_back(CTxIn(COutPoint(uint256S("5306"), 0)));
        good = C1WithM(good, d);
        CMutableTransaction bad = good;
        bad.vchNotePayload = {0x01};
        S3Pair("SWAP_DONE", "LASTING before CURABLE", bad, good, H, 0, open, fnNoCoin, "bad-note-swap-done-payload",
               OpStage::BYTES, "bad-note-swap-noclock");
    }
}

// The demand-side arms: PROTEST and the discharge (3.1.5).
BOOST_AUTO_TEST_CASE(rulea_s3_moved_reasons_of_protest_and_discharge)
{
    const Nt31Demand d(7, 1000, 10000);
    const CKey keyRate = S3NewKey(), keyOther = S3NewKey();
    const std::vector<unsigned char> vchRate = S3Key(keyRate), vchOther = S3Key(keyOther);

    // PROTEST: the coin pass, the priors and the holder signature (LASTING) before the status (-protest-status) and
    // the window (-protest-early), both CURABLE.
    {
        const int H = (int)d.Lapse() + 5;
        const CHouse open = MakeOpenHouse(1, H, 100 * d.nCoin);
        const CHouse deferred = S3With(open, HOUSE_STATUS_DEFERRED, (uint32_t)H - 10);
        const CMutableTransaction good = d.Protest(deferred);
        const CMutableTransaction bad = S3Edit<NoteProtest>(good, [](NoteProtest& p) { p.vchHolderSig = S3_JUNK_SIG; });
        S3Pair("PROTEST at a Deferred house", "LASTING before CURABLE", bad, good, H, d.nCoin, deferred, d.Coin_(false),
               "bad-note-protest-sig", OpStage::AUTH, "bad-note-protest-status");
        const int hEarly = (int)d.Lapse() - 2;
        const CHouse openEarly = MakeOpenHouse(1, hEarly, 100 * d.nCoin);
        const CMutableTransaction goodEarly = d.Protest(openEarly);
        const CMutableTransaction badEarly = S3Edit<NoteProtest>(goodEarly, [](NoteProtest& p) { p.vchHolderSig = S3_JUNK_SIG; });
        S3Pair("PROTEST inside the window", "LASTING before CURABLE", badEarly, goodEarly, hEarly, d.nCoin, openEarly,
               d.Coin_(false), "bad-note-protest-sig", OpStage::AUTH, "bad-note-protest-early");
    }

    const int H = (int)d.Lapse() - 2;   // inside the window
    const CHouse open = MakeOpenHouse(1, H, 100 * d.nCoin);
    const CHouse insolvent = S3With(open, HOUSE_STATUS_INSOLVENT);
    const CMutableTransaction base = d.SelfPayOne(true, H, open);   // a discharge without the house's authorisation
    auto authed = [&](const std::vector<unsigned char>& vchNamed, const CKey& keySigns) {
        CMutableTransaction m = S3Edit<NoteRedeem>(base, [&](NoteRedeem& r) { r.vchHolderPubKey = vchNamed; });
        NoteRedeem r;
        BOOST_REQUIRE(DecodeNotePayload(m.vchNotePayload, r));
        BOOST_REQUIRE(keySigns.Sign(NoteDischargeHouseSigHash(CTransaction(m), open.houseID), r.vchHolderSig));
        return C1WithM(m, r);
    };
    CUnitsView units(nullptr);
    units.Put(RateKeyKey(1), vchRate);
    ReadViewScope scope(&units);

    // With the house's authorisation: its key (-house-key, CURABLE: a SETKEY race) and its signature (-house-auth,
    // LASTING) before the status (-house-closed, LASTING). The first pair is LASTING behind CURABLE: the wallet re-reads
    // the house's status on that reason (wallet_tests).
    S3Pair("discharge with another key", "CURABLE before LASTING", authed(vchOther, keyOther), authed(vchRate, keyRate),
           H, d.nCoin, insolvent, d.Coin_(false), "bad-note-redeem-discharge-house-key", OpStage::AUTH,
           "bad-note-redeem-house-closed");
    S3Pair("discharge signed by another key", "LASTING before LASTING", authed(vchRate, keyOther),
           authed(vchRate, keyRate), H, d.nCoin, insolvent, d.Coin_(false), "bad-note-redeem-discharge-house-auth",
           OpStage::AUTH, "bad-note-redeem-house-closed");

    // Each entry's payout script is compared from the bytes alone (BYTES), before the house is read.
    {
        CMutableTransaction bad = base;
        bad.vout[0].scriptPubKey = CScript() << OP_TRUE;
        S3Pair("discharge paying another script", "LASTING before LASTING", bad, base, H, d.nCoin, insolvent,
               d.Coin_(false), "bad-note-redeem-discharge-payout-script", OpStage::BYTES, "bad-note-redeem-house-closed");
    }

    // The NONE form: the rate (-rate, CURABLE) before the pre-auth verifies (-sig-invalid, LASTING). LASTING behind
    // CURABLE: the wallet verifies each demand's pre-auth before it takes the demand (wallet_tests). The token freezes
    // (-token-frozen, CURABLE) sit there too, read with the rate in GUARD.
    {
        auto bad = [&](uint64_t nRate) {
            return S3Edit<NoteRedeem>(base, [&](NoteRedeem& r) {
                r.nRateNamed = nRate;
                r.vDischarge[0].vchPreAuthSig = S3_JUNK_SIG;
            });
        };
        S3Pair("discharge at a stale rate", "CURABLE before LASTING", bad(999), bad(0), H, d.nCoin, open, d.Coin_(false),
               "bad-note-redeem-rate", OpStage::GUARD, "bad-note-redeem-discharge-sig-invalid");
    }
}

// The token freezes' pair (draft 4 A): a choice discharge delivering a frozen token (-token-frozen, CURABLE, GUARD) with
// a bad pre-auth (-sig-invalid, LASTING, WORK) is refused at the freeze, on both paths; before S3, at the pre-auth.
// LASTING behind CURABLE: the wallet verifies each demand's pre-auth before it takes the demand (wallet_tests). The
// pre-auth alone still refuses it, and with neither it is valid.
BOOST_AUTO_TEST_CASE(rulea_s3_frozen_token_before_the_pre_auth)
{
    const GuDischargeScene sc;
    const int H = sc.H;
    const uint64_t U = sc.U;
    GuSwitch sw(0);
    CUnitsView units(nullptr);
    GuUnits(units, H, GU_ADDED + 31 * GU_DAY);
    ReadViewScope scope(&units);
    const DemandTokenChoice gold = GuChoice(ISSUED_KIND_GOLD_MG, {GU_GOLD});
    const uint32_t D = H - 3;
    const Coin custody = [&] {
        Coin c(CTxOut(NOTE_DUST_VALUE, TestCustody(sc.vchKey, ChoiceDemandId(U, sc.payout, gold))), 100, false, false,
               false, uint256());
        c.SetNote(1, U, NoteDemandTag(D, NOTE_DEMAND_MODE_PREAUTH));
        return c;
    }();
    auto fnCoins = [&](bool fFrozen) {
        const Coin tok = GuTokenCoin(GU_GOLD, U, fFrozen ? 1 : 0);
        return std::function<bool(const COutPoint&, Coin&)>([tok, custody](const COutPoint& o, Coin& c) {
            c = o == GU_TOKEN_IN ? tok : custody;
            return true;
        });
    };
    const CMutableTransaction good = sc.Tx(gold, 0, GU_GOLD, U);
    const CMutableTransaction bad = S3Edit<NoteRedeem>(good, [](NoteRedeem& r) {
        r.vDischarge[0].vchPreAuthSig = S3_JUNK_SIG;
    });
    BOOST_REQUIRE_EQUAL(S3Check(good, H, U, sc.house, fnCoins(false), OpPath::BLOCK).strReason, "");
    for (const OpPath path : {OpPath::BLOCK, OpPath::ATMP}) {
        const S3Verdict v = S3Check(bad, H, U, sc.house, fnCoins(true), path);
        BOOST_CHECK_EQUAL(v.strReason, "bad-note-redeem-discharge-token-frozen");
        BOOST_CHECK_EQUAL(std::string(S3StageName(v.counts.refusedAt)), "GUARD");
        BOOST_CHECK_EQUAL(v.nDoS, path == OpPath::BLOCK ? 100 : 0);
    }
    BOOST_CHECK_EQUAL(S3Check(good, H, U, sc.house, fnCoins(true), OpPath::BLOCK).strReason,
                      "bad-note-redeem-discharge-token-frozen");
    const S3Verdict vAlone = S3Check(bad, H, U, sc.house, fnCoins(false), OpPath::BLOCK);
    BOOST_CHECK_EQUAL(vAlone.strReason, "bad-note-redeem-discharge-sig-invalid");
    BOOST_CHECK_EQUAL(std::string(S3StageName(vAlone.counts.refusedAt)), "WORK");
}

// The rest of S3's moved pairs in the note arms, found by comparing each arm's check order with master's (2f6d358d).
// Each runs a tx that fails both checks on the block and mempool paths (S3Pair: the reason now, its stage) and shows the
// displaced check alone still refuses. Wallet classes are named per pair (wallet_tests' rulea_s3_moved_pairs_wallet_classes
// asserts them); none of these puts a LASTING reason behind a CURABLE one.
namespace {
/** S3Pair where the two txs run against different coins (the first check's failure is in the coins). */
void S3PairCoins(const std::string& strCase, const char* pszClasses, const CMutableTransaction& mtxBoth,
                 const std::function<bool(const COutPoint&, Coin&)>& fnBoth, const CMutableTransaction& mtxSecond,
                 const std::function<bool(const COutPoint&, Coin&)>& fnSecond, int nHeight, uint64_t nUnitsIn,
                 const CHouse& house, const std::string& strFirst, OpStage stageFirst, const std::string& strDisplaced)
{
    for (const OpPath path : {OpPath::BLOCK, OpPath::ATMP}) {
        const std::string strPath = path == OpPath::BLOCK ? "block" : "mempool";
        const S3Verdict v = S3Check(mtxBoth, nHeight, nUnitsIn, house, fnBoth, path);
        BOOST_CHECK_MESSAGE(v.strReason == strFirst, "S3 " + strCase + " (" + strPath + "): refused " + v.strReason +
                            ", want " + strFirst + " (before S3: " + strDisplaced + "; " + pszClasses + ")");
        BOOST_CHECK_MESSAGE(v.counts.refusedAt == stageFirst, "S3 " + strCase + " (" + strPath + "): refused in " +
                            S3StageName(v.counts.refusedAt) + ", want " + S3StageName(stageFirst));
    }
    BOOST_CHECK_MESSAGE(S3Check(mtxSecond, nHeight, nUnitsIn, house, fnSecond, OpPath::BLOCK).strReason == strDisplaced,
                        "S3 " + strCase + ": the displaced check alone must refuse " + strDisplaced);
}
template <typename P>
std::vector<unsigned char> S3Encode(const P& p)
{
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << p;
    return std::vector<unsigned char>(ss.begin(), ss.end());
}
} // namespace

// A discharge's payout scripts are compared from the bytes alone (BYTES), before every other check of the op. Before S3
// the compare sat in the floor loop (WORK), after the house read, the house's authorisation, the input pass, the status,
// the freezes, the rate and the pre-auths. -payout-script is LASTING, so no pair here is LASTING behind CURABLE.
BOOST_AUTO_TEST_CASE(rulea_s3_discharge_payout_script_comes_first)
{
    const Nt31Demand d(9, 1000, 10000);
    const int H = (int)d.Lapse() - 2;   // inside the window: no interest yet
    const CHouse open = MakeOpenHouse(1, H, 100 * d.nCoin);
    CHouse elsewhere = open;
    elsewhere.nHouseID = 2;             // the getter knows house 2 only: house 1 is unknown
    const CKey keyRate = S3NewKey(), keyOther = S3NewKey();
    const std::vector<unsigned char> vchRate = S3Key(keyRate), vchOther = S3Key(keyOther);
    CUnitsView units(nullptr);
    units.Put(RateKeyKey(1), vchRate);
    ReadViewScope scope(&units);
    const CMutableTransaction base = d.SelfPayOne(true, H, open);
    BOOST_REQUIRE_EQUAL(S3Check(base, H, d.nCoin, open, d.Coin_(false), OpPath::BLOCK).strReason, "");
    auto wrongScript = [](CMutableTransaction m) {
        m.vout[0].scriptPubKey = CScript() << OP_TRUE;
        return m;
    };
    auto authedOn = [&](const CMutableTransaction& mIn, const std::vector<unsigned char>& vchNamed, const CKey& keySigns) {
        CMutableTransaction m = S3Edit<NoteRedeem>(mIn, [&](NoteRedeem& r) { r.vchHolderPubKey = vchNamed; });
        NoteRedeem r;
        BOOST_REQUIRE(DecodeNotePayload(m.vchNotePayload, r));
        BOOST_REQUIRE(keySigns.Sign(NoteDischargeHouseSigHash(CTransaction(m), open.houseID), r.vchHolderSig));
        return C1WithM(m, r);
    };
    const std::string PAYOUT = "bad-note-redeem-discharge-payout-script";
    // Each displaced check: a change to the tx (applied after the wrong script, then the house's signature if any), the
    // house and the coins it runs against, its reason and the pair's classes.
    struct Row {
        std::string strCase;
        std::function<CMutableTransaction(const CMutableTransaction&)> fnEdit;
        const CHouse* pHouse;
        std::function<bool(const COutPoint&, Coin&)> fnCoin;
        uint64_t nUnitsIn;
        std::string strDisplaced;
        const char* pszClasses;
    };
    const auto same = [](const CMutableTransaction& m) { return m; };
    const COutPoint inA(uint256S("31c1"), 0), inB(uint256S("31c2"), 0);
    const auto fnMixed = [&](const COutPoint& o, Coin& c) {
        return o == inB ? ServeCoin(1, d.nCoin, NoteDemandTag(d.nDemandH + 1, NOTE_DEMAND_MODE_PREAUTH), d.Custody())(o, c)
                        : d.Coin_(false)(o, c);
    };
    const std::vector<Row> rows = {
        {"at an unknown house", same, &elsewhere, d.Coin_(false), d.nCoin, "bad-note-unknown-house",
         "LASTING before CURABLE"},
        {"named with another key", [&](const CMutableTransaction& m) { return authedOn(m, vchOther, keyOther); }, &open,
         d.Coin_(false), d.nCoin, "bad-note-redeem-discharge-house-key", "LASTING before CURABLE"},
        {"signed by another key", [&](const CMutableTransaction& m) { return authedOn(m, vchRate, keyOther); }, &open,
         d.Coin_(false), d.nCoin, "bad-note-redeem-discharge-house-auth", "LASTING before LASTING"},
        {"burning a stranger's custody", same, &open,
         ServeCoin(1, d.nCoin, d.Tag(false), TestCustody(vchOther, d.id)), d.nCoin, "bad-note-redeem-discharge-custody",
         "LASTING before LASTING"},
        {"burning coins of two demand heights",
         [&](const CMutableTransaction& m) { CMutableTransaction r = m; r.vin.push_back(CTxIn(inB)); return r; }, &open,
         fnMixed, 2 * d.nCoin, "bad-note-redeem-discharge-mixed-demand", "LASTING before LASTING"},
        {"burning more than its vector",
         [](const CMutableTransaction& m) {
             return S3Edit<NoteRedeem>(m, [](NoteRedeem& r) { r.vDischarge[0].vPreAuthUnits = {1, 1}; });
         }, &open, d.Coin_(false), d.nCoin, "bad-note-redeem-discharge-sum", "LASTING before LASTING"},
        // Unreachable in a block (tx_verify refuses a discharge burning a coin that isn't pre-auth); the checker's order.
        {"burning an undemanded coin", same, &open, ServeCoin(1, d.nCoin, 0, d.Custody()), d.nCoin,
         "bad-note-redeem-discharge-not-preauth", "LASTING before LASTING"},
        {"at a stale rate",
         [](const CMutableTransaction& m) { return S3Edit<NoteRedeem>(m, [](NoteRedeem& r) { r.nRateNamed = 999; }); },
         &open, d.Coin_(false), d.nCoin, "bad-note-redeem-rate", "LASTING before CURABLE"},
        {"with a bad pre-auth",
         [](const CMutableTransaction& m) {
             return S3Edit<NoteRedeem>(m, [](NoteRedeem& r) { r.vDischarge[0].vchPreAuthSig = S3_JUNK_SIG; });
         }, &open, d.Coin_(false), d.nCoin, "bad-note-redeem-discharge-sig-invalid", "LASTING before LASTING"},
    };
    for (const Row& r : rows) {
        const CMutableTransaction both = r.fnEdit(wrongScript(base)), second = r.fnEdit(base);
        S3Pair("discharge paying another script, " + r.strCase, r.pszClasses, both, second, H, r.nUnitsIn, *r.pHouse,
               r.fnCoin, PAYOUT, OpStage::BYTES, r.strDisplaced);
    }
    // No rate at all (-no-rate, CURABLE), the same helper as -rate: the unit tests' rate off for this pair.
    {
        HouseRateScope noRate(0);
        S3Pair("discharge paying another script, with no rate", "LASTING before CURABLE", wrongScript(base), base, H,
               d.nCoin, open, d.Coin_(false), PAYOUT, OpStage::BYTES, "bad-note-redeem-no-rate");
    }

    // Two entries, the first paid short and the second to another script. Before S3 the floor loop reached the first
    // entry's floor (-interest-short, CURABLE) before the second entry's script; every other refusal in that loop (the
    // token checks of a choice discharge) sat at the same place, so the one pair stands for them.
    {
        const Nt31Demand d2(10, 1000, 10000);
        auto entry = [](const Nt31Demand& x) {
            NoteDischargeEntry e;
            e.demandId = x.id;
            e.vchHolderPubKey = x.vchKey;
            e.vPreAuthUnits = {x.nCoin, x.nCoin};
            e.vchPayoutScript = x.payout;
            BOOST_REQUIRE(x.key.Sign(NotePreAuthSigHash(1, e.vPreAuthUnits, x.payout, x.id), e.vchPreAuthSig));
            return e;
        };
        const NoteDischargeEntry e1 = entry(d), e2 = entry(d2);
        const bool fFirst = e1.demandId < e2.demandId;   // MakeBatchDischarge sorts the entries by id
        const Nt31Demand& dA = fFirst ? d : d2;          // the entry at vout[0]
        const auto fnTwo = [&](const COutPoint& o, Coin& c) {
            return o == inA ? dA.Coin_(false)(o, c) : (fFirst ? d2 : d).Coin_(false)(o, c);
        };
        const CMutableTransaction two = MakeBatchDischarge({e1, e2}, {inA, inB}, {d.Floor(H), d2.Floor(H)});
        BOOST_REQUIRE_EQUAL(S3Check(two, H, 2 * d.nCoin, open, fnTwo, OpPath::BLOCK).strReason, "");
        CMutableTransaction second = two;
        second.vout[0].nValue -= 1;
        CMutableTransaction both = second;
        both.vout[1].scriptPubKey = CScript() << OP_TRUE;
        S3Pair("discharge paying its second entry to another script, its first short", "LASTING before CURABLE", both,
               second, H, 2 * d.nCoin, open, fnTwo, PAYOUT, OpStage::BYTES, "bad-note-redeem-interest-short");
    }
}

// A choice discharge before the gold and USD switch (-choice-not-yet, CURABLE: valid from it) is refused from its bytes
// alone (BYTES), before the house is read (-unknown-house, CURABLE). With the switch on, the unknown house refuses it.
// And its payout script (-payout-script, LASTING, BYTES) before a frozen token it delivers (-token-frozen, CURABLE).
BOOST_AUTO_TEST_CASE(rulea_s3_choice_discharge_pairs)
{
    const GuDischargeScene sc;
    CHouse elsewhere = sc.house;
    elsewhere.nHouseID = 2;
    GuSwitch sw(0);
    CUnitsView units(nullptr);
    GuUnits(units, sc.H, GU_ADDED + 31 * GU_DAY);
    ReadViewScope scope(&units);
    const DemandTokenChoice gold = GuChoice(ISSUED_KIND_GOLD_MG, {GU_GOLD});
    const CMutableTransaction tx = sc.Tx(gold, 0, GU_GOLD, sc.U);
    {
        GuSwitch before(sc.H + 1);
        for (const OpPath path : {OpPath::BLOCK, OpPath::ATMP}) {
            const S3Verdict v = S3Check(tx, sc.H, sc.U, elsewhere, fnNoCoin, path);
            BOOST_CHECK_EQUAL(v.strReason, "bad-note-redeem-discharge-choice-not-yet");
            BOOST_CHECK_EQUAL(std::string(S3StageName(v.counts.refusedAt)), "BYTES");
        }
    }
    BOOST_CHECK_EQUAL(S3Check(tx, sc.H, sc.U, elsewhere, fnNoCoin, OpPath::BLOCK).strReason, "bad-note-unknown-house");

    const uint32_t D = sc.H - 3;
    const Coin custody = [&] {
        Coin c(CTxOut(NOTE_DUST_VALUE, TestCustody(sc.vchKey, ChoiceDemandId(sc.U, sc.payout, gold))), 100, false, false,
               false, uint256());
        c.SetNote(1, sc.U, NoteDemandTag(D, NOTE_DEMAND_MODE_PREAUTH));
        return c;
    }();
    const Coin frozen = GuTokenCoin(GU_GOLD, sc.U, 1);
    const std::function<bool(const COutPoint&, Coin&)> fnFrozen = [&](const COutPoint& o, Coin& c) {
        c = o == GU_TOKEN_IN ? frozen : custody;
        return true;
    };
    CMutableTransaction wrong = tx;
    wrong.vout[0].scriptPubKey = CScript() << OP_TRUE;
    S3Pair("choice discharge paying another script, delivering a frozen token", "LASTING before CURABLE", wrong, tx,
           sc.H, sc.U, sc.house, fnFrozen, "bad-note-redeem-discharge-payout-script", OpStage::BYTES,
           "bad-note-redeem-discharge-token-frozen");
}

// The discharge's input pass (custody, one demand height per entry, the sums, pre-auth coins only: all LASTING) runs
// before the status (-house-closed, LASTING) now, after the house's authorisation in AUTH.
BOOST_AUTO_TEST_CASE(rulea_s3_discharge_input_pass_before_the_status)
{
    const Nt31Demand d(11, 1000, 10000);
    const int H = (int)d.Lapse() - 2;
    const CHouse insolvent = S3With(MakeOpenHouse(1, H, 100 * d.nCoin), HOUSE_STATUS_INSOLVENT);
    CUnitsView units(nullptr);
    ReadViewScope scope(&units);
    const CMutableTransaction base = d.SelfPayOne(true, H, MakeOpenHouse(1, H, 100 * d.nCoin));
    const COutPoint inB(uint256S("31c2"), 0);
    CMutableTransaction twoIn = base;
    twoIn.vin.push_back(CTxIn(inB));
    const auto fnMixed = [&](const COutPoint& o, Coin& c) {
        return o == inB ? ServeCoin(1, d.nCoin, NoteDemandTag(d.nDemandH + 1, NOTE_DEMAND_MODE_PREAUTH), d.Custody())(o, c)
                        : d.Coin_(false)(o, c);
    };
    const CMutableTransaction overSum =
        S3Edit<NoteRedeem>(base, [](NoteRedeem& r) { r.vDischarge[0].vPreAuthUnits = {1, 1}; });
    const auto fnStranger = ServeCoin(1, d.nCoin, d.Tag(false), TestCustody(S3Key(S3NewKey()), d.id));
    const auto fnUndemanded = ServeCoin(1, d.nCoin, 0, d.Custody());
    // At the closed house, each with its displaced check alone: the good inputs (the status refuses it).
    S3PairCoins("discharge burning a stranger's custody", "LASTING before LASTING", base, fnStranger, base,
                d.Coin_(false), H, d.nCoin, insolvent, "bad-note-redeem-discharge-custody", OpStage::AUTH,
                "bad-note-redeem-house-closed");
    S3PairCoins("discharge burning coins of two demand heights", "LASTING before LASTING", twoIn, fnMixed, twoIn,
                d.Coin_(false), H, 2 * d.nCoin, insolvent, "bad-note-redeem-discharge-mixed-demand", OpStage::AUTH,
                "bad-note-redeem-house-closed");
    S3Pair("discharge burning more than its vector", "LASTING before LASTING", overSum, base, H, d.nCoin, insolvent,
           d.Coin_(false), "bad-note-redeem-discharge-sum", OpStage::AUTH, "bad-note-redeem-house-closed");
    // Unreachable in a block (tx_verify refuses a discharge burning a coin that isn't pre-auth); the checker's order.
    S3PairCoins("discharge burning an undemanded coin", "LASTING before LASTING", base, fnUndemanded, base,
                d.Coin_(false), H, d.nCoin, insolvent, "bad-note-redeem-discharge-not-preauth", OpStage::AUTH,
                "bad-note-redeem-house-closed");
}

// PROTEST: the tag (LASTING), the queue coins and the priors (both CURABLE), all in AUTH, before the status
// (-protest-status, CURABLE); the priors before the window (-protest-early, CURABLE). DEMAND: the holder signature
// (LASTING) before each status-keyed mode rule (all CURABLE). UNLOCK: the units over the locked total (-over-locked,
// CURABLE) before the status (-unlock-house-status, CURABLE).
BOOST_AUTO_TEST_CASE(rulea_s3_protest_demand_unlock_remaining_pairs)
{
    const Nt31Demand d(12, 1000, 10000);
    {
        const int H = (int)d.Lapse() + 5;
        const CHouse open = MakeOpenHouse(1, H, 100 * d.nCoin);
        const CHouse deferred = S3With(open, HOUSE_STATUS_DEFERRED, (uint32_t)H - 10);
        const CMutableTransaction good = d.Protest(deferred);
        auto edit = [](const CMutableTransaction& m, const std::function<void(NoteProtest&)>& fn) {
            return S3Edit<NoteProtest>(m, fn);
        };
        const CMutableTransaction prior = edit(good, [](NoteProtest& p) { p.nPrevProtestOpen += 1; });
        const CMutableTransaction tag = edit(good, [](NoteProtest& p) { p.nDemandTag = NOTE_DEMAND_PROTESTED_BIT; });
        // The status alone: the good protest at the Deferred house (the pair's second tx is the one failing only it).
        BOOST_REQUIRE_EQUAL(S3Check(good, H, d.nCoin, deferred, d.Coin_(false), OpPath::BLOCK).strReason,
                            "bad-note-protest-status");
        S3Pair("PROTEST with stale priors at a Deferred house", "CURABLE before CURABLE", prior, good, H, d.nCoin,
               deferred, d.Coin_(false), "bad-note-protest-prior", OpStage::AUTH, "bad-note-protest-status");
        // Unreachable in a block (tx_verify pins the tag to the coins'); the checker's order.
        S3Pair("PROTEST naming no demand at a Deferred house", "LASTING before CURABLE", tag, good, H, d.nCoin, deferred,
               d.Coin_(false), "bad-note-protest-tag", OpStage::AUTH, "bad-note-protest-status");
        const int hEarly = (int)d.Lapse() - 2;
        const CHouse openEarly = MakeOpenHouse(1, hEarly, 100 * d.nCoin);
        const CMutableTransaction goodEarly = d.Protest(openEarly);
        S3Pair("PROTEST with stale priors inside the window", "CURABLE before CURABLE",
               edit(goodEarly, [](NoteProtest& p) { p.nPrevProtestOpen += 1; }), goodEarly, hEarly, d.nCoin, openEarly,
               d.Coin_(false), "bad-note-protest-prior", OpStage::AUTH, "bad-note-protest-early");
    }
    {
        const int H = 5000;
        const uint64_t U = 1000000;
        const CKey key = S3NewKey();
        const CHouse open = MakeOpenHouse(1, H, 2 * U);
        const CHouse deferred = S3With(open, HOUSE_STATUS_DEFERRED, (uint32_t)H - 10);
        const std::vector<unsigned char> payout = ParseHex("76a914aabbccddeeff0011223344556677889900aabbcc88ac");
        auto junk = [](const CMutableTransaction& m) {
            return S3Edit<NoteDemand>(m, [](NoteDemand& x) { x.vchHolderSig = S3_JUNK_SIG; });
        };
        const CMutableTransaction preauth = MakeDemandTx(1, U, key, true, payout);
        const CMutableTransaction plain = MakeDemandTx(1, U, key, false, {});
        const CMutableTransaction queue = MakeDemandTx(1, U, key, true, payout, true, true, true);
        S3Pair("DEMAND pre-auth at a Deferred house", "LASTING before CURABLE", junk(preauth), preauth, H, U, deferred,
               fnNoCoin, "bad-note-demand-sig", OpStage::AUTH, "bad-note-demand-preauth-queue-required");
        S3Pair("DEMAND plain at an Open house", "LASTING before CURABLE", junk(plain), plain, H, U, open, fnNoCoin,
               "bad-note-demand-sig", OpStage::AUTH, "bad-note-demand-preauth-required");
        S3Pair("DEMAND queue at an Open house", "LASTING before CURABLE", junk(queue), queue, H, U, open, fnNoCoin,
               "bad-note-demand-sig", OpStage::AUTH, "bad-note-demand-queue-not-deferred");
    }
    {
        const int H = 5000;
        const CKey keyHolder = S3NewKey(), keyApprover = S3NewKey();
        CHouse house = S3With(MakeOpenHouse(1, H, 2000000), HOUSE_STATUS_DEFERRED, (uint32_t)H - 10);
        HousePartner partner;
        partner.vchPubKey = S3Key(keyApprover);
        partner.amountPledge = COIN;
        partner.status = HOUSE_PARTNER_ACTIVE;
        house.vPartner.Add(partner);
        house.nTokenUnits = 1000;
        auto unlock = [&](uint64_t nUnits) {
            NoteUnlock u;
            u.nHouseID = 1;
            u.vUnits = {nUnits};
            CMutableTransaction mtx;
            mtx.nVersion = TRANSACTION_NOTE_VERSION;
            mtx.nNoteOp = NOTE_OP_UNLOCK;
            mtx.vin.push_back(CTxIn(COutPoint(uint256S("5307"), 0)));
            mtx.vout.push_back(CTxOut(NOTE_DUST_VALUE, NoteScriptForPubKey(S3Key(keyHolder))));
            mtx = C1WithM(mtx, u);
            u.vApproverIndex = {0};
            u.vApproverSig.resize(1);
            BOOST_REQUIRE(keyApprover.Sign(NoteUnlockSigHash(CTransaction(mtx), house.houseID), u.vApproverSig[0]));
            return C1WithM(mtx, u);
        };
        S3Pair("UNLOCK over the locked total at a Deferred house", "CURABLE before CURABLE", unlock(1001), unlock(100), H,
               0, house, fnNoCoin, "bad-note-unlock-over-locked", OpStage::AUTH, "bad-note-unlock-house-status");
    }
}

// The swap ops read the chain clock as each arm enters GUARD, after its decode (and a SWAP's holder signature). Before
// S3 the clock was read once, before every swap arm, so a node missing its clock record refused any swap op with
// -swap-noclock (no score: the node's own damage) whatever was wrong with it. Each arm's undecodable payload (LASTING)
// and a SWAP's bad signature (LASTING) now come first, scored as their class.
BOOST_AUTO_TEST_CASE(rulea_s3_swap_arms_decode_before_the_clock)
{
    const int H = 5000;
    const uint64_t U = 1000000;
    const CHouse open = MakeOpenHouse(1, H, 2 * U);
    CUnitsView units(nullptr);   // no clock record
    ReadViewScope scope(&units);
    auto opTx = [](uint8_t nOp, const std::vector<unsigned char>& vchPayload) {
        CMutableTransaction mtx;
        mtx.nVersion = TRANSACTION_NOTE_VERSION;
        mtx.nNoteOp = nOp;
        mtx.vin.push_back(CTxIn(COutPoint(uint256S("5308"), 0)));
        mtx.vchNotePayload = vchPayload;
        return mtx;
    };
    NoteSwapPay pay;
    pay.nHouseID = 1;
    NoteSwapClaim claim;
    claim.nHouseID = 1;
    NoteSwapExpire expire;
    expire.nHouseID = 1;
    NoteSwapProtest protest;
    protest.nHouseID = 1;
    struct Arm { const char* pszName; uint8_t nOp; std::vector<unsigned char> vchGood; std::string strPayload; };
    const std::vector<Arm> arms = {
        {"SWAP_PAY", NOTE_OP_SWAP_PAY, S3Encode(pay), "bad-note-swap-pay-payload"},
        {"SWAP_CLAIM", NOTE_OP_SWAP_CLAIM, S3Encode(claim), "bad-note-swap-claim-payload"},
        {"SWAP_EXPIRE", NOTE_OP_SWAP_EXPIRE, S3Encode(expire), "bad-note-swap-expire-payload"},
        {"SWAP_PROTEST", NOTE_OP_SWAP_PROTEST, S3Encode(protest), "bad-note-swap-protest-payload"},
    };
    for (const Arm& a : arms)
        S3Pair(a.pszName, "LASTING before CURABLE", opTx(a.nOp, {0x01}), opTx(a.nOp, a.vchGood), H, 0, open, fnNoCoin,
               a.strPayload, OpStage::BYTES, "bad-note-swap-noclock");
    // SWAP: its payload, then its holder signature, before the clock.
    const CKey keyHolder = S3NewKey();
    NoteSwap sw;
    sw.nHouseID = 1;
    sw.nUnits = U;
    sw.vchHolderPubKey = S3Key(keyHolder);
    sw.vchHolderSig = S3_JUNK_SIG;
    sw.hashLock = uint256S("5b");
    CMutableTransaction bad = opTx(NOTE_OP_SWAP, {});
    bad = C1WithM(bad, sw);
    CMutableTransaction good = bad;
    BOOST_REQUIRE(keyHolder.Sign(NoteSwapSigHash(CTransaction(good)), sw.vchHolderSig));
    good = C1WithM(good, sw);
    S3Pair("SWAP with a bad payload", "LASTING before CURABLE", opTx(NOTE_OP_SWAP, {0x01}), good, H, U, open, fnNoCoin,
           "bad-note-swap-payload", OpStage::BYTES, "bad-note-swap-noclock");
    S3Pair("SWAP with a bad signature", "LASTING before CURABLE", bad, good, H, U, open, fnNoCoin, "bad-note-swap-sig",
           OpStage::AUTH, "bad-note-swap-noclock");
}

// NT4-5: a bad house-authorisation signature on a discharge scores as the refusals around it, never as state-independent
// (its digest commits to the house's dense id, which a reorg can remap): 0 on the mempool's paths, 100 in a block.
// Class STATE.
BOOST_AUTO_TEST_CASE(rulea_s3_nt4_5_bad_house_auth_scores_by_path)
{
    const Nt31Demand d(8, 1000, 10000);
    const int H = (int)d.Lapse() - 2;
    const CHouse open = MakeOpenHouse(1, H, 100 * d.nCoin);
    const CKey keyRate = S3NewKey(), keyOther = S3NewKey();
    const std::vector<unsigned char> vchRate = S3Key(keyRate);
    CMutableTransaction m = S3Edit<NoteRedeem>(d.SelfPayOne(true, H, open), [&](NoteRedeem& r) { r.vchHolderPubKey = vchRate; });
    NoteRedeem r;
    BOOST_REQUIRE(DecodeNotePayload(m.vchNotePayload, r));
    BOOST_REQUIRE(keyOther.Sign(NoteDischargeHouseSigHash(CTransaction(m), open.houseID), r.vchHolderSig));
    m = C1WithM(m, r);
    CUnitsView units(nullptr);
    units.Put(RateKeyKey(1), vchRate);
    ReadViewScope scope(&units);
    for (const OpPath path : {OpPath::ATMP, OpPath::SWEEP, OpPath::BLOCK}) {
        const S3Verdict v = S3Check(m, H, d.nCoin, open, d.Coin_(false), path);
        BOOST_CHECK_EQUAL(v.strReason, "bad-note-redeem-discharge-house-auth");
        BOOST_CHECK_EQUAL(v.nDoS, path == OpPath::BLOCK ? 100 : 0);
    }
}

// NT1-1a (3.1.5): a 400-entry discharge naming a stale rate. Every entry's pre-auth is bad, so a pre-auth verified
// before the rate would refuse it -sig-invalid: refused -rate, it ran none. With the house's authorisation it is
// refused after that one verify (its key read and signature in AUTH); without, after none (a NONE form: the rate in
// GUARD, the pre-auths in WORK). The same probe at the right rate reaches the pre-auths. Timing is reported.
BOOST_AUTO_TEST_CASE(rulea_s3_nt1_1a_stale_rate_discharge_verifies_no_pre_auth)
{
    const uint32_t N = MAX_NOTE_DISCHARGE_ENTRIES;
    const int H = 20000;
    const CKey keyBad = S3NewKey(), keyRate = S3NewKey();
    const std::vector<unsigned char> vchRate = S3Key(keyRate);
    std::vector<NoteDischargeEntry> vEntry;
    std::vector<COutPoint> vIn;
    std::map<COutPoint, Coin> mapCoin;
    for (uint32_t i = 0; i < N; i++) {
        const BatchDemand b((int)i, 1000, 10000);
        vEntry.push_back(b.Entry(&keyBad));   // signed by another key: a verify fails
        vIn.push_back(b.coin);
        mapCoin[b.coin] = b.CoinWith(b.Tag());
    }
    const CHouse house = MakeOpenHouse(1, H, 1000 * N);
    auto probe = [&](uint64_t nRate, bool fHouseAuth) {
        CMutableTransaction m = MakeBatchDischarge(vEntry, vIn, std::vector<CAmount>(N, 1000));
        m = S3Edit<NoteRedeem>(m, [&](NoteRedeem& r) {
            r.nRateNamed = nRate;
            if (fHouseAuth)
                r.vchHolderPubKey = vchRate;
        });
        if (fHouseAuth) {
            NoteRedeem r;
            BOOST_REQUIRE(DecodeNotePayload(m.vchNotePayload, r));
            BOOST_REQUIRE(keyRate.Sign(NoteDischargeHouseSigHash(CTransaction(m), house.houseID), r.vchHolderSig));
            m = C1WithM(m, r);
        }
        return m;
    };
    CUnitsView units(nullptr);
    units.Put(RateKeyKey(1), vchRate);
    ReadViewScope scope(&units);
    for (const bool fHouseAuth : {true, false}) {
        const std::string strForm = fHouseAuth ? "with the house's authorisation" : "without it (NONE)";
        const CMutableTransaction mStale = probe(999, fHouseAuth);
        std::vector<int64_t> vTime;
        S3Verdict v;
        for (int run = 0; run < 3; run++) {
            const int64_t t0 = GetTimeMicros();
            v = S3Check(mStale, H, 1000 * N, house, ServeCoins(mapCoin), OpPath::ATMP);
            vTime.push_back(GetTimeMicros() - t0);
        }
        std::sort(vTime.begin(), vTime.end());
        BOOST_CHECK_EQUAL(v.strReason, "bad-note-redeem-rate");
        BOOST_CHECK(v.counts.refusedAt == OpStage::GUARD);
        // The house's rate key is the one key read before the rate (its signature the one verify).
        BOOST_CHECK_EQUAL(v.counts.n[(int)OpStage::AUTH][(int)OpReadKind::KEY], fHouseAuth ? 1u : 0u);
        BOOST_TEST_MESSAGE(strprintf("NT1-1a: a %u-entry stale-rate discharge %s refused in %d us (min of 3)", N, strForm,
                                     vTime.front()));
        const S3Verdict vRight = S3Check(probe(0, fHouseAuth), H, 1000 * N, house, ServeCoins(mapCoin), OpPath::ATMP);
        BOOST_CHECK_EQUAL(vRight.strReason, "bad-note-redeem-discharge-sig-invalid");
        BOOST_CHECK(vRight.counts.refusedAt == OpStage::WORK);
    }
}

// RS-W1 credit #1 = notes #3 (rs wave 1 pass 1; security: Low, fixed now at Michael's yes 12-30). With the family rules on,
// a failed house's episode start S takes the oldest protested demand's lapse T, which HouseFirstLapse rebuilds from
// nProtestDemandHeight (the tag's original plain height) and the LAST reopen, instead of the lapse the protest enforced.
// Two routes: (1) a plain demand at D, the house reopened at E, the coins upgraded to QUEUE at U2 > E: PROTEST enforces
// the week from U2 (the coins' height), but T comes out E + W; (2) a protest at P after a reopen E, then a second
// DEFER and recovery R2 > P inside the episode: T falls back to D + W. Each moves S, so pledge coins in the shifted
// lookback band change sides between late money (par first) and weight in the partners' split. Either way S must be the
// lapse the protest checked: U2 + W, and E + W.
BOOST_AUTO_TEST_CASE(rsw1_credit1_episode_start_is_the_lapse_the_protest_enforced)
{
    Nt31FamilyScope family(0);
    const uint32_t D = 10000, E = 15000;
    const uint32_t W = Params().GetConsensus().nDemandWindow;
    const uint64_t U = 1000000;
    CKey key; key.MakeNewKey(true);
    const CPubKey pub = key.GetPubKey();
    const std::vector<unsigned char> vchKey(pub.begin(), pub.end());
    const auto fnCoin = [&](uint32_t nCoinHeight, uint32_t nTag) {
        return [=](const COutPoint&, Coin& coin) {
            coin = Coin(CTxOut(NOTE_DUST_VALUE, TestCustody(vchKey)), (int)nCoinHeight, false, false, false, uint256());
            coin.SetNote(1, U, nTag);
            return true;
        };
    };
    // (1) the queue upgrade
    {
        const uint32_t U2 = E + 3 * W, P = U2 + W;
        const uint32_t tagQueue = NoteDemandTag(D, NOTE_DEMAND_MODE_PREAUTH_QUEUE);
        CHouse house = MakeOpenHouse(1, (int)(E + W), 2 * U);
        house.nDeferEndedHeight = E;
        house.nLastAttestHeight = P - 2;
        BOOST_REQUIRE_EQUAL(HouseEffectiveStatus(house, (int)P), HOUSE_STATUS_OPEN);
        const CMutableTransaction pro = MakeProtestTx(1, U, key, tagQueue | NOTE_DEMAND_PROTESTED_BIT, house);
        BOOST_REQUIRE_EQUAL(CtxReject(pro, (int)(P - 1), U, house, fnCoin(U2, tagQueue)), "bad-note-protest-early");
        CHouse out; bool fChanged = false;
        BOOST_REQUIRE_EQUAL(CtxReject(pro, (int)P, U, house, fnCoin(U2, tagQueue), &out, &fChanged), "");
        BOOST_REQUIRE(fChanged && out.ProtestLive());
        BOOST_CHECK_MESSAGE(HouseFailingEpisodeStart(out, (int)P + 10) == P,
                            strprintf("RS-W1 credit #1 (queue upgrade): S = %u, the protest enforced the week from U2 = %u "
                                      "(lapse %u), E + W = %u", HouseFailingEpisodeStart(out, (int)P + 10), U2, P, E + W));
    }
    // (2) a second suspension and recovery inside the episode
    {
        const uint32_t P = E + W;
        const uint32_t tagB3 = NoteDemandTag(D, NOTE_DEMAND_MODE_PREAUTH);
        CHouse house = MakeOpenHouse(1, (int)P, 2 * U);
        house.nDeferEndedHeight = E;
        BOOST_REQUIRE_EQUAL(HouseEffectiveStatus(house, (int)P), HOUSE_STATUS_OPEN);
        const CMutableTransaction pro = MakeProtestTx(1, U, key, tagB3 | NOTE_DEMAND_PROTESTED_BIT, house);
        BOOST_REQUIRE_EQUAL(CtxReject(pro, (int)(P - 1), U, house, fnCoin(D, tagB3)), "bad-note-protest-early");
        CHouse out; bool fChanged = false;
        BOOST_REQUIRE_EQUAL(CtxReject(pro, (int)P, U, house, fnCoin(D, tagB3), &out, &fChanged), "");
        BOOST_REQUIRE(fChanged && out.ProtestLive());
        BOOST_REQUIRE_EQUAL(HouseFailingEpisodeStart(out, (int)P + 10), P);   // T = E + W = P before the second suspension
        const uint32_t nDefer = P + 20, R2 = P + 60;
        out.nLastAttestHeight = nDefer;
        HouseDeferStart(out, nDefer, true);
        HouseDeferRecovery(out, DeriveHouseClock(out, (int)R2));
        BOOST_REQUIRE_EQUAL(out.nDeferEndedHeight, R2);
        BOOST_REQUIRE(out.ProtestLive());
        BOOST_CHECK_MESSAGE(HouseFailingEpisodeStart(out, (int)R2 + 10) == P,
                            strprintf("RS-W1 credit #1 (second recovery): S = %u after a recovery at %u, the protest's "
                                      "lapse was %u (D + W = %u)", HouseFailingEpisodeStart(out, (int)R2 + 10), R2, P, D + W));
    }
}

BOOST_AUTO_TEST_SUITE_END()
