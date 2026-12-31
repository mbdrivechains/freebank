// Copyright (c) 2026 The FreeBank developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// R5-9, step R2 (D-2026-12-24-4; gateway docs/freebank/fr1/lifecycle.md §3.10): a failed house's claims paid in two
// steps, the registration. Note op 19 and deposit op 8 burn the holder's notes or one receipt and write one claim record
// keyed by the first burned outpoint; the house's count is added at the block's end. Behind the family switch.
//  - the shape (both scripts house-payable: R59-3; the 700-sat burn at vout[0]; no second OP_RETURN or family output);
//  - CheckTxInputs (the holder pin, one house, the 300-sat fee floor; escrow refused);
//  - CheckFailedClaimRegister (the switch, the house, the window, the confirmed bound, the signature; the sweep's skip);
//  - the one-step claims refused under the switch;
//  - the op-table traits; the flush gap against the smallest registration;
//  - real blocks: records and counts written; every order of a block gives the same side DBs; registrations beside a
//    slot op (TOKEN_COLLECT) on the same house; the bound reads the confirmed count; a pooled registration through the
//    stale sweep is re-checked without its signature and evicted when the window closes.

#include <chainparams.h>
#include <coins.h>
#include <consensus/merkle.h>
#include <consensus_ops.h>
#include <consensus/tx_verify.h>
#include <consensus/validation.h>
#include <damage.h>
#include <deposit.h>
#include <house.h>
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
#include <validation_credit.h>
#include <warnings.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <functional>
#include <map>
#include <random>
#include <string>
#include <tuple>
#include <vector>

namespace {

std::vector<unsigned char> FcrV(const CPubKey& p) { return std::vector<unsigned char>(p.begin(), p.end()); }
std::vector<unsigned char> FcrS(const CScript& s) { return std::vector<unsigned char>(s.begin(), s.end()); }
CScript FcrP2PKH(unsigned char c) { return CScript() << OP_DUP << OP_HASH160 << std::vector<unsigned char>(20, c) << OP_EQUALVERIFY << OP_CHECKSIG; }
CScript FcrBurn() { return CScript() << OP_RETURN; }
CScript FcrP2SH() { return CScript() << OP_HASH160 << std::vector<unsigned char>(20, 0x13) << OP_EQUAL; }
CScript FcrP2WPKH() { return CScript() << OP_0 << std::vector<unsigned char>(20, 0x11); }
CScript FcrP2WSH() { return CScript() << OP_0 << std::vector<unsigned char>(32, 0x12); }
template <typename T>
std::vector<unsigned char> FcrEnc(const T& p)
{
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << p;
    return std::vector<unsigned char>(ss.begin(), ss.end());
}

/** The family switch at height n for one test (restored after). */
struct FcrSwitchAt {
    const int nBefore;
    explicit FcrSwitchAt(int n) : nBefore(Params().GetConsensus().nFamilyRuleHeight) { UpdateFamilyRuleHeight(n); }
    ~FcrSwitchAt() { UpdateFamilyRuleHeight(nBefore); }
};

/** A registration's payload for house nHouse and the holder's key, paying scriptPay, no fee; a placeholder signature
 *  of a valid size (FcrSign replaces it). */
FailedClaimRegister FcrPayload(uint32_t nHouse, const CKey& key, const CScript& scriptPay = FcrP2PKH(0x51))
{
    FailedClaimRegister r;
    r.nHouseID = nHouse;
    r.vchHolderPubKey = FcrV(key.GetPubKey());
    r.vchPayoutScript = FcrS(scriptPay);
    r.nFeeBps = 0;
    r.vchHolderSig.assign(71, 0x30);
    return r;
}

void FcrSetPayload(CMutableTransaction& m, const FailedClaimRegister& r)
{
    if (m.nVersion == TRANSACTION_NOTE_VERSION)
        m.vchNotePayload = FcrEnc(r);
    else
        m.vchDepositPayload = FcrEnc(r);
}

/** The registration: its inputs in this order, vout[0] the burn, then vExtra. */
CMutableTransaction FcrTx(bool fNote, const FailedClaimRegister& r, const std::vector<COutPoint>& vIn,
                          CAmount nBurn = FAILED_CLAIM_REGISTER_BURN, const std::vector<CTxOut>& vExtra = {})
{
    CMutableTransaction m;
    m.nVersion = fNote ? TRANSACTION_NOTE_VERSION : TRANSACTION_DEPOSIT_VERSION;
    if (fNote)
        m.nNoteOp = NOTE_OP_CLAIM_REGISTER;
    else
        m.nDepositOp = DEPOSIT_OP_CLAIM_REGISTER;
    for (const COutPoint& o : vIn)
        m.vin.push_back(CTxIn(o));
    m.vout.push_back(CTxOut(nBurn, FcrBurn()));
    for (const CTxOut& o : vExtra)
        m.vout.push_back(o);
    FcrSetPayload(m, r);
    return m;
}

/** The holder signs (the payload's own signature is outside what it signs). */
void FcrSign(CMutableTransaction& m, FailedClaimRegister& r, const CKey& key)
{
    FcrSetPayload(m, r);
    const CTransaction tx(m);
    const uint256 h = m.nVersion == TRANSACTION_NOTE_VERSION ? NoteClaimRegisterSigHash(tx) : DepositClaimRegisterSigHash(tx);
    BOOST_REQUIRE(key.Sign(h, r.vchHolderSig));
    FcrSetPayload(m, r);
}

std::string FcrPrefix(bool fNote) { return fNote ? "bad-claim-register-" : "bad-deposit-claim-register-"; }

std::string FcrShape(const CMutableTransaction& m, int* pnDoS = nullptr)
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

std::string FcrInputs(const CMutableTransaction& m, const CCoinsViewCache& view, int nSpendHeight = 200)
{
    CValidationState state;
    CAmount nFee = 0;
    if (Consensus::CheckTxInputs(CTransaction(m), state, view, nSpendHeight, nFee))
        return "OK";
    return state.GetRejectReason();
}

/** A house that went insolvent by the stress path (token_tests' FailedHouse): E = deadline + 1 + HOUSE_STRESSED_WINDOW. */
struct FcrFailedHouse {
    CKey keyPartner;
    CHouse house;
    uint32_t E;
    FcrFailedHouse()
    {
        keyPartner.MakeNewKey(true);
        house.nHouseID = 5;
        house.houseID = uint256S("f00d");
        house.nThresholdM = 1;
        house.strClassID = "fcr";
        house.status = HOUSE_STATUS_OPEN;
        house.nRegisteredHeight = 100;
        house.nLastAttestHeight = 200;
        house.nStressSinceHeight = 200 + HOUSE_ATTEST_MISS_N * HOUSE_ATTEST_CADENCE + 1;
        house.amountLastAttestReserves = 100 * COIN;
        house.nMintedUnits = 1000000;
        house.nDepositUnits = 500000;
        HousePartner p;
        p.vchPubKey = FcrV(keyPartner.GetPubKey());
        p.amountPledge = 10 * COIN;
        p.status = HOUSE_PARTNER_ACTIVE;
        house.vPartner.Add(p);
        E = HouseInsolventSince(house, 100000);
    }
    std::function<bool(uint32_t, CHouse&)> Get() const
    {
        const CHouse h = house;
        return [h](uint32_t id, CHouse& out) { if (id != h.nHouseID) return false; out = h; return true; };
    }
};

/** CheckFailedClaimRegister's verdict, "OK" or the reason (and its score). */
std::string FcrRun(const CMutableTransaction& m, int nHeight, const std::function<bool(uint32_t, CHouse&)>& fnGetHouse,
                   const std::map<COutPoint, Coin>& mapCoin, TokenEffects* pEff = nullptr, int* pnDoS = nullptr,
                   bool fMempool = false, bool fSkipStateFree = false)
{
    CValidationState state;
    TokenEffects eff;
    if (pEff)
        eff = *pEff;
    const auto fnCoin = [&mapCoin](const COutPoint& o, Coin& c) {
        const auto it = mapCoin.find(o);
        if (it == mapCoin.end())
            return false;
        c = it->second;
        return true;
    };
    const OpPath path = fSkipStateFree ? OpPath::SWEEP : fMempool ? OpPath::ATMP : OpPath::BLOCK;
    const bool f = CheckFailedClaimRegister(CTransaction(m), state, nHeight, fnGetHouse, fnCoin, eff, path, fSkipStateFree);
    int n = 0;
    state.IsInvalid(n);
    if (pnDoS)
        *pnDoS = n;
    if (!f)
        return state.GetRejectReason();
    if (pEff)
        *pEff = eff;
    return "OK";
}

Coin FcrNoteCoin(uint32_t nHouse, uint64_t nUnits, const CScript& script, uint32_t nDemandTag = 0)
{
    Coin c(CTxOut(1000, script), 1, false, false, false, uint256());
    c.SetNote(nHouse, nUnits, nDemandTag);
    return c;
}
Coin FcrReceipt(uint32_t nHouse, uint64_t nPrincipal, const CScript& script, uint32_t nOrig, uint32_t nMat)
{
    Coin c(CTxOut(1000, script), 1, false, false, false, uint256());
    c.SetDeposit(nHouse, nPrincipal, 500, nMat, nOrig);
    return c;
}

/** A house record's stored bytes, to compare two records whole. */
std::string FcrHouseBytes(const CHouse& h)
{
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << h;
    return std::string(ss.begin(), ss.end());
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(failed_claim_register_tests, BasicTestingSetup)

// Each shape refusal once and the valid forms, for both kinds (CheckTransaction: the family shape checks).
BOOST_AUTO_TEST_CASE(r2_shape_refusals_and_valid_forms)
{
    CKey key, keyOther;
    key.MakeNewKey(true);
    keyOther.MakeNewKey(true);
    const COutPoint in(uint256S("a1"), 0);
    const CScript scriptFund = MutualFundScript();
    const CScript scriptPreAuth = NotePreAuthScript(FcrV(keyOther.GetPubKey()));
    BOOST_REQUIRE(scriptFund.size() <= MAX_TOKEN_PAYOUT_SCRIPT && scriptPreAuth.size() <= MAX_TOKEN_PAYOUT_SCRIPT);
    for (const bool fNote : {true, false}) {
        const std::string p = FcrPrefix(fNote);
        const std::string k = fNote ? "note: " : "deposit: ";
        auto Check = [&](const FailedClaimRegister& r, const std::string& want, CAmount nBurn = FAILED_CLAIM_REGISTER_BURN,
                         const std::vector<CTxOut>& vExtra = {}) {
            int nDoS = 0;
            const std::string got = FcrShape(FcrTx(fNote, r, {in}, nBurn, vExtra), &nDoS);
            BOOST_CHECK_MESSAGE(got == want, k + "want " + want + ", got " + got);
            if (want != "OK")
                BOOST_CHECK_MESSAGE(nDoS == 100, k + want + " scored " + std::to_string(nDoS));
        };
        const FailedClaimRegister base = FcrPayload(5, key);
        Check(base, "OK");
        Check(base, "OK", 1000);
        Check(base, "OK", FAILED_CLAIM_REGISTER_BURN, {CTxOut(5000, FcrP2PKH(0x09))});   // the payer's change
        {
            FailedClaimRegister r = base;
            r.nFeeBps = 100;
            r.vchRelayerScript = FcrS(FcrP2PKH(0x0a));
            Check(r, "OK");
            r.nFeeBps = TOKEN_FEE_BPS_MAX;
            Check(r, "OK");
        }
        for (const CScript& s : {FcrP2SH(), FcrP2WPKH(), FcrP2WSH()}) {
            FailedClaimRegister r = base;
            r.vchPayoutScript = FcrS(s);   // P2SH, P2WPKH, P2WSH: house-payable
            Check(r, "OK");
        }
        // The payload: a house id, the holder's key and signature.
        {
            FailedClaimRegister r = base;
            r.nHouseID = 0;
            Check(r, p + "payload");
            r = base;
            r.vchHolderPubKey.resize(32);
            Check(r, p + "auth");
            r = base;
            r.vchHolderSig.clear();
            Check(r, p + "auth");
            r.vchHolderSig.assign(81, 0x30);
            Check(r, p + "auth");
        }
        // The payout: present, at most 34 bytes, house-payable (R59-3: the fund script and a pre-auth script fit in 34
        // bytes, but no COLLECT could pay either).
        for (const CScript& s : {CScript(), CScript() << std::vector<unsigned char>(33, 2) << OP_CHECKSIG, scriptFund,
                                 scriptPreAuth, FcrBurn(), CScript() << OP_TRUE}) {
            FailedClaimRegister r = base;
            r.vchPayoutScript = FcrS(s);
            Check(r, p + "payout");
        }
        // The fee terms, and the relayer script (house-payable too).
        {
            FailedClaimRegister r = base;
            r.nFeeBps = TOKEN_FEE_BPS_MAX + 1;
            r.vchRelayerScript = FcrS(FcrP2PKH(0x0a));
            Check(r, p + "fee");
            r.nFeeBps = 0;   // a relayer with no fee
            Check(r, p + "fee");
            r.nFeeBps = 100;
            r.vchRelayerScript.clear();   // a fee with no relayer
            Check(r, p + "fee");
            r.vchRelayerScript.assign(35, 0x51);
            Check(r, p + "fee");
            for (const CScript& s : {scriptFund, scriptPreAuth, CScript() << OP_TRUE}) {
                r.vchRelayerScript = FcrS(s);
                Check(r, p + "relayer-script");
            }
        }
        // The burn: at least 700 sats to a bare OP_RETURN at vout[0].
        Check(base, p + "burn", FAILED_CLAIM_REGISTER_BURN - 1);
        {
            CMutableTransaction m = FcrTx(fNote, base, {in});
            m.vout[0].scriptPubKey = CScript() << OP_RETURN << std::vector<unsigned char>{1, 2};   // carries data
            BOOST_CHECK_EQUAL(FcrShape(m), p + "burn");
            m = FcrTx(fNote, base, {in});
            m.vout.insert(m.vout.begin(), CTxOut(5000, FcrP2PKH(0x09)));   // the burn at vout[1]
            BOOST_CHECK_EQUAL(FcrShape(m), p + "burn");
        }
        // Every other output is plain change: no second OP_RETURN, no escrow, pre-auth or fund script.
        Check(base, p + "output", FAILED_CLAIM_REGISTER_BURN, {CTxOut(0, FcrBurn())});
        Check(base, p + "output", FAILED_CLAIM_REGISTER_BURN, {CTxOut(5000, HouseEscrowScript(uint256S("f00d")))});
        Check(base, p + "output", FAILED_CLAIM_REGISTER_BURN, {CTxOut(5000, scriptPreAuth)});
        Check(base, p + "output", FAILED_CLAIM_REGISTER_BURN, {CTxOut(5000, scriptFund)});
        // An undecodable payload.
        {
            CMutableTransaction m = FcrTx(fNote, base, {in});
            if (fNote)
                m.vchNotePayload.push_back(0);
            else
                m.vchDepositPayload.push_back(0);
            BOOST_CHECK_EQUAL(FcrShape(m), p + "payload");
        }
    }
}

// CheckTxInputs: the burned coins are the holder's (P2PKH, or the custody form of a demanded coin), of the payload's
// house; a note registration burns one or more notes, a deposit one exactly one receipt; escrow is refused; the fee is
// at least 300 sats.
BOOST_AUTO_TEST_CASE(r2_inputs_and_fee_floor)
{
    CKey key, keyOther;
    key.MakeNewKey(true);
    keyOther.MakeNewKey(true);
    const std::vector<unsigned char> vchKey = FcrV(key.GetPubKey()), vchOther = FcrV(keyOther.GetPubKey());
    CCoinsView viewDummy;
    CCoinsViewCache view(&viewDummy);
    const COutPoint n1(uint256S("b1"), 0), n2(uint256S("b2"), 0), nOther(uint256S("b3"), 0), nHouse6(uint256S("b4"), 0),
                    nPreAuth(uint256S("b5"), 0), r1(uint256S("c1"), 0), r2(uint256S("c2"), 0), rOther(uint256S("c3"), 0),
                    rHouse6(uint256S("c4"), 0), rDemanded(uint256S("c5"), 0), fee(uint256S("d1"), 0),
                    esc(uint256S("e1"), 0);
    view.AddCoin(n1, FcrNoteCoin(5, 1000, NoteScriptForPubKey(vchKey)), false);
    view.AddCoin(n2, FcrNoteCoin(5, 2000, NoteScriptForPubKey(vchKey)), false);
    view.AddCoin(nOther, FcrNoteCoin(5, 1000, NoteScriptForPubKey(vchOther)), false);
    view.AddCoin(nHouse6, FcrNoteCoin(6, 1000, NoteScriptForPubKey(vchKey)), false);
    view.AddCoin(nPreAuth, FcrNoteCoin(5, 1000, NoteDemandCustodyScript(vchKey, uint256S("de")),
                                       NoteDemandTag(150, NOTE_DEMAND_MODE_PREAUTH)), false);
    view.AddCoin(r1, FcrReceipt(5, 70000, DepositScriptForPubKey(vchKey), 100, 150), false);
    view.AddCoin(r2, FcrReceipt(5, 70000, DepositScriptForPubKey(vchKey), 100, 150), false);
    view.AddCoin(rOther, FcrReceipt(5, 70000, DepositScriptForPubKey(vchOther), 100, 150), false);
    view.AddCoin(rHouse6, FcrReceipt(6, 70000, DepositScriptForPubKey(vchKey), 100, 150), false);
    {
        Coin c = FcrReceipt(5, 70000, NoteDemandCustodyScript(vchKey, uint256S("df")), 100, 150);
        c.nDemandHeight = 160;
        view.AddCoin(rDemanded, std::move(c), false);
    }
    view.AddCoin(fee, Coin(CTxOut(COIN, FcrP2PKH(0x0e)), 1, false, false, false, uint256()), false);
    {
        Coin c(CTxOut(COIN, HouseEscrowScript(uint256S("f00d"))), 1, false, false, false, uint256());
        c.SetHouseEscrow(5);
        view.AddCoin(esc, std::move(c), false);
    }
    const FailedClaimRegister reg = FcrPayload(5, key);
    // Notes. Each note coin carries 1,000 sats: the burn of 700 leaves exactly the 300-sat floor.
    BOOST_CHECK_EQUAL(FcrInputs(FcrTx(true, reg, {n1}), view), "OK");
    BOOST_CHECK_EQUAL(FcrInputs(FcrTx(true, reg, {fee, n1, n2}, 700, {CTxOut(COIN - 10000, FcrP2PKH(0x0f))}), view), "OK");
    BOOST_CHECK_EQUAL(FcrInputs(FcrTx(true, reg, {nPreAuth}), view), "OK");   // a demanded note on its custody form
    BOOST_CHECK_EQUAL(FcrInputs(FcrTx(true, reg, {n1}, 701), view), "bad-claim-register-fee-floor");   // fee 299
    BOOST_CHECK_EQUAL(FcrInputs(FcrTx(true, reg, {fee}, 700, {CTxOut(COIN - 10000, FcrP2PKH(0x0f))}), view),
                      "bad-claim-register-inputs");
    BOOST_CHECK_EQUAL(FcrInputs(FcrTx(true, reg, {nOther}), view), "bad-note-input-not-holder");
    BOOST_CHECK_EQUAL(FcrInputs(FcrTx(true, reg, {nHouse6}), view), "bad-note-input-house-mismatch");
    BOOST_CHECK_EQUAL(FcrInputs(FcrTx(true, reg, {n1, nHouse6}), view), "bad-note-inputs-mixed-house");
    BOOST_CHECK_EQUAL(FcrInputs(FcrTx(true, reg, {n1, esc}, 700, {CTxOut(COIN - 10000, FcrP2PKH(0x0f))}), view),
                      "bad-txns-spend-house-coin");
    BOOST_CHECK_EQUAL(FcrInputs(FcrTx(true, reg, {n1, r1}), view), "bad-txns-spend-deposit-coin");
    // Deposits: exactly one receipt.
    BOOST_CHECK_EQUAL(FcrInputs(FcrTx(false, reg, {r1}), view), "OK");
    BOOST_CHECK_EQUAL(FcrInputs(FcrTx(false, reg, {rDemanded}), view), "OK");   // a demanded receipt, as CLAIM takes
    BOOST_CHECK_EQUAL(FcrInputs(FcrTx(false, reg, {r1}, 701), view), "bad-deposit-claim-register-fee-floor");
    BOOST_CHECK_EQUAL(FcrInputs(FcrTx(false, reg, {r1, r2}), view), "bad-deposit-claim-register-inputs");
    BOOST_CHECK_EQUAL(FcrInputs(FcrTx(false, reg, {fee}, 700, {CTxOut(COIN - 10000, FcrP2PKH(0x0f))}), view),
                      "bad-deposit-claim-register-inputs");
    BOOST_CHECK_EQUAL(FcrInputs(FcrTx(false, reg, {rOther}), view), "bad-deposit-input-not-holder");
    BOOST_CHECK_EQUAL(FcrInputs(FcrTx(false, reg, {rHouse6}), view), "bad-deposit-input-house-mismatch");
    BOOST_CHECK_EQUAL(FcrInputs(FcrTx(false, reg, {r1, esc}, 700, {CTxOut(COIN - 10000, FcrP2PKH(0x0f))}), view),
                      "bad-txns-spend-house-coin");
    BOOST_CHECK_EQUAL(FcrInputs(FcrTx(false, reg, {r1, n1}), view), "bad-txns-spend-note-coin");
}

// CheckFailedClaimRegister: the switch, the house (known, insolvent, not closed, inside its claim window), what is
// burned, the confirmed bound and the holder's signature; the record and the count it stages.
BOOST_AUTO_TEST_CASE(r2_contextual_rules_and_the_record)
{
    FcrFailedHouse f;
    BOOST_REQUIRE(f.E != 0);
    CKey key, keyOther;
    key.MakeNewKey(true);
    keyOther.MakeNewKey(true);
    const std::vector<unsigned char> vchKey = FcrV(key.GetPubKey());
    const COutPoint fee(uint256S("d1"), 0), n1(uint256S("b1"), 0), n2(uint256S("b2"), 0), r1(uint256S("c1"), 0);
    std::map<COutPoint, Coin> mapCoin;
    mapCoin[fee] = Coin(CTxOut(COIN, FcrP2PKH(0x0e)), 1, false, false, false, uint256());
    mapCoin[n1] = FcrNoteCoin(5, 1000, NoteScriptForPubKey(vchKey));
    mapCoin[n2] = FcrNoteCoin(5, 2500, NoteScriptForPubKey(vchKey));
    mapCoin[r1] = FcrReceipt(5, 70000, DepositScriptForPubKey(vchKey), 120, 180);
    const CScript scriptPay = FcrP2PKH(0x51), scriptRelay = FcrP2PKH(0x52);
    auto Signed = [&](bool fNote, const std::vector<COutPoint>& vIn, uint32_t nHouse = 5, const CKey* pKey = nullptr) {
        FailedClaimRegister r = FcrPayload(nHouse, key, scriptPay);
        r.nFeeBps = 250;
        r.vchRelayerScript = FcrS(scriptRelay);
        CMutableTransaction m = FcrTx(fNote, r, vIn, 700, {CTxOut(COIN - 10000, FcrP2PKH(0x0f))});
        FcrSign(m, r, pKey ? *pKey : key);
        return m;
    };
    const CMutableTransaction mNote = Signed(true, {fee, n1, n2}), mDep = Signed(false, {fee, r1});
    const uint32_t nCloses = HouseClaimWindowCloses(f.house, (int)f.E);
    BOOST_REQUIRE(nCloses > f.E + 1);

    // The switch off: refused, whatever else.
    int nDoS = 0;
    BOOST_CHECK_EQUAL(FcrRun(mNote, f.E, f.Get(), mapCoin, nullptr, &nDoS), "bad-claim-register-not-active");
    BOOST_CHECK_EQUAL(nDoS, 100);
    BOOST_CHECK_EQUAL(FcrRun(mDep, f.E, f.Get(), mapCoin), "bad-deposit-claim-register-not-active");

    FcrSwitchAt on(0);
    // The valid forms and their records: keyed by the first burned note (after a plain fee input) or the receipt.
    {
        TokenEffects eff;
        BOOST_CHECK_EQUAL(FcrRun(mNote, f.E, f.Get(), mapCoin, &eff), "OK");
        BOOST_REQUIRE_EQUAL(eff.mapFailedClaim.size(), 1U);
        const auto it = eff.mapFailedClaim.find(std::make_pair(5U, n1));
        BOOST_REQUIRE(it != eff.mapFailedClaim.end());
        const CFailedClaim& c = it->second;
        BOOST_CHECK_EQUAL(c.nKind, FAILED_CLAIM_NOTE);
        BOOST_CHECK_EQUAL(c.nAmount, 3500U);   // every burned note's units
        BOOST_CHECK_EQUAL(c.nWeight, 0U);
        BOOST_CHECK(c.vchPayoutScript == FcrS(scriptPay));
        BOOST_CHECK_EQUAL(c.nFeeBps, 250);
        BOOST_CHECK(c.vchRelayerScript == FcrS(scriptRelay));
        BOOST_CHECK_EQUAL(c.nHeight, f.E);
        BOOST_CHECK_EQUAL(c.nCollectHeight, 0U);
        BOOST_CHECK_EQUAL(eff.mapFailedClaimTotals[5], 1U);
        // The deposit form, staged beside it.
        BOOST_CHECK_EQUAL(FcrRun(mDep, nCloses - 1, f.Get(), mapCoin, &eff), "OK");   // the last height of the window
        BOOST_REQUIRE_EQUAL(eff.mapFailedClaim.size(), 2U);
        const CFailedClaim& d = eff.mapFailedClaim[std::make_pair(5U, r1)];
        BOOST_CHECK_EQUAL(d.nKind, FAILED_CLAIM_DEPOSIT);
        BOOST_CHECK_EQUAL(d.nAmount, 70000U);
        BOOST_CHECK_EQUAL(d.nWeight, TermClockMaturity(120, 180).Value());
        BOOST_CHECK_EQUAL(d.nHeight, nCloses - 1);
        BOOST_CHECK_EQUAL(eff.mapFailedClaimTotals[5], 2U);
        BOOST_CHECK(eff.empty() == false);
    }
    for (const bool fNote : {true, false}) {
        const std::string p = FcrPrefix(fNote);
        const CMutableTransaction& m = fNote ? mNote : mDep;
        // An unknown house.
        BOOST_CHECK_EQUAL(FcrRun(Signed(fNote, fNote ? std::vector<COutPoint>{fee, n1} : std::vector<COutPoint>{fee, r1}, 6),
                                 f.E, f.Get(), mapCoin, nullptr, &nDoS),
                          fNote ? "bad-note-unknown-house" : "bad-deposit-unknown-house");
        BOOST_CHECK_EQUAL(nDoS, 100);
        // Not insolvent yet.
        BOOST_CHECK_EQUAL(FcrRun(m, f.E - 1, f.Get(), mapCoin, nullptr, &nDoS), p + "not-insolvent");
        BOOST_CHECK_EQUAL(nDoS, 10);
        // The window: Closes - 1 is the last height.
        BOOST_CHECK_EQUAL(FcrRun(m, nCloses - 1, f.Get(), mapCoin), "OK");
        BOOST_CHECK_EQUAL(FcrRun(m, nCloses, f.Get(), mapCoin, nullptr, &nDoS), p + "window-closed");
        BOOST_CHECK_EQUAL(nDoS, 10);
        // A closed house (every partner settled).
        {
            FcrFailedHouse g = f;
            g.house.status = HOUSE_STATUS_INSOLVENT;
            g.house.nInsolventHeight = f.E;
            BOOST_CHECK_EQUAL(FcrRun(m, f.E, g.Get(), mapCoin), "OK");
            g.house.vPartner.Edit(0).status = HOUSE_PARTNER_SETTLED;
            BOOST_REQUIRE(HouseClosed(g.house));
            BOOST_CHECK_EQUAL(FcrRun(m, f.E, g.Get(), mapCoin, nullptr, &nDoS), p + "house-closed");
            BOOST_CHECK_EQUAL(nDoS, 10);
        }
        // Nothing to burn: no coin found, or a coin of zero units.
        BOOST_CHECK_EQUAL(FcrRun(m, f.E, f.Get(), {}, nullptr, &nDoS), p + "inputs");
        BOOST_CHECK_EQUAL(nDoS, 100);
        {
            std::map<COutPoint, Coin> mapZero = mapCoin;
            mapZero[n1].nNoteUnits = 0;
            mapZero[n2].nNoteUnits = 0;
            mapZero[r1].nDepositPrincipal = 0;
            BOOST_CHECK_EQUAL(FcrRun(m, f.E, f.Get(), mapZero), p + "units");
        }
        // The bound reads the confirmed count only: what the block has staged so far doesn't count.
        {
            FcrFailedHouse g = f;
            g.house.nFailedClaimRegs = FAILED_CLAIM_REGS_CONFIRMED_MAX - 1;
            TokenEffects effStaged;
            effStaged.mapFailedClaimTotals[5] = 1000;
            BOOST_CHECK_EQUAL(FcrRun(m, f.E, g.Get(), mapCoin, &effStaged), "OK");
            BOOST_CHECK_EQUAL(effStaged.mapFailedClaimTotals[5], 1001U);
            g.house.nFailedClaimRegs = FAILED_CLAIM_REGS_CONFIRMED_MAX;
            BOOST_CHECK_EQUAL(FcrRun(m, f.E, g.Get(), mapCoin, nullptr, &nDoS), p + "total");
            BOOST_CHECK_EQUAL(nDoS, 10);
        }
        // The signature: another key's is refused, and costs one sighash; the sweep (fSkipStateFree) doesn't hash it.
        {
            const CMutableTransaction mBad = Signed(fNote, fNote ? std::vector<COutPoint>{fee, n1, n2}
                                                                 : std::vector<COutPoint>{fee, r1}, 5, &keyOther);
            const uint64_t n0 = FailedClaimRegisterSigHashesForTest();
            BOOST_CHECK_EQUAL(FcrRun(mBad, f.E, f.Get(), mapCoin, nullptr, &nDoS), p + "sig");
            BOOST_CHECK_EQUAL(nDoS, 100);
            BOOST_CHECK_EQUAL(FailedClaimRegisterSigHashesForTest(), n0 + 1);
            BOOST_CHECK_EQUAL(FcrRun(mBad, f.E, f.Get(), mapCoin, nullptr, nullptr, true, true), "OK");
            BOOST_CHECK_EQUAL(FailedClaimRegisterSigHashesForTest(), n0 + 1);
            // ... but it still re-checks what the chain can change.
            BOOST_CHECK_EQUAL(FcrRun(mBad, nCloses, f.Get(), mapCoin, nullptr, nullptr, true, true), p + "window-closed");
        }
        // RULE-A's order: the payload's signature is checked before any record is read. A bad one naming an unknown
        // house, or before the house is insolvent, or at the confirmed bound, reports the signature, and no house is read.
        {
            const std::vector<COutPoint> vIn = fNote ? std::vector<COutPoint>{fee, n1, n2} : std::vector<COutPoint>{fee, r1};
            const CMutableTransaction mBad = Signed(fNote, vIn, 5, &keyOther), mBad6 = Signed(fNote, vIn, 6, &keyOther);
            FcrFailedHouse g = f;
            g.house.nFailedClaimRegs = FAILED_CLAIM_REGS_CONFIRMED_MAX;
            size_t nHouseReads = 0;
            const auto fnF = f.Get(), fnG = g.Get();
            const std::function<bool(uint32_t, CHouse&)> fnCountF = [&](uint32_t id, CHouse& h) { nHouseReads++; return fnF(id, h); };
            const std::function<bool(uint32_t, CHouse&)> fnCountG = [&](uint32_t id, CHouse& h) { nHouseReads++; return fnG(id, h); };
            BOOST_CHECK_EQUAL(FcrRun(mBad6, f.E, fnCountF, mapCoin, nullptr, &nDoS), p + "sig");
            BOOST_CHECK_EQUAL(nDoS, 100);
            BOOST_CHECK_EQUAL(FcrRun(mBad, f.E - 1, fnCountF, mapCoin), p + "sig");
            BOOST_CHECK_EQUAL(FcrRun(mBad, f.E, fnCountG, mapCoin), p + "sig");
            BOOST_CHECK_EQUAL(nHouseReads, 0U);
            // A good signature then reads the house once.
            BOOST_CHECK_EQUAL(FcrRun(m, f.E - 1, fnCountF, mapCoin), p + "not-insolvent");
            BOOST_CHECK_EQUAL(nHouseReads, 1U);
        }
        // The mempool path scores a refusal 0 (no ban).
        BOOST_CHECK_EQUAL(FcrRun(m, f.E - 1, f.Get(), mapCoin, nullptr, &nDoS, true), p + "not-insolvent");
        BOOST_CHECK_EQUAL(nDoS, 0);
    }
}

// R2-1 (security 12-25, Low): the sweep's re-check (fSkipStateFree) returns after the confirmed-count bound, so it reads
// no coin and hashes nothing, however many notes the registration burns: its inputs are fixed while it is pooled and
// the effects it would stage are dropped. Admission and the block still read every burned coin.
BOOST_AUTO_TEST_CASE(r2_sweep_check_reads_no_coin)
{
    FcrFailedHouse f;
    BOOST_REQUIRE(f.E != 0);
    FcrSwitchAt on(0);
    CKey key;
    key.MakeNewKey(true);
    const std::vector<unsigned char> vchKey = FcrV(key.GetPubKey());
    std::map<COutPoint, Coin> mapCoin;
    std::vector<COutPoint> vNote;
    for (int i = 0; i < 40; i++) {
        const COutPoint o(uint256S(strprintf("e%x", 0x100 + i)), 0);
        mapCoin[o] = FcrNoteCoin(5, 1000 + i, NoteScriptForPubKey(vchKey));
        vNote.push_back(o);
    }
    const COutPoint r1(uint256S("e1"), 1);
    mapCoin[r1] = FcrReceipt(5, 70000, DepositScriptForPubKey(vchKey), 120, 180);
    const uint32_t nCloses = HouseClaimWindowCloses(f.house, (int)f.E);
    FcrFailedHouse full = f;
    full.house.nFailedClaimRegs = FAILED_CLAIM_REGS_CONFIRMED_MAX;
    for (const bool fNote : {true, false}) {
        const std::string p = FcrPrefix(fNote);
        FailedClaimRegister r = FcrPayload(5, key, FcrP2PKH(0x51));
        CMutableTransaction m = FcrTx(fNote, r, fNote ? vNote : std::vector<COutPoint>{r1});
        FcrSign(m, r, key);
        const CTransaction tx(m);
        size_t nReads = 0;
        const std::function<bool(const COutPoint&, Coin&)> fnCoin = [&](const COutPoint& o, Coin& c) {
            nReads++;
            const auto it = mapCoin.find(o);
            if (it == mapCoin.end())
                return false;
            c = it->second;
            return true;
        };
        auto Run = [&](int nHeight, const FcrFailedHouse& g, bool fSweep) {
            nReads = 0;
            CValidationState state;
            TokenEffects eff;
            if (!CheckFailedClaimRegister(tx, state, nHeight, g.Get(), fnCoin, eff, fSweep ? OpPath::SWEEP : OpPath::ATMP,
                                          fSweep))
                return state.GetRejectReason();
            BOOST_CHECK_EQUAL(eff.mapFailedClaim.size(), fSweep ? 0U : 1U);
            return std::string("OK");
        };
        const uint64_t nSig0 = FailedClaimRegisterSigHashesForTest();
        // Admission (and the block): every burned note, or the one receipt, is read, and the signature hashed once.
        BOOST_CHECK_EQUAL(Run((int)f.E, f, false), "OK");
        BOOST_CHECK_EQUAL(nReads, fNote ? vNote.size() : 1U);
        BOOST_CHECK_EQUAL(FailedClaimRegisterSigHashesForTest(), nSig0 + 1);
        // The sweep: no coin read, no sighash, valid or refused; what the chain can change is still refused.
        BOOST_CHECK_EQUAL(Run((int)f.E, f, true), "OK");
        BOOST_CHECK_EQUAL(nReads, 0U);
        BOOST_CHECK_EQUAL(Run((int)nCloses, f, true), p + "window-closed");
        BOOST_CHECK_EQUAL(nReads, 0U);
        BOOST_CHECK_EQUAL(Run((int)f.E, full, true), p + "total");
        BOOST_CHECK_EQUAL(nReads, 0U);
        BOOST_CHECK_EQUAL(FailedClaimRegisterSigHashesForTest(), nSig0 + 1);
        // The bound comes before the burned coins on every path: at the bound, admission reads none either.
        BOOST_CHECK_EQUAL(Run((int)f.E, full, false), p + "total");
        BOOST_CHECK_EQUAL(nReads, 0U);
    }
}

// The one-step claims: refused with the switch on (the claim is registered, then collected); unchanged with it off.
BOOST_AUTO_TEST_CASE(r2_one_step_claims_refused_under_the_switch)
{
    FcrFailedHouse f;
    CKey key;
    key.MakeNewKey(true);
    auto Run = [&](bool fNote, int nHeight, int* pnDoS, int nForm = 0) {   // nForm 1: a truncated payload; 2: flag 2
        CMutableTransaction m;
        m.vin.push_back(CTxIn(COutPoint(uint256S("b1"), 0)));
        m.vout.push_back(CTxOut(1000, FcrP2PKH(0x51)));
        CValidationState state;
        CHouse out;
        bool fChanged = false;
        const auto fnNoCoin = [](const COutPoint&, Coin&) { return false; };
        bool fOk;
        if (fNote) {
            m.nVersion = TRANSACTION_NOTE_VERSION;
            m.nNoteOp = NOTE_OP_CLAIM;
            NoteClaim c;
            c.nHouseID = 5;
            c.vchHolderPubKey = FcrV(key.GetPubKey());
            c.vchHolderSig.assign(71, 0x30);
            m.vchNotePayload = FcrEnc(c);
            // The holder signs: the note CLAIM checks its signature before the house's insolvency (RULE-A's stages).
            BOOST_REQUIRE(key.Sign(NoteClaimSigHash(CTransaction(m)), c.vchHolderSig));
            m.vchNotePayload = FcrEnc(c);
            if (nForm == 1)
                m.vchNotePayload.pop_back();
            fOk = CheckNoteOperation(CTransaction(m), state, nHeight, 1000, f.Get(), fnNoCoin, fnNoCoin,
                                     [](uint32_t, uint256&) { return false; }, out, fChanged, OpPath::BLOCK);
        } else {
            m.nVersion = TRANSACTION_DEPOSIT_VERSION;
            m.nDepositOp = DEPOSIT_OP_CLAIM;
            DepositClaim c;
            c.nHouseID = 5;
            c.vchHolderPubKey = FcrV(key.GetPubKey());
            c.vchHolderSig.assign(71, 0x30);
            c.fEscrowChange = nForm == 2 ? 2 : 0;
            m.vchDepositPayload = FcrEnc(c);
            if (nForm == 1)
                m.vchDepositPayload.pop_back();
            fOk = CheckDepositOperation(CTransaction(m), state, nHeight, f.Get(), fnNoCoin, out, fChanged, OpPath::BLOCK);
        }
        int n = 0;
        state.IsInvalid(n);
        *pnDoS = n;
        return fOk ? std::string("OK") : state.GetRejectReason();
    };
    int nDoS = 0;
    // Switch off: today's verdicts (a house not yet insolvent). The deposit claim checks its receipt (AUTH) before the
    // house's status (GUARD), so a claim with neither is refused for the receipt.
    BOOST_CHECK_EQUAL(Run(true, f.E - 1, &nDoS), "bad-note-claim-not-insolvent");
    BOOST_CHECK_EQUAL(nDoS, 100);
    BOOST_CHECK_EQUAL(Run(false, f.E - 1, &nDoS), "bad-deposit-claim-no-receipt");
    BOOST_CHECK_EQUAL(nDoS, 100);
    FcrSwitchAt on(0);
    for (const int h : {(int)f.E - 1, (int)f.E, (int)f.E + 5000}) {
        BOOST_CHECK_EQUAL(Run(true, h, &nDoS), "bad-note-claim-two-step");
        BOOST_CHECK_EQUAL(nDoS, 10);
        BOOST_CHECK_EQUAL(Run(false, h, &nDoS), "bad-deposit-claim-two-step");
        BOOST_CHECK_EQUAL(nDoS, 10);
    }
    // The bytes first: a payload that doesn't decode, or the deposit claim's flag above 1 (OP-3's rule from the switch),
    // keeps its own refusal at 100.
    BOOST_CHECK_EQUAL(Run(true, (int)f.E, &nDoS, 1), "bad-note-claim-payload");
    BOOST_CHECK_EQUAL(nDoS, 100);
    BOOST_CHECK_EQUAL(Run(false, (int)f.E, &nDoS, 1), "bad-deposit-claim-payload");
    BOOST_CHECK_EQUAL(nDoS, 100);
    BOOST_CHECK_EQUAL(Run(false, (int)f.E, &nDoS, 2), "bad-deposit-claim-flag");
    BOOST_CHECK_EQUAL(nDoS, 100);
}

// §3.3's op-table traits: no slot, not protective, no status read, the clock lane, no token-slot or identity keys, and
// no output tagged (a registration's change is a plain coin).
BOOST_AUTO_TEST_CASE(r2_op_table_traits)
{
    CKey key;
    key.MakeNewKey(true);
    for (const bool fNote : {true, false}) {
        const CMutableTransaction m = FcrTx(fNote, FcrPayload(5, key), {COutPoint(uint256S("b1"), 0)}, 700,
                                            {CTxOut(5000, NoteScriptForPubKey(FcrV(key.GetPubKey())))});
        const CTransaction tx(m);
        const OpRule& r = GetOpRule(tx);
        BOOST_CHECK_EQUAL(std::string(r.pszName), "CLAIM_REGISTER");
        BOOST_CHECK(r.status == OpStatus::LIVE);
        BOOST_CHECK(r.slot == OpSlot::NONE);
        BOOST_CHECK(r.protect == OpProtect::NO);
        BOOST_CHECK(!r.fStatusReader);
        BOOST_CHECK(r.fClock);
        BOOST_CHECK_EQUAL(r.apply, APPLY_TOKEN | APPLY_HOUSE_SET);
        std::vector<uint32_t> vHouse;
        BOOST_CHECK(!GetHouseSlotSet(tx, vHouse) && vHouse.empty());
        BOOST_CHECK(!IsHouseSlotProtective(tx, 1000));
        uint32_t nReader = 0;
        BOOST_CHECK(!GetHouseStatusReaderID(tx, nReader));
        BOOST_CHECK(IsClockTx(tx));
        std::vector<uint256> vKeys, vIds;
        TokenSlotKeys(tx, vKeys);
        PooledIdentityKeys(tx, vIds);
        BOOST_CHECK(vKeys.empty() && vIds.empty());
        for (uint32_t n = 0; n < tx.vout.size(); n++) {
            const Coin c = PooledOutputCoin(tx, n);
            BOOST_CHECK_MESSAGE(!c.fNote && !c.fDeposit && !c.fHouseEscrow, strprintf("output %u tagged", n));
        }
    }
}

// The flush gap (R1's token.h pin), against the smallest registration CheckTransaction accepts: one input with no
// script (a custody coin), the smallest house-payable payout (P2WPKH), a one-byte signature, no change.
BOOST_AUTO_TEST_CASE(r2_flush_gap_against_the_smallest_registration)
{
    CKey key;
    key.MakeNewKey(true);
    FailedClaimRegister r = FcrPayload(5, key, FcrP2WPKH());
    r.vchHolderSig.assign(1, 0x30);
    const CMutableTransaction m = FcrTx(true, r, {COutPoint(uint256S("b1"), 0)});
    BOOST_REQUIRE_EQUAL(FcrShape(m), "OK");
    const int64_t nWeight = GetTransactionWeight(CTransaction(m));
    BOOST_TEST_MESSAGE(strprintf("R2: the smallest registration weighs %d", nWeight));
    BOOST_CHECK((uint64_t)std::numeric_limits<uint32_t>::max() - FAILED_CLAIM_REGS_CONFIRMED_MAX >
                (uint64_t)(MAX_BLOCK_WEIGHT / nWeight));
}

// ---- real blocks ---------------------------------------------------------------------------------------------------

namespace {

const uint32_t FCR_HOUSE = 21;

struct FcrChain : public TestChain100Setup {
    sidechain_test::RegtestFamilyScope family;
    sidechain_test::SideDBScope sideDBs;   // ATMP's and the connect's contextual checks read the side DBs
    sidechain_test::BlockCheckedRecorder checked;
    FcrSwitchAt sw{0};                     // the family rules on
    uint32_t nNext = 0;
    CBasicKeyStore keystore;
    std::map<COutPoint, CTxOut> mapOwned;
    CKey keyFund, keyHolder, keyPartner;
    CScript scriptFund;
    std::vector<unsigned char> vchHolder;
    CHouse house;
    COutPoint outPledge, outC1, outC2;
    uint32_t E = 0, nCloses = 0;

    FcrChain()
    {
        keyFund.MakeNewKey(true);
        keyHolder.MakeNewKey(true);
        keystore.AddKey(keyFund);
        keystore.AddKey(keyHolder);
        scriptFund = GetScriptForDestination(keyFund.GetPubKey().GetID());
        vchHolder = FcrV(keyHolder.GetPubKey());
        MineEmpty(3);
    }
    ~FcrChain()
    {
        ClearTestShutdownRequest();   // a damage abort asks for shutdown
        SetMiscWarning("");
    }

    int Tip()
    {
        LOCK(cs_main);
        return chainActive.Height();
    }

    /** The template on the tip, with the pool's txs left out (they are swept, not mined), then vtx in this order;
     *  connected ("") or the refusal. cs_main not held. */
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
        const int nCommit = GetWitnessCommitmentIndex(block);   // the template's commitment covers the coinbase alone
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

    /** Back to the parent of the tip. */
    void Undo()
    {
        CValidationState state;
        LOCK(cs_main);
        CBlockIndex* pindex = chainActive.Tip();
        BOOST_REQUIRE_MESSAGE(InvalidateBlock(state, Params(), pindex), "Undo: " + FormatStateMessage(state));
        BOOST_REQUIRE(chainActive.Tip() == pindex->pprev);
        mempool.clear();   // the disconnected txs come back to the pool; the next template must be coinbase-only
    }

    COutPoint NewOut() { return COutPoint(uint256S(strprintf("%x", 0x5c210000 + ++nNext)), 0); }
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
        coin.SetHouseEscrow(FCR_HOUSE);
        pcoinsTip->AddCoin(o, std::move(coin), false);
        return o;
    }
    COutPoint Note(uint64_t nUnits)
    {
        const COutPoint o = NewOut();
        const CScript script = NoteScriptForPubKey(vchHolder);
        LOCK(cs_main);
        pcoinsTip->AddCoin(o, FcrNoteCoin(FCR_HOUSE, nUnits, script), false);
        mapOwned[o] = CTxOut(1000, script);
        return o;
    }
    COutPoint Receipt(uint64_t nPrincipal, uint32_t nOrig, uint32_t nMat)
    {
        const COutPoint o = NewOut();
        const CScript script = DepositScriptForPubKey(vchHolder);
        LOCK(cs_main);
        pcoinsTip->AddCoin(o, FcrReceipt(FCR_HOUSE, nPrincipal, script, nOrig, nMat), false);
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

    /** House FCR_HOUSE, failed by a no-cure protest at height 1 and materialized (hr1_12's SeedHouse): one partner with a
     *  10-coin pledge, two 1-coin change coins, a 1,000,000-unit note book, 300,000 of receipts, nTokenUnits of token
     *  backing; nRegs registrations already confirmed. */
    void SeedHouse(uint64_t nTokenUnits = 0, uint32_t nRegs = 0)
    {
        LOCK(cs_main);
        keyPartner.MakeNewKey(true);
        CHouse h;
        h.nHouseID = FCR_HOUSE;
        const std::string strClass = "fcrhouse";
        h.houseID = Hash(strClass.begin(), strClass.end());
        house.houseID = h.houseID;   // Escrow() reads it
        h.nTier = HOUSE_TIER_BONDED_SOLO;
        h.nThresholdM = 1;
        h.strClassID = strClass;
        h.nDenomMgGold = 1000;
        h.vchRedemptionDestPK = FcrV(keyPartner.GetPubKey());
        h.status = HOUSE_STATUS_OPEN;
        h.nRegisteredHeight = 1;
        h.nLastAttestHeight = 1;
        h.nNoCureHeight = 1;
        h.nMintedUnits = 1000000 + nTokenUnits;
        h.nDepositUnits = 300000;
        h.nTokenUnits = nTokenUnits;
        h.nFailedClaimRegs = nRegs;
        HousePartner p;
        p.vchPubKey = FcrV(keyPartner.GetPubKey());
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
        BOOST_REQUIRE(phousetree->GetHouse(FCR_HOUSE, house));
        E = HouseInsolventSince(house, nSpend);
        nCloses = HouseClaimWindowCloses(house, nSpend);
        BOOST_REQUIRE_MESSAGE(E != 0 && nCloses > (uint32_t)nSpend + 10 && !HouseClosed(house),
                              strprintf("setup: E %u, the window closes at %u, next block %d", E, nCloses, nSpend));
    }

    /** A note registration burning vIn (the holder's notes), paying scriptPay; signed. */
    CTransactionRef Register(bool fNote, const std::vector<COutPoint>& vIn, const CScript& scriptPay,
                             const std::vector<CTxOut>& vExtra = {})
    {
        FailedClaimRegister r = FcrPayload(FCR_HOUSE, keyHolder, scriptPay);
        CMutableTransaction m = FcrTx(fNote, r, vIn, FAILED_CLAIM_REGISTER_BURN, vExtra);
        FcrSign(m, r, keyHolder);
        SignOwned(m);
        return MakeTransactionRef(m);
    }

    /** Into the pool, kept out of every template (a negative priority), so each block sweeps it. */
    void Pool(const CTransactionRef& ptx)
    {
        LOCK(cs_main);
        CValidationState state;
        BOOST_REQUIRE_MESSAGE(AcceptToMemoryPool(mempool, state, ptx, nullptr, nullptr, false, 0),
                              "ATMP refused " + ptx->GetHash().ToString() + ": " + FormatStateMessage(state));
        mempool.PrioritiseTransaction(ptx->GetHash(), -COIN);
    }
    /** A note TRANSFER of the holder's note back to the holder, with a plain fee input: an ordinary pooled note op. */
    CTransactionRef Transfer(const COutPoint& note, uint64_t nUnits)
    {
        NoteTransfer x;
        x.nHouseID = FCR_HOUSE;
        x.vUnits = {nUnits};
        x.vchSenderPubKey = vchHolder;
        CMutableTransaction m;
        m.nVersion = TRANSACTION_NOTE_VERSION;
        m.nNoteOp = NOTE_OP_TRANSFER;
        m.vin.push_back(CTxIn(note));
        m.vin.push_back(CTxIn(Fund()));
        m.vout.push_back(CTxOut(NOTE_DUST_VALUE, NoteScriptForPubKey(vchHolder)));
        m.vout.push_back(CTxOut(COIN - 10000, scriptFund));
        m.vchNotePayload = FcrEnc(x);
        BOOST_REQUIRE(keyHolder.Sign(NoteTransferSigHash(CTransaction(m)), x.vchSenderSig));
        m.vchNotePayload = FcrEnc(x);
        SignOwned(m);
        return MakeTransactionRef(m);
    }

    CHouse ReadHouse()
    {
        LOCK(cs_main);
        CHouse h;
        BOOST_REQUIRE(phousetree->GetHouse(FCR_HOUSE, h));
        return h;
    }
    bool ReadClaim(const COutPoint& o, CFailedClaim& c)
    {
        LOCK(cs_main);
        return phousetree->GetFailedClaim(FCR_HOUSE, o, c);
    }

    /** The side DBs by meaning (getsidedbhashes 2 leaves out the same records), and without their best-block marker
     *  ('Z'): it names the block, and each order is another block. Then the records named and the house's counts. */
    std::string Snapshot(const std::vector<COutPoint>& vKey)
    {
        std::string s;
        {
            LOCK(cs_main);
            const std::vector<std::tuple<const char*, CDBWrapper*, std::string>> vDB = {
                std::make_tuple("house", (CDBWrapper*)phousetree.get(), std::string("NuZ")),
                std::make_tuple("pool", (CDBWrapper*)ppooltree.get(), std::string("uZ")),
                std::make_tuple("bill", (CDBWrapper*)pbilltree.get(), std::string("urZ")),
                std::make_tuple("units", (CDBWrapper*)punitsdb.get(), std::string("uZ")),
                std::make_tuple("asset", (CDBWrapper*)passettree.get(), std::string("Z")),
                std::make_tuple("sidechain", (CDBWrapper*)psidechaintree.get(), std::string("uZ"))};
            for (const auto& d : vDB) {
                if (!std::get<1>(d))
                    continue;
                size_t nRecords = 0, nLeftOut = 0;
                const uint256 h = std::get<1>(d)->HashAllRecords(nRecords, nullptr, std::get<2>(d), &nLeftOut);
                s += strprintf("%s=%s/%u ", std::get<0>(d), h.GetHex(), (unsigned)nRecords);
            }
        }
        for (const COutPoint& o : vKey) {
            CFailedClaim c;
            if (ReadClaim(o, c))
                s += HexStr(FcrEnc(c)) + " ";
            else
                s += "(none) ";
        }
        const CHouse h = ReadHouse();
        s += strprintf("regs=%u paid=%u tokencollected=%u tokenunits=%u", h.nFailedClaimRegs, h.nFailedClaimPaid,
                       h.nTokenCollected, h.nTokenUnits);
        return s;
    }
};

} // namespace

// Registrations connect: each writes its record, keyed by its first burned outpoint, and the house counts them at the
// block's end. Every order of the same three gives the same side DBs, records and counts.
BOOST_FIXTURE_TEST_CASE(r2_block_records_and_every_order_of_three, FcrChain)
{
    SeedHouse();
    const COutPoint a1 = Note(4000), a2 = Note(6000), b1 = Note(2500), c1 = Receipt(70000, 50, 90);
    const CScript payA = FcrP2PKH(0x61), payB = FcrP2PKH(0x62), payC = FcrP2PKH(0x63);
    const std::vector<CTransactionRef> vtx = {Register(true, {a1, a2}, payA), Register(true, {b1}, payB),
                                              Register(false, {c1}, payC)};
    const std::vector<COutPoint> vKey = {a1, b1, c1};
    const int nBlock = Tip() + 1;
    // Each order once (an invalidated block is never mined again, so the first order's block is the one inspected).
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
        if (strFirst.empty())
            strFirst = s;
        BOOST_CHECK_MESSAGE(s == strFirst, strprintf("order %u%u%u: %s\nfirst order: %s", idx[0], idx[1], idx[2], s, strFirst));
        if (nOrders == 0) {
            const CHouse h = ReadHouse();
            // A slot-free op that sets the house (lifecycle.md 3.3): the block's end adds the count and nothing else,
            // so the failure clock's inputs and every partner's split are the house's before the block.
            CHouse hWant = house;
            hWant.nFailedClaimRegs += 3;
            BOOST_CHECK(HouseClockInputsOf(h) == HouseClockInputsOf(house));
            BOOST_CHECK_MESSAGE(FcrHouseBytes(h) == FcrHouseBytes(hWant), "the registrations changed more than the count");
            BOOST_CHECK_EQUAL(h.nFailedClaimRegs, 3U);
            BOOST_CHECK_EQUAL(h.nFailedClaimPaid, 0U);
            BOOST_CHECK_EQUAL(h.nMintedUnits, house.nMintedUnits);   // a registered claim keeps its units until paid
            BOOST_CHECK_EQUAL(h.nDepositUnits, house.nDepositUnits);
            CFailedClaim c;
            BOOST_REQUIRE(ReadClaim(a1, c));
            BOOST_CHECK_EQUAL(c.nKind, FAILED_CLAIM_NOTE);
            BOOST_CHECK_EQUAL(c.nAmount, 10000U);
            BOOST_CHECK(c.vchPayoutScript == FcrS(payA));
            BOOST_CHECK_EQUAL(c.nHeight, (uint32_t)nBlock);
            BOOST_CHECK(!ReadClaim(a2, c));   // keyed by the first burned note only
            BOOST_REQUIRE(ReadClaim(b1, c));
            BOOST_CHECK_EQUAL(c.nAmount, 2500U);
            BOOST_REQUIRE(ReadClaim(c1, c));
            BOOST_CHECK_EQUAL(c.nKind, FAILED_CLAIM_DEPOSIT);
            BOOST_CHECK_EQUAL(c.nAmount, 70000U);
            BOOST_CHECK_EQUAL(c.nWeight, TermClockMaturity(50, 90).Value());
            LOCK(cs_main);
            for (const COutPoint& o : {a1, a2, b1, c1})
                BOOST_CHECK(!pcoinsTip->HaveCoin(o));   // burned
        }
        nOrders++;
        Undo();
    } while (std::next_permutation(idx.begin(), idx.end()));
    BOOST_CHECK_EQUAL(nOrders, 6);
    // Undone, nothing is left of them.
    BOOST_CHECK_EQUAL(ReadHouse().nFailedClaimRegs, 0U);
    CFailedClaim c;
    BOOST_CHECK(!ReadClaim(a1, c) && !ReadClaim(b1, c) && !ReadClaim(c1, c));
    LOCK(cs_main);
    for (const COutPoint& o : {a1, a2, b1, c1})
        BOOST_CHECK(pcoinsTip->HaveCoin(o));   // restored
}

// A hundred registrations (notes and receipts) in shuffled orders: the same side DBs, records and counts.
BOOST_FIXTURE_TEST_CASE(r2_block_a_hundred_in_shuffled_orders, FcrChain)
{
    SeedHouse();
    std::vector<CTransactionRef> vtx;
    std::vector<COutPoint> vKey;
    for (int i = 0; i < 100; i++) {
        const bool fNote = i % 5 != 0;
        const COutPoint o = fNote ? Note(1000 + i) : Receipt(10000 + i, 40 + i % 7, 90 + i % 11);
        vKey.push_back(o);
        vtx.push_back(Register(fNote, {o}, FcrP2PKH((unsigned char)(i + 1))));
    }
    std::mt19937 rng(0x5eed);
    std::string strFirst;
    for (int k = 0; k < 4; k++) {
        std::vector<CTransactionRef> v = vtx;
        if (k > 0)
            std::shuffle(v.begin(), v.end(), rng);
        const std::string r = Mine(v);
        BOOST_REQUIRE_MESSAGE(r.empty(), strprintf("shuffle %d refused: %s", k, r));
        const std::string s = Snapshot(vKey);
        if (k == 0) {
            strFirst = s;
            BOOST_CHECK_EQUAL(ReadHouse().nFailedClaimRegs, 100U);
        }
        BOOST_CHECK_MESSAGE(s == strFirst, strprintf("shuffle %d differs from the given order", k));
        Undo();
    }
}

// Registrations beside a slot op of the same house in one block (a TOKEN_COLLECT, which takes the house's slot and
// writes its record): every tx is valid in every order, the COLLECT's write and the registrations' count both land.
BOOST_FIXTURE_TEST_CASE(r2_block_registrations_beside_a_slot_op, FcrChain)
{
    const uint64_t nTok = 1000;
    SeedHouse(nTok);
    // Past the token claim window, when a token COLLECT may run (registrations run to nCloses, much later).
    const uint32_t nTokenWindow = Params().GetConsensus().nTokenClaimWindow;
    for (int i = 0; i < 100 && (uint32_t)Tip() + 1 < ClockDeadlineHeight(E, nTokenWindow, Tip() + 1).Value(); i++)
        MineEmpty(1);
    // One token claim of the whole backing, already confirmed (as a TOKEN_CLAIM's block leaves it).
    const uint256 y = uint256S("70c1");
    const CScript scriptTok = FcrP2PKH(0x71);
    {
        LOCK(cs_main);
        CHouse h;
        BOOST_REQUIRE(phousetree->GetHouse(FCR_HOUSE, h));
        h.nTokenClaimed = nTok;
        h.nTokenClaims = 1;
        BOOST_REQUIRE(SideDBTestAccess::WriteHouse(*phousetree, h));
        CTokenClaim c;
        c.nAmount = nTok;
        c.vchPayoutScript = FcrS(scriptTok);
        c.nHeight = 2;
        BOOST_REQUIRE(SideDBTestAccess::Write(*phousetree, std::make_pair('L', std::make_pair(FCR_HOUSE, y)), c));
        house = h;
    }
    BOOST_REQUIRE((uint32_t)Tip() + 1 >= ClockDeadlineHeight(E, nTokenWindow, Tip() + 1).Value() && (uint32_t)Tip() + 1 < nCloses);
    // The COLLECT: the escrow coin C1 pays the claim's share, the rest back to escrow at vout[0].
    const uint64_t u = TokenClaimUnits(nTok, nTok, nTok);
    const CAmount amountEnt = ClaimSatsEntitlement(u, 0, house.amountInsolventPot, house.nInsolventUnits,
                                                   house.nInsolventSatsPerGram);
    CAmount amountPay = 0, amountFee = 0;
    TokenCollectSplit(amountEnt, 0, CScript(), amountPay, amountFee);
    BOOST_REQUIRE(amountPay > 0 && amountFee == 0 && amountEnt < COIN);
    CMutableTransaction col;
    col.nVersion = TRANSACTION_NOTE_VERSION;
    col.nNoteOp = NOTE_OP_TOKEN_COLLECT;
    col.vin.push_back(CTxIn(outC1));
    col.vin.push_back(CTxIn(Fund()));
    col.vout.push_back(CTxOut(COIN - amountEnt, HouseEscrowScript(house.houseID)));
    col.vout.push_back(CTxOut(amountPay, scriptTok));
    col.vout.push_back(CTxOut(COIN - 10000, FcrP2PKH(0x72)));
    NoteTokenCollect tc;
    tc.nHouseID = FCR_HOUSE;
    tc.fEscrowChange = 1;
    tc.vY = {y};
    col.vchNotePayload = FcrEnc(tc);
    SignOwned(col);
    const COutPoint a1 = Note(5000), c1 = Receipt(60000, 50, 90);
    const std::vector<CTransactionRef> vtx = {MakeTransactionRef(col), Register(true, {a1}, FcrP2PKH(0x73)),
                                              Register(false, {c1}, FcrP2PKH(0x74))};
    std::vector<size_t> idx = {0, 1, 2};
    std::string strFirst;
    do {
        std::vector<CTransactionRef> v;
        for (size_t i : idx)
            v.push_back(vtx[i]);
        const std::string r = Mine(v);
        BOOST_REQUIRE_MESSAGE(r.empty(), strprintf("order %u%u%u refused: %s", idx[0], idx[1], idx[2], r));
        const CHouse h = ReadHouse();
        BOOST_CHECK_EQUAL(h.nTokenCollected, 1U);         // the slot op's write
        BOOST_CHECK_EQUAL(h.nTokenUnits, nTok - u);
        BOOST_CHECK_EQUAL(h.nFailedClaimRegs, 2U);        // the registrations' count, added onto it
        const std::string s = Snapshot({a1, c1});
        if (strFirst.empty())
            strFirst = s;
        BOOST_CHECK_MESSAGE(s == strFirst, strprintf("order %u%u%u differs", idx[0], idx[1], idx[2]));
        Undo();
    } while (std::next_permutation(idx.begin(), idx.end()));
}

// The bound reads the confirmed count only: at 2^31 - 1 confirmed, a block of three registrations connects (each reads
// 2^31 - 1), and the next block's registration is refused.
BOOST_FIXTURE_TEST_CASE(r2_block_the_bound_reads_the_confirmed_count, FcrChain)
{
    SeedHouse(0, FAILED_CLAIM_REGS_CONFIRMED_MAX - 1);
    const COutPoint a = Note(1000), b = Note(1000), c = Note(1000), d = Note(1000);
    BOOST_REQUIRE_EQUAL(Mine({Register(true, {a}, FcrP2PKH(0x41)), Register(true, {b}, FcrP2PKH(0x42)),
                              Register(true, {c}, FcrP2PKH(0x43))}), "");
    BOOST_CHECK_EQUAL(ReadHouse().nFailedClaimRegs, FAILED_CLAIM_REGS_CONFIRMED_MAX + 2);
    BOOST_CHECK_EQUAL(Mine({Register(true, {d}, FcrP2PKH(0x44))}), "bad-claim-register-total");
}

// A block whose only change to a large house is its claim count (a header field) writes the house's 'D' alone: the
// block's keys (its undo record) hold no key of its partner record.
BOOST_FIXTURE_TEST_CASE(r2_block_registrations_write_the_house_header_alone, FcrChain)
{
    SeedHouse();
    {
        LOCK(cs_main);
        CHouse h = house;   // 64 more partners with long pledge lists: a partner record of many chunks
        for (uint32_t i = 0; i < 64; i++) {
            HousePartner p = h.vPartner[0];
            p.vOutPledge.clear();
            for (uint32_t j = 0; j < 20; j++)
                p.vOutPledge.push_back(COutPoint(uint256S(strprintf("%x", 0x7e570000 + i * 32 + j)), j));
            p.amountPledge = 0;
            p.amountInsolventPledge = 0;
            h.vPartner.Add(p);
        }
        BOOST_REQUIRE(SideDBTestAccess::WriteHouse(*phousetree, h));
        BOOST_REQUIRE(phousetree->GetHouse(FCR_HOUSE, house));
    }
    const size_t nPartnerBytes = SerializeHousePartners(house).size();
    BOOST_REQUIRE_MESSAGE(nPartnerBytes > 3 * SIDEDB_CHUNK_BYTES, strprintf("partner record %u bytes", nPartnerBytes));
    const COutPoint a = Note(1000), b = Note(1000);
    BOOST_REQUIRE_EQUAL(Mine({Register(true, {a}, FcrP2PKH(0x51)), Register(true, {b}, FcrP2PKH(0x52))}), "");
    BOOST_CHECK_EQUAL(ReadHouse().nFailedClaimRegs, 2U);
    SideDBBlockUndo undo;
    {
        LOCK(cs_main);
        const uint256 hashTip = chainActive.Tip()->GetBlockHash();
        BOOST_REQUIRE(psidedbroot ? ReadSideDBBlockUndo(*psidedbroot, hashTip, undo)   // one record a block, keys by DB
                                  : phousetree->GetBlockUndo(hashTip, undo));
    }
    const std::string strPartners = HouseDB::PartnersRecordKey(FCR_HOUSE);
    std::string strHeader = strPartners;
    strHeader[0] = 'D';   // the 'D' key: the same key with the record's letter
    size_t nPartnerKeys = 0, nHeaderKeys = 0;
    for (const SideDBBlockUndo::Before& b : undo.vBefore) {
        const size_t nAt = b.strKey.find(strPartners);
        if (nAt <= 1)
            nPartnerKeys++;
        if (b.strKey.size() <= strHeader.size() + 1 && b.strKey.find(strHeader) <= 1)
            nHeaderKeys++;
    }
    BOOST_CHECK_MESSAGE(nPartnerKeys == 0, strprintf("the block wrote %u keys of the house's partner record", nPartnerKeys));
    BOOST_CHECK_MESSAGE(nHeaderKeys == 1, strprintf("the block wrote %u keys of the house's header", nHeaderKeys));
}

// The stale sweep: a pooled registration is re-checked at each tip without its signature (no sighash), and stays; it is
// evicted when the next block would be past its claim window. (The pool keeps it out of the templates here by a
// negative priority, so the sweep, not a block, is what removes it.)
BOOST_FIXTURE_TEST_CASE(r2_sweep_rechecks_without_the_signature_and_evicts_at_the_window, FcrChain)
{
    SeedHouse();
    const CTransactionRef ptx = Register(true, {Note(3000)}, FcrP2PKH(0x55));
    const uint64_t n0 = FailedClaimRegisterSigHashesForTest();
    {
        LOCK(cs_main);
        CValidationState state;
        BOOST_REQUIRE_MESSAGE(AcceptToMemoryPool(mempool, state, ptx, nullptr, nullptr, false, 0),
                              "ATMP refused the registration: " + FormatStateMessage(state));
        mempool.PrioritiseTransaction(ptx->GetHash(), -COIN);
    }
    const uint64_t nAdmitted = FailedClaimRegisterSigHashesForTest();
    BOOST_CHECK_EQUAL(nAdmitted, n0 + 1);   // admission checks the signature once
    MineEmpty(3);
    BOOST_CHECK(mempool.exists(ptx->GetHash()));
    BOOST_CHECK_EQUAL(FailedClaimRegisterSigHashesForTest(), nAdmitted);   // three sweeps, no sighash
    // To the last tip at which the next block is still inside the window.
    const int nToLast = (int)nCloses - 2 - Tip();
    BOOST_REQUIRE(nToLast >= 0);
    MineEmpty(nToLast);
    BOOST_REQUIRE_EQUAL(Tip() + 1, (int)nCloses - 1);
    BOOST_CHECK(mempool.exists(ptx->GetHash()));
    MineEmpty(1);   // the next block is at Closes
    BOOST_CHECK_MESSAGE(!mempool.exists(ptx->GetHash()), "the sweep left a registration past its claim window pooled");
    BOOST_CHECK_EQUAL(FailedClaimRegisterSigHashesForTest(), nAdmitted);
}

// R2-1: at each tip the stale sweep re-checks a pooled registration without reading a coin, however many notes it
// burns (40 here), and keeps it. An ordinary pooled note op beside them still has its coins read: the count counts.
BOOST_FIXTURE_TEST_CASE(r2_sweep_of_a_pooled_registration_reads_no_coin, FcrChain)
{
    SeedHouse();
    std::vector<COutPoint> vIn;
    for (int i = 0; i < 40; i++)
        vIn.push_back(Note(1000 + i));
    const CTransactionRef preg = Register(true, vIn, FcrP2PKH(0x56));
    const CTransactionRef pdep = Register(false, {Receipt(60000, 50, 90)}, FcrP2PKH(0x57));
    Pool(preg);
    Pool(pdep);
    const uint64_t c0 = StaleSweepCoinReadsForTest();
    MineEmpty(3);
    BOOST_CHECK(mempool.exists(preg->GetHash()) && mempool.exists(pdep->GetHash()));
    BOOST_CHECK_EQUAL(StaleSweepCoinReadsForTest(), c0);   // three sweeps, no coin read for either
    const CTransactionRef pxfer = Transfer(Note(2000), 2000);
    Pool(pxfer);
    const uint64_t c1 = StaleSweepCoinReadsForTest();
    MineEmpty(1);
    BOOST_CHECK(mempool.exists(pxfer->GetHash()) && mempool.exists(preg->GetHash()));
    BOOST_CHECK_MESSAGE(StaleSweepCoinReadsForTest() >= c1 + 2,
                        strprintf("the sweep read %u coins for the transfer, expected its two inputs at least",
                                  (unsigned)(StaleSweepCoinReadsForTest() - c1)));
}

// A receipt's weight reads its origination's clock (TermClockMaturity). With that height's clock record missing (a
// clock hook with one hole, which records the damage as the real read does), the block holding the deposit registration
// aborts before anything is written (DAMAGED's per-tx check): no claim record, no count, the receipt unspent, no block
// marked invalid. Once the record reads again the registration connects with its weight.
int g_nFcrClockHole = -1;
Readout<int64_t> FcrClockWithHole(int nHeight)
{
    if (nHeight == g_nFcrClockHole) {
        DamageScope::Record("a test clock record");
        return Readout<int64_t>::Unknown();
    }
    return Readout<int64_t>::Known(nHeight);   // the fixture's clock counts plain heights
}
struct FcrClockHoleScope {
    const ClockAtFn fnPrev;
    explicit FcrClockHoleScope(int nHole) : fnPrev(g_fnClockAt)
    {
        g_nFcrClockHole = nHole;
        g_fnClockAt = &FcrClockWithHole;
    }
    ~FcrClockHoleScope()
    {
        g_fnClockAt = fnPrev;
        g_nFcrClockHole = -1;
    }
};

BOOST_FIXTURE_TEST_CASE(r2_block_missing_clock_record_aborts_before_the_record, FcrChain)
{
    SeedHouse();
    const uint32_t nOrig = 7, nMat = 47;   // a height no house window reads
    const COutPoint c1 = Receipt(70000, nOrig, nMat);
    const CTransactionRef reg = Register(false, {c1}, FcrP2PKH(0x63));
    const int nParent = Tip();
    {
        FcrClockHoleScope hole((int)nOrig);
        const std::string r = Mine({reg});
        BOOST_CHECK_MESSAGE(r.find("Damaged database record") != std::string::npos, "the block wasn't aborted: " + r);
        BOOST_CHECK(GetWarnings("statusbar").find("Damaged database record") != std::string::npos);
    }
    BOOST_CHECK_EQUAL(Tip(), nParent);
    {
        LOCK(cs_main);
        for (const auto& it : mapBlockIndex)
            BOOST_CHECK(!(it.second->nStatus & BLOCK_FAILED_MASK));
        BOOST_CHECK(pcoinsTip->HaveCoin(c1));
    }
    BOOST_CHECK_EQUAL(ReadHouse().nFailedClaimRegs, 0U);
    CFailedClaim c;
    BOOST_CHECK(!ReadClaim(c1, c));
    ClearTestShutdownRequest();
    SetMiscWarning("");
    BOOST_REQUIRE_EQUAL(Mine({reg}), "");
    BOOST_REQUIRE(ReadClaim(c1, c));
    BOOST_CHECK_EQUAL(c.nWeight, TermClockMaturity(nOrig, nMat).Value());
    BOOST_CHECK_EQUAL(ReadHouse().nFailedClaimRegs, 1U);
}

BOOST_AUTO_TEST_SUITE_END()
