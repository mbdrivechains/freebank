// Copyright (c) 2026 The FreeBank developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// ===========================================================================
// testing (2026-12-24, the refactor's replay proof, part 1): the per-op round trip for the gold and USD op codes and
// sub-kinds (D-2026-12-23-3, -4, -9; GU-1). The refactor moves the code that reads and writes these payloads, and the
// replay corpus only reaches the shapes the gates and FB-6 happen to build, so each shape is pinned here:
//   1. built with every field set (each trailer present and absent), serialized, decoded by the family's consensus
//      decoder (Decode*Payload, which needs the stream empty), re-serialized: byte-identical;
//   2. one encoding: for every prefix of those bytes, the bytes with one byte appended, and the bytes with any one byte
//      changed (to 00, 01 or ff), whatever decodes re-serializes to exactly the bytes it came from (a decode that
//      doesn't round-trip would be two encodings of one payload, so two txids for one op);
//   3. the whole transaction (its family's version and op byte, the payload, an issued annex where the version carries
//      one, with and without a witness) serialized, read back and re-serialized: byte-identical, same txid, same payload.
// The op codes: house 19 RATE (POST, SETKEY, POST_USD), 20 CHARTER (ADD native and Ethereum, REMOVE, RELATED), 22 VAULT
// (ADD, REMOVE); note 3 REDEEM (holder, discharge, the discharge with choices paid in tokens), 7 DEMAND (modes 0-4, with
// and without the bid height S); deposit 5 DEMAND (no trailer, the choice, S alone, the choice and S), 6 PROTEST and
// 7 DISCHARGE (with and without the choice trailer); token 1 CREATE and 3 BURN (the pre-switch forms), 13 CREATE_V2
// (gold, USD, general; Ethereum and off-FreeBank backing), 14 BURN_V2 (both forms), 15 ROTATE_ISSUER, 16 ROTATE_FREEZE
// (a new key and the removal). Serialization only: no rule is checked here (the shape and connect checks have their
// own suites).
// ===========================================================================

#include <deposit.h>
#include <house.h>
#include <issued.h>
#include <note.h>
#include <primitives/transaction.h>
#include <script/script.h>
#include <streams.h>
#include <test/test_bitcoin.h>
#include <uint256.h>
#include <utilstrencodings.h>
#include <version.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <functional>
#include <string>
#include <vector>

BOOST_FIXTURE_TEST_SUITE(gu_roundtrip_tests, BasicTestingSetup)

namespace {

template <typename T>
std::vector<unsigned char> Ser(const T& x)
{
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << x;
    return std::vector<unsigned char>(ss.begin(), ss.end());
}

std::vector<unsigned char> Bytes(size_t n, unsigned char seed)
{
    std::vector<unsigned char> v(n);
    for (size_t i = 0; i < n; ++i)
        v[i] = (unsigned char)(seed + 7 * i + 1);
    return v;
}

uint256 Id(unsigned char seed)
{
    uint256 u;
    for (int i = 0; i < 32; ++i)
        *(u.begin() + i) = (unsigned char)(seed * 3 + i + 1);
    return u;
}

DemandTokenChoice Choice(uint8_t nKind, int nIds, unsigned char seed)
{
    DemandTokenChoice c;
    c.nKind = nKind;
    for (int i = 0; i < nIds; ++i)
        c.vTokenID.push_back(Id(seed + i));
    std::sort(c.vTokenID.begin(), c.vTokenID.end());
    return c;
}

int g_nCases = 0;   // decodable byte strings checked by the one-encoding sweep (all suites)

/** 1 and 2: x's bytes decode and re-serialize identically, and no nearby byte string decodes to anything but itself. */
template <typename T>
std::vector<unsigned char> RoundTrip(const T& x, const std::function<bool(const std::vector<unsigned char>&, T&)>& decode,
                                     const std::string& name)
{
    const std::vector<unsigned char> full = Ser(x);
    T back;
    BOOST_CHECK_MESSAGE(decode(full, back), name + ": its own bytes do not decode: " + HexStr(full));
    BOOST_CHECK_MESSAGE(Ser(back) == full, name + ": decoded and re-serialized, the bytes differ: " + HexStr(full));
    std::vector<std::vector<unsigned char>> cases;
    for (size_t n = 0; n < full.size(); ++n)
        cases.emplace_back(full.begin(), full.begin() + n);
    for (unsigned char b : {0x00, 0x01, 0x02, 0xfd, 0xff}) {
        cases.push_back(full);
        cases.back().push_back(b);
    }
    for (size_t i = 0; i < full.size(); ++i) {
        for (unsigned char b : {0x00, 0x01, 0xff}) {
            if (full[i] == b)
                continue;
            cases.push_back(full);
            cases.back()[i] = b;
        }
    }
    int nDecoded = 0;
    for (const std::vector<unsigned char>& c : cases) {
        T y;
        if (!decode(c, y))
            continue;
        ++nDecoded;
        BOOST_CHECK_MESSAGE(Ser(y) == c, name + ": a byte string decodes but re-serializes to other bytes: " + HexStr(c) +
                                             " -> " + HexStr(Ser(y)));
    }
    g_nCases += nDecoded;
    return full;
}

template <typename T>
std::function<bool(const std::vector<unsigned char>&, T&)> HouseDec()
{
    return [](const std::vector<unsigned char>& v, T& p) { return DecodeHousePayload(v, p); };
}
template <typename T>
std::function<bool(const std::vector<unsigned char>&, T&)> NoteDec()
{
    return [](const std::vector<unsigned char>& v, T& p) { return DecodeNotePayload(v, p); };
}
template <typename T>
std::function<bool(const std::vector<unsigned char>&, T&)> DepositDec()
{
    return [](const std::vector<unsigned char>& v, T& p) { return DecodeDepositPayload(v, p); };
}
template <typename T>
std::function<bool(const std::vector<unsigned char>&, T&)> IssuedDec()
{
    return [](const std::vector<unsigned char>& v, T& p) { return DecodeIssuedPayload(v, p); };
}

/** 3: the whole transaction, with and without a witness and an annex. */
void TxRoundTrip(int32_t nVersion, uint8_t nOp, const std::vector<unsigned char>& payload, const std::string& name,
                 bool fAnnex)
{
    for (int fWitness = 0; fWitness < 2; ++fWitness) {
        CMutableTransaction mtx;
        mtx.nVersion = nVersion;
        mtx.vin.resize(2);
        mtx.vin[0].prevout = COutPoint(Id(90), 1);
        mtx.vin[0].scriptSig = CScript() << std::vector<unsigned char>(Bytes(71, 5)) << std::vector<unsigned char>(Bytes(33, 9));
        mtx.vin[1].prevout = COutPoint(Id(91), 0);
        if (fWitness)
            mtx.vin[1].scriptWitness.stack = {Bytes(72, 3), Bytes(33, 4)};
        mtx.vout.resize(3);
        for (size_t i = 0; i < mtx.vout.size(); ++i) {
            mtx.vout[i].nValue = 1000 * (i + 1);
            mtx.vout[i].scriptPubKey = CScript() << OP_DUP << OP_HASH160 << Bytes(20, i) << OP_EQUALVERIFY << OP_CHECKSIG;
        }
        mtx.nLockTime = 1234;
        switch (nVersion) {
        case TRANSACTION_HOUSE_VERSION:   mtx.nHouseOp = nOp;   mtx.vchHousePayload = payload;   break;
        case TRANSACTION_NOTE_VERSION:    mtx.nNoteOp = nOp;    mtx.vchNotePayload = payload;    break;
        case TRANSACTION_DEPOSIT_VERSION: mtx.nDepositOp = nOp; mtx.vchDepositPayload = payload; break;
        case TRANSACTION_TOKEN_VERSION:   mtx.nIssuedOp = nOp;  mtx.vchIssuedPayload = payload;  break;
        default: BOOST_FAIL("TxRoundTrip: no family for version " + std::to_string(nVersion));
        }
        if (fAnnex) {
            CIssuedOut o;
            o.nOut = 0;
            o.tokenID = Id(77);
            o.nUnits = 25000;
            o.nFrozen = 0;
            mtx.vIssuedOut.push_back(o);
            o.nOut = 2;
            o.tokenID = Id(78);
            o.nUnits = 1;
            o.nFrozen = 1;
            mtx.vIssuedOut.push_back(o);
        }
        const std::vector<unsigned char> b = Ser(mtx);
        CDataStream ss(b, SER_NETWORK, PROTOCOL_VERSION);
        CMutableTransaction back;
        ss >> back;
        const std::string what = name + (fWitness ? " (witness)" : "") + (fAnnex ? " (annex)" : "");
        BOOST_CHECK_MESSAGE(ss.empty(), what + ": the tx left bytes unread");
        BOOST_CHECK_MESSAGE(Ser(back) == b, what + ": the tx re-serialized differently");
        BOOST_CHECK_MESSAGE(CTransaction(back).GetHash() == CTransaction(mtx).GetHash(), what + ": the txid moved");
        BOOST_CHECK_MESSAGE(CTransaction(back).GetWitnessHash() == CTransaction(mtx).GetWitnessHash(), what + ": the wtxid moved");
        const std::vector<unsigned char>* p = nVersion == TRANSACTION_HOUSE_VERSION ? &back.vchHousePayload :
                                              nVersion == TRANSACTION_NOTE_VERSION ? &back.vchNotePayload :
                                              nVersion == TRANSACTION_DEPOSIT_VERSION ? &back.vchDepositPayload :
                                                                                         &back.vchIssuedPayload;
        BOOST_CHECK_MESSAGE(*p == payload, what + ": the payload came back different");
        BOOST_CHECK_MESSAGE(back.vIssuedOut.size() == mtx.vIssuedOut.size(), what + ": the annex came back different");
    }
}

} // namespace

BOOST_AUTO_TEST_CASE(house_rate_charter_vault)
{
    for (uint8_t nKind : {HOUSE_RATE_POST, HOUSE_RATE_SETKEY, HOUSE_RATE_POST_USD}) {
        HouseRate r;
        r.nHouseID = 7;
        r.nKind = nKind;
        r.nBid = nKind == HOUSE_RATE_SETKEY ? 0 : 812345;
        r.nAsk = nKind == HOUSE_RATE_SETKEY ? 0 : 834567;
        if (nKind == HOUSE_RATE_SETKEY) {
            r.vchRatePubKey = Bytes(33, 2);
            r.vApproverIndex = {0, 2};
            r.vApproverSig = {Bytes(71, 1), Bytes(72, 2)};
        } else {
            r.vchRateSig = Bytes(71, 3);
        }
        r.houseID = Id(4);
        r.nPrevSeq = 41;
        if (nKind == HOUSE_RATE_POST_USD) {
            r.nUsdBid = 9123;
            r.nUsdAsk = 9456;
        }
        const std::string name = "house RATE kind " + std::to_string(nKind);
        TxRoundTrip(TRANSACTION_HOUSE_VERSION, HOUSE_OP_RATE, RoundTrip<HouseRate>(r, HouseDec<HouseRate>(), name), name, false);
    }
    for (int nCase = 0; nCase < 4; ++nCase) {
        HouseCharter c;
        c.nHouseID = 3;
        c.nKind = nCase < 2 ? HOUSE_CHARTER_ADD : nCase == 2 ? HOUSE_CHARTER_REMOVE : HOUSE_CHARTER_RELATED;
        if (nCase == 0) {            // ADD, native: the token id's 32 bytes, grams from the kind
            c.nChainID = CHARTER_CHAIN_NATIVE;
            const uint256 token = Id(12);
            c.vchContract = std::vector<unsigned char>(token.begin(), token.end());
        } else if (nCase == 1) {     // ADD, Ethereum
            c.nChainID = 1;
            c.vchContract = Bytes(20, 6);
            c.nDecimals = 18;
            c.nGramsNum = 31103;
            c.nGramsDen = 1000;
        }
        c.nRelated = nCase == 3 ? 2 : 1;
        c.nIndex = nCase >= 2 ? 1 : 0;
        c.vApproverIndex = {1};
        c.vApproverSig = {Bytes(70, 8)};
        c.houseID = Id(5);
        c.nPrevSeq = 3;
        const std::string name = "house CHARTER case " + std::to_string(nCase);
        TxRoundTrip(TRANSACTION_HOUSE_VERSION, HOUSE_OP_CHARTER, RoundTrip<HouseCharter>(c, HouseDec<HouseCharter>(), name),
                    name, false);
    }
    for (uint8_t nKind : {HOUSE_VAULT_ADD, HOUSE_VAULT_REMOVE}) {
        HouseVault v;
        v.nHouseID = 9;
        v.nKind = nKind;
        v.nChainID = 11155111;
        v.vchAddress = Bytes(20, 10);
        if (nKind == HOUSE_VAULT_ADD)
            v.vchAddressSig = Bytes(65, 11);
        v.nIndex = nKind == HOUSE_VAULT_REMOVE ? 2 : 0;
        v.vApproverIndex = {0, 1};
        v.vApproverSig = {Bytes(71, 12), Bytes(71, 13)};
        v.houseID = Id(6);
        v.nPrevSeq = 5;
        const std::string name = "house VAULT kind " + std::to_string(nKind);
        TxRoundTrip(TRANSACTION_HOUSE_VERSION, HOUSE_OP_VAULT, RoundTrip<HouseVault>(v, HouseDec<HouseVault>(), name), name,
                    false);
    }
}

BOOST_AUTO_TEST_CASE(note_demand_and_redeem)
{
    for (uint8_t nMode = 0; nMode <= NOTE_DEMAND_MODE_PREAUTH_QUEUE_CHOICE; ++nMode) {
        for (uint32_t nBid : {0u, 812u}) {
            NoteDemand d;
            d.nHouseID = 4;
            d.vUnits = {100000, 25000};
            d.vchHolderPubKey = Bytes(33, 20);
            d.vchHolderSig = Bytes(71, 21);
            d.fPreAuth = nMode;
            d.nPriorDemandHeight = nMode == NOTE_DEMAND_MODE_PREAUTH_QUEUE ? 77 : 0;
            if (nMode != NOTE_DEMAND_MODE_PLAIN) {
                d.vchPayoutScript = Bytes(25, 22);
                d.vchPreAuthSig = Bytes(72, 23);
            }
            if (NoteDemandModeHasChoice(nMode))
                d.choice = Choice(nMode == NOTE_DEMAND_MODE_PREAUTH_CHOICE ? ISSUED_KIND_GOLD_MG : ISSUED_KIND_USD_CENTS, 3, 30);
            d.nBidHeight = nBid;
            const std::string name = "note DEMAND mode " + std::to_string(nMode) + (nBid ? " with S" : "");
            TxRoundTrip(TRANSACTION_NOTE_VERSION, NOTE_OP_DEMAND, RoundTrip<NoteDemand>(d, NoteDec<NoteDemand>(), name), name,
                        false);
        }
    }
    for (uint8_t nMode : {(uint8_t)0, NOTE_DISCHARGE_PREAUTH, NOTE_DISCHARGE_CHOICE}) {
        NoteRedeem r;
        r.nHouseID = 4;
        r.fBrassage = 1;
        r.vchHolderPubKey = Bytes(33, 40);
        r.vchHolderSig = Bytes(71, 41);
        r.fPreAuthDischarge = nMode;
        r.nRateNamed = 811000;
        if (nMode) {
            for (int i = 0; i < 2; ++i) {
                NoteDischargeEntry e;
                e.demandId = Id(50 + i);
                e.vchHolderPubKey = Bytes(33, 52 + i);
                e.vPreAuthUnits = {10000u + i};
                e.vchPayoutScript = Bytes(25, 54 + i);
                e.vchPreAuthSig = Bytes(72, 56 + i);
                r.vDischarge.push_back(e);
            }
        }
        if (nMode == NOTE_DISCHARGE_CHOICE)   // entry 0 named gold tokens, entry 1 made no choice
            r.vDischargeChoice = {Choice(ISSUED_KIND_GOLD_MG, 2, 60), DemandTokenChoice()};
        const std::string name = "note REDEEM discharge mode " + std::to_string(nMode);
        const std::vector<unsigned char> b = RoundTrip<NoteRedeem>(r, NoteDec<NoteRedeem>(), name);
        TxRoundTrip(TRANSACTION_NOTE_VERSION, NOTE_OP_REDEEM, b, name, false);
        if (nMode == NOTE_DISCHARGE_CHOICE)   // the delivery: the house pays the choice in tokens (the annex)
            TxRoundTrip(TRANSACTION_NOTE_VERSION, NOTE_OP_REDEEM, b, name + " delivered in tokens", true);
    }
}

BOOST_AUTO_TEST_CASE(deposit_demand_protest_discharge)
{
    for (int nCase = 0; nCase < 4; ++nCase) {   // no trailer; the choice; S alone; the choice and S
        DepositDemand d;
        d.nHouseID = 2;
        d.nPrincipal = 5000000;
        d.nRateBps = 450;
        d.nMaturityHeight = 1200;
        d.nOriginationHeight = 300;
        d.vchHolderPubKey = Bytes(33, 70);
        d.vchPayoutScript = Bytes(25, 71);
        d.vchPreAuthSig = Bytes(72, 72);
        if (nCase == 1 || nCase == 3)
            d.choice = Choice(ISSUED_KIND_USD_CENTS, 2, 80);
        if (nCase >= 2)
            d.nBidHeight = 1250;
        const std::string name = "deposit DEMAND case " + std::to_string(nCase);
        TxRoundTrip(TRANSACTION_DEPOSIT_VERSION, DEPOSIT_OP_DEMAND, RoundTrip<DepositDemand>(d, DepositDec<DepositDemand>(), name),
                    name, false);
    }
    for (int fChoice = 0; fChoice < 2; ++fChoice) {
        DepositProtest p;
        p.nHouseID = 2;
        p.nPrincipal = 5000000;
        p.nRateBps = 450;
        p.nMaturityHeight = 1200;
        p.nOriginationHeight = 300;
        p.nDemandTag = 1251;
        p.vchHolderPubKey = Bytes(33, 73);
        p.nPrevProtestOpen = 1;
        p.nPrevProtestHeight = 1260;
        p.nPrevProtestDemandHeight = 1251;
        p.vchPayoutScript = Bytes(25, 74);
        p.vchPreAuthSig = Bytes(72, 75);
        p.vchHolderSig = Bytes(71, 76);
        if (fChoice)
            p.choice = Choice(ISSUED_KIND_GOLD_MG, 1, 81);
        const std::string name = std::string("deposit PROTEST") + (fChoice ? " with the choice" : "");
        TxRoundTrip(TRANSACTION_DEPOSIT_VERSION, DEPOSIT_OP_PROTEST,
                    RoundTrip<DepositProtest>(p, DepositDec<DepositProtest>(), name), name, false);
    }
    for (int fChoice = 0; fChoice < 2; ++fChoice) {
        DepositDischarge x;
        x.nHouseID = 2;
        for (int i = 0; i < 3; ++i) {
            DepositDischargeEntry e;
            e.vchHolderPubKey = Bytes(33, 90 + i);
            e.vchPayoutScript = Bytes(25, 93 + i);
            e.vchPreAuthSig = Bytes(72, 96 + i);
            x.vEntries.push_back(e);
        }
        x.nPrevProtestOpen = 1;
        x.nRateNamed = 820000;
        x.fBrassage = 1;
        x.vchHousePubKey = Bytes(33, 99);
        x.vchHouseSig = Bytes(71, 100);
        if (fChoice)
            x.vChoice = {DemandTokenChoice(), Choice(ISSUED_KIND_USD_CENTS, 2, 101), Choice(ISSUED_KIND_GOLD_MG, 1, 103)};
        const std::string name = std::string("deposit DISCHARGE") + (fChoice ? " with choices" : "");
        const std::vector<unsigned char> b = RoundTrip<DepositDischarge>(x, DepositDec<DepositDischarge>(), name);
        TxRoundTrip(TRANSACTION_DEPOSIT_VERSION, DEPOSIT_OP_DISCHARGE, b, name, false);
        if (fChoice)
            TxRoundTrip(TRANSACTION_DEPOSIT_VERSION, DEPOSIT_OP_DISCHARGE, b, name + " delivered in tokens", true);
    }
}

BOOST_AUTO_TEST_CASE(token_ops)
{
    {
        IssuedCreate c;   // the pre-switch CREATE (USD), still a live code
        c.nKind = ISSUED_KIND_USD_CENTS;
        c.strTicker = "USDX";
        c.vchIssuerKey = Bytes(33, 110);
        c.vchFreezeKey = Bytes(33, 111);
        c.vchBackingContract = Bytes(20, 112);
        c.vchBackingAddress = Bytes(20, 113);
        c.strUpstream = "acme";
        c.nIssuerHouseID = 1;
        c.vchIssuerSig = Bytes(71, 114);
        TxRoundTrip(TRANSACTION_TOKEN_VERSION, ISSUED_OP_CREATE, RoundTrip<IssuedCreate>(c, IssuedDec<IssuedCreate>(), "token CREATE"),
                    "token CREATE", false);
    }
    for (int nCase = 0; nCase < 3; ++nCase) {   // gold/Ethereum, USD/off FreeBank, general/Ethereum
        IssuedCreateV2 c;
        c.nKind = nCase == 0 ? ISSUED_KIND_GOLD_MG : nCase == 1 ? ISSUED_KIND_USD_CENTS : ISSUED_KIND_GENERAL;
        c.strTicker = nCase == 0 ? "GLDX" : nCase == 1 ? "USDY" : "WIDGET";
        if (nCase == 2) {
            c.strUnitName = "widget";
            c.nDecimals = 6;
        }
        c.vchIssuerKey = Bytes(33, 120);
        if (nCase != 1)
            c.vchFreezeKey = Bytes(33, 121);
        c.nBackingForm = nCase == 1 ? ISSUED_BACKING_OFFCHAIN : ISSUED_BACKING_ETHEREUM;
        if (nCase == 1) {
            c.strBackingStatement = "held at a bank in Zurich, audited monthly";
        } else {
            c.vchBackingContract = Bytes(20, 122);
            c.vchBackingAddress = Bytes(20, 123);
        }
        c.nBurnForms = nCase == 0 ? ISSUED_BURN_ETHEREUM : ISSUED_BURN_FORMS_ALL;
        c.nBurnMinUnits = 10000;
        c.strUpstream = "upstream-co";
        c.nIssuerHouseID = nCase;
        c.vchIssuerSig = Bytes(71, 124);
        const std::string name = "token CREATE_V2 case " + std::to_string(nCase);
        TxRoundTrip(TRANSACTION_TOKEN_VERSION, ISSUED_OP_CREATE_V2, RoundTrip<IssuedCreateV2>(c, IssuedDec<IssuedCreateV2>(), name),
                    name, false);
    }
    {
        IssuedBurn b;
        b.tokenID = Id(130);
        b.nUnits = 55555;
        b.vchEthDest = Bytes(20, 131);
        TxRoundTrip(TRANSACTION_TOKEN_VERSION, ISSUED_OP_BURN, RoundTrip<IssuedBurn>(b, IssuedDec<IssuedBurn>(), "token BURN"),
                    "token BURN", true);
    }
    for (uint8_t nForm : {ISSUED_BURN_ETHEREUM, ISSUED_BURN_OFFCHAIN}) {
        IssuedBurnV2 b;
        b.tokenID = Id(132);
        b.nUnits = 66666;
        b.nForm = nForm;
        b.vchDest = Bytes(nForm == ISSUED_BURN_ETHEREUM ? 20 : 32, 133);
        const std::string name = "token BURN_V2 form " + std::to_string(nForm);
        TxRoundTrip(TRANSACTION_TOKEN_VERSION, ISSUED_OP_BURN_V2, RoundTrip<IssuedBurnV2>(b, IssuedDec<IssuedBurnV2>(), name),
                    name, true);
    }
    {
        IssuedRotateIssuer r;
        r.tokenID = Id(140);
        r.vchNewKey = Bytes(33, 141);
        r.vchIssuerSig = Bytes(71, 142);
        TxRoundTrip(TRANSACTION_TOKEN_VERSION, ISSUED_OP_ROTATE_ISSUER,
                    RoundTrip<IssuedRotateIssuer>(r, IssuedDec<IssuedRotateIssuer>(), "token ROTATE_ISSUER"), "token ROTATE_ISSUER",
                    false);
    }
    for (int fRemove = 0; fRemove < 2; ++fRemove) {
        IssuedRotateFreeze r;
        r.tokenID = Id(143);
        if (!fRemove)
            r.vchNewKey = Bytes(33, 144);
        r.vchIssuerSig = Bytes(71, 145);
        r.vchFreezeSig = Bytes(72, 146);
        const std::string name = std::string("token ROTATE_FREEZE") + (fRemove ? " (removal)" : " (new key)");
        TxRoundTrip(TRANSACTION_TOKEN_VERSION, ISSUED_OP_ROTATE_FREEZE,
                    RoundTrip<IssuedRotateFreeze>(r, IssuedDec<IssuedRotateFreeze>(), name), name, false);
    }
    BOOST_TEST_MESSAGE("gu_roundtrip_tests: " << g_nCases << " decodable byte strings checked for one encoding");
    BOOST_CHECK(g_nCases > 0);
}

/** The one-encoding rules the trailers state, by bytes (a hand-built string each, so the sweep above can't miss them by
 *  never generating it): a bid height of 0 and a choice of no kind never decode as a trailer. */
BOOST_AUTO_TEST_CASE(trailer_one_encoding_by_bytes)
{
    NoteDemand d;
    d.nHouseID = 1;
    d.vUnits = {1000};
    d.vchHolderPubKey = Bytes(33, 1);
    d.vchHolderSig = Bytes(71, 2);
    std::vector<unsigned char> b = Ser(d);
    NoteDemand y;
    BOOST_CHECK(DecodeNotePayload(b, y) && y.nBidHeight == 0);
    std::vector<unsigned char> z = b;
    z.insert(z.end(), {0, 0, 0, 0});   // S = 0 as a trailer: refused (0 means none, and none is no bytes)
    BOOST_CHECK(!DecodeNotePayload(z, y));
    z = b;
    z.insert(z.end(), {5, 0, 0, 0});   // S = 5: decodes, and keeps its bytes
    BOOST_CHECK(DecodeNotePayload(z, y) && y.nBidHeight == 5 && Ser(y) == z);

    DepositDemand dd;
    dd.nHouseID = 1;
    dd.vchHolderPubKey = Bytes(33, 3);
    std::vector<unsigned char> db = Ser(dd);
    DepositDemand dy;
    std::vector<unsigned char> dz = db;
    dz.insert(dz.end(), {0, 0});           // a choice slot of kind 0 with no S after it: refused
    BOOST_CHECK(!DecodeDepositPayload(dz, dy));
    dz.insert(dz.end(), {9, 0, 0, 0});     // ... with S after it: decodes (S alone), and keeps its bytes
    BOOST_CHECK(DecodeDepositPayload(dz, dy) && dy.nBidHeight == 9 && !dy.choice.IsSet() && Ser(dy) == dz);
    dz = db;
    dz.push_back(0);
    dz.push_back(1);                       // kind 0 with one id, then S: refused (ids under no kind)
    dz.insert(dz.end(), 32, 0x11);
    dz.insert(dz.end(), {9, 0, 0, 0});
    BOOST_CHECK(!DecodeDepositPayload(dz, dy));

    DepositProtest p;
    std::vector<unsigned char> pb = Ser(p);
    DepositProtest py;
    std::vector<unsigned char> pz = pb;
    pz.insert(pz.end(), {0, 0});           // a choice trailer of no kind: refused
    BOOST_CHECK(!DecodeDepositPayload(pz, py));

    DepositDischarge x;
    std::vector<unsigned char> xb = Ser(x);
    DepositDischarge xy;
    std::vector<unsigned char> xz = xb;
    xz.push_back(0);                       // an empty choice list as a trailer: refused
    BOOST_CHECK(!DecodeDepositPayload(xz, xy));
}

BOOST_AUTO_TEST_SUITE_END()
