// Copyright (c) 2026 The FreeBank developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// ===========================================================================
// testing (2026-12-23): GU-1's vault display (HOUSE_OP_VAULT, op 22, D-2026-12-23-3) at Stressed and Deferred houses,
// one of the gaps in security's vault rating (gateway docs/security/reviews/2026-12-23-gu1-pieces.md, "Untested").
// The rule comes from the design, not the code: the vault note (inbox/freebankd/done/2026-12-23-from-design-vault-display.md,
// point 1) says entries "are added and removed by the charter op's existing approvers and take effect at once", and draft 4
// (gateway docs/design/units/NATIVE_GOLD_USD_DESIGN.md) adds nothing on house status. So the assertion is that a vault op
// is approved at exactly the house states where a charter op is, for ADD and REMOVE, on the block and mempool paths:
// the states are built from stored fields as the chain derives them (HouseEffectiveStatus), not by storing a derived
// letter. Which states those are (Open, Stressed, Deferred; not Insolvent or WoundDown) is the charter's rule today; the
// design never says it for the vault, so testing's report flags it as a question for design (a Stressed or Deferred
// house can remove the addresses it listed).
// The other gaps (a pre-switch op 22 through ATMP and full ConnectBlock order, the sweeps evicting a pooled vault op, the
// RPCs) are in test/integration/gu_vault_roundtrip.sh.
// ===========================================================================

#include <chainparams.h>
#include <consensus/validation.h>
#include <house.h>
#include <houserate.h>
#include <key.h>
#include <primitives/transaction.h>
#include <streams.h>
#include <test/test_bitcoin.h>
#include <validation.h>
#include <bill.h>      // validation_credit.h's types
#include <deposit.h>
#include <pool.h>
#include <token.h>
#include <validation_credit.h>   // CheckHouseOperation

#include <boost/test/unit_test.hpp>

#include <string>
#include <utility>
#include <vector>

BOOST_FIXTURE_TEST_SUITE(gu_vault_tests, BasicTestingSetup)

namespace {
const uint32_t GVT_HOUSE = 5;
const uint256 GVT_HOUSE_ID = uint256S("c0ffee");

template <typename T>
CMutableTransaction GvtTx(uint8_t nOp, const T& payload)
{
    CMutableTransaction mtx;
    mtx.nVersion = TRANSACTION_HOUSE_VERSION;
    mtx.nHouseOp = nOp;
    mtx.vin.push_back(CTxIn(COutPoint(uint256S("6a17"), 0)));
    mtx.vout.push_back(CTxOut(1000, CScript() << OP_TRUE));
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << payload;
    mtx.vchHousePayload.assign(ss.begin(), ss.end());
    return mtx;
}

/** The payload signed by these keys at partner indexes 0 and 1: they sign the finished tx without their signatures. */
template <typename T>
T GvtSigned(uint8_t nOp, T p, const std::vector<const CKey*>& vKey, uint256 (*fnSigHash)(const CTransaction&))
{
    p.vApproverIndex.clear();
    p.vApproverSig.clear();
    const uint256 h = fnSigHash(CTransaction(GvtTx(nOp, p)));
    for (size_t i = 0; i < vKey.size(); i++) {
        std::vector<unsigned char> vchSig;
        BOOST_REQUIRE(vKey[i]->Sign(h, vchSig));
        p.vApproverIndex.push_back((uint32_t)i);
        p.vApproverSig.push_back(vchSig);
    }
    return p;
}

struct GvtState {
    const char* name;
    char chExpect;          // HouseEffectiveStatus at nHeight
    int nHeight;
    void (*fnSet)(CHouse&);
};
} // namespace

BOOST_AUTO_TEST_CASE(gu_vault_live_houses_as_the_charter)
{
    // From the switch: below it CheckHouseOperation refuses a vault op first (OP-2's CheckOpSwitch, op_switch_tests).
    struct SwitchOn {
        const int nBefore = Params().GetConsensus().nNativeTokenHeight;
        SwitchOn() { UpdateNativeTokenHeight(0); }
        ~SwitchOn() { UpdateNativeTokenHeight(nBefore); }
    } switchOn;
    CKey k0, k1;
    k0.MakeNewKey(true);
    k1.MakeNewKey(true);
    CHouse base;
    base.nHouseID = GVT_HOUSE;
    base.houseID = GVT_HOUSE_ID;
    base.nTier = HOUSE_TIER_MULTI_PARTNER;
    base.nThresholdM = 2;
    base.strClassID = "gvt";
    base.nDenomMgGold = 1000;
    base.status = HOUSE_STATUS_OPEN;
    base.nRegisteredHeight = 1000;
    base.nLastAttestHeight = 1000;
    base.amountLastAttestReserves = 100 * COIN;
    for (const CKey* k : {&k0, &k1}) {
        HousePartner p;
        const CPubKey pub = k->GetPubKey();
        p.vchPubKey.assign(pub.begin(), pub.end());
        p.amountPledge = HOUSE_MIN_PLEDGE;
        p.status = HOUSE_PARTNER_ACTIVE;
        base.vPartner.Add(p);
    }

    // The ops, approved by both partners (M = 2).
    HouseVault add;
    add.nHouseID = GVT_HOUSE;
    add.nKind = HOUSE_VAULT_ADD;
    add.nChainID = 1;
    add.vchAddress.assign(20, 0x11);
    add.vchAddressSig.assign(65, 0x1b);
    add.houseID = GVT_HOUSE_ID;
    HouseVault rem = add;
    rem.nKind = HOUSE_VAULT_REMOVE;
    rem.vchAddressSig.clear();
    HouseCharter ch;   // the charter op CheckHouseOperation approves (ConnectIssuedTx applies it, not reached here)
    ch.nHouseID = GVT_HOUSE;
    ch.nKind = HOUSE_CHARTER_ADD;
    ch.nChainID = 1;
    ch.vchContract.assign(20, 0x22);
    ch.nDecimals = 18;
    ch.nGramsNum = 1;
    ch.nGramsDen = 1;
    ch.houseID = GVT_HOUSE_ID;
    const CMutableTransaction txAdd = GvtTx(HOUSE_OP_VAULT, GvtSigned(HOUSE_OP_VAULT, add, {&k0, &k1}, HouseVaultSigHash));
    const CMutableTransaction txRem = GvtTx(HOUSE_OP_VAULT, GvtSigned(HOUSE_OP_VAULT, rem, {&k0, &k1}, HouseVaultSigHash));
    const CMutableTransaction txCh = GvtTx(HOUSE_OP_CHARTER, GvtSigned(HOUSE_OP_CHARTER, ch, {&k0, &k1}, HouseCharterSigHash));

    const auto fnCheck = [](const CMutableTransaction& mtx, const CHouse& house, int nHeight, bool fMempool) {
        const auto fnGetHouse = [&](uint32_t id, CHouse& out) {
            if (id != house.nHouseID)
                return false;
            out = house;
            return true;
        };
        CValidationState state;
        CHouse houseOut;
        const bool fOk = CheckHouseOperation(CTransaction(mtx), state, nHeight, fnGetHouse,
                                             [](const uint256&) { return false; }, [](const std::string&) { return false; },
                                             [](const COutPoint&, Coin&) { return false; },
                                             [](uint32_t, uint256&) { return false; }, houseOut, fMempool ? OpPath::ATMP : OpPath::BLOCK);
        int nDoS = 0;
        state.IsInvalid(nDoS);
        return std::make_pair(fOk ? std::string() : state.GetRejectReason(), nDoS);
    };

    // Each state from the fields the chain stores (house_tests' derivations), checked before use.
    const std::vector<GvtState> vState = {
        {"Open", HOUSE_STATUS_OPEN, 1000, [](CHouse&) {}},
        {"Stressed (an ATTEST's ratio breach)", HOUSE_STATUS_STRESSED, 1010,
         [](CHouse& h) { h.nStressSinceHeight = 1000; }},
        {"Deferred (option clause invoked)", HOUSE_STATUS_DEFERRED, 1200,
         [](CHouse& h) {
             h.nStressSinceHeight = 1100;
             h.nDeferInvokedHeight = 1200;
             h.nDeferActivations = 1;
             h.nDeferLastActivation = 1200;
             h.nLastAttestHeight = 1190;
         }},
        {"Insolvent (the stress window ran out)", HOUSE_STATUS_INSOLVENT, 1000 + (int)HOUSE_STRESSED_WINDOW,
         [](CHouse& h) { h.nStressSinceHeight = 1000; }},
        {"Insolvent (a protest with no cure)", HOUSE_STATUS_INSOLVENT, 1000,
         [](CHouse& h) { h.nNoCureHeight = 1000; }},
        {"Insolvent (materialized)", HOUSE_STATUS_INSOLVENT, 1000, [](CHouse& h) { h.status = HOUSE_STATUS_INSOLVENT; }},
        {"WoundDown", HOUSE_STATUS_WOUNDDOWN, 1000, [](CHouse& h) { h.status = HOUSE_STATUS_WOUNDDOWN; }},
    };
    int nLive = 0;
    for (const GvtState& s : vState) {
        CHouse house = base;
        s.fnSet(house);
        BOOST_REQUIRE_MESSAGE(HouseEffectiveStatus(house, s.nHeight) == s.chExpect,
                              std::string("setup: the house is not ") + s.name);
        for (const bool fMempool : {false, true}) {
            const std::string strPath = fMempool ? " (mempool)" : " (block)";
            const auto rCh = fnCheck(txCh, house, s.nHeight, fMempool);
            const auto rAdd = fnCheck(txAdd, house, s.nHeight, fMempool);
            const auto rRem = fnCheck(txRem, house, s.nHeight, fMempool);
            // The design's rule: the vault is approved as the charter is.
            BOOST_CHECK_MESSAGE(rAdd.first.empty() == rCh.first.empty(),
                                std::string("gu-vault-status: a vault ADD at a ") + s.name + " house" + strPath + " is " +
                                (rAdd.first.empty() ? "approved" : "refused (" + rAdd.first + ")") + ", a charter op " +
                                (rCh.first.empty() ? "approved" : "refused (" + rCh.first + ")"));
            BOOST_CHECK_MESSAGE(rRem.first.empty() == rCh.first.empty(),
                                std::string("gu-vault-status: a vault REMOVE at a ") + s.name + " house" + strPath + " is " +
                                (rRem.first.empty() ? "approved" : "refused (" + rRem.first + ")") + ", a charter op " +
                                (rCh.first.empty() ? "approved" : "refused (" + rCh.first + ")"));
            // And where it is refused, it is for the house's state, at the charter's score.
            if (!rCh.first.empty()) {
                BOOST_CHECK_EQUAL(rCh.first, "bad-house-charter-closed");
                BOOST_CHECK_EQUAL(rAdd.first, "bad-house-vault-closed");
                BOOST_CHECK_EQUAL(rRem.first, "bad-house-vault-closed");
                BOOST_CHECK_EQUAL(rAdd.second, rCh.second);
                BOOST_CHECK_EQUAL(rRem.second, rCh.second);
            }
            if (!fMempool && rAdd.first.empty())
                nLive++;
        }
    }
    // Today's charter rule, pinned so a change to both at once is seen: live = Open, Stressed and Deferred.
    BOOST_CHECK_EQUAL(nLive, 3);
    {
        CHouse h = base;
        h.nStressSinceHeight = 1000;
        BOOST_CHECK_MESSAGE(fnCheck(txAdd, h, 1010, false).first.empty(), "gu-vault-status: a Stressed house can't ADD");
        BOOST_CHECK_MESSAGE(fnCheck(txRem, h, 1010, false).first.empty(), "gu-vault-status: a Stressed house can't REMOVE");
    }
}

BOOST_AUTO_TEST_SUITE_END()
