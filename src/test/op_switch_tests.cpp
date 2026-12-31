// Copyright (c) 2026 The FreeBank developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// Family refactor OP-2 (gateway docs/freebank/fr1/optable.md 3.1b): the op table's sw column, the gold-and-USD switch
// side of each op, and CheckOpSwitch, which every checker of those ops calls first, before any record read or signature.
// Rows GU1-P3-b (a charter entry naming a FreeBank token), GU1-P4-c (a POST_USD rate, and the sweep's re-check),
// GU1-V-b (a vault display), and the design's consistency check 11; RF-3c-n1 (bill ops 6-12 stamp no bill id).

#include <bill.h>
#include <chainparams.h>
#include <coins.h>
#include <crypto/common.h>
#include <consensus/validation.h>
#include <consensus_ops.h>
#include <house.h>
#include <issued.h>
#include <pool.h>   // validation_credit.h needs it
#include <primitives/transaction.h>
#include <streams.h>
#include <test/test_bitcoin.h>
#include <units.h>
#include <util.h>
#include <validation_credit.h>
#include <version.h>

#include <boost/test/unit_test.hpp>

#include <map>
#include <string>
#include <vector>

namespace {

struct SwitchAt {
    const int nBefore;
    explicit SwitchAt(int nHeight) : nBefore(Params().GetConsensus().nNativeTokenHeight) { UpdateNativeTokenHeight(nHeight); }
    ~SwitchAt() { UpdateNativeTokenHeight(nBefore); }
};

const int SW = 500;   // the switch height the boundary cases use
const uint32_t HOUSE = 41;

template <typename T>
CMutableTransaction HouseTx(uint8_t nOp, const T& payload)
{
    CMutableTransaction mtx;
    mtx.nVersion = TRANSACTION_HOUSE_VERSION;
    mtx.nHouseOp = nOp;
    mtx.vin.push_back(CTxIn(COutPoint(uint256S("05e1"), nOp)));
    mtx.vout.push_back(CTxOut(1000, CScript() << OP_TRUE));
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << payload;
    mtx.vchHousePayload.assign(ss.begin(), ss.end());
    return mtx;
}

CMutableTransaction Rate(uint8_t nKind)
{
    HouseRate r;
    r.nHouseID = HOUSE;
    r.nKind = nKind;
    r.nBid = 100000;
    r.nAsk = 101000;
    r.nUsdBid = 7500;
    r.nUsdAsk = 7600;
    CKey key;
    key.MakeNewKey(true);
    const CPubKey pub = key.GetPubKey();
    r.vchRatePubKey.assign(pub.begin(), pub.end());
    r.vchRateSig.assign(71, 0x30);
    return HouseTx(HOUSE_OP_RATE, r);
}

CMutableTransaction Charter(uint8_t nKind, uint64_t nChainID)
{
    HouseCharter c;
    c.nHouseID = HOUSE;
    c.nKind = nKind;
    c.nChainID = nChainID;
    c.vchContract.assign(nChainID == CHARTER_CHAIN_NATIVE ? 32 : 20, 0xc4);
    c.nIndex = 1;
    c.vApproverIndex = {0};
    c.vApproverSig = {std::vector<unsigned char>(71, 0x30)};
    return HouseTx(HOUSE_OP_CHARTER, c);
}

CMutableTransaction Vault()
{
    HouseVault v;
    v.nHouseID = HOUSE;
    v.nChainID = 1;
    v.vchAddress.assign(20, 0x11);
    v.vApproverIndex = {0};
    v.vApproverSig = {std::vector<unsigned char>(71, 0x30)};
    return HouseTx(HOUSE_OP_VAULT, v);
}

CMutableTransaction TokenTx(uint8_t nOp)
{
    CMutableTransaction mtx;
    mtx.nVersion = TRANSACTION_TOKEN_VERSION;
    mtx.nIssuedOp = nOp;
    mtx.vin.push_back(CTxIn(COutPoint(uint256S("05e2"), nOp)));
    mtx.vout.push_back(CTxOut(1000, CScript() << OP_TRUE));
    mtx.vchIssuedPayload.assign(40, 0x07);
    return mtx;
}

std::string Verdict(const CMutableTransaction& mtx, int nHeight)
{
    std::string strReject;
    if (CheckOpSwitch(CTransaction(mtx), nHeight, strReject)) {
        BOOST_CHECK_MESSAGE(strReject.empty(), "a pass leaves the reason empty");
        return "";
    }
    BOOST_CHECK_MESSAGE(!strReject.empty(), "a refusal names its reason");
    return strReject;
}

// CheckHouseOperation with no house anywhere, counting the record reads: the reason and score, and how many reads ran.
struct HouseVerdict {
    std::string strReason;
    int nDoS;
    int nReads;
};

HouseVerdict CheckHouse(const CMutableTransaction& mtx, int nHeight, OpPath path)
{
    int nReads = 0;
    CValidationState state;
    CHouse houseOut;
    const bool fOk = CheckHouseOperation(
        CTransaction(mtx), state, nHeight,
        [&](uint32_t, CHouse&) { nReads++; return false; },
        [&](const uint256&) { nReads++; return false; },
        [&](const std::string&) { nReads++; return false; },
        [&](const COutPoint&, Coin&) { nReads++; return false; },
        [&](uint32_t, uint256&) { nReads++; return false; },
        houseOut, path);
    int nDoS = -1;
    state.IsInvalid(nDoS);
    return {fOk ? "" : state.GetRejectReason(), nDoS, nReads};
}

std::pair<std::string, int> ConnectIssued(const CMutableTransaction& mtx, int nHeight, OpPath path)
{
    CCoinsView base;
    CCoinsViewCache view(&base);
    CUnitsView units(nullptr);
    CValidationState state;
    if (ConnectIssuedTx(CTransaction(mtx), view, units, nHeight, state, path))
        return {"", 0};
    int nDoS = -1;
    state.IsInvalid(nDoS);
    return {state.GetRejectReason(), nDoS};
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(op_switch_tests, TestingSetup)

// The column, row by row, as the design lists it; every other row (defaults and non-family versions too) is NONE.
// Consistency check 11's second half: every BEFORE op has its FROM successor in its family.
BOOST_AUTO_TEST_CASE(op_switch_column_matches_the_design)
{
    const std::map<std::pair<int, int>, OpSwitch> mapWant = {
        {{TRANSACTION_HOUSE_VERSION, HOUSE_OP_RATE}, OpSwitch::SUBKIND},
        {{TRANSACTION_HOUSE_VERSION, HOUSE_OP_CHARTER}, OpSwitch::SUBKIND},
        {{TRANSACTION_HOUSE_VERSION, HOUSE_OP_VAULT}, OpSwitch::FROM},
        {{TRANSACTION_TOKEN_VERSION, ISSUED_OP_CREATE}, OpSwitch::BEFORE},
        {{TRANSACTION_TOKEN_VERSION, ISSUED_OP_BURN}, OpSwitch::BEFORE},
        {{TRANSACTION_TOKEN_VERSION, ISSUED_OP_CREATE_V2}, OpSwitch::FROM},
        {{TRANSACTION_TOKEN_VERSION, ISSUED_OP_BURN_V2}, OpSwitch::FROM},
        {{TRANSACTION_TOKEN_VERSION, ISSUED_OP_ROTATE_ISSUER}, OpSwitch::FROM},
        {{TRANSACTION_TOKEN_VERSION, ISSUED_OP_ROTATE_FREEZE}, OpSwitch::FROM},
    };
    unsigned nSet = 0;
    for (int v = 0; v <= 20; v++) {
        for (int op = 0; op < 256; op++) {
            const OpRule& r = GetOpRule(v, (uint8_t)op);
            const auto it = mapWant.find({v, op});
            const OpSwitch want = it == mapWant.end() ? OpSwitch::NONE : it->second;
            BOOST_CHECK_MESSAGE(r.sw == want, strprintf("v%d op %d (%s): sw %d, want %d", v, op, r.pszName, (int)r.sw, (int)want));
            if (r.sw != OpSwitch::NONE) {
                nSet++;
                BOOST_CHECK_MESSAGE(r.status == OpStatus::LIVE, strprintf("v%d op %d: a switch side on a row that isn't live", v, op));
            }
        }
    }
    BOOST_CHECK_EQUAL(nSet, mapWant.size());
    // Each op the switch replaces has its successor on the other side, in the same family.
    BOOST_CHECK(GetOpRule(TRANSACTION_TOKEN_VERSION, ISSUED_OP_CREATE_V2).sw == OpSwitch::FROM);
    BOOST_CHECK(GetOpRule(TRANSACTION_TOKEN_VERSION, ISSUED_OP_BURN_V2).sw == OpSwitch::FROM);
    for (const OpFamilyRule& f : GetOpFamilies()) {
        for (size_t i = 0; i < f.nRows; i++) {
            if (f.pRows[i].sw != OpSwitch::BEFORE)
                continue;
            const int nOp = f.pRows[i].nOp;
            const int nNext = nOp == ISSUED_OP_CREATE ? ISSUED_OP_CREATE_V2 : nOp == ISSUED_OP_BURN ? ISSUED_OP_BURN_V2 : -1;
            BOOST_CHECK_MESSAGE(f.nVersion == TRANSACTION_TOKEN_VERSION && nNext >= 0 &&
                                    GetOpRule(f.nVersion, (uint8_t)nNext).sw == OpSwitch::FROM,
                                strprintf("v%d op %d: a BEFORE op with no FROM successor", f.nVersion, nOp));
        }
    }
}

// Consistency check 11's first half: CheckOpSwitch on a sample of each row, below the switch and at it.
BOOST_AUTO_TEST_CASE(op_switch_verdicts_at_the_boundary)
{
    SwitchAt at(SW);
    const std::string NOT_YET_TOKEN = "bad-issued-op-not-yet", REPLACED = "bad-issued-op-replaced";
    for (uint8_t op : {ISSUED_OP_CREATE_V2, ISSUED_OP_BURN_V2, ISSUED_OP_ROTATE_ISSUER, ISSUED_OP_ROTATE_FREEZE}) {
        BOOST_CHECK_EQUAL(Verdict(TokenTx(op), SW - 1), NOT_YET_TOKEN);
        BOOST_CHECK_EQUAL(Verdict(TokenTx(op), SW), "");
    }
    for (uint8_t op : {ISSUED_OP_CREATE, ISSUED_OP_BURN}) {
        BOOST_CHECK_EQUAL(Verdict(TokenTx(op), SW - 1), "");
        BOOST_CHECK_EQUAL(Verdict(TokenTx(op), SW), REPLACED);
        BOOST_CHECK_EQUAL(Verdict(TokenTx(op), SW + 1000), REPLACED);
    }
    for (uint8_t op : {ISSUED_OP_MINT, ISSUED_OP_TRANSFER, ISSUED_OP_POOL_CREATE}) {   // no side
        BOOST_CHECK_EQUAL(Verdict(TokenTx(op), SW - 1), "");
        BOOST_CHECK_EQUAL(Verdict(TokenTx(op), SW), "");
    }
    BOOST_CHECK_EQUAL(Verdict(Vault(), SW - 1), "bad-house-vault-not-yet");
    BOOST_CHECK_EQUAL(Verdict(Vault(), SW), "");
    // RATE: the POST_USD sub-kind only.
    BOOST_CHECK_EQUAL(Verdict(Rate(HOUSE_RATE_POST_USD), SW - 1), "bad-house-rate-not-yet");
    BOOST_CHECK_EQUAL(Verdict(Rate(HOUSE_RATE_POST_USD), SW), "");
    for (uint8_t nKind : {HOUSE_RATE_POST, HOUSE_RATE_SETKEY}) {
        BOOST_CHECK_EQUAL(Verdict(Rate(nKind), SW - 1), "");
        BOOST_CHECK_EQUAL(Verdict(Rate(nKind), SW), "");
    }
    // CHARTER: an entry naming a FreeBank token, whatever its kind; an Ethereum token on either side.
    for (uint8_t nKind : {HOUSE_CHARTER_ADD, HOUSE_CHARTER_REMOVE, HOUSE_CHARTER_RELATED}) {
        BOOST_CHECK_EQUAL(Verdict(Charter(nKind, CHARTER_CHAIN_NATIVE), SW - 1), "bad-house-charter-not-yet");
        BOOST_CHECK_EQUAL(Verdict(Charter(nKind, CHARTER_CHAIN_NATIVE), SW), "");
        BOOST_CHECK_EQUAL(Verdict(Charter(nKind, 1), SW - 1), "");
        BOOST_CHECK_EQUAL(Verdict(Charter(nKind, 1), SW), "");
    }
    // An undecodable sub-kind payload passes here: its checker refuses the payload.
    CMutableTransaction junk = Rate(HOUSE_RATE_POST_USD);
    junk.vchHousePayload.resize(3);
    BOOST_CHECK_EQUAL(Verdict(junk, SW - 1), "");
    junk = Charter(HOUSE_CHARTER_ADD, CHARTER_CHAIN_NATIVE);
    junk.vchHousePayload.resize(3);
    BOOST_CHECK_EQUAL(Verdict(junk, SW - 1), "");
    // Never on: every FROM op and sub-kind refused at any height; a BEFORE op never.
    SwitchAt never(Consensus::NATIVE_TOKEN_HEIGHT_NEVER);
    BOOST_CHECK_EQUAL(Verdict(Vault(), 1000000), "bad-house-vault-not-yet");
    BOOST_CHECK_EQUAL(Verdict(TokenTx(ISSUED_OP_CREATE_V2), 1000000), NOT_YET_TOKEN);
    BOOST_CHECK_EQUAL(Verdict(TokenTx(ISSUED_OP_CREATE), 1000000), "");
}

// GU1-P3-b, GU1-P4-c, GU1-V-b: CheckHouseOperation refuses an op on the wrong side first, before the house lookup and
// the approvers: no record read runs. 100 in a block, 0 on the mempool's paths. At the switch the lookup runs (no house
// exists here, so the op is refused as unknown).
BOOST_AUTO_TEST_CASE(op_switch_first_in_the_house_checker)
{
    SwitchAt at(SW);
    struct Case {
        CMutableTransaction tx;
        std::string strNotYet;
    };
    const std::vector<Case> vCase = {
        {Charter(HOUSE_CHARTER_ADD, CHARTER_CHAIN_NATIVE), "bad-house-charter-not-yet"},
        {Charter(HOUSE_CHARTER_REMOVE, CHARTER_CHAIN_NATIVE), "bad-house-charter-not-yet"},
        {Charter(HOUSE_CHARTER_RELATED, CHARTER_CHAIN_NATIVE), "bad-house-charter-not-yet"},
        {Vault(), "bad-house-vault-not-yet"},
        {Rate(HOUSE_RATE_POST_USD), "bad-house-rate-not-yet"},
    };
    for (const Case& c : vCase) {
        for (OpPath path : {OpPath::BLOCK, OpPath::ATMP, OpPath::SWEEP}) {
            const HouseVerdict below = CheckHouse(c.tx, SW - 1, path);
            BOOST_CHECK_EQUAL(below.strReason, c.strNotYet);
            BOOST_CHECK_EQUAL(below.nDoS, path == OpPath::BLOCK ? 100 : 0);
            BOOST_CHECK_EQUAL(below.nReads, 0);
            const HouseVerdict at_ = CheckHouse(c.tx, SW, path);
            BOOST_CHECK_EQUAL(at_.strReason, "bad-house-unknown");
            BOOST_CHECK(at_.nReads > 0);
        }
    }
    // The other sub-kinds look the house up on both sides.
    for (const CMutableTransaction& tx : {Charter(HOUSE_CHARTER_ADD, 1), Charter(HOUSE_CHARTER_REMOVE, 1), Rate(HOUSE_RATE_POST)}) {
        BOOST_CHECK_EQUAL(CheckHouse(tx, SW - 1, OpPath::BLOCK).strReason, "bad-house-unknown");
        BOOST_CHECK_EQUAL(CheckHouse(tx, SW, OpPath::BLOCK).strReason, "bad-house-unknown");
    }
}

// GU1-P4-c's second caller: the sweep's re-check of a pooled rate post refuses a POST_USD below the switch before it
// reads the units DB.
BOOST_AUTO_TEST_CASE(op_switch_first_in_the_rate_sweep)
{
    SwitchAt at(SW);
    std::string strReject;
    BOOST_CHECK(!HouseRatePostStillValid(CTransaction(Rate(HOUSE_RATE_POST_USD)), SW - 1, strReject));
    BOOST_CHECK_EQUAL(strReject, "bad-house-rate-not-yet");
    strReject.clear();
    HouseRatePostStillValid(CTransaction(Rate(HOUSE_RATE_POST_USD)), SW, strReject);
    BOOST_CHECK(strReject != "bad-house-rate-not-yet");
}

// ConnectIssuedTx asks first of its per-op branches, so the mempool (which runs it before CheckHouseOperation) gives a
// house op the block's reason; the token ops keep theirs.
BOOST_AUTO_TEST_CASE(op_switch_first_in_connect_issued)
{
    SwitchAt at(SW);
    const std::vector<std::pair<CMutableTransaction, std::string>> vCase = {
        {Charter(HOUSE_CHARTER_REMOVE, CHARTER_CHAIN_NATIVE), "bad-house-charter-not-yet"},
        {Charter(HOUSE_CHARTER_RELATED, CHARTER_CHAIN_NATIVE), "bad-house-charter-not-yet"},
        {Vault(), "bad-house-vault-not-yet"},
        {Rate(HOUSE_RATE_POST_USD), "bad-house-rate-not-yet"},
        {TokenTx(ISSUED_OP_CREATE_V2), "bad-issued-op-not-yet"},
        {TokenTx(ISSUED_OP_ROTATE_FREEZE), "bad-issued-op-not-yet"},
    };
    for (const auto& c : vCase) {
        BOOST_CHECK(ConnectIssued(c.first, SW - 1, OpPath::BLOCK) == std::make_pair(c.second, 100));
        BOOST_CHECK(ConnectIssued(c.first, SW - 1, OpPath::ATMP) == std::make_pair(c.second, 0));
        BOOST_CHECK(ConnectIssued(c.first, SW, OpPath::BLOCK).first != c.second);
    }
    BOOST_CHECK(ConnectIssued(TokenTx(ISSUED_OP_BURN), SW, OpPath::BLOCK) == std::make_pair(std::string("bad-issued-op-replaced"), 100));
}

// RF-3c-n1 (a recorded change from the frozen 3c list): bill ops 6-12 have tagId NONE, so a crash replay passes AddCoins
// bill id 0 for them where it passed the payload's leading u32. AddCoins stamps a bill id only on a bill title or bill
// escrow output, which no op 6-12 creates (RECOURSE and ops 10 and 11 tag a house escrow output with the house id at
// payload bytes 4..8; ops 7-9 and TITLE_RELEASE tag nothing), so the coins are the same whichever id is passed.
BOOST_AUTO_TEST_CASE(bill_ops_6_to_12_stamp_no_bill_id)
{
    const uint32_t nLead = 0x1234, nOther = 0x9876;
    const uint32_t nHouse = 7;
    for (uint8_t op = BILL_OP_RECOURSE; op <= BILL_OP_TITLE_RELEASE; op++) {
        BOOST_CHECK_MESSAGE(GetOpRule(TRANSACTION_BILL_VERSION, op).tagId == OpTagId::NONE, strprintf("bill op %d", op));
        CMutableTransaction mtx;
        mtx.nVersion = TRANSACTION_BILL_VERSION;
        mtx.nBillOp = op;
        mtx.vin.push_back(CTxIn(COutPoint(uint256S("b111"), op)));
        mtx.vout.push_back(CTxOut(5000, HouseEscrowScript(uint256S("e5c7"))));   // the escrow forms' vout[0]
        mtx.vout.push_back(CTxOut(3000, CScript() << OP_TRUE));
        mtx.vchBillPayload.assign(40, 0x00);
        WriteLE32(mtx.vchBillPayload.data(), nLead);
        WriteLE32(mtx.vchBillPayload.data() + 4, nHouse);
        const CTransaction tx(mtx);
        const std::function<bool(const uint256&, uint32_t&)> fnFind = [](const uint256&, uint32_t& n) { n = 5; return true; };
        BOOST_CHECK_EQUAL(OpReplayTagID(tx, fnFind, fnFind), 0U);
        std::vector<std::vector<Coin>> vCoins;
        for (uint32_t nBillID : {nLead, 0U, nOther}) {
            CCoinsView base;
            CCoinsViewCache cache(&base);
            AddCoins(cache, tx, 200, AssetTags(), nBillID, 0);
            std::vector<Coin> v;
            for (uint32_t n = 0; n < tx.vout.size(); n++) {
                const Coin& coin = cache.AccessCoin(COutPoint(tx.GetHash(), n));
                BOOST_CHECK(!coin.IsSpent());
                BOOST_CHECK_MESSAGE(!coin.fBill && !coin.fBillEscrow, strprintf("bill op %d vout %u: a bill tag", op, n));
                v.push_back(coin);
            }
            vCoins.push_back(v);
        }
        for (size_t k = 1; k < vCoins.size(); k++) {
            for (size_t n = 0; n < tx.vout.size(); n++) {
                CDataStream a(SER_DISK, CLIENT_VERSION), b(SER_DISK, CLIENT_VERSION);
                a << vCoins[0][n];
                b << vCoins[k][n];
                BOOST_CHECK_MESSAGE(a.str() == b.str(), strprintf("bill op %d vout %u: the coin depends on the bill id", op, n));
            }
        }
        // The sample reaches the escrow forms' house tag.
        const bool fEscrowForm = op == BILL_OP_RECOURSE || op == BILL_OP_HRETIRE_ESCROW || op == BILL_OP_HCLAIM_ESCROW;
        BOOST_CHECK_EQUAL((bool)vCoins[0][0].fHouseEscrow, fEscrowForm);
        if (fEscrowForm)
            BOOST_CHECK_EQUAL((uint32_t)vCoins[0][0].nHouseID, nHouse);
    }
}

BOOST_AUTO_TEST_SUITE_END()
