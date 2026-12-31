// Copyright (c) 2026 The FreeBank developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// FR-1 package 1, step EC-1 (gateway docs/freebank/fr1/optable.md 3.3): the escrow column, ApplyEscrowLists, the
// note-only input guard (UR2-3), RESERVE pruned at claims, CLOSE and the settle from the switch (HR1-11), RESERVE's
// 1-sat floor from the switch (BL1-6; DEFER's lock has had one at every height, CheckHouseTransactionShape's
// "bad-house-defer-vout", before any signature), and WINDDOWN spending the lists from the switch (S1X-45: never a
// pledge, CHANGE to the partners by live pledge, any escrow input refused below it).
// The column's consistency with the taggers is op_bounds_tests check 13; BL1-6's op 10 case is in discount_tests.

#include <bill.h>
#include <chainparams.h>
#include <coins.h>
#include <consensus/family_outputs.h>
#include <consensus/merkle.h>
#include <consensus/tx_verify.h>
#include <consensus/validation.h>
#include <consensus_ops.h>
#include <deposit.h>
#include <hash.h>
#include <house.h>
#include <issued.h>
#include <key.h>
#include <keystore.h>
#include <miner.h>
#include <note.h>
#include <policy/policy.h>
#include <pool.h>
#include <readview.h>
#include <refusal_ban.h>
#include <rpc/blockchain.h>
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
#include <validation.h>
#include <validation_credit.h>

#include <boost/test/unit_test.hpp>

#include <functional>
#include <map>
#include <set>
#include <string>
#include <vector>

namespace {

using Bytes = std::vector<unsigned char>;

template <typename T>
Bytes Ec1Ser(const T& p)
{
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << p;
    return Bytes(ss.begin(), ss.end());
}
Bytes Ec1Pub(const CKey& k)
{
    const CPubKey p = k.GetPubKey();
    return Bytes(p.begin(), p.end());
}
CScript Ec1Plain(unsigned char c) { return GetScriptForDestination(CKeyID(uint160(Bytes(20, c)))); }

/** The family rules' switch at nHeight for one scope (FAMILY_RULE_HEIGHT_NEVER: off), put back however it ends. */
struct Ec1Switch {
    const int nBefore;
    explicit Ec1Switch(int nHeight) : nBefore(Params().GetConsensus().nFamilyRuleHeight) { UpdateFamilyRuleHeight(nHeight); }
    ~Ec1Switch() { UpdateFamilyRuleHeight(nBefore); }
};

std::string Reason(const CValidationState& state, int* pnDoS = nullptr)
{
    int nDoS = 0;
    state.IsInvalid(nDoS);
    if (pnDoS)
        *pnDoS = nDoS;
    return state.GetRejectReason();
}

bool NoHash(const uint256&) { return false; }
bool NoClass(const std::string&) { return false; }
bool NoBlock(uint32_t, uint256&) { return false; }

} // namespace

BOOST_FIXTURE_TEST_SUITE(ec1_escrow_lists_tests, BasicTestingSetup)

// The column, row by row; and the spend right CheckTxInputs reads from it: below the switch exactly the old hand list
// (RECLAIM, CLOSE, RELEASE, ESCROW_MERGE, note CLAIM, TOKEN_COLLECT, SWAP_CLAIM, deposit CLAIM, and the failed-house
// COLLECT), from it WINDDOWN too.
BOOST_AUTO_TEST_CASE(ec1_escrow_column)
{
    const uint8_t SP = ESC_SPENDS, FS = ESC_FROM_SWITCH, PR = ESC_PRUNE, AC = ESC_ADD_CHANGE, AR = ESC_ADD_RESERVE,
                  MG = ESC_MERGE, PG = ESC_PLEDGE;
    const int B = TRANSACTION_BILL_VERSION, H = TRANSACTION_HOUSE_VERSION, N = TRANSACTION_NOTE_VERSION,
              D = TRANSACTION_DEPOSIT_VERSION;
    const std::map<std::pair<int, int>, uint8_t> mapWant = {
        {{B, BILL_OP_RECOURSE}, AR}, {{B, BILL_OP_HRETIRE_ESCROW}, AR}, {{B, BILL_OP_HCLAIM_ESCROW}, AR},
        {{H, HOUSE_OP_REGISTER}, PG}, {{H, HOUSE_OP_REGISTER_MO}, PG}, {{H, HOUSE_OP_TOPUP}, PG}, {{H, HOUSE_OP_ADMIT}, PG},
        {{H, HOUSE_OP_WINDDOWN}, SP | FS | PR}, {{H, HOUSE_OP_RECLAIM}, SP | PR}, {{H, HOUSE_OP_DEFER}, AR},
        {{H, HOUSE_OP_RELEASE}, SP | PR}, {{H, HOUSE_OP_CLOSE}, SP | PR}, {{H, HOUSE_OP_ESCROW_MERGE}, SP | MG},
        {{N, NOTE_OP_REDEEM}, AC}, {{N, NOTE_OP_CLAIM}, SP | PR | AC}, {{N, NOTE_OP_TOKEN_COLLECT}, SP | PR | AC},
        {{N, NOTE_OP_SWAP_CLAIM}, SP | PR | AC}, {{N, NOTE_OP_CLAIM_COLLECT}, SP | PR | AC},
        {{D, DEPOSIT_OP_CLAIM}, SP | PR | AC}, {{D, DEPOSIT_OP_DISCHARGE}, AC},
    };
    unsigned nRows = 0;
    for (const OpFamilyRule& f : GetOpFamilies()) {
        for (unsigned i = 0; i < f.nRows; i++) {
            const OpRule& r = f.pRows[i];
            const auto it = mapWant.find({f.nVersion, (int)r.nOp});
            const uint8_t want = it == mapWant.end() ? 0 : it->second;
            BOOST_CHECK_MESSAGE(r.escrow == want, strprintf("v%d op %d (%s): escrow %#x, want %#x", f.nVersion, r.nOp,
                                                            r.pszName, (unsigned)r.escrow, (unsigned)want));
            nRows += it != mapWant.end();
        }
    }
    BOOST_CHECK_EQUAL(nRows, mapWant.size());

    const auto fnOldList = [](int nVersion, int nOp) {
        return (nVersion == TRANSACTION_HOUSE_VERSION && (nOp == HOUSE_OP_RECLAIM || nOp == HOUSE_OP_CLOSE ||
                                                          nOp == HOUSE_OP_RELEASE || nOp == HOUSE_OP_ESCROW_MERGE)) ||
               (nVersion == TRANSACTION_NOTE_VERSION && (nOp == NOTE_OP_CLAIM || nOp == NOTE_OP_TOKEN_COLLECT ||
                                                         nOp == NOTE_OP_SWAP_CLAIM || nOp == NOTE_OP_CLAIM_COLLECT)) ||
               (nVersion == TRANSACTION_DEPOSIT_VERSION && nOp == DEPOSIT_OP_CLAIM);
    };
    const int S = 500;
    Ec1Switch sw(S);
    for (int nVersion = 0; nVersion <= 20; nVersion++) {
        for (int nOp = 0; nOp <= 255; nOp++) {
            const OpRule& r = GetOpRule(nVersion, (uint8_t)nOp);
            const bool fWinddown = nVersion == TRANSACTION_HOUSE_VERSION && nOp == HOUSE_OP_WINDDOWN;
            BOOST_CHECK_MESSAGE(OpMaySpendHouseEscrow(r, S - 1) == fnOldList(nVersion, nOp),
                                strprintf("v%d op %d: below the switch the spend right isn't the old list's", nVersion, nOp));
            BOOST_CHECK_MESSAGE(OpMaySpendHouseEscrow(r, S) == (fnOldList(nVersion, nOp) || fWinddown),
                                strprintf("v%d op %d: from the switch the spend right isn't the old list's plus WINDDOWN",
                                          nVersion, nOp));
        }
    }
}

// Every op with an ADD bit takes exactly one house slot, and it is the house whose list the op edits: the payload field
// its checker reads that house from (named per row below; a new ADD row fails here until it is named) sits at the
// slot's bytes. The block template's one list add per house (BlockAssembler::setBlockEscrowAddHouses) keys on it.
// Each field is the checker's fnGetHouse argument for the record ApplyEscrowLists then edits: RECOURSE's
// nEscrowHouseID (houseNow, its escrow form), ops 10 and 11's nOwnerHouseID (== the bill's owner), and the leading
// nHouseID of DEFER, the note ops and the deposit ops.
BOOST_AUTO_TEST_CASE(ec1_add_rows_slot_is_the_list_house)
{
    const uint32_t LIST = 0x0a0b0c0d, OTHER = 0x01020304;
    const int B = TRANSACTION_BILL_VERSION, H = TRANSACTION_HOUSE_VERSION, N = TRANSACTION_NOTE_VERSION,
              D = TRANSACTION_DEPOSIT_VERSION;
    const auto fnTx = [&](int nVersion, uint8_t nOp, const Bytes& vch) {
        CMutableTransaction m;
        m.nVersion = nVersion;
        if (nVersion == B) {
            m.nBillOp = nOp;
            m.vchBillPayload = vch;
        } else if (nVersion == H) {
            m.nHouseOp = nOp;
            m.vchHousePayload = vch;
        } else if (nVersion == N) {
            m.nNoteOp = nOp;
            m.vchNotePayload = vch;
        } else {
            m.nDepositOp = nOp;
            m.vchDepositPayload = vch;
        }
        return m;
    };
    std::map<std::pair<int, int>, CMutableTransaction> mapTx;
    {
        BillRecourse r;
        r.nBillID = OTHER;
        r.nEscrowHouseID = LIST;
        mapTx[{B, BILL_OP_RECOURSE}] = fnTx(B, BILL_OP_RECOURSE, Ec1Ser(r));
    }
    {
        BillHRetireNotes hr;
        hr.nBillID = OTHER;
        hr.nOwnerHouseID = LIST;
        mapTx[{B, BILL_OP_HRETIRE_ESCROW}] = fnTx(B, BILL_OP_HRETIRE_ESCROW, Ec1Ser(hr));
    }
    {
        BillHClaimEscrow hc;
        hc.nBillID = OTHER;
        hc.nOwnerHouseID = LIST;
        mapTx[{B, BILL_OP_HCLAIM_ESCROW}] = fnTx(B, BILL_OP_HCLAIM_ESCROW, Ec1Ser(hc));
    }
    {
        HouseDefer x;
        x.nHouseID = LIST;
        mapTx[{H, HOUSE_OP_DEFER}] = fnTx(H, HOUSE_OP_DEFER, Ec1Ser(x));
    }
    {
        NoteRedeem x;
        x.nHouseID = LIST;
        mapTx[{N, NOTE_OP_REDEEM}] = fnTx(N, NOTE_OP_REDEEM, Ec1Ser(x));
    }
    {
        NoteClaim x;
        x.nHouseID = LIST;
        mapTx[{N, NOTE_OP_CLAIM}] = fnTx(N, NOTE_OP_CLAIM, Ec1Ser(x));
    }
    {
        NoteTokenCollect x;
        x.nHouseID = LIST;
        mapTx[{N, NOTE_OP_TOKEN_COLLECT}] = fnTx(N, NOTE_OP_TOKEN_COLLECT, Ec1Ser(x));
    }
    {
        NoteSwapClaim x;
        x.nHouseID = LIST;
        mapTx[{N, NOTE_OP_SWAP_CLAIM}] = fnTx(N, NOTE_OP_SWAP_CLAIM, Ec1Ser(x));
    }
    {
        FailedClaimCollect x;
        x.nHouseID = LIST;
        mapTx[{N, NOTE_OP_CLAIM_COLLECT}] = fnTx(N, NOTE_OP_CLAIM_COLLECT, Ec1Ser(x));
    }
    {
        DepositClaim x;
        x.nHouseID = LIST;
        mapTx[{D, DEPOSIT_OP_CLAIM}] = fnTx(D, DEPOSIT_OP_CLAIM, Ec1Ser(x));
    }
    {
        DepositDischarge x;
        x.nHouseID = LIST;
        mapTx[{D, DEPOSIT_OP_DISCHARGE}] = fnTx(D, DEPOSIT_OP_DISCHARGE, Ec1Ser(x));
    }
    unsigned nAdd = 0;
    for (const OpFamilyRule& f : GetOpFamilies()) {
        for (unsigned i = 0; i < f.nRows; i++) {
            const OpRule& r = f.pRows[i];
            if (!(r.escrow & (ESC_ADD_CHANGE | ESC_ADD_RESERVE)))
                continue;
            nAdd++;
            BOOST_CHECK_MESSAGE(mapTx.count({f.nVersion, (int)r.nOp}),
                                strprintf("v%d op %d (%s) adds to a list but its house field isn't named here",
                                          f.nVersion, r.nOp, r.pszName));
            BOOST_CHECK_MESSAGE(r.slot == OpSlot::BYTE0 || r.slot == OpSlot::BYTE4,
                                strprintf("v%d op %d (%s) adds to a list without one house slot", f.nVersion, r.nOp,
                                          r.pszName));
        }
    }
    BOOST_CHECK_EQUAL(nAdd, mapTx.size());
    for (const auto& e : mapTx) {
        const CTransaction tx(e.second);
        BOOST_CHECK_MESSAGE(GetOpRule(tx).escrow & (ESC_ADD_CHANGE | ESC_ADD_RESERVE),
                            strprintf("v%d op %d: no ADD bit", e.first.first, e.first.second));
        std::vector<uint32_t> vHouse;
        BOOST_CHECK_MESSAGE(GetHouseSlotSet(tx, vHouse) && vHouse == std::vector<uint32_t>{LIST},
                            strprintf("v%d op %d (%s): its slot isn't the house whose list it edits", e.first.first,
                                      e.first.second, GetOpRule(tx).pszName));
    }
    // A RECOURSE naming no house (its plain form, which pays the holder and adds to no list) takes no slot.
    BillRecourse rPlain;
    rPlain.nBillID = OTHER;
    std::vector<uint32_t> vHouse;
    BOOST_CHECK(!GetHouseSlotSet(CTransaction(fnTx(B, BILL_OP_RECOURSE, Ec1Ser(rPlain))), vHouse));
}

// The warning gethouse and the house's own wallet ops give (HouseEscrowListWarning): a list past
// HOUSE_ESCROW_LIST_WARN coins is named with its length and the merge that shortens it; at the mark, nothing.
BOOST_AUTO_TEST_CASE(ec1_escrow_list_warning)
{
    BOOST_CHECK_EQUAL(HOUSE_ESCROW_LIST_WARN, 15000u);
    CHouse h;
    h.nHouseID = 7;
    const auto fnFill = [&](uint8_t nList, uint64_t nTo, unsigned char c) {
        for (uint32_t i = 0; h.EscrowListCount(nList) < nTo; i++)
            h.EscrowListAdd(nList, COutPoint(uint256(std::vector<unsigned char>(32, c)), i));
    };
    fnFill(HOUSE_ESCROW_LIST_RESERVE, HOUSE_ESCROW_LIST_WARN, 0xe1);
    fnFill(HOUSE_ESCROW_LIST_CHANGE, HOUSE_ESCROW_LIST_WARN, 0xe2);
    BOOST_CHECK_EQUAL(HouseEscrowListWarning(h), "");
    fnFill(HOUSE_ESCROW_LIST_RESERVE, HOUSE_ESCROW_LIST_WARN + 1, 0xe1);
    BOOST_CHECK_EQUAL(HouseEscrowListWarning(h), "house 7's reserve list holds 15001 of 16384: merge it now "
                                                 "(mergehouseescrow 7 reserve), or a DEFER may be refused.");
    fnFill(HOUSE_ESCROW_LIST_CHANGE, HOUSE_ESCROW_LIST_MAX, 0xe2);
    BOOST_CHECK_EQUAL(HouseEscrowListWarning(h), "house 7's reserve list holds 15001 of 16384: merge it now "
                                                 "(mergehouseescrow 7 reserve), or a DEFER may be refused. house 7's "
                                                 "change list holds 16384 of 16384: merge it now (mergehouseescrow 7 "
                                                 "change), or a REDEEM or a DISCHARGE may be refused.");
}

// UR2-3: the one helper the note-only guards read. Each tag alone makes a coin non-note credit; a plain note or a plain
// coin is none.
BOOST_AUTO_TEST_CASE(ec1_has_non_note_credit_tag)
{
    const auto fnCoin = []() { return Coin(CTxOut(COIN, Ec1Plain(1)), 1, false, false, false, uint256()); };
    Coin plain = fnCoin();
    BOOST_CHECK(!plain.HasNonNoteCreditTag());
    Coin note = fnCoin();
    note.SetNote(7, 1000, 0);
    BOOST_CHECK(note.fNote && !note.HasNonNoteCreditTag());
    std::vector<std::pair<std::string, std::function<void(Coin&)>>> vTag = {
        {"pool escrow", [](Coin& c) { c.fPoolEscrow = true; }},
        {"LP share", [](Coin& c) { c.fLpShare = true; }},
        {"house escrow", [](Coin& c) { c.fHouseEscrow = true; }},
        {"bill title", [](Coin& c) { c.fBill = true; }},
        {"bill escrow", [](Coin& c) { c.fBillEscrow = true; }},
        {"deposit receipt", [](Coin& c) { c.fDeposit = true; }},
        {"asset units", [](Coin& c) { c.fBitAsset = true; }},
        {"asset control", [](Coin& c) { c.fBitAssetControl = true; }},
        {"asset id", [](Coin& c) { c.assetID = uint256S("a5"); }},
        {"custody", [](Coin& c) { c.fCustody = true; }},
    };
    for (const auto& t : vTag) {
        for (const bool fNote : {false, true}) {
            Coin c = fnCoin();
            if (fNote)
                c.SetNote(7, 1000, 0);
            t.second(c);
            BOOST_CHECK_MESSAGE(c.HasNonNoteCreditTag(), t.first + (fNote ? " on a note" : "") + ": not a non-note credit tag");
        }
    }
}

// ApplyEscrowLists. A note CLAIM spending a CHANGE coin and a RESERVE coin, escrow change at vout[1]: CHANGE drops the
// spent coin and lists the change at every height; RESERVE drops its coin only from the switch (HR1-11). A 0-value
// change coin is refused at every height. A RESERVE add (a DEFER-shaped tx's vout[0]) of 0 sats is listed below the
// switch and refused from it (BL1-6).
BOOST_AUTO_TEST_CASE(ec1_apply_escrow_lists)
{
    const int S = 1000;
    Ec1Switch sw(S);
    const COutPoint outC(uint256S("ec1c"), 0), outR(uint256S("ec1d"), 0);
    const auto fnHouse = [&]() {
        CHouse h;
        h.nHouseID = 9;
        h.houseID = uint256S("ec1");
        h.EscrowListAdd(HOUSE_ESCROW_LIST_CHANGE, outC);
        h.EscrowListAdd(HOUSE_ESCROW_LIST_RESERVE, outR);
        return h;
    };
    const auto fnClaim = [&](CAmount amountChange) {
        NoteClaim c;
        c.nHouseID = 9;
        c.fEscrowChange = 1;
        CMutableTransaction m;
        m.nVersion = TRANSACTION_NOTE_VERSION;
        m.nNoteOp = NOTE_OP_CLAIM;
        m.vchNotePayload = Ec1Ser(c);
        m.vin.push_back(CTxIn(outC));
        m.vin.push_back(CTxIn(outR));
        m.vout.push_back(CTxOut(COIN, Ec1Plain(2)));
        m.vout.push_back(CTxOut(amountChange, HouseEscrowScript(uint256S("ec1"))));
        return CTransaction(m);
    };
    for (const int nHeight : {S - 1, S}) {
        const bool fOn = nHeight >= S;
        const std::string strAt = fOn ? "at the switch" : "below the switch";
        CHouse h = fnHouse();
        const CTransaction tx = fnClaim(5000);
        CValidationState state;
        BOOST_REQUIRE_MESSAGE(ApplyEscrowLists(h, tx, nHeight, state), strAt + ": " + Reason(state));
        BOOST_CHECK_MESSAGE(!h.EscrowListed(HOUSE_ESCROW_LIST_CHANGE, outC), strAt + ": the spent CHANGE coin stays listed");
        BOOST_CHECK_MESSAGE(h.EscrowListed(HOUSE_ESCROW_LIST_CHANGE, COutPoint(tx.GetHash(), 1)),
                            strAt + ": the claim's change isn't listed");
        BOOST_CHECK_MESSAGE(h.EscrowListed(HOUSE_ESCROW_LIST_RESERVE, outR) == !fOn,
                            strAt + ": HR1-11, the spent RESERVE coin " + (fOn ? "stays listed" : "left the list early"));
        BOOST_CHECK_EQUAL(h.EscrowListCount(HOUSE_ESCROW_LIST_CHANGE), 1u);
        BOOST_CHECK_EQUAL(h.EscrowListCount(HOUSE_ESCROW_LIST_RESERVE), fOn ? 0u : 1u);

        CHouse h0 = fnHouse();
        CValidationState state0;
        BOOST_CHECK(!ApplyEscrowLists(h0, fnClaim(0), nHeight, state0));
        int nDoS = 0;
        BOOST_CHECK_EQUAL(Reason(state0, &nDoS), "bad-escrow-change-zero");
        BOOST_CHECK_EQUAL(nDoS, 100);

        CMutableTransaction mDefer;
        mDefer.nVersion = TRANSACTION_HOUSE_VERSION;
        mDefer.nHouseOp = HOUSE_OP_DEFER;
        mDefer.vin.push_back(CTxIn(COutPoint(uint256S("ec1e"), 0)));
        mDefer.vout.push_back(CTxOut(0, HouseEscrowScript(uint256S("ec1"))));
        mDefer.vout.push_back(CTxOut(COIN, Ec1Plain(3)));
        const CTransaction txDefer(mDefer);
        CHouse hR = fnHouse();
        CValidationState stateR;
        const bool fOk = ApplyEscrowLists(hR, txDefer, nHeight, stateR);
        BOOST_CHECK_MESSAGE(fOk == !fOn, strAt + ": a 0-sat RESERVE add: " + (fOk ? "listed" : Reason(stateR)));
        if (fOn) {
            BOOST_CHECK_EQUAL(Reason(stateR, &nDoS), "bad-escrow-reserve-zero");
            BOOST_CHECK_EQUAL(nDoS, 100);
        } else {
            BOOST_CHECK(hR.EscrowListed(HOUSE_ESCROW_LIST_RESERVE, COutPoint(txDefer.GetHash(), 0)));
            BOOST_CHECK(hR.EscrowListed(HOUSE_ESCROW_LIST_RESERVE, outR));   // no prune: DEFER spends no escrow
        }
    }
}

// The list cap (HOUSE_ESCROW_LIST_MAX), from the switch: a note CLAIM's change joins a CHANGE list one short of the
// cap, and the next one, at the cap, is refused "bad-escrow-list-full" (100 here; STATE, so 0 on the mempool path), as
// is a DEFER's lock at a full RESERVE list. A claim that spends one listed coin is taken at the cap (the prune comes
// first). An ESCROW_MERGE of two listed coins makes room, and the add is taken again. Below the switch there is no cap.
BOOST_AUTO_TEST_CASE(ec1_escrow_list_cap)
{
    const int S = 1000;
    Ec1Switch sw(S);
    bool fKnown = false;
    BOOST_CHECK(RefusalBanClass("bad-escrow-list-full", fKnown) == BanClass::STATE && fKnown);
    const uint256 houseID = uint256S("ec1ca9");
    const auto fnListed = [](uint32_t i) { return COutPoint(uint256S("ec1ca8"), i); };
    // A house whose CHANGE and RESERVE lists hold nChange and nReserve coins (staged, as a block's ops leave them).
    const auto fnHouse = [&](uint64_t nChange, uint64_t nReserve) {
        CHouse h;
        h.nHouseID = 9;
        h.houseID = houseID;
        for (uint32_t i = 0; i < nChange; i++)
            h.EscrowListAdd(HOUSE_ESCROW_LIST_CHANGE, fnListed(i));
        for (uint32_t i = 0; i < nReserve; i++)
            h.EscrowListAdd(HOUSE_ESCROW_LIST_RESERVE, fnListed(1000000 + i));
        return h;
    };
    // A note CLAIM with escrow change at vout[1]; it spends the listed coin outSpent, or a pledge (on no list).
    uint32_t nClaim = 0;
    const auto fnClaim = [&](const COutPoint& outSpent) {
        NoteClaim c;
        c.nHouseID = 9;
        c.fEscrowChange = 1;
        CMutableTransaction m;
        m.nVersion = TRANSACTION_NOTE_VERSION;
        m.nNoteOp = NOTE_OP_CLAIM;
        m.vchNotePayload = Ec1Ser(c);
        m.vin.push_back(CTxIn(outSpent));
        m.vin.push_back(CTxIn(COutPoint(uint256S("ec1caa"), nClaim++)));   // a distinct tx each time
        m.vout.push_back(CTxOut(COIN, Ec1Plain(2)));
        m.vout.push_back(CTxOut(5000, HouseEscrowScript(houseID)));
        return CTransaction(m);
    };
    const COutPoint outPledge(uint256S("ec1cab"), 0);
    const auto fnDefer = [&]() {
        CMutableTransaction m;
        m.nVersion = TRANSACTION_HOUSE_VERSION;
        m.nHouseOp = HOUSE_OP_DEFER;
        m.vin.push_back(CTxIn(COutPoint(uint256S("ec1cac"), 0)));
        m.vout.push_back(CTxOut(COIN, HouseEscrowScript(houseID)));
        return CTransaction(m);
    };
    const uint64_t MAX = HOUSE_ESCROW_LIST_MAX;
    BOOST_CHECK_EQUAL(MAX, 16384u);
    {   // from the switch
        CHouse h = fnHouse(MAX - 1, MAX);
        CValidationState state;
        const CTransaction tx1 = fnClaim(outPledge);
        BOOST_REQUIRE_MESSAGE(ApplyEscrowLists(h, tx1, S, state), "one short of the cap: " + Reason(state));
        BOOST_CHECK_EQUAL(h.EscrowListCount(HOUSE_ESCROW_LIST_CHANGE), MAX);
        BOOST_CHECK(h.EscrowListed(HOUSE_ESCROW_LIST_CHANGE, COutPoint(tx1.GetHash(), 1)));
        CHouse hFull = h;
        CValidationState stateFull;
        const CTransaction tx2 = fnClaim(outPledge);
        BOOST_CHECK(!ApplyEscrowLists(hFull, tx2, S, stateFull));
        int nScore = 0;
        BOOST_CHECK_EQUAL(Reason(stateFull, &nScore), "bad-escrow-list-full");
        BOOST_CHECK_EQUAL(nScore, 100);
        // the prune comes first: a claim spending a listed coin keeps the count at the cap
        CHouse hSwap = h;
        CValidationState stateSwap;
        const CTransaction tx3 = fnClaim(fnListed(7));
        BOOST_CHECK_MESSAGE(ApplyEscrowLists(hSwap, tx3, S, stateSwap), "a claim spending a listed coin: " +
                            Reason(stateSwap));
        BOOST_CHECK_EQUAL(hSwap.EscrowListCount(HOUSE_ESCROW_LIST_CHANGE), MAX);
        // RESERVE: a DEFER's lock at a full list
        CHouse hR = h;
        CValidationState stateR;
        BOOST_CHECK(!ApplyEscrowLists(hR, fnDefer(), S, stateR));
        BOOST_CHECK_EQUAL(Reason(stateR), "bad-escrow-list-full");
        // An ESCROW_MERGE (anyone's) of two listed coins: one coin out, so the list has room again.
        CMutableTransaction mMerge;
        mMerge.nVersion = TRANSACTION_HOUSE_VERSION;
        mMerge.nHouseOp = HOUSE_OP_ESCROW_MERGE;
        HouseEscrowMerge em;
        em.nHouseID = 9;
        em.nList = HOUSE_ESCROW_LIST_CHANGE;
        mMerge.vchHousePayload = Ec1Ser(em);
        mMerge.vin.push_back(CTxIn(fnListed(1)));
        mMerge.vin.push_back(CTxIn(fnListed(2)));
        mMerge.vout.push_back(CTxOut(2000, HouseEscrowScript(houseID)));
        const auto fnGetHouse = [&](uint32_t nID, CHouse& hOut) {
            if (nID != 9)
                return false;
            hOut = h;
            return true;
        };
        const auto fnCoin = [&](const COutPoint& out, Coin& coin) {
            if (!h.EscrowListed(HOUSE_ESCROW_LIST_CHANGE, out))
                return false;
            coin = Coin(CTxOut(1000, HouseEscrowScript(houseID)), 1, false, false, false, uint256());
            coin.SetHouseEscrow(9);
            return true;
        };
        CHouse hMerged;
        CValidationState stateMerge;
        BOOST_REQUIRE_MESSAGE(CheckHouseOperation(CTransaction(mMerge), stateMerge, S, fnGetHouse, NoHash, NoClass,
                                                  fnCoin, NoBlock, hMerged, OpPath::BLOCK),
                              "the merge: " + Reason(stateMerge));
        BOOST_CHECK_EQUAL(hMerged.EscrowListCount(HOUSE_ESCROW_LIST_CHANGE), MAX - 1);
        CValidationState stateAfter;
        BOOST_CHECK_MESSAGE(ApplyEscrowLists(hMerged, tx2, S, stateAfter), "after the merge: " + Reason(stateAfter));
        BOOST_CHECK_EQUAL(hMerged.EscrowListCount(HOUSE_ESCROW_LIST_CHANGE), MAX);
    }
    {   // below the switch: no cap
        CHouse h = fnHouse(MAX, MAX);
        CValidationState state;
        BOOST_CHECK_MESSAGE(ApplyEscrowLists(h, fnClaim(outPledge), S - 1, state),
                            "below the switch: " + Reason(state));
        BOOST_CHECK_EQUAL(h.EscrowListCount(HOUSE_ESCROW_LIST_CHANGE), MAX + 1);
        BOOST_CHECK_MESSAGE(ApplyEscrowLists(h, fnDefer(), S - 1, state),
                            "below the switch, RESERVE: " + Reason(state));
        BOOST_CHECK_EQUAL(h.EscrowListCount(HOUSE_ESCROW_LIST_RESERVE), MAX + 1);
    }
}

// CheckTxInputs' house escrow guard reads the column: a WINDDOWN spending an escrow coin is refused below the switch
// ("bad-txns-spend-house-coin", 100 in a block, 0 on the mempool path by its STATE class) and passes from it, its
// escrow inputs bound to the payload's house as CLOSE's are; a REDEEM (no ESC_SPENDS) is refused on both sides.
BOOST_AUTO_TEST_CASE(ec1_tx_verify_spend_guard)
{
    const int S = 1000;
    Ec1Switch sw(S);
    CCoinsView viewEmpty;
    CCoinsViewCache view(&viewEmpty);
    const COutPoint outEscrow(uint256S("ec1f"), 0), outPlain(uint256S("ec20"), 0);
    Coin escrow(CTxOut(COIN, HouseEscrowScript(uint256S("ec1"))), 1, false, false, false, uint256());
    escrow.SetHouseEscrow(9);
    view.AddCoin(outEscrow, std::move(escrow), false);
    view.AddCoin(outPlain, Coin(CTxOut(COIN, Ec1Plain(4)), 1, false, false, false, uint256()), false);
    const auto fnTx = [&](int nVersion, uint8_t nOp, uint32_t nPayloadHouse = 9) {
        CMutableTransaction m;
        m.nVersion = nVersion;
        if (nVersion == TRANSACTION_HOUSE_VERSION) {
            m.nHouseOp = nOp;
            HouseWinddown wd;
            wd.nHouseID = nPayloadHouse;
            m.vchHousePayload = Ec1Ser(wd);
        } else {
            m.nNoteOp = nOp;
        }
        m.vin.push_back(CTxIn(outEscrow));
        m.vin.push_back(CTxIn(outPlain));
        m.vout.push_back(CTxOut(COIN, Ec1Plain(5)));
        return CTransaction(m);
    };
    for (const int nHeight : {S - 1, S}) {
        const bool fOn = nHeight >= S;
        const std::string strAt = fOn ? "at the switch" : "below the switch";
        CValidationState state;
        CAmount nFee = 0;
        const bool fOk = Consensus::CheckTxInputs(fnTx(TRANSACTION_HOUSE_VERSION, HOUSE_OP_WINDDOWN), state, view, nHeight, nFee);
        if (fOn) {
            BOOST_CHECK_MESSAGE(fOk, strAt + ": a WINDDOWN's escrow input was refused: " + Reason(state));
            CValidationState stateOther;
            BOOST_CHECK(!Consensus::CheckTxInputs(fnTx(TRANSACTION_HOUSE_VERSION, HOUSE_OP_WINDDOWN, 8), stateOther, view,
                                                  nHeight, nFee));
            BOOST_CHECK_EQUAL(Reason(stateOther), "bad-house-input-id-mismatch");   // another house's escrow
        } else {
            int nDoS = 0;
            BOOST_CHECK(!fOk);
            BOOST_CHECK_EQUAL(Reason(state, &nDoS), "bad-txns-spend-house-coin");
            BOOST_CHECK_EQUAL(nDoS, 100);
            CValidationState stateAtmp = state;
            ScoreRefusal(stateAtmp, OpPath::ATMP);
            Reason(stateAtmp, &nDoS);
            BOOST_CHECK_MESSAGE(nDoS == 0, "below the switch, a WINDDOWN's escrow input scores on the mempool path: a peer a "
                                           "block ahead relays it in good faith");
            CValidationState stateBlock = state;
            ScoreRefusal(stateBlock, OpPath::BLOCK);
            Reason(stateBlock, &nDoS);
            BOOST_CHECK_EQUAL(nDoS, 100);
        }
        CValidationState stateRedeem;
        BOOST_CHECK(!Consensus::CheckTxInputs(fnTx(TRANSACTION_NOTE_VERSION, NOTE_OP_REDEEM), stateRedeem, view, nHeight, nFee));
        BOOST_CHECK_EQUAL(Reason(stateRedeem), "bad-txns-spend-house-coin");
    }
    bool fKnown = false;
    BOOST_CHECK(RefusalBanClass("bad-txns-spend-house-coin", fKnown) == BanClass::STATE && fKnown);
}

// ---------------------------------------------------------------------------------------------------------------------
// DEFER and BL1-6 (security's ask 1(2), DEFER tests 1-5). The design took a 0-sat DEFER to be valid below the switch;
// it never was: CheckHouseTransactionShape refuses a lock of 0 or less ("bad-house-defer-vout", context-free, so before
// any signature) at every height. The tests pin that, a 1-sat lock on both sides, and the attested lock unchanged. A
// Stressed house with a fresh attestation and no attested reserves: its lock is 0, so 1 sat is its floor.
// ---------------------------------------------------------------------------------------------------------------------
namespace {
struct DeferScene {
    CKey keyPartner;
    CHouse house;
    static const int H = 2000;
    DeferScene()
    {
        keyPartner.MakeNewKey(true);
        house.nHouseID = 9;
        house.houseID = uint256S("ec1");
        house.nTier = HOUSE_TIER_BONDED_SOLO;
        house.nThresholdM = 1;
        house.strClassID = "ec1defer";
        house.nDenomMgGold = 1000;
        house.status = HOUSE_STATUS_OPEN;
        house.nRegisteredHeight = 1000;
        house.nLastAttestHeight = H;
        house.nStressSinceHeight = H;
        house.amountLastAttestReserves = 0;
        HousePartner p;
        p.vchPubKey = Ec1Pub(keyPartner);
        p.amountPledge = HOUSE_MIN_PLEDGE;
        p.vOutPledge.push_back(COutPoint(uint256S("ec1a"), 0));
        p.status = HOUSE_PARTNER_ACTIVE;
        house.vPartner.Add(p);
    }
    CMutableTransaction Defer(CAmount amountLock, bool fBadSig = false) const
    {
        HouseDefer def;
        def.nHouseID = house.nHouseID;
        def.nPrevLastActivation = house.nDeferLastActivation;
        def.vApproverIndex.push_back(0);
        if (FamilyRulesOn(H))
            def.nExpiryHeight = H + 10;   // from the switch an approval names its last valid height
        CMutableTransaction m;
        m.nVersion = TRANSACTION_HOUSE_VERSION;
        m.nHouseOp = HOUSE_OP_DEFER;
        m.vin.push_back(CTxIn(COutPoint(uint256S("ec21"), 0)));
        m.vout.push_back(CTxOut(amountLock, HouseEscrowScript(house.houseID)));
        m.vout.push_back(CTxOut(COIN, Ec1Plain(6)));
        m.vchHousePayload = Ec1Ser(def);
        std::vector<unsigned char> vchSig;
        BOOST_REQUIRE(keyPartner.Sign(HouseDeferSigHash(CTransaction(m), house.houseID), vchSig));
        if (fBadSig)
            vchSig[vchSig.size() - 2] ^= 0x01;
        def.vApproverSig.push_back(vchSig);
        m.vchHousePayload = Ec1Ser(def);
        return m;
    }
    bool Check(const CMutableTransaction& m, OpPath path, CValidationState& state, CHouse& houseOut) const
    {
        CUnitsView units(nullptr);
        LOCK(cs_main);   // ReadViewScope asserts cs_main (D4-S1)
        ReadViewScope scope(&units);
        const auto fnGetHouse = [this](uint32_t id, CHouse& out) { if (id != house.nHouseID) return false; out = house; return true; };
        const auto fnNoCoin = [](const COutPoint&, Coin&) { return false; };
        return CheckHouseOperation(CTransaction(m), state, H, fnGetHouse, NoHash, NoClass, fnNoCoin, NoBlock, houseOut, path);
    }
};
} // namespace

BOOST_AUTO_TEST_CASE(ec1_defer_floor)
{
    const int H = DeferScene::H;
    DeferScene sc;
    BOOST_REQUIRE_EQUAL(HouseEffectiveStatus(sc.house, H), HOUSE_STATUS_STRESSED);
    BOOST_REQUIRE_EQUAL(HouseDeferLockSats(sc.house, H), 0);
    for (const int nSwitch : {H + 1, H}) {
        Ec1Switch sw(nSwitch);
        const std::string strAt = nSwitch > H ? "below the switch" : "at the switch";
        // 1-3. A 0-sat lock is refused by the shape check on both sides of the switch, whatever the signatures (the
        // shape check reads none): no 0-sat DEFER is ever pooled, so the crossing has none to evict.
        for (const bool fBadSig : {false, true}) {
            CValidationState state;
            BOOST_CHECK(!CheckHouseTransactionShape(CTransaction(sc.Defer(0, fBadSig)), state));
            int nDoS = 0;
            BOOST_CHECK_EQUAL(Reason(state, &nDoS), "bad-house-defer-vout");
            BOOST_CHECK_EQUAL(nDoS, 100);
        }
        // A 1-sat lock is valid and listed.
        const CMutableTransaction m1 = sc.Defer(1);
        CValidationState stateShape;
        BOOST_CHECK(CheckHouseTransactionShape(CTransaction(m1), stateShape));
        CValidationState state;
        CHouse houseOut;
        BOOST_CHECK_MESSAGE(sc.Check(m1, OpPath::BLOCK, state, houseOut), strAt + ": a 1-sat DEFER: " + Reason(state));
        BOOST_CHECK(houseOut.EscrowListed(HOUSE_ESCROW_LIST_RESERVE, COutPoint(m1.GetHash(), 0)));
        CValidationState stateSig;
        BOOST_CHECK(!sc.Check(sc.Defer(1, true), OpPath::BLOCK, stateSig, houseOut));
        BOOST_CHECK_EQUAL(Reason(stateSig), "bad-house-defer-approver");   // the scene's signatures are what decide
    }
    // 5. A house with attested reserves: the lock is unchanged on both sides of the switch.
    sc.house.amountLastAttestReserves = 5000;
    BOOST_REQUIRE_EQUAL(HouseDeferLockSats(sc.house, H), 5000);
    for (const int nSwitch : {H + 1, H}) {
        Ec1Switch sw(nSwitch);
        CValidationState stateShort, stateOk;
        CHouse houseOut;
        BOOST_CHECK(!sc.Check(sc.Defer(4999), OpPath::BLOCK, stateShort, houseOut));
        BOOST_CHECK_EQUAL(Reason(stateShort), "bad-house-defer-lock-short");
        BOOST_CHECK_MESSAGE(sc.Check(sc.Defer(5000), OpPath::BLOCK, stateOk, houseOut),
                            "test 5: the lock at its floor: " + Reason(stateOk));
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// S1X-45. A 3-of-5 house, Open, nothing owed: partners 0-2 approve, 3 and 4 don't. Pledges 1..5 coins (live), a 10,000-
// sat CHANGE coin and a 5,000-sat RESERVE coin on the lists, one escrow coin of the house on neither.
// ---------------------------------------------------------------------------------------------------------------------
namespace {
struct WinddownScene {
    static const int H = 20000;
    std::vector<CKey> vKey;
    CHouse house;
    std::map<COutPoint, Coin> mapCoin;
    COutPoint outChange, outReserve, outUnlisted, outFee;
    std::vector<COutPoint> vPledge;

    COutPoint AddEscrow(const std::string& strHash, CAmount v)
    {
        const COutPoint out(uint256S(strHash), 0);
        Coin coin(CTxOut(v, HouseEscrowScript(house.houseID)), 1000, false, false, false, uint256());
        coin.SetHouseEscrow(house.nHouseID);
        mapCoin[out] = coin;
        return out;
    }
    WinddownScene()
    {
        house.nHouseID = 9;
        house.houseID = uint256S("ec1");
        house.nTier = HOUSE_TIER_MULTI_PARTNER;
        house.nThresholdM = 3;
        house.strClassID = "ec1wind";
        house.nDenomMgGold = 1000;
        house.status = HOUSE_STATUS_OPEN;
        house.nRegisteredHeight = 1000;
        house.nLastAttestHeight = H;
        house.amountLastAttestReserves = 100 * COIN;
        for (int j = 0; j < 5; j++) {
            vKey.emplace_back();
            vKey.back().MakeNewKey(true);
            HousePartner p;
            p.vchPubKey = Ec1Pub(vKey.back());
            p.amountPledge = (j + 1) * COIN;
            vPledge.push_back(AddEscrow(strprintf("ec1b%d", j), (j + 1) * COIN));
            p.vOutPledge.push_back(vPledge.back());
            p.status = HOUSE_PARTNER_ACTIVE;
            house.vPartner.Add(p);
        }
        outChange = AddEscrow("ec1c", 10000);
        outReserve = AddEscrow("ec1d", 5000);
        outUnlisted = AddEscrow("ec1e", 7000);
        house.EscrowListAdd(HOUSE_ESCROW_LIST_CHANGE, outChange);
        house.EscrowListAdd(HOUSE_ESCROW_LIST_RESERVE, outReserve);
        outFee = COutPoint(uint256S("ec22"), 0);
        mapCoin[outFee] = Coin(CTxOut(COIN, Ec1Plain(7)), 1000, false, false, false, uint256());
    }
    /** The CHANGE payouts CLOSE's rule pins: 10,000 x pledge / 15 coins, floor. */
    std::vector<CTxOut> Pinned() const
    {
        std::vector<CTxOut> v;
        for (int j = 0; j < 5; j++)
            v.push_back(CTxOut(10000 * (j + 1) / 15, NoteScriptForPubKey(house.vPartner[j].vchPubKey)));
        return v;
    }
    CMutableTransaction Winddown(const std::vector<COutPoint>& vIn, std::vector<CTxOut> vOut, bool fBadSig = false) const
    {
        HouseWinddown wd;
        wd.nHouseID = house.nHouseID;
        wd.vApproverIndex = {0, 1, 2};
        if (FamilyRulesOn(H))
            wd.nExpiryHeight = H + 10;   // from the switch an approval names its last valid height
        CMutableTransaction m;
        m.nVersion = TRANSACTION_HOUSE_VERSION;
        m.nHouseOp = HOUSE_OP_WINDDOWN;
        for (const COutPoint& out : vIn)
            m.vin.push_back(CTxIn(out));
        m.vin.push_back(CTxIn(outFee));
        vOut.push_back(CTxOut(COIN / 2, Ec1Plain(8)));   // the wallet's change
        m.vout = vOut;
        m.vchHousePayload = Ec1Ser(wd);
        const uint256 sighash = HouseWinddownSigHash(CTransaction(m), house.houseID);
        for (int j = 0; j < 3; j++) {
            std::vector<unsigned char> vchSig;
            BOOST_REQUIRE(vKey[j].Sign(sighash, vchSig));
            if (fBadSig && j == 2)
                vchSig[vchSig.size() - 2] ^= 0x01;
            wd.vApproverSig.push_back(vchSig);
        }
        m.vchHousePayload = Ec1Ser(wd);
        return m;
    }
    bool Check(const CMutableTransaction& m, int nHeight, OpPath path, CValidationState& state, CHouse& houseOut,
               size_t* pnPinned = nullptr) const
    {
        CUnitsView units(nullptr);
        LOCK(cs_main);   // ReadViewScope asserts cs_main (D4-S1)
        ReadViewScope scope(&units);
        const auto fnGetHouse = [this](uint32_t id, CHouse& out) { if (id != house.nHouseID) return false; out = house; return true; };
        const auto fnCoin = [this](const COutPoint& out, Coin& coin) {
            const auto it = mapCoin.find(out);
            if (it == mapCoin.end())
                return false;
            coin = it->second;
            return true;
        };
        return CheckHouseOperation(CTransaction(m), state, nHeight, fnGetHouse, NoHash, NoClass, fnCoin, NoBlock, houseOut,
                                   path, pnPinned);
    }
    /** CheckTxInputs on m, the scene's coins as the view. */
    std::string Inputs(const CMutableTransaction& m, int nHeight) const
    {
        CCoinsView viewEmpty;
        CCoinsViewCache view(&viewEmpty);
        for (const auto& c : mapCoin)
            view.AddCoin(c.first, Coin(c.second), false);
        CValidationState state;
        CAmount nFee = 0;
        return Consensus::CheckTxInputs(CTransaction(m), state, view, nHeight, nFee) ? "" : state.GetRejectReason();
    }
};
} // namespace

BOOST_AUTO_TEST_CASE(ec1_s1x_45_winddown_spends_the_lists)
{
    const int H = WinddownScene::H;
    const WinddownScene sc;
    BOOST_REQUIRE_EQUAL(HouseEffectiveStatus(sc.house, H), HOUSE_STATUS_OPEN);
    const std::vector<CTxOut> vPinned = sc.Pinned();
    CMutableTransaction mLists = sc.Winddown({sc.outChange, sc.outReserve}, vPinned);
    CMutableTransaction mPledge = sc.Winddown({sc.outChange, sc.outReserve, sc.vPledge[3]}, vPinned);
    CMutableTransaction mNone = sc.Winddown({}, {});

    // Below the switch: no escrow input (the lists stranded, as before) is valid; any escrow input is refused by
    // CheckTxInputs in a block and by the contextual check (the sweep's reason), whatever the signatures.
    {
        Ec1Switch sw(H + 1);
        CValidationState state;
        CHouse houseOut;
        BOOST_CHECK_MESSAGE(sc.Check(mNone, H, OpPath::BLOCK, state, houseOut), "below the switch, no escrow: " + Reason(state));
        BOOST_CHECK(houseOut.status == HOUSE_STATUS_WOUNDDOWN);
        BOOST_CHECK(houseOut.EscrowListed(HOUSE_ESCROW_LIST_CHANGE, sc.outChange) &&
                    houseOut.EscrowListed(HOUSE_ESCROW_LIST_RESERVE, sc.outReserve));
        for (const CMutableTransaction* pm : {&mLists, &mPledge}) {
            BOOST_CHECK_EQUAL(sc.Inputs(*pm, H), "bad-txns-spend-house-coin");
            CValidationState stateC;
            BOOST_CHECK(!sc.Check(*pm, H, OpPath::BLOCK, stateC, houseOut));
            int nDoS = 0;
            BOOST_CHECK_EQUAL(Reason(stateC, &nDoS), "bad-house-winddown-escrow-input");
            BOOST_CHECK_EQUAL(nDoS, 100);
            CValidationState stateA;
            LOCK(cs_main);
            BOOST_CHECK(!sc.Check(*pm, H, OpPath::ATMP, stateA, houseOut));
            BOOST_CHECK_EQUAL(Reason(stateA, &nDoS), "bad-house-winddown-escrow-input");
            BOOST_CHECK_EQUAL(nDoS, 0);
        }
        CValidationState stateBad;
        BOOST_CHECK(!sc.Check(sc.Winddown({sc.outChange, sc.outReserve}, vPinned, true), H, OpPath::BLOCK, stateBad, houseOut));
        BOOST_CHECK_EQUAL(Reason(stateBad), "bad-house-winddown-escrow-input");   // before the approvers
    }

    Ec1Switch sw(H);
    // From the switch the approvers name the WINDDOWN's last valid height (a trailer refused below it): built again
    mLists = sc.Winddown({sc.outChange, sc.outReserve}, vPinned);
    mPledge = sc.Winddown({sc.outChange, sc.outReserve, sc.vPledge[3]}, vPinned);
    mNone = sc.Winddown({}, {});
    // From the switch: both lists spent, CHANGE pinned to the five partners by live pledge, RESERVE to anywhere. The
    // lists drop both coins; the remainder (2 sats) is fee.
    {
        BOOST_CHECK_EQUAL(sc.Inputs(mLists, H), "");
        CValidationState state;
        CHouse houseOut;
        size_t nPinned = 99;
        BOOST_CHECK_MESSAGE(sc.Check(mLists, H, OpPath::BLOCK, state, houseOut, &nPinned),
                            "the list-spending WINDDOWN: " + Reason(state));
        BOOST_CHECK_EQUAL(nPinned, 5u);
        BOOST_CHECK(houseOut.status == HOUSE_STATUS_WOUNDDOWN);
        BOOST_CHECK(!houseOut.EscrowListed(HOUSE_ESCROW_LIST_CHANGE, sc.outChange));
        BOOST_CHECK(!houseOut.EscrowListed(HOUSE_ESCROW_LIST_RESERVE, sc.outReserve));
        BOOST_CHECK_EQUAL(houseOut.EscrowListCount(HOUSE_ESCROW_LIST_CHANGE) + houseOut.EscrowListCount(HOUSE_ESCROW_LIST_RESERVE), 0u);
        CAmount nSum = 0;
        for (const CTxOut& o : vPinned)
            nSum += o.nValue;
        BOOST_CHECK_EQUAL(nSum, 9998);
    }
    // A non-signer's pledge (3-of-5: partners 3 and 4 never signed): refused before the approvers, 100 in a block, 0 in
    // the mempool; a bad approver signature changes nothing. An escrow coin on neither list likewise.
    for (const COutPoint& outBad : {sc.vPledge[3], sc.vPledge[0], sc.outUnlisted}) {
        for (const bool fBadSig : {false, true}) {
            const CMutableTransaction m = sc.Winddown({sc.outChange, sc.outReserve, outBad}, vPinned, fBadSig);
            for (const OpPath path : {OpPath::BLOCK, OpPath::ATMP}) {
                CValidationState state;
                CHouse houseOut;
                LOCK(cs_main);
                BOOST_CHECK(!sc.Check(m, H, path, state, houseOut));
                int nDoS = -1;
                BOOST_CHECK_EQUAL(Reason(state, &nDoS), "bad-house-winddown-pledge");
                BOOST_CHECK_EQUAL(nDoS, path == OpPath::BLOCK ? 100 : 0);
            }
        }
    }
    // Every live listed coin: one left out is "incomplete".
    for (const COutPoint& outLeft : {sc.outChange, sc.outReserve}) {
        const COutPoint outSpent = outLeft == sc.outChange ? sc.outReserve : sc.outChange;
        const CMutableTransaction m = sc.Winddown({outSpent}, outSpent == sc.outChange ? vPinned : std::vector<CTxOut>());
        CValidationState state;
        CHouse houseOut;
        BOOST_CHECK(!sc.Check(m, H, OpPath::BLOCK, state, houseOut));
        BOOST_CHECK_EQUAL(Reason(state), "bad-house-winddown-incomplete");
    }
    // The CHANGE to one approver, or a share one sat off, or the shares out of order: "-change-payout".
    {
        std::vector<std::vector<CTxOut>> vBad;
        vBad.push_back({CTxOut(10000, NoteScriptForPubKey(sc.house.vPartner[0].vchPubKey))});
        std::vector<CTxOut> vOff = vPinned;
        vOff[4].nValue += 1;
        vBad.push_back(vOff);
        std::vector<CTxOut> vSwap = vPinned;
        std::swap(vSwap[0], vSwap[1]);
        vBad.push_back(vSwap);
        vBad.push_back({});
        for (const std::vector<CTxOut>& vOut : vBad) {
            CValidationState state;
            CHouse houseOut;
            BOOST_CHECK(!sc.Check(sc.Winddown({sc.outChange, sc.outReserve}, vOut), H, OpPath::BLOCK, state, houseOut));
            BOOST_CHECK_EQUAL(Reason(state), "bad-house-winddown-change-payout");
        }
    }
    // A partner whose pledge is spent (a tail RECLAIM) has no share: the four others split the CHANGE.
    {
        WinddownScene sc2;
        sc2.mapCoin[sc2.vPledge[4]].Clear();
        std::vector<CTxOut> v4;
        for (int j = 0; j < 4; j++)
            v4.push_back(CTxOut(10000 * (j + 1) / 10, NoteScriptForPubKey(sc2.house.vPartner[j].vchPubKey)));
        CValidationState state;
        CHouse houseOut;
        size_t nPinned = 0;
        BOOST_CHECK_MESSAGE(sc2.Check(sc2.Winddown({sc2.outChange, sc2.outReserve}, v4), H, OpPath::BLOCK, state, houseOut, &nPinned),
                            "four live pledges: " + Reason(state));
        BOOST_CHECK_EQUAL(nPinned, 4u);
    }
    // No CHANGE on the lists: nothing is pinned, RESERVE goes where the approvers say.
    {
        WinddownScene sc3;
        sc3.house.EscrowListRemove(HOUSE_ESCROW_LIST_CHANGE, sc3.outChange);
        CValidationState state;
        CHouse houseOut;
        size_t nPinned = 99;
        BOOST_CHECK_MESSAGE(sc3.Check(sc3.Winddown({sc3.outReserve}, {}), H, OpPath::BLOCK, state, houseOut, &nPinned),
                            "RESERVE alone: " + Reason(state));
        BOOST_CHECK_EQUAL(nPinned, 0u);
    }
    // Policy: CHANGE shares below dust (1,500 sats over 15 coins: 100..500) are standard as WINDDOWN's pinned outputs,
    // as CLOSE's are; counted as the payer's (no pinned count) they are dust.
    {
        WinddownScene sc4;
        sc4.mapCoin[sc4.outChange].out.nValue = 1500;
        std::vector<CTxOut> vSmall;
        for (int j = 0; j < 5; j++)
            vSmall.push_back(CTxOut(1500 * (j + 1) / 15, NoteScriptForPubKey(sc4.house.vPartner[j].vchPubKey)));
        const CMutableTransaction m = sc4.Winddown({sc4.outChange, sc4.outReserve}, vSmall);
        CValidationState state;
        CHouse houseOut;
        size_t nPinned = 0;
        BOOST_REQUIRE_MESSAGE(sc4.Check(m, H, OpPath::BLOCK, state, houseOut, &nPinned), "small CHANGE: " + Reason(state));
        BOOST_REQUIRE_EQUAL(nPinned, 5u);
        std::string strReason;
        BOOST_CHECK_MESSAGE(AreFreeBankOutputsStandard(CTransaction(m), strReason, nPinned),
                            "a WINDDOWN's sub-dust CHANGE shares are non-standard: " + strReason);
        BOOST_CHECK(!AreFreeBankOutputsStandard(CTransaction(m), strReason, 0));
        BOOST_CHECK_EQUAL(strReason, "dust");
    }
    // With no escrow input at all, at a house whose lists hold coins: incomplete.
    {
        CValidationState state;
        CHouse houseOut;
        BOOST_CHECK(!sc.Check(mNone, H, OpPath::BLOCK, state, houseOut));
        BOOST_CHECK_EQUAL(Reason(state), "bad-house-winddown-incomplete");
    }
}

BOOST_AUTO_TEST_SUITE_END()

// ---------------------------------------------------------------------------------------------------------------------
// The crossing on a chain (optable.md 3.0 part 3, DEFER test 3, S1X-45's pooled case): a 1-sat DEFER pooled below the
// switch stays at the crossing (a 0-sat one is never admitted); a pooled list-spending WINDDOWN leaves the pool after
// invalidateblock takes the chain back below the switch.
// ---------------------------------------------------------------------------------------------------------------------
namespace {
struct Ec1ChainSetup : public TestChain100Setup {
    sidechain_test::RegtestFamilyScope family;
    sidechain_test::SideDBScope sideDBs;
    CBasicKeyStore keystore;
    CKey keyPay, keyPartner;
    CScript scriptPay;
    uint32_t nNext = 0;
    const bool fStandardBefore;
    const int nFamilyBefore;

    Ec1ChainSetup() : fStandardBefore(fRequireStandard), nFamilyBefore(Params().GetConsensus().nFamilyRuleHeight)
    {
        keyPay.MakeNewKey(true);
        keyPartner.MakeNewKey(true);
        keystore.AddKey(keyPay);
        scriptPay = GetScriptForDestination(keyPay.GetPubKey().GetID());
        fRequireStandard = false;   // a 0-sat till coin is dust to policy; the crossing is consensus's
        Connect(Block());
        Connect(Block());
    }
    ~Ec1ChainSetup()
    {
        mempool.clear();
        UpdateFamilyRuleHeight(nFamilyBefore);
        fRequireStandard = fStandardBefore;
    }

    COutPoint NewOut() { return COutPoint(uint256S(strprintf("%x", 0xec100000 + ++nNext)), 0); }
    COutPoint Fund()
    {
        const COutPoint o = NewOut();
        LOCK(cs_main);
        pcoinsTip->AddCoin(o, Coin(CTxOut(COIN, scriptPay), 1, false, false, false, uint256()), false);
        return o;
    }
    COutPoint Escrow(const CHouse& h, CAmount v)
    {
        const COutPoint o = NewOut();
        Coin coin(CTxOut(v, HouseEscrowScript(h.houseID)), 1, false, false, false, uint256());
        coin.SetHouseEscrow(h.nHouseID);
        LOCK(cs_main);
        pcoinsTip->AddCoin(o, std::move(coin), false);
        return o;
    }
    void SignFund(CMutableTransaction& m, size_t nIn)
    {
        BOOST_REQUIRE(SignSignature(keystore, scriptPay, m, nIn, COIN, SIGHASH_ALL));
    }
    /** The next block from a coinbase-only template (nothing pooled goes in); nDistinct moves its time. */
    std::shared_ptr<const CBlock> Block(int nDistinct = 0)
    {
        BlockAssembler::Options opts;
        opts.blockMinFeeRate = CFeeRate(MAX_MONEY);
        CBlock block;
        std::string strError;
        BOOST_REQUIRE_MESSAGE(BlockAssembler(Params(), opts).GenerateBMMBlock(block, strError, nullptr,
            std::vector<CMutableTransaction>(), uint256(), CScript() << OP_TRUE), strError);
        BOOST_REQUIRE_EQUAL(block.vtx.size(), 1U);
        {
            LOCK(cs_main);
            block.nTime = chainActive.Tip()->GetMedianTimePast() + 1 + nDistinct;
        }
        block.hashMerkleRoot = BlockMerkleRoot(block);
        return std::make_shared<const CBlock>(block);
    }
    void Connect(const std::shared_ptr<const CBlock>& pblock)
    {
        sidechain_test::ProcessBlockWithoutMainchain(pblock);
        LOCK(cs_main);
        BOOST_REQUIRE_MESSAGE(chainActive.Tip()->GetBlockHash() == pblock->GetHash(), "setup: a block didn't connect");
    }
    void Invalidate()
    {
        CValidationState state;
        LOCK(cs_main);
        CBlockIndex* pindex = chainActive.Tip();
        BOOST_REQUIRE_MESSAGE(InvalidateBlock(state, Params(), pindex), "InvalidateBlock: " + FormatStateMessage(state));
        BOOST_REQUIRE(chainActive.Tip() == pindex->pprev);
    }
    int Height()
    {
        LOCK(cs_main);
        return chainActive.Height();
    }
    std::string Atmp(const CMutableTransaction& m)
    {
        CValidationState state;
        LOCK(cs_main);
        return AcceptToMemoryPool(mempool, state, MakeTransactionRef(m), nullptr, nullptr, false, 0) ? "" : state.GetRejectReason();
    }
    bool Pooled(const CMutableTransaction& m) { return mempool.exists(m.GetHash()); }

    CHouse BaseHouse(uint32_t nID)
    {
        CHouse h;
        h.nHouseID = nID;
        const std::string strClass = strprintf("ec1house%u", nID);
        h.houseID = Hash(strClass.begin(), strClass.end());
        h.nTier = HOUSE_TIER_BONDED_SOLO;
        h.nThresholdM = 1;
        h.strClassID = strClass;
        h.nDenomMgGold = 1000;
        h.vchRedemptionDestPK = Ec1Pub(keyPartner);
        h.status = HOUSE_STATUS_OPEN;
        h.nRegisteredHeight = 1;
        h.nLastAttestHeight = Height();
        HousePartner p;
        p.vchPubKey = Ec1Pub(keyPartner);
        p.status = HOUSE_PARTNER_ACTIVE;
        p.amountPledge = 10 * COIN;
        p.vOutPledge.push_back(Escrow(h, 10 * COIN));
        h.vPartner.Add(p);
        return h;
    }
    CHouse Write(const CHouse& h)
    {
        BOOST_REQUIRE(SideDBTestAccess::WriteHouse(*phousetree, h));
        CHouse hRead;
        BOOST_REQUIRE(phousetree->GetHouse(h.nHouseID, hRead));
        return hRead;
    }
    CMutableTransaction Defer(const CHouse& h, CAmount amountLock)
    {
        HouseDefer def;
        def.nHouseID = h.nHouseID;
        def.nPrevLastActivation = h.nDeferLastActivation;
        def.vApproverIndex.push_back(0);
        if (FamilyRulesOn(Height() + 1))
            def.nExpiryHeight = Height() + 10;   // from the switch an approval names its last valid height
        CMutableTransaction m;
        m.nVersion = TRANSACTION_HOUSE_VERSION;
        m.nHouseOp = HOUSE_OP_DEFER;
        m.vin.push_back(CTxIn(Fund()));
        m.vout.push_back(CTxOut(amountLock, HouseEscrowScript(h.houseID)));
        m.vout.push_back(CTxOut(COIN - amountLock - 100000, scriptPay));
        m.vchHousePayload = Ec1Ser(def);
        std::vector<unsigned char> vchSig;
        BOOST_REQUIRE(keyPartner.Sign(HouseDeferSigHash(CTransaction(m), h.houseID), vchSig));
        def.vApproverSig.push_back(vchSig);
        m.vchHousePayload = Ec1Ser(def);
        SignFund(m, 0);
        return m;
    }
};
} // namespace

BOOST_FIXTURE_TEST_SUITE(ec1_escrow_lists_chain_tests, Ec1ChainSetup)

BOOST_AUTO_TEST_CASE(ec1_one_sat_defer_across_the_switch)
{
    CHouse h = BaseHouse(0xec1);
    h.nStressSinceHeight = Height();   // Stressed, attested now, no attested reserves: its lock is 0
    h.amountLastAttestReserves = 0;
    const CHouse hRead = Write(h);
    const int T = Height();
    BOOST_REQUIRE_EQUAL(HouseEffectiveStatus(hRead, T + 1), HOUSE_STATUS_STRESSED);
    UpdateFamilyRuleHeight(T + 2);

    // A 0-sat DEFER is refused at admission below the switch too (the shape check): there is none to pool.
    BOOST_CHECK_EQUAL(Atmp(Defer(hRead, 0)), "bad-house-defer-vout");
    // A 1-sat DEFER is pooled below the switch. It names no last valid height, which the switch requires of every
    // approval, so it leaves the pool at the crossing for that, not for its lock: one made at the switch, with its
    // expiry, is pooled, its coin's value the RESERVE floor.
    const CMutableTransaction m1 = Defer(hRead, 1);
    BOOST_REQUIRE_EQUAL(Atmp(m1), "");
    Connect(Block());
    BOOST_REQUIRE_EQUAL(Height(), T + 1);   // the next block is the switch's
    BOOST_CHECK_MESSAGE(!Pooled(m1), "a DEFER without an expiry stayed in the pool across the switch");
    BOOST_CHECK_EQUAL(Atmp(m1), "bad-house-defer-no-expiry");
    BOOST_CHECK_EQUAL(Atmp(Defer(hRead, 1)), "");
    BOOST_CHECK_EQUAL(Atmp(Defer(hRead, 0)), "bad-house-defer-vout");
}

BOOST_AUTO_TEST_CASE(ec1_reorg_below_the_switch_evicts_a_list_spending_winddown)
{
    CHouse h = BaseHouse(0xec2);
    const COutPoint outChange = Escrow(h, 10000), outReserve = Escrow(h, 5000);
    h.EscrowListAdd(HOUSE_ESCROW_LIST_CHANGE, outChange);
    h.EscrowListAdd(HOUSE_ESCROW_LIST_RESERVE, outReserve);
    const CHouse hRead = Write(h);
    const int T = Height();
    UpdateFamilyRuleHeight(T + 1);   // the next block is the switch's

    HouseWinddown wd;
    wd.nHouseID = hRead.nHouseID;
    wd.vApproverIndex.push_back(0);
    wd.nExpiryHeight = T + 10;   // pooled for the switch's block, so it names its last valid height
    CMutableTransaction m;
    m.nVersion = TRANSACTION_HOUSE_VERSION;
    m.nHouseOp = HOUSE_OP_WINDDOWN;
    m.vin.push_back(CTxIn(outChange));
    m.vin.push_back(CTxIn(outReserve));
    m.vin.push_back(CTxIn(Fund()));
    m.vout.push_back(CTxOut(10000, NoteScriptForPubKey(Ec1Pub(keyPartner))));   // the one partner's whole CHANGE
    m.vout.push_back(CTxOut(COIN + 5000 - 100000, scriptPay));
    m.vchHousePayload = Ec1Ser(wd);
    std::vector<unsigned char> vchSig;
    BOOST_REQUIRE(keyPartner.Sign(HouseWinddownSigHash(CTransaction(m), hRead.houseID), vchSig));
    wd.vApproverSig.push_back(vchSig);
    m.vchHousePayload = Ec1Ser(wd);
    SignFund(m, 2);

    BOOST_REQUIRE_EQUAL(Atmp(m), "");
    Connect(Block());   // above the switch it stays
    BOOST_CHECK_MESSAGE(Pooled(m), "the WINDDOWN left the pool above the switch");
    Invalidate();
    Invalidate();   // the tip is T - 1: its next block, T, is below the switch
    BOOST_REQUIRE_EQUAL(Height(), T - 1);
    BOOST_CHECK_MESSAGE(!Pooled(m), "a list-spending WINDDOWN stayed in the pool after a reorg below the switch");
    BOOST_CHECK_EQUAL(Atmp(m), "bad-txns-spend-house-coin");
}

BOOST_AUTO_TEST_SUITE_END()
