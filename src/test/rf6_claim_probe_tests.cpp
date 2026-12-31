// Copyright (c) 2026 The FreeBank developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// ===========================================================================
// testing (2026-12-02): RF-6's admission probe, for security (gateway docs/freebank/RF6_DESIGN.md, Q1: "testing
// measures one probe's admission time at 1,000 and 25,000 listed outpoints in that window; over ~1 ms, RF-6 bounds it").
// While a house is insolvent and before its first waterfall op is mined, MaterializeInsolvency runs inside the note
// CLAIM's contextual check (validation_note.cpp, NOTE_OP_CLAIM), right after the holder's own signature: every CLAIM
// probe walks every listed escrow outpoint (HouseLiveEscrowPot over HouseEscrowOutpoints: the partner pledges,
// vOutEscrowChange and vOutReserveLock), one coin read each.
// Method (family A's, family_a_cost_house_tests.cpp): per n, two houses with the same n listed outpoints (so the same
// record size), each outpoint a live escrow coin of the first in the test's chainstate:
//   U  insolvent by nNoCureHeight, status still Open (nothing materialized): each CLAIM probe walks;
//   M  the same house materialized (status Insolvent, the snapshot from MaterializeInsolvency on U): no walk.
// Each probe: a fresh holder key and its own 1-unit note coin of the house, signed CLAIM payload (fresh digest, so no
// signature cache helps), inputs [owned signed fund, the holder's signed note, an unowned coin with an empty scriptSig]:
// otherwise valid, so it is refused last, at CheckInputs. The plain baseline has the same shape: a v2 tx of [owned signed
// fund, owned signed coin, unowned coin], about the same size, refused at the same input. ATMP is timed per probe; 9 runs
// per row, min and median. Before U's runs the coins cache is flushed once, so U's first probe reads the n coins from the
// (in-memory) coins DB: reported apart as "cold". Report only: no time is asserted; the refusal reasons are.
// ===========================================================================

#include <chainparams.h>
#include <coins.h>
#include <consensus/merkle.h>
#include <consensus/validation.h>
#include <house.h>
#include <key.h>
#include <keystore.h>
#include <miner.h>
#include <note.h>
#include <policy/policy.h>
#include <pubkey.h>
#include <random.h>
#include <script/sign.h>
#include <script/standard.h>
#include <test/sidechain_test_util.h>
#include <test/sidedb_test_access.h>   // RF-6 (freebankd): HouseDB::WriteHouse is the test access since step 3
#include <test/fa_stage_util.h>   // RULE-A S11: stage counters, the quiet-box timing gate
#include <test/test_bitcoin.h>
#include <txdb.h>
#include <txmempool.h>
#include <util.h>
#include <utilstrencodings.h>

#include <cstdlib>
#include <validation.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <functional>
#include <map>
#include <string>
#include <vector>

bool TipCoin(const COutPoint& out, Coin& coin);   // validation.cpp (UR3-9): ATMP's confirmed-coin resolver
// validation_credit.cpp (declared in validation_credit.h, which needs the pool headers too). The path (OpPath, no
// default) picks RF6-1's admission cache: ATMP and SWEEP use it, BLOCK never does.
bool MaterializeInsolvency(CHouse& house, int nHeight, const std::function<bool(const COutPoint&, Coin&)>& fnGetCoin,
                           OpPath path);

namespace {

std::vector<unsigned char> Rf6V(const CPubKey& p) { return std::vector<unsigned char>(p.begin(), p.end()); }
CScript Rf6P2PKH(unsigned char c) { return CScript() << OP_DUP << OP_HASH160 << std::vector<unsigned char>(20, c) << OP_EQUALVERIFY << OP_CHECKSIG; }

struct Rf6Row {
    std::string strName;
    int64_t nMin = 0;
    int64_t nMedian = 0;
    int64_t nFirst = 0;
    size_t nBytes = 0;
    std::string strReason;
    int nDoS = 0;
    FaStages stages;   // RULE-A: the stage the last run was refused in, and its reads per stage (once its arm is staged)
};

struct Rf6ClaimProbeSetup : public TestChain100Setup {
    sidechain_test::RegtestFamilyScope family;
    sidechain_test::SideDBScope sideDBs;   // ATMP's contextual checks read the side DBs (TestingSetup makes none)
    uint32_t nNext = 0;
    CBasicKeyStore keystore;               // the fund key and every probe's holder key
    std::map<COutPoint, CTxOut> mapOwned;
    CKey keyFund;
    CScript scriptFund;

    /** As family A's house fixture: three empty BMM blocks after the side DBs exist, so they are at the tip. */
    Rf6ClaimProbeSetup()
    {
        keyFund.MakeNewKey(true);
        keystore.AddKey(keyFund);
        scriptFund = GetScriptForDestination(keyFund.GetPubKey().GetID());
        MineEmpty(3);
    }

    /** n empty BMM blocks (the order harness's path; each connect also writes the side DBs' records). cs_main not held. */
    void MineEmpty(int n)
    {
        for (int i = 0; i < n; i++) {
            CBlock block;
            std::string strError;
            BOOST_REQUIRE_MESSAGE(BlockAssembler(Params()).GenerateBMMBlock(block, strError, nullptr,
                std::vector<CMutableTransaction>(), uint256(), CScript() << OP_TRUE), strError);
            int nBefore = 0;
            {
                LOCK(cs_main);
                block.nTime = chainActive.Tip()->GetMedianTimePast() + 1;
                nBefore = chainActive.Height();
            }
            block.hashMerkleRoot = BlockMerkleRoot(block);
            sidechain_test::ProcessBlockWithoutMainchain(std::make_shared<const CBlock>(block));
            LOCK(cs_main);
            BOOST_REQUIRE_MESSAGE(chainActive.Height() == nBefore + 1, "setup: an empty block didn't connect");
        }
    }

    COutPoint NewOut() { return COutPoint(uint256S(strprintf("%x", 0xa6000000 + ++nNext)), 0); }
    /** A confirmed P2PKH coin of the test's own key (signed when spent). */
    COutPoint Fund(CAmount nValue = COIN)
    {
        const COutPoint o = NewOut();
        pcoinsTip->AddCoin(o, Coin(CTxOut(nValue, scriptFund), 1, false, false, false, uint256()), false);
        mapOwned[o] = CTxOut(nValue, scriptFund);
        return o;
    }
    /** A confirmed P2PKH coin nobody here can sign for, spent with an empty scriptSig: refused at its script. */
    COutPoint Unowned(CAmount nValue = COIN)
    {
        const COutPoint o = NewOut();
        pcoinsTip->AddCoin(o, Coin(CTxOut(nValue, Rf6P2PKH(0xfa)), 1, false, false, false, uint256()), false);
        return o;
    }
    /** A live escrow coin of house nHouseID. */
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

    /** House nID, insolvent by a no-cure protest at the tip (so from the next block on), not materialized: one
     *  partner with one live pledge coin, a 1,000,000-unit book, an empty loan book (collection done), and n listed
     *  escrow outpoints, live escrow coins of this house (half in vOutEscrowChange, half in vOutReserveLock, each list
     *  sorted, as the ops keep them). */
    CHouse SeedFailedHouse(uint32_t nID, size_t n, uint32_t nNoCure = 0)
    {
        CKey keyPartner;
        keyPartner.MakeNewKey(true);
        CHouse h;
        h.nHouseID = nID;
        const std::string strClass = strprintf("rf6probe%u", nID);
        h.houseID = Hash(strClass.begin(), strClass.end());
        h.nTier = HOUSE_TIER_BONDED_SOLO;
        h.nThresholdM = 1;
        h.strClassID = strClass;
        h.nDenomMgGold = 1000;
        h.vchRedemptionDestPK = Rf6V(keyPartner.GetPubKey());
        h.status = HOUSE_STATUS_OPEN;
        h.nRegisteredHeight = 1;
        h.nLastAttestHeight = 1;
        h.nNoCureHeight = nNoCure ? nNoCure : (uint32_t)chainActive.Height();   // the unit chain is a few blocks high (setup)
        h.nMintedUnits = 1000000;
        HousePartner p;
        p.vchPubKey = Rf6V(keyPartner.GetPubKey());
        p.status = HOUSE_PARTNER_ACTIVE;
        p.vOutPledge.push_back(Escrow(nID, h.houseID, 10 * COIN));
        p.amountPledge = 10 * COIN;
        h.vEscrowTranche.Edit().emplace_back(0u, 10 * COIN, 1u);
        h.vPartner.Add(p);
        for (size_t i = 0; i < n; i++)
            h.EscrowListAdd(i % 2 ? HOUSE_ESCROW_LIST_RESERVE : HOUSE_ESCROW_LIST_CHANGE, Escrow(nID, h.houseID, 10000));   // RF-6
        return h;
    }

    /** A CLAIM of 1 unit on house h by a fresh holder: [owned fund, the holder's fresh note coin, unowned], the payload
     *  signed by the holder, the fund and note inputs script-signed. Otherwise valid: refused at the unowned coin. */
    CTransactionRef ClaimProbe(const CHouse& h)
    {
        CKey keyHolder;
        keyHolder.MakeNewKey(true);
        keystore.AddKey(keyHolder);
        const CPubKey pubHolder = keyHolder.GetPubKey();
        const CScript scriptNote = NoteScriptForPubKey(Rf6V(pubHolder));
        const COutPoint outNote = NewOut();
        {
            Coin coin(CTxOut(NOTE_DUST_VALUE, scriptNote), 1, false, false, false, uint256());
            coin.SetNote(h.nHouseID, 1);
            pcoinsTip->AddCoin(outNote, std::move(coin), false);
        }
        mapOwned[outNote] = CTxOut(NOTE_DUST_VALUE, scriptNote);
        NoteClaim c;
        c.nHouseID = h.nHouseID;
        c.fEscrowChange = 0;
        c.vchHolderPubKey = Rf6V(pubHolder);
        CMutableTransaction mtx;
        mtx.nVersion = TRANSACTION_NOTE_VERSION;
        mtx.nNoteOp = NOTE_OP_CLAIM;
        mtx.vin.push_back(CTxIn(Fund()));
        mtx.vin.push_back(CTxIn(outNote));
        mtx.vin.push_back(CTxIn(Unowned()));   // otherwise valid: refused last, at this input's script
        mtx.vout.emplace_back(COIN / 2, GetScriptForDestination(pubHolder.GetID()));   // the payout (vout[0])
        { CDataStream s0(SER_NETWORK, PROTOCOL_VERSION); s0 << c; mtx.vchNotePayload.assign(s0.begin(), s0.end()); }   // Stage 0 C1
        BOOST_REQUIRE(keyHolder.Sign(NoteClaimSigHash(CTransaction(mtx)), c.vchHolderSig));
        { CDataStream s1(SER_NETWORK, PROTOCOL_VERSION); s1 << c; mtx.vchNotePayload.assign(s1.begin(), s1.end()); }
        SignOwned(mtx);
        return MakeTransactionRef(std::move(mtx));
    }
    /** The plain baseline, the probe's shape: v2, [owned fund, owned coin, unowned], nOut P2PKH outputs. */
    CTransactionRef PlainProbe(size_t nOut)
    {
        CMutableTransaction mtx;
        mtx.nVersion = 2;
        mtx.vin.push_back(CTxIn(Fund()));
        mtx.vin.push_back(CTxIn(Fund(NOTE_DUST_VALUE)));
        mtx.vin.push_back(CTxIn(Unowned()));
        for (size_t i = 0; i < nOut; i++)
            mtx.vout.emplace_back(COIN / 2 / nOut, Rf6P2PKH(0x0b));
        SignOwned(mtx);
        return MakeTransactionRef(std::move(mtx));
    }
    /** C1: a CLOSE of house h (no signature: anyone may send one) spending only a fresh owned fund, so it is refused at
     *  the first live listed escrow coin it doesn't spend (bad-house-close-incomplete), after the copy and the set. */
    CTransactionRef CloseProbe(const CHouse& h)
    {
        HouseClose cl;
        cl.nHouseID = h.nHouseID;
        CMutableTransaction mtx;
        mtx.nVersion = TRANSACTION_HOUSE_VERSION;
        mtx.nHouseOp = HOUSE_OP_CLOSE;
        mtx.vin.push_back(CTxIn(Fund()));
        mtx.vout.emplace_back(COIN / 2, Rf6P2PKH(0x0c));
        { CDataStream s0(SER_NETWORK, PROTOCOL_VERSION); s0 << cl; mtx.vchHousePayload.assign(s0.begin(), s0.end()); }
        SignOwned(mtx);
        return MakeTransactionRef(std::move(mtx));
    }
    /** The family A baseline, the CLOSE probe's shape: v2, [owned fund, unowned], refused at the unowned coin. */
    CTransactionRef PlainFundProbe(size_t nOut)
    {
        CMutableTransaction mtx;
        mtx.nVersion = 2;
        mtx.vin.push_back(CTxIn(Fund()));
        mtx.vin.push_back(CTxIn(Unowned()));
        for (size_t i = 0; i < nOut; i++)
            mtx.vout.emplace_back(COIN / 2 / nOut, Rf6P2PKH(0x0b));
        SignOwned(mtx);
        return MakeTransactionRef(std::move(mtx));
    }

    /** ATMP on nRuns fresh probes; each must be refused. fCold: flush the coins cache before the first run (its time is
     *  kept apart, the min and median are over the other nRuns). */
    Rf6Row Time(const std::string& strName, const std::function<CTransactionRef()>& fnBuild, int nRuns, bool fCold)
    {
        Rf6Row r;
        r.strName = strName;
        std::vector<int64_t> v;
        for (int i = 0; i < nRuns + (fCold ? 1 : 0); i++) {
            const CTransactionRef ptx = fnBuild();
            if (fCold && i == 0)
                BOOST_REQUIRE(pcoinsTip->Flush());
            r.nBytes = ::GetSerializeSize(*ptx, SER_NETWORK, PROTOCOL_VERSION);
            CValidationState state;
            FaStages::Mark();
            const int64_t t0 = GetTimeMicros();
            const bool fOk = AcceptToMemoryPool(mempool, state, ptx, nullptr, nullptr, false, 0);
            const int64_t dt = GetTimeMicros() - t0;
            r.stages = FaStages::Read();
            BOOST_REQUIRE_MESSAGE(!fOk, "RF-6 probe: a probe was accepted (" + strName + ")");
            r.strReason = state.GetRejectReason();
            r.nDoS = 0;
            state.IsInvalid(r.nDoS);
            if (fCold && i == 0)
                r.nFirst = dt;
            else
                v.push_back(dt);
        }
        std::sort(v.begin(), v.end());
        r.nMin = v.front();
        r.nMedian = v[v.size() / 2];
        BOOST_TEST_MESSAGE(strprintf("RF-6 probe: %-58s %7d us min, %7d us median%s, %4u bytes, refused %s (DoS %d); %s",
                                     strName, r.nMin, r.nMedian,
                                     fCold ? strprintf(" (cold first probe %d us)", r.nFirst) : std::string(),
                                     (unsigned)r.nBytes, r.strReason, r.nDoS, r.stages.ToString()));
        return r;
    }
};

bool Rf6ScriptRefusal(const std::string& s)
{
    static const std::string strPrefix = "mandatory-script-verify-flag-failed";
    return s.compare(0, strPrefix.size(), strPrefix) == 0;
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(rf6_claim_probe_tests, Rf6ClaimProbeSetup)

BOOST_AUTO_TEST_CASE(rf6_claim_probe_admission_time)
{
    LOCK(cs_main);
    const int nRuns = 9;
    const int nSpend = chainActive.Height() + 1;
    struct Line { size_t n; Rf6Row u, m, plain; };
    std::vector<Line> vLine;
    uint32_t nHouse = 10;
    for (const size_t n : {(size_t)0, (size_t)1000, (size_t)25000}) {
        // U: failed, not materialized; every CLAIM probe walks its n + 1 listed coins
        CHouse hU = SeedFailedHouse(++nHouse, n);
        BOOST_REQUIRE_MESSAGE(SideDBTestAccess::WriteHouse(*phousetree, hU), strprintf("RF-6 probe: house record with %u listed outpoints not written", (unsigned)n));
        {
            CHouse hRead;
            BOOST_REQUIRE(phousetree->GetHouse(hU.nHouseID, hRead));
            BOOST_REQUIRE_EQUAL(hRead.EscrowListCount(HOUSE_ESCROW_LIST_CHANGE) + hRead.EscrowListCount(HOUSE_ESCROW_LIST_RESERVE), n);
        }
        BOOST_REQUIRE_EQUAL(HouseEffectiveStatus(hU, nSpend), HOUSE_STATUS_INSOLVENT);
        BOOST_REQUIRE(hU.status != HOUSE_STATUS_INSOLVENT);
        BOOST_REQUIRE(HouseCollectionDone(hU, nSpend) && !HouseClosed(hU));
        // The walk is real: materializing a copy reads every listed coin as live escrow of this house.
        CHouse hM = hU;
        BOOST_REQUIRE(MaterializeInsolvency(hM, nSpend, TipCoin, OpPath::BLOCK));
        BOOST_REQUIRE_EQUAL(hM.amountInsolventPot, 10 * COIN + (CAmount)n * 10000);
        // M: the same record, materialized (status Insolvent, U's snapshot), under its own id: its probes don't walk
        hM.nHouseID = ++nHouse;
        BOOST_REQUIRE(SideDBTestAccess::WriteHouse(*phousetree, hM));
        const size_t nBytesHouse = ::GetSerializeSize(hU, SER_DISK, CLIENT_VERSION);

        Line line;
        line.n = n;
        line.u = Time(strprintf("CLAIM, %u listed, not materialized (walks)", (unsigned)n), [&]() { return ClaimProbe(hU); }, nRuns, true);
        line.m = Time(strprintf("CLAIM, %u listed, materialized (no walk)", (unsigned)n), [&]() { return ClaimProbe(hM); }, nRuns, false);
        // about the probe's size: three inputs and the tx overhead are ~350 bytes, each P2PKH output 34
        const size_t nOut = std::max<size_t>(1, (line.u.nBytes > 350 ? line.u.nBytes - 350 : 0) / 34);
        line.plain = Time(strprintf("plain v2, same shape, %u outputs", (unsigned)nOut), [&]() { return PlainProbe(nOut); }, nRuns, false);
        // The probes reach the end: refused at the unowned coin's script, so the CLAIM checks (and for U the walk) passed
        BOOST_CHECK_MESSAGE(Rf6ScriptRefusal(line.u.strReason), "RF-6 probe (U, n=" << n << "): refused '" << line.u.strReason
                            << "' before CheckInputs: it did not reach (or did not pass) the walk");
        BOOST_CHECK_MESSAGE(Rf6ScriptRefusal(line.m.strReason), "RF-6 probe (M, n=" << n << "): refused '" << line.m.strReason << "'");
        BOOST_CHECK_MESSAGE(Rf6ScriptRefusal(line.plain.strReason), "RF-6 probe (plain): refused '" << line.plain.strReason << "'");
        BOOST_TEST_MESSAGE(strprintf("RF-6 probe: n=%u: house record %u bytes", (unsigned)n, (unsigned)nBytesHouse));
        vLine.push_back(line);
    }
    BOOST_TEST_MESSAGE("RF-6 probe: n | not materialized min / median (cold first) | materialized min / median | plain min / median | walk over plain (min, median) | walk over materialized (min, median), us");
    for (const Line& l : vLine)
        BOOST_TEST_MESSAGE(strprintf("RF-6 probe: %5u | %6d / %6d (%6d) | %6d / %6d | %5d / %5d | %6d, %6d | %6d, %6d",
                                     (unsigned)l.n, l.u.nMin, l.u.nMedian, l.u.nFirst, l.m.nMin, l.m.nMedian, l.plain.nMin,
                                     l.plain.nMedian, l.u.nMin - l.plain.nMin, l.u.nMedian - l.plain.nMedian,
                                     l.u.nMin - l.m.nMin, l.u.nMedian - l.m.nMedian));
    // RF6-1 (security 12-02: Medium, pre-existing, rule A's free-probe class; the fix is RF-6: a pot cached per (house,
    // tip) and one key per outpoint). After RF-6 a CLAIM probe stays under 1 ms over plain at every n, the first probe per
    // tip apart (the min leaves the cold first probe out). With FAMILY_A_COST_ENFORCE=1 on a quiet machine this is RF6-1's
    // failing test: on master it fails at 25,000 (miner1 idle, 12-02: 6,196 us over plain; the materialized record alone
    // 1,142 us). Otherwise it reports, as the family A timings do.
    const bool fEnforce = FaCostEnforced();   // test/fa_stage_util.h
    for (const Line& l : vLine) {
        const int64_t nOver = l.u.nMin - l.plain.nMin, nOverRecord = l.m.nMin - l.plain.nMin;
        const std::string strWhat = strprintf("RF6-1: at %u listed outpoints a CLAIM probe is %d us over plain (min), the "
                                              "house record read alone %d us; the line is 1,000 us", (unsigned)l.n,
                                              (int)nOver, (int)nOverRecord);
        if (fEnforce) {
            BOOST_CHECK_MESSAGE(nOver < 1000 && nOverRecord < 1000, strWhat);
        } else if (nOver >= 1000 || nOverRecord >= 1000) {
            BOOST_TEST_MESSAGE(strWhat + " (report only: FAMILY_A_COST_ENFORCE=1 on a quiet machine makes it fail)");
        }
    }
}

// ---------------------------------------------------------------------------
// C1 (testing's growth sweep): HOUSE_OP_CLOSE has no signature, so anyone may send one. At a house that is
// insolvent, materialized (status Insolvent), not closed, past its claim window, done collecting and with an empty book,
// a one-input CLOSE is refused with bad-house-close-incomplete at the first live listed coin it doesn't spend, but only
// after copying every listed outpoint (HouseEscrowOutpoints) and building a std::set of them (validation_house.cpp,
// HOUSE_OP_CLOSE). The claim window is 700 blocks on regtest and the unit clock is the height: the case mines past it.
// Compared with the family A plain baseline of the CLOSE's shape ([owned fund, unowned]), and with a CLAIM probe on the
// same materialized record (its CLAIM-shaped plain baseline beside it: the record read alone).
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(rf6_close_probe_admission_time)
{
    const uint32_t nNoCure = 2;
    {
        const int64_t t0 = GetTimeMillis();
        MineEmpty((int)(nNoCure + Params().GetConsensus().nInsolventClaimWindow) - chainActive.Height() + 2);
        BOOST_TEST_MESSAGE(strprintf("RF-6 CLOSE probe: mined to height %d in %d ms (the claim window, %u blocks, from E = %u)",
                                     chainActive.Height(), GetTimeMillis() - t0,
                                     (unsigned)Params().GetConsensus().nInsolventClaimWindow, nNoCure));
    }
    LOCK(cs_main);
    const int nRuns = 9;
    const int nSpend = chainActive.Height() + 1;
    struct Line { size_t n; Rf6Row close, plainClose, claim, plainClaim; };
    std::vector<Line> vLine;
    uint32_t nHouse = 50;
    for (const size_t n : {(size_t)0, (size_t)1000, (size_t)25000}) {
        CHouse h = SeedFailedHouse(++nHouse, n, nNoCure);
        BOOST_REQUIRE(MaterializeInsolvency(h, nSpend, TipCoin, OpPath::BLOCK));   // the snapshot taken (as by a first claim)
        BOOST_REQUIRE_EQUAL(h.amountInsolventPot, 10 * COIN + (CAmount)n * 10000);
        BOOST_REQUIRE(SideDBTestAccess::WriteHouse(*phousetree, h));
        // C1's conditions: insolvent and materialized, not closed, the claim window passed, collected, an empty book
        BOOST_REQUIRE_EQUAL(h.status, HOUSE_STATUS_INSOLVENT);
        BOOST_REQUIRE_EQUAL(HouseEffectiveStatus(h, nSpend), HOUSE_STATUS_INSOLVENT);
        BOOST_REQUIRE(!HouseClosed(h));
        const uint32_t nCloses = HouseClaimWindowCloses(h, nSpend);
        BOOST_REQUIRE_MESSAGE(nCloses != 0 && (uint32_t)nSpend >= nCloses,
                              strprintf("RF-6 CLOSE probe: the claim window closes at %u, the next block is %d", nCloses, nSpend));
        BOOST_REQUIRE(HouseCollectionDone(h, nSpend) && h.nLoanBookFace == 0);

        Line line;
        line.n = n;
        line.close = Time(strprintf("CLOSE, %u listed, materialized, claim window passed", (unsigned)n), [&]() { return CloseProbe(h); }, nRuns, false);
        line.plainClose = Time("plain v2, CLOSE shape (fund + unowned), 1 output", [&]() { return PlainFundProbe(1); }, nRuns, false);
        line.claim = Time(strprintf("CLAIM, %u listed, materialized (record read)", (unsigned)n), [&]() { return ClaimProbe(h); }, nRuns, false);
        const size_t nOut = std::max<size_t>(1, (line.claim.nBytes > 350 ? line.claim.nBytes - 350 : 0) / 34);
        line.plainClaim = Time(strprintf("plain v2, CLAIM shape, %u outputs", (unsigned)nOut), [&]() { return PlainProbe(nOut); }, nRuns, false);
        // The CLOSE reached the copy and the set: refused at the first live listed coin it doesn't spend
        BOOST_CHECK_MESSAGE(line.close.strReason == "bad-house-close-incomplete", "RF-6 CLOSE probe (n=" << n << "): refused '"
                            << line.close.strReason << "', not bad-house-close-incomplete: it did not reach the listed-coin set");
        BOOST_CHECK_MESSAGE(Rf6ScriptRefusal(line.plainClose.strReason), "RF-6 CLOSE probe (plain): refused '" << line.plainClose.strReason << "'");
        BOOST_CHECK_MESSAGE(Rf6ScriptRefusal(line.claim.strReason), "RF-6 CLOSE probe (CLAIM, n=" << n << "): refused '" << line.claim.strReason << "'");
        BOOST_CHECK_MESSAGE(Rf6ScriptRefusal(line.plainClaim.strReason), "RF-6 CLOSE probe (CLAIM plain): refused '" << line.plainClaim.strReason << "'");
        vLine.push_back(line);
    }
    BOOST_TEST_MESSAGE("RF-6 CLOSE probe: n | CLOSE min / median | plain (CLOSE shape) min / median | CLOSE over plain (min, median) | CLAIM materialized min / median | plain (CLAIM shape) min / median | record read alone (min, median), us");
    for (const Line& l : vLine)
        BOOST_TEST_MESSAGE(strprintf("RF-6 CLOSE probe: %5u | %6d / %6d | %5d / %5d | %6d, %6d | %6d / %6d | %5d / %5d | %6d, %6d",
                                     (unsigned)l.n, l.close.nMin, l.close.nMedian, l.plainClose.nMin, l.plainClose.nMedian,
                                     l.close.nMin - l.plainClose.nMin, l.close.nMedian - l.plainClose.nMedian,
                                     l.claim.nMin, l.claim.nMedian, l.plainClaim.nMin, l.plainClaim.nMedian,
                                     l.claim.nMin - l.plainClaim.nMin, l.claim.nMedian - l.plainClaim.nMedian));
    // C1 under RF6-1's line: a CLOSE probe 1 ms or more over plain (min) fails with FAMILY_A_COST_ENFORCE=1 on a quiet
    // machine; otherwise it reports, as the family A timings do.
    const bool fEnforce = FaCostEnforced();   // test/fa_stage_util.h
    for (const Line& l : vLine) {
        const int64_t nOver = l.close.nMin - l.plainClose.nMin;
        const std::string strWhat = strprintf("C1: at %u listed outpoints a refused CLOSE probe is %d us over plain (min); "
                                              "the line is 1,000 us", (unsigned)l.n, (int)nOver);
        if (fEnforce) {
            BOOST_CHECK_MESSAGE(nOver < 1000, strWhat);
        } else if (nOver >= 1000) {
            BOOST_TEST_MESSAGE(strWhat + " (report only: FAMILY_A_COST_ENFORCE=1 on a quiet machine makes it fail)");
        }
    }
}

// BL1-5 (FR-1 S1, OpPath): the mempool's two paths share the per-tip snapshot cache, and the block path never uses it.
// The stale sweep re-runs a pooled deposit CLAIM's and a token COLLECT's check with OpPath::SWEEP (validation.cpp's
// EvictStaleHouseNoteOps), so at a failed house that isn't materialized yet the sweep walks the listed escrow once per
// tip, and admission at the same tip reuses it (before, the sweep's deposit and token calls named no path and walked
// every time, uncached). Counted in coin reads: a walk reads every listed coin, a cache hit reads none.
BOOST_AUTO_TEST_CASE(bl1_5_pool_paths_share_the_per_tip_materialize)
{
    LOCK(cs_main);
    const int nSpend = chainActive.Height() + 1;
    const size_t n = 40;
    const CHouse hSeed = SeedFailedHouse(4000, n);
    BOOST_REQUIRE(SideDBTestAccess::WriteHouse(*phousetree, hSeed));
    CHouse hRecord;
    BOOST_REQUIRE(phousetree->GetHouse(hSeed.nHouseID, hRecord));   // a HouseDB record: the cache's key holds its source
    BOOST_REQUIRE_EQUAL(HouseEffectiveStatus(hRecord, nSpend), HOUSE_STATUS_INSOLVENT);
    BOOST_REQUIRE(hRecord.status != HOUSE_STATUS_INSOLVENT);
    size_t nReads = 0;
    const auto fnCount = [&](const COutPoint& out, Coin& coin) { ++nReads; return TipCoin(out, coin); };
    const auto Reads = [&](OpPath path) {
        CHouse h = hRecord;
        nReads = 0;
        BOOST_REQUIRE(MaterializeInsolvency(h, nSpend, fnCount, path));
        BOOST_CHECK_EQUAL(h.status, HOUSE_STATUS_INSOLVENT);
        return nReads;
    };
    const size_t nWalk = Reads(OpPath::SWEEP);   // the first at this tip walks
    BOOST_CHECK_GE(nWalk, n);
    BOOST_CHECK_EQUAL(Reads(OpPath::SWEEP), 0u);   // a second pooled op at the same tip: the cache
    BOOST_CHECK_EQUAL(Reads(OpPath::ATMP), 0u);    // admission at the same tip: the same cache
    BOOST_CHECK_EQUAL(Reads(OpPath::BLOCK), nWalk);   // a block never reads the cache
    BOOST_CHECK_EQUAL(Reads(OpPath::BLOCK), nWalk);
}

BOOST_AUTO_TEST_SUITE_END()
