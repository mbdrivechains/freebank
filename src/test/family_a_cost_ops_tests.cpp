// Copyright (c) 2026 The FreeBank developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// FR-1 RULE-A S11, A1 (gateway docs/freebank/fr1/rulea_ban.md 3.1.7): one cost row per live op, each the op's costliest
// DoS-0 probe (maximum payload and a bad authorizer, or for a NONE op a failing guard), plus Core's inherited paths and
// the early-script rows (RAB-1, RAB-27, FR1-D3-N3).
//
// This is the harness, landed before the arm steps: the row table and its completeness check, the stage counters
// (test/fa_stage_util.h) and the rows that need no arm step. Each live op's row names the step that reorders its arm
// (S3 note, S4 house, S5 bill and deposit, S6 pool, settle and issued tokens); that step adds the op's probe and its
// assertions: refused at or before AUTH for a PAYLOAD op, no SCAN read before WORK, under 1 ms on the quiet box.
// The early-script rows report today's cost; RULE-A S7 adds their assertions (refused "early-input-no-signature" with no
// script run, inputs executed at most one).
//
// Timing is reported unless FAMILY_A_COST_ENFORCE says to enforce it (test/fa_stage_util.h); refusal reasons and
// scores are asserted everywhere.

#include <bill.h>
#include <arith_uint256.h>
#include <coins.h>
#include <consensus/validation.h>
#include <consensus_ops.h>
#include <hash.h>
#include <house.h>
#include <houserate.h>
#include <issued.h>
#include <key.h>
#include <keystore.h>
#include <note.h>
#include <policy/policy.h>
#include <pool.h>   // validation_credit.h names PoolCreate
#include <pubkey.h>
#include <random.h>
#include <readview.h>
#include <script/sign.h>
#include <script/standard.h>
#include <test/fa_stage_util.h>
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

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <functional>
#include <map>
#include <set>
#include <string>
#include <vector>

namespace {

std::vector<unsigned char> FaoV(const CPubKey& p) { return std::vector<unsigned char>(p.begin(), p.end()); }

template <typename T>
std::vector<unsigned char> FaoSer(const T& x)
{
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << x;
    return std::vector<unsigned char>(ss.begin(), ss.end());
}

CScript FaoP2PKH(unsigned char c) { return CScript() << OP_DUP << OP_HASH160 << std::vector<unsigned char>(20, c) << OP_EQUALVERIFY << OP_CHECKSIG; }

std::vector<unsigned char> FaoSign(const CKey& key, const uint256& hash)
{
    std::vector<unsigned char> v;
    BOOST_REQUIRE(key.Sign(hash, v));
    return v;
}

/** The DER signature (no hash type) with S replaced by n - S: high-S, still valid ECDSA, so it fails only the standard
 *  LOW_S flag (family_a_cost_house_tests' Sec1291HighS). */
std::vector<unsigned char> FaoHighS(const std::vector<unsigned char>& vchDer)
{
    const size_t nPosS = 4 + vchDer[3];   // 30 len 02 rlen r | 02 slen s
    BOOST_REQUIRE(vchDer[0] == 0x30 && vchDer[2] == 0x02 && vchDer[nPosS] == 0x02);
    std::vector<unsigned char> s(vchDer.begin() + nPosS + 2, vchDer.begin() + nPosS + 2 + vchDer[nPosS + 1]);
    while (s.size() > 32)
        s.erase(s.begin());
    s.insert(s.begin(), 32 - s.size(), 0);
    uint256 sLE;
    std::reverse_copy(s.begin(), s.end(), sLE.begin());
    const arith_uint256 nOrder = UintToArith256(uint256S("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141"));
    const uint256 hLE = ArithToUint256(nOrder - UintToArith256(sLE));
    std::vector<unsigned char> h(32);
    std::reverse_copy(hLE.begin(), hLE.end(), h.begin());
    while (h.size() > 1 && h[0] == 0 && !(h[1] & 0x80))
        h.erase(h.begin());
    if (h[0] & 0x80)
        h.insert(h.begin(), 0);
    std::vector<unsigned char> out(vchDer.begin(), vchDer.begin() + nPosS);
    out.push_back(0x02);
    out.push_back((unsigned char)h.size());
    out.insert(out.end(), h.begin(), h.end());
    out[1] = (unsigned char)(out.size() - 2);
    return out;
}

/** RAB-1's and RAB-27's hash-loop redeem script: `DUP HASH256 DROP` x67 (201 ops, 0 sigops), spent with one 520-byte
 *  element. Standard (P2SH, no sigops), and it leaves the element: one true item, so CLEANSTACK holds. */
CScript FaoHashLoopRedeem()
{
    CScript redeem;
    for (int i = 0; i < 67; i++)
        redeem << OP_DUP << OP_HASH256 << OP_DROP;
    return redeem;
}

/** A1's rows: every live op, and the arm step that adds its probe. A live op with no row here fails
 *  a1_rows_cover_every_live_op, so a new op gets a cost row before it lands. */
struct FaoRow {
    const char* pszFamily;
    const char* pszOp;
    const char* pszStep;
};
const FaoRow FAO_ROWS[] = {
    {"bill", "ISSUE", "S5"},
    {"bill", "ENDORSE", "S5"},
    {"bill", "RETIRE", "S5"},
    {"bill", "CLAIM", "S5"},
    {"bill", "DISCOUNT", "S5"},
    {"bill", "RECOURSE", "S5"},
    {"bill", "HRETIRE", "S5"},
    {"bill", "HCLAIM", "S5"},
    {"bill", "HRETIRE_NOTES", "S5"},
    {"bill", "HRETIRE_ESCROW", "S5"},
    {"bill", "HCLAIM_ESCROW", "S5"},
    {"bill", "TITLE_RELEASE", "S5"},
    {"house", "REGISTER", "S4"},
    {"house", "TOPUP", "S4"},
    {"house", "ADMIT", "S4"},
    {"house", "EXIT", "S4"},
    {"house", "WINDDOWN", "S4"},
    {"house", "RECLAIM", "S4"},
    {"house", "ATTEST", "S4"},
    {"house", "DEFER", "S4"},
    {"house", "RELEASE", "S4"},
    {"house", "REGISTER_MO", "S4"},
    {"house", "MEMBER_ADD", "S4"},
    {"house", "MEMBER_REMOVE", "S4"},
    {"house", "MEMBER_PURGE", "S4"},
    {"house", "CLOSE", "S4"},
    {"house", "RATE", "S4"},
    {"house", "CHARTER", "S4"},
    {"house", "ESCROW_MERGE", "S4"},
    {"house", "VAULT", "S4"},
    {"note", "MINT", "S3"},
    {"note", "TRANSFER", "S3"},
    {"note", "REDEEM", "S3"},
    {"note", "LOCK", "S3"},
    {"note", "UNLOCK", "S3"},
    {"note", "CLAIM", "S3"},
    {"note", "DEMAND", "S3"},
    {"note", "PROTEST", "S3"},
    {"note", "TOKEN_KEYSET", "S3"},
    {"note", "TOKEN_POST", "S3"},
    {"note", "TOKEN_CLAIM", "S3"},
    {"note", "TOKEN_COLLECT", "S3"},
    {"note", "SWAP", "S3"},
    {"note", "SWAP_DONE", "S3"},
    {"note", "SWAP_PAY", "S3"},
    {"note", "SWAP_PROTEST", "S3"},
    {"note", "SWAP_EXPIRE", "S3"},
    {"note", "SWAP_CLAIM", "S3"},
    {"note", "CLAIM_REGISTER", "S3"},
    {"note", "CLAIM_COLLECT", "S3"},
    {"deposit", "ORIGINATE", "S5"},
    {"deposit", "TRANSFER", "S5"},
    {"deposit", "WITHDRAW", "S5"},
    {"deposit", "CLAIM", "S5"},
    {"deposit", "DEMAND", "S5"},
    {"deposit", "PROTEST", "S5"},
    {"deposit", "DISCHARGE", "S5"},
    {"deposit", "CLAIM_REGISTER", "S5"},
    {"pool", "CREATE", "S6"},
    {"pool", "ADD_LIQ", "S6"},
    {"pool", "REMOVE_LIQ", "S6"},
    {"pool", "SWAP", "S6"},
    {"pool", "RETIRE", "S6"},
    {"settle", "EXCHANGE", "S6"},
    {"settle", "NET", "S6"},
    {"token", "CREATE", "S6"},
    {"token", "MINT", "S6"},
    {"token", "BURN", "S6"},
    {"token", "TRANSFER", "S6"},
    {"token", "FREEZE", "S6"},
    {"token", "UNFREEZE", "S6"},
    {"token", "POOL_CREATE", "S6"},
    {"token", "POOL_ADD", "S6"},
    {"token", "POOL_REMOVE", "S6"},
    {"token", "POOL_SWAP", "S6"},
    {"token", "CREATE_V2", "S6"},
    {"token", "BURN_V2", "S6"},
    {"token", "ROTATE_ISSUER", "S6"},
    {"token", "ROTATE_FREEZE", "S6"},
};

struct FaoResult {
    std::string strName;
    int64_t nMin = 0;
    int64_t nMedian = 0;
    size_t nBytes = 0;
    std::string strReason;
    int nDoS = 0;
    bool fCorruption = false;
    FaStages stages;
};

struct FaOpsSetup : public TestChain100Setup {
    sidechain_test::SideDBScope sideDBs;   // ATMP's contextual checks read the side DBs (TestingSetup makes none)
    int nNext = 0;
    CKey keyFund;
    CBasicKeyStore keystore;
    CScript scriptFund;
    std::map<COutPoint, CTxOut> mapOwned;

    FaOpsSetup()
    {
        keyFund.MakeNewKey(true);
        keystore.AddKey(keyFund);
        scriptFund = GetScriptForDestination(keyFund.GetPubKey().GetID());
    }
    COutPoint NewOut() { return COutPoint(uint256S(strprintf("%x", 0xfa0a0000 + ++nNext)), 0); }
    /** A confirmed coin with script spk at the tip. */
    COutPoint NewCoin(const CScript& spk, CAmount nValue = COIN)
    {
        const COutPoint o = NewOut();
        pcoinsTip->AddCoin(o, Coin(CTxOut(nValue, spk), 1, false, false, false, uint256()), false);
        return o;
    }
    /** A confirmed P2PKH coin of the test's own key: Time() signs its input last, with SIGHASH_ALL. */
    COutPoint Fund(CAmount nValue = COIN)
    {
        const COutPoint o = NewCoin(scriptFund, nValue);
        mapOwned[o] = CTxOut(nValue, scriptFund);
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
    /** ATMP on nRuns fresh probes (each built by fnBuild, then its owned inputs signed unless fSign is false); each must
     *  be refused. The stage counts are the last run's. */
    FaoResult Time(const std::string& strName, const std::function<CMutableTransaction(int)>& fnBuild, int nRuns,
                   bool fSign = true)
    {
        FaoResult r;
        r.strName = strName;
        std::vector<int64_t> v;
        for (int i = 0; i < nRuns; i++) {
            CMutableTransaction mtx = fnBuild(i);
            if (fSign)
                SignOwned(mtx);
            const CTransactionRef ptx = MakeTransactionRef(std::move(mtx));
            r.nBytes = ::GetSerializeSize(*ptx, SER_NETWORK, PROTOCOL_VERSION);
            CValidationState state;
            FaStages::Mark();
            const int64_t t0 = GetTimeMicros();
            const bool fOk = AcceptToMemoryPool(mempool, state, ptx, nullptr, nullptr, false, 0);
            v.push_back(GetTimeMicros() - t0);
            r.stages = FaStages::Read();
            BOOST_REQUIRE_MESSAGE(!fOk, "A1: a probe was accepted (" + strName + ")");
            r.strReason = state.GetRejectReason();
            r.nDoS = 0;
            state.IsInvalid(r.nDoS);
            r.fCorruption = state.CorruptionPossible();
        }
        std::sort(v.begin(), v.end());
        r.nMin = v.front();
        r.nMedian = v[v.size() / 2];
        BOOST_TEST_MESSAGE(strprintf("A1: %-66s %8d us min, %8d us median, %6u bytes; refused %s (DoS %d%s); %s", strName,
                                     r.nMin, r.nMedian, (unsigned)r.nBytes, r.strReason, r.nDoS,
                                     r.fCorruption ? ", corruption possible" : "", r.stages.ToString()));
        return r;
    }
};

bool StartsWith(const std::string& s, const std::string& strPrefix) { return s.compare(0, strPrefix.size(), strPrefix) == 0; }

} // namespace

BOOST_FIXTURE_TEST_SUITE(family_a_cost_ops_tests, FaOpsSetup)

// A1's completeness check: one row per live op, no row for an op that isn't live, no row twice.
BOOST_AUTO_TEST_CASE(a1_rows_cover_every_live_op)
{
    std::set<std::pair<std::string, std::string>> setRows, setLive;
    for (const FaoRow& row : FAO_ROWS) {
        BOOST_CHECK_MESSAGE(setRows.emplace(row.pszFamily, row.pszOp).second,
                            strprintf("A1: %s %s has two rows", row.pszFamily, row.pszOp));
        const std::string strStep = row.pszStep;
        BOOST_CHECK_MESSAGE(strStep == "S3" || strStep == "S4" || strStep == "S5" || strStep == "S6",
                            strprintf("A1: %s %s names no arm step", row.pszFamily, row.pszOp));
    }
    for (const OpFamilyRule& f : GetOpFamilies())
        for (unsigned i = 0; i < f.nRows; i++)
            if (f.pRows[i].status == OpStatus::LIVE) {
                setLive.emplace(f.pszName, f.pRows[i].pszName);
                BOOST_CHECK_MESSAGE(setRows.count({f.pszName, f.pRows[i].pszName}),
                                    strprintf("A1: the live op %s %s has no cost row: add its costliest DoS-0 probe (rulea_ban.md "
                                              "3.1.7)", f.pszName, f.pRows[i].pszName));
            }
    for (const auto& row : setRows)
        BOOST_CHECK_MESSAGE(setLive.count(row), strprintf("A1: a row for %s %s, which is not a live op", row.first, row.second));
    BOOST_CHECK_EQUAL(setRows.size(), setLive.size());
}

// The stage marker itself: with no checker staged, a probe reads as unstaged, and a scope run in between reads as
// staged with its own counts (what the arm steps' assertions rely on).
BOOST_AUTO_TEST_CASE(a1_stage_marker)
{
    FaStages::Mark();
    BOOST_CHECK(!FaStages::Read().fStaged);
    FaStages::Mark();
    {
        OpStages stages(GetOpRule(TRANSACTION_HOUSE_VERSION, HOUSE_OP_CLOSE), OpPath::ATMP);
        stages.Enter(OpStage::GUARD);
        OpRead(OpReadKind::INDEX, "a1_stage_marker");
    }
    const FaStages r = FaStages::Read();
    BOOST_CHECK(r.fStaged);
    BOOST_CHECK(r.counts.refusedAt == OpStage::GUARD);
    BOOST_CHECK_EQUAL(r.N(OpStage::GUARD, OpReadKind::INDEX), 1u);
    BOOST_CHECK_EQUAL(r.Before(OpStage::GUARD, OpReadKind::INDEX), 0u);
}

// The stage gate's own coin reads at a CLOSE's scale (RA-S1-2): a scope over a 4,000-input tx classes each of its
// inputs' coin reads INPUT and a coin it doesn't spend INDEX (one whose txid shares an input's first 8 bytes included).
// The scope sorts its inputs once, so the 4,000 reads and the scope's set-up stay under 1 ms on the quiet box (a walk
// of vin per read was ~16M comparisons a block).
BOOST_AUTO_TEST_CASE(a1_stage_gate_coin_reads_many_inputs)
{
    static const uint32_t N_IN = 4000;
    CMutableTransaction mtx;
    mtx.nVersion = 2;   // no family: a NONE row, no latch
    for (uint32_t i = 0; i < N_IN; i++)   // hashes in no order, and some shared (several outputs of one tx)
        mtx.vin.emplace_back(ArithToUint256(arith_uint256(2654435761ULL * (i / 3 + 1))), i % 3);
    uint256 twin = mtx.vin[0].prevout.hash;   // the lookup compares a txid's first 8 bytes first: a txid sharing them
    *(twin.end() - 1) ^= 1;
    mtx.vin.back().prevout = COutPoint(twin, 0);
    const CTransaction tx(mtx);
    std::vector<int64_t> v;
    for (int run = 0; run < 5; run++) {
        const int64_t t0 = GetTimeMicros();
        {
            OpStages stages(tx, OpPath::BLOCK);
            stages.Enter(OpStage::WORK);
            for (uint32_t i = N_IN; i-- > 0;)
                OpReadCoin(tx.vin[i].prevout, "a1_stage_gate_coin_reads_many_inputs");
            OpReadCoin(COutPoint(tx.vin[0].prevout.hash, 3), "a1_stage_gate_coin_reads_many_inputs");   // not spent
            OpReadCoin(COutPoint(uint256S("beef"), 0), "a1_stage_gate_coin_reads_many_inputs");
            OpReadCoin(COutPoint(twin, 1), "a1_stage_gate_coin_reads_many_inputs");   // not spent
        }
        v.push_back(GetTimeMicros() - t0);
        const OpStageCounts& c = OpStageLast();
        BOOST_CHECK_EQUAL(c.n[(int)OpStage::WORK][(int)OpReadKind::INPUT], N_IN);
        BOOST_CHECK_EQUAL(c.n[(int)OpStage::WORK][(int)OpReadKind::INDEX], 3u);
    }
    std::sort(v.begin(), v.end());
    BOOST_TEST_MESSAGE(strprintf("A1: %-66s %8d us min, %8d us median", "the stage gate: a 4,000-input scope's coin reads",
                                 v.front(), v[v.size() / 2]));
    if (FaCostEnforced())
        BOOST_CHECK_MESSAGE(v.front() < 1000, strprintf("A1: a 4,000-input scope's coin reads took %d us", v.front()));
}

// ---------------------------------------------------------------------------
// Core's inherited paths (3.1.7: rows of their own). Plain v2 txs, so FreeBank's early checks don't apply; their cost
// is Bitcoin's own, reported as the named cost with no 1 ms assertion (Q7: a finding for security only if over it).
// ---------------------------------------------------------------------------

// Many valid inputs, the last failing a standard-only flag (high-S, LOW_S): every input's script runs, then the last
// one again at the mandatory flags; refused non-mandatory at DoS 0.
BOOST_AUTO_TEST_CASE(a1_core_many_inputs_last_nonmandatory)
{
    LOCK(cs_main);
    static const int N_IN = 100;
    std::vector<COutPoint> vIn;
    for (int i = 0; i < N_IN; i++)
        vIn.push_back(Fund());
    const FaoResult r = Time(strprintf("Core: %d signed P2PKH inputs, the last high-S", N_IN), [&](int i) {
        CMutableTransaction mtx;
        mtx.nVersion = 2;
        mtx.nLockTime = (uint32_t)i;
        for (const COutPoint& o : vIn)
            mtx.vin.emplace_back(o);
        mtx.vout.emplace_back((CAmount)N_IN * COIN - COIN, FaoP2PKH(0xc1));
        SignOwned(mtx);
        // Re-sign the last input high-S: same hash, S -> n - S (valid ECDSA, fails only LOW_S)
        CTxIn& in = mtx.vin.back();
        std::vector<std::vector<unsigned char>> vPush;
        CScript::const_iterator pc = in.scriptSig.begin();
        opcodetype op;
        std::vector<unsigned char> vch;
        while (in.scriptSig.GetOp(pc, op, vch))
            vPush.push_back(vch);
        BOOST_REQUIRE_EQUAL(vPush.size(), 2u);
        const unsigned char nHashType = vPush[0].back();
        vPush[0].pop_back();
        std::vector<unsigned char> vchHigh = FaoHighS(vPush[0]);
        vchHigh.push_back(nHashType);
        in.scriptSig = CScript() << vchHigh << vPush[1];
        return mtx;
    }, 3, false);
    BOOST_CHECK_MESSAGE(StartsWith(r.strReason, "non-mandatory-script-verify-flag"), r.strReason);
    BOOST_CHECK_EQUAL(r.nDoS, 0);
}

// A witness-stripped tx: valid signed inputs and a last P2WPKH input whose witness was dropped. CheckInputs fails at
// it, then the stripped-witness check re-runs the inputs without the witness flags; refused at DoS 0, corruption
// possible (a peer relaying it may not have stripped it).
BOOST_AUTO_TEST_CASE(a1_core_witness_stripped)
{
    LOCK(cs_main);
    static const int N_IN = 100;
    std::vector<COutPoint> vIn;
    for (int i = 0; i < N_IN; i++)
        vIn.push_back(Fund());
    CKey keyW;
    keyW.MakeNewKey(true);
    const CScript spkW = GetScriptForDestination(WitnessV0KeyHash(keyW.GetPubKey().GetID()));
    const FaoResult r = Time(strprintf("Core: %d signed P2PKH inputs, then a stripped P2WPKH", N_IN), [&](int i) {
        CMutableTransaction mtx;
        mtx.nVersion = 2;
        mtx.nLockTime = (uint32_t)i;
        for (const COutPoint& o : vIn)
            mtx.vin.emplace_back(o);
        mtx.vin.emplace_back(NewCoin(spkW));   // its witness would sign; it carries none
        mtx.vout.emplace_back((CAmount)N_IN * COIN, FaoP2PKH(0xc2));
        return mtx;
    }, 3);
    BOOST_CHECK_EQUAL(r.nDoS, 0);
    BOOST_CHECK_MESSAGE(r.fCorruption, "A1: the witness-stripped tx was refused without corruption possible (" + r.strReason + ")");
}

// ---------------------------------------------------------------------------
// The early-script rows. Today ATMP verifies the first input whose coin carries a signature (P2SH counts), and every
// input of a house REGISTER, before the checker; RULE-A S7 replaces that with one candidate by accurate sigop count
// and a counted successful CheckSig (RAB-1, RAB-27). These rows report today's cost; S7 adds their assertions.
// ---------------------------------------------------------------------------

// RAB-1: a SCRIPT op (a bill ISSUE, refused by its checker before any signature: its reference house doesn't exist
// here) spending 60 standard P2SH hash-loop coins: 67 HASH256 of 520 B per input executed, no signature check
// anywhere. Today the first input's script runs before the checker. After S7: refused "early-input-no-signature" at 0
// with no script run.
BOOST_AUTO_TEST_CASE(a1_rab1_script_op_on_hash_loop_inputs)
{
    LOCK(cs_main);
    static const int N_IN = 60;
    const CScript redeem = FaoHashLoopRedeem();
    const CScript spk = GetScriptForDestination(CScriptID(redeem));
    std::vector<COutPoint> vIn;
    for (int i = 0; i < N_IN; i++)
        vIn.push_back(NewCoin(spk));
    CKey keyDrawer, keyAcceptor, keyHolder;
    keyDrawer.MakeNewKey(true);
    keyAcceptor.MakeNewKey(true);
    keyHolder.MakeNewKey(true);
    const FaoResult r = Time(strprintf("RAB-1: bill ISSUE on %d P2SH hash-loop inputs", N_IN), [&](int i) {
        BillIssue issue;
        const std::string strBody = strprintf("a1-rab1-body-%d-%d", i, nNext++);
        issue.vchEncryptedBody.assign(strBody.begin(), strBody.end());
        issue.amount = 10 * COIN;
        issue.nMaturityHeight = 500;
        issue.nGraceBlocks = DEFAULT_BILL_GRACE_BLOCKS;
        issue.vchDrawerPubKey = FaoV(keyDrawer.GetPubKey());
        issue.vchAcceptorPubKey = FaoV(keyAcceptor.GetPubKey());
        issue.vchHolderPubKey = FaoV(keyHolder.GetPubKey());
        issue.nRefHouseID = 1;
        const uint256 billID = BillIDFromBody(issue.vchEncryptedBody);
        const CAmount nEscrow = 75 * COIN / 10;
        const uint256 sighash = BillIssueSigHash(billID, issue.amount, nEscrow, issue.nMaturityHeight, issue.nGraceBlocks,
                                                 issue.vchDrawerPubKey, issue.vchAcceptorPubKey, issue.vchHolderPubKey,
                                                 issue.nRefHouseID, uint256());
        issue.vchDrawerSig = FaoSign(keyDrawer, sighash);
        issue.vchAcceptorSig = FaoSign(keyAcceptor, GetRandHash());
        CMutableTransaction mtx;
        mtx.nVersion = TRANSACTION_BILL_VERSION;
        mtx.nBillOp = BILL_OP_ISSUE;
        mtx.vchBillPayload = FaoSer(issue);
        for (const COutPoint& o : vIn)
            mtx.vin.emplace_back(o, CScript() << std::vector<unsigned char>(520, 0xa1)
                                              << std::vector<unsigned char>(redeem.begin(), redeem.end()));
        mtx.vout.emplace_back(BILL_TITLE_VALUE, GetScriptForDestination(keyHolder.GetPubKey().GetID()));
        mtx.vout.emplace_back(nEscrow, BillEscrowScript(billID));
        mtx.vout.emplace_back((CAmount)N_IN * COIN - nEscrow - BILL_TITLE_VALUE - COIN, FaoP2PKH(0xa1));
        return mtx;
    }, 5);
    BOOST_CHECK(!r.strReason.empty());
}

// RAB-27: a 2-partner REGISTER naming a class ID that is taken, spending ~125 standard P2SH hash-loop coins and one
// P2PKH coin. Today every input's script runs before the checker refuses the class ID. After S7: refused
// (bad-house-classid-taken) at 0 with 0 scripts run, under 1 ms; the late-exit rows (a 25-tx chain, an RBF at a lower
// fee) and the 64-partner row come with S7.
BOOST_AUTO_TEST_CASE(a1_rab27_register_taken_class_on_hash_loop_inputs)
{
    LOCK(cs_main);
    const CScript redeem = FaoHashLoopRedeem();
    const CScript spk = GetScriptForDestination(CScriptID(redeem));
    const std::string strTaken = "a1rab27taken";
    {
        CHouse h;
        h.nHouseID = 27;
        h.houseID = Hash(strTaken.begin(), strTaken.end());
        h.nTier = HOUSE_TIER_MULTI_PARTNER;
        h.nThresholdM = 1;
        h.strClassID = strTaken;
        h.nDenomMgGold = 1000;
        h.status = HOUSE_STATUS_OPEN;
        h.nRegisteredHeight = 1;
        HousePartner partner;
        partner.vchPubKey = FaoV(keyFund.GetPubKey());
        partner.amountPledge = COIN;
        h.vPartner.Add(partner);
        BOOST_REQUIRE(SideDBTestAccess::WriteHouse(*phousetree, h));
    }
    std::vector<CKey> vKey(2);
    for (CKey& k : vKey)
        k.MakeNewKey(true);
    // As many hash-loop coins as keep the tx under the standard weight
    std::vector<COutPoint> vIn;
    for (int i = 0; i < 125; i++)
        vIn.push_back(NewCoin(spk));
    const COutPoint oFund = Fund();
    auto fnBuild = [&](int i, size_t nIn) {
        HouseRegister reg;
        reg.nTier = HOUSE_TIER_MULTI_PARTNER;
        reg.nThresholdM = 2;
        reg.strClassID = strTaken;
        reg.nDenomMgGold = 1000;
        reg.vchRedemptionDestPK = FaoV(vKey[0].GetPubKey());
        for (const CKey& k : vKey) {
            reg.vPartnerPubKey.push_back(FaoV(k.GetPubKey()));
            reg.vPledgeAmount.push_back(HOUSE_MIN_PLEDGE);
        }
        const uint256 declDigest = HouseDeclarationDigest(reg, 0);
        for (size_t n = 0; n < vKey.size(); n++)
            reg.vPartnerSig.push_back(FaoSign(vKey[n], HouseRegisterSigHash(declDigest, (uint32_t)n, HOUSE_MIN_PLEDGE)));
        CMutableTransaction mtx;
        mtx.nVersion = TRANSACTION_HOUSE_VERSION;
        mtx.nHouseOp = HOUSE_OP_REGISTER;
        mtx.nLockTime = (uint32_t)i;
        mtx.vin.emplace_back(oFund);
        for (size_t n = 0; n < nIn; n++)
            mtx.vin.emplace_back(vIn[n], CScript() << std::vector<unsigned char>(520, 0x27)
                                                   << std::vector<unsigned char>(redeem.begin(), redeem.end()));
        const CScript escrow = HouseEscrowScript(HouseIDFromDeclaration(reg, 0));
        for (size_t n = 0; n < vKey.size(); n++)
            mtx.vout.emplace_back(HOUSE_MIN_PLEDGE, escrow);
        mtx.vout.emplace_back((CAmount)nIn * COIN - (CAmount)vKey.size() * HOUSE_MIN_PLEDGE, FaoP2PKH(0x27));
        mtx.vchHousePayload = FaoSer(reg);
        return mtx;
    };
    size_t nIn = vIn.size();
    while (nIn > 1 && GetTransactionWeight(CTransaction(fnBuild(0, nIn))) > MAX_STANDARD_TX_WEIGHT - 4000)
        nIn--;
    const FaoResult r = Time(strprintf("RAB-27: REGISTER, taken class ID, %u P2SH hash-loop inputs + 1 P2PKH", (unsigned)nIn),
                             [&](int i) { return fnBuild(i, nIn); }, 5);
    BOOST_CHECK_EQUAL(r.strReason, "bad-house-classid-taken");
    BOOST_CHECK_EQUAL(r.nDoS, 0);
}

// ---------------------------------------------------------------------------
// The note family's rows (RULE-A S3). Each probe runs the op's checker as ATMP calls it (CheckNoteOperation or
// CheckTokenOperation on OpPath::ATMP), timed alone: the part a plain tx of its size doesn't run. A PAYLOAD op's probe
// is its largest payload with a bad authorizer (the first approver for an M-of-N house: without the keys a sender can't
// make one valid), refused at or before AUTH; a NONE or BEARER op's is a failing guard, refused in GUARD (its verifies
// and curve work are all in WORK). No SCAN read before WORK in any; under 1 ms on the quiet box. The discharge's NONE form
// with valid guards and a bad last pre-auth is today's named cost (S1X-57, NT1-1): reported, no 1 ms line. The ATMP
// rows of TOKEN_CLAIM's record loop, TOKEN_POST and the pooled MINT and TRANSFER parents are family_a_cost_tests'.
// ---------------------------------------------------------------------------
namespace {
const int FAO_H = 20000;
const uint32_t FAO_HOUSE = 7;

struct FaoNote {
    CHouse house;
    uint64_t nUnitsIn = 0;
    std::function<bool(const COutPoint&, Coin&)> fnCoin = [](const COutPoint&, Coin&) { return false; };
    TokenView view;
    FaoNote()
    {
        view.fnGetKeyset = [](uint32_t, uint64_t, CTokenKeyset&) { return false; };
        view.fnGetIssued = [](uint32_t, const std::vector<unsigned char>&, CTokenMark&) { return false; };
        view.fnGetSpent = [](uint32_t, const uint256&, CTokenMark&) { return false; };
        view.fnGetClaim = [](uint32_t, const uint256&, CTokenClaim&) { return false; };
    }
};

/** An Open house of three partners (M = 1), well reserved, with notes and tokens outstanding. */
CHouse FaoNoteHouse(const std::vector<CKey>& vPartner)
{
    CHouse h;
    h.nHouseID = FAO_HOUSE;
    h.houseID = uint256S("fa07");
    h.nTier = HOUSE_TIER_MULTI_PARTNER;
    h.nThresholdM = 1;
    h.strClassID = "fao";
    h.nDenomMgGold = 1000;
    h.status = HOUSE_STATUS_OPEN;
    h.nRegisteredHeight = 1000;
    h.nLastAttestHeight = FAO_H - 1;
    h.amountLastAttestReserves = 100 * COIN;
    h.nMintedUnits = 100000000;
    h.nTokenUnits = 10000000;
    for (const CKey& k : vPartner) {
        HousePartner p;
        p.vchPubKey = FaoV(k.GetPubKey());
        p.amountPledge = COIN;
        p.status = HOUSE_PARTNER_ACTIVE;
        h.vPartner.Add(p);
    }
    return h;
}

bool FaoIsTokenOp(uint8_t nOp)
{
    return nOp == NOTE_OP_TOKEN_KEYSET || nOp == NOTE_OP_TOKEN_POST || nOp == NOTE_OP_TOKEN_CLAIM || nOp == NOTE_OP_TOKEN_COLLECT;
}

FaoResult FaoTimeNote(const std::string& strName, const FaoNote& n, const std::function<CMutableTransaction(int)>& fnBuild,
                      int nRuns)
{
    FaoResult r;
    r.strName = strName;
    std::vector<int64_t> v;
    auto fnGetHouse = [&n](uint32_t id, CHouse& out) { if (id != n.house.nHouseID) return false; out = n.house; return true; };
    auto fnNoBlock = [](uint32_t, uint256&) { return false; };
    for (int i = 0; i < nRuns; i++) {
        const CTransaction tx(fnBuild(i));
        r.nBytes = ::GetSerializeSize(tx, SER_NETWORK, PROTOCOL_VERSION);
        CValidationState state;
        CHouse houseOut;
        bool fChanged = false;
        FaStages::Mark();
        const int64_t t0 = GetTimeMicros();
        bool fOk;
        if (FaoIsTokenOp(tx.nNoteOp)) {
            TokenEffects eff;
            fOk = CheckTokenOperation(tx, state, FAO_H, fnGetHouse, n.fnCoin, n.view, eff, houseOut, fChanged, OpPath::ATMP);
        } else {
            fOk = CheckNoteOperation(tx, state, FAO_H, n.nUnitsIn, fnGetHouse, n.fnCoin, n.fnCoin, fnNoBlock, houseOut, fChanged,
                                     OpPath::ATMP);
        }
        v.push_back(GetTimeMicros() - t0);
        r.stages = FaStages::Read();
        BOOST_REQUIRE_MESSAGE(!fOk, "A1: a probe was accepted (" + strName + ")");
        r.strReason = state.GetRejectReason();
        r.nDoS = 0;
        state.IsInvalid(r.nDoS);
    }
    std::sort(v.begin(), v.end());
    r.nMin = v.front();
    r.nMedian = v[v.size() / 2];
    BOOST_TEST_MESSAGE(strprintf("A1: %-66s %8d us min, %8d us median, %6u bytes; refused %s (DoS %d); %s", strName, r.nMin,
                                 r.nMedian, (unsigned)r.nBytes, r.strReason, r.nDoS, r.stages.ToString()));
    return r;
}

/** How a note row's probe is refused: as its row's authorizer says (ROW: a PAYLOAD op at or before AUTH, a NONE or
 *  BEARER op in GUARD), in GUARD (a PAYLOAD row's NONE form, SetForm), or anywhere (NAMED: today's cost, reported with no
 *  1 ms line). */
enum class FaoExpect { ROW, GUARD, NAMED };

/** A1's assertions for a note row (3.1.7). fTimed false: a probe only the house's own key can make (its own cost, not
 *  an outsider's), reported with no 1 ms line. */
void FaoExpectNoteRow(const FaoResult& r, uint8_t nOp, const std::string& strReason, FaoExpect expect = FaoExpect::ROW,
                      bool fTimed = true)
{
    BOOST_CHECK_MESSAGE(r.strReason == strReason, "A1: " + r.strName + " refused " + r.strReason + ", want " + strReason);
    BOOST_REQUIRE_MESSAGE(r.stages.fStaged, "A1: " + r.strName + ": the checker declared no stage scope");
    const bool fPayload = GetOpRule(TRANSACTION_NOTE_VERSION, nOp).auth == OpAuth::PAYLOAD;
    if (expect == FaoExpect::ROW && fPayload)
        BOOST_CHECK_MESSAGE(r.stages.counts.refusedAt <= OpStage::AUTH,
                            "A1: " + r.strName + ": a PAYLOAD op's bad authorizer must be refused at or before AUTH (" +
                            r.stages.ToString() + ")");
    else if (expect != FaoExpect::NAMED)
        BOOST_CHECK_MESSAGE(r.stages.counts.refusedAt == OpStage::GUARD,
                            "A1: " + r.strName + ": a failing guard must be refused in GUARD (" + r.stages.ToString() + ")");
    BOOST_CHECK_MESSAGE(r.stages.Before(OpStage::WORK, OpReadKind::SCAN) == 0,
                        "A1: " + r.strName + ": a SCAN read before WORK (" + r.stages.ToString() + ")");
    if (expect != FaoExpect::NAMED && fTimed && FaCostEnforced())
        BOOST_CHECK_MESSAGE(r.nMin < 1000, strprintf("A1: %s took %d us before it was refused", r.strName, r.nMin));
}

CMutableTransaction FaoNoteTx(uint8_t nOp, int i)
{
    CMutableTransaction mtx;
    mtx.nVersion = TRANSACTION_NOTE_VERSION;
    mtx.nNoteOp = nOp;
    mtx.nLockTime = (uint32_t)i;
    mtx.vin.push_back(CTxIn(COutPoint(uint256S("fa0e"), (uint32_t)i)));
    return mtx;
}
const std::vector<unsigned char> FAO_JUNK_SIG(72, 0x30);
std::vector<unsigned char> FaoP2PKHBytes(unsigned char c)
{
    const CScript s = FaoP2PKH(c);
    return std::vector<unsigned char>(s.begin(), s.end());
}
} // namespace

BOOST_AUTO_TEST_CASE(a1_note_rows)
{
    std::vector<CKey> vPartner(3);
    for (CKey& k : vPartner)
        k.MakeNewKey(true);
    CKey keyHolder, keyRate;
    keyHolder.MakeNewKey(true);
    keyRate.MakeNewKey(true);
    const std::vector<unsigned char> vchHolder = FaoV(keyHolder.GetPubKey()), vchRate = FaoV(keyRate.GetPubKey());
    FaoNote n;
    n.house = FaoNoteHouse(vPartner);
    // The units the checkers read: the chain clock (the swap ops) and the house's rate key (a discharge's authorizer).
    CUnitsView units(nullptr);
    CChainClock clock;
    clock.nHeight = (uint32_t)FAO_H - 1;
    clock.nMonoTime = clock.nActiveTime = 2000 * 86400;
    units.Put(ChainClockKey(), clock);
    units.Put(RateKeyKey(FAO_HOUSE), vchRate);
    LOCK(cs_main);   // ReadViewScope asserts it on a DEBUG_LOCKORDER build
    ReadViewScope scope(&units);
    const uint64_t U = 1000;
    const int RUNS = 5;

    // MINT: 100 outputs and 64 reserve proofs, the first approver's signature bad.
    FaoExpectNoteRow(FaoTimeNote("note MINT, 100 outputs, 64 proofs, first approver bad", n, [&](int i) {
        CMutableTransaction mtx = FaoNoteTx(NOTE_OP_MINT, i);
        NoteMint m;
        m.nHouseID = FAO_HOUSE;
        m.nAsOfHeight = FAO_H - 1;
        for (size_t k = 0; k < MAX_NOTE_OUTPUTS; k++) {
            m.vUnits.push_back(U);
            mtx.vout.emplace_back(NOTE_DUST_VALUE, NoteScriptForPubKey(vchHolder));
        }
        for (size_t k = 0; k < MAX_ATTEST_PROOFS; k++) {
            AttestProof pr;
            pr.outpoint = COutPoint(uint256S("fa1a"), (uint32_t)k);
            pr.vchPubKey = vchHolder;
            pr.vchSig = FAO_JUNK_SIG;
            m.vReserveProofs.push_back(pr);
        }
        m.vApproverIndex = {0};
        m.vApproverSig = {FAO_JUNK_SIG};
        mtx.vchNotePayload = FaoSer(m);
        return mtx;
    }, RUNS), NOTE_OP_MINT, "bad-note-mint-approver");

    // TRANSFER: 100 outputs, the sender's signature bad.
    FaoExpectNoteRow(FaoTimeNote("note TRANSFER, 100 outputs, sender signature bad", n, [&](int i) {
        CMutableTransaction mtx = FaoNoteTx(NOTE_OP_TRANSFER, i);
        NoteTransfer t;
        t.nHouseID = FAO_HOUSE;
        t.vchSenderPubKey = vchHolder;
        t.vchSenderSig = FAO_JUNK_SIG;
        for (size_t k = 0; k < MAX_NOTE_OUTPUTS; k++) {
            t.vUnits.push_back(U);
            mtx.vout.emplace_back(NOTE_DUST_VALUE, NoteScriptForPubKey(vchHolder));
        }
        mtx.vchNotePayload = FaoSer(t);
        return mtx;
    }, RUNS), NOTE_OP_TRANSFER, "bad-note-transfer-sig");

    // REDEEM, plain: 100 payout outputs, the holder's signature bad.
    FaoExpectNoteRow(FaoTimeNote("note REDEEM (plain), 100 outputs, holder signature bad", n, [&](int i) {
        CMutableTransaction mtx = FaoNoteTx(NOTE_OP_REDEEM, i);
        NoteRedeem r;
        r.nHouseID = FAO_HOUSE;
        r.vchHolderPubKey = vchHolder;
        r.vchHolderSig = FAO_JUNK_SIG;
        for (size_t k = 0; k < MAX_NOTE_OUTPUTS; k++)
            mtx.vout.emplace_back(1000, NoteScriptForPubKey(vchHolder));
        mtx.vchNotePayload = FaoSer(r);
        return mtx;
    }, RUNS), NOTE_OP_REDEEM, "bad-note-redeem-sig");

    // The discharges: 400 entries (MAX_NOTE_DISCHARGE_ENTRIES), each its own holder, custody coin and payout script.
    const size_t N = MAX_NOTE_DISCHARGE_ENTRIES;
    struct Entry { CKey key; std::vector<unsigned char> vchKey; uint256 id; COutPoint coin; };
    std::vector<Entry> vEntry(N);
    std::map<COutPoint, Coin> mapCoin;
    const uint32_t nDemandH = 10000;
    for (size_t k = 0; k < N; k++) {
        Entry& e = vEntry[k];
        e.key.MakeNewKey(true);
        e.vchKey = FaoV(e.key.GetPubKey());
        e.id = ArithToUint256(arith_uint256(0xfad0000 + k));
        e.coin = COutPoint(ArithToUint256(arith_uint256(0xfac0000 + k)), 0);
        Coin c(CTxOut(NOTE_DUST_VALUE, NoteDemandCustodyScript(e.vchKey, e.id)), 100, false, false, false, uint256());
        c.SetNote(FAO_HOUSE, U, NoteDemandTag(nDemandH, NOTE_DEMAND_MODE_PREAUTH));
        mapCoin[e.coin] = c;
    }
    std::sort(vEntry.begin(), vEntry.end(), [](const Entry& a, const Entry& b) { return a.id < b.id; });
    FaoNote nDis = n;
    nDis.nUnitsIn = U * N;
    nDis.fnCoin = [mapCoin](const COutPoint& o, Coin& c) {
        const auto it = mapCoin.find(o);
        if (it == mapCoin.end()) return false;
        c = it->second;
        return true;
    };
    // fBadLast: every pre-auth valid but the last; else every one bad. fHouseAuth: the house's rate key and its
    // signature (fGoodHouseSig: valid).
    auto fnDischarge = [&](uint64_t nRate, bool fBadLast, bool fHouseAuth, bool fGoodHouseSig) {
        CMutableTransaction mtx = FaoNoteTx(NOTE_OP_REDEEM, 0);
        mtx.vin.clear();
        NoteRedeem r;
        r.nHouseID = FAO_HOUSE;
        r.fPreAuthDischarge = NOTE_DISCHARGE_PREAUTH;
        r.nRateNamed = nRate;
        for (size_t k = 0; k < N; k++) {
            NoteDischargeEntry d;
            d.demandId = vEntry[k].id;
            d.vchHolderPubKey = vEntry[k].vchKey;
            d.vPreAuthUnits = {U};
            d.vchPayoutScript = FaoP2PKHBytes((unsigned char)k);
            const bool fGood = fBadLast && k + 1 < N;
            BOOST_REQUIRE((fGood ? vEntry[k].key : keyHolder).Sign(NotePreAuthSigHash(FAO_HOUSE, d.vPreAuthUnits,
                                                                    d.vchPayoutScript, d.demandId), d.vchPreAuthSig));
            r.vDischarge.push_back(d);
            mtx.vin.push_back(CTxIn(vEntry[k].coin));
            mtx.vout.emplace_back(2000, CScript(d.vchPayoutScript.begin(), d.vchPayoutScript.end()));
        }
        if (fHouseAuth) {
            r.vchHolderPubKey = vchRate;
            mtx.vchNotePayload = FaoSer(r);
            if (fGoodHouseSig)
                r.vchHolderSig = FaoSign(keyRate, NoteDischargeHouseSigHash(CTransaction(mtx), n.house.houseID));
            else
                r.vchHolderSig = FAO_JUNK_SIG;
        }
        mtx.vchNotePayload = FaoSer(r);
        return mtx;
    };
    {
        const CMutableTransaction mBadAuth = fnDischarge(0, true, true, false);
        FaoExpectNoteRow(FaoTimeNote("note REDEEM (discharge, 400 entries), house signature bad", nDis,
                                     [&](int) { return mBadAuth; }, RUNS),
                         NOTE_OP_REDEEM, "bad-note-redeem-discharge-house-auth");
        // The NONE forms (RAB-2): a failing guard (a stale rate) is refused in GUARD after no verify, with or without
        // the house's authorisation (its one verify in AUTH); valid guards and a bad last pre-auth: today's cost.
        const CMutableTransaction mStale = fnDischarge(999, false, false, false);
        FaoExpectNoteRow(FaoTimeNote("note REDEEM (discharge, 400 entries, NONE form), stale rate", nDis,
                                     [&](int) { return mStale; }, RUNS),
                         NOTE_OP_REDEEM, "bad-note-redeem-rate", FaoExpect::GUARD);
        const CMutableTransaction mStaleAuth = fnDischarge(999, false, true, true);
        FaoExpectNoteRow(FaoTimeNote("note REDEEM (discharge, 400 entries, house-authorised), stale rate", nDis,
                                     [&](int) { return mStaleAuth; }, RUNS),
                         NOTE_OP_REDEEM, "bad-note-redeem-rate", FaoExpect::GUARD, /*fTimed=*/false);
        const CMutableTransaction mBadLast = fnDischarge(0, true, false, false);
        FaoExpectNoteRow(FaoTimeNote("note REDEEM (discharge, 400 entries, NONE form), last pre-auth bad (named)", nDis,
                                     [&](int) { return mBadLast; }, 3),
                         NOTE_OP_REDEEM, "bad-note-redeem-discharge-sig-invalid", FaoExpect::NAMED);
    }

    // LOCK: the holder's signature bad.
    FaoExpectNoteRow(FaoTimeNote("note LOCK, 100 change outputs, holder signature bad", n, [&](int i) {
        CMutableTransaction mtx = FaoNoteTx(NOTE_OP_LOCK, i);
        NoteLock l;
        l.nHouseID = FAO_HOUSE;
        l.nUnits = U;
        l.vchHolderPubKey = vchHolder;
        l.vchHolderSig = FAO_JUNK_SIG;
        for (size_t k = 0; k + 1 < MAX_NOTE_OUTPUTS; k++) {
            l.vChangeUnits.push_back(U);
            mtx.vout.emplace_back(NOTE_DUST_VALUE, NoteScriptForPubKey(vchHolder));
        }
        l.vApproverIndex = {0};
        l.vApproverSig = {FAO_JUNK_SIG};
        mtx.vchNotePayload = FaoSer(l);
        return mtx;
    }, RUNS), NOTE_OP_LOCK, "bad-note-lock-sig");

    // UNLOCK: 100 outputs, the first approver's signature bad.
    FaoExpectNoteRow(FaoTimeNote("note UNLOCK, 100 outputs, first approver bad", n, [&](int i) {
        CMutableTransaction mtx = FaoNoteTx(NOTE_OP_UNLOCK, i);
        NoteUnlock u;
        u.nHouseID = FAO_HOUSE;
        for (size_t k = 0; k < MAX_NOTE_OUTPUTS; k++) {
            u.vUnits.push_back(U);
            mtx.vout.emplace_back(NOTE_DUST_VALUE, NoteScriptForPubKey(vchHolder));
        }
        u.vApproverIndex = {0};
        u.vApproverSig = {FAO_JUNK_SIG};
        mtx.vchNotePayload = FaoSer(u);
        return mtx;
    }, RUNS), NOTE_OP_UNLOCK, "bad-note-unlock-approver");

    // CLAIM: the holder's signature bad.
    FaoExpectNoteRow(FaoTimeNote("note CLAIM, holder signature bad", n, [&](int i) {
        CMutableTransaction mtx = FaoNoteTx(NOTE_OP_CLAIM, i);
        NoteClaim c;
        c.nHouseID = FAO_HOUSE;
        c.vchHolderPubKey = vchHolder;
        c.vchHolderSig = FAO_JUNK_SIG;
        mtx.vout.emplace_back(1000, NoteScriptForPubKey(vchHolder));
        mtx.vchNotePayload = FaoSer(c);
        return mtx;
    }, RUNS), NOTE_OP_CLAIM, "bad-note-claim-sig");

    // DEMAND: 100 re-issued outputs, the holder's signature bad.
    FaoExpectNoteRow(FaoTimeNote("note DEMAND, 100 outputs, holder signature bad", n, [&](int i) {
        CMutableTransaction mtx = FaoNoteTx(NOTE_OP_DEMAND, i);
        NoteDemand d;
        d.nHouseID = FAO_HOUSE;
        d.vchHolderPubKey = vchHolder;
        d.vchHolderSig = FAO_JUNK_SIG;
        d.fPreAuth = NOTE_DEMAND_MODE_PLAIN;
        d.nBidHeight = NativeTokensOn(FAO_H) ? (uint32_t)FAO_H : 0;   // the bid height it saw (from the switch)
        for (size_t k = 0; k < MAX_NOTE_OUTPUTS; k++) {
            d.vUnits.push_back(U);
            mtx.vout.emplace_back(NOTE_DUST_VALUE, NoteScriptForPubKey(vchHolder));
        }
        mtx.vchNotePayload = FaoSer(d);
        return mtx;
    }, RUNS), NOTE_OP_DEMAND, "bad-note-demand-sig");

    // PROTEST: 100 custody coins of one QUEUE demand (a queue demand's window start reads every input coin, in AUTH),
    // the holder's signature bad.
    {
        const uint256 id = uint256S("fa9e");
        const CScript custody = NoteDemandCustodyScript(vchHolder, id);
        FaoNote nPro = n;
        nPro.nUnitsIn = U * MAX_NOTE_OUTPUTS;
        nPro.fnCoin = [custody, nDemandH](const COutPoint&, Coin& c) {
            c = Coin(CTxOut(NOTE_DUST_VALUE, custody), 100, false, false, false, uint256());
            c.SetNote(FAO_HOUSE, 1000, NoteDemandTag(nDemandH, NOTE_DEMAND_MODE_PREAUTH_QUEUE));
            return true;
        };
        FaoExpectNoteRow(FaoTimeNote("note PROTEST, 100 custody coins, holder signature bad", nPro, [&](int i) {
            CMutableTransaction mtx = FaoNoteTx(NOTE_OP_PROTEST, i);
            mtx.vin.clear();
            NoteProtest p;
            p.nHouseID = FAO_HOUSE;
            p.vchHolderPubKey = vchHolder;
            p.vchHolderSig = FAO_JUNK_SIG;
            p.nDemandTag = NoteDemandTag(nDemandH, NOTE_DEMAND_MODE_PREAUTH_QUEUE) | NOTE_DEMAND_PROTESTED_BIT;
            for (size_t k = 0; k < MAX_NOTE_OUTPUTS; k++) {
                mtx.vin.push_back(CTxIn(COutPoint(uint256S("fa9c"), (uint32_t)(k + 1000 * i))));
                p.vUnits.push_back(U);
                mtx.vout.emplace_back(NOTE_DUST_VALUE, custody);
            }
            mtx.vchNotePayload = FaoSer(p);
            return mtx;
        }, RUNS), NOTE_OP_PROTEST, "bad-note-protest-sig");
    }

    // TOKEN_KEYSET: 51 keys, the first approver's signature bad.
    {
        std::vector<TokenKey> vKey;
        for (uint8_t e = 0; e < 51; e++) {
            CKey k;
            k.MakeNewKey(true);
            vKey.emplace_back(e, FaoV(k.GetPubKey()));
        }
        FaoExpectNoteRow(FaoTimeNote("note TOKEN_KEYSET, 51 keys, first approver bad", n, [&](int i) {
            CMutableTransaction mtx = FaoNoteTx(NOTE_OP_TOKEN_KEYSET, i);
            mtx.vout.emplace_back(1000, FaoP2PKH(0x09));
            NoteTokenKeyset ks;
            ks.nHouseID = FAO_HOUSE;
            ks.vchPostingPubKey = vchHolder;
            ks.vKey = vKey;
            ks.vApproverIndex = {0};
            ks.vApproverSig = {FAO_JUNK_SIG};
            mtx.vchNotePayload = FaoSer(ks);
            return mtx;
        }, RUNS), NOTE_OP_TOKEN_KEYSET, "bad-token-keyset-approver");
    }

    // TOKEN_POST: 2,000 issued Bs, the posting signature bad (the keyset recorded).
    {
        FaoNote nPost = n;
        CTokenKeyset rec;
        rec.nHeight = 1000;
        rec.vchPostingPubKey = vchHolder;
        nPost.view.fnGetKeyset = [rec](uint32_t, uint64_t, CTokenKeyset& out) { out = rec; return true; };
        std::vector<TokenIssued> vIssued;
        for (size_t k = 0; k < MAX_TOKEN_POST_ENTRIES; k++)
            vIssued.emplace_back(std::vector<unsigned char>(33, (unsigned char)(2 + (k & 1))), 1);
        FaoExpectNoteRow(FaoTimeNote("note TOKEN_POST, 2,000 issued Bs, posting signature bad", nPost, [&](int i) {
            CMutableTransaction mtx = FaoNoteTx(NOTE_OP_TOKEN_POST, i);
            mtx.vout.emplace_back(1000, FaoP2PKH(0x0a));
            NoteTokenPost post;
            post.nHouseID = FAO_HOUSE;
            post.nKeysetID = 1;
            post.vIssued = vIssued;
            post.vchSig = FAO_JUNK_SIG;
            mtx.vchNotePayload = FaoSer(post);
            return mtx;
        }, RUNS), NOTE_OP_TOKEN_POST, "bad-token-post-sig");
    }

    // TOKEN_CLAIM (BEARER): 64 entries at a house that hasn't failed (the first guard).
    FaoExpectNoteRow(FaoTimeNote("note TOKEN_CLAIM, 64 entries, house not insolvent", n, [&](int i) {
        CMutableTransaction mtx = FaoNoteTx(NOTE_OP_TOKEN_CLAIM, i);
        NoteTokenClaim c;
        c.nHouseID = FAO_HOUSE;
        for (size_t k = 0; k < MAX_TOKEN_CLAIM_ENTRIES; k++) {
            TokenClaimEntry e;
            e.nKeysetID = 1;
            e.nAmount = 1;
            e.vchSecret = std::vector<unsigned char>(32, (unsigned char)k);
            e.vchB = e.vchC = FaoV(keyHolder.GetPubKey());
            e.vchE.assign(32, 1);
            e.vchS.assign(32, 2);
            e.vchPayoutScript = FaoP2PKHBytes(0x0b);
            e.vchSig = FAO_JUNK_SIG;
            c.vEntry.push_back(e);
            mtx.vout.emplace_back(1000, FaoP2PKH(0x0b));
        }
        mtx.vchNotePayload = FaoSer(c);
        return mtx;
    }, RUNS), NOTE_OP_TOKEN_CLAIM, "bad-token-claim-not-insolvent");

    // TOKEN_COLLECT (NONE): 1,000 Ys at a house that hasn't failed.
    FaoExpectNoteRow(FaoTimeNote("note TOKEN_COLLECT, 1,000 Ys, house not insolvent", n, [&](int i) {
        CMutableTransaction mtx = FaoNoteTx(NOTE_OP_TOKEN_COLLECT, i);
        mtx.vout.emplace_back(1000, FaoP2PKH(0x0c));
        NoteTokenCollect col;
        col.nHouseID = FAO_HOUSE;
        for (uint32_t k = 0; k < 1000; k++)
            col.vY.push_back(ArithToUint256(arith_uint256(0xfa0c0000 + k)));
        mtx.vchNotePayload = FaoSer(col);
        return mtx;
    }, RUNS), NOTE_OP_TOKEN_COLLECT, "bad-token-collect-not-insolvent");

    // SWAP: the holder's signature bad.
    FaoExpectNoteRow(FaoTimeNote("note SWAP, holder signature bad", n, [&](int i) {
        CMutableTransaction mtx = FaoNoteTx(NOTE_OP_SWAP, i);
        mtx.vout.emplace_back(10000, FaoP2PKH(0x0d));
        NoteSwap sw;
        sw.nHouseID = FAO_HOUSE;
        sw.nUnits = U;
        sw.vchHolderPubKey = vchHolder;
        sw.vchHolderSig = FAO_JUNK_SIG;
        sw.nChainID = 1;
        sw.vchContract = std::vector<unsigned char>(20, 0xc7);
        sw.vchEthAddress = std::vector<unsigned char>(20, 0xe7);
        sw.hashLock = ArithToUint256(arith_uint256(0xfa0d0000 + i));
        sw.vchPayoutScript = std::vector<unsigned char>(MAX_NOTE_PAYOUT_SCRIPT, 0x76);
        mtx.vchNotePayload = FaoSer(sw);
        return mtx;
    }, RUNS), NOTE_OP_SWAP, "bad-note-swap-sig");

    // The swap records' ops (NONE): a swap the records don't hold, after the clock.
    {
        const uint256 lock = uint256S("fa5a");
        auto fnRecordOp = [&](uint8_t nOp) {
            return [&, nOp](int i) {
                CMutableTransaction mtx = FaoNoteTx(nOp, i);
                mtx.vout.emplace_back(1000, FaoP2PKH(0x0e));
                if (nOp == NOTE_OP_SWAP_DONE) {
                    NoteSwapDone d;
                    d.nHouseID = FAO_HOUSE;
                    d.hashLock = lock;
                    d.vchPreimage.assign(32, 0x5a);
                    mtx.vchNotePayload = FaoSer(d);
                } else if (nOp == NOTE_OP_SWAP_PAY) {
                    NoteSwapPay p;
                    p.nHouseID = FAO_HOUSE;
                    p.hashLock = lock;
                    mtx.vchNotePayload = FaoSer(p);
                } else if (nOp == NOTE_OP_SWAP_PROTEST) {
                    NoteSwapProtest p;
                    p.nHouseID = FAO_HOUSE;
                    p.hashLock = lock;
                    mtx.vchNotePayload = FaoSer(p);
                } else if (nOp == NOTE_OP_SWAP_EXPIRE) {
                    NoteSwapExpire e;
                    e.nHouseID = FAO_HOUSE;
                    e.hashLock = lock;
                    mtx.vchNotePayload = FaoSer(e);
                } else {
                    NoteSwapClaim c;
                    c.nHouseID = FAO_HOUSE;
                    c.hashLock = lock;
                    mtx.vchNotePayload = FaoSer(c);
                }
                return mtx;
            };
        };
        FaoExpectNoteRow(FaoTimeNote("note SWAP_DONE, no such swap", n, fnRecordOp(NOTE_OP_SWAP_DONE), RUNS),
                         NOTE_OP_SWAP_DONE, "bad-note-swap-unknown");
        FaoExpectNoteRow(FaoTimeNote("note SWAP_PAY, no such swap", n, fnRecordOp(NOTE_OP_SWAP_PAY), RUNS),
                         NOTE_OP_SWAP_PAY, "bad-note-swap-unknown");
        FaoExpectNoteRow(FaoTimeNote("note SWAP_PROTEST, no such swap", n, fnRecordOp(NOTE_OP_SWAP_PROTEST), RUNS),
                         NOTE_OP_SWAP_PROTEST, "bad-note-swap-unknown");
        FaoExpectNoteRow(FaoTimeNote("note SWAP_EXPIRE, no such swap", n, fnRecordOp(NOTE_OP_SWAP_EXPIRE), RUNS),
                         NOTE_OP_SWAP_EXPIRE, "bad-note-swap-unknown");
        FaoExpectNoteRow(FaoTimeNote("note SWAP_CLAIM, house not insolvent", n, fnRecordOp(NOTE_OP_SWAP_CLAIM), RUNS),
                         NOTE_OP_SWAP_CLAIM, "bad-note-swap-claim-not-insolvent");
    }
}

BOOST_AUTO_TEST_SUITE_END()
