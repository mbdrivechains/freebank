// Copyright (c) 2026 The FreeBank developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// ===========================================================================
// testing (2026-11-26): family A cost measurement, HOUSE family (Stage 0, D-2026-11-26-1). Security's test for rule A
// (note 2026-11-26-from-security-family-rules): "for each op type, the costliest refused tx of maximum standard size
// costs under 1 ms of node time, measured". The method is family_a_cost_tests.cpp's: a funding coin of the test's own key
// (signed, so it passes security's early input-script check), plus an unowned coin with an empty scriptSig where a probe
// would otherwise be valid (refused last, at CheckInputs); fresh coins, keys or digests every run, so no signature cache
// helps; min and median over the runs, the 1 ms line checked on the min. The side DBs are in memory (SideDBScope).
// The probes, from testing's cost map (house section):
//  - ATTEST, third party: 64 reserve proofs with valid proof signatures (not authorizers) checked before the approvers;
//  - REGISTER: 64 founding partners, the last signature wrong; unowned pledge funding counts, and with owned funding the
//    refusal must score 100 (security 11-26);
//  - EXIT, third party: the capital check (CapitalCapUnits: rate-day reads, a partner x tranche loop with clock reads)
//    runs before the signature; a normal house and one built to 64 partners x 64 tranches, on the real clock;
//  - MEMBER_ADD, insider: 24 approvers, 256 entries, the last prior wrong (reads after the signatures; standing, so not
//    counted against the line: security's ruling 11-26);
//  - the universal slot guard, which walks the whole mempool for every slot-taking incomer: 0 / 10k / 50k entries.
// ===========================================================================

#include <arith_uint256.h>
#include <bill.h>
#include <chainparams.h>
#include <coins.h>
#include <consensus/merkle.h>
#include <consensus/validation.h>
#include <crypto/sha256.h>
#include <house.h>
#include <houserate.h>
#include <issued.h>
#include <key.h>
#include <script/sign.h>
#include <keystore.h>
#include <bmmcache.h>
#include <miner.h>
#include <note.h>
#include <policy/policy.h>
#include <pubkey.h>
#include <random.h>
#include <refusal_ban.h>
#include <script/standard.h>
#include <test/sidechain_test_util.h>
#include <test/fa_stage_util.h>   // RULE-A S11: stage counters, the quiet-box timing gate
#include <test/damage_watch.h>
#include <test/test_bitcoin.h>
#include <test/sidedb_test_access.h>
#include <txdb.h>
#include <txmempool.h>
#include <units.h>
#include <util.h>
#include <utilstrencodings.h>
#include <validation.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <cstdlib>
#include <functional>
#include <map>
#include <string>
#include <vector>

// Contextual note-op validator (validation.cpp, external linkage; not in a public header), as note_tests.cpp declares it:
// run 7 #2's SWAP probe calls it directly.
bool CheckNoteOperation(const CTransaction& tx, CValidationState& state, int nHeight, uint64_t nNoteUnitsIn,
                        const std::function<bool(uint32_t, CHouse&)>& fnGetHouse,
                        const std::function<bool(const COutPoint&, Coin&)>& fnGetCoin,
                        const std::function<bool(const COutPoint&, Coin&)>& fnGetProofCoin,
                        const std::function<bool(uint32_t, uint256&)>& fnGetBlockHash,
                        CHouse& houseOut, bool& fHouseChanged, OpPath path);
bool CheckHouseOperation(const CTransaction& tx, CValidationState& state, int nHeight,
                         const std::function<bool(uint32_t, CHouse&)>& fnGetHouse,
                         const std::function<bool(const uint256&)>& fnHaveHouseHash,
                         const std::function<bool(const std::string&)>& fnHaveClassID,
                         const std::function<bool(const COutPoint&, Coin&)>& fnGetProofCoin,
                         const std::function<bool(uint32_t, uint256&)>& fnGetBlockHash,
                         CHouse& houseOut, OpPath path, size_t* pnPinnedPayouts = nullptr);
bool CheckBillOperation(const CTransaction& tx, CValidationState& state, int nHeight, const CAmount& nTxFee,
                        const std::function<bool(uint32_t, CBill&)>& fnGetBill,
                        const std::function<bool(const uint256&)>& fnHaveBillHash,
                        const std::function<bool(uint32_t, CHouse&)>& fnGetHouse,
                        const std::function<bool(const COutPoint&, Coin&)>& fnGetProofCoin,
                        const std::function<bool(uint32_t, uint256&)>& fnGetBlockHash,
                        CBill& billOut, CHouse& houseOut, bool& fHouseChanged, OpPath path);

/** Timing is reported unless FAMILY_A_COST_ENFORCE=1 (testing 11-26, on freebankd's v1.2.7 strict-suite failure under
 *  build load): the 1 ms line is a measurement for security, made on a quiet machine with ENFORCE=1; the shared DEV suite
 *  and GitHub's runners only report it. Refusal reasons and DoS scores stay hard assertions everywhere. */
static bool FamilyACostEnforced()
{
    return FaCostEnforced();   // test/fa_stage_util.h: also FAMILY_A_COST_ENFORCE=quiet (the nightly job)
}


namespace {

std::vector<unsigned char> FaV(const CPubKey& p) { return std::vector<unsigned char>(p.begin(), p.end()); }

template <typename T>
std::vector<unsigned char> FaSer(const T& x)
{
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << x;
    return std::vector<unsigned char>(ss.begin(), ss.end());
}

CScript FaP2PKH(unsigned char c) { return CScript() << OP_DUP << OP_HASH160 << std::vector<unsigned char>(20, c) << OP_EQUALVERIFY << OP_CHECKSIG; }

/** A validly encoded signature that doesn't verify (key over a random hash): the refusal pays a full ECDSA verify. */
std::vector<unsigned char> FaWrongSig(const CKey& key)
{
    std::vector<unsigned char> v;
    BOOST_REQUIRE(key.Sign(GetRandHash(), v));
    return v;
}
std::vector<unsigned char> FaSign(const CKey& key, const uint256& hash)
{
    std::vector<unsigned char> v;
    BOOST_REQUIRE(key.Sign(hash, v));
    return v;
}

// Stage 0 C1: the ATTEST and MEMBER approvers sign the whole transaction (HouseAttestSigHash / HouseMemberSigHash(tx, id)).

struct FaResult {
    std::string strName;
    int64_t nMin;
    int64_t nMedian;
    size_t nBytes;
    std::string strReason;
    bool fCounts;   // checked against the 1 ms line
    int nDoS = 0;        // the refusal\'s DoS score
    FaStages stages;     // RULE-A: the stage the last run was refused in, and its reads per stage (once its arm is staged)
};

/** The real capital check, rates and clock for one case (unit tests emulate the pre-gram caps, override every rate to
 *  1,000 sats a gram and count windows in blocks: test_bitcoin.cpp). */
struct FaRealScope {
    std::function<void(const CHouse&, int, CHouseCapital&)> fnCap;
    uint64_t nRate;
    bool fClock;
    bool fParamsClock;
    FaRealScope() : fnCap(g_fnCapitalForChecksTestOverride), nRate(g_nHouseRateTestOverride), fClock(g_fClockIsHeightForTests),
                    fParamsClock(Params().GetConsensus().fClockIsHeight)
    {
        g_fnCapitalForChecksTestOverride = nullptr;
        g_nHouseRateTestOverride = 0;
        g_fClockIsHeightForTests = false;
        UpdateClockIsHeight(false);   // TestChain100Setup runs on regtest params, whose windows count blocks
    }
    ~FaRealScope()
    {
        g_fnCapitalForChecksTestOverride = fnCap;
        g_nHouseRateTestOverride = nRate;
        g_fClockIsHeightForTests = fClock;
        UpdateClockIsHeight(fParamsClock);
    }
};

struct FamilyACostHouseSetup : public TestChain100Setup {
    sidechain_test::RegtestFamilyScope family;
    sidechain_test::SideDBScope sideDBs;   // ATMP's contextual checks read the side DBs (TestingSetup makes none)
    int nNext = 0;
    std::vector<FaResult> vResult;

    /** The unit chain starts at block 0 here; ATTEST needs an as-of height above the last attestation and below the
     *  next block, so mine three empty blocks (the BMM path the order harness uses; each connect also writes the chain
     *  clock records). */
    FamilyACostHouseSetup()
    {
        for (int i = 0; i < 3; i++) {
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

    /** The test's own funding key: Time() signs every input spending one of its coins, last, with SIGHASH_ALL. */
    struct FaFundKey {
        CKey key;
        CBasicKeyStore keystore;
        CScript script;
        FaFundKey()
        {
            key.MakeNewKey(true);
            keystore.AddKey(key);
            script = GetScriptForDestination(key.GetPubKey().GetID());
        }
    } fundKey;
    std::map<COutPoint, CTxOut> mapOwned;
    /** A confirmed P2PKH coin of the test's own key, signed by Time(): a probe passes any early input-script check
     *  (security's rule A amendment, 11-26: the first non-family input's script right after the fee floor) and reaches
     *  the FreeBank checks. */
    COutPoint Fund(CAmount nValue = COIN)
    {
        const COutPoint o(uint256S(strprintf("%x", 0xfc000000 + ++nNext)), 0);
        pcoinsTip->AddCoin(o, Coin(CTxOut(nValue, fundKey.script), 1, false, false, false, uint256()), false);
        mapOwned[o] = CTxOut(nValue, fundKey.script);
        return o;
    }
    /** A confirmed P2PKH coin nobody here can sign for, spent with an empty scriptSig: refused at its input script. A
     *  probe that is otherwise valid carries one after its owned fund, so it is refused last (CheckInputs). */
    COutPoint Unowned(CAmount nValue = COIN)
    {
        const COutPoint o(uint256S(strprintf("%x", 0xfc000000 + ++nNext)), 0);
        pcoinsTip->AddCoin(o, Coin(CTxOut(nValue, FaP2PKH(0xfa)), 1, false, false, false, uint256()), false);
        return o;
    }
    void SignOwned(CMutableTransaction& mtx)
    {
        for (unsigned int i = 0; i < mtx.vin.size(); i++) {
            const auto it = mapOwned.find(mtx.vin[i].prevout);
            if (it != mapOwned.end())
                BOOST_REQUIRE(SignSignature(fundKey.keystore, it->second.scriptPubKey, mtx, i, it->second.nValue, SIGHASH_ALL));
        }
    }
    COutPoint FreshOut() { return COutPoint(uint256S(strprintf("%x", 0xfd000000 + ++nNext)), 0); }
    std::vector<CKey> Keys(size_t n)
    {
        std::vector<CKey> v(n);
        for (CKey& k : v)
            k.MakeNewKey(true);
        return v;
    }
    /** An Open house in the DB: one partner per key (tier 3 when there are several), nPledges pledge outpoints and ramp
     *  tranches per partner (HOUSE_MIN_PLEDGE each), registered at block 1, attested at block nLastAttest. */
    CHouse SeedHouse(uint32_t nID, const std::string& strClass, const std::vector<CKey>& vKey, uint32_t nM, size_t nPledges,
                     uint8_t nFlags = 0, uint32_t nLastAttest = 1)
    {
        CHouse h;
        h.nHouseID = nID;
        h.houseID = Hash(strClass.begin(), strClass.end());
        h.nTier = vKey.size() > 1 ? HOUSE_TIER_MULTI_PARTNER : HOUSE_TIER_BONDED_SOLO;
        h.nThresholdM = nM;
        h.strClassID = strClass;
        h.nDenomMgGold = 1000;
        h.vchRedemptionDestPK = FaV(vKey[0].GetPubKey());
        h.nFlags = nFlags;
        h.status = HOUSE_STATUS_OPEN;
        h.nRegisteredHeight = 1;
        h.nLastAttestHeight = nLastAttest;
        for (size_t i = 0; i < vKey.size(); i++) {
            HousePartner p;
            p.vchPubKey = FaV(vKey[i].GetPubKey());
            p.status = HOUSE_PARTNER_ACTIVE;
            for (size_t j = 0; j < nPledges; j++) {
                p.vOutPledge.push_back(FreshOut());
                p.amountPledge += HOUSE_MIN_PLEDGE;
                h.vEscrowTranche.Edit().emplace_back((uint32_t)i, HOUSE_MIN_PLEDGE, 1u);
            }
            h.vPartner.Add(p);
        }
        BOOST_REQUIRE(SideDBTestAccess::WriteHouse(*phousetree, h));
        return h;
    }
    /** One rate post per house at the tip (in effect from the next block) on the chain clock the connected blocks wrote
     *  (or a fresh one), written to the units DB as a connected block leaves them. */
    void SeedRealClockAndRates(const std::vector<uint32_t>& vHouse)
    {
        static const int64_t DAY = 86400;
        const Consensus::GramParams& gp = Params().GetConsensus().GramAt(1);
        CUnitsView v(punitsdb.get());
        const uint32_t nTip = (uint32_t)chainActive.Height();
        CChainClock clock;
        if (!GetChainClock(v, clock)) {
            for (uint32_t h = 1; h <= nTip; h++)
                AdvanceChainClock(v, h, 300 * DAY + (int64_t)h * 600, gp);
            BOOST_REQUIRE(GetChainClock(v, clock));
        }
        // testing 11-29 (run 7 #2): the setup's 100 blocks connect before the side DBs exist, so only the later blocks
        // wrote ClockAt records. Fill the missing ones below the first, 600 s apart, so a tranche can start at a real
        // height and its ClockSince read a real record (a tranche at height 1 reads none: ClockAtHeight(1) is 0).
        {
            uint32_t nFirst = 0;
            CClockAt atFirst;
            for (uint32_t h = 1; h <= nTip && !nFirst; h++)
                if (v.Get(ClockAtKey(h), atFirst))
                    nFirst = h;
            BOOST_REQUIRE_MESSAGE(nFirst != 0, "setup: no ClockAt record at or below the tip");
            for (uint32_t h = 1; h < nFirst; h++) {
                CClockAt at;
                at.nActive = std::max<int64_t>(0, atFirst.nActive - (int64_t)(nFirst - h) * 600);
                at.nMono = std::max<int64_t>(0, atFirst.nMono - (int64_t)(nFirst - h) * 600);
                v.Put(ClockAtKey(h), at);
            }
        }
        for (uint32_t nHouse : vHouse) {
            std::string strReject;
            BOOST_REQUIRE_MESSAGE(ApplyHouseRatePost(v, nHouse, 100000, 101000, nTip, clock.nMonoTime, gp, strReject),
                                  "setup: rate post refused: " + strReject);
        }
        std::map<UnitsKey, UnitsSlot> mapChange, mapBefore;
        v.GetChanges(mapChange, mapBefore);
        BOOST_REQUIRE(SideDBTestAccess::WriteBlock(*punitsdb, mapChange, mapBefore, chainActive.Tip()->GetBlockHash()));
    }
    /** Times ATMP on nRuns fresh probes. Each must be refused. */
    FaResult Time(const std::string& strName, const std::function<CMutableTransaction(int)>& fnBuild, int nRuns, bool fCounts = true)
    {
        std::vector<int64_t> v;
        FaResult r;
        r.strName = strName;
        r.fCounts = fCounts;
        for (int i = 0; i < nRuns; i++) {
            CMutableTransaction mtxProbe = fnBuild(i);
            SignOwned(mtxProbe);
            const CTransactionRef ptx = MakeTransactionRef(std::move(mtxProbe));
            r.nBytes = ::GetSerializeSize(*ptx, SER_NETWORK, PROTOCOL_VERSION);
            CValidationState state;
            FaStages::Mark();
            const int64_t t0 = GetTimeMicros();
            const bool fOk = AcceptToMemoryPool(mempool, state, ptx, nullptr, nullptr, false, 0);
            v.push_back(GetTimeMicros() - t0);
            r.stages = FaStages::Read();
            BOOST_REQUIRE_MESSAGE(!fOk, "family A cost: a probe was accepted (" + strName + ")");
            r.strReason = state.GetRejectReason();
            int nDoS = 0;
            state.IsInvalid(nDoS);
            r.nDoS = nDoS;
        }
        std::sort(v.begin(), v.end());
        r.nMin = v.front();
        r.nMedian = v[v.size() / 2];
        BOOST_TEST_MESSAGE(strprintf("family A cost: %-64s %7d us min, %7d us median, %6u bytes, refused %s; %s",
                                     strName, r.nMin, r.nMedian, (unsigned)r.nBytes, r.strReason, r.stages.ToString()));
        vResult.push_back(r);
        return r;
    }
    /** The plain baseline: a v2 tx of about nBytes (P2PKH outputs), an owned signed fund then an unowned coin, refused at
     *  the second input's script (the probes' shape: each carries one owned,
     *  signed fund since security's rule A step 2, so the baseline pays the same sighash and verify). */
    FaResult Baseline(size_t nBytes)
    {
        return Time(strprintf("baseline: plain v2, ~%u bytes", (unsigned)nBytes), [&](int) {
            CMutableTransaction mtx;
            mtx.nVersion = 2;
            mtx.vin.push_back(CTxIn(Fund()));
            mtx.vin.push_back(CTxIn(Unowned()));
            const size_t nOut = std::max<size_t>(1, nBytes / 34);
            for (size_t i = 0; i < nOut; i++)
                mtx.vout.emplace_back(COIN / 2 / nOut, FaP2PKH(0x0b));
            return mtx;
        }, 7, false);
    }
    /** Security 11-26 (rule A): a refusal after a signature with standing that doesn't depend on chain state scores 100,
     *  even on the mempool path (a UF4-1 carve-out). */
    void ExpectDoS100(const FaResult& r)
    {
        BOOST_CHECK_MESSAGE(r.nDoS == 100, strprintf("family A: %s was refused (%s) at DoS %d, not 100: a refusal after a "
                                                     "signature with standing that doesn't depend on chain state must score 100",
                                                     r.strName, r.strReason, r.nDoS));
    }
    void Check()
    {
        for (const FaResult& r : vResult) {
            // Timing only reports unless FAMILY_A_COST_ENFORCE=1 (a loaded machine inflates every time).
            if (!r.fCounts || !FamilyACostEnforced())
                continue;
            BOOST_CHECK_MESSAGE(r.nMin < 1000, strprintf("family A: %s costs %d us (min; median %d us) before it is refused "
                                                         "(%s), over the 1 ms line", r.strName, r.nMin, r.nMedian, r.strReason));
        }
    }
    /** A zero-reserve ATTEST of house h at as-of the tip with valid approver signatures (indices 0..M-1), from a fresh fund
     *  coin and an unowned coin, change value varied by nSalt so every run has a fresh digest. Refused only at the unowned
     *  coin's empty scriptSig, last. */
    CMutableTransaction ValidZeroAttest(const CHouse& h, const std::vector<CKey>& vKey, int nSalt)
    {
        HouseAttest att;
        att.nHouseID = h.nHouseID;
        att.nSchemaVersion = 1;
        att.nAsOfHeight = (uint32_t)chainActive.Height();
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
        att.amountReserves = 0;
        CMutableTransaction mtx;
        mtx.nVersion = TRANSACTION_HOUSE_VERSION;
        mtx.nHouseOp = HOUSE_OP_ATTEST;
        mtx.vin.push_back(CTxIn(Fund()));
        mtx.vin.push_back(CTxIn(Unowned()));   // otherwise valid: refused last, at this input's script
        mtx.vout.emplace_back(2 * COIN - 100000 - nSalt, FaP2PKH(0x5a));
        { CDataStream s0(SER_NETWORK, PROTOCOL_VERSION); s0 << att; mtx.vchHousePayload.assign(s0.begin(), s0.end()); }
        const uint256 sighash = HouseAttestSigHash(CTransaction(mtx), h.houseID);   // Stage 0 C1
        for (uint32_t i = 0; i < h.nThresholdM; i++) {
            att.vApproverIndex.push_back(i);
            att.vApproverSig.push_back(FaSign(vKey[i], sighash));
        }
        mtx.vchHousePayload = FaSer(att);
        return mtx;
    }
};

} // namespace

BOOST_FIXTURE_TEST_SUITE(family_a_cost_house_tests, FamilyACostHouseSetup)

// ---------------------------------------------------------------------------
// ATTEST, third party. VerifyReserveProofs (validation.cpp ~596-659) runs before the approvers: per proof a coin read
// and one ECDSA verify by the proof key, which is not an authorizer of the op. Anyone can prove 64 coins of their own
// against any live house (the challenge binds house, as-of and outpoint, so a fresh as-of or house gives fresh work);
// the approver signature is then wrong. The shape check also parses the 64 proof keys before the fee floor.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(family_a_cost_house_attest_third_party)
{
    LOCK(cs_main);
    const std::vector<CKey> vApprover = Keys(3);
    const uint32_t nAsOf = (uint32_t)chainActive.Height();
    const CHouse h = SeedHouse(901, "costattest", vApprover, 2, 1, 0, 0);   // last attested at 0: as-of the tip is fresh
    const std::vector<CKey> vProofKey = Keys(MAX_ATTEST_PROOFS);
    const uint256 hashAsOf = chainActive[nAsOf]->GetBlockHash();
    auto fnAttest = [&](size_t nProofs, bool fZeroFee = false) {
        return [&, nProofs, fZeroFee](int i) {
            HouseAttest att;
            att.nHouseID = h.nHouseID;
            att.nSchemaVersion = 1;
            att.nAsOfHeight = nAsOf;
            att.nPrevLastAttestHeight = h.nLastAttestHeight;   // the priors are public (the house record)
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
            for (size_t n = 0; n < nProofs; n++) {
                // fresh coins each run: fresh challenges, so no signature cache helps
                const COutPoint o = FreshOut();
                const CPubKey pub = vProofKey[n].GetPubKey();
                pcoinsTip->AddCoin(o, Coin(CTxOut(COIN, GetScriptForDestination(pub.GetID())), nAsOf, false, false, false, uint256()), false);
                AttestProof p;
                p.outpoint = o;
                p.vchPubKey = FaV(pub);
                p.vchSig = FaSign(vProofKey[n], HouseAttestChallenge(h.houseID, nAsOf, hashAsOf, o));
                att.vProofs.push_back(p);
                att.amountReserves += COIN;
            }
            att.vApproverIndex = {0, 1};
            att.vApproverSig = {FaWrongSig(vApprover[0]), FaWrongSig(vApprover[1])};   // the third party can't sign
            CMutableTransaction mtx;
            mtx.nVersion = TRANSACTION_HOUSE_VERSION;
            mtx.nHouseOp = HOUSE_OP_ATTEST;
            mtx.nLockTime = (uint32_t)i;
            mtx.vin.push_back(CTxIn(Fund()));
            mtx.vout.emplace_back(fZeroFee ? COIN : COIN - 100000, FaP2PKH(0xa7));
            mtx.vchHousePayload = FaSer(att);
            return mtx;
        };
    };
    // Before the fee floor: the shape check's 64 proof-key parses, refused at the floor (what a zero-fee copy costs).
    Time("house ATTEST, 64 proofs, zero fee (pre-floor shape work only)", fnAttest(MAX_ATTEST_PROOFS, true), 7);
    Time("house ATTEST, third party, 1 proof, approvers wrong", fnAttest(1), 7);
    const FaResult r = Time("house ATTEST, third party, 64 proofs, approvers wrong", fnAttest(MAX_ATTEST_PROOFS), 7);
    Baseline(r.nBytes);
    Check();
}

// ---------------------------------------------------------------------------
// REGISTER. Every founding partner signs (the attacker's own keys: these ARE the op's authorizers, so the order is the
// rule's; the question is only the cost). 64 partners, signatures 1-63 valid, 64 wrong; the shape check parses 65 keys
// (64 partners and the redemption key) before the fee floor. A fresh class id each run gives a fresh declaration digest.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(family_a_cost_house_register_64_partners)
{
    LOCK(cs_main);
    const std::vector<CKey> vKey = Keys(MAX_HOUSE_PARTNERS);
    auto fnRegister = [&](bool fZeroFee, bool fOwnedPledge) {
        return [&, fZeroFee, fOwnedPledge](int i) {
        HouseRegister reg;
        reg.nTier = HOUSE_TIER_MULTI_PARTNER;
        reg.nThresholdM = 2;
        reg.strClassID = strprintf("costreg%d%d", i, nNext++);
        reg.nDenomMgGold = 1000;
        reg.vchRedemptionDestPK = FaV(vKey[0].GetPubKey());
        for (const CKey& k : vKey) {
            reg.vPartnerPubKey.push_back(FaV(k.GetPubKey()));
            reg.vPledgeAmount.push_back(HOUSE_MIN_PLEDGE);
        }
        const uint256 declDigest = HouseDeclarationDigest(reg, 0);
        for (size_t n = 0; n < vKey.size(); n++)
            reg.vPartnerSig.push_back(n + 1 < vKey.size() ? FaSign(vKey[n], HouseRegisterSigHash(declDigest, (uint32_t)n, HOUSE_MIN_PLEDGE))
                                                          : FaWrongSig(vKey[n]));
        CMutableTransaction mtx;
        mtx.nVersion = TRANSACTION_HOUSE_VERSION;
        mtx.nHouseOp = HOUSE_OP_REGISTER;
        mtx.vin.push_back(CTxIn(fOwnedPledge ? Fund(10 * COIN) : Unowned(10 * COIN)));
        const CScript escrow = HouseEscrowScript(HouseIDFromDeclaration(reg, 0));
        for (size_t n = 0; n < vKey.size(); n++)
            mtx.vout.emplace_back(HOUSE_MIN_PLEDGE, escrow);
        mtx.vout.emplace_back(10 * COIN - (CAmount)vKey.size() * HOUSE_MIN_PLEDGE - (fZeroFee ? 0 : 100000), FaP2PKH(0x7e));
        mtx.vchHousePayload = FaSer(reg);
        return mtx;
        };
    };
    Time("house REGISTER, 64 partners, zero fee (pre-floor shape work only)", fnRegister(true, false), 7);
    // Security 11-26: self-made partner keys are no standing, so REGISTER counts; the fix verifies every pledge input's
    // script before the partner signatures. Unowned pledge funding: must be refused cheaply then.
    const FaResult r = Time("house REGISTER, 64 partners, unowned pledge input, the last signature wrong", fnRegister(false, false), 7);
    // Owned pledge funding: the partner signatures run, and the failing one must score 100 (not counted for time).
    const FaResult rOwned = Time("house REGISTER, 64 partners, owned pledge input, the last signature wrong (DoS checked)",
                                 fnRegister(false, true), 5, false);
    ExpectDoS100(rOwned);
    Baseline(r.nBytes);
    Check();
}

// ---------------------------------------------------------------------------
// EXIT, third party, on the real clock and rates. The capital check (CapitalCapUnits -> HouseCapitalForChecks:
// the 30-day rate-day reads, then for every active partner a pass over every tranche, two clock reads per counted
// tranche, then the owed reads) runs before the partner's or approvers' signature. A normal house (3 partners, 1
// tranche each) and one built to the caps (64 partners x 64 pledge outpoints = 4,096 tranches; one TOPUP per block).
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(family_a_cost_house_exit_capital_before_signature)
{
    LOCK(cs_main);
    FaRealScope real;
    const std::vector<CKey> vSmall = Keys(3);
    const std::vector<CKey> vBig = Keys(MAX_HOUSE_PARTNERS);
    CHouse hSmall = SeedHouse(911, "costexitsmall", vSmall, 2, 1);
    CHouse hBig = SeedHouse(912, "costexitbig", vBig, 2, MAX_HOUSE_PLEDGE_OUTPOINTS);
    // testing 11-29 (run 7 #2): the tranches start at real heights (2 .. tip - 1, as TOPUPs over many blocks give), so each
    // ClockSince reads two records; at height 1 (11-26) it read one. The insider case needs notes above the capacity left
    // after the exit, so it is refused at the cap.
    {
        const uint32_t nSpan = (uint32_t)chainActive.Height() - 2;
        for (CHouse* p : {&hSmall, &hBig}) {
            for (size_t t = 0; t < p->vEscrowTranche.size(); t++)
                p->vEscrowTranche.Edit()[t].nStartHeight = 2 + (uint32_t)(t % nSpan);
            p->nRegisteredHeight = 2;
            p->nMintedUnits = 1000000000000ULL;   // 1,000 t: above any capacity here
            BOOST_REQUIRE(SideDBTestAccess::WriteHouse(*phousetree, *p));
        }
    }
    SeedRealClockAndRates({911, 912});
    auto fnExit = [&](const CHouse& h, const std::vector<CKey>& vKey) {
        return [&](int i) {
            HouseExit ex;
            ex.nHouseID = h.nHouseID;
            ex.nPartnerIndex = 1;
            ex.vchPartnerSig = FaWrongSig(vKey[1]);   // the third party can't sign
            CMutableTransaction mtx;
            mtx.nVersion = TRANSACTION_HOUSE_VERSION;
            mtx.nHouseOp = HOUSE_OP_EXIT;
            mtx.nLockTime = (uint32_t)i;
            mtx.vin.push_back(CTxIn(Fund()));
            mtx.vout.emplace_back(COIN - 100000, FaP2PKH(0xe1));
            mtx.vchHousePayload = FaSer(ex);
            return mtx;
        };
    };
    Time("house EXIT, third party, 3 partners x 1 tranche (real clock)", fnExit(hSmall, vSmall), 7);
    const FaResult r = Time("house EXIT, third party, 64 partners x 64 tranches (real clock)", fnExit(hBig, vBig), 7);
    // The insider: partner 1's own signature, refused at the cap after the capital read (bad-house-exit-cap, DoS 0).
    auto fnExitSigned = [&](const CHouse& h, const std::vector<CKey>& vKey) {
        return [&](int i) {
            HouseExit ex;
            ex.nHouseID = h.nHouseID;
            ex.nPartnerIndex = 1;
            CMutableTransaction mtx;
            mtx.nVersion = TRANSACTION_HOUSE_VERSION;
            mtx.nHouseOp = HOUSE_OP_EXIT;
            mtx.nLockTime = (uint32_t)i;
            mtx.vin.push_back(CTxIn(Fund()));
            mtx.vout.emplace_back(COIN - 100000, FaP2PKH(0xe2));
            mtx.vchHousePayload = FaSer(ex);   // Stage 0 C1: sign the finished tx
            ex.vchPartnerSig = FaSign(vKey[1], HouseExitSigHash(CTransaction(mtx), h.houseID));
            mtx.vchHousePayload = FaSer(ex);
            return mtx;
        };
    };
    const FaResult rs = Time("house EXIT, insider (partner-signed), 3 x 1 (real clock)", fnExitSigned(hSmall, vSmall), 7, false);
    const FaResult rb = Time("house EXIT, insider (partner-signed), 64 x 64 at real heights", fnExitSigned(hBig, vBig), 7, false);
    BOOST_CHECK_EQUAL(rs.strReason, "bad-house-exit-cap");
    BOOST_CHECK_EQUAL(rb.strReason, "bad-house-exit-cap");
    // The same big house with the unit tests' block clock: the clock reads are what the default hides.
    {
        g_fClockIsHeightForTests = true;
        UpdateClockIsHeight(true);
        Time("house EXIT, third party, 64 x 64 tranches (block clock, for scale)", fnExit(hBig, vBig), 7, false);
        g_fClockIsHeightForTests = false;
        UpdateClockIsHeight(false);
    }
    Baseline(r.nBytes);
    Check();
}

// ---------------------------------------------------------------------------
// MEMBER_ADD, insider (the house's own 24 approvers: the reads come after the signatures, so the order is the rule's;
// the question is the cost). A members-only house with 24 partners and M = 24; 256 new keyids; the last prior claims a
// record that isn't there, so every member read runs and the op is refused at the last.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(family_a_cost_house_member_add_insider)
{
    LOCK(cs_main);
    const std::vector<CKey> vKey = Keys(MAX_HOUSE_THRESHOLD);
    const CHouse h = SeedHouse(921, "costmember", vKey, MAX_HOUSE_THRESHOLD, 1, HOUSE_FLAG_MEMBERS_ONLY);
    // Security 11-26: work after a signature with standing (the house's approvers) doesn't count against the line; the
    // wrong-prior refusal depends on chain state, so it may stay at DoS 0. Measured for the record.
    const FaResult r = Time("house MEMBER_ADD, insider, 24 approvers, 256 entries, last prior wrong (standing: not counted)", [&](int i) {
        HouseMemberOp op;
        op.nHouseID = h.nHouseID;
        for (size_t n = 0; n < MAX_HOUSE_MEMBER_BATCH; n++) {
            const uint256 r256 = GetRandHash();
            op.vKeyID.push_back(uint160(std::vector<unsigned char>(r256.begin(), r256.begin() + 20)));
            HouseMemberPrior prior;
            if (n + 1 == MAX_HOUSE_MEMBER_BATCH) {
                prior.fPresent = 1;   // wrong: no such record
                prior.rec.nAddHeight = 5;
            }
            op.vPrior.push_back(prior);
        }
        op.nPrevCount = 0;
        CMutableTransaction mtx;
        mtx.nVersion = TRANSACTION_HOUSE_VERSION;
        mtx.nHouseOp = HOUSE_OP_MEMBER_ADD;
        mtx.nLockTime = (uint32_t)i;
        mtx.vin.push_back(CTxIn(Fund()));
        mtx.vout.emplace_back(COIN - 100000, FaP2PKH(0x3e));
        { CDataStream s0(SER_NETWORK, PROTOCOL_VERSION); s0 << op; mtx.vchHousePayload.assign(s0.begin(), s0.end()); }
        const uint256 sighash = HouseMemberSigHash(CTransaction(mtx), h.houseID);   // Stage 0 C1
        for (uint32_t n = 0; n < MAX_HOUSE_THRESHOLD; n++) {
            op.vApproverIndex.push_back(n);
            op.vApproverSig.push_back(FaSign(vKey[n], sighash));
        }
        mtx.vchHousePayload = FaSer(op);
        return mtx;
    }, 7, false);
    Baseline(r.nBytes);
    Check();
}

// ---------------------------------------------------------------------------
// The universal slot guard (validation.cpp ~2822-2840) walks the whole mempool (GetHouseStateKeys per pooled tx) for
// every slot-taking or status-reading incomer, after its family check. Not payload growth: pool growth. The incomer is
// a valid zero-reserve ATTEST by a house whose keys the test holds (refused only at its empty scriptSig); the pool is
// filled with addUnchecked: plain txs, then slot-taking ATTESTs of other houses.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(family_a_cost_house_slot_guard_scans_the_pool)
{
    LOCK(cs_main);
    const std::vector<CKey> vKey = Keys(3);
    const CHouse h = SeedHouse(931, "costslot", vKey, 2, 1, 0, 0);
    TestMemPoolEntryHelper entry;
    auto fnFillPlain = [&](size_t nTo) {
        while (mempool.size() < nTo) {
            CMutableTransaction mtx;
            mtx.nVersion = 2;
            mtx.vin.push_back(CTxIn(FreshOut()));
            mtx.vout.emplace_back(10000, FaP2PKH(0x91));
            const CTransaction tx(mtx);
            mempool.addUnchecked(tx.GetHash(), entry.Fee(1000).FromTx(tx));
        }
    };
    auto fnFillSlotTakers = [&](size_t nTo) {
        uint32_t nOther = 2000;
        while (mempool.size() < nTo) {
            HouseAttest att;
            att.nHouseID = nOther++;   // other houses: a slot each, never this one
            att.nSchemaVersion = 1;
            att.nAsOfHeight = 1;
            att.vApproverIndex = {0, 1};
            att.vApproverSig = {std::vector<unsigned char>(71, 0x30), std::vector<unsigned char>(71, 0x30)};
            CMutableTransaction mtx;
            mtx.nVersion = TRANSACTION_HOUSE_VERSION;
            mtx.nHouseOp = HOUSE_OP_ATTEST;
            mtx.vin.push_back(CTxIn(FreshOut()));
            mtx.vout.emplace_back(10000, FaP2PKH(0x92));
            mtx.vchHousePayload = FaSer(att);
            const CTransaction tx(mtx);
            mempool.addUnchecked(tx.GetHash(), entry.Fee(1000).FromTx(tx));
        }
    };
    auto fnProbe = [&](int i) { return ValidZeroAttest(h, vKey, i + 10 * (nNext % 1000)); };
    // Control at the same pool size: a plain v2 tx of the same size meets no FreeBank scan.
    auto fnPlain = [&](int i) {
        CMutableTransaction mtx;
        mtx.nVersion = 2;
        mtx.nLockTime = (uint32_t)i;
        mtx.vin.push_back(CTxIn(Fund()));
        mtx.vin.push_back(CTxIn(Unowned()));   // refused last, like the ATTEST probe
        mtx.vout.emplace_back(2 * COIN - 100000, FaP2PKH(0x5b));
        mtx.vout.emplace_back(1000, FaP2PKH(0x5c));
        return mtx;
    };
    Time("slot guard: valid ATTEST, empty pool", fnProbe, 7);
    fnFillPlain(10000);
    Time("slot guard: valid ATTEST, 10,000 plain txs pooled", fnProbe, 7);
    fnFillPlain(50000);
    Time("slot guard: valid ATTEST, 50,000 plain txs pooled", fnProbe, 7);
    Time("control: plain v2 incomer, 50,000 plain txs pooled", fnPlain, 7, false);
    mempool.clear();
    fnFillSlotTakers(50000);
    Time("slot guard: valid ATTEST, 50,000 other houses' ATTESTs pooled", fnProbe, 7);
    mempool.clear();
    Check();
}

// ---------------------------------------------------------------------------
// Run 7 #2 (testing 2026-11-29; Claude max run 7 on s1 v1.2.8). TOPUP takes any vout[0] > 0, so a house can hold
// 64 partners x 64 pledge outpoints = 4,096 ramp tranches. HouseCapitalForChecks walks partners x tranches and calls
// ClockSince per counted tranche: two ClockAt units reads each (ClockBlocksForChecks reads the record of h - 1, so a
// tranche starting at height 1 reads only one; the 11-26 EXIT probe above seeded every tranche there). At a Stressed
// house a SWAP computes the spread (GoldBrassageAmount -> GoldTillRatioBps -> HouseCapitalForChecks) before the holder's
// signature (validation.cpp:6169 vs 6171), and a till of 0 refuses it there, bad-note-swap-spread-owed, DoS 0.
// The clock here is rewritten to N = 4,200 blocks (a ClockAt record per height, 600 s apart) so each tranche can start
// at its own height, as one TOPUP per block gives; the checks run at height N + 1 on the tip units DB (in memory, as
// every side DB in this suite: a lower bound for a node's on-disk LevelDB). A measurement for security, not a gate.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(run7_2_tranche_capital_cost)
{
    LOCK(cs_main);
    FaRealScope real;
    static const uint32_t N = 4200;
    static const int64_t BASE = 300 * 86400;
    const int nHeight = (int)N + 1;
    const Consensus::GramParams& gp = Params().GetConsensus().GramAt(nHeight);

    const std::vector<CKey> vBig = Keys(MAX_HOUSE_PARTNERS);
    const std::vector<CKey> vSmall = Keys(3);
    CHouse hSmall = SeedHouse(931, "r7small", vSmall, 2, 1);
    CHouse h64 = SeedHouse(932, "r7x64", vBig, 2, 1);                                       // 64 partners x 1 tranche
    CHouse hSame = SeedHouse(933, "r7same", vBig, 2, MAX_HOUSE_PLEDGE_OUTPOINTS);           // 4,096 tranches, one start
    CHouse hDistinct = SeedHouse(934, "r7distinct", vBig, 2, MAX_HOUSE_PLEDGE_OUTPOINTS);   // 4,096, own starts
    BOOST_REQUIRE_EQUAL(hDistinct.vEscrowTranche.size(), (size_t)MAX_HOUSE_PARTNERS * MAX_HOUSE_PLEDGE_OUTPOINTS);
    // S1X-65 commit 2 (f68bd364): a TOPUP merges into a partner's young tranche, so a partner gains at most one tranche per
    // ramp period (180 days on main). What a house can reach: 64 partners x 3 tranches is about a year of top-ups, x 11
    // about five; 64 x 64 now takes ~31 years (kept as the old upper bound).
    CHouse hYear = SeedHouse(935, "r7year", vBig, 2, 3);
    CHouse hFive = SeedHouse(936, "r7five", vBig, 2, 11);
    for (CHouse* p : {&hYear, &hFive})
        for (size_t t = 0; t < p->vEscrowTranche.size(); t++)
            p->vEscrowTranche.Edit()[t].nStartHeight = (uint32_t)(2 + t);
    for (CEscrowTranche& tr : hSmall.vEscrowTranche.Edit()) tr.nStartHeight = 2;
    for (CEscrowTranche& tr : h64.vEscrowTranche.Edit()) tr.nStartHeight = 2;
    for (CEscrowTranche& tr : hSame.vEscrowTranche.Edit()) tr.nStartHeight = 2;
    for (size_t t = 0; t < hDistinct.vEscrowTranche.size(); t++)
        hDistinct.vEscrowTranche.Edit()[t].nStartHeight = (uint32_t)(2 + t);   // 2..4,097: a ClockAt key each
    for (CHouse* p : {&hSmall, &h64, &hSame, &hDistinct, &hYear, &hFive}) {
        p->nRegisteredHeight = 2;
        p->nLastAttestHeight = N - 5;
        BOOST_REQUIRE(SideDBTestAccess::WriteHouse(*phousetree, *p));
    }

    // The clock: a record per height 1..N and the chain clock at N; one rate post per house at N - 10.
    {
        CUnitsView v(punitsdb.get());
        for (uint32_t h = 1; h <= N; h++) {
            CClockAt at;
            at.nActive = at.nMono = BASE + (int64_t)h * 600;
            v.Put(ClockAtKey(h), at);
        }
        CChainClock clock;
        clock.nHeight = N;
        clock.nMonoTime = clock.nActiveTime = BASE + (int64_t)N * 600;
        v.Put(ChainClockKey(), clock);
        for (uint32_t nHouse : {931u, 932u, 933u, 934u, 935u, 936u}) {
            std::string strReject;
            BOOST_REQUIRE_MESSAGE(ApplyHouseRatePost(v, nHouse, 100000, 101000, N - 10, BASE + (int64_t)(N - 10) * 600, gp,
                                                     strReject), "setup: rate post refused: " + strReject);
        }
        std::map<UnitsKey, UnitsSlot> mapChange, mapBefore;
        v.GetChanges(mapChange, mapBefore);
        BOOST_REQUIRE(SideDBTestAccess::WriteBlock(*punitsdb, mapChange, mapBefore, chainActive.Tip()->GetBlockHash()));
    }

    auto fnMedian = [](std::vector<int64_t> v) { std::sort(v.begin(), v.end()); return v[v.size() / 2]; };
    auto fnTimeCapital = [&](const std::string& strName, const CHouse& h) {
        std::vector<int64_t> v;
        CHouseCapital cap;
        for (int i = 0; i < 15; i++) {
            TestDamageWatch watch;
            const int64_t t0 = GetTimeMicros();
            const bool fOk = HouseCapitalForChecks(h, nHeight, 0, cap);
            v.push_back(GetTimeMicros() - t0);
            BOOST_REQUIRE_MESSAGE(fOk && cap.nCapacityMg > 0, "run 7 #2: HouseCapitalForChecks failed for " + strName);
            BOOST_REQUIRE_MESSAGE(!watch.Seen(), "run 7 #2: a clock record was missing for " + strName);
        }
        BOOST_TEST_MESSAGE(strprintf("run 7 #2: HouseCapitalForChecks, %-44s %6d us median (%u tranches)", strName,
                                     fnMedian(v), (unsigned)h.vEscrowTranche.size()));
        return fnMedian(v);
    };
    fnTimeCapital("3 partners x 1 tranche", hSmall);
    fnTimeCapital("64 partners x 1 tranche", h64);
    fnTimeCapital("64 x 64, one start height", hSame);
    fnTimeCapital("64 x 64, a start height each", hDistinct);
    fnTimeCapital("64 x 3 (a year of top-ups, merged)", hYear);
    fnTimeCapital("64 x 11 (five years, merged)", hFive);
    // For scale: the unit tests' block clock (no clock reads), the 4,096-tranche loop alone.
    {
        g_fClockIsHeightForTests = true;
        UpdateClockIsHeight(true);
        fnTimeCapital("64 x 64, block clock (loop only)", hDistinct);
        g_fClockIsHeightForTests = false;
        UpdateClockIsHeight(false);
    }

    // The SWAP probe at a Stressed house (a live protest at N - 5; till 0, so the spread is owed): CheckNoteOperation
    // as ATMP calls it (fMempool), timed alone. A plain tx runs none of it, so this is the cost over a plain tx.
    auto fnSwapProbe = [&](const std::string& strName, CHouse h, bool fGoodSig = true) {
        h.nMintedUnits = 1000000;
        h.nProtestOpen = 1;
        h.nProtestHeight = N - 5;
        BOOST_REQUIRE_MESSAGE(HouseEffectiveStatus(h, nHeight) == HOUSE_STATUS_STRESSED, "setup: not Stressed: " + strName);
        CKey keyHolder;
        keyHolder.MakeNewKey(true);
        const uint64_t U = 10000;
        std::vector<int64_t> v;
        std::string strReason;
        int nDoS = -1;
        for (int i = 0; i < 15; i++) {
            NoteSwap sw;
            sw.nHouseID = h.nHouseID;
            sw.nUnits = U;
            sw.vchHolderPubKey = FaV(keyHolder.GetPubKey());
            sw.nChainID = 1;
            sw.vchContract = std::vector<unsigned char>(20, 0xc7);
            sw.vchEthAddress = std::vector<unsigned char>(20, 0xe7);
            sw.hashLock = GetRandHash();
            sw.vchPayoutScript = std::vector<unsigned char>(25, 0x76);
            CMutableTransaction mtx;
            mtx.nVersion = TRANSACTION_NOTE_VERSION;
            mtx.nNoteOp = NOTE_OP_SWAP;
            mtx.nLockTime = (uint32_t)i;
            mtx.vin.push_back(CTxIn(FreshOut()));
            mtx.vout.push_back(CTxOut(10000, FaP2PKH(0x5b)));
            mtx.vchNotePayload = FaSer(sw);   // Stage 0 C1: the holder signs the finished tx (its signature field empty)
            sw.vchHolderSig = fGoodSig ? FaSign(keyHolder, NoteSwapSigHash(CTransaction(mtx))) : FaWrongSig(keyHolder);
            mtx.vchNotePayload = FaSer(sw);
            const CTransaction tx(mtx);
            auto fnGetHouse = [&h](uint32_t id, CHouse& out) { if (id != h.nHouseID) return false; out = h; return true; };
            auto fnNoCoin = [](const COutPoint&, Coin&) { return false; };
            auto fnNoBlock = [](uint32_t, uint256&) { return false; };
            CValidationState state;
            CHouse houseOut;
            bool fChanged = false;
            TestDamageWatch watch;
            const int64_t t0 = GetTimeMicros();
            const bool fOk = CheckNoteOperation(tx, state, nHeight, U, fnGetHouse, fnNoCoin, fnNoCoin, fnNoBlock, houseOut,
                                                fChanged, OpPath::ATMP);
            v.push_back(GetTimeMicros() - t0);
            BOOST_REQUIRE_MESSAGE(!fOk, "run 7 #2: the SWAP probe was accepted (" + strName + ")");
            BOOST_REQUIRE_MESSAGE(!watch.Seen(), "run 7 #2: a clock record was missing (" + strName + ")");
            strReason = state.GetRejectReason();
            state.IsInvalid(nDoS);
            // RULE-A S3: the bad signature is refused in AUTH with no record read; the valid one walks the capital (a
            // SCAN read) only in WORK.
            const FaStages st = FaStages::Read();
            BOOST_CHECK(st.fStaged);
            BOOST_CHECK(st.counts.refusedAt == (fGoodSig ? OpStage::WORK : OpStage::AUTH));
            BOOST_CHECK_EQUAL(st.Before(OpStage::GUARD, OpReadKind::INDEX), 0u);
            BOOST_CHECK_EQUAL(st.Before(OpStage::WORK, OpReadKind::SCAN), 0u);
        }
        BOOST_TEST_MESSAGE(strprintf("run 7 #2: SWAP probe at a Stressed house, %s signature, %-26s %6d us median, refused %s, DoS %d",
                                     fGoodSig ? "valid" : "bad", strName, fnMedian(v), strReason, nDoS));
        // S1X-65 commit 1: the holder's signature first. A bad one is refused before the spread's capital read; a valid one
        // (the holder's own notes: standing) reaches the spread predicate and is refused there.
        BOOST_CHECK_EQUAL(strReason, fGoodSig ? "bad-note-swap-spread-owed" : "bad-note-swap-sig");
        if (fGoodSig)
            BOOST_CHECK_EQUAL(nDoS, 0);
        return fnMedian(v);
    };
    fnSwapProbe("3 partners x 1 tranche", hSmall);
    fnSwapProbe("64 x 64 tranches", hDistinct);
    fnSwapProbe("64 x 3 (a year, merged)", hYear);
    fnSwapProbe("64 x 11 (five years, merged)", hFive);
    {
        const int64_t nBad = fnSwapProbe("64 x 64 tranches", hDistinct, false);
        BOOST_TEST_MESSAGE(strprintf("run 7 #2: the bad-signature SWAP at the 64 x 64 house is refused in %d us, before any capital read", nBad));
    }

    // EXIT, the insider (partner 1's own signature), refused at the cap: CheckHouseOperation as ATMP calls it.
    auto fnExitProbe = [&](const std::string& strName, CHouse h, const std::vector<CKey>& vKey) {
        h.nMintedUnits = 1000000000000ULL;   // above any capacity here
        BOOST_REQUIRE_MESSAGE(HouseEffectiveStatus(h, nHeight) == HOUSE_STATUS_OPEN, "setup: not Open: " + strName);
        std::vector<int64_t> v;
        std::string strReason;
        for (int i = 0; i < 15; i++) {
            HouseExit ex;
            ex.nHouseID = h.nHouseID;
            ex.nPartnerIndex = 1;
            CMutableTransaction mtx;
            mtx.nVersion = TRANSACTION_HOUSE_VERSION;
            mtx.nHouseOp = HOUSE_OP_EXIT;
            mtx.nLockTime = (uint32_t)i;
            mtx.vin.push_back(CTxIn(FreshOut()));
            mtx.vout.emplace_back(COIN - 100000, FaP2PKH(0xe3));
            mtx.vchHousePayload = FaSer(ex);
            ex.vchPartnerSig = FaSign(vKey[1], HouseExitSigHash(CTransaction(mtx), h.houseID));
            mtx.vchHousePayload = FaSer(ex);
            const CTransaction tx(mtx);
            auto fnGetHouse = [&h](uint32_t id, CHouse& out) { if (id != h.nHouseID) return false; out = h; return true; };
            auto fnNoHash = [](const uint256&) { return false; };
            auto fnNoClass = [](const std::string&) { return false; };
            auto fnNoCoin = [](const COutPoint&, Coin&) { return false; };
            auto fnNoBlock = [](uint32_t, uint256&) { return false; };
            CValidationState state;
            CHouse houseOut;
            TestDamageWatch watch;
            const int64_t t0 = GetTimeMicros();
            const bool fOk = CheckHouseOperation(tx, state, nHeight, fnGetHouse, fnNoHash, fnNoClass, fnNoCoin, fnNoBlock,
                                                 houseOut, OpPath::ATMP);
            v.push_back(GetTimeMicros() - t0);
            BOOST_REQUIRE_MESSAGE(!fOk, "run 7 #2: the EXIT probe was accepted (" + strName + ")");
            BOOST_REQUIRE(!watch.Seen());
            strReason = state.GetRejectReason();
        }
        BOOST_TEST_MESSAGE(strprintf("run 7 #2: EXIT probe, insider, %-38s %6d us median, refused %s", strName, fnMedian(v),
                                     strReason));
        BOOST_CHECK_EQUAL(strReason, "bad-house-exit-cap");
    };
    fnExitProbe("3 partners x 1 tranche", hSmall, vSmall);
    fnExitProbe("64 x 64 tranches", hDistinct, vBig);
    fnExitProbe("64 x 3 (a year, merged)", hYear, vBig);
    fnExitProbe("64 x 11 (five years, merged)", hFive, vBig);

    // MINT with no reserve proofs, the approvers' (M = 2) signatures valid: the capital cap passes, the till cap (a second
    // capital read) refuses it, bad-note-mint-under-reserved (DoS 0 on the mempool path, UF4-1).
    auto fnMintProbe = [&](const std::string& strName, const CHouse& h, const std::vector<CKey>& vKey) {
        BOOST_REQUIRE_MESSAGE(HouseEffectiveStatus(h, nHeight) == HOUSE_STATUS_OPEN, "setup: not Open: " + strName);
        CKey keyHolder;
        keyHolder.MakeNewKey(true);
        std::vector<int64_t> v;
        std::string strReason;
        for (int i = 0; i < 15; i++) {
            NoteMint mint;
            mint.nHouseID = h.nHouseID;
            mint.vUnits.push_back(1000);
            CMutableTransaction mtx;
            mtx.nVersion = TRANSACTION_NOTE_VERSION;
            mtx.nNoteOp = NOTE_OP_MINT;
            mtx.nLockTime = (uint32_t)i;
            mtx.vin.push_back(CTxIn(FreshOut()));
            mtx.vout.push_back(CTxOut(NOTE_DUST_VALUE, NoteScriptForPubKey(FaV(keyHolder.GetPubKey()))));
            mtx.vchNotePayload = FaSer(mint);   // Stage 0 C1: the approvers sign the finished tx
            const uint256 sighash = NoteMintSigHash(CTransaction(mtx), h.houseID);
            for (uint32_t a = 0; a < h.nThresholdM; a++) {
                mint.vApproverIndex.push_back(a);
                mint.vApproverSig.push_back(FaSign(vKey[a], sighash));
            }
            mtx.vchNotePayload = FaSer(mint);
            const CTransaction tx(mtx);
            auto fnGetHouse = [&h](uint32_t id, CHouse& out) { if (id != h.nHouseID) return false; out = h; return true; };
            auto fnNoCoin = [](const COutPoint&, Coin&) { return false; };
            auto fnNoBlock = [](uint32_t, uint256&) { return false; };
            CValidationState state;
            CHouse houseOut;
            bool fChanged = false;
            TestDamageWatch watch;
            const int64_t t0 = GetTimeMicros();
            const bool fOk = CheckNoteOperation(tx, state, nHeight, 0, fnGetHouse, fnNoCoin, fnNoCoin, fnNoBlock, houseOut,
                                                fChanged, OpPath::ATMP);
            v.push_back(GetTimeMicros() - t0);
            BOOST_REQUIRE_MESSAGE(!fOk, "run 7 #2: the MINT probe was accepted (" + strName + ")");
            BOOST_REQUIRE(!watch.Seen());
            strReason = state.GetRejectReason();
            // RULE-A S3: the approvers verify in AUTH before any record read; the caps (SCAN reads) only in WORK.
            const FaStages st = FaStages::Read();
            BOOST_CHECK(st.fStaged);
            BOOST_CHECK(st.counts.refusedAt == OpStage::WORK);
            BOOST_CHECK_EQUAL(st.Before(OpStage::GUARD, OpReadKind::INDEX), 0u);
            BOOST_CHECK_EQUAL(st.Before(OpStage::WORK, OpReadKind::SCAN), 0u);
        }
        BOOST_TEST_MESSAGE(strprintf("run 7 #2: MINT probe, approvers valid, %-32s %6d us median, refused %s", strName,
                                     fnMedian(v), strReason));
        BOOST_CHECK_EQUAL(strReason, "bad-note-mint-under-reserved");
    };
    // DISCOUNT (testing 11-29, S1X-65's master-merge condition): the seller's and the approvers' (M = 2) signatures
    // valid, no reserve proofs: the capital cap passes, the till cap (a second capital read today) refuses it,
    // bad-bill-discount-reserve-cap. CheckBillOperation as ATMP calls it.
    auto fnDiscountProbe = [&](const std::string& strName, const CHouse& h, const std::vector<CKey>& vKey) {
        BOOST_REQUIRE_MESSAGE(HouseEffectiveStatus(h, nHeight) == HOUSE_STATUS_OPEN, "setup: not Open: " + strName);
        CKey keySeller, keyDrawer, keyAcceptor;
        keySeller.MakeNewKey(true); keyDrawer.MakeNewKey(true); keyAcceptor.MakeNewKey(true);
        CBill bill;
        bill.nBillID = 77;
        bill.billID = GetRandHash();
        bill.amount = 40000000;
        bill.amountEscrow = 8000000;
        bill.nIssuedHeight = (uint32_t)nHeight - 10;
        bill.nMaturityHeight = (uint32_t)nHeight + 300;   // the term plus grace within regtest's collect window (600)
        bill.nGraceBlocks = 50;
        bill.vchDrawerPubKey = FaV(keyDrawer.GetPubKey());
        bill.vchAcceptorPubKey = FaV(keyAcceptor.GetPubKey());
        bill.vchHolderPubKey = FaV(keySeller.GetPubKey());
        bill.status = BILL_STATUS_ACTIVE;
        bill.nOwnerHouseID = 0;
        std::vector<int64_t> v;
        std::string strReason;
        for (int i = 0; i < 15; i++) {
            BillDiscount d;
            d.nBillID = bill.nBillID;
            d.nHouseID = h.nHouseID;
            d.amountPrice = 1000;
            d.amountFace = bill.amount;
            d.nBillMaturityHeight = bill.nMaturityHeight;
            d.nNoteOutputs = 1;
            d.vUnits.push_back(1000);
            d.vchCustodyPubKey = h.vchRedemptionDestPK;
            d.nExpiryHeight = (uint32_t)nHeight + 100;
            d.nPrevMintedUnits = h.nMintedUnits;
            d.nPrevLoanBookFace = h.nLoanBookFace;
            d.nPrevLoanWtMatHi = h.nLoanWtMatHi;
            d.nPrevLoanWtMatLo = h.nLoanWtMatLo;
            d.endorsement.vchFrom = bill.vchHolderPubKey;
            d.endorsement.vchTo = h.vchRedemptionDestPK;
            d.endorsement.nAtHeight = (uint32_t)nHeight;
            d.endorsement.vchSig = FaSign(keySeller, BillEndorseSigHash(bill.billID, d.endorsement.vchFrom, d.endorsement.vchTo,
                                                                        d.endorsement.nAtHeight, (uint32_t)bill.vEndorsement.size()));
            CMutableTransaction mtx;
            mtx.nVersion = TRANSACTION_BILL_VERSION;
            mtx.nBillOp = BILL_OP_DISCOUNT;
            mtx.nLockTime = (uint32_t)i;
            mtx.vin.push_back(CTxIn(FreshOut()));   // the title coin
            mtx.vin.push_back(CTxIn(FreshOut()));   // plain funding
            mtx.vout.push_back(CTxOut(BILL_TITLE_VALUE, BillScriptForPubKey(h.vchRedemptionDestPK)));
            mtx.vout.push_back(CTxOut(NOTE_DUST_VALUE, BillScriptForPubKey(bill.vchHolderPubKey)));
            mtx.vchBillPayload = FaSer(d);   // Stage 0 C1: both authorities sign the finished tx
            const uint256 sighash = BillDiscountSigHash(CTransaction(mtx), bill.billID, h.houseID);
            d.vchSellerSig = FaSign(keySeller, BillDiscountSellerSigHash(sighash, d.endorsement));
            for (uint32_t a = 0; a < h.nThresholdM; a++) {
                d.vApproverIndex.push_back(a);
                d.vApproverSig.push_back(FaSign(vKey[a], sighash));
            }
            mtx.vchBillPayload = FaSer(d);
            const CTransaction tx(mtx);
            auto fnGetBill = [&bill](uint32_t id, CBill& out) { if (id != bill.nBillID) return false; out = bill; return true; };
            auto fnNoBillHash = [](const uint256&) { return false; };
            auto fnGetHouse = [&h](uint32_t id, CHouse& out) { if (id != h.nHouseID) return false; out = h; return true; };
            auto fnNoCoin = [](const COutPoint&, Coin&) { return false; };
            auto fnNoBlock = [](uint32_t, uint256&) { return false; };
            CValidationState state;
            CBill billOut;
            CHouse houseOut;
            bool fChanged = false;
            TestDamageWatch watch;
            const int64_t t0 = GetTimeMicros();
            const bool fOk = CheckBillOperation(tx, state, nHeight, 100000, fnGetBill, fnNoBillHash, fnGetHouse, fnNoCoin,
                                                fnNoBlock, billOut, houseOut, fChanged, OpPath::ATMP);
            v.push_back(GetTimeMicros() - t0);
            BOOST_REQUIRE_MESSAGE(!fOk, "run 7 #2: the DISCOUNT probe was accepted (" + strName + ")");
            BOOST_REQUIRE(!watch.Seen());
            strReason = state.GetRejectReason();
        }
        BOOST_TEST_MESSAGE(strprintf("run 7 #2: DISCOUNT probe, approvers valid, %-28s %6d us median, refused %s", strName,
                                     fnMedian(v), strReason));
        BOOST_CHECK_EQUAL(strReason, "bad-bill-discount-reserve-cap");
    };
    fnDiscountProbe("3 partners x 1 tranche", hSmall, vSmall);
    fnDiscountProbe("64 x 64 tranches", hDistinct, vBig);
    fnDiscountProbe("64 x 3 (a year, merged)", hYear, vBig);
    fnDiscountProbe("64 x 11 (five years, merged)", hFive, vBig);

    fnMintProbe("3 partners x 1 tranche", hSmall, vSmall);
    fnMintProbe("64 x 64 tranches", hDistinct, vBig);
    fnMintProbe("64 x 3 (a year, merged)", hYear, vBig);
    fnMintProbe("64 x 11 (five years, merged)", hFive, vBig);

    // NET: after every house's approvers, CheckSettleNetOperation runs GoldParEligible per house (validation.cpp ~8445):
    // one capital read each. Timed per house here (not a whole signed round); a round over k such houses pays k times this.
    auto fnNetPerHouse = [&](const std::string& strName, const CHouse& h) {
        std::vector<int64_t> v;
        for (int i = 0; i < 15; i++) {
            TestDamageWatch watch;
            const int64_t t0 = GetTimeMicros();
            (void)GoldParEligible(h, nHeight);
            v.push_back(GetTimeMicros() - t0);
            BOOST_REQUIRE(!watch.Seen());
        }
        BOOST_TEST_MESSAGE(strprintf("run 7 #2: NET, GoldParEligible per house, %-30s %6d us median", strName, fnMedian(v)));
    };
    fnNetPerHouse("3 partners x 1 tranche", hSmall);
    fnNetPerHouse("64 x 64 tranches", hDistinct);
    fnNetPerHouse("64 x 3 (a year, merged)", hYear);
    fnNetPerHouse("64 x 11 (five years, merged)", hFive);

    // GoldTillRatioBps alone at the Stressed 64 x 64 house (what the SWAP's spread predicate reaches).
    {
        CHouse h = hDistinct;
        h.nMintedUnits = 1000000;
        h.nProtestOpen = 1;
        h.nProtestHeight = N - 5;
        std::vector<int64_t> v;
        for (int i = 0; i < 15; i++) {
            const int64_t t0 = GetTimeMicros();
            (void)GoldTillRatioBps(h, nHeight);
            v.push_back(GetTimeMicros() - t0);
        }
        BOOST_TEST_MESSAGE(strprintf("run 7 #2: GoldTillRatioBps at the Stressed 64 x 64 house: %d us median", fnMedian(v)));
    }
    // The plain baseline for the record (ATMP on a plain v2 tx of the probe's size, refused at its unowned input).
    Baseline(200);
}

// ---------------------------------------------------------------------------
// Mempool batch, MP2-12 (security 12-09: High, raised on mempool pass 3 #2; testing 12-10). A house REGISTER's early
// script check (validation.cpp ~2152) runs EVERY input's script before AreInputsStandard, the sigop-cost cap, the
// weight cap and the 2,500 legacy-sigop cap (MAX_TX_LEGACY_SIGOPS), all of which upstream runs first. A P2SH input
// whose redeem script repeats `2DUP CHECKSIGVERIFY` (100 times, then CHECKSIG: 201 ops, the limit) makes one signature
// cost 101 legacy SignatureHash calls (no sighash cache; the signature cache skips only the ECDSA). The prober signs
// once per input; a new nLockTime is a new txid. The probe here: 60 such owned, validly signed P2SH inputs and 250
// outputs (6,060 sigops, over the 2,500 cap), a REGISTER whose last partner signature is wrong. Unit tests keep
// fRequireStandard (init never runs), so the plain baseline, a v2 tx with the same inputs and outputs, is refused at
// AreInputsStandard (101 > 15 P2SH sigops) before any script; nodes with -acceptnonstdtxn (regtest, beta) must refuse
// the probe at the unconditional caps (security: they are what bound beta and regtest). The rule: the probe costs under 1 ms more
// than the baseline (reported; enforced with FAMILY_A_COST_ENFORCE=1); hard limit 50 ms, far over the noise and far
// under master's cost. Both lines take the least of up to FA_MAX_ROUNDS rounds.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(mp2_12_register_checksig_heavy_inputs_refused_before_scripts)
{
    LOCK(cs_main);
    static const int N_IN = 60, N_REPEAT = 100, N_OUT = 250;
    CKey keyP2SH;
    keyP2SH.MakeNewKey(true);
    CScript redeem;
    for (int r = 0; r < N_REPEAT; r++)
        redeem << OP_2DUP << OP_CHECKSIGVERIFY;
    redeem << OP_CHECKSIG;
    BOOST_REQUIRE(redeem.size() <= MAX_SCRIPT_ELEMENT_SIZE);
    const CScript scriptP2SH = GetScriptForDestination(CScriptID(redeem));
    std::vector<COutPoint> vIn;
    for (int i = 0; i < N_IN; i++) {
        const COutPoint o(uint256S(strprintf("%x", 0x2c120000 + i)), 0);
        pcoinsTip->AddCoin(o, Coin(CTxOut(COIN, scriptP2SH), 1, false, false, false, uint256()), false);
        vIn.push_back(o);
    }
    auto fnSignP2SH = [&](CMutableTransaction& mtx) {
        const CTransaction txUnsigned(mtx);   // legacy sighash blanks every scriptSig, so one copy serves all inputs
        for (unsigned int i = 0; i < mtx.vin.size(); i++) {
            const uint256 hash = SignatureHash(redeem, txUnsigned, i, SIGHASH_ALL, COIN, SIGVERSION_BASE);
            std::vector<unsigned char> vchSig;
            BOOST_REQUIRE(keyP2SH.Sign(hash, vchSig));
            vchSig.push_back((unsigned char)SIGHASH_ALL);
            mtx.vin[i].scriptSig = CScript() << vchSig << ToByteVector(keyP2SH.GetPubKey())
                                             << std::vector<unsigned char>(redeem.begin(), redeem.end());
        }
    };
    const std::vector<CKey> vKey = Keys(2);
    auto fnOutputs = [&](CMutableTransaction& mtx, CAmount nLeft) {
        for (int n = 0; n < N_OUT; n++)
            mtx.vout.emplace_back(nLeft / N_OUT, FaP2PKH(0x12));
    };
    auto fnRegister = [&](int i) {
        HouseRegister reg;
        reg.nTier = HOUSE_TIER_MULTI_PARTNER;
        reg.nThresholdM = 2;
        reg.strClassID = strprintf("mp212reg%d%d", i, nNext++);
        reg.nDenomMgGold = 1000;
        reg.vchRedemptionDestPK = FaV(vKey[0].GetPubKey());
        for (const CKey& k : vKey) {
            reg.vPartnerPubKey.push_back(FaV(k.GetPubKey()));
            reg.vPledgeAmount.push_back(HOUSE_MIN_PLEDGE);
        }
        const uint256 declDigest = HouseDeclarationDigest(reg, 0);
        reg.vPartnerSig.push_back(FaSign(vKey[0], HouseRegisterSigHash(declDigest, 0, HOUSE_MIN_PLEDGE)));
        reg.vPartnerSig.push_back(FaWrongSig(vKey[1]));
        CMutableTransaction mtx;
        mtx.nVersion = TRANSACTION_HOUSE_VERSION;
        mtx.nHouseOp = HOUSE_OP_REGISTER;
        mtx.nLockTime = (uint32_t)i;
        for (const COutPoint& o : vIn)
            mtx.vin.push_back(CTxIn(o));
        const CScript escrow = HouseEscrowScript(HouseIDFromDeclaration(reg, 0));
        for (size_t n = 0; n < vKey.size(); n++)
            mtx.vout.emplace_back(HOUSE_MIN_PLEDGE, escrow);
        fnOutputs(mtx, N_IN * COIN - (CAmount)vKey.size() * HOUSE_MIN_PLEDGE - 10 * COIN);
        mtx.vchHousePayload = FaSer(reg);
        fnSignP2SH(mtx);
        return mtx;
    };
    auto fnPlain = [&](int i) {
        CMutableTransaction mtx;
        mtx.nVersion = 2;
        mtx.nLockTime = (uint32_t)(1000 + i);
        for (const COutPoint& o : vIn)
            mtx.vin.push_back(CTxIn(o));
        fnOutputs(mtx, N_IN * COIN - 10 * COIN);
        fnSignP2SH(mtx);
        return mtx;
    };
    // A round: three probes and three baselines, each a new txid (nLockTime from the run's index, counted on across
    // rounds). Rounds repeat while the least probe less the least baseline is over the line this run asserts.
    const int64_t nLine = FamilyACostEnforced() ? 1000 : 50000;
    FaResult rProbe, rPlain;
    int nRound = 0;
    const int nRounds = FaRounds([&] {
        const int nFirst = 3 * nRound;
        const FaResult p = Time("MP2-12: REGISTER, 60 P2SH inputs x 101 CHECKSIGs, 250 outputs",
                                [&](int i) { return fnRegister(nFirst + i); }, 3);
        const FaResult b = Time("MP2-12 baseline: plain v2, the same inputs and outputs",
                                [&](int i) { return fnPlain(nFirst + i); }, 3, false);
        if (nRound == 0 || p.nMin < rProbe.nMin)
            rProbe = p;
        if (nRound == 0 || b.nMin < rPlain.nMin)
            rPlain = b;
        nRound++;
    }, [&] { return rProbe.nMin - rPlain.nMin >= nLine; });
    const int64_t nOver = rProbe.nMin - rPlain.nMin;
    BOOST_TEST_MESSAGE("MP2-12: " << nOver << " us over the plain baseline (" << rProbe.nBytes << " bytes; refused "
                       << rProbe.strReason << " vs " << rPlain.strReason << "; " << nRounds << " round(s))");
    BOOST_CHECK_MESSAGE(nOver < 50000, "MP2-12: the REGISTER probe cost " << nOver << " us more than a plain tx of the same "
                        "shape before it was refused: its inputs' scripts ran before the caps (least of " << nRounds
                        << " round(s))");
    if (FamilyACostEnforced())
        BOOST_CHECK_MESSAGE(nOver < 1000, "MP2-12: " << nOver << " us over the plain baseline, over the 1 ms line (least of "
                            << nRounds << " round(s))");
}

// ---------------------------------------------------------------------------
// Mempool batch, SEC-12-09-1 (security 12-09: Medium, its own finding; pre-existing in the base; testing 12-10). Our
// CVE-2025-46598 port has Core's #32521 (the 2,500 legacy-sigop cap) but not #32473 (the per-input sighash cache) or
// #33105 (witness stripping detected without re-running scripts). A plain tx of 166 P2SH inputs x 15 CHECKSIGs
// (2,490 sigops, under the cap) with ~70 kB of outputs and a bad last signature runs every input's script, each
// CHECKSIG serialising the whole tx for its legacy sighash, is refused at DoS 0, and then runs them again in the
// stripped-witness check. Security's estimate: ~0.38 GB of SHA256, ~1.1 s on DEV per free probe; the two ports cut it
// about 15x. Timed beside MP2-12's probe (security's request). The bad signature is high-S: it fails only the standard
// LOW_S flag, so the refusal is non-mandatory at DoS 0 (a wrong-hash signature would score 100). The outputs are P2SH
// (no sigops), so the tx stays under the 16,000 sigop-cost line. The baseline: the same tx with the FIRST signature
// high-S (refused before any other script runs). Hard limit 250 ms over the baseline (testing's estimate: master is
// ~4x over it, the ports ~3x under it; to confirm with the fix), the least of up to FA_MAX_ROUNDS rounds.
// ---------------------------------------------------------------------------
/** The DER signature (no hash type) with S replaced by n - S: high-S, still valid ECDSA. */
static std::vector<unsigned char> Sec1291HighS(const std::vector<unsigned char>& vchDer)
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

BOOST_AUTO_TEST_CASE(sec_12_09_1_plain_tx_sighash_heavy_inputs)
{
    LOCK(cs_main);
    static const int N_IN = 166, N_REPEAT = 14, N_OUT = 2000;   // N_IN: the coins; the probe takes the most the count admits
    CKey keyP2SH;
    keyP2SH.MakeNewKey(true);
    CScript redeem;
    for (int r = 0; r < N_REPEAT; r++)
        redeem << OP_2DUP << OP_CHECKSIGVERIFY;
    redeem << OP_CHECKSIG;   // 15 sigops: MAX_P2SH_SIGOPS
    const CScript scriptP2SH = GetScriptForDestination(CScriptID(redeem));
    std::vector<COutPoint> vIn;
    for (int i = 0; i < N_IN; i++) {
        const COutPoint o(uint256S(strprintf("%x", 0x5ec10000 + i)), 0);
        pcoinsTip->AddCoin(o, Coin(CTxOut(COIN, scriptP2SH), 1, false, false, false, uint256()), false);
        vIn.push_back(o);
    }
    int nIn = N_IN;
    auto fnProbe = [&](int nBad, uint32_t nLock) {
        return [&, nBad, nLock](int i) {
            CMutableTransaction mtx;
            mtx.nVersion = 2;
            mtx.nLockTime = nLock + (uint32_t)i;
            for (int k = 0; k < nIn; k++)
                mtx.vin.push_back(CTxIn(vIn[k]));
            for (int n = 0; n < N_OUT; n++)   // 2,000 x 32 B: ~64 kB of P2SH outputs, no sigops
                mtx.vout.emplace_back((nIn - 1) * COIN / N_OUT, scriptP2SH);
            const CTransaction txUnsigned(mtx);
            for (unsigned int k = 0; k < mtx.vin.size(); k++) {
                const uint256 hash = SignatureHash(redeem, txUnsigned, k, SIGHASH_ALL, COIN, SIGVERSION_BASE);
                std::vector<unsigned char> vchSig;
                BOOST_REQUIRE(keyP2SH.Sign(hash, vchSig));
                if ((int)k == nBad)
                    vchSig = Sec1291HighS(vchSig);   // valid under the mandatory flags, refused by LOW_S
                vchSig.push_back((unsigned char)SIGHASH_ALL);
                mtx.vin[k].scriptSig = CScript() << vchSig << ToByteVector(keyP2SH.GetPubKey())
                                                 << std::vector<unsigned char>(redeem.begin(), redeem.end());
            }
            return mtx;
        };
    };
    // The signature-check count charges each signature operation the tx's digest bytes, so the pool refuses the
    // 166-input probe before any script runs (ban score 0). The probe is the most inputs the count admits.
    {
        const FaResult rFull = Time("the plain probe at 166 inputs", fnProbe(N_IN - 1, 900000), 1, false);
        BOOST_CHECK_MESSAGE(rFull.strReason == "bad-txns-too-many-sigchecks" && rFull.nDoS == 0,
                            "the plain probe at 166 inputs: " << rFull.strReason << ", ban score " << rFull.nDoS);
        CCoinsViewCache view(pcoinsTip.get());
        const auto fnAdmitted = [&](int n) {
            nIn = n;
            return GetTxCheckUnits(CTransaction(fnProbe(n - 1, 910000)(0)), view, STANDARD_SCRIPT_VERIFY_FLAGS) <=
                   MAX_TX_CHECK_UNITS;
        };
        int nLo = 1, nHi = N_IN;   // admitted, refused
        BOOST_REQUIRE(fnAdmitted(nLo) && !fnAdmitted(nHi));
        while (nHi - nLo > 1) {
            const int nMid = (nLo + nHi) / 2;
            (fnAdmitted(nMid) ? nLo : nHi) = nMid;
        }
        nIn = nLo;
        BOOST_TEST_MESSAGE("the plain probe takes " << nIn << " inputs (the most the signature-check count admits)");
        BOOST_REQUIRE(nIn > 1 && nIn < N_IN);
    }
    // A round: three probes and three baselines, each a new txid (nLockTime counted on across rounds: a repeated tx would
    // meet its valid signatures in the cache). Rounds repeat while the least probe less the least baseline is over the line.
    FaResult rLast, rFirst;
    int nRound = 0;
    const int nRounds = FaRounds([&] {
        const FaResult p = Time(strprintf("plain, %d P2SH inputs x 15 CHECKSIGs, last signature bad", nIn),
                                fnProbe(nIn - 1, 3 * nRound), 3, false);
        const FaResult b = Time("SEC-12-09-1 baseline: the same, first signature bad", fnProbe(0, 1000 + 3 * nRound), 3, false);
        if (nRound == 0 || p.nMin < rLast.nMin)
            rLast = p;
        if (nRound == 0 || b.nMin < rFirst.nMin)
            rFirst = b;
        nRound++;
    }, [&] { return rLast.nMin - rFirst.nMin >= 250000; });
    const int64_t nOver = rLast.nMin - rFirst.nMin;
    BOOST_TEST_MESSAGE("SEC-12-09-1: " << nOver << " us over the baseline (" << rLast.nBytes << " bytes; refused "
                       << rLast.strReason << ", DoS " << rLast.nDoS << "; " << nRounds << " round(s))");
    BOOST_CHECK_MESSAGE(rLast.strReason.find("non-mandatory-script-verify-flag") == 0 && rLast.nDoS == 0,
                        "SEC-12-09-1: the probe was refused " << rLast.strReason << " at DoS " << rLast.nDoS
                        << ", not at its high-S signature (a free refusal): the setup misses the path");
    BOOST_CHECK_MESSAGE(nOver < 250000, "SEC-12-09-1: a free plain probe cost " << nOver << " us of script work before "
                        "its refusal (no per-input sighash cache, or the scripts re-run for the witness-stripping check; least "
                        "of " << nRounds << " round(s))");
}

// ---------------------------------------------------------------------------
// SEC-12-10-1 (security 12-10, on the mempool batch's sighash cache; Low pending this number; testing 12-10). The cache
// keeps a hash state per input, script code and hash-type class, and the tree has no CONST_SCRIPTCODE, so a redeem
// script that puts OP_CODESEPARATOR between its CHECKSIGs gives each CHECKSIG its own script code: every one
// re-serialises the whole tx again, each with its own valid signature (no signature cache help). The probe, security's
// shape at the standard limits: a plain tx of 80 P2SH inputs, each redeem script `TUCK CHECKSIGVERIFY CODESEPARATOR`
// x 14 then CHECKSIG (15 sigops, the P2SH limit; 15 signatures and the key in a 1,173-byte scriptSig), P2SH outputs to
// ~99.5 kB, the very last signature high-S (non-mandatory, DoS 0; asserted). Baseline: the same tx with the first
// signature high-S. Security's estimate ~0.1 s. Reported only (no limit): security rates SEC-12-10-1 from the number.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(sec_12_10_1_codeseparator_defeats_the_sighash_cache)
{
    LOCK(cs_main);
    static const int N_IN = 80, N_STEP = 14, N_OUT = 64;
    CKey keyP2SH;
    keyP2SH.MakeNewKey(true);
    const std::vector<unsigned char> vchPub = ToByteVector(keyP2SH.GetPubKey());
    CScript redeem;
    for (int r = 0; r < N_STEP; r++)
        redeem << OP_TUCK << OP_CHECKSIGVERIFY << OP_CODESEPARATOR;
    redeem << OP_CHECKSIG;
    const CScript scriptP2SH = GetScriptForDestination(CScriptID(redeem));
    std::vector<COutPoint> vIn;
    for (int i = 0; i < N_IN; i++) {
        const COutPoint o(uint256S(strprintf("%x", 0x5ec11000 + i)), 0);
        pcoinsTip->AddCoin(o, Coin(CTxOut(COIN, scriptP2SH), 1, false, false, false, uint256()), false);
        vIn.push_back(o);
    }
    auto fnProbe = [&](bool fBadFirst, uint32_t nLock) {
        return [&, fBadFirst, nLock](int i) {
            CMutableTransaction mtx;
            mtx.nVersion = 2;
            mtx.nLockTime = nLock + (uint32_t)i;
            for (const COutPoint& o : vIn)
                mtx.vin.push_back(CTxIn(o));
            for (int n = 0; n < N_OUT; n++)
                mtx.vout.emplace_back((N_IN - 1) * COIN / N_OUT, scriptP2SH);
            const CTransaction txUnsigned(mtx);
            for (unsigned int k = 0; k < mtx.vin.size(); k++) {
                std::vector<std::vector<unsigned char>> vSig;   // vSig[s]: the s-th CHECKSIG's, script code from step s on
                for (int s = 0; s <= N_STEP; s++) {
                    const CScript scriptCode(redeem.begin() + 3 * s, redeem.end());
                    const uint256 hash = SignatureHash(scriptCode, txUnsigned, k, SIGHASH_ALL, COIN, SIGVERSION_BASE);
                    std::vector<unsigned char> vchSig;
                    BOOST_REQUIRE(keyP2SH.Sign(hash, vchSig));
                    const bool fBad = fBadFirst ? (k == 0 && s == 0) : (k + 1 == mtx.vin.size() && s == N_STEP);
                    if (fBad)
                        vchSig = Sec1291HighS(vchSig);
                    vchSig.push_back((unsigned char)SIGHASH_ALL);
                    vSig.push_back(vchSig);
                }
                CScript scriptSig;
                for (int s = N_STEP; s >= 0; s--)   // the first CHECKSIG's signature ends up just under the key
                    scriptSig << vSig[s];
                scriptSig << vchPub << std::vector<unsigned char>(redeem.begin(), redeem.end());
                mtx.vin[k].scriptSig = scriptSig;
            }
            return mtx;
        };
    };
    const FaResult rLast = Time("SEC-12-10-1: plain, 80 P2SH inputs x 15 CHECKSIGs split by CODESEPARATOR, last sig high-S",
                                fnProbe(false, 0), 3, false);
    const FaResult rFirst = Time("SEC-12-10-1 baseline: the same, first signature high-S", fnProbe(true, 1000), 3, false);
    const int64_t nOver = rLast.nMin - rFirst.nMin;
    BOOST_TEST_MESSAGE("SEC-12-10-1: " << nOver << " us over the baseline (" << rLast.nBytes << " bytes; refused "
                       << rLast.strReason << ", DoS " << rLast.nDoS << ")");
    BOOST_CHECK_MESSAGE(rLast.strReason.find("non-mandatory-script-verify-flag") == 0 && rLast.nDoS == 0,
                        "SEC-12-10-1: the probe was refused " << rLast.strReason << " at DoS " << rLast.nDoS
                        << ", not at its high-S signature (a free refusal): the setup misses the path");
    BOOST_CHECK_MESSAGE(rLast.nBytes <= 100000, "SEC-12-10-1 setup: " << rLast.nBytes << " bytes, over the standard size");
}

// ===========================================================================
// FR-1 RULE-A S7 (gateway docs/freebank/fr1/rulea_ban.md 3.1.4; rows MP1-24 with RAB-1 and RAB-30, RAB-27, MP6-18,
// MP2-26, CR2-23 with RAB-9). ATMP runs one input's script before any FreeBank work: the candidate, the first input
// whose scripts carry a sigop, counted from the scripts (the legacy part plus the witness part), not run. An op its
// spent coins authorize (a SCRIPT row: REGISTER here) needs that run to pass a signature check: with no candidate, or
// a candidate that passes with none, it is refused "early-input-no-signature" at 0, the first before any script. A
// REGISTER's identity is checked before the fee floors and any script. A refused tx's proof-coin reads leave
// pcoinsTip's cache. A block's script failure reads the same at every -par.
// ===========================================================================
namespace {

/** How a funding coin's script is built and spent. */
enum class S7Fund {
    P2PKH,                  // signed: a candidate that passes (1 + 0 sigops)
    P2PKH_BAD_SIG,          // a candidate whose run fails
    P2SH_P2WPKH,            // the 0.16 wallet's default (OUTPUT_TYPE_P2SH_SEGWIT): 0 + 1
    P2WPKH,                 // bare: 0 + 1
    P2SH_P2WSH_MULTI,       // a 1-of-2 CHECKMULTISIG witness script: 0 + 2
    P2WSH_MULTI,            // the same, bare
    P2SH_TRUE,              // no sigop: never a candidate
    P2SH_FALSE,             // no sigop, and fails if run: so its refusal shows it wasn't
    P2SH_HASH_LOOP,         // DUP HASH256 DROP x66 then OP_0: no sigop, fails if run
    P2WSH_HASH_LOOP,
    P2SH_P2WSH_HASH_LOOP,
    CHECKSIG_NOT,           // <key> CHECKSIG NOT spent with an empty signature: passes with no signature check passing
};

const char* S7FundName(S7Fund f)
{
    switch (f) {
    case S7Fund::P2PKH: return "P2PKH";
    case S7Fund::P2PKH_BAD_SIG: return "P2PKH, bad signature";
    case S7Fund::P2SH_P2WPKH: return "P2SH-P2WPKH";
    case S7Fund::P2WPKH: return "P2WPKH";
    case S7Fund::P2SH_P2WSH_MULTI: return "P2SH-P2WSH 1-of-2 multisig";
    case S7Fund::P2WSH_MULTI: return "P2WSH 1-of-2 multisig";
    case S7Fund::P2SH_TRUE: return "P2SH(OP_TRUE)";
    case S7Fund::P2SH_FALSE: return "P2SH(OP_0)";
    case S7Fund::P2SH_HASH_LOOP: return "P2SH hash loop";
    case S7Fund::P2WSH_HASH_LOOP: return "P2WSH hash loop";
    case S7Fund::P2SH_P2WSH_HASH_LOOP: return "P2SH-P2WSH hash loop";
    case S7Fund::CHECKSIG_NOT: return "P2SH CHECKSIG NOT";
    }
    return "?";
}

struct S7Verdict {
    bool fOk = false;
    std::string strReason;
    int nDoS = 0;
    bool fCorrupt = false;
    std::string strDebug;
};

S7Verdict S7Atmp(const CTransaction& tx, bool fBypass = false)
{
    CValidationState state;
    S7Verdict v;
    v.fOk = AcceptToMemoryPool(mempool, state, MakeTransactionRef(tx), nullptr, nullptr, fBypass, 0);
    state.IsInvalid(v.nDoS);
    v.strReason = state.GetRejectReason();
    v.fCorrupt = state.CorruptionPossible();
    return v;
}

/** One test's funding coins: each kind's script, its key and scripts in a keystore, and how each is spent. */
struct S7Coins {
    CBasicKeyStore ks;
    CKey key, key2;   // every signed kind's key; the multisig's second key
    int nNext = 0;
    struct Entry {
        CTxOut out;
        S7Fund kind;
        CScript redeem;   // the P2SH redeem script
        CScript ws;       // the witness script
    };
    std::map<COutPoint, Entry> mapCoin;

    S7Coins()
    {
        key.MakeNewKey(true);
        key2.MakeNewKey(true);
        ks.AddKey(key);
        ks.AddKey(key2);
    }
    static CScript HashLoop()
    {
        CScript s;
        for (int i = 0; i < 66; i++)   // 199 ops with the OP_0, under the 201 limit
            s << OP_DUP << OP_HASH256 << OP_DROP;
        return s << OP_0;
    }
    static CScript P2WSH(const CScript& ws)
    {
        uint256 h;
        CSHA256().Write(ws.data(), ws.size()).Finalize(h.begin());
        return CScript() << OP_0 << ToByteVector(h);
    }
    static CScript P2SH(const CScript& redeem) { return GetScriptForDestination(CScriptID(redeem)); }
    COutPoint Add(S7Fund kind, CAmount nValue, uint32_t nSalt = 0x57000000)
    {
        Entry e;
        e.kind = kind;
        const CPubKey pub = key.GetPubKey();
        CScript spk;
        switch (kind) {
        case S7Fund::P2PKH:
        case S7Fund::P2PKH_BAD_SIG: spk = GetScriptForDestination(pub.GetID()); break;
        case S7Fund::P2SH_P2WPKH: e.redeem = CScript() << OP_0 << ToByteVector(pub.GetID()); spk = P2SH(e.redeem); break;
        case S7Fund::P2WPKH: spk = CScript() << OP_0 << ToByteVector(pub.GetID()); break;
        case S7Fund::P2SH_P2WSH_MULTI:
            e.ws = CScript() << OP_1 << ToByteVector(pub) << ToByteVector(key2.GetPubKey()) << OP_2 << OP_CHECKMULTISIG;
            e.redeem = P2WSH(e.ws);
            spk = P2SH(e.redeem);
            break;
        case S7Fund::P2WSH_MULTI:
            e.ws = CScript() << OP_1 << ToByteVector(pub) << ToByteVector(key2.GetPubKey()) << OP_2 << OP_CHECKMULTISIG;
            spk = P2WSH(e.ws);
            break;
        case S7Fund::P2SH_TRUE: e.redeem = CScript() << OP_TRUE; spk = P2SH(e.redeem); break;
        case S7Fund::P2SH_FALSE: e.redeem = CScript() << OP_0; spk = P2SH(e.redeem); break;
        case S7Fund::P2SH_HASH_LOOP: e.redeem = HashLoop(); spk = P2SH(e.redeem); break;
        case S7Fund::P2WSH_HASH_LOOP: e.ws = HashLoop(); spk = P2WSH(e.ws); break;
        case S7Fund::P2SH_P2WSH_HASH_LOOP: e.ws = HashLoop(); e.redeem = P2WSH(e.ws); spk = P2SH(e.redeem); break;
        case S7Fund::CHECKSIG_NOT: e.redeem = CScript() << ToByteVector(pub) << OP_CHECKSIG << OP_NOT; spk = P2SH(e.redeem); break;
        }
        if (!e.redeem.empty())
            ks.AddCScript(e.redeem);
        if (!e.ws.empty())
            ks.AddCScript(e.ws);
        e.out = CTxOut(nValue, spk);
        const COutPoint o(uint256S(strprintf("%x", nSalt + ++nNext)), 0);
        pcoinsTip->AddCoin(o, Coin(e.out, 1, false, false, false, uint256()), false);
        mapCoin[o] = e;
        return o;
    }
    /** Spends every input of mtx that is one of these coins, as its kind is spent. Call after the outputs and payload. */
    void Spend(CMutableTransaction& mtx)
    {
        const std::vector<unsigned char> vchData(32, 0x5e);
        for (unsigned int i = 0; i < mtx.vin.size(); i++) {
            const auto it = mapCoin.find(mtx.vin[i].prevout);
            if (it == mapCoin.end())
                continue;
            const Entry& e = it->second;
            CTxIn& in = mtx.vin[i];
            switch (e.kind) {
            case S7Fund::P2PKH:
            case S7Fund::P2SH_P2WPKH:
            case S7Fund::P2WPKH:
            case S7Fund::P2SH_P2WSH_MULTI:
            case S7Fund::P2WSH_MULTI:
                BOOST_REQUIRE_MESSAGE(SignSignature(ks, e.out.scriptPubKey, mtx, i, e.out.nValue, SIGHASH_ALL), S7FundName(e.kind));
                break;
            case S7Fund::P2PKH_BAD_SIG: {
                std::vector<unsigned char> vchSig;
                BOOST_REQUIRE(key.Sign(GetRandHash(), vchSig));
                vchSig.push_back((unsigned char)SIGHASH_ALL);
                in.scriptSig = CScript() << vchSig << ToByteVector(key.GetPubKey());
                break;
            }
            case S7Fund::P2SH_TRUE:
            case S7Fund::P2SH_FALSE: in.scriptSig = CScript() << ToByteVector(e.redeem); break;
            case S7Fund::CHECKSIG_NOT: in.scriptSig = CScript() << std::vector<unsigned char>() << ToByteVector(e.redeem); break;
            case S7Fund::P2SH_HASH_LOOP: in.scriptSig = CScript() << vchData << ToByteVector(e.redeem); break;
            case S7Fund::P2WSH_HASH_LOOP:
                in.scriptWitness.stack = {vchData, std::vector<unsigned char>(e.ws.begin(), e.ws.end())};
                break;
            case S7Fund::P2SH_P2WSH_HASH_LOOP:
                in.scriptSig = CScript() << ToByteVector(e.redeem);
                in.scriptWitness.stack = {vchData, std::vector<unsigned char>(e.ws.begin(), e.ws.end())};
                break;
            }
        }
    }
};

/** A 2-partner REGISTER of class strClass on vIn (nIn in all): the minimum pledges to its escrow, change less nFee;
 *  every partner signature valid, or the last one wrong. Its inputs are spent by the caller (S7Coins::Spend). */
CMutableTransaction S7Register(const std::vector<CKey>& vKey, const std::string& strClass, const std::vector<COutPoint>& vIn,
                               CAmount nIn, bool fBadLast, CAmount nFee = 100000, HouseRegister* pReg = nullptr)
{
    HouseRegister reg;
    reg.nTier = HOUSE_TIER_MULTI_PARTNER;
    reg.nThresholdM = 2;
    reg.strClassID = strClass;
    reg.nDenomMgGold = 1000;
    reg.vchRedemptionDestPK = FaV(vKey[0].GetPubKey());
    for (const CKey& k : vKey) {
        reg.vPartnerPubKey.push_back(FaV(k.GetPubKey()));
        reg.vPledgeAmount.push_back(HOUSE_MIN_PLEDGE);
    }
    const uint256 declDigest = HouseDeclarationDigest(reg, 0);
    for (size_t n = 0; n < vKey.size(); n++)
        reg.vPartnerSig.push_back(fBadLast && n + 1 == vKey.size() ? FaWrongSig(vKey[n])
                                                                   : FaSign(vKey[n], HouseRegisterSigHash(declDigest, (uint32_t)n, HOUSE_MIN_PLEDGE)));
    CMutableTransaction mtx;
    mtx.nVersion = TRANSACTION_HOUSE_VERSION;
    mtx.nHouseOp = HOUSE_OP_REGISTER;
    for (const COutPoint& o : vIn)
        mtx.vin.push_back(CTxIn(o));
    const CScript escrow = HouseEscrowScript(HouseIDFromDeclaration(reg, 0));
    for (size_t n = 0; n < vKey.size(); n++)
        mtx.vout.emplace_back(HOUSE_MIN_PLEDGE, escrow);
    mtx.vout.emplace_back(nIn - (CAmount)vKey.size() * HOUSE_MIN_PLEDGE - nFee, FaP2PKH(0x57));
    mtx.vchHousePayload = FaSer(reg);
    if (pReg)
        *pReg = reg;
    return mtx;
}

const CAmount S7_COIN = 2 * HOUSE_MIN_PLEDGE + COIN;   // one coin funds a 2-partner REGISTER

/** The unit chain is short of segwit's activation on regtest, so ATMP refuses a tx with a witness "no-witness-yet"
 *  before any of this; -prematurewitness admits it, for one test. */
struct S7WitnessScope {
    S7WitnessScope() { gArgs.ForceSetArg("-prematurewitness", "1"); }
    ~S7WitnessScope() { gArgs.ForceSetArg("-prematurewitness", "0"); }
};

} // namespace

// MP1-24, RAB-1, RAB-30: the candidate and its signature, for a SCRIPT op (REGISTER, its last partner signature wrong:
// a REGISTER that gets past the early stage is refused there at 100).
BOOST_AUTO_TEST_CASE(rulea_s7_script_op_needs_a_signed_candidate)
{
    LOCK(cs_main);
    const S7WitnessScope witness;
    S7Coins coins;
    const std::vector<CKey> vKey = Keys(2);
    struct Row {
        std::vector<S7Fund> vFund;
        std::string strReason;   // the reason's start
        int nDoS;
    };
    const std::string PAST = "bad-house-register-sig", NOSIG = "early-input-no-signature";
    const std::vector<Row> vRow = {
        // A candidate that passes a signature check: on to the checker. RAB-30: the wallet default counts 0 + 1.
        {{S7Fund::P2PKH}, PAST, 100},
        {{S7Fund::P2SH_P2WPKH}, PAST, 100},
        {{S7Fund::P2WPKH}, PAST, 100},
        {{S7Fund::P2SH_P2WSH_MULTI}, PAST, 100},
        // No candidate: refused before any script. P2SH(OP_0) and the hash loops fail if run (mandatory, 100), so a 0
        // here shows none ran.
        {{S7Fund::P2SH_TRUE}, NOSIG, 0},
        {{S7Fund::P2SH_FALSE}, NOSIG, 0},
        {{S7Fund::P2SH_HASH_LOOP}, NOSIG, 0},
        {{S7Fund::P2WSH_HASH_LOOP}, NOSIG, 0},
        {{S7Fund::P2SH_P2WSH_HASH_LOOP}, NOSIG, 0},
        {{S7Fund::P2SH_FALSE, S7Fund::P2SH_HASH_LOOP, S7Fund::P2WSH_HASH_LOOP, S7Fund::P2SH_TRUE}, NOSIG, 0},
        // A candidate that passes with no signature check passing.
        {{S7Fund::CHECKSIG_NOT}, NOSIG, 0},
        // The candidate is the first input with a sigop: no-sigop coins before it are skipped (and not run), inputs
        // after it aren't reached.
        {{S7Fund::P2SH_FALSE, S7Fund::P2WSH_HASH_LOOP, S7Fund::P2PKH}, PAST, 100},
        {{S7Fund::CHECKSIG_NOT, S7Fund::P2PKH}, NOSIG, 0},
        {{S7Fund::P2PKH, S7Fund::P2SH_FALSE}, PAST, 100},
        {{S7Fund::P2PKH_BAD_SIG, S7Fund::P2PKH}, "mandatory-script-verify-flag-failed", 100},
    };
    int n = 0;
    for (const Row& row : vRow) {
        std::vector<COutPoint> vIn;
        std::string strFund;
        for (S7Fund f : row.vFund) {
            vIn.push_back(coins.Add(f, S7_COIN));
            strFund += std::string(strFund.empty() ? "" : ", ") + S7FundName(f);
        }
        CMutableTransaction mtx = S7Register(vKey, strprintf("s7cand%d", n++), vIn, (CAmount)vIn.size() * S7_COIN, true);
        coins.Spend(mtx);
        const S7Verdict v = S7Atmp(CTransaction(mtx));
        BOOST_CHECK_MESSAGE(!v.fOk && v.strReason.find(row.strReason) == 0 && v.nDoS == row.nDoS,
                            "S7 " << strFund << ": " << v.strReason << " (" << v.nDoS << "), expected " << row.strReason
                            << " (" << row.nDoS << ")");
    }
}

// MP1-24 and RAB-30's honest funding: a REGISTER from a P2PKH coin and one from the wallet default (P2SH-P2WPKH) are
// accepted; each again, from a cleared pool, when its candidate's signature check is a signature-cache hit (a hit counts).
// A PAYLOAD op (ATTEST) from coins with no candidate isn't refused for it: its own checker decides.
BOOST_AUTO_TEST_CASE(rulea_s7_honest_script_ops_accepted)
{
    LOCK(cs_main);
    const S7WitnessScope witness;
    S7Coins coins;
    int n = 0;
    for (S7Fund f : {S7Fund::P2PKH, S7Fund::P2SH_P2WPKH, S7Fund::P2WPKH, S7Fund::P2SH_P2WSH_MULTI}) {
        const std::vector<CKey> vKey = Keys(2);
        CMutableTransaction mtx = S7Register(vKey, strprintf("s7honest%d", n++), {coins.Add(f, S7_COIN)}, S7_COIN, false);
        coins.Spend(mtx);
        const CTransaction tx(mtx);
        const S7Verdict v = S7Atmp(tx);
        BOOST_CHECK_MESSAGE(v.fOk, "S7 honest REGISTER from " << S7FundName(f) << ": refused " << v.strReason << " (" << v.nDoS << ")");
        mempool.clear();
        const S7Verdict vAgain = S7Atmp(tx);
        BOOST_CHECK_MESSAGE(vAgain.fOk, "S7 honest REGISTER from " << S7FundName(f) << ", re-sent on a cache hit: refused "
                            << vAgain.strReason << " (" << vAgain.nDoS << ")");
        mempool.clear();
    }

    const std::vector<CKey> vApprover = Keys(3);
    const CHouse h = SeedHouse(971, "s7attest", vApprover, 2, 1, 0, 0);
    CMutableTransaction att = ValidZeroAttest(h, vApprover, 0);
    att.vin = {CTxIn(coins.Add(S7Fund::P2SH_FALSE, 2 * COIN)), CTxIn(coins.Add(S7Fund::P2SH_TRUE, COIN))};
    HouseAttest a;
    BOOST_REQUIRE(DecodeHousePayload(att.vchHousePayload, a));
    a.vApproverSig = {FaWrongSig(vApprover[0]), FaWrongSig(vApprover[1])};
    att.vchHousePayload = FaSer(a);
    coins.Spend(att);
    const S7Verdict v = S7Atmp(CTransaction(att));
    BOOST_CHECK_MESSAGE(!v.fOk && v.strReason != "early-input-no-signature" && v.strReason.find("bad-house-attest") == 0,
                        "S7 ATTEST (PAYLOAD) with no candidate: " << v.strReason << " (" << v.nDoS << ")");
}

// RAB-27: a REGISTER's identity is checked before the fee floors and any script, each at 0 with today's reason: the
// declared house id, the class id, the pool's identity index (also with bypass_limits, as a reorg's re-add). Each probe
// is funded by a coin whose script fails if run (100), so its 0 shows no script ran. A bad partner signature beside a
// bad pledge script that isn't the candidate now reports the signature, at 100.
BOOST_AUTO_TEST_CASE(rulea_s7_register_identity_before_floors_and_scripts)
{
    LOCK(cs_main);
    S7Coins coins;
    const std::vector<CKey> vKey = Keys(2);
    auto fnCheck = [](const S7Verdict& v, const std::string& strReason, int nDoS, const std::string& strWhat) {
        BOOST_CHECK_MESSAGE(!v.fOk && v.strReason == strReason && v.nDoS == nDoS,
                            "S7 " << strWhat << ": " << v.strReason << " (" << v.nDoS << "), expected " << strReason << " (" << nDoS << ")");
    };
    // The class id taken (a house of that class in the tree); with a fee, and with none (the floors come after).
    SeedHouse(972, "s7taken", Keys(1), 1, 1);
    for (CAmount nFee : {(CAmount)100000, (CAmount)0}) {
        CMutableTransaction mtx = S7Register(vKey, "s7taken", {coins.Add(S7Fund::P2PKH_BAD_SIG, S7_COIN)}, S7_COIN, false, nFee);
        coins.Spend(mtx);
        fnCheck(S7Atmp(CTransaction(mtx)), "bad-house-classid-taken", 0, strprintf("class id taken, fee %d", nFee));
    }
    // The declared house id taken: a house in the tree with this declaration's id (another class).
    {
        HouseRegister reg;
        CMutableTransaction mtx = S7Register(vKey, "s7dup", {coins.Add(S7Fund::P2PKH_BAD_SIG, S7_COIN)}, S7_COIN, false, 100000, &reg);
        CHouse h;
        h.nHouseID = 973;
        h.houseID = HouseIDFromDeclaration(reg, 0);
        h.nTier = HOUSE_TIER_BONDED_SOLO;
        h.nThresholdM = 1;
        h.strClassID = "s7dupother";
        h.nDenomMgGold = 1000;
        h.vchRedemptionDestPK = FaV(vKey[0].GetPubKey());
        h.status = HOUSE_STATUS_OPEN;
        h.nRegisteredHeight = 1;
        BOOST_REQUIRE(SideDBTestAccess::WriteHouse(*phousetree, h));
        coins.Spend(mtx);
        fnCheck(S7Atmp(CTransaction(mtx)), "bad-house-duplicate", 0, "declared house id taken");
    }
    // The pool's identity index: a pooled REGISTER of the class; a second of the class (other keys: another house id)
    // is refused at 0, with and without bypass_limits.
    {
        CMutableTransaction mtxPooled = S7Register(Keys(2), "s7pooled", {coins.Add(S7Fund::P2PKH, S7_COIN)}, S7_COIN, false);
        coins.Spend(mtxPooled);
        const S7Verdict vPooled = S7Atmp(CTransaction(mtxPooled));
        BOOST_REQUIRE_MESSAGE(vPooled.fOk, "S7 setup: the pooled REGISTER was refused " << vPooled.strReason);
        for (bool fBypass : {false, true}) {
            CMutableTransaction mtx = S7Register(vKey, "s7pooled", {coins.Add(S7Fund::P2PKH_BAD_SIG, S7_COIN)}, S7_COIN, false);
            coins.Spend(mtx);
            fnCheck(S7Atmp(CTransaction(mtx), fBypass), "house-op-in-mempool", 0,
                    strprintf("class id pooled, bypass_limits %d", fBypass));
        }
        mempool.clear();
    }
    // A bad partner signature and a bad pledge script that isn't the candidate: one run (the candidate's), then the
    // partner signature at 100 (state-free). Every input ran first before, and the pledge's script failure was reported.
    {
        CMutableTransaction mtx = S7Register(vKey, "s7badpledge", {coins.Add(S7Fund::P2PKH, S7_COIN), coins.Add(S7Fund::P2PKH_BAD_SIG, S7_COIN)},
                                             2 * S7_COIN, true);
        coins.Spend(mtx);
        fnCheck(S7Atmp(CTransaction(mtx)), "bad-house-register-sig", 100, "bad partner signature, bad pledge script after the candidate");
    }
}

// MP6-18: a tx sent without a witness that spends a witness program gets the same reason, score and corruption flag
// from the early run as from ATMP's late path (CheckInputs): a REGISTER (early) and a plain tx (late) from the same
// kind of coin, witness stripped.
BOOST_AUTO_TEST_CASE(rulea_s7_witness_stripped_scores_early_as_late)
{
    LOCK(cs_main);
    S7Coins coins;
    int n = 0;
    for (S7Fund f : {S7Fund::P2WPKH, S7Fund::P2SH_P2WPKH}) {
        CMutableTransaction early = S7Register(Keys(2), strprintf("s7strip%d", n++), {coins.Add(f, S7_COIN)}, S7_COIN, false);
        coins.Spend(early);
        for (CTxIn& in : early.vin)
            in.scriptWitness.SetNull();
        CMutableTransaction late;
        late.nVersion = 2;
        late.vin.push_back(CTxIn(coins.Add(f, S7_COIN)));
        late.vout.emplace_back(S7_COIN - 100000, FaP2PKH(0x58));
        coins.Spend(late);
        for (CTxIn& in : late.vin)
            in.scriptWitness.SetNull();
        const S7Verdict vEarly = S7Atmp(CTransaction(early)), vLate = S7Atmp(CTransaction(late));
        BOOST_TEST_MESSAGE("S7 witness stripped, " << S7FundName(f) << ": early " << vEarly.strReason << " (" << vEarly.nDoS
                           << ", corruption " << vEarly.fCorrupt << "), late " << vLate.strReason << " (" << vLate.nDoS
                           << ", corruption " << vLate.fCorrupt << ")");
        BOOST_CHECK(!vEarly.fOk && !vLate.fOk);
        BOOST_CHECK_EQUAL(vEarly.strReason, vLate.strReason);
        BOOST_CHECK_EQUAL(vEarly.nDoS, vLate.nDoS);
        BOOST_CHECK(vEarly.fCorrupt && vLate.fCorrupt);
        BOOST_CHECK(vEarly.strReason.find("script-verify-flag") != std::string::npos);
    }
}

// S7-1 (security 12-25, S7 review): a SCRIPT op whose keyed inputs are all P2WSH or P2SH-P2WSH, sent with its witness
// stripped, has no early candidate (its sigops are counted from the witness script, which was on the stripped stack). Its
// "early-input-no-signature" is corruption possible, so the stripped txid isn't remembered as rejected
// (net_processing's recentRejects), and the witnessed copy, the same txid, is accepted at the same tip. A no-sigop
// witness script sent with its witness stays a plain refusal.
BOOST_AUTO_TEST_CASE(rulea_s7_stripped_p2wsh_register_corruption_possible)
{
    LOCK(cs_main);
    const S7WitnessScope witness;
    S7Coins coins;
    int n = 0;
    for (S7Fund f : {S7Fund::P2WSH_MULTI, S7Fund::P2SH_P2WSH_MULTI}) {
        CMutableTransaction mtx = S7Register(Keys(2), strprintf("s7wsh%d", n++), {coins.Add(f, S7_COIN)}, S7_COIN, false);
        coins.Spend(mtx);
        CMutableTransaction stripped(mtx);
        for (CTxIn& in : stripped.vin)
            in.scriptWitness.SetNull();
        BOOST_REQUIRE(CTransaction(stripped).GetHash() == CTransaction(mtx).GetHash());
        const S7Verdict vStripped = S7Atmp(CTransaction(stripped));
        BOOST_CHECK_MESSAGE(!vStripped.fOk && vStripped.strReason == "early-input-no-signature" && vStripped.nDoS == 0 &&
                            vStripped.fCorrupt, "S7-1 stripped REGISTER from " << S7FundName(f) << ": " << vStripped.strReason
                            << " (" << vStripped.nDoS << ", corruption " << vStripped.fCorrupt << ")");
        const S7Verdict vFull = S7Atmp(CTransaction(mtx));
        BOOST_CHECK_MESSAGE(vFull.fOk, "S7-1 witnessed REGISTER from " << S7FundName(f) << ": refused " << vFull.strReason
                            << " (" << vFull.nDoS << ")");
        mempool.clear();
    }
    CMutableTransaction probe = S7Register(Keys(2), "s7wshloop", {coins.Add(S7Fund::P2WSH_HASH_LOOP, S7_COIN)}, S7_COIN, false);
    coins.Spend(probe);
    const S7Verdict vProbe = S7Atmp(CTransaction(probe));
    BOOST_CHECK_MESSAGE(!vProbe.fOk && vProbe.strReason == "early-input-no-signature" && vProbe.nDoS == 0 && !vProbe.fCorrupt,
                        "S7-1 witnessed hash-loop REGISTER: " << vProbe.strReason << " (" << vProbe.nDoS << ", corruption "
                        << vProbe.fCorrupt << ")");
}

// MP2-26: ATMP's proof-coin reads leave pcoinsTip's cache as they found it when the tx is refused. An ATTEST with
// valid approvers and eight reserve proofs, the last coin missing (refused after reading the other seven), with every
// coin flushed out of the cache first.
BOOST_AUTO_TEST_CASE(rulea_s7_refused_proof_reads_leave_the_coin_cache)
{
    LOCK(cs_main);
    static const size_t N_PROOF = 8;
    const std::vector<CKey> vApprover = Keys(3);
    const CHouse h = SeedHouse(974, "s7proofs", vApprover, 2, 1, 0, 0);
    const uint32_t nAsOf = (uint32_t)chainActive.Height();
    const uint256 hashAsOf = chainActive[nAsOf]->GetBlockHash();
    CMutableTransaction mtx = ValidZeroAttest(h, vApprover, 0);
    HouseAttest att;
    BOOST_REQUIRE(DecodeHousePayload(mtx.vchHousePayload, att));
    att.vApproverIndex.clear();
    att.vApproverSig.clear();
    for (size_t n = 0; n < N_PROOF; n++) {
        CKey k;
        k.MakeNewKey(true);
        const COutPoint o = FreshOut();
        if (n + 1 < N_PROOF)   // the last proof names a coin that doesn't exist
            pcoinsTip->AddCoin(o, Coin(CTxOut(COIN, GetScriptForDestination(k.GetPubKey().GetID())), nAsOf, false, false, false, uint256()), false);
        AttestProof p;
        p.outpoint = o;
        p.vchPubKey = FaV(k.GetPubKey());
        p.vchSig = FaSign(k, HouseAttestChallenge(h.houseID, nAsOf, hashAsOf, o));
        att.vProofs.push_back(p);
        att.amountReserves += COIN;
    }
    mtx.vin.pop_back();   // the fund alone: no unowned coin
    mtx.vout[0].nValue = COIN - 100000;
    mtx.vchHousePayload = FaSer(att);
    const uint256 sighash = HouseAttestSigHash(CTransaction(mtx), h.houseID);
    for (uint32_t i = 0; i < h.nThresholdM; i++) {
        att.vApproverIndex.push_back(i);
        att.vApproverSig.push_back(FaSign(vApprover[i], sighash));
    }
    mtx.vchHousePayload = FaSer(att);
    SignOwned(mtx);
    BOOST_REQUIRE(pcoinsTip->Flush());
    const unsigned int nBefore = pcoinsTip->GetCacheSize();
    const S7Verdict v = S7Atmp(CTransaction(mtx));
    BOOST_TEST_MESSAGE("S7 proof reads: refused " << v.strReason << " (" << v.nDoS << "); cache " << nBefore << " -> "
                       << pcoinsTip->GetCacheSize() << " coins");
    BOOST_CHECK_MESSAGE(!v.fOk && v.strReason.find("-coin-missing") != std::string::npos,
                        "S7 proof reads setup: refused " << v.strReason << ", not at the missing coin");
    BOOST_CHECK_EQUAL(pcoinsTip->GetCacheSize(), nBefore);
}

// CR2-23 and RAB-9: a block's script failure reads the same at -par=1 (inline, nScriptCheckThreads 0) as with script
// threads: "block-validation-failed" at 100 (its debug message names the script error at -par=1). And when a later tx
// fails a check of its own (a missing input; a checker refusal), that later failure is the block's reason at both.
BOOST_AUTO_TEST_CASE(rulea_s7_block_script_failure_reads_the_same_at_every_par)
{
    S7Coins coins;
    std::vector<CKey> vApprover;
    CHouse h;
    CMutableTransaction txBad, txMissing, txChecker;
    {
        LOCK(cs_main);
        txBad.nVersion = 2;
        txBad.vin.push_back(CTxIn(coins.Add(S7Fund::P2PKH_BAD_SIG, COIN)));
        txBad.vout.emplace_back(COIN - 100000, FaP2PKH(0x59));
        coins.Spend(txBad);
        txMissing.nVersion = 2;
        txMissing.vin.push_back(CTxIn(FreshOut()));
        txMissing.vout.emplace_back(COIN, FaP2PKH(0x59));
        vApprover = Keys(3);
        h = SeedHouse(975, "s7block", vApprover, 2, 1, 0, 0);
        txChecker = ValidZeroAttest(h, vApprover, 0);
        txChecker.vin.pop_back();   // the fund alone: no unowned coin
        txChecker.vout[0].nValue = COIN - 100000;
        HouseAttest a;
        BOOST_REQUIRE(DecodeHousePayload(txChecker.vchHousePayload, a));
        a.vApproverSig = {FaWrongSig(vApprover[0]), FaWrongSig(vApprover[1])};
        txChecker.vchHousePayload = FaSer(a);
        SignOwned(txChecker);
        mempool.clear();
    }
    auto fnBlock = [&](const std::vector<CMutableTransaction>& vtx) {
        CBlock block;
        std::string strError;
        BOOST_REQUIRE_MESSAGE(BlockAssembler(Params()).GenerateBMMBlock(block, strError, nullptr,
            std::vector<CMutableTransaction>(), uint256(), CScript() << OP_TRUE), strError);
        for (const CMutableTransaction& m : vtx)
            block.vtx.push_back(MakeTransactionRef(m));
        block.hashMerkleRoot = BlockMerkleRoot(block);
        return block;
    };
    struct Out {
        std::string strReason, strDebug;
        int nDoS;
    };
    auto fnCheck = [&](const CBlock& block, int nThreads) {
        const int nSaved = nScriptCheckThreads;
        nScriptCheckThreads = nThreads;
        LOCK(cs_main);
        CValidationState state;
        const bool fValid = TestBlockValidity(state, Params(), block, chainActive.Tip(), true, false, false);
        nScriptCheckThreads = nSaved;
        BOOST_CHECK(!fValid);
        Out o;
        o.strReason = state.GetRejectReason();
        o.strDebug = state.GetDebugMessage();
        o.nDoS = 0;
        state.IsInvalid(o.nDoS);
        return o;
    };
    const struct {
        std::vector<CMutableTransaction> vtx;
        std::string strReason;   // empty: whatever the threads' run reports, besides block-validation-failed
        const char* pszWhat;
    } vCase[] = {
        {{txBad}, "block-validation-failed", "a bad script"},
        {{txBad, txMissing}, "bad-txns-inputs-missingorspent", "a bad script, then a missing input"},
        {{txBad, txChecker}, "", "a bad script, then a checker's refusal"},
    };
    for (const auto& c : vCase) {
        const CBlock block = fnBlock(c.vtx);
        const Out oThreads = fnCheck(block, nScriptCheckThreads), oInline = fnCheck(block, 0);
        BOOST_TEST_MESSAGE("S7 -par, " << c.pszWhat << ": threads " << oThreads.strReason << " (" << oThreads.nDoS << "), inline "
                           << oInline.strReason << " (" << oInline.nDoS << "; " << oInline.strDebug << ")");
        BOOST_CHECK_EQUAL(oInline.strReason, oThreads.strReason);
        BOOST_CHECK_EQUAL(oInline.nDoS, oThreads.nDoS);
        if (!c.strReason.empty())
            BOOST_CHECK_EQUAL(oThreads.strReason, c.strReason);
        else
            BOOST_CHECK(oThreads.strReason.find("bad-house-attest") == 0);
    }
    const Out oInline = fnCheck(fnBlock({txBad}), 0);
    BOOST_CHECK_EQUAL(oInline.nDoS, 100);
    BOOST_CHECK(oInline.strDebug.find("mandatory-script-verify-flag-failed") == 0);
}

// ---------------------------------------------------------------------------
// FR-1 RULE-A S11, S7's cost rows (rulea_ban.md 3.1.4 and 3.1.7: RAB-27, RAB-1, FR1-D3-N3, A1's REGISTER row). Every
// hash-loop coin here ends in OP_0, so it fails if run: a refusal other than a script failure shows none ran.
// - RAB-27: a REGISTER on ~125 P2SH hash-loop inputs naming a taken class id is refused at its identity, before the
//   floors and any script (timed against the 1 ms line). With its identity free, a P2PKH candidate first and the
//   hash loops after it, refused at a late policy exit (RBF's insufficient fee: a pooled tx spends one of its coins and
//   pays more), it has run the candidate only; its cost with 2 partners and with 64 (A1's named row: the partner
//   verifies, at most 64) is reported.
// - RAB-1: an ATTEST (a PAYLOAD row) on 60 P2SH hash-loop inputs of 520-byte elements has no candidate, runs no
//   script and goes on to its checker (timed against the 1 ms line).
// - FR1-D3-N3: a P2WSH candidate whose witness script is five 1-of-20 CHECKMULTISIGs, each matching only its last key
//   tried, then OP_NOP4 (refused standard-only, at 0): ~95 failing verifies in one run. Measured and reported, no line.
// ---------------------------------------------------------------------------
namespace {

/** A P2SH hash-loop coin (DUP HASH256 DROP x66, then OP_0) and the scriptSig that spends it with an element of nData
 *  bytes. */
struct S11HashLoop {
    CScript redeem, spk;
    S11HashLoop() : redeem(S7Coins::HashLoop()), spk(S7Coins::P2SH(redeem)) {}
    CScript ScriptSig(size_t nData) const { return CScript() << std::vector<unsigned char>(nData, 0x6b) << ToByteVector(redeem); }
};

} // namespace

BOOST_AUTO_TEST_CASE(rulea_s11_register_identity_and_late_exit_rows)
{
    LOCK(cs_main);
    static const int N_LOOP = 125;
    const S11HashLoop loop;
    auto fnLoopCoin = [&](CAmount nValue) {
        const COutPoint o = FreshOut();
        pcoinsTip->AddCoin(o, Coin(CTxOut(nValue, loop.spk), 1, false, false, false, uint256()), false);
        return o;
    };
    SeedHouse(976, "s11taken", Keys(1), 1, 1);
    // The identity taken: 125 hash-loop inputs and nothing else, refused before the floors and any script.
    const FaResult rTaken = Time("REGISTER, 125 P2SH hash-loop inputs, class id taken", [&](int i) {
        std::vector<COutPoint> vIn;
        for (int n = 0; n < N_LOOP; n++)
            vIn.push_back(fnLoopCoin(COIN));
        CMutableTransaction mtx = S7Register(Keys(2), "s11taken", vIn, N_LOOP * COIN, false);
        mtx.nLockTime = (uint32_t)i;
        for (CTxIn& in : mtx.vin)
            in.scriptSig = loop.ScriptSig(32);
        return mtx;
    }, 7);
    BOOST_CHECK_EQUAL(rTaken.strReason, "bad-house-classid-taken");
    BOOST_CHECK_EQUAL(rTaken.nDoS, 0);

    // The identity free, refused at a late exit: a P2PKH candidate first, 125 hash loops after it; a pooled tx that
    // opts in to replacement spends the last of them and pays 5 coins.
    for (size_t nPartners : {(size_t)2, MAX_HOUSE_PARTNERS}) {
        const COutPoint outContested = fnLoopCoin(COIN);
        CMutableTransaction mtxPooled;
        mtxPooled.nVersion = 2;
        mtxPooled.vin.push_back(CTxIn(outContested, CScript(), 0));   // nSequence 0: replaceable
        mtxPooled.vout.emplace_back(COIN / 2, FaP2PKH(0x6c));
        {
            LOCK(mempool.cs);
            TestMemPoolEntryHelper entry;
            mempool.addUnchecked(CTransaction(mtxPooled).GetHash(), entry.Fee(5 * COIN).FromTx(mtxPooled));
        }
        const CAmount nFund = (CAmount)nPartners * HOUSE_MIN_PLEDGE + COIN;
        const FaResult r = Time(strprintf("REGISTER, %u partners, P2PKH + 125 P2SH hash loops, late exit", (unsigned)nPartners), [&](int i) {
            std::vector<COutPoint> vIn{Fund(nFund)};
            for (int n = 0; n + 1 < N_LOOP; n++)
                vIn.push_back(fnLoopCoin(COIN));
            vIn.push_back(outContested);
            CMutableTransaction mtx = S7Register(Keys(nPartners), strprintf("s11late%ux%dx%d", (unsigned)nPartners, i, nNext++), vIn,
                                                 nFund + N_LOOP * COIN, false);
            mtx.nLockTime = (uint32_t)i;
            for (unsigned int n = 1; n < mtx.vin.size(); n++)
                mtx.vin[n].scriptSig = loop.ScriptSig(32);
            return mtx;   // Time() signs the fund
        }, 3, false);
        BOOST_CHECK_MESSAGE(r.strReason.find("insufficient fee") != std::string::npos && r.nDoS == 0,
                            "RAB-27 late exit, " << nPartners << " partners: refused " << r.strReason << " (" << r.nDoS << ")");
        mempool.clear();
    }
    Check();
}

BOOST_AUTO_TEST_CASE(rulea_s11_hash_loop_inputs_run_no_script)
{
    LOCK(cs_main);
    static const int N_LOOP = 60;
    const S11HashLoop loop;
    const std::vector<CKey> vApprover = Keys(3);
    const CHouse h = SeedHouse(977, "s11loops", vApprover, 2, 1, 0, 0);
    const FaResult r = Time("ATTEST, third party, 60 P2SH hash-loop inputs (520-byte elements)", [&](int i) {
        CMutableTransaction mtx = ValidZeroAttest(h, vApprover, i);
        mtx.vin.clear();
        for (int n = 0; n < N_LOOP; n++) {
            const COutPoint o = FreshOut();
            pcoinsTip->AddCoin(o, Coin(CTxOut(COIN, loop.spk), 1, false, false, false, uint256()), false);
            mtx.vin.push_back(CTxIn(o, loop.ScriptSig(MAX_SCRIPT_ELEMENT_SIZE)));
        }
        HouseAttest a;
        BOOST_REQUIRE(DecodeHousePayload(mtx.vchHousePayload, a));
        a.vApproverSig = {FaWrongSig(vApprover[0]), FaWrongSig(vApprover[1])};
        mtx.vchHousePayload = FaSer(a);
        return mtx;
    }, 7);
    BOOST_CHECK_MESSAGE(r.strReason == "bad-house-attest-approver", "RAB-1: refused " << r.strReason << " (" << r.nDoS << ")");
    Check();
}

BOOST_AUTO_TEST_CASE(rulea_s11_checkmultisig_heavy_candidate_measured)
{
    LOCK(cs_main);
    const S7WitnessScope witness;
    static const int N_MULTI = 5, N_KEYS = 20;
    std::vector<CKey> vKey = Keys(N_KEYS);
    CScript ws;
    for (int m = 0; m < N_MULTI; m++) {
        ws << OP_1;
        for (const CKey& k : vKey)   // the signing key first: CHECKMULTISIG tries the keys from the last pushed
            ws << ToByteVector(k.GetPubKey());
        ws << N_KEYS << OP_CHECKMULTISIG << OP_DROP;
    }
    ws << OP_NOP4 << OP_TRUE;
    BOOST_REQUIRE(ws.size() <= MAX_STANDARD_P2WSH_SCRIPT_SIZE);
    BOOST_REQUIRE_EQUAL(ws.GetSigOpCount(true), (unsigned int)(N_MULTI * N_KEYS));
    const CScript spk = S7Coins::P2WSH(ws);
    const std::vector<CKey> vApprover = Keys(3);
    const CHouse h = SeedHouse(978, "s11multi", vApprover, 2, 1, 0, 0);
    const FaResult r = Time("ATTEST from a P2WSH 5 x 1-of-20 CHECKMULTISIG candidate, then OP_NOP4", [&](int i) {
        CMutableTransaction mtx = ValidZeroAttest(h, vApprover, i);
        const COutPoint o = FreshOut();
        pcoinsTip->AddCoin(o, Coin(CTxOut(3 * COIN, spk), 1, false, false, false, uint256()), false);
        mtx.vin = {CTxIn(o)};
        const CTransaction txUnsigned(mtx);
        PrecomputedTransactionData txdata(txUnsigned);
        const uint256 hash = SignatureHash(ws, txUnsigned, 0, SIGHASH_ALL, 3 * COIN, SIGVERSION_WITNESS_V0, &txdata);
        std::vector<unsigned char> vchSig;
        BOOST_REQUIRE(vKey[0].Sign(hash, vchSig));
        vchSig.push_back((unsigned char)SIGHASH_ALL);
        mtx.vin[0].scriptWitness.stack.clear();
        for (int m = 0; m < N_MULTI; m++) {   // each CHECKMULTISIG takes its dummy and one signature
            mtx.vin[0].scriptWitness.stack.push_back(std::vector<unsigned char>());
            mtx.vin[0].scriptWitness.stack.push_back(vchSig);
        }
        mtx.vin[0].scriptWitness.stack.push_back(std::vector<unsigned char>(ws.begin(), ws.end()));
        return mtx;
    }, 3, false);
    BOOST_TEST_MESSAGE("FR1-D3-N3: a P2WSH 5 x 1-of-20 CHECKMULTISIG candidate costs " << r.nMin << " us (min; median "
                       << r.nMedian << " us) before its standard-only refusal: " << r.strReason << " (" << r.nDoS << ")");
    BOOST_CHECK_MESSAGE(r.strReason.find("non-mandatory-script-verify-flag") == 0 && r.nDoS == 0,
                        "FR1-D3-N3 setup: refused " << r.strReason << " (" << r.nDoS << "), not at its OP_NOP4");
}

// ---------------------------------------------------------------------------
// FR-1 BAN S2b (rulea_ban.md 3.2.4, SELF): the house stage's self-check on a real block, here for this file's house
// setup. A valid zero-reserve ATTEST, checked with the fault hook (the stage reads its base as stale), is refused
// "bad-house-stale-base" at 0 and marked FAILED_VALID with BLOCK_FAILED_SELF, and the tag is logged; a header on it
// scores 0 ("bad-prevblk-selfcheck"). With the hook cleared, reconsiderblock (through the RPC table) connects it.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(rulea_s2b_self_check_house_stale_base_recovers)
{
    const std::vector<CKey> vKey = Keys(1);
    const CHouse h = SeedHouse(951, "s2bstale", vKey, 1, 1);
    CMutableTransaction mtx;
    {
        LOCK(cs_main);
        mtx = ValidZeroAttest(h, vKey, 0);
    }
    // Fully valid: its unowned input goes, and the fund covers the output
    mtx.vin.pop_back();
    mtx.vout[0].nValue = COIN - 100000;
    {
        HouseAttest att;
        CDataStream ss(mtx.vchHousePayload, SER_NETWORK, PROTOCOL_VERSION);
        ss >> att;
        att.vApproverIndex.clear();
        att.vApproverSig.clear();
        mtx.vchHousePayload = FaSer(att);
        const uint256 sighash = HouseAttestSigHash(CTransaction(mtx), h.houseID);
        att.vApproverIndex.push_back(0);
        att.vApproverSig.push_back(FaSign(vKey[0], sighash));
        mtx.vchHousePayload = FaSer(att);
    }
    SignOwned(mtx);
    CBlock block;
    std::string strError;
    BOOST_REQUIRE_MESSAGE(BlockAssembler(Params()).GenerateBMMBlock(block, strError, nullptr,
        std::vector<CMutableTransaction>(), uint256(), CScript() << OP_TRUE), strError);
    uint256 hashParent;
    {
        LOCK(cs_main);
        block.nTime = chainActive.Tip()->GetMedianTimePast() + 1;
        hashParent = chainActive.Tip()->GetBlockHash();
    }
    block.vtx.push_back(MakeTransactionRef(std::move(mtx)));
    block.hashMerkleRoot = BlockMerkleRoot(block);
    const auto pblock = std::make_shared<const CBlock>(block);
    sidechain_test::BlockCheckedRecorder checked;

    const uint64_t nLines = SelfCheckLinesForTest();
    SetSelfCheckFaultForTest("bad-house-stale-base");
    sidechain_test::ProcessBlockWithoutMainchain(pblock);
    SetSelfCheckFaultForTest(nullptr);
    BOOST_CHECK_EQUAL(checked.Reason(pblock->GetHash()), "bad-house-stale-base");
    BOOST_CHECK_EQUAL(checked.DoS(pblock->GetHash()), 0);
    BOOST_CHECK(SelfCheckLinesForTest() > nLines);
    uint32_t nStatus = 0;
    {
        LOCK(cs_main);
        BOOST_REQUIRE(mapBlockIndex.count(pblock->GetHash()));
        nStatus = mapBlockIndex[pblock->GetHash()]->nStatus;
        BOOST_CHECK(chainActive.Tip()->GetBlockHash() == hashParent);
    }
    BOOST_CHECK_MESSAGE((nStatus & BLOCK_FAILED_VALID) && (nStatus & BLOCK_FAILED_SELF), "status " << nStatus);

    // A header on it: refused on its bits at 0 (its anchor and bid known, so no L1 list refresh is asked)
    {
        CBlockHeader child = pblock->GetBlockHeader();
        child.hashPrevBlock = pblock->GetHash();
        child.nTime = pblock->nTime + 1;
        child.hashMainchainBlock = uint256S("5b2b51");
        bmmCache.ReplaceMainBlockCache({child.hashMainchainBlock});
        bmmCache.CacheBmmPair(child.hashMainchainBlock, BMMCommitment(child));
        CValidationState state;
        BOOST_CHECK(!ProcessNewBlockHeaders({child}, state, Params(), nullptr));
        bmmCache.ResetMainBlockCache();
        int nDoS = -1;
        BOOST_CHECK(state.IsInvalid(nDoS));
        BOOST_CHECK_EQUAL(nDoS, 0);
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-prevblk-selfcheck");
    }

    // The check passes again: reconsiderblock's own step (ResetBlockFailureFlags) clears both bits, and the block,
    // processed again, connects. (Here the L1 isn't faked, so the RPC's disk-read connect can't check the block's bid;
    // pegbind_tests' rulea_s2b cases call reconsiderblock through the RPC table.)
    {
        LOCK(cs_main);
        ResetBlockFailureFlags(mapBlockIndex[pblock->GetHash()]);
        BOOST_CHECK(!(mapBlockIndex[pblock->GetHash()]->nStatus & (BLOCK_FAILED_MASK | BLOCK_FAILED_SELF)));
    }
    sidechain_test::ProcessBlockWithoutMainchain(pblock);
    BOOST_CHECK_EQUAL(checked.Reason(pblock->GetHash()), "");
    LOCK(cs_main);
    BOOST_CHECK(chainActive.Tip()->GetBlockHash() == pblock->GetHash());
}

BOOST_AUTO_TEST_SUITE_END()
