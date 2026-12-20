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
#include <house.h>
#include <houserate.h>
#include <issued.h>
#include <key.h>
#include <script/sign.h>
#include <keystore.h>
#include <miner.h>
#include <note.h>
#include <policy/policy.h>
#include <pubkey.h>
#include <random.h>
#include <script/standard.h>
#include <test/sidechain_test_util.h>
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
                        CHouse& houseOut, bool& fHouseChanged, bool fMempool);
bool CheckHouseOperation(const CTransaction& tx, CValidationState& state, int nHeight,
                         const std::function<bool(uint32_t, CHouse&)>& fnGetHouse,
                         const std::function<bool(const uint256&)>& fnHaveHouseHash,
                         const std::function<bool(const std::string&)>& fnHaveClassID,
                         const std::function<bool(const COutPoint&, Coin&)>& fnGetProofCoin,
                         const std::function<bool(uint32_t, uint256&)>& fnGetBlockHash,
                         CHouse& houseOut, bool fMempool, size_t* pnPinnedPayouts = nullptr);
bool CheckBillOperation(const CTransaction& tx, CValidationState& state, int nHeight, const CAmount& nTxFee,
                        const std::function<bool(uint32_t, CBill&)>& fnGetBill,
                        const std::function<bool(const uint256&)>& fnHaveBillHash,
                        const std::function<bool(uint32_t, CHouse&)>& fnGetHouse,
                        const std::function<bool(const COutPoint&, Coin&)>& fnGetProofCoin,
                        const std::function<bool(uint32_t, uint256&)>& fnGetBlockHash,
                        CBill& billOut, CHouse& houseOut, bool& fHouseChanged, bool fMempool);

/** Timing is reported unless FAMILY_A_COST_ENFORCE=1 (testing 11-26, on freebankd's v1.2.7 strict-suite failure under
 *  build load): the 1 ms line is a measurement for security, made on a quiet machine with ENFORCE=1; the shared DEV suite
 *  and GitHub's runners only report it. Refusal reasons and DoS scores stay hard assertions everywhere. */
static bool FamilyACostEnforced()
{
    const char* p = getenv("FAMILY_A_COST_ENFORCE");
    return p && *p && std::string(p) != "0" && !getenv("FAMILY_A_COST_REPORT_ONLY");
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
                h.vEscrowTranche.emplace_back((uint32_t)i, HOUSE_MIN_PLEDGE, 1u);
            }
            h.vPartner.push_back(p);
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
            const int64_t t0 = GetTimeMicros();
            const bool fOk = AcceptToMemoryPool(mempool, state, ptx, nullptr, nullptr, false, 0);
            v.push_back(GetTimeMicros() - t0);
            BOOST_REQUIRE_MESSAGE(!fOk, "family A cost: a probe was accepted (" + strName + ")");
            r.strReason = state.GetRejectReason();
            int nDoS = 0;
            state.IsInvalid(nDoS);
            r.nDoS = nDoS;
        }
        std::sort(v.begin(), v.end());
        r.nMin = v.front();
        r.nMedian = v[v.size() / 2];
        BOOST_TEST_MESSAGE(strprintf("family A cost: %-64s %7d us min, %7d us median, %6u bytes, refused %s",
                                     strName, r.nMin, r.nMedian, (unsigned)r.nBytes, r.strReason));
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
                p->vEscrowTranche[t].nStartHeight = 2 + (uint32_t)(t % nSpan);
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
            p->vEscrowTranche[t].nStartHeight = (uint32_t)(2 + t);
    for (CEscrowTranche& tr : hSmall.vEscrowTranche) tr.nStartHeight = 2;
    for (CEscrowTranche& tr : h64.vEscrowTranche) tr.nStartHeight = 2;
    for (CEscrowTranche& tr : hSame.vEscrowTranche) tr.nStartHeight = 2;
    for (size_t t = 0; t < hDistinct.vEscrowTranche.size(); t++)
        hDistinct.vEscrowTranche[t].nStartHeight = (uint32_t)(2 + t);   // 2..4,097: a ClockAt key each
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
            g_fClockRecordMissing = false;
            const int64_t t0 = GetTimeMicros();
            const bool fOk = HouseCapitalForChecks(h, nHeight, 0, cap);
            v.push_back(GetTimeMicros() - t0);
            BOOST_REQUIRE_MESSAGE(fOk && cap.nCapacityMg > 0, "run 7 #2: HouseCapitalForChecks failed for " + strName);
            BOOST_REQUIRE_MESSAGE(!g_fClockRecordMissing, "run 7 #2: a clock record was missing for " + strName);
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
            g_fClockRecordMissing = false;
            const int64_t t0 = GetTimeMicros();
            const bool fOk = CheckNoteOperation(tx, state, nHeight, U, fnGetHouse, fnNoCoin, fnNoCoin, fnNoBlock, houseOut,
                                                fChanged, true);
            v.push_back(GetTimeMicros() - t0);
            BOOST_REQUIRE_MESSAGE(!fOk, "run 7 #2: the SWAP probe was accepted (" + strName + ")");
            BOOST_REQUIRE_MESSAGE(!g_fClockRecordMissing, "run 7 #2: a clock record was missing (" + strName + ")");
            strReason = state.GetRejectReason();
            state.IsInvalid(nDoS);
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
            g_fClockRecordMissing = false;
            const int64_t t0 = GetTimeMicros();
            const bool fOk = CheckHouseOperation(tx, state, nHeight, fnGetHouse, fnNoHash, fnNoClass, fnNoCoin, fnNoBlock,
                                                 houseOut, true);
            v.push_back(GetTimeMicros() - t0);
            BOOST_REQUIRE_MESSAGE(!fOk, "run 7 #2: the EXIT probe was accepted (" + strName + ")");
            BOOST_REQUIRE(!g_fClockRecordMissing);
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
            g_fClockRecordMissing = false;
            const int64_t t0 = GetTimeMicros();
            const bool fOk = CheckNoteOperation(tx, state, nHeight, 0, fnGetHouse, fnNoCoin, fnNoCoin, fnNoBlock, houseOut,
                                                fChanged, true);
            v.push_back(GetTimeMicros() - t0);
            BOOST_REQUIRE_MESSAGE(!fOk, "run 7 #2: the MINT probe was accepted (" + strName + ")");
            BOOST_REQUIRE(!g_fClockRecordMissing);
            strReason = state.GetRejectReason();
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
            g_fClockRecordMissing = false;
            const int64_t t0 = GetTimeMicros();
            const bool fOk = CheckBillOperation(tx, state, nHeight, 100000, fnGetBill, fnNoBillHash, fnGetHouse, fnNoCoin,
                                                fnNoBlock, billOut, houseOut, fChanged, true);
            v.push_back(GetTimeMicros() - t0);
            BOOST_REQUIRE_MESSAGE(!fOk, "run 7 #2: the DISCOUNT probe was accepted (" + strName + ")");
            BOOST_REQUIRE(!g_fClockRecordMissing);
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
            g_fClockRecordMissing = false;
            const int64_t t0 = GetTimeMicros();
            (void)GoldParEligible(h, nHeight);
            v.push_back(GetTimeMicros() - t0);
            BOOST_REQUIRE(!g_fClockRecordMissing);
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
// under master's cost.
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
    const FaResult rProbe = Time("MP2-12: REGISTER, 60 P2SH inputs x 101 CHECKSIGs, 250 outputs", fnRegister, 3);
    const FaResult rPlain = Time("MP2-12 baseline: plain v2, the same inputs and outputs", fnPlain, 3, false);
    const int64_t nOver = rProbe.nMin - rPlain.nMin;
    BOOST_TEST_MESSAGE("MP2-12: " << nOver << " us over the plain baseline (" << rProbe.nBytes << " bytes; refused "
                       << rProbe.strReason << " vs " << rPlain.strReason << ")");
    BOOST_CHECK_MESSAGE(nOver < 50000, "MP2-12: the REGISTER probe cost " << nOver << " us more than a plain tx of the same "
                        "shape before it was refused: its inputs' scripts ran before the caps");
    if (FamilyACostEnforced())
        BOOST_CHECK_MESSAGE(nOver < 1000, "MP2-12: " << nOver << " us over the plain baseline, over the 1 ms line");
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
// ~4x over it, the ports ~3x under it; to confirm with the fix).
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
    static const int N_IN = 166, N_REPEAT = 14, N_OUT = 2000;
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
    auto fnProbe = [&](int nBad, uint32_t nLock) {
        return [&, nBad, nLock](int i) {
            CMutableTransaction mtx;
            mtx.nVersion = 2;
            mtx.nLockTime = nLock + (uint32_t)i;
            for (const COutPoint& o : vIn)
                mtx.vin.push_back(CTxIn(o));
            for (int n = 0; n < N_OUT; n++)   // 2,000 x 32 B: ~64 kB of P2SH outputs, no sigops
                mtx.vout.emplace_back((N_IN - 1) * COIN / N_OUT, scriptP2SH);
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
    const FaResult rLast = Time("SEC-12-09-1: plain, 166 P2SH inputs x 15 CHECKSIGs, last signature bad", fnProbe(N_IN - 1, 0), 3, false);
    const FaResult rFirst = Time("SEC-12-09-1 baseline: the same, first signature bad", fnProbe(0, 1000), 3, false);
    const int64_t nOver = rLast.nMin - rFirst.nMin;
    BOOST_TEST_MESSAGE("SEC-12-09-1: " << nOver << " us over the baseline (" << rLast.nBytes << " bytes; refused "
                       << rLast.strReason << ", DoS " << rLast.nDoS << ")");
    BOOST_CHECK_MESSAGE(rLast.strReason.find("non-mandatory-script-verify-flag") == 0 && rLast.nDoS == 0,
                        "SEC-12-09-1: the probe was refused " << rLast.strReason << " at DoS " << rLast.nDoS
                        << ", not at its high-S signature (a free refusal): the setup misses the path");
    BOOST_CHECK_MESSAGE(nOver < 250000, "SEC-12-09-1: a free plain probe cost " << nOver << " us of script work before "
                        "its refusal (no per-input sighash cache, or the scripts re-run for the witness-stripping check)");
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

BOOST_AUTO_TEST_SUITE_END()
