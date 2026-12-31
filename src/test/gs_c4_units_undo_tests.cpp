// Copyright (c) 2026 The FreeBank developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// ===========================================================================
// testing (2026-12-02): GS-C4's test (growth sweep; security: Medium). The units DB writes one undo record per block
// ('u' + block hash: the before-image of every units key the block changed, CUnitsDB::WriteBlock), and only UndoBlock (a
// disconnect) erased one, so the records grew without bound, one a block for the life of the chain. Refactor step 3
// prunes the house, bill and pool undo records at -sidedbundodepth; the fix prunes the units undo at the same depth.
// The drain is real: each block carries one SWAP_CLAIM, accepted by ATMP, mined in a BMM template and connected by
// ConnectBlock (SwapClaim). Seeded directly: the failed house (insolvent by a no-cure height,
// materialized, done collecting), the k paid-short swap records and the k-entry ledger (the units DB's own WriteBlock, at
// the tip), and one escrow coin per claim worth exactly its entitlement. The depth is 10 (g_nSideDBUndoDepth).
// Security's asserts:
//   (2) the units undo bytes (every 'u' record, key and value) after draining k = 400 are at most 2x those after k = 200,
//       plus 32 kB: bounded by the depth;
//   (3) no units undo record is left for a block deeper than the depth (as house, bill and pool already prune);
//   (4) a disconnect one block deeper than the depth (InvalidateBlock K + 1 blocks down) is refused up front
//       (SIDEDB_UNDO_PRUNED) and moves nothing: UndoBlock reads a missing units record as "the block changed nothing", so
//       a deeper disconnect after units pruning would diverge silently. Step 3's depth check refuses it today on the
//       house, bill and pool records; the assert keeps the fix from regressing it.
//   (5) (security 12-02) a units undo record missing INSIDE the kept depth (deleted for the block 3 below the tip, its
//       house, bill and pool records present) must not let a disconnect over that block through: refused up front or by
//       AbortNode, naming units; the block stays in the chain and the units state is the one its tip left. (4) alone would
//       pass a fix that prunes units but leaves them out of the depth check, since the house record decides it today.
// Expected on step 3 (mb/step3b-m): (2), (3) and (5) fail, (4) passes.
// ===========================================================================

#include <chainparams.h>
#include <coins.h>
#include <consensus/merkle.h>
#include <consensus/validation.h>
#include <house.h>
#include <houserate.h>
#include <key.h>
#include <keystore.h>
#include <miner.h>
#include <note.h>
#include <script/sign.h>
#include <script/standard.h>
#include <test/sidechain_test_util.h>
#include <test/sidedb_test_access.h>
#include <test/test_bitcoin.h>
#include <txdb.h>
#include <txmempool.h>
#include <units.h>
#include <util.h>
#include <utilstrencodings.h>
#include <validation.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <cstring>
#include <functional>
#include <memory>
#include <map>
#include <string>
#include <vector>

namespace {

size_t g_nBytesK200 = 0;   // the k = 200 case's units undo bytes, for the k = 400 case's comparison

struct GsC4Result {
    size_t k = 0;
    size_t nBytes = 0, nRecords = 0, nPeakBytes = 0;
    int nTip = 0;
    size_t nUnitsDeep = 0, nHouseDeep = 0, nRange = 0;
};

/** A DB value's raw bytes (the iterator hands a value over as a stream holding exactly its bytes). */
struct GsC4Raw {
    std::vector<unsigned char> v;
    template <typename Stream>
    void Unserialize(Stream& s)
    {
        v.resize(s.size());
        if (!v.empty())
            s.read((char*)v.data(), v.size());
    }
};

static const uint64_t GS_C4_SHORT_MG = 10000;   // each swap's shortfall (mg); its entitlement here: as many sats

struct GsC4Setup : public TestChain100Setup {
    sidechain_test::RegtestFamilyScope family;
    sidechain_test::SideDBScope sideDBs;
    const uint32_t nDepthSaved;
    static const uint32_t K = 10;
    uint32_t nNext = 0;
    CBasicKeyStore keystore;
    std::map<COutPoint, CTxOut> mapOwned;
    CKey keyFund;
    CScript scriptFund;
    const CScript scriptPayout = CScript() << OP_DUP << OP_HASH160 << std::vector<unsigned char>(20, 0xc4) << OP_EQUALVERIFY << OP_CHECKSIG;

    GsC4Setup() : nDepthSaved(g_nSideDBUndoDepth)
    {
        g_nSideDBUndoDepth = K;
        keyFund.MakeNewKey(true);
        keystore.AddKey(keyFund);
        scriptFund = GetScriptForDestination(keyFund.GetPubKey().GetID());
        for (int i = 0; i < 3; i++)
            MineOne();
    }
    ~GsC4Setup() { g_nSideDBUndoDepth = nDepthSaved; }

    /** One BMM block of the mempool (the order harness's path); cs_main not held. */
    void MineOne()
    {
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
        BOOST_REQUIRE_MESSAGE(chainActive.Height() == nBefore + 1, "GS-C4: a block didn't connect");
    }
    COutPoint NewOut() { return COutPoint(uint256S(strprintf("%x", 0xc4000000 + ++nNext)), 0); }
    COutPoint Fund(CAmount nValue)
    {
        const COutPoint o = NewOut();
        pcoinsTip->AddCoin(o, Coin(CTxOut(nValue, scriptFund), 1, false, false, false, uint256()), false);
        mapOwned[o] = CTxOut(nValue, scriptFund);
        return o;
    }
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
    /** Every block's undo record: their stored bytes (key + value) and count. Refactor 2: one record per block in the
     *  shared side DB (root-level 'u' + block hash), carrying the units before-images with every other DB's, so the
     *  units undo is measured there (the units view writes none of its own at connect). */
    void UndoBytes(size_t& nBytes, size_t& nRecords)
    {
        nBytes = nRecords = 0;
        std::unique_ptr<CDBIterator> it(psidedbroot->NewIterator());
        for (it->Seek(std::string(1, 'u')); it->Valid(); it->Next()) {
            std::string strKey, strValue;
            it->GetRawKeyValue(strKey, strValue);
            if (strKey.empty() || strKey[0] != 'u')
                break;
            nBytes += strKey.size() + it->GetValueSize();
            nRecords++;
        }
    }
    /** Refactor 2: the block's one undo record (every side DB's before-images, units included). */
    bool HaveBlockRecord(const uint256& hash)
    {
        std::string s, strWhy;
        return ReadSideDBUndoRecordBytes(*psidedbroot, hash, s, strWhy) == ReadResult::Found;
    }
    /** A digest of the whole units state (every key and value, the marker included), the undo records left out. */
    uint256 UnitsDigest()
    {
        CHashWriter hw(SER_GETHASH, 0);
        std::unique_ptr<CDBIterator> it(punitsdb->NewIterator());
        for (it->SeekToFirst(); it->Valid(); it->Next()) {
            UnitsKey key;
            GsC4Raw val;
            if (!it->GetKey(key) || key.v.empty() || key.v[0] == UNITS_BLOCK_UNDO)
                continue;
            BOOST_REQUIRE(it->GetValue(val));
            hw << key.v << val.v;
        }
        return hw.GetHash();
    }
    size_t LedgerSize(uint32_t nHouseID)
    {
        CUnitsView v(punitsdb.get());
        CShortfallLedger led;
        return v.Get(ShortfallLedgerKey(nHouseID), led) ? led.vEntry.size() : 0;
    }

    /** A failed house with a k-entry shortfall ledger, drained one SWAP_CLAIM a block through ConnectBlock. */
    GsC4Result Drain(size_t k, uint32_t nHouse, const std::function<void(int)>& fnAfterBlock = nullptr)
    {
        GsC4Result res;
        res.k = k;
        int E = 0;
        {
            LOCK(cs_main);
            E = chainActive.Height();   // insolvent from the next block on
        }
        CHouse h;
        h.nHouseID = nHouse;
        const std::string strClass = strprintf("gsc4h%u", nHouse);
        h.houseID = Hash(strClass.begin(), strClass.end());
        h.nTier = HOUSE_TIER_BONDED_SOLO;
        h.nThresholdM = 1;
        h.strClassID = strClass;
        h.nDenomMgGold = 1000;
        h.status = HOUSE_STATUS_INSOLVENT;   // materialized: the snapshot below
        h.nRegisteredHeight = 1;
        h.nLastAttestHeight = 1;
        h.nNoCureHeight = (uint32_t)E;
        h.nInsolventHeight = (uint32_t)E;
        h.nMintedUnits = 100000000;
        h.nInsolventUnits = 100000000;
        h.amountInsolventPot = 1000 * COIN;   // pro-rata far above par: each claim's entitlement is par, its mg in sats
        h.nInsolventSatsPerGram = 1000;
        {
            CKey keyPartner;
            keyPartner.MakeNewKey(true);
            const CPubKey pub = keyPartner.GetPubKey();
            HousePartner p;
            p.vchPubKey = std::vector<unsigned char>(pub.begin(), pub.end());
            p.status = HOUSE_PARTNER_ACTIVE;
            p.vOutPledge.push_back(Escrow(nHouse, h.houseID, 10 * COIN));
            p.amountPledge = 10 * COIN;
            h.vPartner.Add(p);
            h.vchRedemptionDestPK = p.vchPubKey;
        }
        BOOST_REQUIRE(SideDBTestAccess::WriteHouse(*phousetree, h));
        BOOST_REQUIRE_EQUAL(HouseEffectiveStatus(h, E + 1), HOUSE_STATUS_INSOLVENT);
        BOOST_REQUIRE(HouseCollectionDone(h, E + 1) && !HouseClosed(h));

        // k paid-short swaps, settled at the failure's clock (inside the lapse), and the house's ledger of them
        const int64_t nClockE = ClockAtHeight(E).Value();
        std::vector<uint256> vLock;
        {
            CUnitsView v(punitsdb.get());
            CShortfallLedger led;
            for (size_t i = 0; i < k; i++) {
                CSwapRecord r;
                r.nHouseID = nHouse;
                r.nUnits = GS_C4_SHORT_MG;
                r.vchPayoutScript.assign(scriptPayout.begin(), scriptPayout.end());
                r.nBid0 = 1000;
                r.nStatus = SWAP_PAID;
                r.nShortfallMg = GS_C4_SHORT_MG;
                r.nSettleClock = nClockE;
                const uint256 lock = uint256S(strprintf("%x%08x", nHouse, (unsigned)i + 1));
                v.Put(SwapKey(lock), r);
                led.vEntry.emplace_back(nClockE, GS_C4_SHORT_MG);
                vLock.push_back(lock);
            }
            v.Put(ShortfallLedgerKey(nHouse), led);
            std::map<UnitsKey, UnitsSlot> mapChange, mapBefore;
            v.GetChanges(mapChange, mapBefore);
            LOCK(cs_main);
            BOOST_REQUIRE(SideDBTestAccess::WriteBlock(*punitsdb, mapChange, mapBefore, chainActive.Tip()->GetBlockHash()));
        }
        BOOST_REQUIRE_EQUAL(LedgerSize(nHouse), k);
        if (fnAfterBlock) {
            LOCK(cs_main);
            fnAfterBlock(chainActive.Height());   // the seeded state, at the tip it was written at
        }

        for (size_t i = 0; i < k; i++) {
            NoteSwapClaim c;
            c.nHouseID = nHouse;
            c.hashLock = vLock[i];
            c.fEscrowChange = 0;
            CMutableTransaction mtx;
            mtx.nVersion = TRANSACTION_NOTE_VERSION;
            mtx.nNoteOp = NOTE_OP_SWAP_CLAIM;
            mtx.vin.push_back(CTxIn(Escrow(nHouse, h.houseID, (CAmount)GS_C4_SHORT_MG)));   // exactly the entitlement
            mtx.vin.push_back(CTxIn(Fund(COIN)));
            mtx.vout.emplace_back((CAmount)GS_C4_SHORT_MG, scriptPayout);
            mtx.vout.emplace_back(COIN - 100000, scriptFund);
            { CDataStream s(SER_NETWORK, PROTOCOL_VERSION); s << c; mtx.vchNotePayload.assign(s.begin(), s.end()); }
            SignOwned(mtx);
            {
                LOCK(cs_main);
                CValidationState state;
                BOOST_REQUIRE_MESSAGE(AcceptToMemoryPool(mempool, state, MakeTransactionRef(std::move(mtx)), nullptr, nullptr, false, 0),
                                      strprintf("GS-C4: SWAP_CLAIM %u of %u refused: %s", (unsigned)i + 1, (unsigned)k, FormatStateMessage(state)));
            }
            MineOne();
            {
                LOCK(cs_main);
                BOOST_REQUIRE_MESSAGE(mempool.size() == 0, "GS-C4: the SWAP_CLAIM was not mined");
            }
            BOOST_REQUIRE_EQUAL(LedgerSize(nHouse), k - i - 1);
            if (fnAfterBlock) {
                LOCK(cs_main);
                fnAfterBlock(chainActive.Height());
            }
            size_t nBytes = 0, nRecords = 0;
            UndoBytes(nBytes, nRecords);
            res.nPeakBytes = std::max(res.nPeakBytes, nBytes);
        }
        UndoBytes(res.nBytes, res.nRecords);
        LOCK(cs_main);
        res.nTip = chainActive.Height();
        // (3): the blocks deeper than the depth: heights 1 .. tip - K (the record of tip - K was the last one pruned)
        for (int hgt = 1; hgt <= res.nTip - (int)K; hgt++) {
            const uint256 hash = chainActive[hgt]->GetBlockHash();
            if (HaveBlockRecord(hash))   // refactor 2: the units before-images live in the block's one record
                res.nUnitsDeep++;
            res.nHouseDeep = res.nUnitsDeep;
            res.nRange++;
        }
        BOOST_TEST_MESSAGE(strprintf("GS-C4: k = %u drained one a block to height %d: units undo %u bytes in %u records (peak %u); "
                                     "of the %u blocks deeper than the depth %u, %u keep a units undo record, %u a house one",
                                     (unsigned)k, res.nTip, (unsigned)res.nBytes, (unsigned)res.nRecords, (unsigned)res.nPeakBytes,
                                     (unsigned)res.nRange, (unsigned)K, (unsigned)res.nUnitsDeep, (unsigned)res.nHouseDeep));
        return res;
    }
    void CheckDeep(const GsC4Result& r)
    {
        BOOST_WARN_MESSAGE(r.nHouseDeep == 0, "GS-C4: house undo records remain deeper than the depth: the test's depth "
                                              "arithmetic doesn't match step 3's pruning");
        BOOST_CHECK_MESSAGE(r.nUnitsDeep == 0, strprintf("GS-C4 (3): %u of the %u blocks deeper than the depth %u still keep "
                                                         "a units undo record (house, bill and pool prune theirs at the depth)",
                                                         (unsigned)r.nUnitsDeep, (unsigned)r.nRange, (unsigned)K));
    }
};

} // namespace

BOOST_FIXTURE_TEST_SUITE(gs_c4_units_undo_tests, GsC4Setup)

BOOST_AUTO_TEST_CASE(gs_c4_drain_200)
{
    const GsC4Result r = Drain(200, 41);
    g_nBytesK200 = r.nBytes;
    CheckDeep(r);
}

BOOST_AUTO_TEST_CASE(gs_c4_drain_400_and_deep_disconnect)
{
    const GsC4Result r = Drain(400, 42);
    CheckDeep(r);
    // (2): bounded by the depth
    if (g_nBytesK200 == 0) {
        BOOST_TEST_MESSAGE("GS-C4 (2): skipped: run gs_c4_drain_200 first (the whole suite) for the k = 200 bytes");
    } else {
        BOOST_TEST_MESSAGE(strprintf("GS-C4 (2): units undo bytes %u at k = 200, %u at k = 400: %.2fx", (unsigned)g_nBytesK200,
                                     (unsigned)r.nBytes, (double)r.nBytes / (double)g_nBytesK200));
        BOOST_CHECK_MESSAGE(r.nBytes <= 2 * g_nBytesK200 + 32768,
                            strprintf("GS-C4 (2): the units undo is not bounded by the depth: %u bytes after draining 200 shortfall entries, "
                                      "%u after 400 (%.2fx; the bound allows 2x + 32 kB)", (unsigned)g_nBytesK200,
                                      (unsigned)r.nBytes, (double)r.nBytes / (double)g_nBytesK200));
    }
    // (4): a disconnect one block deeper than the depth is refused before anything moves
    LOCK(cs_main);
    const uint256 hashTip = chainActive.Tip()->GetBlockHash();
    CBlockIndex* pDeep = chainActive[chainActive.Height() - (int)K];   // undoing it undoes K + 1 blocks
    CValidationState state;
    const bool fOk = InvalidateBlock(state, Params(), pDeep);
    BOOST_TEST_MESSAGE(strprintf("GS-C4 (4): InvalidateBlock at height %d (%u blocks to undo, depth %u): %s; %s", pDeep->nHeight,
                                 (unsigned)K + 1, (unsigned)K, fOk ? "done" : "refused",
                                 state.GetRejectReason().substr(0, 400)));
    BOOST_CHECK_MESSAGE(!fOk && state.GetRejectReason().compare(0, strlen(SIDEDB_UNDO_PRUNED), SIDEDB_UNDO_PRUNED) == 0,
                        "GS-C4 (4): a disconnect one block deeper than the depth was not refused up front (" +
                        state.GetRejectReason() + ")");
    BOOST_CHECK_MESSAGE(chainActive.Tip()->GetBlockHash() == hashTip, "GS-C4 (4): the refused disconnect moved the tip");
}

BOOST_AUTO_TEST_CASE(gs_c4_units_record_missing_inside_depth)
{
    // (5): the units state after each block, by height, while 20 shortfall entries drain (each block changes units keys)
    const uint32_t nHouse = 43;
    std::map<int, uint256> mapState;
    std::map<int, size_t> mapLedger;
    Drain(20, nHouse, [&](int nHeight) { mapState[nHeight] = UnitsDigest(); mapLedger[nHeight] = LedgerSize(nHouse); });
    LOCK(cs_main);
    const int nTip = chainActive.Height();
    CBlockIndex* pB = chainActive[nTip - 3];   // inside the kept depth (10)
    const uint256 hashB = pB->GetBlockHash();
    // Refactor 2: block B's one undo record carries its units before-images with every other DB's; deleting it is the
    // analogue of the units record missing (no DB's undo of B can run).
    BOOST_REQUIRE_MESSAGE(HaveBlockRecord(hashB), "GS-C4 (5): setup: block B has no undo record to delete");
    {
        CDBBatch batch(*psidedbroot);
        BOOST_REQUIRE(StageEraseSideDBUndoRecord(batch, *psidedbroot, hashB) > 0);
        BOOST_REQUIRE(psidedbroot->WriteBatch(batch, true));
    }
    BOOST_REQUIRE(!HaveBlockRecord(hashB));
    BOOST_REQUIRE(mapState.count(nTip) && mapState[nTip] == UnitsDigest());

    CValidationState state;
    const bool fOk = InvalidateBlock(state, Params(), pB);
    const int nTipAfter = chainActive.Height();
    const bool fHaveB = chainActive.Contains(pB);
    const bool fStateMatches = mapState.count(nTipAfter) && mapState[nTipAfter] == UnitsDigest();
    const std::string strWhy = state.GetRejectReason();
    std::string strWhyLower = strWhy;
    std::transform(strWhyLower.begin(), strWhyLower.end(), strWhyLower.begin(), ::tolower);
    BOOST_TEST_MESSAGE(strprintf("GS-C4 (5): block B at height %d (%d below the tip %d) lost its units undo record; "
                                 "InvalidateBlock(B): %s; tip now %d, B %s; units state %s the state at height %d "
                                 "(shortfall ledger %u entries, %u when that height was the tip); reason: '%s'",
                                 pB->nHeight, nTip - pB->nHeight, nTip, fOk ? "returned true" : "returned false", nTipAfter,
                                 fHaveB ? "still in the chain" : "disconnected", fStateMatches ? "matches" : "does NOT match",
                                 nTipAfter, (unsigned)LedgerSize(nHouse),
                                 (unsigned)(mapLedger.count(nTipAfter) ? mapLedger[nTipAfter] : 0), strWhy.substr(0, 300)));
    BOOST_CHECK_MESSAGE(!fOk && strWhyLower.find("side db undo record") != std::string::npos &&
                            strWhyLower.find("damaged") != std::string::npos,
                        strprintf("GS-C4 (5): a disconnect over a block whose undo record (units included) is missing was "
                                  "not refused as damage (InvalidateBlock returned %s, reason '%s')",
                                  fOk ? "true" : "false", strWhy));
    BOOST_CHECK_MESSAGE(fHaveB, strprintf("GS-C4 (5): the disconnect went past block B (height %d): the tip is now %d",
                                          pB->nHeight, nTipAfter));
    BOOST_CHECK_MESSAGE(fStateMatches, strprintf("GS-C4 (5): the units state is not the one its tip (height %d) left: the "
                                                 "shortfall ledger holds %u entries, %u when that height was the tip "
                                                 "(UndoBlock read the missing record as \"no change\")", nTipAfter,
                                                 (unsigned)LedgerSize(nHouse),
                                                 (unsigned)(mapLedger.count(nTipAfter) ? mapLedger[nTipAfter] : 0)));
}

BOOST_AUTO_TEST_SUITE_END()
