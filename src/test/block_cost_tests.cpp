// Copyright (c) 2026 The FreeBank developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// Block cost: measurements for a per-block budget of ledger records walked. Recorded (BOOST_TEST_MESSAGE), not
// asserted, except that every block here is valid; off by default (run one by naming it:
// --run_test=block_cost_tests/<case>):
// (a) N two-coin ESCROW_MERGEs at one house in one block, N up to the weight limit: ConnectBlock's time per merge as N
//     grows (flat when the cost is linear in N);
// (b) a CLOSE at a failed house past its claim window, walking dead list entries or dead pledges: ConnectBlock's added
//     time per entry walked, against the same CLOSE at a house with none;
// (c) one block of CLOSEs walking about 400,000 dead list entries in all: its connect time;
// (d) the snapshot a first waterfall op takes (MaterializeInsolvency, block path) at a house with dead list entries or
//     dead pledges: its time per entry, and its fixed part;
// (e) a shortfall-ledger read (HouseLiveShortfallMg) per 64 entries, and a shortfall add (from the switch) per 64;
// (f) pledge MERGEs (from the switch) at houses of one tranche and of 4,096: ConnectBlock's time per MERGE, and the
//     block of the most its charge lets in;
// (g) a shortfall add at 12,961 entries in its parts, and blocks of short SWAP_PAYs as many as the walk units let in;
// (h) a settle NET naming as many houses whose ledgers hold 12,961 entries as the walk units let in;
// (i) short SWAP_PAYs at houses of one ledger entry, each keyed beside a house whose ledger holds 12,961;
// (j) one block of the CLOSEs of (c), witness checks filling the rest of the signature-check count (which holds the
//     CLOSEs' walk units, UNITS_WALK each) and the rest of the weight in spends of 57-byte coins whose programs count
//     no units, against each part alone: its connect time; a walk unit's time in it, against UNITS_WALK; the same
//     block with the witness checks filling the count without the walk units: refused, and its time below the switch.
// And, asserted: from the family switch a block of short swap payments at one house leaves one ledger entry; the
// per-block budget of walk units: each op's charge, a block over it refused, templates that keep under it, and what a
// walk reads after ESCROW_MERGEs ahead of it in its block; and the walk units in the signature-check count (UNITS_WALK
// each): a block at both budgets taken and one unit over refused, templates beside a near-full honest block of
// multisig spends, and ordinary credit ops' effect.
// Each time is the least of several runs after a warm one (TestBlockValidity, which runs ConnectBlock with fJustCheck,
// so the same block can be checked again).
// On by default: a block of escrow-list changes at three houses writes the side DBs' bytes and undo record it wrote
// before the block stage kept the lists, and its disconnect puts every side-DB byte back.

#include <arith_uint256.h>
#include <base58.h>
#include <bill.h>
#include <bmmcache.h>
#include <chainparams.h>
#include <coins.h>
#include <consensus/merkle.h>
#include <consensus/validation.h>
#include <consensus_ops.h>
#include <crypto/sha256.h>
#include <dbwrapper.h>
#include <deposit.h>
#include <hash.h>
#include <house.h>
#include <houserate.h>
#include <issued.h>   // HouseCapitalForChecks
#include <key.h>
#include <keystore.h>
#include <l1client.h>
#include <mainchainaddress.h>
#include <miner.h>
#include <note.h>
#include <policy/policy.h>
#include <policy/withdrawalbundle.h>
#include <pubkey.h>
#include <readview.h>
#include <script/sign.h>
#include <script/standard.h>
#include <settle.h>
#include <sidechain.h>
#include <sidedb_records.h>
#include <streams.h>
#include <test/block_cost_unit.h>
#include <test/sidechain_test_util.h>
#include <test/sidedb_test_access.h>
#include <test/test_bitcoin.h>
#include <token.h>
#include <txdb.h>
#include <units.h>
#include <util.h>
#include <utilstrencodings.h>
#include <utiltime.h>
#include <validation.h>
#include <pool.h>   // validation_credit.h's declarations
#include <validation_credit.h>   // CheckHouseOperation, VerifyHouseApprovers

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <chrono>
#include <fstream>
#include <functional>
#include <limits>
#include <map>
#include <memory>
#include <set>
#include <sstream>
#include <string>
#include <vector>

#if defined(__linux__)
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

bool TipCoin(const COutPoint& out, Coin& coin);   // validation.cpp: ATMP's confirmed-coin resolver
bool MaterializeInsolvency(CHouse& house, int nHeight, const std::function<bool(const COutPoint&, Coin&)>& fnGetCoin,
                           OpPath path);   // validation_credit.cpp
bool HouseTxSpendsEveryLiveEscrow(const CHouse& house, const CTransaction& tx,
                                  const std::function<bool(const COutPoint&, Coin&)>& fnGetCoin, CAmount& amountLive,
                                  std::string& strReject, bool fRefuseUnlisted, OpPath path,
                                  bool fListsOnly);   // validation_credit.cpp
bool CheckHouseOperation(const CTransaction& tx, CValidationState& state, int nHeight,
                         const std::function<bool(uint32_t, CHouse&)>& fnGetHouse,
                         const std::function<bool(const uint256&)>& fnHaveHouseHash,
                         const std::function<bool(const std::string&)>& fnHaveClassID,
                         const std::function<bool(const COutPoint&, Coin&)>& fnGetProofCoin,
                         const std::function<bool(uint32_t, uint256&)>& fnGetBlockHash,
                         CHouse& houseOut, OpPath path, size_t* pnPinnedPayouts);   // validation_house.cpp

namespace {

std::vector<unsigned char> BcV(const CPubKey& p) { return std::vector<unsigned char>(p.begin(), p.end()); }
/** A walk meter's bill reader where no bill is stored (the tests of houses and ledgers alone). */
bool NoBills(uint32_t, CBill&) { return false; }
CScript BcP2PKH(unsigned char c)
{
    return CScript() << OP_DUP << OP_HASH160 << std::vector<unsigned char>(20, c) << OP_EQUALVERIFY << OP_CHECKSIG;
}
template <typename T>
std::vector<unsigned char> BcEnc(const T& p)
{
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << p;
    return std::vector<unsigned char>(ss.begin(), ss.end());
}
/** A house's header at its largest: the longest class id and the most charter tokens. */
void BcLargestHeader(CHouse& h)
{
    h.strClassID = strprintf("bchdr%011u", h.nHouseID);   // MAX_HOUSE_CLASS_ID_BYTES
    h.vAttestTokens.clear();
    for (size_t t = 0; t < MAX_CHARTER_TOKENS; t++)
        h.vAttestTokens.emplace_back(uint256S(strprintf("%x", 0x70c0 + t)), 1000000 + t);
}

const CAmount OP_FEE = 10000;
/** A node's side DB cache at the default -dbcache: six shares of 2 MiB (init.cpp, nSideDBCache). */
const size_t BC_NODE_SIDEDB_CACHE = 6 << 21;
/** True when the run's own arguments (after "--") include str. */
bool RunArgAsked(const std::string& str)
{
    const boost::unit_test::master_test_suite_t& mts = boost::unit_test::framework::master_test_suite();
    for (int i = 1; i < mts.argc; i++)
        if (std::string(mts.argv[i]) == str)
            return true;
    return false;
}
/** The number after str (which ends in '=') in the run's own arguments, or nDefault when none starts with it. */
uint64_t RunArgNumber(const std::string& str, uint64_t nDefault)
{
    const boost::unit_test::master_test_suite_t& mts = boost::unit_test::framework::master_test_suite();
    for (int i = 1; i < mts.argc; i++) {
        const std::string strArg(mts.argv[i]);
        if (strArg.compare(0, str.size(), str) == 0)
            return std::stoull(strArg.substr(str.size()));
    }
    return nDefault;
}
/** The on-disk side DB's write buffer: SIDEDB_WRITE_BUFFER_SIZE, as init opens it; N MiB with -- bc-sidedb-wb-mib=N. */
size_t BcSideDBWriteBuffer()
{
    const uint64_t nMiB = RunArgNumber("bc-sidedb-wb-mib=", 0);
    return nMiB ? (size_t)nMiB << 20 : SIDEDB_WRITE_BUFFER_SIZE;
}
/** True when the run's own arguments include bc-sidedb-on-disk: every case then runs on a side DB on disk. */
bool SideDBOnDiskAsked() { return RunArgAsked("bc-sidedb-on-disk"); }
/** With -- bc-clock-index: the clock index (units.h) attached to punitsdb as init attaches it, its cross-read off (timed
 *  as a node runs). Called after each reopening of the units DB (its destructor detaches it). cs_main held. */
bool g_fBcClockIndexOn = false;   // block_cost_clock_search_depth's index runs: attached after each reopening too
void BcClockIndexIfAsked()
{
    if (!g_fBcClockIndexOn && !RunArgAsked("bc-clock-index"))
        return;
    g_fCheckClockIndex = false;
    ClockIndexAttach(*punitsdb);
    BOOST_TEST_MESSAGE("clock index: attached, " << ClockIndexHeights() << " heights");
}

/** db's levels from LevelDB's stats (leveldb.stats): each level with files, as "level:files/MiB". */
std::string BcSideDBLevels(const CDBWrapper& db)
{
    std::string strStats, s;
    if (!db.GetProperty("leveldb.stats", strStats))
        return "no stats";
    std::istringstream in(strStats);
    std::string strLine;
    while (std::getline(in, strLine)) {
        int nLevel = 0;
        long nFiles = 0;
        double dMiB = 0, d1 = 0, d2 = 0, d3 = 0;
        if (sscanf(strLine.c_str(), "%d %ld %lf %lf %lf %lf", &nLevel, &nFiles, &dMiB, &d1, &d2, &d3) == 6 && nFiles > 0)
            s += strprintf("%s%d:%ld/%.0f", s.empty() ? "" : " ", nLevel, nFiles, dMiB);
    }
    return s.empty() ? "no files" : s;
}

/** Whether LevelDB has no compaction left to start (seek compactions aside, which reads start): fewer than four
 *  level-0 files, and each level from 1 within its size, 10 MiB at level 1 and ten times more a level down
 *  (leveldb/db/version_set.cc: kL0_CompactionTrigger, MaxBytesForLevel). From the files at each level
 *  (leveldb.num-files-at-levelN) and their bytes (leveldb.sstables). */
bool BcSideDBSettled(const CDBWrapper& db)
{
    std::string strTables;
    if (!db.GetProperty("leveldb.sstables", strTables))
        return true;
    std::istringstream in(strTables);
    std::string strLine;
    int nLevel = -1;
    std::vector<uint64_t> vBytes(8, 0), vFiles(8, 0);
    while (std::getline(in, strLine)) {
        int n = 0;
        unsigned long long nNumber = 0, nSize = 0;
        if (sscanf(strLine.c_str(), "--- level %d ---", &n) == 1)
            nLevel = n;
        else if (nLevel >= 0 && nLevel < 8 && sscanf(strLine.c_str(), " %llu:%llu", &nNumber, &nSize) == 2) {
            vBytes[nLevel] += nSize;
            vFiles[nLevel]++;
        }
    }
    if (vFiles[0] >= 4)
        return false;
    double dLimit = 10.0 * 1048576.0;
    for (int l = 1; l < 7; l++, dLimit *= 10)
        if ((double)vBytes[l] > dLimit)
            return false;
    return true;
}

/** Waits (polling every 100 ms) until BcSideDBSettled(db), at most nMaxMs: the ms waited, or -1 if it never did. */
int64_t BcWaitSideDBSettled(const CDBWrapper& db, int64_t nMaxMs)
{
    const int64_t t0 = GetTimeMillis();
    while (!BcSideDBSettled(db)) {
        if (GetTimeMillis() - t0 >= nMaxMs)
            return -1;
        MilliSleep(100);
    }
    return GetTimeMillis() - t0;
}

/** A fixed key for (a, b), so a case's bytes are the same from run to run. */
CKey BcKey(uint32_t a, uint32_t b)
{
    const std::string s = strprintf("block cost key %u %u", a, b);
    const uint256 h = Hash(s.begin(), s.end());
    CKey key;
    key.Set(h.begin(), h.end(), true);
    BOOST_REQUIRE(key.IsValid());
    return key;
}

/** The least of nRuns timings of fn, after one warm run, in microseconds. */
int64_t MinMicros(const std::function<void()>& fn, int nRuns)
{
    fn();
    int64_t nMin = std::numeric_limits<int64_t>::max();
    for (int i = 0; i < nRuns; i++) {
        const int64_t t0 = GetTimeMicros();
        fn();
        nMin = std::min(nMin, GetTimeMicros() - t0);
    }
    return nMin;
}

/** This process's bytes written to storage so far (/proc/self/io write_bytes; 0 where there is none). */
uint64_t BcWrittenBytes()
{
    std::ifstream f("/proc/self/io");
    std::string strName;
    uint64_t n = 0;
    while (f >> strName >> n)
        if (strName == "write_bytes:")
            return n;
    return 0;
}

/** The whole disks' sectors written and busy milliseconds so far (/proc/diskstats, the devices in /sys/block but loop,
 *  ram and zram devices; 0 where there is none). */
void BcDiskStats(uint64_t& nSectorsWritten, uint64_t& nBusyMs)
{
    nSectorsWritten = nBusyMs = 0;
    std::ifstream f("/proc/diskstats");
    std::string strLine;
    while (std::getline(f, strLine)) {
        std::istringstream ss(strLine);
        uint64_t v[14] = {};
        std::string strName;
        ss >> v[0] >> v[1] >> strName;
        for (int i = 3; i < 14 && ss >> v[i]; i++) {
        }
        if (strName.compare(0, 4, "loop") == 0 || strName.compare(0, 3, "ram") == 0 || strName.compare(0, 4, "zram") == 0)
            continue;
        if (!fs::exists(fs::path("/sys/block") / strName))
            continue;
        nSectorsWritten += v[9];
        nBusyMs += v[12];
    }
}

struct BcSetup : public TestChain100Setup {
    sidechain_test::RegtestFamilyScope family;
    sidechain_test::SideDBScope sideDBs;   // the house ops read the side DBs (TestingSetup makes none)
    uint32_t nNext = 0;
    CBasicKeyStore keystore;
    std::map<COutPoint, CTxOut> mapOwned;
    CKey keyFund;
    CScript scriptFund;

    BcSetup()
    {
        keyFund.MakeNewKey(true);
        keystore.AddKey(keyFund);
        scriptFund = GetScriptForDestination(keyFund.GetPubKey().GetID());
        MineEmpty(3);
        if (SideDBOnDiskAsked()) {   // timings as on a node (SideDBToDisk)
            LOCK(cs_main);
            SideDBToDisk();
        }
    }

    /** tx's walk units alone in the next block, its base included (the block's meter). cs_main not held. */
    uint64_t UnitsAlone(const CTransaction& tx)
    {
        LOCK(cs_main);
        BlockWalkMeter meter(chainActive.Height() + 1, [](uint32_t n, CHouse& h) { return phousetree->GetHouse(n, h); },
                             [](uint32_t) { return (uint64_t)0; },
                             [](uint32_t n, CBill& b) { return pbilltree->GetBill(n, b); }, true);
        return meter.Add(tx);
    }
    /** How many of tx's kind a block takes, each at its own records: by the weight (a margin for the coinbase) and by
     *  the walk budget. cs_main not held. */
    size_t FitAlone(const CTransaction& tx)
    {
        const uint64_t nUnits = UnitsAlone(tx);
        const size_t nByWeight = (MAX_BLOCK_WEIGHT - 20000) / (GetTransactionWeight(tx) + 8);
        return nUnits ? std::min<size_t>(nByWeight, MAX_BLOCK_WALK_UNITS / nUnits) : nByWeight;
    }

    /** n empty blocks, connected. cs_main not held. */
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

    COutPoint NewOut() { return COutPoint(uint256S(strprintf("%x", 0x5bc00000 + ++nNext)), 0); }
    COutPoint Fund(CAmount nValue = COIN)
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

    /** House nID written to the side DB: one partner with one live 10-coin pledge, a 1,000,000-unit book, nLiveChange
     *  live 1-coin CHANGE-list coins (vChange), nDeadList listed RESERVE entries whose coins never existed, and
     *  nDeadPartners more partners with MAX_HOUSE_PLEDGE_OUTPOINTS dead pledges each. nNoCure != 0: insolvent by a
     *  no-cure protest then; fMaterialize: the snapshot taken (as a first waterfall op would). Partner 0's key is
     *  BcKey(nID, 0). fnEdit, if given, edits the record last, before it is written. cs_main held. */
    CHouse SeedHouse(uint32_t nID, uint32_t nNoCure, bool fMaterialize, size_t nLiveChange, size_t nDeadList,
                     size_t nDeadPartners, COutPoint& outPledge, std::vector<COutPoint>& vChange,
                     const std::function<void(CHouse&)>& fnEdit = nullptr)
    {
        const CKey keyPartner = BcKey(nID, 0);
        CHouse h;
        h.nHouseID = nID;
        const std::string strClass = strprintf("bchouse%u", nID);
        h.houseID = Hash(strClass.begin(), strClass.end());
        h.nTier = HOUSE_TIER_BONDED_SOLO;
        h.nThresholdM = 1;
        h.strClassID = strClass;
        h.nDenomMgGold = 1000;
        h.vchRedemptionDestPK = BcV(keyPartner.GetPubKey());
        h.status = HOUSE_STATUS_OPEN;
        h.nRegisteredHeight = 1;
        h.nLastAttestHeight = 1;
        h.nNoCureHeight = nNoCure;
        h.nMintedUnits = 1000000;
        HousePartner p;
        p.vchPubKey = BcV(keyPartner.GetPubKey());
        p.status = HOUSE_PARTNER_ACTIVE;
        outPledge = Escrow(nID, h.houseID, 10 * COIN);
        p.vOutPledge.push_back(outPledge);
        p.amountPledge = 10 * COIN;
        h.vEscrowTranche.Edit().emplace_back(0u, 10 * COIN, 1u);
        h.vPartner.Add(p);
        for (size_t d = 0; d < nDeadPartners; d++) {
            const CKey key = BcKey(nID, 1 + (uint32_t)d);
            HousePartner q;
            q.vchPubKey = BcV(key.GetPubKey());
            q.status = HOUSE_PARTNER_ACTIVE;
            for (size_t k = 0; k < MAX_HOUSE_PLEDGE_OUTPOINTS; k++)
                q.vOutPledge.push_back(NewOut());   // spent before any block here (never in the coins)
            h.vPartner.Add(q);
        }
        vChange.clear();
        for (size_t c = 0; c < nLiveChange; c++) {
            vChange.push_back(Escrow(nID, h.houseID, COIN));
            h.EscrowListAdd(HOUSE_ESCROW_LIST_CHANGE, vChange.back());
        }
        for (size_t d = 0; d < nDeadList; d++)
            h.EscrowListAdd(HOUSE_ESCROW_LIST_RESERVE, NewOut());
        const int nSpend = chainActive.Height() + 1;
        if (fMaterialize) {
            BOOST_REQUIRE(MaterializeInsolvency(h, nSpend, TipCoin, OpPath::BLOCK));
            BOOST_REQUIRE_EQUAL(h.amountInsolventPot, 10 * COIN + (CAmount)nLiveChange * COIN);
        }
        if (fnEdit)
            fnEdit(h);
        BOOST_REQUIRE(SideDBTestAccess::WriteHouse(*phousetree, h));
        CHouse hRead;
        BOOST_REQUIRE(phousetree->GetHouse(nID, hRead));
        return hRead;
    }

    /** The CLOSE of a materialized failed house past its claim window holding the pledge and the change coins, as the
     *  CLOSE check computes its pinned outputs (hr1_12's case). cs_main held. */
    CMutableTransaction Close(const CHouse& h, const COutPoint& outPledge, const std::vector<COutPoint>& vChange)
    {
        const CAmount amountLive = 10 * COIN + (CAmount)vChange.size() * COIN;
        const CAmount amountSenior = SeniorSatsReserved(h.nInsolventUnits + h.nInsolventDepositPrincipal,
                                                        h.nInsolventGoldMg, h.amountInsolventPot,
                                                        h.nInsolventSatsPerGram);
        const CAmount amountResidual = h.amountInsolventPot > amountSenior ? h.amountInsolventPot - amountSenior : 0;
        const CAmount amountResidualPaid = std::min(amountResidual, amountLive);
        HouseClose cl;
        cl.nHouseID = h.nHouseID;
        CMutableTransaction close;
        close.nVersion = TRANSACTION_HOUSE_VERSION;
        close.nHouseOp = HOUSE_OP_CLOSE;
        close.vchHousePayload = BcEnc(cl);
        close.vin.push_back(CTxIn(outPledge));
        for (const COutPoint& o : vChange)
            close.vin.push_back(CTxIn(o));
        close.vin.push_back(CTxIn(Fund()));
        std::vector<std::pair<size_t, CAmount>> vShare;
        CAmount amountShareSum = 0;
        HouseResidualShares(h, amountResidualPaid, vShare, amountShareSum);
        for (const auto& sh : vShare)
            close.vout.emplace_back(sh.second, NoteScriptForPubKey(h.vPartner[sh.first].vchPubKey));
        if (amountLive - amountShareSum > 0)
            close.vout.emplace_back(amountLive - amountShareSum, MutualFundScript());
        close.vout.emplace_back(COIN - OP_FEE, BcP2PKH(0x43));
        SignOwned(close);
        return close;
    }

    /** Partner 0's TOPUP of HOUSE_MIN_PLEDGE at h for the next block, funded by FundCoinForTest(nFund), signed with
     *  BcKey(h's id, 0). fAfterFirst: built on the record as another such TOPUP in the block leaves it (that TOPUP's
     *  tranche is the newest and young: this one merges into it). cs_main held. */
    CTransactionRef Topup(const CHouse& h, int nFund, bool fAfterFirst = false)
    {
        const int nNext = chainActive.Height() + 1;
        HouseTopup t;
        t.nHouseID = h.nHouseID;
        t.nPartnerIndex = 0;
        size_t nNewest = 0;
        if (fAfterFirst) {
            t.amountMergePrior = HOUSE_MIN_PLEDGE;
            t.nMergePriorStart = (uint32_t)nNext;
        } else if (HouseTopupMergeRequired(h, 0, nNext, nNewest)) {
            t.amountMergePrior = h.vEscrowTranche[nNewest].amount;
            t.nMergePriorStart = h.vEscrowTranche[nNewest].nStartHeight;
        }
        CMutableTransaction mtx;
        mtx.nVersion = TRANSACTION_HOUSE_VERSION;
        mtx.nHouseOp = HOUSE_OP_TOPUP;
        mtx.vin.push_back(CTxIn(sidechain_test::FundCoinForTest(nFund, HOUSE_MIN_PLEDGE + COIN)));
        mtx.vout.emplace_back(HOUSE_MIN_PLEDGE, HouseEscrowScript(h.houseID));
        mtx.vout.emplace_back(COIN - OP_FEE, CScript() << OP_TRUE);
        mtx.vchHousePayload = BcEnc(t);
        BOOST_REQUIRE(BcKey(h.nHouseID, 0).Sign(HouseTopupSigHash(CTransaction(mtx), h.houseID), t.vchSig));
        mtx.vchHousePayload = BcEnc(t);
        return MakeTransactionRef(mtx);
    }

    /** The next block from a coinbase-only template, vtx appended. cs_main not held. */
    CBlock NextBlock(const std::vector<CTransactionRef>& vtx)
    {
        BlockAssembler::Options opts;
        opts.blockMinFeeRate = CFeeRate(MAX_MONEY);   // leaves every pooled tx out
        CBlock block;
        std::string strError;
        BOOST_REQUIRE_MESSAGE(BlockAssembler(Params(), opts).GenerateBMMBlock(block, strError, nullptr,
            std::vector<CMutableTransaction>(), uint256(), CScript() << OP_TRUE), strError);
        BOOST_REQUIRE_EQUAL(block.vtx.size(), 1U);
        {
            LOCK(cs_main);
            block.nTime = chainActive.Tip()->GetMedianTimePast() + 1;
        }
        for (const CTransactionRef& tx : vtx)
            block.vtx.push_back(tx);
        const int nCommit = GetWitnessCommitmentIndex(block);
        if (nCommit != -1 && block.vtx.size() > 1) {
            CMutableTransaction cb(*block.vtx[0]);
            cb.vout.erase(cb.vout.begin() + nCommit);
            block.vtx[0] = MakeTransactionRef(std::move(cb));
            LOCK(cs_main);
            GenerateCoinbaseCommitment(block, chainActive.Tip(), Params().GetConsensus());
        }
        block.hashMerkleRoot = BlockMerkleRoot(block);
        return block;
    }

    /** v's changes written to the units DB at the tip as a seeding, every before-image left out, so the tip's undo record
     *  stays small. (On a chain the rate-day, vault and demand records sit between the chain clock record and the undo
     *  records; the test DB has none, so a large undo value would share the clock record's LevelDB block, and each clock
     *  read would read it.) cs_main held. */
    void WriteUnitsSeed(const CUnitsView& v)
    {
        std::map<UnitsKey, UnitsSlot> mapChange, mapBefore;
        v.GetChanges(mapChange, mapBefore);
        for (std::pair<const UnitsKey, UnitsSlot>& p : mapBefore)
            p.second = boost::none;
        BOOST_REQUIRE(SideDBTestAccess::WriteBlock(*punitsdb, mapChange, mapBefore, chainActive.Tip()->GetBlockHash()));
    }
    /** The n keys after the chain clock record in the side DB: each one's prefix, length and value size. */
    std::string ClockNeighbours(size_t n)
    {
        BOOST_REQUIRE(psidedbroot);
        std::unique_ptr<CDBIterator> it(psidedbroot->NewIterator());
        UnitsKey seek;
        seek.v = {(unsigned char)SIDEDB_NS_UNITS, UNITS_CHAIN_CLOCK};
        it->Seek(seek);
        std::string s;
        for (size_t i = 0; i <= n && it->Valid(); i++, it->Next()) {
            UnitsKey key;
            if (!it->GetKey(key) || key.v.size() < 2)
                break;
            s += strprintf("%s%c/%u:%u", i ? " " : "", (char)key.v[1], (unsigned)key.v.size(), it->GetValueSize());
        }
        return s;
    }
    /** A short SWAP_PAY at house nID under lock: its pending swap put in v (12 g demanded at a bid of 1,200, the deadline
     *  reached), paid at the bid now (1,000), 2,000 mg short; one owned funding coin. cs_main held. */
    CTransactionRef ShortSwapPay(CUnitsView& v, const CChainClock& clock, uint32_t nID, const uint256& lock)
    {
        const uint64_t UNITS = 12000;
        const CScript scriptPayout = BcP2PKH(0x64);
        CSwapRecord rec;
        rec.nHouseID = nID;
        rec.nUnits = UNITS;
        rec.nChainID = 1;
        rec.vchContract.assign(20, 0xc0);
        rec.vchEthAddress.assign(20, 0xea);
        rec.vchPayoutScript.assign(scriptPayout.begin(), scriptPayout.end());
        rec.nBid0 = 1200;
        rec.nDemandHeight = 1;
        rec.nDeadlineActive = clock.nActiveTime;   // reached: the payment is at the bid now
        rec.nStatus = SWAP_PENDING;
        v.Put(SwapKey(lock), rec);
        NoteSwapPay p;
        p.nHouseID = nID;
        p.hashLock = lock;
        p.nRateNamed = 1000;
        p.fWasProtested = 0;
        CMutableTransaction pay;
        pay.nVersion = TRANSACTION_NOTE_VERSION;
        pay.nNoteOp = NOTE_OP_SWAP_PAY;
        pay.vchNotePayload = BcEnc(p);
        pay.vin.push_back(CTxIn(Fund()));
        pay.vout.emplace_back((CAmount)UNITS, scriptPayout);   // 12 g at 1,000 sats a gram
        pay.vout.emplace_back(COIN - (CAmount)UNITS - OP_FEE, BcP2PKH(0x65));
        SignOwned(pay);
        return MakeTransactionRef(std::move(pay));
    }
    /** The shared side DB compacted (its write buffer filed, its levels merged), as a node's is between blocks: a timing
     *  after a large seeding write then runs with no filing of that write in the background. */
    void CompactSideDB()
    {
        BOOST_REQUIRE(psidedbroot);
        psidedbroot->CompactRange(std::vector<unsigned char>(), std::vector<unsigned char>(252, 0xff));
    }
    /** TestBlockValidity on block once: required valid; its time in microseconds (run first, the block's scripts and
     *  signatures not yet checked). */
    int64_t CheckOnce(const CBlock& block, const std::string& strWhat)
    {
        LOCK(cs_main);
        CValidationState state;
        const int64_t t0 = GetTimeMicros();
        const bool fValid = TestBlockValidity(state, Params(), block, chainActive.Tip(), true, false);
        const int64_t t = GetTimeMicros() - t0;
        BOOST_REQUIRE_MESSAGE(fValid, strWhat + ": " + FormatStateMessage(state));
        return t;
    }
    /** TestBlockValidity on block: required valid; the least of nRuns timings after a warm run, in microseconds. */
    int64_t CheckTimed(const CBlock& block, int nRuns, const std::string& strWhat)
    {
        LOCK(cs_main);
        return MinMicros([&] {
            CValidationState state;
            const bool fValid = TestBlockValidity(state, Params(), block, chainActive.Tip(), true, false);
            BOOST_REQUIRE_MESSAGE(fValid, strWhat + ": " + FormatStateMessage(state));
        }, nRuns);
    }
    /** block connected (required to become the tip): its time in microseconds and this process's bytes written meanwhile
     *  (BcWrittenBytes: the side DB's batch and log, the block and undo files); logs its side DB commit's time and its
     *  regtest write kinds log line's (validation.h). cs_main not held. */
    int64_t ConnectMeasured(const CBlock& block, const std::string& strWhat, uint64_t& nWritten)
    {
        const uint64_t nW0 = BcWrittenBytes();
        const int64_t t0 = GetTimeMicros();
        sidechain_test::ProcessBlockWithoutMainchain(std::make_shared<const CBlock>(block));
        const int64_t t = GetTimeMicros() - t0;
        nWritten = BcWrittenBytes() - nW0;
        LOCK(cs_main);
        BOOST_REQUIRE_MESSAGE(chainActive.Tip()->GetBlockHash() == block.GetHash(), strWhat + ": didn't connect");
        BOOST_TEST_MESSAGE("block cost: " << strWhat << ": connected in " << t / 1000 << " ms, of which the side DB "
                           << "commit " << g_nLastSideDBCommitMicros / 1000 << " ms and the regtest write kinds log "
                           << g_nLastSideDBKindsLogMicros / 1000 << " ms");
        return t;
    }
    /** As above, and the block's side DB commit and its regtest write kinds log line (validation.h), microseconds. */
    int64_t ConnectMeasured(const CBlock& block, const std::string& strWhat, uint64_t& nWritten, int64_t& nCommit,
                            int64_t& nKindsLog)
    {
        const int64_t t = ConnectMeasured(block, strWhat, nWritten);
        nCommit = g_nLastSideDBCommitMicros;
        nKindsLog = g_nLastSideDBKindsLogMicros;
        return t;
    }
    /** The side DB batch of the connected block hashBlock, by record kind, from its undo record: for each kind (the
     *  registry's name, or the key's first two bytes) the keys put and their bytes as stored now (key and value), the
     *  keys erased (their key bytes) and the bytes they held before; then the undo record's own bytes and chunks, and
     *  the block's own bytes (its block file). nBatch: the kinds' bytes and the undo record's. cs_main not held. */
    std::string BlockWritesByKind(const CBlock& block, uint64_t& nBatch)
    {
        LOCK(cs_main);
        SideDBBlockUndo undo;
        BOOST_REQUIRE(ReadSideDBBlockUndo(*psidedbroot, block.GetHash(), undo));
        struct Kind {
            uint64_t nPut = 0, nPutBytes = 0, nErase = 0, nEraseBytes = 0, nBeforeBytes = 0;
        };
        std::map<std::string, Kind> mapKind;
        for (const SideDBBlockUndo::Before& b : undo.vBefore) {
            std::string strKind = "?";
            if (b.strKey.size() >= 2) {
                const SideDBRecordKind* pKind = FindSideDBRecordKind(b.strKey[0], (unsigned char)b.strKey[1]);
                strKind = pKind ? std::string(pKind->pszName) : HexStr(b.strKey.substr(0, 2));
            }
            Kind& k = mapKind[strKind];
            std::string strValue;
            if (psidedbroot->ReadSerialized(b.strKey, strValue)) {
                k.nPut++;
                k.nPutBytes += b.strKey.size() + strValue.size();
            } else {
                k.nErase++;
                k.nEraseBytes += b.strKey.size();
            }
            k.nBeforeBytes += b.strValue.size();
        }
        std::string strRecord, strWhy;
        uint32_t nChunks = 0;
        BOOST_REQUIRE(ReadSideDBUndoRecordBytes(*psidedbroot, block.GetHash(), strRecord, strWhy, &nChunks) ==
                      ReadResult::Found);
        nBatch = strRecord.size();
        std::string str;
        for (const auto& p : mapKind) {
            str += strprintf("%s: %u put, %u bytes; %u erased, %u bytes; %u bytes before | ", p.first, p.second.nPut,
                             p.second.nPutBytes, p.second.nErase, p.second.nEraseBytes, p.second.nBeforeBytes);
            nBatch += p.second.nPutBytes + p.second.nEraseBytes;
        }
        return str + strprintf("the undo record %u bytes in %u chunks | the block %u bytes", strRecord.size(), nChunks,
                               ::GetSerializeSize(block, SER_NETWORK, PROTOCOL_VERSION));
    }

    /** The shared side DB moved to disk at a node's cache size (BC_NODE_SIDEDB_CACHE), every record copied, the views
     *  reopened on it. LevelDB then reads its table files through mmap, as a node's does, and keeps none of their data
     *  blocks in its block cache (leveldb/table/format.cc: a block read from a mapped file isn't cachable), so each read
     *  checks the whole LevelDB block its key is in. Once a test. cs_main held. */
    bool fSideDBOnDisk = false;
    void SideDBToDisk()
    {
        if (fSideDBOnDisk)
            return;
        std::unique_ptr<CDBWrapper> pDisk(new CDBWrapper(GetDataDir() / "blocks" / "sidedb-disk", BC_NODE_SIDEDB_CACHE,
                                                         false /* fMemory */, true /* fWipe */, false,
                                                         BcSideDBWriteBuffer()));
        pDisk->MarkSideDB();
        {
            CDBBatch batch(*pDisk);
            std::unique_ptr<CDBIterator> it(psidedbroot->NewIterator());
            for (it->SeekToFirst(); it->Valid(); it->Next()) {
                std::string strKey, strValue;
                it->GetRawKeyValue(strKey, strValue);
                batch.WriteSerialized(strKey, strValue);
            }
            BOOST_REQUIRE(CommitSideDBOutsideBlock(*pDisk, batch, "test: the side DB copied to disk", true));
        }
        passettree.reset();
        pbilltree.reset();
        phousetree.reset();
        ppooltree.reset();
        punitsdb.reset();
        psidechaintree.reset();
        psidedbroot.swap(pDisk);
        psidechaintree.reset(new CSidechainTreeDB(*psidedbroot));
        passettree.reset(new BitAssetDB(*psidedbroot));
        pbilltree.reset(new BillDB(*psidedbroot));
        phousetree.reset(new HouseDB(*psidedbroot));
        ppooltree.reset(new PoolDB(*psidedbroot));
        punitsdb.reset(new CUnitsDB(*psidedbroot));
        BcClockIndexIfAsked();
        pDisk.reset();   // the in-memory one
        fSideDBOnDisk = true;
    }
    /** The shared side DB on disk laid out again as a node's is after long use, with no table holding a whole seeding
     *  write: every record copied in 4 MiB batches to a new side DB with a 4 MiB write buffer (so LevelDB files them
     *  level by level in its usual 2 MiB tables), that one compacted and its compactions left to end
     *  (BcWaitSideDBSettled), then put in the old one's place and opened again at the node's write buffer
     *  (BcSideDBWriteBuffer), the views on it. Its line: the time, and the levels before and after. cs_main held. */
    std::string SideDBRelaid()
    {
        BOOST_REQUIRE(fSideDBOnDisk);
        const int64_t t0 = GetTimeMillis();
        const std::string strBefore = BcSideDBLevels(*psidedbroot);
        const fs::path dir = GetDataDir() / "blocks" / "sidedb-disk", dirNew = GetDataDir() / "blocks" / "sidedb-relaid";
        int64_t nSettleMs = 0;
        {
            CDBWrapper relaid(dirNew, BC_NODE_SIDEDB_CACHE, false /* fMemory */, true /* fWipe */, false, 4 << 20);
            relaid.MarkSideDB();
            std::unique_ptr<CDBBatch> pBatch(new CDBBatch(relaid));
            std::unique_ptr<CDBIterator> it(psidedbroot->NewIterator());
            for (it->SeekToFirst(); it->Valid(); it->Next()) {
                std::string strKey, strValue;
                it->GetRawKeyValue(strKey, strValue);
                pBatch->WriteSerialized(strKey, strValue);
                if (pBatch->SizeEstimate() >= (4 << 20)) {
                    BOOST_REQUIRE(CommitSideDBOutsideBlock(relaid, *pBatch, "test: the side DB relaid", false));
                    pBatch.reset(new CDBBatch(relaid));
                }
            }
            BOOST_REQUIRE(CommitSideDBOutsideBlock(relaid, *pBatch, "test: the side DB relaid", true));
            it.reset();
            relaid.CompactRange(std::vector<unsigned char>(), std::vector<unsigned char>(252, 0xff));
            nSettleMs = BcWaitSideDBSettled(relaid, 30 * 60 * 1000);
            BOOST_REQUIRE_MESSAGE(nSettleMs >= 0, "the relaid side DB's compactions didn't end in 30 minutes");
        }
        passettree.reset();
        pbilltree.reset();
        phousetree.reset();
        ppooltree.reset();
        punitsdb.reset();
        psidechaintree.reset();
        psidedbroot.reset();
        fs::remove_all(dir);
        fs::rename(dirNew, dir);
        psidedbroot.reset(new CDBWrapper(dir, BC_NODE_SIDEDB_CACHE, false /* fMemory */, false /* fWipe */, false,
                                         BcSideDBWriteBuffer()));
        psidedbroot->MarkSideDB();
        psidechaintree.reset(new CSidechainTreeDB(*psidedbroot));
        passettree.reset(new BitAssetDB(*psidedbroot));
        pbilltree.reset(new BillDB(*psidedbroot));
        phousetree.reset(new HouseDB(*psidedbroot));
        ppooltree.reset(new PoolDB(*psidedbroot));
        punitsdb.reset(new CUnitsDB(*psidedbroot));
        BcClockIndexIfAsked();
        return strprintf("relaid in %d ms (its compactions ended %d ms after the copy's), the levels (level:files/MiB) "
                         "%s before, %s after", GetTimeMillis() - t0, nSettleMs, strBefore,
                         BcSideDBLevels(*psidedbroot));
    }
    /** With -- bc-evict-ldb, the side DB on disk, on Linux: the side DB closed (so this process maps none of its table
     *  files), each table file (.ldb) synced and dropped from the OS page cache (POSIX_FADV_DONTNEED), and the side DB
     *  reopened at a node's cache size with the views on it, so the next block reads its records from the disk. Its line:
     *  the files, their bytes, and the share of their pages in the page cache before and after (mincore); "" when not
     *  asked. cs_main held. */
    std::string EvictSideDBTables()
    {
        if (!fSideDBOnDisk || !RunArgAsked("bc-evict-ldb"))
            return "";
#if defined(__linux__)
        const fs::path dir = GetDataDir() / "blocks" / "sidedb-disk";
        passettree.reset();
        pbilltree.reset();
        phousetree.reset();
        ppooltree.reset();
        punitsdb.reset();
        psidechaintree.reset();
        psidedbroot.reset();
        const size_t nPage = sysconf(_SC_PAGESIZE);
        uint64_t nFiles = 0, nBytes = 0, nPages = 0, nBefore = 0, nAfter = 0;
        const auto fnResident = [&](void* p, size_t nLen) {
            std::vector<unsigned char> v((nLen + nPage - 1) / nPage);
            uint64_t n = 0;
            if (mincore(p, nLen, v.data()) == 0)
                for (unsigned char c : v)
                    n += c & 1;
            return n;
        };
        for (fs::directory_iterator it(dir), end; it != end; ++it) {
            if (it->path().extension() != ".ldb")
                continue;
            const int fd = open(it->path().string().c_str(), O_RDONLY);
            if (fd < 0)
                continue;
            struct stat st;
            if (fstat(fd, &st) == 0 && st.st_size > 0) {
                const size_t nLen = st.st_size;
                void* p = mmap(nullptr, nLen, PROT_READ, MAP_SHARED, fd, 0);
                if (p != MAP_FAILED)
                    nBefore += fnResident(p, nLen);
                fdatasync(fd);
                posix_fadvise(fd, 0, 0, POSIX_FADV_DONTNEED);
                if (p != MAP_FAILED) {
                    nAfter += fnResident(p, nLen);
                    munmap(p, nLen);
                }
                nFiles++;
                nBytes += nLen;
                nPages += (nLen + nPage - 1) / nPage;
            }
            close(fd);
        }
        psidedbroot.reset(new CDBWrapper(dir, BC_NODE_SIDEDB_CACHE, false /* fMemory */, false /* fWipe */, false,
                                         BcSideDBWriteBuffer()));
        psidedbroot->MarkSideDB();
        psidechaintree.reset(new CSidechainTreeDB(*psidedbroot));
        passettree.reset(new BitAssetDB(*psidedbroot));
        pbilltree.reset(new BillDB(*psidedbroot));
        phousetree.reset(new HouseDB(*psidedbroot));
        ppooltree.reset(new PoolDB(*psidedbroot));
        punitsdb.reset(new CUnitsDB(*psidedbroot));
        BcClockIndexIfAsked();
        return strprintf("%u table files, %u bytes: %.1f%% of their pages in the page cache before, %.1f%% after",
                         nFiles, nBytes, 100.0 * nBefore / std::max<uint64_t>(nPages, 1),
                         100.0 * nAfter / std::max<uint64_t>(nPages, 1));
#else
        return "the table files not evicted (Linux only)";
#endif
    }
    /** The side DB's raw keys from strFrom up to and including strTo, each as its namespace byte (or root key byte), its
     *  record prefix, its length and its value's size. */
    std::string RawKeysBetween(const std::string& strFrom, const std::string& strTo)
    {
        std::unique_ptr<CDBIterator> it(psidedbroot->NewIterator());
        std::string s;
        size_t n = 0;
        UnitsKey seek;   // serialized as its bytes alone
        seek.v.assign(strFrom.begin(), strFrom.end());
        for (it->Seek(seek); it->Valid(); it->Next()) {
            std::string strKey, strValue;
            it->GetRawKeyValue(strKey, strValue);
            if (strKey > strTo)
                break;
            const unsigned char c0 = strKey.empty() ? 0 : (unsigned char)strKey[0];
            if (c0 < 0x20)
                s += strprintf("%s%u%c/%u:%u", n ? " " : "", c0, strKey.size() > 1 ? strKey[1] : '-',
                               (unsigned)strKey.size(), (unsigned)strValue.size());
            else
                s += strprintf("%s%c/%u:%u", n ? " " : "", (char)c0, (unsigned)strKey.size(), (unsigned)strValue.size());
            n++;
        }
        return s;
    }
    /** A value of nBytes written at raw root key strKey (0: the key erased), the side DB then compacted. cs_main held. */
    void PutRootValue(const std::string& strKey, size_t nBytes)
    {
        CDBBatch batch(*psidedbroot);
        if (nBytes)
            batch.WriteSerialized(strKey, std::string(nBytes, '\x22'));
        else
            batch.EraseSerialized(strKey);
        BOOST_REQUIRE(CommitSideDBOutsideBlock(*psidedbroot, batch, "test: a root value", true));
        CompactSideDB();
    }
    /** A record of nBytes (0: none) in chunks under raw root key strPrefix, as a block's commit writes a partner record,
     *  any record there before erased, the side DB then compacted. cs_main held. */
    void PutRootChunks(const std::string& strPrefix, size_t nBytes)
    {
        CDBBatch batch(*psidedbroot);
        StageEraseSideDBChunks(batch, *psidedbroot, strPrefix);
        if (nBytes)
            StageSideDBChunks(batch, strPrefix, std::string(nBytes, '\x22'));
        BOOST_REQUIRE(CommitSideDBOutsideBlock(*psidedbroot, batch, "test: a root record in chunks", true));
        CompactSideDB();
    }
    /** House nID's partner record's serialized size, put together from its chunks. cs_main held. */
    /** House nID with the largest partner record the rules allow: 64 partners of 64 pledges, 4,096 tranches, each
     *  partner's merged coin of 128 parts (318,278 bytes); fnEdit then edits it. cs_main held. */
    void SeedLargestHouse(uint32_t nID, const std::function<void(CHouse&)>& fnEdit = nullptr)
    {
        COutPoint outPledge;
        std::vector<COutPoint> vChange;
        SeedHouse(nID, 0, false, 0, 0, MAX_HOUSE_PARTNERS - 1, outPledge, vChange, [&](CHouse& h) {
            HousePartner& p0 = h.vPartner.Edit(0);
            while (p0.vOutPledge.size() < MAX_HOUSE_PLEDGE_OUTPOINTS)
                p0.vOutPledge.push_back(NewOut());
            std::vector<CEscrowTranche>& vTranche = h.vEscrowTranche.Edit();
            while (vTranche.size() < (size_t)MAX_HOUSE_PARTNERS * MAX_HOUSE_PLEDGE_OUTPOINTS)
                vTranche.emplace_back((uint32_t)(vTranche.size() % MAX_HOUSE_PARTNERS), HOUSE_MIN_PLEDGE, 1u);
            for (size_t i = 0; i < h.vPartner.size(); i++) {
                HousePartner& p = h.vPartner.Edit(i);
                p.outMerged = p.vOutPledge.back();
                p.amountMergedFounding = HOUSE_MIN_PLEDGE;
                for (uint32_t n = 0; n < MAX_HOUSE_PLEDGE_PARTS; n++)
                    p.vMergedPart.emplace_back(1 + n, HOUSE_MIN_PLEDGE);
            }
            if (fnEdit)
                fnEdit(h);
        });
    }
    size_t PartnersRecordBytes(uint32_t nID)
    {
        std::string str, strWhy;
        BOOST_REQUIRE(ReadSideDBChunks(*phousetree, HouseDB::PartnersRecordKey(nID), str, strWhy) == ReadResult::Found);
        return str.size();
    }
    /** A block undo record of nBytes (0: none) at hashBlock, in chunks as a block's commit writes it, in one synced
     *  batch with the raw root records vAlso; the side DB then compacted if fCompact. cs_main held. */
    void PutUndoChunks(const uint256& hashBlock, size_t nBytes, bool fCompact,
                       const std::vector<std::pair<std::string, std::string>>& vAlso = {})
    {
        CDBBatch batch(*psidedbroot);
        for (const auto& kv : vAlso)
            batch.WriteSerialized(kv.first, kv.second);
        if (nBytes)
            StageSideDBUndoRecordBytes(batch, *psidedbroot, hashBlock, std::string(nBytes, '\x22'));
        else
            StageEraseSideDBUndoRecord(batch, *psidedbroot, hashBlock);
        BOOST_REQUIRE(CommitSideDBOutsideBlock(*psidedbroot, batch, "test: an undo record", true));
        if (fCompact)
            CompactSideDB();
    }
    /** The on-disk side DB's table files: their count and bytes, and the largest's bytes. */
    std::string SideDBFiles(uint64_t* pnBytes = nullptr)
    {
        size_t nFiles = 0;
        uint64_t nBytes = 0, nLargest = 0, nAll = 0;
        const fs::path dir = GetDataDir() / "blocks" / "sidedb-disk";
        if (fs::exists(dir))
            for (fs::directory_iterator it(dir); it != fs::directory_iterator(); ++it) {
                boost::system::error_code ec;
                const uint64_t n = fs::file_size(it->path(), ec);
                if (ec)
                    continue;   // gone since the listing (LevelDB's own deletes)
                nAll += n;
                if (it->path().extension() != ".ldb")
                    continue;
                nFiles++;
                nBytes += n;
                nLargest = std::max(nLargest, n);
            }
        if (pnBytes)
            *pnBytes = nAll;
        return strprintf("%u table files of %u bytes (largest %u; the directory %u)", nFiles, nBytes, nLargest, nAll);
    }
    /** House nID's rate posted at 100,000 / 101,000 through a units view, written as a seeding (in effect from the next
     *  block). cs_main held. */
    void SeedRate(uint32_t nID)
    {
        CUnitsView v(punitsdb.get());
        CChainClock clock;
        BOOST_REQUIRE(GetChainClock(v, clock));
        std::string strReject;
        BOOST_REQUIRE_MESSAGE(ApplyHouseRatePost(v, nID, 100000, 101000, (uint32_t)chainActive.Height(), clock.nMonoTime,
                                                 Params().GetConsensus().GramAt(chainActive.Height() + 1), strReject),
                              "setup: rate post refused: " + strReject);
        WriteUnitsSeed(v);
    }
    /** A bill ISSUE naming house ref as its reference (connect reads ref's rate), body i, signed by the drawer and the
     *  acceptor; one owned funding coin. cs_main held. */
    CTransactionRef BillIssueNaming(const CHouse& ref, const CKey& drawer, const CKey& acceptor, const CKey& holder,
                                    uint32_t i)
    {
        BillIssue issue;
        const std::string strBody = strprintf("block cost bill %u", i);
        issue.vchEncryptedBody.assign(strBody.begin(), strBody.end());
        issue.amount = 1000;
        issue.nMaturityHeight = (uint32_t)chainActive.Height() + 100;
        issue.nGraceBlocks = 0;
        issue.vchDrawerPubKey = BcV(drawer.GetPubKey());
        issue.vchAcceptorPubKey = BcV(acceptor.GetPubKey());
        issue.vchHolderPubKey = BcV(holder.GetPubKey());
        issue.nRefHouseID = ref.nHouseID;
        issue.nExpiryHeight = (uint32_t)chainActive.Height() + 10;
        const uint256 billID = BillIDFromBody(issue.vchEncryptedBody);
        const CAmount amountBond = COIN / 100;
        const uint256 digest = BillIssueDigest(issue, billID, amountBond, ref.houseID);
        BOOST_REQUIRE(drawer.Sign(digest, issue.vchDrawerSig));
        BOOST_REQUIRE(acceptor.Sign(digest, issue.vchAcceptorSig));
        CMutableTransaction mtx;
        mtx.nVersion = TRANSACTION_BILL_VERSION;
        mtx.nBillOp = BILL_OP_ISSUE;
        mtx.vin.push_back(CTxIn(Fund()));
        mtx.vout.emplace_back(BILL_TITLE_VALUE, BillScriptForPubKey(issue.vchHolderPubKey));
        mtx.vout.emplace_back(amountBond, BillEscrowScript(billID));
        mtx.vout.emplace_back(COIN - BILL_TITLE_VALUE - amountBond - OP_FEE, BcP2PKH(0x5e));
        mtx.vchBillPayload = BcEnc(issue);
        SignOwned(mtx);
        return MakeTransactionRef(std::move(mtx));
    }
    /** Bill nBillID written to the bill DB, active: a body of nBodyBytes, nLinks endorsements of the largest size,
     *  its holder keyHolder (new) and its title coin (outTitle, owned). fPastGrace: matured a block ago with no grace
     *  (its holder may CLAIM the bond), its bond coin made (the bill's outEscrow). cs_main not held. */
    CBill SeedBill(uint32_t nBillID, size_t nLinks, size_t nBodyBytes, CKey& keyHolder, COutPoint& outTitle,
                   bool fPastGrace = false)
    {
        keyHolder.MakeNewKey(true);
        keystore.AddKey(keyHolder);
        LOCK(cs_main);
        CBill bill;
        bill.nBillID = nBillID;
        bill.billID = ArithToUint256(arith_uint256(0xb7300000 + (uint64_t)nBillID));
        bill.vchEncryptedBody.assign(nBodyBytes, 0xb0);
        bill.amount = 20000;
        bill.amountEscrow = COIN / 100;
        bill.nIssuedHeight = 1;
        bill.nMaturityHeight = fPastGrace ? (uint32_t)chainActive.Height() - 1 : 100000;
        bill.nGraceBlocks = 0;
        bill.vchDrawerPubKey = BcV(BcKey(nBillID, 1).GetPubKey());
        bill.vchAcceptorPubKey = BcV(BcKey(nBillID, 2).GetPubKey());
        bill.vchHolderPubKey = BcV(keyHolder.GetPubKey());
        bill.status = BILL_STATUS_ACTIVE;
        BillEndorsement e;
        e.vchFrom = BcV(BcKey(nBillID, 3).GetPubKey());
        e.vchTo = BcV(BcKey(nBillID, 4).GetPubKey());
        e.nAtHeight = 1;
        e.vchSig.assign(71, 0x30);   // the longest low-S DER signature
        bill.vEndorsement.assign(nLinks, e);
        if (fPastGrace) {
            bill.outEscrow = NewOut();
            Coin escrow(CTxOut(bill.amountEscrow, BillEscrowScript(bill.billID)), 1, false, false, false, uint256());
            escrow.SetBill(true, nBillID);
            pcoinsTip->AddCoin(bill.outEscrow, std::move(escrow), false);
        }
        BOOST_REQUIRE(SideDBTestAccess::WriteBills(*pbilltree, {bill}));
        outTitle = NewOut();
        const CTxOut out(BILL_TITLE_VALUE, BillScriptForPubKey(bill.vchHolderPubKey));
        Coin c(out, 1, false, false, false, uint256());
        c.SetBill(false, bill.nBillID);
        pcoinsTip->AddCoin(outTitle, std::move(c), false);
        mapOwned[outTitle] = out;
        return bill;
    }
    /** The holder's CLAIM of bill's bond (SeedBill's fPastGrace): its bond coin alone in, the bond less OP_FEE to the
     *  holder. cs_main not held. */
    CTransactionRef ClaimBill(const CBill& bill, const CKey& keyHolder)
    {
        BillClaim c;
        c.nBillID = bill.nBillID;
        c.vchHolderSig.assign(71, 0x30);
        CMutableTransaction mtx;
        mtx.nVersion = TRANSACTION_BILL_VERSION;
        mtx.nBillOp = BILL_OP_CLAIM;
        mtx.vin.push_back(CTxIn(bill.outEscrow));
        mtx.vout.emplace_back(bill.amountEscrow - OP_FEE, BillScriptForPubKey(bill.vchHolderPubKey));
        mtx.vchBillPayload = BcEnc(c);
        BOOST_REQUIRE(keyHolder.Sign(BillClaimSigHash(CTransaction(mtx), bill.billID, false), c.vchHolderSig));
        mtx.vchBillPayload = BcEnc(c);
        return MakeTransactionRef(std::move(mtx));
    }
    /** The holder's ENDORSE of bill (holding nLinks) to a fresh key keyTo, spending outTitle, paying nFee; its new title
     *  coin owned. cs_main not held. */
    CTransactionRef EndorseBill(const CBill& bill, size_t nLinks, const CKey& keyFrom, const COutPoint& outTitle,
                                CKey& keyTo, CAmount nFee)
    {
        keyTo.MakeNewKey(true);
        keystore.AddKey(keyTo);
        LOCK(cs_main);
        BillEndorse en;
        en.nBillID = bill.nBillID;
        en.endorsement.vchFrom = BcV(keyFrom.GetPubKey());
        en.endorsement.vchTo = BcV(keyTo.GetPubKey());
        en.endorsement.nAtHeight = (uint32_t)chainActive.Height();
        BOOST_REQUIRE(keyFrom.Sign(BillEndorseSigHash(bill.billID, en.endorsement.vchFrom, en.endorsement.vchTo,
                                                      en.endorsement.nAtHeight, (uint32_t)nLinks),
                                   en.endorsement.vchSig));
        BOOST_REQUIRE(nFee >= BillEndorseFeeFloor(nLinks + 1));
        const CAmount nFund = nFee + COIN;
        CMutableTransaction mtx;
        mtx.nVersion = TRANSACTION_BILL_VERSION;
        mtx.nBillOp = BILL_OP_ENDORSE;
        mtx.vin.push_back(CTxIn(outTitle));
        mtx.vin.push_back(CTxIn(Fund(nFund)));
        mtx.vout.emplace_back(BILL_TITLE_VALUE, BillScriptForPubKey(en.endorsement.vchTo));
        mtx.vout.emplace_back(nFund - nFee, BcP2PKH(0x5e));
        mtx.vchBillPayload = BcEnc(en);
        SignOwned(mtx);
        const CTransactionRef tx = MakeTransactionRef(std::move(mtx));
        mapOwned[COutPoint(tx->GetHash(), 0)] = tx->vout[0];
        return tx;
    }
    /** One transaction of 50 inputs, each spending a bare script of 50 CHECKSIGs, each after an OP_CODESEPARATOR (each
     *  check hashes the transaction with its own script code, so the input's midstate store doesn't serve it): 2,500
     *  checks, the per-transaction legacy count's limit. Data outputs pad it to at most nWeight. Each signature is
     *  DER-valid and doesn't verify, so its check returns false and the script goes on. cs_main held. */
    CTransactionRef LegacyChecksTx(size_t nWeight)
    {
        const size_t K = 50, N = MAX_TX_LEGACY_SIGOPS / K;
        CScript script;
        script << BcV(BcKey(0x7e, 0).GetPubKey());
        for (size_t k = 0; k < K; k++)
            script << OP_2DUP << OP_CODESEPARATOR << OP_CHECKSIG << OP_DROP;
        script << OP_2DROP << OP_1;
        const std::vector<unsigned char> vchSig{0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01, SIGHASH_ALL};
        CMutableTransaction mtx;
        mtx.nVersion = 1;
        for (size_t i = 0; i < N; i++) {
            const COutPoint o = NewOut();
            pcoinsTip->AddCoin(o, Coin(CTxOut(COIN, script), 1, false, false, false, uint256()), false);
            mtx.vin.push_back(CTxIn(o, CScript() << vchSig));
        }
        mtx.vout.emplace_back((CAmount)N * COIN - OP_FEE, BcP2PKH(0x7e));
        CScript pad;
        pad << OP_RETURN;
        pad.insert(pad.end(), 9000, (unsigned char)OP_0);
        while ((size_t)GetTransactionWeight(CTransaction(mtx)) + 4 * (pad.size() + 11) <= nWeight)
            mtx.vout.emplace_back(0, pad);
        return MakeTransactionRef(std::move(mtx));
    }
    /** Transactions making nChecks signature checks in all, at most 5,000 each (with their digest bytes, within
     *  MAX_TX_CHECK_UNITS): P2WSH inputs whose witness script runs 66 CHECKSIGs (its operation limit's most), the last
     *  fewer. Each signature is DER-valid and doesn't verify, so each check runs to the end, returns false and the
     *  script goes on. cs_main held. */
    std::vector<CTransactionRef> WitnessChecksTxs(uint64_t nChecks)
    {
        const uint64_t K = 66;
        const std::vector<unsigned char> vchSig{0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01, SIGHASH_ALL};
        std::vector<CTransactionRef> vtx;
        while (nChecks > 0) {
            CMutableTransaction mtx;
            mtx.nVersion = 1;
            uint64_t nTx = 0;
            CAmount nIn = 0;
            while (nChecks > 0 && nTx + std::min(K, nChecks) <= 5000) {
                const uint64_t k = std::min(K, nChecks);
                CScript script;
                script << BcV(BcKey(0x7f, 0).GetPubKey());
                for (uint64_t i = 0; i < k; i++)
                    script << OP_2DUP << OP_CHECKSIG << OP_DROP;
                script << OP_2DROP << OP_1;
                uint256 hash;
                CSHA256().Write(script.data(), script.size()).Finalize(hash.begin());
                const CScript scriptOut = CScript() << OP_0 << std::vector<unsigned char>(hash.begin(), hash.end());
                const COutPoint o = NewOut();
                pcoinsTip->AddCoin(o, Coin(CTxOut(COIN, scriptOut), 1, false, false, false, uint256()), false);
                mtx.vin.push_back(CTxIn(o));
                mtx.vin.back().scriptWitness.stack = {vchSig, std::vector<unsigned char>(script.begin(), script.end())};
                nIn += COIN;
                nTx += k;
                nChecks -= k;
            }
            mtx.vout.emplace_back(nIn - OP_FEE, BcP2PKH(0x7f));
            vtx.push_back(MakeTransactionRef(std::move(mtx)));
        }
        return vtx;
    }
};

} // namespace

BOOST_FIXTURE_TEST_SUITE(block_cost_tests, BcSetup)

// (a) N two-coin ESCROW_MERGEs of the CHANGE list at one house in one block (each its own two coins: the most list
// changes a block can stage at one house per byte), N up to the weight limit.
BOOST_AUTO_TEST_CASE(block_cost_merges_at_one_house, *boost::unit_test::disabled())
{
    const uint32_t nID = 1301;
    // One merge's weight sets N's top
    CMutableTransaction shape;
    {
        HouseEscrowMerge m;
        m.nHouseID = nID;
        m.nList = HOUSE_ESCROW_LIST_CHANGE;
        shape.nVersion = TRANSACTION_HOUSE_VERSION;
        shape.nHouseOp = HOUSE_OP_ESCROW_MERGE;
        shape.vchHousePayload = BcEnc(m);
        shape.vin.resize(2);
        shape.vout.emplace_back(2 * COIN, HouseEscrowScript(uint256()));
    }
    const int64_t nWeight = GetTransactionWeight(CTransaction(shape));
    const size_t nMax = (size_t)((MAX_BLOCK_WEIGHT - 80000) / nWeight);
    std::vector<CTransactionRef> vMerge;
    {
        LOCK(cs_main);
        COutPoint outPledge;
        std::vector<COutPoint> vChange;
        const CHouse h = SeedHouse(nID, 0, false, 2 * nMax, 0, 0, outPledge, vChange);
        for (size_t i = 0; i < nMax; i++) {
            CMutableTransaction m = shape;
            m.vin[0] = CTxIn(vChange[2 * i]);
            m.vin[1] = CTxIn(vChange[2 * i + 1]);
            m.vout[0] = CTxOut(2 * COIN, HouseEscrowScript(h.houseID));
            vMerge.push_back(MakeTransactionRef(std::move(m)));
        }
    }
    BOOST_TEST_MESSAGE("block cost (a): one merge " << nWeight << " weight; at most " << nMax << " in a block");
    int64_t nFirstPer = 0, nPer1000 = 0;
    for (size_t n : {(size_t)250, (size_t)500, (size_t)1000, (size_t)2000, (size_t)4000, nMax}) {
        if (n > nMax)
            continue;
        const std::vector<CTransactionRef> vtx(vMerge.begin(), vMerge.begin() + n);
        const CBlock block = NextBlock(vtx);
        const int64_t t = CheckTimed(block, 3, strprintf("block cost (a): %u merges", (unsigned)n));
        const int64_t nPer = t * 1000 / (int64_t)n;   // ns
        if (!nFirstPer)
            nFirstPer = nPer;
        if (n == 1000)
            nPer1000 = nPer;
        BOOST_TEST_MESSAGE("block cost (a): " << n << " merges at one house: ConnectBlock " << t << " us, "
                           << nPer << " ns a merge (" << strprintf("%.2f", (double)nPer / nFirstPer)
                           << " x the 250-merge block's)");
    }
    // The same 1,000 merges at a house whose record holds 4,032 more pledges (63 partners): each merge copies the
    // record, so the difference is the copies' cost per pledge
    {
        const uint32_t nBig = 1302;
        const size_t n = 1000, nDeadPartners = MAX_HOUSE_PARTNERS - 1;
        std::vector<CTransactionRef> vtx;
        {
            LOCK(cs_main);
            COutPoint outPledge;
            std::vector<COutPoint> vChange;
            const CHouse h = SeedHouse(nBig, 0, false, 2 * n, 0, nDeadPartners, outPledge, vChange);
            for (size_t i = 0; i < n; i++) {
                CMutableTransaction m = shape;
                HouseEscrowMerge mg;
                mg.nHouseID = nBig;
                mg.nList = HOUSE_ESCROW_LIST_CHANGE;
                m.vchHousePayload = BcEnc(mg);
                m.vin[0] = CTxIn(vChange[2 * i]);
                m.vin[1] = CTxIn(vChange[2 * i + 1]);
                m.vout[0] = CTxOut(2 * COIN, HouseEscrowScript(h.houseID));
                vtx.push_back(MakeTransactionRef(std::move(m)));
            }
        }
        const int64_t t = CheckTimed(NextBlock(vtx), 3, "block cost (a): 1,000 merges at the larger house");
        const int64_t nPer = t * 1000 / (int64_t)n;
        const size_t nPledges = nDeadPartners * MAX_HOUSE_PLEDGE_OUTPOINTS;
        BOOST_TEST_MESSAGE("block cost (a): 1000 merges at a house with " << nPledges + 1 << " pledges: ConnectBlock "
                           << t << " us, " << nPer << " ns a merge (" << (nPer - nPer1000) << " ns more than at one "
                           "pledge: " << strprintf("%.1f", (double)(nPer - nPer1000) / nPledges) << " ns a pledge)");
    }
    uint64_t nWritten = 0;
    const int64_t tConnect = ConnectMeasured(NextBlock(std::vector<CTransactionRef>(vMerge.begin(), vMerge.begin() + nMax)),
                                             "block cost (a): the weight limit's merges", nWritten);
    BOOST_TEST_MESSAGE("block cost (a): " << nMax << " merges at one house connected: " << tConnect / 1000 << " ms, "
                       << nWritten << " bytes written");
}

// (b), (c): CLOSEs walking dead entries; the block's height past the claim window.
BOOST_AUTO_TEST_CASE(block_cost_close_walks, *boost::unit_test::disabled())
{
    const uint32_t nNoCure = 2;
    MineEmpty((int)(nNoCure + Params().GetConsensus().nInsolventClaimWindow) - chainActive.Height() + 2);
    const size_t nList = 16384;
    const size_t nDeadPartners = MAX_HOUSE_PARTNERS - 1;
    const size_t nPledges = nDeadPartners * MAX_HOUSE_PLEDGE_OUTPOINTS;
    CBlock blockNone, blockList, blockPledge, blockFull;
    size_t nFullHouses = 0, nFullEntries = 0;
    {
        CMutableTransaction cNone, cList, cPledge;
        std::vector<CTransactionRef> vFull;
        {
            LOCK(cs_main);
            COutPoint outPledge;
            std::vector<COutPoint> vChange;
            CHouse h = SeedHouse(1401, nNoCure, true, 2, 0, 0, outPledge, vChange);
            const int nSpend = chainActive.Height() + 1;
            const uint32_t nCloses = HouseClaimWindowCloses(h, nSpend);
            BOOST_REQUIRE_MESSAGE(nCloses != 0 && (uint32_t)nSpend >= nCloses,
                                  strprintf("setup: the claim window closes at %u, the CLOSE's block is %d", nCloses,
                                            nSpend));
            cNone = Close(h, outPledge, vChange);
            h = SeedHouse(1402, nNoCure, true, 2, nList, 0, outPledge, vChange);
            cList = Close(h, outPledge, vChange);
            h = SeedHouse(1403, nNoCure, true, 2, 0, nDeadPartners, outPledge, vChange);
            cPledge = Close(h, outPledge, vChange);
            // (c): CLOSEs at houses of nList dead entries each, to about 400,000 entries in all
            for (uint32_t k = 0; nFullEntries + nList <= 400000; k++) {
                h = SeedHouse(1500 + k, nNoCure, true, 2, nList, 0, outPledge, vChange);
                vFull.push_back(MakeTransactionRef(Close(h, outPledge, vChange)));
                nFullEntries += nList;
                nFullHouses++;
            }
        }
        blockNone = NextBlock({MakeTransactionRef(cNone)});
        blockList = NextBlock({MakeTransactionRef(cList)});
        blockPledge = NextBlock({MakeTransactionRef(cPledge)});
        blockFull = NextBlock(vFull);
    }
    const int64_t tNone = CheckTimed(blockNone, 5, "block cost (b): the CLOSE with no dead entries");
    const int64_t tList = CheckTimed(blockList, 5, "block cost (b): the CLOSE with dead list entries");
    const int64_t tPledge = CheckTimed(blockPledge, 5, "block cost (b): the CLOSE with dead pledges");
    BOOST_TEST_MESSAGE("block cost (b): a CLOSE with no dead entries: ConnectBlock " << tNone << " us; with " << nList
                       << " dead RESERVE entries " << tList << " us (" << (tList - tNone) * 1000 / (int64_t)nList
                       << " ns an entry); with " << nPledges << " dead pledges " << tPledge << " us ("
                       << (tPledge - tNone) * 1000 / (int64_t)nPledges << " ns a pledge)");
    const int64_t tFull = CheckTimed(blockFull, 3, "block cost (c): the block of CLOSEs");
    BOOST_TEST_MESSAGE("block cost (c): " << nFullHouses << " CLOSEs walking " << nFullEntries
                       << " dead RESERVE entries in all: ConnectBlock " << tFull << " us ("
                       << tFull * 1000 / (int64_t)nFullEntries << " ns an entry)");
    uint64_t nWritten = 0;
    const int64_t tConnect = ConnectMeasured(blockFull, "block cost (c): the block of CLOSEs", nWritten);
    BOOST_TEST_MESSAGE("block cost (c): the " << nFullHouses << " CLOSEs connected: " << tConnect / 1000 << " ms, "
                       << nWritten << " bytes written");
}

namespace {
void BcBlockCount(const std::vector<CTransactionRef>& vtx, uint64_t& nChecks, uint64_t& nWalk);   // below
uint64_t BcCount(uint64_t nChecks, uint64_t nWalk);
uint64_t BcCloseBaseUnits(BcSetup& s, uint32_t nID, uint32_t nNoCure);
/** A dead RESERVE entry's walk units in a CLOSE: the entry walked (1) and its escrow units (EscrowCoinSpendUnits). */
const uint64_t BC_CLOSE_ENTRY_UNITS = 1 + ESCROW_LIST_WALK_UNITS;
} // namespace

// (j) One block of the worst each budget leaves to the others: 24 CLOSEs at houses of as many dead list entries as
// bring the CLOSEs' walk units (BlockWalkMeter's: each entry walked and its escrow units, BC_CLOSE_ENTRY_UNITS, past a
// probe house's CLOSE, BcCloseBaseUnits) to the walk budget, witness checks (66 an input on 237-byte witness scripts,
// full-size junk signatures) filling the rest of the signature-check count, which holds the CLOSEs' walk units at
// UNITS_WALK each, and the rest of the weight in spends of 57-byte coins whose programs count no units (OP_DUPs of a
// one-byte item, or OP_2ROTs of one-byte items, whichever takes longer alone); against each part alone and the
// verify-only block that fills the count. A walk unit's time is the combined block's less the witness checks' and free
// work's together, over its walk units: UNITS_WALK must be at least 1.15 times it in units, and the combined block at
// most the bar with 7.5% for parses (both checked), the unit and the bar being BC_BAR_UNIT_NS and BC_BAR_MS (the
// verify-only block's on the recorded box, before the library swap) carried to the run by SHA-256 samples, one before
// each timed block (test/block_cost_unit.h); this run's verify-only block is timed and recorded beside them. The block
// whose witness checks fill the count without the walk units (as before they counted) is refused at the switch and
// timed below it. ConnectBlock on one thread (script checks inline), the least of 3 runs, each on its own copy of the
// txs: their lock times set to the run's own number (every input final) and the CLOSEs signed again, so no run reads an
// earlier run's cached script results.
BOOST_AUTO_TEST_CASE(block_cost_combined_block, *boost::unit_test::disabled())
{
    struct Scope {
        const int nHeight = Params().GetConsensus().nFamilyRuleHeight;
        const int64_t nStart = Params().GetConsensus().vDeployments[Consensus::DEPLOYMENT_SEGWIT].nStartTime;
        const int64_t nTimeout = Params().GetConsensus().vDeployments[Consensus::DEPLOYMENT_SEGWIT].nTimeout;
        const int nThreads = nScriptCheckThreads;
        Scope()
        {
            UpdateVersionBitsParameters(Consensus::DEPLOYMENT_SEGWIT, Consensus::BIP9Deployment::ALWAYS_ACTIVE,
                                        Consensus::BIP9Deployment::NO_TIMEOUT);
            nScriptCheckThreads = 0;
        }
        ~Scope()
        {
            UpdateFamilyRuleHeight(nHeight);
            UpdateVersionBitsParameters(Consensus::DEPLOYMENT_SEGWIT, nStart, nTimeout);
            nScriptCheckThreads = nThreads;
        }
    } scope;
    const unsigned int FLAGS = SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS;
    const int RUNS = 3;
    const uint32_t nNoCure = 2;
    MineEmpty((int)(nNoCure + Params().GetConsensus().nInsolventClaimWindow) - chainActive.Height() + 2);

    // The CLOSEs: 24 houses of as many dead entries as the walk budget takes
    const size_t nHouses = 24;
    const auto fnBlockWalk = [&](const std::vector<CTransactionRef>& vtx) {
        uint64_t nChecks = 0, n = 0;
        LOCK(cs_main);
        BcBlockCount(vtx, nChecks, n);
        return n;
    };
    size_t nList = 0;
    uint64_t nCloseBase = 0;
    std::vector<CTransactionRef> vClose;
    {
        LOCK(cs_main);
        nCloseBase = BcCloseBaseUnits(*this, 1700 + nHouses, nNoCure);
        BOOST_REQUIRE(MAX_BLOCK_WALK_UNITS / nHouses > nCloseBase + BC_CLOSE_ENTRY_UNITS);
        nList = (MAX_BLOCK_WALK_UNITS / nHouses - nCloseBase) / BC_CLOSE_ENTRY_UNITS;
        for (uint32_t k = 0; k < nHouses; k++) {
            COutPoint outPledge;
            std::vector<COutPoint> vChange;
            const CHouse h = SeedHouse(1700 + k, nNoCure, true, 2, nList, 0, outPledge, vChange);
            vClose.push_back(MakeTransactionRef(Close(h, outPledge, vChange)));
        }
    }
    UpdateFamilyRuleHeight(chainActive.Height() + 1);
    const auto fnUnits = [&](const std::vector<CTransactionRef>& vtx) {
        uint64_t n = 0;
        LOCK(cs_main);
        for (const CTransactionRef& tx : vtx)
            n += GetTxCheckUnits(*tx, *pcoinsTip, FLAGS);
        return n;
    };
    const auto fnWeight = [](const std::vector<CTransactionRef>& vtx) {
        uint64_t n = 0;
        for (const CTransactionRef& tx : vtx)
            n += GetTransactionWeight(*tx);
        return n;
    };
    uint64_t nWalk = fnBlockWalk(vClose);
    while (nWalk > MAX_BLOCK_WALK_UNITS && vClose.size() > 1) {   // a charge the per-entry line misses
        vClose.pop_back();
        nWalk = fnBlockWalk(vClose);
    }
    BOOST_REQUIRE(nWalk <= MAX_BLOCK_WALK_UNITS);
    // within two CLOSEs of the budget
    BOOST_REQUIRE(nWalk + 2 * (nCloseBase + BC_CLOSE_ENTRY_UNITS * nList) >= MAX_BLOCK_WALK_UNITS);
    BOOST_TEST_MESSAGE(strprintf("block cost (j): %u CLOSEs at houses of %u dead list entries: %u walk units (%u an "
                                 "entry, %u a CLOSE besides)", vClose.size(), nList, nWalk, BC_CLOSE_ENTRY_UNITS,
                                 nCloseBase));
    const uint64_t nCloseUnits = fnUnits(vClose), nCloseWeight = fnWeight(vClose);

    // Txs spending nInputs fresh coins of spk, nPerTx inputs each, every input's scriptSig and witness from fnIn
    const auto fnTxs = [&](const CScript& spk, const std::function<void(CTxIn&)>& fnIn, size_t nPerTx, size_t nInputs) {
        std::vector<CTransactionRef> vtx;
        LOCK(cs_main);
        while (nInputs > 0) {
            const size_t n = std::min(nPerTx, nInputs);
            CMutableTransaction tx;
            for (size_t i = 0; i < n; i++) {
                const COutPoint o = NewOut();
                pcoinsTip->AddCoin(o, Coin(CTxOut(COIN, spk), 1, false, false, false, uint256()), false);
                tx.vin.emplace_back(o);
                fnIn(tx.vin.back());
            }
            tx.vout.emplace_back((CAmount)n * COIN - 10000, CScript() << OP_TRUE);
            vtx.push_back(MakeTransactionRef(std::move(tx)));
            nInputs -= n;
        }
        return vtx;
    };

    // The witness checks: `<pk> OP_0 OP_IF OP_ENDIF (OP_2DUP OP_CHECKSIG OP_DROP) x 66 OP_2DROP OP_1`, 237 bytes, each
    // input one full-size junk signature
    const CKey keyCheck = BcKey(9300, 0);
    CScript ws;
    ws << BcV(keyCheck.GetPubKey()) << OP_0 << OP_IF << OP_ENDIF;
    for (int i = 0; i < 66; i++)
        ws << OP_2DUP << OP_CHECKSIG << OP_DROP;
    ws << OP_2DROP << OP_1;
    BOOST_REQUIRE_EQUAL(ws.size(), 237U);
    std::vector<unsigned char> vchJunk{0x30, 0x44, 0x02, 0x20};
    for (int i = 0; i < 32; i++)
        vchJunk.push_back(i == 0 ? 0x3f : (unsigned char)(0x5a ^ i));
    vchJunk.push_back(0x02);
    vchJunk.push_back(0x20);
    for (int i = 0; i < 32; i++)
        vchJunk.push_back(i == 0 ? 0x2e : (unsigned char)(0xa5 ^ i));
    vchJunk.push_back((unsigned char)SIGHASH_ALL);
    const CScript spkCheck = GetScriptForWitness(ws);
    const auto fnWit = [&](CTxIn& in) {
        in.scriptWitness.stack = {vchJunk, std::vector<unsigned char>(ws.begin(), ws.end())};
    };
    const uint64_t nCheckPer = fnUnits(fnTxs(spkCheck, fnWit, 1, 1));
    const size_t nPerTx = (size_t)(MAX_TX_CHECK_UNITS / nCheckPer);
    const std::vector<CTransactionRef> vBar = fnTxs(spkCheck, fnWit, nPerTx, MAX_BLOCK_CHECK_UNITS / nCheckPer);
    const std::vector<CTransactionRef> vCheck =
        fnTxs(spkCheck, fnWit, nPerTx, (MAX_BLOCK_CHECK_UNITS - nCloseUnits - UNITS_WALK * nWalk) / nCheckPer);
    const std::vector<CTransactionRef> vCheckOld =
        fnTxs(spkCheck, fnWit, nPerTx, (MAX_BLOCK_CHECK_UNITS - nCloseUnits) / nCheckPer);

    // The free work: 57-byte programs counting no units, filling the weight the rest leaves
    const auto fnFill57 = [](CScript p, opcodetype op) {
        while (p.size() < 57)
            p << op;
        return p;
    };
    const CScript aFree[2] = {fnFill57(CScript() << OP_1, OP_DUP),
                              fnFill57(CScript() << OP_1 << OP_1 << OP_1 << OP_1 << OP_1 << OP_1, OP_2ROT)};
    const char* apszFree[2] = {"OP_DUPs of a one-byte item", "OP_2ROTs of one-byte items"};
    const auto fnNoIn = [](CTxIn&) {};
    const auto fnFillWeight = [&](const CScript& spk, uint64_t nRoom) {
        const int64_t w1 = GetTransactionWeight(*fnTxs(spk, fnNoIn, 1, 1)[0]);
        const int64_t w2 = GetTransactionWeight(*fnTxs(spk, fnNoIn, 2, 2)[0]);
        std::vector<CTransactionRef> vtx;
        int64_t nLeft = (int64_t)nRoom;
        while (nLeft >= w1) {
            const size_t k = std::min<int64_t>(2500, (nLeft - w1) / (w2 - w1) + 1);
            std::vector<CTransactionRef> v = fnTxs(spk, fnNoIn, k, k);
            nLeft -= GetTransactionWeight(*v[0]);
            vtx.push_back(v[0]);
        }
        return vtx;
    };

    std::string strImpl;
    BOOST_REQUIRE_MESSAGE(BcShaImplementationOk(strImpl), "CSHA256 runs " + strImpl);
    BcLiveUnit unit;
    uint32_t nRun = 0;
    const auto fnTime = [&](const std::string& strWhat, const std::vector<CTransactionRef>& vtx) {
        unit.Sample();
        double dBest = 1e18;
        int64_t nBlockWeight = 0;
        for (int i = 0; i < RUNS; i++) {
            ++nRun;
            std::vector<CTransactionRef> vRun;
            for (const CTransactionRef& tx : vtx) {
                CMutableTransaction m(*tx);
                for (const CTxIn& in : m.vin)
                    BOOST_REQUIRE(in.nSequence == CTxIn::SEQUENCE_FINAL);
                m.nLockTime = nRun;
                SignOwned(m);   // the CLOSEs' funding inputs; nothing else here is signed
                vRun.push_back(MakeTransactionRef(std::move(m)));
            }
            const CBlock block = NextBlock(vRun);
            nBlockWeight = GetBlockWeight(block);
            BOOST_REQUIRE(nBlockWeight <= MAX_BLOCK_WEIGHT);
            LOCK(cs_main);
            CValidationState state;
            const int64_t t0 = GetTimeMicros();
            const bool fValid = TestBlockValidity(state, Params(), block, chainActive.Tip(), true, false);
            const int64_t t = GetTimeMicros() - t0;
            BOOST_REQUIRE_MESSAGE(fValid, strWhat + ": " + FormatStateMessage(state));
            dBest = std::min(dBest, t / 1000.0);
        }
        size_t nIn = 0;
        for (const CTransactionRef& tx : vtx)
            nIn += tx->vin.size();
        BOOST_TEST_MESSAGE(strprintf("block cost (j): %s: %u txs, %u inputs, weight %u, %s checks: %.1f ms", strWhat,
                                     vtx.size(), nIn, nBlockWeight, FormatCheckUnits(fnUnits(vtx)), dBest));
        return dBest;
    };
    const auto fnJoin = [](std::initializer_list<const std::vector<CTransactionRef>*> l) {
        std::vector<CTransactionRef> v;
        for (const auto* p : l)
            v.insert(v.end(), p->begin(), p->end());
        return v;
    };

    const double dBarRun = fnTime("the verify-only block (this run's)", vBar);
    const double dClose = fnTime(strprintf("the CLOSEs alone (%u walk units, %u dead entries)", nWalk,
                                           nList * vClose.size()), vClose);
    const double dCheck = fnTime("the witness checks alone", vCheck);
    std::vector<CTransactionRef> vFree;
    double dFree = 0;
    int nFree = 0;
    for (int k = 0; k < 2; k++) {
        const std::vector<CTransactionRef> v =
            fnFillWeight(aFree[k], MAX_BLOCK_WEIGHT - 4000 - nCloseWeight - fnWeight(vCheck));
        const double d = fnTime(strprintf("the free work alone: %s", apszFree[k]), v);
        if (d > dFree) {
            dFree = d;
            vFree = v;
            nFree = k;
        }
    }
    const double dCheckFree = fnTime("the witness checks and the free work", fnJoin({&vCheck, &vFree}));
    const std::vector<CTransactionRef> vAll = fnJoin({&vClose, &vCheck, &vFree});
    uint64_t nCount = 0;
    {
        LOCK(cs_main);
        uint64_t nChecks = 0, nBlockWalk = 0;
        BcBlockCount(vAll, nChecks, nBlockWalk);
        BOOST_REQUIRE_EQUAL(nBlockWalk, nWalk);
        nCount = BcCount(nChecks, nBlockWalk);
        BOOST_REQUIRE(nCount <= MAX_BLOCK_CHECK_UNITS);
    }
    const double dAll = fnTime(strprintf("the combined block: the CLOSEs, the witness checks and the free work (its "
                                         "count %s)", FormatCheckUnits(nCount)), vAll);
    // The witness checks filling the count without the walk units: refused at the switch; timed below it
    const std::vector<CTransactionRef> vFreeOld =
        fnFillWeight(aFree[nFree], MAX_BLOCK_WEIGHT - 4000 - nCloseWeight - fnWeight(vCheckOld));
    const std::vector<CTransactionRef> vOld = fnJoin({&vClose, &vCheckOld, &vFreeOld});
    {
        const CBlock block = NextBlock(vOld);
        LOCK(cs_main);
        CValidationState state;
        BOOST_CHECK(!TestBlockValidity(state, Params(), block, chainActive.Tip(), true, false));
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-blk-sigchecks");
    }
    UpdateFamilyRuleHeight(Consensus::FAMILY_RULE_HEIGHT_NEVER);
    const double dOld = fnTime("below the switch, the CLOSEs with the witness checks filling the count without the "
                               "walk units and the free work", vOld);
    UpdateFamilyRuleHeight(chainActive.Height() + 1);
    const double dBar = unit.BarMs(), dUnitNs = unit.BarUnitNs();
    const double dWalkNs = (dAll - dCheckFree) * 1e6 / nWalk;
    BOOST_TEST_MESSAGE("block cost (j): " + unit.Describe());
    BOOST_TEST_MESSAGE(strprintf("block cost (j): the combined block %.1f ms: %.2fx the bar (%.1f ms here), %.2fx "
                                 "the bar with 7.5%% for parses; this run's verify-only block %.1f ms (%.1f ns a unit, "
                                 "%.2fx the bar's); the parts alone sum to %.1f ms; before the walk units joined the "
                                 "count, %.1f ms (%.2fx the bar with parses)",
                                 dAll, dAll / dBar, dBar, dAll / (dBar * 1.075), dBarRun, dBarRun * 1e6 / fnUnits(vBar),
                                 dBarRun * 1e6 / fnUnits(vBar) / dUnitNs, dClose + dCheck + dFree, dOld,
                                 dOld / (dBar * 1.075)));
    BOOST_TEST_MESSAGE(strprintf("block cost (j): a walk unit in the combined block: %.0f ns, %.2f units at %.1f ns a "
                                 "unit (the bar's, here); UNITS_WALK %u is %.2fx it", dWalkNs, dWalkNs / dUnitNs,
                                 dUnitNs, UNITS_WALK, UNITS_WALK / (dWalkNs / dUnitNs)));
    BOOST_CHECK_MESSAGE(UNITS_WALK >= 1.15 * dWalkNs / dUnitNs,
                        strprintf("a walk unit: %.2f units", dWalkNs / dUnitNs));
    BOOST_CHECK_MESSAGE(dAll <= dBar * 1.075, strprintf("the combined block: %.2fx the bar with parses",
                                                        dAll / (dBar * 1.075)));
}

// (d) The snapshot (MaterializeInsolvency, block path) at an insolvent house not yet materialized.
BOOST_AUTO_TEST_CASE(block_cost_snapshot, *boost::unit_test::disabled())
{
    const size_t nList = 16384;
    const size_t nDeadPartners = MAX_HOUSE_PARTNERS - 1;
    const size_t nPledges = nDeadPartners * MAX_HOUSE_PLEDGE_OUTPOINTS;
    LOCK(cs_main);
    const int nSpend = chainActive.Height() + 1;
    COutPoint outPledge;
    std::vector<COutPoint> vChange;
    const CHouse hNone = SeedHouse(1601, 2, false, 2, 0, 0, outPledge, vChange);
    const CHouse hList = SeedHouse(1602, 2, false, 2, nList, 0, outPledge, vChange);
    const CHouse hPledge = SeedHouse(1603, 2, false, 2, 0, nDeadPartners, outPledge, vChange);
    auto Time = [&](const CHouse& h) {
        return MinMicros([&] {
            CHouse c = h;
            BOOST_REQUIRE(MaterializeInsolvency(c, nSpend, TipCoin, OpPath::BLOCK));
        }, 5);
    };
    const int64_t tNone = Time(hNone), tList = Time(hList), tPledge = Time(hPledge);
    BOOST_TEST_MESSAGE("block cost (d): the snapshot with no dead entries " << tNone << " us; with " << nList
                       << " dead list entries " << tList << " us (" << (tList - tNone) * 1000 / (int64_t)nList
                       << " ns an entry); with " << nPledges << " dead pledges " << tPledge << " us ("
                       << (tPledge - tNone) * 1000 / (int64_t)nPledges << " ns a pledge)");
    // Its fixed part leaves out the 90-day rate window (the unit fixture's rate override answers it): the window's 91
    // day-record reads against the units DB, timed apart (none stored, so each read reaches the DB).
    {
        CUnitsView units(punitsdb.get());
        CHouseRate r;
        r.nBid = r.nAsk = r.nPrevBid = r.nPrevAsk = 1000;
        r.nPostHeight = (uint32_t)nSpend;   // in effect from the next block: the window's tail read is skipped
        r.nPostTime = 0;
        units.Put(HouseRateKey(1601), r);
        const int64_t nNow = 200LL * 86400;
        uint64_t nBid = 0, nAsk = 0;
        const int64_t tWindow = MinMicros([&] {
            BOOST_REQUIRE(HouseRateWindowMax(units, 1601, (uint32_t)nSpend, nNow, 90, nBid, nAsk));
        }, 5);
        BOOST_TEST_MESSAGE("block cost (d): the 90-day rate window (91 day reads) " << tWindow << " us ("
                           << tWindow * 1000 / 91 << " ns a read)");
    }
}

// (e) A shortfall-ledger read per 64 entries.
BOOST_AUTO_TEST_CASE(block_cost_ledger_read, *boost::unit_test::disabled())
{
    const uint32_t nID = 1701;
    for (size_t nEntries : {(size_t)64, (size_t)4096, (size_t)65536}) {
        CUnitsView units(nullptr);
        CShortfallLedger led;
        for (size_t i = 0; i < nEntries; i++)
            led.vEntry.emplace_back((int64_t)(1000 + i), (uint64_t)(1 + i));
        units.Put(ShortfallLedgerKey(nID), led);
        uint64_t nSum = 0;
        const int64_t t = MinMicros([&] {
            nSum += HouseLiveShortfallMg(units, nID, 1000 + (int64_t)nEntries, 1000000);
        }, 5);
        BOOST_CHECK(nSum > 0);
        BOOST_TEST_MESSAGE("block cost (e): a ledger read of " << nEntries << " entries " << t << " us ("
                           << t * 1000 * 64 / (int64_t)nEntries << " ns per 64 entries)");
    }
    // A shortfall add from the switch (SwapSettle paid short, merged into its clock's entry): the ledger read, pruned,
    // and written whole, per 64 entries
    for (size_t nEntries : {(size_t)4096, (size_t)12961}) {
        CUnitsView units(nullptr);
        CShortfallLedger led;
        for (size_t i = 0; i < nEntries; i++)
            led.vEntry.emplace_back((int64_t)(1000 + i), (uint64_t)(1 + i));
        units.Put(ShortfallLedgerKey(nID), led);
        CSwapRecord rec;
        rec.nHouseID = nID;
        rec.nUnits = 12000;
        rec.nBid0 = 1200;
        rec.vchPayoutScript = {0x51};
        const uint256 lock = uint256S("5e");
        SwapOpen(units, lock, rec);
        const int64_t nNow = 1000 + (int64_t)nEntries - 1;   // the last entry's clock: each add merges into it
        const int64_t t = MinMicros([&] { SwapSettle(units, lock, SWAP_PAID, 1000, 0, nNow, 1000000, true); }, 5);
        BOOST_REQUIRE(units.Get(ShortfallLedgerKey(nID), led));
        BOOST_CHECK_EQUAL(led.vEntry.size(), nEntries);
        BOOST_TEST_MESSAGE("block cost (e): a shortfall add to " << nEntries << " entries " << t << " us ("
                           << t * 1000 * 64 / (int64_t)nEntries << " ns per 64 entries)");
    }
}

// The shortfall ledger from the family switch: a block of short swap payments at one house leaves one entry at the
// block's clock; below the switch, an entry a payment. The live sum is the same either way.
BOOST_AUTO_TEST_CASE(block_cost_ledger_one_entry_a_block)
{
    struct HeightScope {
        const int n = Params().GetConsensus().nFamilyRuleHeight;
        ~HeightScope() { UpdateFamilyRuleHeight(n); }
    } restore;
    const size_t N = 40;
    const uint64_t UNITS = 12000, SHORT = 2000;   // 12 g demanded at a bid of 1,200, paid at the bid now (1,000)
    for (const bool fOn : {false, true}) {
        const uint32_t nID = fOn ? 1802 : 1801;
        const CScript scriptPayout = BcP2PKH(fOn ? 0x62 : 0x61);
        std::vector<CTransactionRef> vtx;
        {
            LOCK(cs_main);
            COutPoint outPledge;
            std::vector<COutPoint> vChange;
            SeedHouse(nID, 0, false, 0, 0, 0, outPledge, vChange);
            CUnitsView v(punitsdb.get());
            CChainClock clock;
            BOOST_REQUIRE(GetChainClock(v, clock));
            for (size_t i = 0; i < N; i++) {
                const uint256 lock = ArithToUint256(arith_uint256(0x5be00000 + nID * 1000 + i));
                CSwapRecord rec;
                rec.nHouseID = nID;
                rec.nUnits = UNITS;
                rec.nChainID = 1;
                rec.vchContract.assign(20, 0xc0);
                rec.vchEthAddress.assign(20, 0xea);
                rec.vchPayoutScript.assign(scriptPayout.begin(), scriptPayout.end());
                rec.nBid0 = 1200;
                rec.nDemandHeight = 1;
                rec.nDeadlineActive = clock.nActiveTime;   // reached: the payment is at the bid now
                rec.nStatus = SWAP_PENDING;
                v.Put(SwapKey(lock), rec);
                NoteSwapPay p;
                p.nHouseID = nID;
                p.hashLock = lock;
                p.nRateNamed = 1000;
                p.fWasProtested = 0;
                CMutableTransaction pay;
                pay.nVersion = TRANSACTION_NOTE_VERSION;
                pay.nNoteOp = NOTE_OP_SWAP_PAY;
                pay.vchNotePayload = BcEnc(p);
                pay.vin.push_back(CTxIn(Fund()));
                pay.vout.emplace_back((CAmount)UNITS, scriptPayout);   // 12 g at 1,000 sats a gram
                pay.vout.emplace_back(COIN - (CAmount)UNITS - OP_FEE, BcP2PKH(0x63));
                SignOwned(pay);
                vtx.push_back(MakeTransactionRef(std::move(pay)));
            }
            v.Put(SwapPendingKey(nID), (uint64_t)(N * UNITS));
            std::map<UnitsKey, UnitsSlot> mapChange, mapBefore;
            v.GetChanges(mapChange, mapBefore);
            BOOST_REQUIRE(SideDBTestAccess::WriteBlock(*punitsdb, mapChange, mapBefore,
                                                       chainActive.Tip()->GetBlockHash()));
            UpdateFamilyRuleHeight(chainActive.Height() + (fOn ? 1 : 2));
        }
        const CBlock block = NextBlock(vtx);
        {
            LOCK(cs_main);
            CValidationState state;
            BOOST_REQUIRE_MESSAGE(TestBlockValidity(state, Params(), block, chainActive.Tip(), true, false),
                                  FormatStateMessage(state));
        }
        sidechain_test::ProcessBlockWithoutMainchain(std::make_shared<const CBlock>(block));
        LOCK(cs_main);
        BOOST_REQUIRE(chainActive.Tip()->GetBlockHash() == block.GetHash());
        BOOST_REQUIRE_EQUAL(FamilyRulesOn(chainActive.Height()), fOn);
        CUnitsView v(punitsdb.get());
        CShortfallLedger led;
        BOOST_REQUIRE(v.Get(ShortfallLedgerKey(nID), led));
        BOOST_CHECK_EQUAL(led.vEntry.size(), fOn ? 1U : N);
        const int64_t nClock = ClockAtHeight(chainActive.Height()).Value();
        for (const auto& e : led.vEntry)
            BOOST_CHECK_EQUAL(e.first, nClock);
        const int64_t nLapse = (int64_t)Params().GetConsensus().GramAt(chainActive.Height()).nShortfallLapseSecs / 600;
        BOOST_CHECK_EQUAL(HouseLiveShortfallMg(v, nID, nClock, nLapse), N * SHORT);
        BOOST_CHECK_EQUAL(HousePendingSwapUnits(v, nID), 0U);
    }
}

namespace {

/** Every raw key and value of the shared side DB. */
std::map<std::string, std::string> SideDBBytes()
{
    std::map<std::string, std::string> m;
    std::unique_ptr<CDBIterator> it(psidedbroot->NewIterator());
    for (it->SeekToFirst(); it->Valid(); it->Next()) {
        std::string strKey, strValue;
        it->GetRawKeyValue(strKey, strValue);
        m[strKey] = strValue;
    }
    return m;
}

/** s with each active-chain block hash's bytes replaced by its height, so bytes that name blocks compare from run to
 *  run (the test chain's hashes differ each run). cs_main held. */
std::string BcNormal(std::string s)
{
    for (int h = 0; h <= chainActive.Height(); h++) {
        const uint256 hash = chainActive[h]->GetBlockHash();
        const std::string strHash(hash.begin(), hash.end()), strTag = strprintf("<block %d>", h);
        for (size_t pos = s.find(strHash); pos != std::string::npos; pos = s.find(strHash, pos + strTag.size()))
            s.replace(pos, strHash.size(), strTag);
    }
    return s;
}

std::string BcHex(const std::string& s) { return HexStr(s.begin(), s.end()); }

std::vector<COutPoint> BcSorted(std::vector<COutPoint> v)
{
    std::sort(v.begin(), v.end());
    return v;
}

/** A two-or-more-coin merge of one list. */
CTransactionRef BcMerge(const CHouse& h, uint8_t nList, const std::vector<std::pair<COutPoint, CAmount>>& vIn)
{
    HouseEscrowMerge m;
    m.nHouseID = h.nHouseID;
    m.nList = nList;
    CMutableTransaction mtx;
    mtx.nVersion = TRANSACTION_HOUSE_VERSION;
    mtx.nHouseOp = HOUSE_OP_ESCROW_MERGE;
    mtx.vchHousePayload = BcEnc(m);
    CAmount nSum = 0;
    for (const auto& in : vIn) {
        mtx.vin.push_back(CTxIn(in.first));
        nSum += in.second;
    }
    mtx.vout.emplace_back(nSum, HouseEscrowScript(h.houseID));
    return MakeTransactionRef(std::move(mtx));
}

/** The digest of a block's side-DB writes (every key whose bytes it changed, with its new bytes or its erasure) and of
 *  its undo record, the units DB's keys left out (they carry the chain clock, from the test chain's block times), block
 *  hashes as heights. vEntry gets each entry, in hex, for a failure's message. cs_main held. */
std::string BcWritesDigest(const std::map<std::string, std::string>& mapBefore,
                           const std::map<std::string, std::string>& mapAfter, const uint256& hashBlock,
                           std::vector<std::string>& vEntry)
{
    const std::string strUndoKey = std::string(1, 'u') + std::string(hashBlock.begin(), hashBlock.end());
    CHashWriter hw(SER_GETHASH, 0);
    std::set<std::string> setKey;
    for (const auto& kv : mapBefore)
        setKey.insert(kv.first);
    for (const auto& kv : mapAfter)
        setKey.insert(kv.first);
    for (const std::string& k : setKey) {
        if (k.compare(0, strUndoKey.size(), strUndoKey) == 0 || (!k.empty() && k[0] == SIDEDB_NS_UNITS))
            continue;   // the block's own undo record's chunks
        const auto itB = mapBefore.find(k), itA = mapAfter.find(k);
        if (itB != mapBefore.end() && itA != mapAfter.end() && itB->second == itA->second)
            continue;
        const uint8_t fPresent = itA != mapAfter.end() ? 1 : 0;
        const std::string strKey = BcNormal(k), strValue = fPresent ? BcNormal(itA->second) : std::string();
        hw << strKey << fPresent << strValue;
        vEntry.push_back("write " + BcHex(strKey) + " = " + (fPresent ? BcHex(strValue) : std::string("(erased)")));
    }
    SideDBBlockUndo undo;
    BOOST_REQUIRE(ReadSideDBBlockUndo(*psidedbroot, hashBlock, undo));
    for (const SideDBBlockUndo::Before& b : undo.vBefore) {
        if (!b.strKey.empty() && b.strKey[0] == SIDEDB_NS_UNITS)
            continue;
        const uint8_t fPresent = b.fPresent ? 1 : 0;
        const std::string strKey = BcNormal(b.strKey), strValue = BcNormal(b.strValue);
        hw << std::string("undo") << strKey << fPresent << strValue;
        vEntry.push_back("undo " + BcHex(strKey) + " = " + (fPresent ? BcHex(strValue) : std::string("(absent)")));
    }
    return hw.GetHash().GetHex();
}

} // namespace

// A block of escrow-list changes at three houses: merges (chained: a later merge spends earlier merges' and a DEFER's
// coins from the same block), a RELEASE and a DEFER, interleaved, beside entries no op touches. Its side-DB writes and
// undo record are the bytes the build before the block stage kept a block's list changes itself wrote (the digest
// below, recorded on the commit before that change); its lists are the ones the ops name; its disconnect puts every
// side-DB byte back. A change to what this block writes must re-record the digest knowingly.
// Re-recorded for the house record's v19 (the failed house's claim counts): the block's three house writes and three
// undo entries carry version 19 and the two counts (0) at the end. Each such value set back to v18 (version 18, the
// eight bytes dropped) gives the digest recorded before, 9a7bc1d45c6a9c1aaaf636237350f9200b38480b3e8fa81465f7f0a0c66fa403;
// no other entry changed.
BOOST_AUTO_TEST_CASE(block_cost_stage_lists_writes_and_undo_unchanged)
{
    static const std::string strDigestBefore = "cfbc9e119ae1c544148b5eb6279f2a04e63e1690b4be1d9e5a406994ac413c80";
    const uint32_t nA = 1801, nB = 1802, nC = 1803;
    const CAmount amountTill = 5000;
    CHouse hA, hB, hC;
    std::vector<COutPoint> vA, vB;   // A's CHANGE coins, B's RESERVE coins
    COutPoint r1, r2, outFund;
    std::vector<COutPoint> vDeadA;
    {
        LOCK(cs_main);
        COutPoint outPledge;
        hA = SeedHouse(nA, 0, false, 6, 2, 0, outPledge, vA);
        vDeadA = hA.EscrowListLoad(HOUSE_ESCROW_LIST_RESERVE);
        std::vector<COutPoint> vNone;
        hB = SeedHouse(nB, 0, false, 0, 0, 0, outPledge, vNone);
        for (int i = 0; i < 4; i++) {
            vB.push_back(Escrow(nB, hB.houseID, COIN));
            hB.EscrowListAdd(HOUSE_ESCROW_LIST_RESERVE, vB.back());
        }
        BOOST_REQUIRE(SideDBTestAccess::WriteHouse(*phousetree, hB));
        BOOST_REQUIRE(phousetree->GetHouse(nB, hB));
        // C: Stressed (an unpaid demand protested at the tip), its till attested there; two RESERVE coins
        const int nTip = chainActive.Height();
        hC.nHouseID = nC;
        const std::string strClass = "bchouse1803";
        hC.houseID = Hash(strClass.begin(), strClass.end());
        hC.nTier = HOUSE_TIER_MULTI_PARTNER;
        hC.nThresholdM = 1;
        hC.strClassID = strClass;
        hC.nDenomMgGold = 1000;
        hC.status = HOUSE_STATUS_OPEN;
        hC.nRegisteredHeight = 1;
        hC.nMintedUnits = 100000;
        hC.nLastAttestHeight = (uint32_t)nTip;
        hC.amountLastAttestReserves = amountTill;
        hC.nProtestOpen = 1;
        hC.nProtestHeight = (uint32_t)nTip;
        hC.nProtestDemandHeight = 1;
        HousePartner p;
        p.vchPubKey = BcV(BcKey(nC, 0).GetPubKey());
        p.status = HOUSE_PARTNER_ACTIVE;
        hC.vPartner.Add(p);
        r1 = Escrow(nC, hC.houseID, 7000);
        r2 = Escrow(nC, hC.houseID, 2000);
        hC.EscrowListAdd(HOUSE_ESCROW_LIST_RESERVE, r1);
        hC.EscrowListAdd(HOUSE_ESCROW_LIST_RESERVE, r2);
        BOOST_REQUIRE(SideDBTestAccess::WriteHouse(*phousetree, hC));
        BOOST_REQUIRE(SideDBTestAccess::WriteLastHouseID(*phousetree, nC));
        BOOST_REQUIRE(phousetree->GetHouse(nC, hC));
        BOOST_REQUIRE_EQUAL(HouseEffectiveStatus(hC, nTip + 1), HOUSE_STATUS_STRESSED);
        BOOST_REQUIRE_EQUAL(HouseEffectiveStatus(hB, nTip + 1), HOUSE_STATUS_OPEN);
    }
    outFund = sidechain_test::FundCoinForTest(9181, COIN);

    // A: CHANGE {a0..a5}: a0+a1 -> A1, a2+a3 -> A2, A1+A2+a4 -> A3; a5 and the two dead RESERVE entries stay
    const CTransactionRef tA1 = BcMerge(hA, HOUSE_ESCROW_LIST_CHANGE, {{vA[0], COIN}, {vA[1], COIN}});
    const CTransactionRef tA2 = BcMerge(hA, HOUSE_ESCROW_LIST_CHANGE, {{vA[2], COIN}, {vA[3], COIN}});
    const CTransactionRef tA3 = BcMerge(hA, HOUSE_ESCROW_LIST_CHANGE, {{COutPoint(tA1->GetHash(), 0), 2 * COIN},
                                                                      {COutPoint(tA2->GetHash(), 0), 2 * COIN},
                                                                      {vA[4], COIN}});
    // B: RESERVE {b0..b3}: a RELEASE of b0; b1+b2 -> B1; b3 stays
    CMutableTransaction mtxRelease;
    mtxRelease.nVersion = TRANSACTION_HOUSE_VERSION;
    mtxRelease.nHouseOp = HOUSE_OP_RELEASE;
    mtxRelease.vin.push_back(CTxIn(vB[0]));
    mtxRelease.vout.emplace_back(COIN - OP_FEE, BcP2PKH(0x52));
    {
        HouseRelease rel;
        rel.nHouseID = nB;
        mtxRelease.vchHousePayload = BcEnc(rel);
        std::vector<unsigned char> vchSig;
        BOOST_REQUIRE(BcKey(nB, 0).Sign(HouseReleaseSigHash(CTransaction(mtxRelease), hB.houseID), vchSig));
        rel.vApproverIndex.push_back(0);
        rel.vApproverSig.push_back(vchSig);
        mtxRelease.vchHousePayload = BcEnc(rel);
    }
    const CTransactionRef tRelease = MakeTransactionRef(mtxRelease);
    const CTransactionRef tB1 = BcMerge(hB, HOUSE_ESCROW_LIST_RESERVE, {{vB[1], COIN}, {vB[2], COIN}});
    // C: RESERVE {r1, r2}: a DEFER locks the till (D); r1+r2 -> C1; C1+D -> C2
    CMutableTransaction mtxDefer;
    mtxDefer.nVersion = TRANSACTION_HOUSE_VERSION;
    mtxDefer.nHouseOp = HOUSE_OP_DEFER;
    mtxDefer.vin.push_back(CTxIn(outFund));
    mtxDefer.vout.emplace_back(amountTill, HouseEscrowScript(hC.houseID));
    mtxDefer.vout.emplace_back(COIN - amountTill - 20000, CScript() << OP_TRUE);
    {
        HouseDefer def;
        def.nHouseID = nC;
        def.nPrevLastActivation = hC.nDeferLastActivation;
        def.nPrevEpisodeAnchor = hC.nEpisodeAnchor;
        def.nPrevEpisodeDeferBlocks = hC.nEpisodeDeferBlocks;
        def.nPrevEpisodeFloorUsed = hC.fEpisodeFloorUsed;
        def.nPrevDeferInEpisode = hC.fDeferInEpisode;
        mtxDefer.vchHousePayload = BcEnc(def);
        std::vector<unsigned char> vchSig;
        BOOST_REQUIRE(BcKey(nC, 0).Sign(HouseDeferSigHash(CTransaction(mtxDefer), hC.houseID), vchSig));
        def.vApproverIndex.push_back(0);
        def.vApproverSig.push_back(vchSig);
        mtxDefer.vchHousePayload = BcEnc(def);
    }
    const CTransactionRef tDefer = MakeTransactionRef(mtxDefer);
    const CTransactionRef tC1 = BcMerge(hC, HOUSE_ESCROW_LIST_RESERVE, {{r1, 7000}, {r2, 2000}});
    const CTransactionRef tC2 = BcMerge(hC, HOUSE_ESCROW_LIST_RESERVE, {{COutPoint(tC1->GetHash(), 0), 9000},
                                                                       {COutPoint(tDefer->GetHash(), 0), amountTill}});

    const CBlock block = NextBlock({tA1, tRelease, tDefer, tA2, tB1, tC1, tA3, tC2});
    std::map<std::string, std::string> mapBefore, mapAfter;
    {
        LOCK(cs_main);
        CValidationState state;
        BOOST_REQUIRE_MESSAGE(TestBlockValidity(state, Params(), block, chainActive.Tip(), true, false),
                              "the block of list changes: " + FormatStateMessage(state));
        mapBefore = SideDBBytes();
    }
    sidechain_test::ProcessBlockWithoutMainchain(std::make_shared<const CBlock>(block));
    LOCK(cs_main);
    BOOST_REQUIRE_MESSAGE(chainActive.Tip()->GetBlockHash() == block.GetHash(), "the block of list changes connects");
    mapAfter = SideDBBytes();

    // The lists the ops name
    auto List = [&](uint32_t nID, uint8_t nList) {
        CHouse h;
        BOOST_REQUIRE(phousetree->GetHouse(nID, h));
        BOOST_CHECK_EQUAL((uint64_t)h.EscrowListCount(nList), (uint64_t)h.EscrowListLoad(nList).size());
        return BcSorted(h.EscrowListLoad(nList));
    };
    BOOST_CHECK(List(nA, HOUSE_ESCROW_LIST_CHANGE) == BcSorted({COutPoint(tA3->GetHash(), 0), vA[5]}));
    BOOST_CHECK(List(nA, HOUSE_ESCROW_LIST_RESERVE) == BcSorted(vDeadA));
    BOOST_CHECK(List(nB, HOUSE_ESCROW_LIST_RESERVE) == BcSorted({COutPoint(tB1->GetHash(), 0), vB[3]}));
    BOOST_CHECK(List(nC, HOUSE_ESCROW_LIST_RESERVE) == BcSorted({COutPoint(tC2->GetHash(), 0)}));
    BOOST_CHECK(List(nB, HOUSE_ESCROW_LIST_CHANGE).empty());
    BOOST_CHECK(List(nC, HOUSE_ESCROW_LIST_CHANGE).empty());

    // The writes and the undo record: the bytes the build before wrote
    std::vector<std::string> vEntry;
    const std::string strDigest = BcWritesDigest(mapBefore, mapAfter, block.GetHash(), vEntry);
    BOOST_TEST_MESSAGE("block cost stage: the block's side-DB writes and undo record, " << vEntry.size()
                       << " entries, digest " << strDigest);
    BOOST_CHECK_EQUAL(strDigest, strDigestBefore);
    if (strDigest != strDigestBefore) {
        for (const std::string& e : vEntry)
            BOOST_TEST_MESSAGE("block cost stage: " << e);
    }

    // The disconnect: every side-DB byte back
    CValidationState state;
    CBlockIndex* pindex = chainActive.Tip();
    BOOST_REQUIRE_MESSAGE(InvalidateBlock(state, Params(), pindex), FormatStateMessage(state));
    BOOST_REQUIRE(chainActive.Tip() == pindex->pprev);
    mempool.clear();
    const std::map<std::string, std::string> mapUndone = SideDBBytes();
    BOOST_CHECK(mapUndone == mapBefore);
    if (mapUndone != mapBefore) {
        std::set<std::string> setKey;
        for (const auto& kv : mapBefore)
            setKey.insert(kv.first);
        for (const auto& kv : mapUndone)
            setKey.insert(kv.first);
        for (const std::string& k : setKey) {
            const auto itB = mapBefore.find(k);
            const auto itU = mapUndone.find(k);
            if (itB == mapBefore.end() || itU == mapUndone.end() || itB->second != itU->second)
                BOOST_TEST_MESSAGE("block cost stage: after the disconnect, key " << BcHex(k) << " differs");
        }
    }
    BOOST_CHECK(List(nA, HOUSE_ESCROW_LIST_CHANGE) == BcSorted(vA));
    BOOST_CHECK(List(nB, HOUSE_ESCROW_LIST_RESERVE) == BcSorted(vB));
    BOOST_CHECK(List(nC, HOUSE_ESCROW_LIST_RESERVE) == BcSorted({r1, r2}));
}

// The per-block budget's charges (TxWalkUnits), from the house records as the block found them: CLOSE, WINDDOWN and the
// insolvent RECLAIM pay every stored pledge and both lists' lengths (+1); a tail partner's RECLAIM at an open house
// pays every stored pledge (+1); the seven waterfall ops at a house with no snapshot pay the snapshot (2 x pledges + both
// lists + 91, +1), WINDDOWN never; ESCROW_MERGE pays 1, a pledge MERGE its partner's pledge coin reads (64 x 4) and a
// pass over the house's tranches (ceil((tranches + 1) / 64)), +1; everything else nothing.
BOOST_AUTO_TEST_CASE(block_cost_walk_units_charges)
{
    const uint32_t nNoCure = 2;
    MineEmpty(2);
    LOCK(cs_main);
    const int nSpend = chainActive.Height() + 1;
    COutPoint outPledge;
    std::vector<COutPoint> vChange;
    const uint64_t P = 1 + 2 * MAX_HOUSE_PLEDGE_OUTPOINTS, C = 3, R = 10;   // the pledges, CHANGE and RESERVE
    SeedHouse(1901, 0, false, C, R, 2, outPledge, vChange);                 // open
    SeedHouse(1902, nNoCure, false, C, R, 2, outPledge, vChange);           // insolvent, no snapshot
    SeedHouse(1903, nNoCure, true, C, R, 2, outPledge, vChange);            // insolvent, snapshot taken
    const std::function<bool(uint32_t, CHouse&)> fnAtStart = [](uint32_t n, CHouse& h) {
        return phousetree->GetHouse(n, h);
    };
    auto fnTx = [](int nVersion, uint8_t nOp, uint32_t nHouseID, size_t nBytes = 4) {
        CMutableTransaction m;
        m.nVersion = nVersion;
        std::vector<unsigned char> vch(nBytes, 0);
        for (size_t b = 0; b < 4 && b < nBytes; b++)
            vch[b] = (unsigned char)(nHouseID >> (8 * b));
        if (nVersion == TRANSACTION_HOUSE_VERSION) {
            m.nHouseOp = nOp;
            m.vchHousePayload = vch;
        } else if (nVersion == TRANSACTION_NOTE_VERSION) {
            m.nNoteOp = nOp;
            m.vchNotePayload = vch;
        } else {
            m.nDepositOp = nOp;
            m.vchDepositPayload = vch;
        }
        return CTransaction(m);
    };
    auto fnUnits = [&](const CTransaction& tx) { return TxWalkUnits(tx, nSpend, fnAtStart); };
    const uint64_t nWalk = P + C + R + 1, nSnapshot = 2 * P + C + R + 91 + 1;
    const int H = TRANSACTION_HOUSE_VERSION, N = TRANSACTION_NOTE_VERSION, D = TRANSACTION_DEPOSIT_VERSION;
    // CLOSE: the walk, and the snapshot where none is taken
    BOOST_CHECK_EQUAL(fnUnits(fnTx(H, HOUSE_OP_CLOSE, 1901)), nWalk);   // refused by its check, still charged
    BOOST_CHECK_EQUAL(fnUnits(fnTx(H, HOUSE_OP_CLOSE, 1902)), nWalk + nSnapshot);
    BOOST_CHECK_EQUAL(fnUnits(fnTx(H, HOUSE_OP_CLOSE, 1903)), nWalk);
    // WINDDOWN: the walk, wherever (refused by its check at an insolvent house, still charged), and no snapshot
    BOOST_CHECK_EQUAL(fnUnits(fnTx(H, HOUSE_OP_WINDDOWN, 1901)), nWalk);
    BOOST_CHECK_EQUAL(fnUnits(fnTx(H, HOUSE_OP_WINDDOWN, 1902)), nWalk);
    BOOST_CHECK_EQUAL(fnUnits(fnTx(H, HOUSE_OP_WINDDOWN, 1903)), nWalk);
    // RECLAIM: at an open house (a tail partner's) every pledge, and one; at an insolvent house (the partners' residual
    // settle) the walk, and the snapshot where none is taken
    BOOST_CHECK_EQUAL(fnUnits(fnTx(H, HOUSE_OP_RECLAIM, 1901)), P + 1);
    BOOST_CHECK_EQUAL(fnUnits(fnTx(H, HOUSE_OP_RECLAIM, 1902)), nWalk + nSnapshot);
    BOOST_CHECK_EQUAL(fnUnits(fnTx(H, HOUSE_OP_RECLAIM, 1903)), nWalk);
    // The other five waterfall ops: the snapshot only
    for (const auto& op : std::vector<std::pair<int, uint8_t>>{{N, NOTE_OP_CLAIM}, {N, NOTE_OP_SWAP_CLAIM},
                                                                {N, NOTE_OP_TOKEN_COLLECT}, {N, NOTE_OP_CLAIM_COLLECT},
                                                                {D, DEPOSIT_OP_CLAIM}}) {
        BOOST_CHECK_EQUAL(fnUnits(fnTx(op.first, op.second, 1901)), 0U);
        BOOST_CHECK_EQUAL(fnUnits(fnTx(op.first, op.second, 1902)), nSnapshot);
        BOOST_CHECK_EQUAL(fnUnits(fnTx(op.first, op.second, 1903)), 0U);
    }
    BOOST_CHECK_EQUAL(fnUnits(fnTx(H, HOUSE_OP_ESCROW_MERGE, 1903, 5)), 1U);
    auto fnPledgeMerge = [&](uint32_t nHouseID) {
        CMutableTransaction m(fnTx(H, HOUSE_OP_ESCROW_MERGE, nHouseID, 5));
        m.vchHousePayload[4] = HOUSE_ESCROW_LIST_PLEDGE;
        return CTransaction(m);
    };
    for (const uint32_t nID : {1901u, 1903u}) {
        CHouse h;
        BOOST_REQUIRE(phousetree->GetHouse(nID, h));
        const uint64_t T = h.vEscrowTranche.size();
        BOOST_CHECK_EQUAL(fnUnits(fnPledgeMerge(nID)), 1 + 64 * 4 + (T + 1 + 63) / 64);
    }
    BOOST_CHECK_EQUAL(fnUnits(fnPledgeMerge(1999)), 1U);   // no block-start record: its check refuses it
    // Nothing for an unknown house, a short payload, or any other op at the house
    BOOST_CHECK_EQUAL(fnUnits(fnTx(H, HOUSE_OP_CLOSE, 1999)), 0U);
    BOOST_CHECK_EQUAL(fnUnits(fnTx(H, HOUSE_OP_CLOSE, 1902, 3)), 0U);
    BOOST_CHECK_EQUAL(fnUnits(fnTx(H, HOUSE_OP_TOPUP, 1902)), 0U);
    BOOST_CHECK_EQUAL(fnUnits(fnTx(N, NOTE_OP_REDEEM, 1902)), 0U);
    BOOST_CHECK_EQUAL(fnUnits(CTransaction(CMutableTransaction())), 0U);
}

namespace {

/** The meter's row and per-entry charges for tx, from the block-start houses (fnHouse): its row's base and walk units
 *  a KiB, its walk units a tranche times its slot house's tranches, its escrow coin units, its settlement's houses and
 *  a swap protest's search (the tests below hold no frozen-units records). What tx pays beyond its records' walks and reads. */
uint64_t BcRowTerms(const CTransaction& tx, int nHeight, const std::function<bool(uint32_t, CHouse&)>& fnHouse)
{
    const OpRule& rule = GetOpRule(tx);
    uint64_t n = rule.nBaseWalkUnits + TxKiBWalkUnits(rule, tx) + EscrowCoinSpendUnits(tx, nHeight, fnHouse) +
                 SettleHouseUnits(tx) + ClockSearchUnits(tx, nHeight);
    std::vector<uint32_t> vSlot;
    CHouse house;
    if (rule.nTrancheWalkUnits != 0 && GetHouseSlotSet(tx, vSlot) && vSlot.size() == 1 && fnHouse(vSlot[0], house))
        n += (uint64_t)rule.nTrancheWalkUnits * house.vEscrowTranche.size();
    return n;
}

} // namespace

// WINDDOWN's charge, from the family switch, at a house whose CHANGE list several ESCROW_MERGEs ahead of it in the
// block have merged: the block's walk units are the merges' (1 each) and the WINDDOWN's, every stored pledge and both
// lists as the block found them, plus 1, and its partner record's rewrite, with each op's row and per-entry charges
// (BcRowTerms: the escrow coins it spends and walks); and the block connects. Each merge spends two listed coins for the one it
// adds, so the WINDDOWN walks no more than the block found.
BOOST_AUTO_TEST_CASE(block_cost_winddown_after_merges)
{
    struct HeightScope {
        const int n = Params().GetConsensus().nFamilyRuleHeight;
        ~HeightScope() { UpdateFamilyRuleHeight(n); }
    } restore;
    const uint32_t nID = 2301;
    const size_t nMerges = 6, nLiveChange = 2 * nMerges + 3, nDeadList = 40, nDeadPartners = 2;
    const CKey keyPartner = BcKey(nID, 0);
    std::vector<CTransactionRef> vtx;
    uint64_t nWant = 0;
    {
        LOCK(cs_main);
        UpdateFamilyRuleHeight(chainActive.Height() + 1);
        const int nTip = chainActive.Height();
        COutPoint outPledge;
        std::vector<COutPoint> vChange;
        const CHouse h = SeedHouse(nID, 0, false, nLiveChange, nDeadList, nDeadPartners, outPledge, vChange,
                                   [&](CHouse& x) {
            x.nMintedUnits = 0;   // nothing owed: it may wind down
            x.nLastAttestHeight = (uint32_t)nTip;
        });
        const uint64_t P = 1 + nDeadPartners * MAX_HOUSE_PLEDGE_OUTPOINTS, L = nLiveChange + nDeadList;
        // the house's partner record read once (the first merge names it) and rewritten by the WINDDOWN, and its
        // header group written once
        nWant = nMerges + P + L + 1 + HousePartnersReadUnits(&h) + HousePartnersWriteUnits(&h) +
                HOUSE_HEADER_WRITE_UNITS;
        std::vector<COutPoint> vIn;
        for (size_t i = 0; i < nMerges; i++) {
            HouseEscrowMerge m;
            m.nHouseID = nID;
            m.nList = HOUSE_ESCROW_LIST_CHANGE;
            CMutableTransaction mtx;
            mtx.nVersion = TRANSACTION_HOUSE_VERSION;
            mtx.nHouseOp = HOUSE_OP_ESCROW_MERGE;
            mtx.vchHousePayload = BcEnc(m);
            mtx.vin.push_back(CTxIn(vChange[2 * i]));
            mtx.vin.push_back(CTxIn(vChange[2 * i + 1]));
            mtx.vout.emplace_back(2 * COIN, HouseEscrowScript(h.houseID));
            vtx.push_back(MakeTransactionRef(std::move(mtx)));
            vIn.emplace_back(vtx.back()->GetHash(), 0);
        }
        for (size_t c = 2 * nMerges; c < nLiveChange; c++)
            vIn.push_back(vChange[c]);
        // The WINDDOWN: every live listed coin (the merged ones and the rest), a fee coin; the CHANGE to partner 0, the
        // one live pledge
        const CAmount amountChange = (CAmount)nLiveChange * COIN;
        HouseWinddown wd;
        wd.nHouseID = nID;
        wd.vApproverIndex = {0};
        wd.nExpiryHeight = (uint32_t)nTip + 10;
        CMutableTransaction w;
        w.nVersion = TRANSACTION_HOUSE_VERSION;
        w.nHouseOp = HOUSE_OP_WINDDOWN;
        for (const COutPoint& o : vIn)
            w.vin.push_back(CTxIn(o));
        w.vin.push_back(CTxIn(Fund()));
        w.vout.emplace_back(amountChange, NoteScriptForPubKey(BcV(keyPartner.GetPubKey())));
        w.vout.emplace_back(COIN - OP_FEE, BcP2PKH(0x4e));
        w.vchHousePayload = BcEnc(wd);
        std::vector<unsigned char> vchSig;
        BOOST_REQUIRE(keyPartner.Sign(HouseWinddownSigHash(CTransaction(w), h.houseID), vchSig));
        wd.vApproverSig = {vchSig};
        w.vchHousePayload = BcEnc(wd);
        SignOwned(w);
        vtx.push_back(MakeTransactionRef(std::move(w)));
        const std::function<bool(uint32_t, CHouse&)> fnAtStart = [](uint32_t n, CHouse& hh) {
            return phousetree->GetHouse(n, hh);
        };
        BOOST_CHECK_EQUAL(TxWalkUnits(*vtx.back(), nTip + 1, fnAtStart), P + L + 1);
        BlockWalkMeter meter(nTip + 1, fnAtStart, [](uint32_t) { return (uint64_t)0; }, NoBills, true);
        uint64_t n = 0, nTerms = 0;
        for (const CTransactionRef& tx : vtx) {
            n += meter.Add(*tx);
            nTerms += BcRowTerms(*tx, nTip + 1, fnAtStart);
        }
        BOOST_CHECK_EQUAL(n, nWant + nTerms);
    }
    const CBlock block = NextBlock(vtx);
    LOCK(cs_main);
    CValidationState state;
    BOOST_CHECK_MESSAGE(TestBlockValidity(state, Params(), block, chainActive.Tip(), true, false),
                        "the merges and the WINDDOWN: " + FormatStateMessage(state));
}

// What the list walk reads (HouseTxSpendsEveryLiveEscrow, the block's path), counted at the list source and the coin
// getter, on a house's record as a block stage holds it after ESCROW_MERGEs (through their check): some merge two
// coins listed at the block's start, some two coins earlier merges added. The CHANGE list is over the cap, as a list
// built before the family switch can be (the cap refuses adds from the switch). The walk steps over each key the block
// found once (a removed one without a coin read) and reads a coin for each entry still listed, the block's adds
// included: never more than the block found, so within the charge from the block's start. Lists alone (WINDDOWN) and
// with the pledges (CLOSE, the insolvent RECLAIM).
BOOST_AUTO_TEST_CASE(block_cost_walk_reads_after_merges)
{
    struct Lists : public HouseEscrowListSource {
        std::set<COutPoint> setList[2];
        mutable uint64_t nSteps = 0;
        bool IsEscrowListed(uint32_t, uint8_t nList, const COutPoint& out) const override
        {
            return setList[nList].count(out) != 0;
        }
        std::vector<COutPoint> GetEscrowList(uint32_t, uint8_t nList) const override
        {
            nSteps += setList[nList].size();
            return std::vector<COutPoint>(setList[nList].begin(), setList[nList].end());
        }
        bool ForEachEscrowListed(uint32_t, uint8_t nList, const std::function<bool(const COutPoint&)>& fn) const override
        {
            for (const COutPoint& out : setList[nList]) {
                nSteps++;
                if (!fn(out))
                    return false;
            }
            return true;
        }
        uint64_t WriteGeneration() const override { return 1; }
    } lists;
    const uint32_t nID = 2302;
    const int nHeight = 5000;
    const uint256 houseID = uint256S("b2302");
    const size_t nLive = HOUSE_ESCROW_LIST_MAX + 616, nDead = 300, nMerges = 200, nRemerges = 50, nDeadPartners = 2;
    std::map<COutPoint, Coin> mapCoin;
    auto fnEscrowCoin = [&](const COutPoint& o, CAmount v) {
        Coin c(CTxOut(v, HouseEscrowScript(houseID)), 1, false, false, false, uint256());
        c.SetHouseEscrow(nID);
        mapCoin[o] = c;
    };
    uint32_t nOut = 0;
    auto fnNew = [&]() { return COutPoint(uint256S(strprintf("%x", 0x5bd00000 + ++nOut)), 0); };
    // The record as the house database hands it out
    CHouse h;
    h.nHouseID = nID;
    h.houseID = houseID;
    h.nTier = HOUSE_TIER_BONDED_SOLO;
    h.nThresholdM = 1;
    h.strClassID = "bcwalk";
    h.nDenomMgGold = 1000;
    h.status = HOUSE_STATUS_OPEN;
    h.nRegisteredHeight = 1;
    h.nLastAttestHeight = (uint32_t)nHeight;
    HousePartner p;
    p.vchPubKey = BcV(BcKey(nID, 0).GetPubKey());
    const COutPoint outPledge = fnNew();
    fnEscrowCoin(outPledge, 10 * COIN);
    p.vOutPledge.push_back(outPledge);
    p.amountPledge = 10 * COIN;
    h.vPartner.Add(p);
    for (size_t d = 0; d < nDeadPartners; d++) {
        HousePartner q;
        q.vchPubKey = BcV(BcKey(nID, 1 + (uint32_t)d).GetPubKey());
        for (size_t k = 0; k < MAX_HOUSE_PLEDGE_OUTPOINTS; k++)
            q.vOutPledge.push_back(fnNew());   // spent: no coin
        h.vPartner.Add(q);
    }
    std::vector<COutPoint> vLive;
    for (size_t i = 0; i < nLive; i++) {
        vLive.push_back(fnNew());
        fnEscrowCoin(vLive.back(), COIN);
        lists.setList[HOUSE_ESCROW_LIST_CHANGE].insert(vLive.back());
    }
    for (size_t i = 0; i < nDead; i++)
        lists.setList[HOUSE_ESCROW_LIST_RESERVE].insert(fnNew());   // spent till coins left listed before the switch
    h.pEscrowSource = &lists;
    h.escrowList[HOUSE_ESCROW_LIST_CHANGE].nCount = nLive;
    h.escrowList[HOUSE_ESCROW_LIST_RESERVE].nCount = nDead;
    const uint64_t P = 1 + nDeadPartners * MAX_HOUSE_PLEDGE_OUTPOINTS, L = nLive + nDead;
    BOOST_REQUIRE(nLive > HOUSE_ESCROW_LIST_MAX);

    // The merges, each on the stage's record, as ConnectBlock stages them (under cs_main, as ReadViewScope requires)
    LOCK(cs_main);
    CUnitsView units(nullptr);
    ReadViewScope scope(&units);
    HouseBlockStage stage;
    auto fnGetHouse = [&](uint32_t n, CHouse& out) {
        if (n != nID)
            return false;
        if (!stage.Get(n, out))
            out = h;
        return true;
    };
    auto fnCoin = [&](const COutPoint& o, Coin& coin) {
        const auto it = mapCoin.find(o);
        if (it == mapCoin.end())
            return false;
        coin = it->second;
        return true;
    };
    std::set<COutPoint> setSpent;
    std::vector<COutPoint> vMerged;
    auto fnMerge = [&](const COutPoint& a, const COutPoint& b) {
        HouseEscrowMerge m;
        m.nHouseID = nID;
        m.nList = HOUSE_ESCROW_LIST_CHANGE;
        CMutableTransaction mtx;
        mtx.nVersion = TRANSACTION_HOUSE_VERSION;
        mtx.nHouseOp = HOUSE_OP_ESCROW_MERGE;
        mtx.vchHousePayload = BcEnc(m);
        mtx.vin.push_back(CTxIn(a));
        mtx.vin.push_back(CTxIn(b));
        mtx.vout.emplace_back(mapCoin.at(a).out.nValue + mapCoin.at(b).out.nValue, HouseEscrowScript(houseID));
        const CTransaction tx(mtx);
        CHouse out;
        CValidationState state;
        BOOST_REQUIRE_MESSAGE(CheckHouseOperation(tx, state, nHeight, fnGetHouse, [](const uint256&) { return false; },
                                                  [](const std::string&) { return false; }, fnCoin,
                                                  [](uint32_t, uint256&) { return false; }, out, OpPath::BLOCK, nullptr),
                              "a merge: " + FormatStateMessage(state));
        BOOST_REQUIRE(stage.Stage(out, tx.GetHash(), state));
        for (const COutPoint& o : {a, b}) {
            setSpent.insert(o);
            mapCoin.erase(o);   // spent in the block: gone from the block's view
        }
        fnEscrowCoin(COutPoint(tx.GetHash(), 0), tx.vout[0].nValue);
        vMerged.emplace_back(tx.GetHash(), 0);
    };
    for (size_t i = 0; i < nMerges; i++)
        fnMerge(vLive[2 * i], vLive[2 * i + 1]);
    for (size_t i = 0; i < nRemerges; i++)
        fnMerge(vMerged[2 * i], vMerged[2 * i + 1]);
    CHouse hStaged;
    BOOST_REQUIRE(stage.Get(nID, hStaged));
    const uint64_t nStaged = nLive - 2 * nMerges + nMerges - 2 * nRemerges + nRemerges;
    BOOST_REQUIRE_EQUAL(hStaged.EscrowListCount(HOUSE_ESCROW_LIST_CHANGE), nStaged);
    BOOST_REQUIRE_EQUAL(hStaged.EscrowListCount(HOUSE_ESCROW_LIST_RESERVE), nDead);

    // The walker's tx: every live listed coin, and (fListsOnly false) the live pledge
    const std::function<bool(uint32_t, CHouse&)> fnAtStart = [&](uint32_t n, CHouse& out) {
        if (n != nID)
            return false;
        out = h;
        return true;
    };
    for (const bool fListsOnly : {true, false}) {
        CMutableTransaction mtx;
        mtx.nVersion = TRANSACTION_HOUSE_VERSION;
        mtx.nHouseOp = fListsOnly ? HOUSE_OP_WINDDOWN : HOUSE_OP_CLOSE;
        mtx.vchHousePayload = {(unsigned char)nID, (unsigned char)(nID >> 8), 0, 0};
        for (const COutPoint& o : vLive)
            if (!setSpent.count(o))
                mtx.vin.push_back(CTxIn(o));
        for (const COutPoint& o : vMerged)
            if (!setSpent.count(o))
                mtx.vin.push_back(CTxIn(o));
        if (!fListsOnly)
            mtx.vin.push_back(CTxIn(outPledge));
        const CTransaction tx(mtx);
        BOOST_REQUIRE_EQUAL(tx.vin.size(), nStaged + (fListsOnly ? 0 : 1));
        uint64_t nReads = 0;
        auto fnCount = [&](const COutPoint& o, Coin& coin) {
            nReads++;
            return fnCoin(o, coin);
        };
        lists.nSteps = 0;
        CAmount amountLive = 0;
        std::string strReject;
        BOOST_CHECK_MESSAGE(HouseTxSpendsEveryLiveEscrow(hStaged, tx, fnCount, amountLive, strReject, true, OpPath::BLOCK,
                                                         fListsOnly), strprintf("the walk (lists only %d): %s", fListsOnly,
                                                                                strReject));
        const uint64_t nWalkReads = nReads - tx.vin.size();   // the input check reads each input once
        BOOST_CHECK_EQUAL(lists.nSteps, L);                                       // each key the block found, once
        BOOST_CHECK_EQUAL(nWalkReads, nStaged + nDead + (fListsOnly ? 0 : P));   // each entry still listed (and pledge)
        BOOST_CHECK(nWalkReads < L + (fListsOnly ? 0 : P));                      // fewer than the block found
        // The charge, from the record the block found: WINDDOWN's, and CLOSE's at this open house (refused by its
        // check, still charged)
        const uint64_t nCharge = TxWalkUnits(tx, nHeight, fnAtStart);
        BOOST_CHECK_EQUAL(nCharge, P + L + 1);
        BOOST_CHECK(lists.nSteps <= nCharge && nWalkReads <= nCharge);
        BOOST_TEST_MESSAGE("block cost: a " << (fListsOnly ? "WINDDOWN" : "CLOSE") << " walk after " << nMerges + nRemerges
                           << " merges: " << lists.nSteps << " keys stepped, " << nWalkReads << " coins read; charge "
                           << P + L + 1);
    }
}

// A tail partner's RECLAIM that spends one of its pledges (and a fee coin) at a house of 64 partners x 64 pledges: its
// check walks the other partners' pledges. One such op a house a block (it takes the house's slot), so the block holds one at
// each of many houses. Below the switch, blocks of 1 and of every house built, timed (ConnectBlock's time per op); from
// the switch (P + 1 = 4,097 units each, the partner record's 151 KiB read and rewrite at HOUSE_PARTNERS_READ_UNITS and
// HOUSE_PARTNERS_WRITE_UNITS a KiB, and RECLAIM's row) the budget takes as many as fit and refuses one more. Recorded, not asserted
// (but the verdicts); off by default.
BOOST_AUTO_TEST_CASE(block_cost_tail_reclaims, *boost::unit_test::disabled())
{
    struct HeightScope {
        const int n = Params().GetConsensus().nFamilyRuleHeight;
        ~HeightScope() { UpdateFamilyRuleHeight(n); }
    } restore;
    const size_t nHouses = 200, nDeadPartners = MAX_HOUSE_PARTNERS - 1;
    const uint64_t P = (uint64_t)MAX_HOUSE_PARTNERS * MAX_HOUSE_PLEDGE_OUTPOINTS;
    std::vector<CTransactionRef> vReclaim;
    uint64_t nPartners = 0;   // each house's partner record charge: its read and its rewrite
    {
        LOCK(cs_main);
        for (uint32_t k = 0; k < nHouses; k++) {
            const uint32_t nID = 3000 + k;
            COutPoint outPledge;
            std::vector<COutPoint> vChange;
            CHouse h = SeedHouse(nID, 0, false, 0, 0, nDeadPartners, outPledge, vChange);
            HousePartner& p = h.vPartner.Edit(0);
            // One of partner 0's pledges is a live coin the RECLAIM spends (a RECLAIM spends at least one escrow coin)
            const COutPoint outOwn = Escrow(nID, h.houseID, HOUSE_MIN_PLEDGE);
            p.vOutPledge.push_back(outOwn);
            while (p.vOutPledge.size() < MAX_HOUSE_PLEDGE_OUTPOINTS)
                p.vOutPledge.push_back(NewOut());
            std::sort(p.vOutPledge.begin(), p.vOutPledge.end());
            p.status = HOUSE_PARTNER_TAIL;
            p.nTailUnlockHeight = 1;
            h.nMintedUnits = 0;   // nothing to cover: the capital check passes
            BOOST_REQUIRE(SideDBTestAccess::WriteHouse(*phousetree, h));
            BOOST_REQUIRE(phousetree->GetHouse(nID, h));
            CMutableTransaction mtx;
            mtx.nVersion = TRANSACTION_HOUSE_VERSION;
            mtx.nHouseOp = HOUSE_OP_RECLAIM;
            mtx.vin.push_back(CTxIn(outOwn));
            mtx.vin.push_back(CTxIn(Fund()));
            mtx.vout.emplace_back(HOUSE_MIN_PLEDGE + COIN - OP_FEE, BcP2PKH(0x55));
            HouseReclaim rec;
            rec.nHouseID = nID;
            rec.nPartnerIndex = 0;
            rec.vchSig = {0x30};
            mtx.vchHousePayload = BcEnc(rec);
            rec.vchSig.clear();
            BOOST_REQUIRE(BcKey(nID, 0).Sign(HouseReclaimSigHash(CTransaction(mtx), h.houseID), rec.vchSig));
            mtx.vchHousePayload = BcEnc(rec);
            SignOwned(mtx);
            vReclaim.push_back(MakeTransactionRef(mtx));
            const std::function<bool(uint32_t, CHouse&)> fnAtStart = [](uint32_t n, CHouse& hh) {
                return phousetree->GetHouse(n, hh);
            };
            BOOST_REQUIRE_EQUAL(TxWalkUnits(*vReclaim.back(), chainActive.Height() + 1, fnAtStart), P + 1);
            if (k == 0)
                nPartners = HousePartnersReadUnits(&h) + HousePartnersWriteUnits(&h);
            BOOST_REQUIRE_EQUAL(HousePartnersReadUnits(&h) + HousePartnersWriteUnits(&h), nPartners);
        }
    }
    BOOST_REQUIRE_EQUAL(nPartners, 151 * (HOUSE_PARTNERS_READ_UNITS + HOUSE_PARTNERS_WRITE_UNITS));
    uint64_t nEach = 0;   // a RECLAIM's walk units in a block (the meter's): the walk, the partner record and its row
    {
        LOCK(cs_main);
        CUnitsView v(punitsdb.get());
        BlockWalkMeter meter(chainActive.Height() + 1, [](uint32_t n, CHouse& h) { return phousetree->GetHouse(n, h); },
                             [&](uint32_t n) { return ShortfallLedgerEntries(v, n); }, NoBills, true);
        meter.Add(*vReclaim[0]);
        nEach = meter.Total();
    }
    BOOST_REQUIRE(nEach >= P + 1 + nPartners);
    const uint64_t nFit = MAX_BLOCK_WALK_UNITS / nEach;
    BOOST_REQUIRE(nFit >= 1 && nFit < nHouses);
    UpdateFamilyRuleHeight(Consensus::FAMILY_RULE_HEIGHT_NEVER);
    const int64_t tOne = CheckTimed(NextBlock({vReclaim[0]}), 5, "block cost: one tail RECLAIM");
    const int64_t tAll = CheckTimed(NextBlock(vReclaim), 3, "block cost: the block of tail RECLAIMs");
    BOOST_TEST_MESSAGE("block cost: a tail RECLAIM spending one pledge at a house of " << P << " pledges: ConnectBlock "
                       << tOne << " us alone; " << nHouses << " of them (one a house) " << tAll << " us, "
                       << tAll / (int64_t)nHouses << " us an op");
    // From the switch: nFit taken, nFit + 1 refused
    UpdateFamilyRuleHeight(chainActive.Height() + 1);
    const std::vector<CTransactionRef> vFit(vReclaim.begin(), vReclaim.begin() + nFit);
    const int64_t tFit = CheckTimed(NextBlock(vFit), 3, "block cost: the budget's most tail RECLAIMs");
    std::vector<CTransactionRef> vOver(vReclaim.begin(), vReclaim.begin() + nFit + 1);
    {
        LOCK(cs_main);
        CValidationState state;
        BOOST_CHECK(!TestBlockValidity(state, Params(), NextBlock(vOver), chainActive.Tip(), true, false));
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-blk-walk-units");
    }
    BOOST_TEST_MESSAGE("block cost: from the switch, " << nFit << " tail RECLAIMs (" << nFit * nEach
                       << " walk units) " << tFit << " us; " << nFit + 1 << " refused");
    uint64_t nWritten = 0;
    const int64_t tConnect = ConnectMeasured(NextBlock(vFit), "the budget's most tail RECLAIMs", nWritten);
    BOOST_TEST_MESSAGE("block cost: the " << nFit << " tail RECLAIMs connected: " << tConnect / 1000 << " ms, "
                       << nWritten << " bytes written");
}


// The budget at work. CLOSEs at failed houses past their claim window (snapshot taken), each holding 4,033 pledges, 2
// CHANGE coins and as many dead RESERVE entries as make five fit a block and six not (sized from a probe CLOSE with
// none, by the meter): each pays its walk, its escrow coin units, and the partner record's read and rewrite.
// - ConnectBlock: from the switch the block of six is refused (bad-blk-walk-units, 100) and the block of five taken;
//   below the switch the block of six is taken.
// - BlockAssembler, all six pooled: below the switch one template holds them all; from the switch the first holds five
//   and connects, the next holds the last, and nothing is left in the pool.
BOOST_AUTO_TEST_CASE(block_cost_walk_units_budget)
{
    struct HeightScope {
        const int n = Params().GetConsensus().nFamilyRuleHeight;
        ~HeightScope() { UpdateFamilyRuleHeight(n); }
    } restore;
    struct StandardScope {
        const bool f = fRequireStandard;
        StandardScope() { fRequireStandard = false; }   // as on this chain's mainnet
        ~StandardScope() { fRequireStandard = f; }
    } standard;
    const uint32_t nNoCure = 2;
    MineEmpty((int)(nNoCure + Params().GetConsensus().nInsolventClaimWindow) - chainActive.Height() + 2);
    const size_t nDeadPartners = MAX_HOUSE_PARTNERS - 1, nHouses = 6;
    auto Charge = [&](const std::vector<CTransactionRef>& vtx) {
        LOCK(cs_main);
        CUnitsView tip(punitsdb.get());
        BlockWalkMeter meter(chainActive.Height() + 1, [](uint32_t n, CHouse& hh) { return phousetree->GetHouse(n, hh); },
                             [&tip](uint32_t n) { return ShortfallLedgerEntries(tip, n); }, NoBills, true);
        for (const CTransactionRef& tx : vtx)
            meter.Add(*tx);
        return meter.Total();
    };
    std::vector<CTransactionRef> vClose;
    {
        LOCK(cs_main);
        COutPoint outPledge;
        std::vector<COutPoint> vChange;
        const CHouse hProbe = SeedHouse(1999, nNoCure, true, 2, 0, nDeadPartners, outPledge, vChange);
        const uint64_t nProbe = Charge({MakeTransactionRef(Close(hProbe, outPledge, vChange))});
        const uint64_t nPerEntry = 1 + ESCROW_LIST_WALK_UNITS;   // a dead entry's walk and its list walk
        const uint64_t nTarget = MAX_BLOCK_WALK_UNITS * 2 / (2 * nHouses - 1);   // between budget/6 and budget/5
        BOOST_REQUIRE(nProbe < nTarget);
        const size_t nList = (size_t)((nTarget - nProbe) / nPerEntry);
        BOOST_REQUIRE(nList + 2 <= HOUSE_ESCROW_LIST_MAX);
        const uint64_t nEach = nProbe + nList * nPerEntry;
        BOOST_REQUIRE(nEach * nHouses > MAX_BLOCK_WALK_UNITS && nEach * (nHouses - 1) <= MAX_BLOCK_WALK_UNITS);
        for (uint32_t k = 0; k < nHouses; k++) {
            const CHouse h = SeedHouse(2000 + k, nNoCure, true, 2, nList, nDeadPartners, outPledge, vChange);
            vClose.push_back(MakeTransactionRef(Close(h, outPledge, vChange)));
            BOOST_REQUIRE_EQUAL(Charge({vClose.back()}), nEach);
        }
    }
    auto fnVerdict = [&](const std::vector<CTransactionRef>& vtx, int* pnScore) {
        const CBlock block = NextBlock(vtx);
        LOCK(cs_main);
        CValidationState state;
        if (TestBlockValidity(state, Params(), block, chainActive.Tip(), true, false))
            return std::string();
        state.IsInvalid(*pnScore);
        return state.GetRejectReason();
    };
    const std::vector<CTransactionRef> vFirst(vClose.begin(), vClose.end() - 1);
    int nScore = 0;
    UpdateFamilyRuleHeight(Consensus::FAMILY_RULE_HEIGHT_NEVER);
    BOOST_CHECK_EQUAL(fnVerdict(vClose, &nScore), "");
    UpdateFamilyRuleHeight(chainActive.Height() + 1);
    BOOST_CHECK_EQUAL(fnVerdict(vClose, &nScore), "bad-blk-walk-units");
    BOOST_CHECK_EQUAL(nScore, 100);
    BOOST_CHECK_EQUAL(fnVerdict(vFirst, &nScore), "");

    // The pool
    for (const CTransactionRef& tx : vClose) {
        LOCK(cs_main);
        CValidationState state;
        BOOST_REQUIRE_MESSAGE(AcceptToMemoryPool(mempool, state, tx, nullptr, nullptr, true /* bypass_limits */, 0),
                              "a CLOSE wasn't pooled: " + FormatStateMessage(state));
    }
    auto fnTemplate = [&](std::set<uint256>& setTx) {
        CBlock block;
        std::string strError;
        BOOST_REQUIRE_MESSAGE(BlockAssembler(Params()).GenerateBMMBlock(block, strError, nullptr,
            std::vector<CMutableTransaction>(), uint256(), CScript() << OP_TRUE), strError);
        setTx.clear();
        for (size_t i = 1; i < block.vtx.size(); i++)
            setTx.insert(block.vtx[i]->GetHash());
        LOCK(cs_main);
        block.nTime = chainActive.Tip()->GetMedianTimePast() + 1;
        block.hashMerkleRoot = BlockMerkleRoot(block);
        return block;
    };
    std::set<uint256> setTx, setMined;
    UpdateFamilyRuleHeight(Consensus::FAMILY_RULE_HEIGHT_NEVER);
    fnTemplate(setTx);
    BOOST_CHECK_EQUAL(setTx.size(), nHouses);
    UpdateFamilyRuleHeight(chainActive.Height() + 1);
    for (int nBlock = 0; nBlock < 4 && mempool.size() > 0; nBlock++) {
        const CBlock block = fnTemplate(setTx);
        BOOST_CHECK_EQUAL(setTx.size(), nBlock == 0 ? nHouses - 1 : 1U);
        int nBefore = 0;
        {
            LOCK(cs_main);
            nBefore = chainActive.Height();
        }
        sidechain_test::ProcessBlockWithoutMainchain(std::make_shared<const CBlock>(block));
        LOCK(cs_main);
        BOOST_REQUIRE_MESSAGE(chainActive.Height() == nBefore + 1, "a template didn't connect");
        setMined.insert(setTx.begin(), setTx.end());
    }
    BOOST_CHECK_EQUAL(setMined.size(), nHouses);
    BOOST_CHECK_EQUAL(mempool.size(), 0U);
}

namespace {

/** An op of version nVersion and op byte nOp with payload vchPayload, nothing else. */
CTransaction BcOp(int nVersion, uint8_t nOp, const std::vector<unsigned char>& vchPayload)
{
    CMutableTransaction mtx;
    mtx.nVersion = nVersion;
    if (nVersion == TRANSACTION_HOUSE_VERSION) {
        mtx.nHouseOp = nOp;
        mtx.vchHousePayload = vchPayload;
    } else if (nVersion == TRANSACTION_NOTE_VERSION) {
        mtx.nNoteOp = nOp;
        mtx.vchNotePayload = vchPayload;
    } else if (nVersion == TRANSACTION_SETTLE_VERSION) {
        mtx.nSettleOp = nOp;
        mtx.vchSettlePayload = vchPayload;
    } else if (nVersion == TRANSACTION_BILL_VERSION) {
        mtx.nBillOp = nOp;
        mtx.vchBillPayload = vchPayload;
    } else if (nVersion == TRANSACTION_DEPOSIT_VERSION) {
        mtx.nDepositOp = nOp;
        mtx.vchDepositPayload = vchPayload;
    } else if (nVersion == TRANSACTION_TOKEN_VERSION) {
        mtx.nIssuedOp = nOp;
        mtx.vchIssuedPayload = vchPayload;
    }
    return CTransaction(mtx);
}

/** n little-endian uint32s after a payload's own leading bytes. */
std::vector<unsigned char> BcIds(const std::vector<uint32_t>& vID, std::vector<unsigned char> vchFront = {})
{
    for (uint32_t n : vID)
        for (int i = 0; i < 4; i++)
            vchFront.push_back((unsigned char)(n >> (8 * i)));
    return vchFront;
}

/** A settle NET naming vID (the house ids lead its payload: a compact size, then the ids). */
CTransaction BcNet(const std::vector<uint32_t>& vID)
{
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    WriteCompactSize(ss, vID.size());
    const std::vector<unsigned char> vchCount(ss.begin(), ss.end());
    return BcOp(TRANSACTION_SETTLE_VERSION, SETTLE_OP_NET, BcIds(vID, vchCount));
}

uint64_t BcCeil64(uint64_t n) { return (n + 63) / 64; }
// An op's row charges: its base and its walk units a KiB of the tx
uint64_t BcBase(const CTransaction& tx) { return GetOpRule(tx).nBaseWalkUnits + TxKiBWalkUnits(GetOpRule(tx), tx); }
/** The header group writes tx pays as the first transaction at each of its houses (HeaderWritesByTx), and a
 *  REGISTER's for its new house. */
uint64_t BcHeaders(const CTransaction& tx)
{
    const bool fNew = GetOpRule(tx).apply & APPLY_HOUSE_NEW;
    return HOUSE_HEADER_WRITE_UNITS * (HeaderWritesByTx(tx).size() + (fNew ? 1 : 0));
}
// The ledger charge's three parts at a house whose block-start ledger holds e entries (BlockWalkMeter): its read,
// once a block; each rewrite; and the block's store of it, once a block, with the house's first rewrite
uint64_t BcRead(uint64_t e)
{
    return e == 0 ? 0 : SHORTFALL_LEDGER_BLOCK_READ_UNITS + SHORTFALL_LEDGER_READ_UNITS * BcCeil64(e);
}
uint64_t BcWrite(uint64_t e)
{
    return (e == 0 ? 0 : SHORTFALL_LEDGER_BLOCK_READ_UNITS) + SHORTFALL_LEDGER_WRITE_UNITS * BcCeil64(e + 1);
}
uint64_t BcStore(uint64_t e) { return SHORTFALL_LEDGER_STORE_UNITS * BcCeil64(e + 1); }

} // namespace

// A house's ledger entries, counted from the stored record's length without a decode, are the entries a decode finds,
// past each compact-size width.
BOOST_AUTO_TEST_CASE(block_cost_ledger_entries_from_the_record_length)
{
    CUnitsView units(nullptr);
    BOOST_CHECK_EQUAL(ShortfallLedgerEntries(units, 5), 0U);
    for (size_t n : {(size_t)0, (size_t)1, (size_t)63, (size_t)64, (size_t)65, (size_t)252, (size_t)253, (size_t)254,
                     (size_t)65535, (size_t)65536, (size_t)70001}) {
        CShortfallLedger led;
        for (size_t i = 0; i < n; i++)
            led.vEntry.emplace_back((int64_t)(1000 + i), (uint64_t)(1 + i));
        units.Put(ShortfallLedgerKey(5), led);
        BOOST_CHECK_EQUAL(ShortfallLedgerEntries(units, 5), n);
    }
}

// The houses a transaction names (HousesNamedByTx): its house slots, a status reader's house, a house op's leading id
// (slot-free RATE and ESCROW_MERGE too), REGISTER aside; a settle's houses each once; payload bytes only.
BOOST_AUTO_TEST_CASE(block_cost_houses_named)
{
    const std::vector<unsigned char> vchTail(40, 0x11);
    auto Ids = [&](const std::vector<uint32_t>& vID, std::vector<unsigned char> vchFront = {}) {
        std::vector<unsigned char> v = BcIds(vID, vchFront);
        v.insert(v.end(), vchTail.begin(), vchTail.end());
        return v;
    };
    BOOST_CHECK(HousesNamedByTx(BcOp(TRANSACTION_HOUSE_VERSION, HOUSE_OP_ESCROW_MERGE, Ids({7}))) ==
                std::vector<uint32_t>{7});
    BOOST_CHECK(HousesNamedByTx(BcOp(TRANSACTION_HOUSE_VERSION, HOUSE_OP_RATE, Ids({9}))) == std::vector<uint32_t>{9});
    BOOST_CHECK(HousesNamedByTx(BcOp(TRANSACTION_HOUSE_VERSION, HOUSE_OP_CLOSE, Ids({21}))) ==
                std::vector<uint32_t>{21});
    BOOST_CHECK(HousesNamedByTx(BcOp(TRANSACTION_HOUSE_VERSION, HOUSE_OP_REGISTER, Ids({9}))).empty());
    BOOST_CHECK(HousesNamedByTx(BcOp(TRANSACTION_NOTE_VERSION, NOTE_OP_DEMAND, Ids({11}))) ==
                std::vector<uint32_t>{11});
    BOOST_CHECK(HousesNamedByTx(BcOp(TRANSACTION_NOTE_VERSION, NOTE_OP_SWAP_PAY, Ids({12}))) ==
                std::vector<uint32_t>{12});
    BOOST_CHECK(HousesNamedByTx(BcOp(TRANSACTION_BILL_VERSION, BILL_OP_DISCOUNT, Ids({99, 13}))) ==
                std::vector<uint32_t>{13});
    BOOST_CHECK(HousesNamedByTx(BcOp(TRANSACTION_SETTLE_VERSION, SETTLE_OP_EXCHANGE, Ids({3, 4}))) ==
                (std::vector<uint32_t>{3, 4}));
    BOOST_CHECK(HousesNamedByTx(BcNet({6, 5, 6})) == (std::vector<uint32_t>{5, 6}));
    BOOST_CHECK(HousesNamedByTx(BcOp(TRANSACTION_HOUSE_VERSION, HOUSE_OP_ESCROW_MERGE, {1, 0})).empty());   // short
    BOOST_CHECK(HousesNamedByTx(CTransaction(CMutableTransaction())).empty());
}

// The ledger charge (BlockWalkMeter): 10 x ceil(E / 64), plus the block read's 203 if E > 0, the first time the block
// names a house and nothing after; 10 x ceil((E + 1) / 64), plus 203 if E > 0, more for each SWAP_PAY and SWAP_CLAIM;
// a house with no ledger reads nothing; a package's houses once; each house's E read once; with units off, none (and no
// read), the houses still named. The block read's 203 is one unit a KiB of the largest ledger the rules allow, 12,961
// entries (the lapse's clock values on every network, plus one).
// A settlement's per-house term: SETTLE_HOUSE_UNITS for each house its payload names, from payload bytes alone; none for
// a payload whose houses don't read or any other transaction.
BOOST_AUTO_TEST_CASE(block_cost_settle_house_units)
{
    const std::vector<unsigned char> vchTail(40, 0x11);
    BOOST_CHECK_EQUAL(SettleHouseUnits(BcOp(TRANSACTION_SETTLE_VERSION, SETTLE_OP_EXCHANGE, BcIds({3, 4}, {}))),
                      2 * SETTLE_HOUSE_UNITS);
    BOOST_CHECK_EQUAL(SettleHouseUnits(BcOp(TRANSACTION_SETTLE_VERSION, SETTLE_OP_EXCHANGE, BcIds({3, 0}, {}))), 0U);
    BOOST_CHECK_EQUAL(SettleHouseUnits(BcOp(TRANSACTION_SETTLE_VERSION, SETTLE_OP_EXCHANGE, {1, 0, 0, 0})), 0U);
    for (const size_t n : {2, 3, 100, 300}) {
        std::vector<uint32_t> vID;
        for (size_t i = 0; i < n; i++)
            vID.push_back(1000 + (uint32_t)i);
        BOOST_CHECK_EQUAL(SettleHouseUnits(BcNet(vID)), n * SETTLE_HOUSE_UNITS);   // 300: a 3-byte count
    }
    // A count the payload can't hold, a zero id, an empty payload: none.
    {
        CTransaction tx = BcNet({5, 6, 7});
        CMutableTransaction mtx(tx);
        mtx.vchSettlePayload[0] = 4;
        BOOST_CHECK_EQUAL(SettleHouseUnits(CTransaction(mtx)), 0U);
        mtx.vchSettlePayload.clear();
        BOOST_CHECK_EQUAL(SettleHouseUnits(CTransaction(mtx)), 0U);
    }
    BOOST_CHECK_EQUAL(SettleHouseUnits(BcNet({5, 0, 7})), 0U);
    // Not a settlement: the same bytes on a note op, a house op; an empty transaction.
    BOOST_CHECK_EQUAL(SettleHouseUnits(BcOp(TRANSACTION_NOTE_VERSION, NOTE_OP_DEMAND, BcIds({3, 4}, vchTail))), 0U);
    BOOST_CHECK_EQUAL(SettleHouseUnits(BcOp(TRANSACTION_HOUSE_VERSION, HOUSE_OP_CLOSE, BcIds({3, 4}, vchTail))), 0U);
    BOOST_CHECK_EQUAL(SettleHouseUnits(CTransaction(CMutableTransaction())), 0U);
}

// The frozen-record term: FROZEN_ERASE_UNITS for each input the meter's answer says has a record, asked only for the
// transactions that may spend issued coins.
BOOST_AUTO_TEST_CASE(block_cost_frozen_erase_units)
{
    const COutPoint a(uint256S("0a"), 0), b(uint256S("0b"), 1), c(uint256S("0c"), 2);
    std::vector<COutPoint> vAsked;
    const std::function<bool(const COutPoint&)> fnFrozen = [&](const COutPoint& o) {
        vAsked.push_back(o);
        return o == a || o == c;
    };
    auto Tx = [&](int nVersion, uint8_t nOp, const std::vector<unsigned char>& vchPayload) {
        CMutableTransaction mtx;
        mtx.nVersion = nVersion;
        if (nVersion == TRANSACTION_TOKEN_VERSION) {
            mtx.nIssuedOp = nOp;
            mtx.vchIssuedPayload = vchPayload;
        } else if (nVersion == TRANSACTION_NOTE_VERSION) {
            mtx.nNoteOp = nOp;
            mtx.vchNotePayload = vchPayload;
        } else if (nVersion == TRANSACTION_DEPOSIT_VERSION) {
            mtx.nDepositOp = nOp;
            mtx.vchDepositPayload = vchPayload;
        }
        for (const COutPoint& o : {a, b, c})
            mtx.vin.push_back(CTxIn(o));
        return CTransaction(mtx);
    };
    // The ops that may spend issued coins: each input asked, two of three have a record.
    for (const uint8_t nOp : {ISSUED_OP_MINT, ISSUED_OP_BURN, ISSUED_OP_BURN_V2, ISSUED_OP_TRANSFER, ISSUED_OP_POOL_CREATE,
                              ISSUED_OP_POOL_ADD, ISSUED_OP_POOL_REMOVE, ISSUED_OP_POOL_SWAP}) {
        vAsked.clear();
        BOOST_CHECK_EQUAL(IssuedFrozenUnits(Tx(TRANSACTION_TOKEN_VERSION, nOp, {}), fnFrozen), 2 * FROZEN_ERASE_UNITS);
        BOOST_CHECK(vAsked == (std::vector<COutPoint>{a, b, c}));
    }
    NoteRedeem r;
    r.nHouseID = 7;
    r.fPreAuthDischarge = NOTE_DISCHARGE_CHOICE;
    r.vDischarge.resize(1);
    r.vDischargeChoice.resize(1);
    BOOST_CHECK_EQUAL(IssuedFrozenUnits(Tx(TRANSACTION_NOTE_VERSION, NOTE_OP_REDEEM, BcEnc(r)), fnFrozen),
                      2 * FROZEN_ERASE_UNITS);
    DepositDischarge d;
    d.nHouseID = 7;
    d.vEntries.resize(1);
    d.vChoice.resize(1);
    BOOST_CHECK_EQUAL(IssuedFrozenUnits(Tx(TRANSACTION_DEPOSIT_VERSION, DEPOSIT_OP_DISCHARGE, BcEnc(d)), fnFrozen),
                      2 * FROZEN_ERASE_UNITS);
    // The rest: never asked. The other token ops, the discharges without choices, a plain transaction.
    vAsked.clear();
    for (const uint8_t nOp : {ISSUED_OP_CREATE, ISSUED_OP_CREATE_V2, ISSUED_OP_FREEZE, ISSUED_OP_UNFREEZE,
                              ISSUED_OP_ROTATE_ISSUER, ISSUED_OP_ROTATE_FREEZE})
        BOOST_CHECK_EQUAL(IssuedFrozenUnits(Tx(TRANSACTION_TOKEN_VERSION, nOp, {}), fnFrozen), 0U);
    r.fPreAuthDischarge = 1;
    r.vDischargeChoice.clear();
    BOOST_CHECK_EQUAL(IssuedFrozenUnits(Tx(TRANSACTION_NOTE_VERSION, NOTE_OP_REDEEM, BcEnc(r)), fnFrozen), 0U);
    d.vChoice.clear();
    BOOST_CHECK_EQUAL(IssuedFrozenUnits(Tx(TRANSACTION_DEPOSIT_VERSION, DEPOSIT_OP_DISCHARGE, BcEnc(d)), fnFrozen), 0U);
    BOOST_CHECK_EQUAL(IssuedFrozenUnits(Tx(TRANSACTION_NOTE_VERSION, NOTE_OP_TRANSFER, {}), fnFrozen), 0U);
    BOOST_CHECK_EQUAL(IssuedFrozenUnits(Tx(2, 0, {}), fnFrozen), 0U);
    BOOST_CHECK(vAsked.empty());
}

// The escrow term: for an op whose row may spend its house's escrow coins at the height (WINDDOWN only from the family
// switch), ESCROW_LIST_COIN_UNITS for each input that isn't one of the house's block-start pledge coins (an outpoint
// or a merged coin), and at CLOSE, WINDDOWN and an insolvent house's RECLAIM, ESCROW_PLEDGE_COIN_UNITS for each stored
// pledge outpoint and ESCROW_LIST_WALK_UNITS for each listed coin; none for the rest, or with no house record.
BOOST_AUTO_TEST_CASE(block_cost_escrow_coin_spend_units)
{
    struct HeightScope {
        const int n = Params().GetConsensus().nFamilyRuleHeight;
        ~HeightScope() { UpdateFamilyRuleHeight(n); }
    } restore;
    UpdateFamilyRuleHeight(100);
    const uint32_t nHouseID = 77;
    auto Out = [](uint32_t n) { return COutPoint(uint256S("0e"), n); };
    CHouse house;   // an open house: 3 stored pledge outpoints and a merged coin, 5 CHANGE coins and 2 RESERVE listed
    house.nHouseID = nHouseID;
    house.escrowList[HOUSE_ESCROW_LIST_CHANGE].nCount = 5;
    house.escrowList[HOUSE_ESCROW_LIST_RESERVE].nCount = 2;
    HousePartner p0, p1;
    p0.vOutPledge = {Out(1), Out(2)};
    p1.vOutPledge = {Out(3)};
    p1.outMerged = Out(4);
    house.vPartner.Add(p0);
    house.vPartner.Add(p1);
    CHouse houseInsolvent = house;
    houseInsolvent.nHouseID = nHouseID + 1;
    houseInsolvent.status = HOUSE_STATUS_INSOLVENT;
    std::vector<uint32_t> vAsked;
    auto fnHouse = [&](uint32_t nID, CHouse& h) {
        vAsked.push_back(nID);
        if (nID == nHouseID)
            h = house;
        else if (nID == nHouseID + 1)
            h = houseInsolvent;
        else
            return false;
        return true;
    };
    // Inputs 1-4 are pledge coins; 10 and up are not (listed coins, a funding coin).
    auto Tx = [&](int nVersion, uint8_t nOp, const std::vector<uint32_t>& vIn, uint32_t nID) {
        std::vector<unsigned char> vchPayload(40, 0x11);
        WriteLE32(vchPayload.data(), nID);
        CMutableTransaction mtx(BcOp(nVersion, nOp, vchPayload));
        for (const uint32_t n : vIn)
            mtx.vin.push_back(CTxIn(Out(n)));
        return CTransaction(mtx);
    };
    const uint64_t L = ESCROW_LIST_COIN_UNITS, P = ESCROW_PLEDGE_COIN_UNITS, W = 7 * ESCROW_LIST_WALK_UNITS;
    const std::vector<uint32_t> vMixed = {1, 10, 2, 11, 3, 4, 12};   // 4 pledge coins, 3 others
    std::vector<uint32_t> vMany;                                      // 4,000 others and the 4 pledge coins
    for (uint32_t n = 0; n < 4000; n++)
        vMany.push_back(1000 + n);
    vMany.insert(vMany.end(), {4, 3, 2, 1});
    const std::vector<uint32_t> vNone = {10};                         // no pledge coin spent
    auto Units = [&](int nVersion, uint8_t nOp, const std::vector<uint32_t>& vIn, uint32_t nID, int nHeight) {
        return EscrowCoinSpendUnits(Tx(nVersion, nOp, vIn, nID), nHeight, fnHouse);
    };
    const int H = TRANSACTION_HOUSE_VERSION;
    for (const int nHeight : {99, 100}) {
        // The ops that walk every stored pledge (3) and both lists (7 coins), whatever the inputs
        for (const uint8_t nOp : {HOUSE_OP_CLOSE, HOUSE_OP_WINDDOWN}) {
            const bool fRow = nOp != HOUSE_OP_WINDDOWN || nHeight >= 100;
            BOOST_CHECK_EQUAL(Units(H, nOp, vMixed, nHouseID, nHeight), fRow ? 3 * L + 3 * P + W : 0);
            BOOST_CHECK_EQUAL(Units(H, nOp, vMany, nHouseID, nHeight), fRow ? 4000 * L + 3 * P + W : 0);
            BOOST_CHECK_EQUAL(Units(H, nOp, vNone, nHouseID, nHeight), fRow ? L + 3 * P + W : 0);
        }
        // RECLAIM: the walks at an insolvent house only (a tail partner's checks compare outpoints)
        BOOST_CHECK_EQUAL(Units(H, HOUSE_OP_RECLAIM, vMixed, nHouseID, nHeight), 3 * L);
        BOOST_CHECK_EQUAL(Units(H, HOUSE_OP_RECLAIM, vMixed, nHouseID + 1, nHeight), 3 * L + 3 * P + W);
        // The rest that spend escrow coins: the inputs alone
        for (const uint8_t nOp : {HOUSE_OP_RELEASE, HOUSE_OP_ESCROW_MERGE}) {
            BOOST_CHECK_EQUAL(Units(H, nOp, vMixed, nHouseID, nHeight), 3 * L);
            BOOST_CHECK_EQUAL(Units(H, nOp, vMany, nHouseID, nHeight), 4000 * L);
        }
        for (const uint8_t nOp : {NOTE_OP_TOKEN_COLLECT, NOTE_OP_SWAP_CLAIM, NOTE_OP_CLAIM_COLLECT})
            BOOST_CHECK_EQUAL(Units(TRANSACTION_NOTE_VERSION, nOp, vMixed, nHouseID + 1, nHeight), 3 * L);
        // No block-start record for the house it names
        for (const uint8_t nOp : {HOUSE_OP_CLOSE, HOUSE_OP_RELEASE, HOUSE_OP_ESCROW_MERGE})
            BOOST_CHECK_EQUAL(Units(H, nOp, vMixed, nHouseID + 2, nHeight), 0U);
        // Ops that spend no escrow coin: the house isn't asked about
        vAsked.clear();
        for (const uint8_t nOp : {HOUSE_OP_TOPUP, HOUSE_OP_EXIT, HOUSE_OP_ATTEST, HOUSE_OP_DEFER, HOUSE_OP_RATE})
            BOOST_CHECK_EQUAL(Units(H, nOp, vMixed, nHouseID, nHeight), 0U);
        for (const uint8_t nOp : {NOTE_OP_TRANSFER, NOTE_OP_REDEEM, NOTE_OP_SWAP_PAY})
            BOOST_CHECK_EQUAL(Units(TRANSACTION_NOTE_VERSION, nOp, vMixed, nHouseID, nHeight), 0U);
        BOOST_CHECK_EQUAL(Units(TRANSACTION_SETTLE_VERSION, SETTLE_OP_NET, vMixed, nHouseID, nHeight), 0U);
        BOOST_CHECK(vAsked.empty());
    }
    // A payload too short to name a house
    CMutableTransaction mtxShort(BcOp(H, HOUSE_OP_CLOSE, std::vector<unsigned char>(3, 0)));
    mtxShort.vin.push_back(CTxIn(Out(10)));
    BOOST_CHECK_EQUAL(EscrowCoinSpendUnits(CTransaction(mtxShort), 100, fnHouse), 0U);
    BOOST_CHECK_EQUAL(EscrowCoinSpendUnits(CTransaction(CMutableTransaction()), 100, fnHouse), 0U);
}

// The meter adds the three per-entry terms beside its other charges, each from what the block found: a settlement's
// houses (SettleHouseUnits), the escrow coins an op spends (EscrowCoinSpendUnits) and the frozen-units records the
// spends erase (IssuedFrozenUnits, from the meter's frozen-record getter; none without one). Exact: each op's units are
// its row's base, its term, and its house record's own charges.
BOOST_AUTO_TEST_CASE(block_cost_meter_entry_terms)
{
    const uint32_t nHouseID = 7;
    CHouse house;   // no partners, no lists: none of its inputs is a pledge
    house.nHouseID = nHouseID;
    const COutPoint a(uint256S("0a"), 0), b(uint256S("0b"), 1), c(uint256S("0c"), 2);
    const std::function<bool(const COutPoint&)> fnFrozen = [&](const COutPoint& o) { return o == a || o == c; };
    auto Units = [&](const CTransaction& tx, bool fFrozen) -> uint64_t {
        const BlockWalkMeter meter(1000,
            [&](uint32_t nID, CHouse& h) { if (nID != nHouseID) return false; h = house; return true; },
            [](uint32_t) { return (uint64_t)0; }, [](uint32_t, CBill&) { return false; }, true,
            fFrozen ? fnFrozen : std::function<bool(const COutPoint&)>());
        BlockWalkMeter::Pending pending;
        return meter.Units(tx, pending);
    };
    auto WithInputs = [&](CMutableTransaction mtx) -> CTransaction {
        for (const COutPoint& o : {a, b, c})
            mtx.vin.push_back(CTxIn(o));
        return CTransaction(mtx);
    };
    // A NET of three houses the block doesn't hold: no record charges, the base, three houses and their header groups
    const CTransaction txNet = BcNet({3, 4, 5});
    BOOST_CHECK_EQUAL(Units(txNet, true), BcBase(txNet) + 3 * SETTLE_HOUSE_UNITS + 3 * HOUSE_HEADER_WRITE_UNITS);
    // A RELEASE of three list coins at house 7: the base, three list coins, its header group, and the partner record's
    // read and rewrite where the op is charged them
    std::vector<unsigned char> vchRelease(8, 0);
    WriteLE32(vchRelease.data(), nHouseID);
    const CTransaction txRelease = WithInputs(CMutableTransaction(BcOp(TRANSACTION_HOUSE_VERSION, HOUSE_OP_RELEASE,
                                                                        vchRelease)));
    bool fSnapshot = false;
    const std::vector<uint32_t> vNamed = HousesNamedByTx(txRelease);
    const bool fRead = std::count(vNamed.begin(), vNamed.end(), nHouseID) || PartnersReadByTx(txRelease) == nHouseID;
    const bool fWrite = PartnersRewrittenByTx(txRelease, fSnapshot) == nHouseID && !fSnapshot;
    BOOST_CHECK_EQUAL(EscrowCoinSpendUnits(txRelease, 1000,
        [&](uint32_t nID, CHouse& h) { if (nID != nHouseID) return false; h = house; return true; }),
        3 * ESCROW_LIST_COIN_UNITS);
    BOOST_CHECK_EQUAL(Units(txRelease, true), BcBase(txRelease) + 3 * ESCROW_LIST_COIN_UNITS + BcHeaders(txRelease) +
                                              (fRead ? HousePartnersReadUnits(&house) : 0) +
                                              (fWrite ? HousePartnersWriteUnits(&house) : 0));
    // A token TRANSFER spending three coins, two with frozen records: the base, and two erases with the getter
    CMutableTransaction mtxTransfer;
    mtxTransfer.nVersion = TRANSACTION_TOKEN_VERSION;
    mtxTransfer.nIssuedOp = ISSUED_OP_TRANSFER;
    const CTransaction txTransfer = WithInputs(mtxTransfer);
    BOOST_CHECK_EQUAL(Units(txTransfer, false), BcBase(txTransfer));
    BOOST_CHECK_EQUAL(Units(txTransfer, true), BcBase(txTransfer) + 2 * FROZEN_ERASE_UNITS);
}

BOOST_AUTO_TEST_CASE(block_cost_ledger_charge)
{
    BOOST_CHECK_EQUAL(SHORTFALL_LEDGER_ENTRIES_A_UNIT, 64U);
    BOOST_CHECK_EQUAL(SHORTFALL_LEDGER_READ_UNITS, 10U);
    BOOST_CHECK_EQUAL(SHORTFALL_LEDGER_WRITE_UNITS, 10U);
    BOOST_CHECK_EQUAL(SHORTFALL_LEDGER_STORE_UNITS, 37U);
    BOOST_CHECK_EQUAL(SHORTFALL_LEDGER_MAX_ENTRIES, 12961U);
    BOOST_CHECK_EQUAL(SHORTFALL_LEDGER_BLOCK_READ_UNITS, 203U);
    BOOST_CHECK_EQUAL(SHORTFALL_LEDGER_ENTRY_BYTES, 16U);
    for (const std::string& strNet : {CBaseChainParams::MAIN, CBaseChainParams::BETA, CBaseChainParams::REGTEST,
                                     CBaseChainParams::EASYNET}) {
        const std::unique_ptr<const CChainParams> pParams = CreateChainParams(strNet);
        for (const int nAt : {0, pParams->GetConsensus().nFamilyRuleHeight})
            BOOST_CHECK_EQUAL(pParams->GetConsensus().GramAt(std::max(nAt, 0)).nShortfallLapseSecs / 600 + 1,
                              SHORTFALL_LEDGER_MAX_ENTRIES);
    }
    const std::map<uint32_t, uint64_t> mapE = {{7, 100}, {8, 64}, {9, 0}, {10, 12961}, {11, 640}, {13, 1}, {14, 63}};
    std::map<uint32_t, int> mapReads;
    auto fnEntries = [&](uint32_t n) {
        mapReads[n]++;
        const auto it = mapE.find(n);
        return it == mapE.end() ? (uint64_t)0 : it->second;
    };
    auto fnNoHouse = [](uint32_t, CHouse&) { return false; };   // no walk units: the ledger part alone (and MERGE's 1)
    const std::vector<unsigned char> vchTail(40, 0);
    auto Op = [&](int nVersion, uint8_t nOp, uint32_t nHouse) {
        std::vector<unsigned char> v = BcIds({nHouse});
        v.insert(v.end(), vchTail.begin(), vchTail.end());
        return BcOp(nVersion, nOp, v);
    };
    const int nHeight = chainActive.Height() + 1;
    // Each op's row (its base and per-KiB walk units, one payload size for all) beside the ledger part
    const uint64_t nMerge = BcBase(Op(TRANSACTION_HOUSE_VERSION, HOUSE_OP_ESCROW_MERGE, 7));
    const uint64_t nPay = BcBase(Op(TRANSACTION_NOTE_VERSION, NOTE_OP_SWAP_PAY, 8));
    const uint64_t nClaim = BcBase(Op(TRANSACTION_NOTE_VERSION, NOTE_OP_SWAP_CLAIM, 8));
    const uint64_t nDemand = BcBase(Op(TRANSACTION_NOTE_VERSION, NOTE_OP_DEMAND, 10));
    const uint64_t nRows = 3 * nMerge + 5 * nPay + 2 * nClaim + nDemand;
    // The ledger part: a read SHORTFALL_LEDGER_READ_UNITS (R) a unit of the block-start entries, a rewrite
    // SHORTFALL_LEDGER_WRITE_UNITS (Wr) a unit of one more, each with the block read (203) where a ledger is stored,
    // and the block's store of the ledger, SHORTFALL_LEDGER_STORE_UNITS (S) a unit of one more, with a house's first
    // rewrite
    const uint64_t R = SHORTFALL_LEDGER_READ_UNITS, Wr = SHORTFALL_LEDGER_WRITE_UNITS, S = SHORTFALL_LEDGER_STORE_UNITS;
    // and the house header group's write (H), with each house's first op that may write it (all here but DEMAND)
    const uint64_t H = HOUSE_HEADER_WRITE_UNITS;
    BlockWalkMeter meter(nHeight, fnNoHouse, fnEntries, NoBills, true);
    BOOST_CHECK_EQUAL(meter.Add(Op(TRANSACTION_HOUSE_VERSION, HOUSE_OP_ESCROW_MERGE, 7)),
                      nMerge + 1U + 203 + R * 2 + H);
    BOOST_CHECK_EQUAL(meter.Add(Op(TRANSACTION_HOUSE_VERSION, HOUSE_OP_ESCROW_MERGE, 7)), nMerge + 1U);
    BOOST_CHECK_EQUAL(meter.Add(Op(TRANSACTION_NOTE_VERSION, NOTE_OP_SWAP_PAY, 8)),
                      nPay + 203U + R * 1 + 203 + Wr * 2 + S * 2 + H);   // 65 written
    // House 8's store charged already; a DEMAND reads, no store
    BOOST_CHECK_EQUAL(meter.Add(Op(TRANSACTION_NOTE_VERSION, NOTE_OP_SWAP_CLAIM, 8)), nClaim + 203U + Wr * 2);
    BOOST_CHECK_EQUAL(meter.Add(Op(TRANSACTION_NOTE_VERSION, NOTE_OP_DEMAND, 10)), nDemand + 203U + R * 203);
    BOOST_CHECK_EQUAL(meter.Add(Op(TRANSACTION_NOTE_VERSION, NOTE_OP_SWAP_PAY, 10)),
                      nPay + 203U + Wr * 203 + S * 203 + H);   // ceil(12,962 / 64)
    BOOST_CHECK_EQUAL(meter.Add(Op(TRANSACTION_HOUSE_VERSION, HOUSE_OP_ESCROW_MERGE, 9)), nMerge + 1U + H);   // none
    // No ledger stored: the add's write and store alone, its one entry (no block read)
    BOOST_CHECK_EQUAL(meter.Add(Op(TRANSACTION_NOTE_VERSION, NOTE_OP_SWAP_PAY, 15)), nPay + Wr + S + H);
    // Small ledgers: one entry, and 63 (the add's 64th entry still in the first unit)
    BOOST_CHECK_EQUAL(meter.Add(Op(TRANSACTION_NOTE_VERSION, NOTE_OP_SWAP_PAY, 13)),
                      nPay + 203U + R + 203 + Wr + S + H);
    BOOST_CHECK_EQUAL(meter.Add(Op(TRANSACTION_NOTE_VERSION, NOTE_OP_SWAP_PAY, 13)), nPay + 203U + Wr);
    BOOST_CHECK_EQUAL(meter.Add(Op(TRANSACTION_NOTE_VERSION, NOTE_OP_SWAP_CLAIM, 14)),
                      nClaim + 203U + R + 203 + Wr + S + H);
    const uint64_t nLedgers = (1 + 203 + R * 2) + 1 + (203 + R + 203 + Wr * 2 + S * 2) + (203 + Wr * 2) +
                              (203 + R * 203) + (203 + Wr * 203 + S * 203) + 1 + (Wr + S) + (203 + R + 203 + Wr + S) +
                              (203 + Wr) + (203 + R + 203 + Wr + S);
    BOOST_CHECK_EQUAL(meter.Total(), nRows + nLedgers + 7 * H);
    BOOST_CHECK(meter.LedgersStored() == (std::set<uint32_t>{8, 10, 13, 14, 15}));
    // A package of two merges at house 11: its ledger charged once, nothing charged until they are added
    BlockWalkMeter::Pending pending;
    BOOST_CHECK_EQUAL(meter.Units(Op(TRANSACTION_HOUSE_VERSION, HOUSE_OP_ESCROW_MERGE, 11), pending),
                      nMerge + 1U + 203 + R * 10 + H);
    BOOST_CHECK_EQUAL(meter.Units(Op(TRANSACTION_HOUSE_VERSION, HOUSE_OP_ESCROW_MERGE, 11), pending), nMerge + 1U);
    BOOST_CHECK_EQUAL(meter.Total(), nRows + nLedgers + 7 * H);
    BOOST_CHECK(!meter.Named().count(11));
    BOOST_CHECK(meter.Named() == (std::set<uint32_t>{7, 8, 9, 10, 13, 14, 15}));
    for (const auto& r : mapReads)
        BOOST_CHECK_MESSAGE(r.second == 1, strprintf("house %u's entries read %d times", r.first, r.second));
    // A settle NET: each house it names, once
    const CTransaction txNet = BcNet({11, 7, 12});   // 7 named already, 12 none stored; three houses' settle units
    BOOST_CHECK_EQUAL(meter.Add(txNet), 203U + R * 10 + BcBase(txNet) + 3 * SETTLE_HOUSE_UNITS + 2 * H);
    // Units off: none, no read, the houses named
    mapReads.clear();
    BlockWalkMeter names(nHeight, fnNoHouse, fnEntries, NoBills, false);
    BOOST_CHECK_EQUAL(names.Add(Op(TRANSACTION_NOTE_VERSION, NOTE_OP_SWAP_PAY, 10)), 0U);
    BOOST_CHECK_EQUAL(names.Total(), 0U);
    BOOST_CHECK(names.Named() == std::set<uint32_t>{10});
    BOOST_CHECK(mapReads.empty());
}

// The shortfall ledger's store (SHORTFALL_LEDGER_STORE_UNITS a 64 entries of the block-start E plus one), once a house
// a block, with the house's first SWAP_PAY or SWAP_CLAIM, beside each one's rewrite: five pays and a CLAIM at one house
// pay it once, one pay at each of five houses five times, a DEMAND (a read, no rewrite) none. Every order of the
// block's transactions charges the same, and no transaction pays more after others than as the first at its house
// (alone in a block). A package's store charges nothing until its transactions are added, and a package the template
// leaves out (its pending dropped) leaves the block's stores as they were. Units off: every such house, no entries
// read.
BOOST_AUTO_TEST_CASE(block_cost_ledger_store_once_a_house)
{
    const uint64_t S = SHORTFALL_LEDGER_STORE_UNITS;
    const uint64_t H = HOUSE_HEADER_WRITE_UNITS;   // the house's header group, with the same first op
    const std::map<uint32_t, uint64_t> mapE = {{21, 12960}, {22, 639}, {24, 12960}, {25, 12960}, {26, 64}, {27, 1}};
    std::map<uint32_t, int> mapReads;
    auto fnEntries = [&](uint32_t n) {
        mapReads[n]++;
        const auto it = mapE.find(n);
        return it == mapE.end() ? (uint64_t)0 : it->second;
    };
    auto fnNoHouse = [](uint32_t, CHouse&) { return false; };   // no partner record: the ledger part and the rows
    const int nHeight = 1000;
    auto Op = [](uint8_t nOp, uint32_t nHouse, uint8_t nTag) {
        std::vector<unsigned char> v = BcIds({nHouse});
        v.insert(v.end(), 40, nTag);
        return BcOp(TRANSACTION_NOTE_VERSION, nOp, v);
    };
    BOOST_CHECK_EQUAL(BcStore(12960), 203 * S);
    BOOST_CHECK_EQUAL(BcStore(639), 10 * S);
    BOOST_CHECK_EQUAL(BcStore(63), S);
    BOOST_CHECK_EQUAL(BcStore(64), 2 * S);
    BOOST_CHECK_EQUAL(BcStore(0), S);   // no ledger stored: the one entry the rewrite adds
    // Five pays and a CLAIM at house 21: its read and store once, each one's rewrite
    std::vector<CTransaction> vAll;
    for (uint8_t i = 0; i < 5; i++)
        vAll.push_back(Op(NOTE_OP_SWAP_PAY, 21, i));
    vAll.push_back(Op(NOTE_OP_SWAP_CLAIM, 21, 0));
    uint64_t nWantTotal = BcRead(12960) + BcStore(12960) + H;
    for (const CTransaction& tx : vAll)
        nWantTotal += BcBase(tx) + BcWrite(12960);
    {
        mapReads.clear();
        BlockWalkMeter meter(nHeight, fnNoHouse, fnEntries, NoBills, true);
        BOOST_CHECK_EQUAL(meter.Add(vAll[0]), BcBase(vAll[0]) + BcRead(12960) + BcStore(12960) + H + BcWrite(12960));
        for (size_t i = 1; i < vAll.size(); i++)
            BOOST_CHECK_EQUAL(meter.Add(vAll[i]), BcBase(vAll[i]) + BcWrite(12960));
        BOOST_CHECK_EQUAL(meter.Total(), nWantTotal);
        BOOST_CHECK(meter.LedgersStored() == std::set<uint32_t>{21});
        BOOST_CHECK_EQUAL(mapReads[21], 1);
    }
    // One pay at each of houses 22, 24, 25, 26 and 27: each its read, store and rewrite; one at house 23, no ledger
    // stored: its store and rewrite of the one entry; a DEMAND at house 25 after its pay: nothing more
    for (const uint32_t n : {22, 24, 25, 26, 27, 23}) {
        const uint64_t e = mapE.count(n) ? mapE.at(n) : 0;
        vAll.push_back(Op(NOTE_OP_SWAP_PAY, n, 0));
        nWantTotal += BcBase(vAll.back()) + BcRead(e) + BcStore(e) + H + BcWrite(e);
    }
    const CTransaction txDemand = Op(NOTE_OP_DEMAND, 25, 0);
    const std::set<uint32_t> setWant = {21, 22, 23, 24, 25, 26, 27};
    {
        mapReads.clear();
        BlockWalkMeter meter(nHeight, fnNoHouse, fnEntries, NoBills, true);
        for (size_t i = 0; i < 6; i++)
            meter.Add(vAll[i]);
        for (size_t i = 6; i < vAll.size(); i++) {
            const uint32_t n = ReadLE32(vAll[i].vchNotePayload.data());
            const uint64_t e = mapE.count(n) ? mapE.at(n) : 0;
            BOOST_CHECK_EQUAL(meter.Add(vAll[i]), BcBase(vAll[i]) + BcRead(e) + BcStore(e) + H + BcWrite(e));
        }
        BOOST_CHECK_EQUAL(meter.Add(txDemand), BcBase(txDemand));   // house 25 read already; no store
        BOOST_CHECK_EQUAL(meter.Total(), nWantTotal + BcBase(txDemand));
        BOOST_CHECK(meter.LedgersStored() == setWant);
        for (const auto& r : mapReads)
            BOOST_CHECK_MESSAGE(r.second == 1, strprintf("house %u's entries read %d times", r.first, r.second));
    }
    vAll.push_back(txDemand);
    nWantTotal += BcBase(txDemand);
    // Every order the same: the reverse, and shuffles. Each transaction pays at most what it pays as the first at its
    // house, alone in a block.
    std::vector<size_t> vOrder(vAll.size());
    for (size_t i = 0; i < vOrder.size(); i++)
        vOrder[i] = i;
    FastRandomContext rng(uint256S("5704e0"));
    for (int nRun = 0; nRun < 40; nRun++) {
        if (nRun == 0)
            std::reverse(vOrder.begin(), vOrder.end());
        else
            for (size_t i = vOrder.size() - 1; i > 0; i--)
                std::swap(vOrder[i], vOrder[rng.randrange(i + 1)]);
        BlockWalkMeter meter(nHeight, fnNoHouse, fnEntries, NoBills, true);
        for (const size_t i : vOrder) {
            const uint64_t n = meter.Add(vAll[i]);
            BlockWalkMeter alone(nHeight, fnNoHouse, fnEntries, NoBills, true);
            const uint64_t nAlone = alone.Add(vAll[i]);
            BOOST_CHECK_MESSAGE(n <= nAlone, strprintf("tx %u: %u units in the block, %u alone", i, n, nAlone));
        }
        BOOST_CHECK_EQUAL(meter.Total(), nWantTotal);
        BOOST_CHECK(meter.LedgersStored() == setWant);
    }
    // A package: its store pending until added. Left out (the template drops its pending when it doesn't fit), the
    // block's charge and stores are as they were, and the house's next pay pays the store.
    {
        BlockWalkMeter meter(nHeight, fnNoHouse, fnEntries, NoBills, true);
        meter.Add(Op(NOTE_OP_SWAP_PAY, 21, 9));
        const uint64_t nBefore = meter.Total();
        {
            BlockWalkMeter::Pending pending;
            const CTransaction a = Op(NOTE_OP_SWAP_PAY, 24, 9), b = Op(NOTE_OP_SWAP_CLAIM, 24, 9);
            const CTransaction c = Op(NOTE_OP_SWAP_PAY, 21, 10);
            BOOST_CHECK_EQUAL(meter.Units(a, pending), BcBase(a) + BcRead(12960) + BcStore(12960) + H + BcWrite(12960));
            BOOST_CHECK_EQUAL(meter.Units(b, pending), BcBase(b) + BcWrite(12960));
            BOOST_CHECK_EQUAL(meter.Units(c, pending), BcBase(c) + BcWrite(12960));   // the block stores 21 already
            BOOST_CHECK(pending.setLedgers == std::set<uint32_t>{24});
        }
        BOOST_CHECK_EQUAL(meter.Total(), nBefore);
        BOOST_CHECK(meter.LedgersStored() == std::set<uint32_t>{21});
        const CTransaction a = Op(NOTE_OP_SWAP_PAY, 24, 11);
        BOOST_CHECK_EQUAL(meter.Add(a), BcBase(a) + BcRead(12960) + BcStore(12960) + H + BcWrite(12960));
        BOOST_CHECK(meter.LedgersStored() == (std::set<uint32_t>{21, 24}));
    }
    // Units off: none, every house a SWAP_PAY or SWAP_CLAIM leads with, no entries read
    mapReads.clear();
    {
        BlockWalkMeter names(nHeight, fnNoHouse, fnEntries, NoBills, false);
        for (const CTransaction& tx : vAll)
            BOOST_CHECK_EQUAL(names.Add(tx), 0U);
        BOOST_CHECK(names.LedgersStored() == setWant);
    }
    BOOST_CHECK(mapReads.empty());
}

// The ledger store and the header group's write at connect, from the family switch, at houses whose ledgers hold
// 12,960 entries (a read of 2,233 units, the store 7,511, the header group 47 and each rewrite 2,233, beside the
// partner record's read, 10, and SWAP_PAY's base): the most short SWAP_PAYs at one house the walk budget holds (its
// read, store and header group once) taken, one more refused (bad-blk-walk-units, 100); one pay at each of as many
// houses as it holds (each a read, a store, a header group and a rewrite) taken, one more house refused. The
// one-house block connects, is disconnected (the ledger back to 12,960 entries, the side DB's bytes as before) and
// connects again to the same bytes: charged the same, at the budget's edge.
BOOST_AUTO_TEST_CASE(block_cost_ledger_store_at_connect)
{
    struct HeightScope {
        const int n = Params().GetConsensus().nFamilyRuleHeight;
        ~HeightScope() { UpdateFamilyRuleHeight(n); }
    } restore;
    const size_t EB = 12960;
    const OpRule& rPay = GetOpRule(TRANSACTION_NOTE_VERSION, NOTE_OP_SWAP_PAY);
    BOOST_REQUIRE_EQUAL(rPay.nKiBWalkUnits, 0U);
    const uint64_t nRead = BcRead(EB) + HOUSE_PARTNERS_READ_UNITS, nStore = BcStore(EB) + HOUSE_HEADER_WRITE_UNITS,
                   nWrite = BcWrite(EB) + rPay.nBaseWalkUnits;
    BOOST_REQUIRE_EQUAL(BcRead(EB) + nStore + BcWrite(EB), 2233U + 7511 + 47 + 2233);
    const size_t nAtOne = (MAX_BLOCK_WALK_UNITS - nRead - nStore) / nWrite,
                 nHouses = MAX_BLOCK_WALK_UNITS / (nRead + nStore + nWrite);
    BOOST_REQUIRE(nAtOne > 2 * nHouses && nHouses > 2);
    const uint32_t nOne = 3900;
    std::vector<CTransactionRef> vOne, vMany;
    {
        LOCK(cs_main);
        CUnitsView v(punitsdb.get());
        CChainClock clock;
        BOOST_REQUIRE(GetChainClock(v, clock));
        const int64_t nClockTip = ClockAtHeight(chainActive.Height()).Value();
        CShortfallLedger led;   // one entry a clock value, at the 12,960 up to the tip's: all inside the next block's
        for (size_t i = 0; i < EB; i++)
            led.vEntry.emplace_back(nClockTip - (int64_t)EB + 1 + (int64_t)i, 2000);
        for (size_t k = 0; k <= nHouses + 1; k++) {
            const uint32_t nID = nOne + (uint32_t)k;
            COutPoint outPledge;
            std::vector<COutPoint> vChange;
            SeedHouse(nID, 0, false, 0, 0, 0, outPledge, vChange);
            v.Put(ShortfallLedgerKey(nID), led);
            const size_t nPays = k == 0 ? nAtOne + 1 : 1;
            for (size_t i = 0; i < nPays; i++) {
                const uint256 lock = ArithToUint256(arith_uint256(0x5be00000ULL + (uint64_t)nID * 4096 + i));
                (k == 0 ? vOne : vMany).push_back(ShortSwapPay(v, clock, nID, lock));
            }
            v.Put(SwapPendingKey(nID), (uint64_t)(nPays * 12000));
        }
        WriteUnitsSeed(v);
        UpdateFamilyRuleHeight(chainActive.Height() + 1);
    }
    auto fnUnits = [&](const CBlock& block) {
        LOCK(cs_main);
        const std::function<bool(uint32_t, CHouse&)> fnAtStart = [](uint32_t n, CHouse& h) {
            return phousetree->GetHouse(n, h);
        };
        CUnitsView v(punitsdb.get());
        BlockWalkMeter meter(chainActive.Height() + 1, fnAtStart,
                             [&](uint32_t n) { return ShortfallLedgerEntries(v, n); }, NoBills, true);
        for (size_t i = 1; i < block.vtx.size(); i++)
            meter.Add(*block.vtx[i]);
        return meter.Total();
    };
    auto fnVerdict = [&](const std::vector<CTransactionRef>& vtx, int* pnScore) {
        const CBlock block = NextBlock(vtx);
        LOCK(cs_main);
        CValidationState state;
        if (TestBlockValidity(state, Params(), block, chainActive.Tip(), true, false))
            return std::string();
        state.IsInvalid(*pnScore);
        return state.GetRejectReason();
    };
    const std::vector<CTransactionRef> vOneFit(vOne.begin(), vOne.end() - 1), vManyFit(vMany.begin(), vMany.end() - 1);
    const CBlock blockOne = NextBlock(vOneFit);
    BOOST_CHECK_EQUAL(fnUnits(blockOne), nRead + nStore + nAtOne * nWrite);
    BOOST_CHECK_EQUAL(fnUnits(NextBlock(vManyFit)), nHouses * (nRead + nStore + nWrite));
    int nScore = 0;
    BOOST_CHECK_EQUAL(fnVerdict(vOne, &nScore), "bad-blk-walk-units");
    BOOST_CHECK_EQUAL(nScore, 100);
    BOOST_CHECK_EQUAL(fnVerdict(vOneFit, &nScore), "");
    nScore = 0;
    BOOST_CHECK_EQUAL(fnVerdict(vMany, &nScore), "bad-blk-walk-units");
    BOOST_CHECK_EQUAL(nScore, 100);
    BOOST_CHECK_EQUAL(fnVerdict(vManyFit, &nScore), "");
    BOOST_TEST_MESSAGE("block cost: the ledger store at connect: " << nAtOne << " pays at one house ("
                       << fnUnits(blockOne) << " units), one at each of " << nHouses << " houses");

    // Connected, disconnected, connected again
    const std::map<std::string, std::string> mapBefore = SideDBBytes();
    BOOST_REQUIRE(sidechain_test::ProcessBlockWithoutMainchain(std::make_shared<const CBlock>(blockOne)));
    CBlockIndex* pindex = nullptr;
    {
        LOCK(cs_main);
        BOOST_REQUIRE_MESSAGE(chainActive.Tip()->GetBlockHash() == blockOne.GetHash(),
                              "the one-house block didn't connect");
        pindex = chainActive.Tip();
        CUnitsView v(punitsdb.get());
        const uint64_t nAfter = ShortfallLedgerEntries(v, nOne);
        BOOST_CHECK(nAfter > 0 && nAfter <= SHORTFALL_LEDGER_MAX_ENTRIES);
    }
    const std::map<std::string, std::string> mapAfter = SideDBBytes();
    BOOST_CHECK(mapAfter != mapBefore);
    {
        LOCK(cs_main);
        CValidationState state;
        BOOST_REQUIRE_MESSAGE(InvalidateBlock(state, Params(), pindex), FormatStateMessage(state));
        BOOST_REQUIRE(chainActive.Tip() == pindex->pprev);
        ResetBlockFailureFlags(pindex);
        CUnitsView v(punitsdb.get());
        BOOST_CHECK_EQUAL(ShortfallLedgerEntries(v, nOne), EB);
    }
    mempool.clear();
    BOOST_CHECK(SideDBBytes() == mapBefore);
    BOOST_CHECK_EQUAL(fnUnits(blockOne), nRead + nStore + nAtOne * nWrite);
    BOOST_REQUIRE(sidechain_test::ProcessBlockWithoutMainchain(std::make_shared<const CBlock>(blockOne)));
    {
        LOCK(cs_main);
        BOOST_REQUIRE_MESSAGE(chainActive.Tip()->GetBlockHash() == blockOne.GetHash(),
                              "the one-house block didn't connect again");
    }
    BOOST_CHECK(SideDBBytes() == mapAfter);
}

// An issued token's record write (ISSUED_TOKEN_WRITE_UNITS), once a token a block, with the first transaction whose
// commit may rewrite the record (TokensRewrittenByTx): MINT, BURN, BURN_V2, FREEZE, UNFREEZE and the key rotations their
// token, POOL_ADD and POOL_REMOVE their pool's LP share; a creation, a TRANSFER and a SWAP none. Every order of the
// block's transactions charges the same, and no transaction pays more in the block than alone. Units off: every such
// token, no units. And a REGISTER's new partner record (NewHousePartnersUnits): its bytes as the walk units count them,
// one pledge coin and one tranche a founding partner, at 35 a unit, rounded up.
BOOST_AUTO_TEST_CASE(block_cost_token_write_once_a_token)
{
    const uint64_t T = ISSUED_TOKEN_WRITE_UNITS;
    BOOST_CHECK_EQUAL(T, 19U);
    BOOST_CHECK_EQUAL(WALK_WRITE_BYTES_A_UNIT, 35U);
    auto fnNoHouse = [](uint32_t, CHouse&) { return false; };
    auto fnNoLedger = [](uint32_t) { return (uint64_t)0; };
    const int nHeight = chainActive.Height() + 1;
    auto fnAlone = [&](const CTransaction& tx) {
        BlockWalkMeter alone(nHeight, fnNoHouse, fnNoLedger, NoBills, true);
        return alone.Add(tx);
    };
    auto Tok = [](uint8_t nOp, const uint256& id) {
        std::vector<unsigned char> v(id.begin(), id.end());
        v.resize(v.size() + 40, 0);
        return BcOp(TRANSACTION_TOKEN_VERSION, nOp, v);
    };
    const uint256 a = uint256S("a1"), b = uint256S("b2");
    const CTransaction txBurnA = Tok(ISSUED_OP_BURN, a);
    const CTransaction txBurnV2A = Tok(ISSUED_OP_BURN_V2, a);
    const CTransaction txMintA = Tok(ISSUED_OP_MINT, a);
    const CTransaction txFreezeA = Tok(ISSUED_OP_FREEZE, a);
    const CTransaction txRotateA = Tok(ISSUED_OP_ROTATE_ISSUER, a);
    const CTransaction txBurnB = Tok(ISSUED_OP_BURN, b);
    const CTransaction txAddB = Tok(ISSUED_OP_POOL_ADD, b);
    const CTransaction txRemoveB = Tok(ISSUED_OP_POOL_REMOVE, b);
    const CTransaction txSwapB = Tok(ISSUED_OP_POOL_SWAP, b);
    const CTransaction txCreate = Tok(ISSUED_OP_CREATE_V2, a);
    const CTransaction txPoolCreate = Tok(ISSUED_OP_POOL_CREATE, a);
    const CTransaction txTransfer = Tok(ISSUED_OP_TRANSFER, a);
    // Each op's tokens
    BOOST_CHECK(TokensRewrittenByTx(txBurnA) == std::vector<uint256>{a});
    BOOST_CHECK(TokensRewrittenByTx(txBurnV2A) == std::vector<uint256>{a});
    BOOST_CHECK(TokensRewrittenByTx(txMintA) == std::vector<uint256>{a});
    BOOST_CHECK(TokensRewrittenByTx(txFreezeA) == std::vector<uint256>{a});
    BOOST_CHECK(TokensRewrittenByTx(Tok(ISSUED_OP_UNFREEZE, a)) == std::vector<uint256>{a});
    BOOST_CHECK(TokensRewrittenByTx(txRotateA) == std::vector<uint256>{a});
    BOOST_CHECK(TokensRewrittenByTx(Tok(ISSUED_OP_ROTATE_FREEZE, a)) == std::vector<uint256>{a});
    BOOST_CHECK(TokensRewrittenByTx(txAddB) == std::vector<uint256>{LpTokenID(b)});
    BOOST_CHECK(TokensRewrittenByTx(txRemoveB) == std::vector<uint256>{LpTokenID(b)});
    BOOST_CHECK(TokensRewrittenByTx(txSwapB).empty());
    BOOST_CHECK(TokensRewrittenByTx(txCreate).empty());
    BOOST_CHECK(TokensRewrittenByTx(Tok(ISSUED_OP_CREATE, a)).empty());
    BOOST_CHECK(TokensRewrittenByTx(txPoolCreate).empty());
    BOOST_CHECK(TokensRewrittenByTx(txTransfer).empty());
    BOOST_CHECK(TokensRewrittenByTx(BcOp(TRANSACTION_TOKEN_VERSION, ISSUED_OP_BURN, std::vector<unsigned char>(31, 1))).empty());
    // Alone, each pays the record's write for its token
    for (const CTransaction* p : {&txBurnA, &txBurnV2A, &txMintA, &txAddB, &txRemoveB}) {
        BlockWalkMeter off(nHeight, fnNoHouse, fnNoLedger, NoBills, true);
        off.Add(*p);   // the token charged
        BOOST_CHECK_EQUAL(off.Add(*p) + T, fnAlone(*p));   // the same op again: the record's write is paid
    }
    // The block, and the token records each pays in it
    const std::vector<std::pair<CTransaction, uint64_t>> vBlock = {
        {txBurnA, 1}, {txBurnV2A, 0}, {txMintA, 0}, {txFreezeA, 0}, {txRotateA, 0}, {txBurnB, 1}, {txAddB, 1},
        {txRemoveB, 0}, {txSwapB, 0}, {txCreate, 0}, {txPoolCreate, 0}, {txTransfer, 0}, {txBurnA, 0}};
    std::vector<CTransaction> vAll;
    uint64_t nWantTotal = 0;
    {
        BlockWalkMeter meter(nHeight, fnNoHouse, fnNoLedger, NoBills, true);
        for (const auto& p : vBlock) {
            const uint64_t nAlone = fnAlone(p.first), nTokens = TokensRewrittenByTx(p.first).size();
            const uint64_t nWant = nAlone - T * (nTokens - p.second);
            BOOST_CHECK_EQUAL(meter.Add(p.first), nWant);
            nWantTotal += nWant;
            vAll.push_back(p.first);
        }
        BOOST_CHECK_EQUAL(meter.Total(), nWantTotal);
        BOOST_CHECK(meter.TokensCharged() == (std::set<uint256>{a, b, LpTokenID(b)}));
    }
    // Every order the same; each transaction pays at most what it pays alone
    std::vector<size_t> vOrder(vAll.size());
    for (size_t i = 0; i < vOrder.size(); i++)
        vOrder[i] = i;
    FastRandomContext rng(uint256S("70e1"));
    for (int nRun = 0; nRun < 40; nRun++) {
        if (nRun == 0)
            std::reverse(vOrder.begin(), vOrder.end());
        else
            for (size_t i = vOrder.size() - 1; i > 0; i--)
                std::swap(vOrder[i], vOrder[rng.randrange(i + 1)]);
        BlockWalkMeter meter(nHeight, fnNoHouse, fnNoLedger, NoBills, true);
        for (const size_t i : vOrder)
            BOOST_CHECK(meter.Add(vAll[i]) <= fnAlone(vAll[i]));
        BOOST_CHECK_EQUAL(meter.Total(), nWantTotal);
    }
    // Units off: the same tokens named, no units
    {
        BlockWalkMeter meter(nHeight, fnNoHouse, fnNoLedger, NoBills, false);
        for (const CTransaction& tx : vAll)
            BOOST_CHECK_EQUAL(meter.Add(tx), 0U);
        BOOST_CHECK(meter.TokensCharged() == (std::set<uint256>{a, b, LpTokenID(b)}));
    }

    // A REGISTER's new partner record, REGISTER and REGISTER_MO, 1 and 64 founding partners
    for (const size_t nPartners : {(size_t)1, (size_t)64}) {
        HouseRegister reg;
        for (size_t i = 0; i < nPartners; i++) {
            reg.vPartnerPubKey.push_back(std::vector<unsigned char>(33, 2));
            reg.vPledgeAmount.push_back(COIN);
            reg.vPartnerSig.push_back(std::vector<unsigned char>(72, 3));
        }
        CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
        ss << reg;
        const CTransaction txReg = BcOp(TRANSACTION_HOUSE_VERSION, HOUSE_OP_REGISTER, std::vector<unsigned char>(ss.begin(), ss.end()));
        HouseRegisterMO mo;
        mo.reg = reg;
        mo.nFlags = 1;
        CDataStream ssMo(SER_NETWORK, PROTOCOL_VERSION);
        ssMo << mo;
        const CTransaction txRegMo = BcOp(TRANSACTION_HOUSE_VERSION, HOUSE_OP_REGISTER_MO, std::vector<unsigned char>(ssMo.begin(), ssMo.end()));
        const uint64_t nBytes = HOUSE_PARTNERS_HEAD_BYTES + nPartners * (HOUSE_PARTNERS_PARTNER_BYTES +
                                HOUSE_PARTNERS_PLEDGE_BYTES + HOUSE_PARTNERS_TRANCHE_BYTES);
        BOOST_CHECK_EQUAL(nBytes, 28U + 161U * nPartners);
        const uint64_t nWant = (nBytes + 34) / 35;
        BOOST_CHECK_EQUAL(NewHousePartnersUnits(txReg), nWant);
        BOOST_CHECK_EQUAL(NewHousePartnersUnits(txRegMo), nWant);
        BOOST_CHECK_EQUAL(fnAlone(txReg), BcBase(txReg) + HOUSE_HEADER_WRITE_UNITS + nWant);
        BOOST_CHECK_EQUAL(fnAlone(txRegMo), BcBase(txRegMo) + HOUSE_HEADER_WRITE_UNITS + nWant);
    }
    BOOST_CHECK_EQUAL(NewHousePartnersUnits(txBurnA), 0U);
    BOOST_CHECK_EQUAL(NewHousePartnersUnits(BcOp(TRANSACTION_HOUSE_VERSION, HOUSE_OP_REGISTER, {1, 2, 3})), 0U);
    BOOST_CHECK_EQUAL(NewHousePartnersUnits(BcOp(TRANSACTION_HOUSE_VERSION, HOUSE_OP_TOPUP, BcIds({5}))), 0U);
}

// The house header group's write (HOUSE_HEADER_WRITE_UNITS), once a house a block, with the first transaction whose
// commit may write the group (HeaderWritesByTx): a house-slot op's houses, and the leading house of ESCROW_MERGE,
// TOKEN_CLAIM and both CLAIM_REGISTER rows (no slot). Three token claims and two registrations at one house pay it
// once, a NET over three houses pays for those not charged yet, each REGISTER pays for its new house, and a status
// reader (DEMAND) and RATE pay none. Every order of the block's transactions charges the same, and no transaction pays
// more in the block than alone. A package's charge is pending until its transactions are added, and a package the
// template leaves out (its pending dropped) leaves the block's charges as they were. Units off: every such house.
BOOST_AUTO_TEST_CASE(block_cost_header_write_once_a_house)
{
    const uint64_t H = HOUSE_HEADER_WRITE_UNITS;
    BOOST_CHECK_EQUAL(H, 47U);
    auto fnNoHouse = [](uint32_t, CHouse&) { return false; };
    auto fnNoLedger = [](uint32_t) { return (uint64_t)0; };
    const std::vector<unsigned char> vchTail(40, 0);
    auto Op = [&](int nVersion, uint8_t nOp, uint32_t nHouse) {
        std::vector<unsigned char> v = BcIds({nHouse});
        v.insert(v.end(), vchTail.begin(), vchTail.end());
        return BcOp(nVersion, nOp, v);
    };
    const int nHeight = chainActive.Height() + 1;
    auto fnAlone = [&](const CTransaction& tx) {
        BlockWalkMeter alone(nHeight, fnNoHouse, fnNoLedger, NoBills, true);
        return alone.Add(tx);
    };
    const CTransaction txToken = Op(TRANSACTION_NOTE_VERSION, NOTE_OP_TOKEN_CLAIM, 31);
    const CTransaction txNoteReg = Op(TRANSACTION_NOTE_VERSION, NOTE_OP_CLAIM_REGISTER, 31);
    const CTransaction txDepReg = Op(TRANSACTION_DEPOSIT_VERSION, DEPOSIT_OP_CLAIM_REGISTER, 31);
    const CTransaction txDepReg32 = Op(TRANSACTION_DEPOSIT_VERSION, DEPOSIT_OP_CLAIM_REGISTER, 32);
    const CTransaction txMerge = Op(TRANSACTION_HOUSE_VERSION, HOUSE_OP_ESCROW_MERGE, 33);
    const CTransaction txLock = Op(TRANSACTION_NOTE_VERSION, NOTE_OP_LOCK, 33);
    const CTransaction txNet = BcNet({35, 31, 34});
    const CTransaction txReg = Op(TRANSACTION_HOUSE_VERSION, HOUSE_OP_REGISTER, 0);
    const CTransaction txDemand = Op(TRANSACTION_NOTE_VERSION, NOTE_OP_DEMAND, 36);
    const CTransaction txRate = Op(TRANSACTION_HOUSE_VERSION, HOUSE_OP_RATE, 37);
    // Each op's houses
    BOOST_CHECK(HeaderWritesByTx(txToken) == std::vector<uint32_t>{31});
    BOOST_CHECK(HeaderWritesByTx(txNoteReg) == std::vector<uint32_t>{31});
    BOOST_CHECK(HeaderWritesByTx(txDepReg32) == std::vector<uint32_t>{32});
    BOOST_CHECK(HeaderWritesByTx(txMerge) == std::vector<uint32_t>{33});
    BOOST_CHECK(HeaderWritesByTx(txLock) == std::vector<uint32_t>{33});
    BOOST_CHECK(HeaderWritesByTx(txNet) == (std::vector<uint32_t>{31, 34, 35}));
    BOOST_CHECK(HeaderWritesByTx(BcNet({34, 34})).size() <= 1);
    BOOST_CHECK(HeaderWritesByTx(txReg).empty());
    BOOST_CHECK(HeaderWritesByTx(txDemand).empty());
    BOOST_CHECK(HeaderWritesByTx(txRate).empty());
    // Alone, each pays the group's write for its houses: REGISTER its new house's, the reader and RATE none
    BOOST_CHECK_EQUAL(fnAlone(txReg), BcBase(txReg) + H);
    BOOST_CHECK_EQUAL(fnAlone(txDemand), BcBase(txDemand));
    BOOST_CHECK_EQUAL(fnAlone(txRate), BcBase(txRate));
    BOOST_CHECK_EQUAL(fnAlone(txNet), BcBase(txNet) + 3 * SETTLE_HOUSE_UNITS + 3 * H);
    // The block, and the header groups each pays in it
    const std::vector<std::pair<CTransaction, uint64_t>> vBlock = {
        {txToken, 1}, {txToken, 0}, {txToken, 0}, {txNoteReg, 0}, {txDepReg, 0}, {txDepReg32, 1}, {txMerge, 1},
        {txMerge, 0}, {txLock, 0}, {txNet, 2}, {txReg, 0}, {txReg, 0}, {txDemand, 0}, {txRate, 0}};
    std::vector<CTransaction> vAll;
    uint64_t nWantTotal = 0;
    {
        BlockWalkMeter meter(nHeight, fnNoHouse, fnNoLedger, NoBills, true);
        for (const auto& p : vBlock) {
            const uint64_t nAlone = fnAlone(p.first), nHouses = HeaderWritesByTx(p.first).size();
            const uint64_t nWant = nAlone - H * (nHouses - p.second);
            BOOST_CHECK_EQUAL(meter.Add(p.first), nWant);
            nWantTotal += nWant;
            vAll.push_back(p.first);
        }
        BOOST_CHECK_EQUAL(meter.Total(), nWantTotal);
        BOOST_CHECK(meter.HeadersCharged() == (std::set<uint32_t>{31, 32, 33, 34, 35}));
    }
    // Every order the same: the reverse, and shuffles. Each transaction pays at most what it pays alone.
    std::vector<size_t> vOrder(vAll.size());
    for (size_t i = 0; i < vOrder.size(); i++)
        vOrder[i] = i;
    FastRandomContext rng(uint256S("4ead0e"));
    for (int nRun = 0; nRun < 40; nRun++) {
        if (nRun == 0)
            std::reverse(vOrder.begin(), vOrder.end());
        else
            for (size_t i = vOrder.size() - 1; i > 0; i--)
                std::swap(vOrder[i], vOrder[rng.randrange(i + 1)]);
        BlockWalkMeter meter(nHeight, fnNoHouse, fnNoLedger, NoBills, true);
        for (const size_t i : vOrder) {
            const uint64_t n = meter.Add(vAll[i]), nAlone = fnAlone(vAll[i]);
            BOOST_CHECK_MESSAGE(n <= nAlone, strprintf("tx %u: %u units in the block, %u alone", i, n, nAlone));
        }
        BOOST_CHECK_EQUAL(meter.Total(), nWantTotal);
        BOOST_CHECK(meter.HeadersCharged() == (std::set<uint32_t>{31, 32, 33, 34, 35}));
    }
    // A package: its charge pending until added. Left out, the block's charge and houses are as they were, and the
    // house's next op pays the write.
    {
        BlockWalkMeter meter(nHeight, fnNoHouse, fnNoLedger, NoBills, true);
        meter.Add(txToken);
        const uint64_t nBefore = meter.Total();
        const CTransaction a = Op(TRANSACTION_NOTE_VERSION, NOTE_OP_TOKEN_CLAIM, 40);
        const CTransaction b = Op(TRANSACTION_HOUSE_VERSION, HOUSE_OP_ESCROW_MERGE, 40);
        {
            BlockWalkMeter::Pending pending;
            BOOST_CHECK_EQUAL(meter.Units(a, pending), fnAlone(a));
            BOOST_CHECK_EQUAL(meter.Units(b, pending), fnAlone(b) - H);
            BOOST_CHECK_EQUAL(meter.Units(txNoteReg, pending), fnAlone(txNoteReg) - H);   // 31 charged already
            BOOST_CHECK(pending.setHeaders == std::set<uint32_t>{40});
        }
        BOOST_CHECK_EQUAL(meter.Total(), nBefore);
        BOOST_CHECK(meter.HeadersCharged() == std::set<uint32_t>{31});
        BOOST_CHECK_EQUAL(meter.Add(b), fnAlone(b));
        BOOST_CHECK(meter.HeadersCharged() == (std::set<uint32_t>{31, 40}));
    }
    // Units off: none, every house whose header group a transaction's commit may write
    {
        BlockWalkMeter names(nHeight, fnNoHouse, fnNoLedger, NoBills, false);
        for (const CTransaction& tx : vAll)
            BOOST_CHECK_EQUAL(names.Add(tx), 0U);
        BOOST_CHECK(names.HeadersCharged() == (std::set<uint32_t>{31, 32, 33, 34, 35}));
    }
}

// The partner record's bytes as the walk units count them (HousePartnersBytes): at least its serialized bytes, for the
// record's three versions; at the largest record the rules allow (64 partners of 64 pledges, 4,096 tranches, each
// partner's merged coin of 128 parts) more only by the head's widest counts.
BOOST_AUTO_TEST_CASE(block_cost_partner_record_bytes)
{
    LOCK(cs_main);
    COutPoint outPledge;
    std::vector<COutPoint> vChange;
    CHouse h = SeedHouse(2851, 0, false, 0, 0, 0, outPledge, vChange);
    auto fnCheck = [&](const std::string& strWhat, uint64_t nSlackMost) {
        const uint64_t nSer = SerializeHousePartners(h).size(), nCounted = HousePartnersBytes(h);
        BOOST_CHECK_MESSAGE(nCounted >= nSer && nCounted - nSer <= nSlackMost,
                            strprintf("%s: %u bytes counted, %u serialized", strWhat, nCounted, nSer));
        return nSer;
    };
    const uint64_t nTrailers = 8 + 36 + 8 + 1;   // a partner's par amount and merged coin, counted where absent
    BOOST_CHECK_EQUAL(fnCheck("solo", HOUSE_PARTNERS_HEAD_BYTES + nTrailers), 111U);
    while (h.vPartner.size() < MAX_HOUSE_PARTNERS) {
        HousePartner q;
        q.vchPubKey = BcV(BcKey(2851, (uint32_t)h.vPartner.size()).GetPubKey());
        h.vPartner.Add(q);
    }
    for (size_t i = 0; i < h.vPartner.size(); i++) {
        HousePartner& p = h.vPartner.Edit(i);
        while (p.vOutPledge.size() < MAX_HOUSE_PLEDGE_OUTPOINTS)
            p.vOutPledge.push_back(NewOut());
    }
    std::vector<CEscrowTranche>& vTranche = h.vEscrowTranche.Edit();
    while (vTranche.size() < h.vPartner.size())
        vTranche.emplace_back((uint32_t)vTranche.size(), HOUSE_MIN_PLEDGE, 1u);
    BOOST_CHECK_EQUAL(fnCheck("64 x 64", HOUSE_PARTNERS_HEAD_BYTES + 64 * nTrailers), 152067U);
    while (vTranche.size() < (size_t)MAX_HOUSE_PARTNERS * MAX_HOUSE_PLEDGE_OUTPOINTS)
        vTranche.emplace_back((uint32_t)(vTranche.size() % MAX_HOUSE_PARTNERS), HOUSE_MIN_PLEDGE, 1u);
    h.vPartner.Edit(0).amountInsolventPar = 1;   // version 2: the par trailer
    BOOST_CHECK_EQUAL(fnCheck("4,096 tranches, par", HOUSE_PARTNERS_HEAD_BYTES + 64 * (36 + 8 + 1)), 217094U);
    for (size_t i = 0; i < h.vPartner.size(); i++) {   // version 3: each partner's merged coin, 128 parts
        HousePartner& p = h.vPartner.Edit(i);
        p.outMerged = NewOut();
        p.amountMergedFounding = HOUSE_MIN_PLEDGE;
        for (uint32_t k = 0; k < MAX_HOUSE_PLEDGE_PARTS; k++)
            p.vMergedPart.emplace_back(1 + k, HOUSE_MIN_PLEDGE);
    }
    BOOST_CHECK_EQUAL(fnCheck("the largest", HOUSE_PARTNERS_HEAD_BYTES), 318278U);
    BOOST_CHECK_EQUAL(HousePartnersBytes(h), 318300U);
    BOOST_CHECK_EQUAL(HousePartnersWriteUnits(&h), 311 * HOUSE_PARTNERS_WRITE_UNITS);
}

// The partner record read (HousePartnersReadUnits): 10 walk units a KiB of the block-start record as counted, rounded
// up, at least 10 for a record that exists, 0 for none (a house the block registers, or no such house); once a house a
// block, whichever transaction names it first; every order of a block's transactions charges the same. X counts exactly
// 1,024 bytes (4 partners, 35 tranches), Y 1,025 (1 partner of 2 pledges, 51 tranches), S 189 (a solo house).
BOOST_AUTO_TEST_CASE(block_cost_partner_read_term)
{
    const uint32_t nX = 2861, nY = 2862, nS = 2863, nNew = 2864;
    std::map<uint32_t, CHouse> mapStart;
    {
        CHouse x;
        x.nHouseID = nX;
        for (int i = 0; i < 4; i++)
            x.vPartner.Add(HousePartner());
        std::vector<CEscrowTranche>& vT = x.vEscrowTranche.Edit();
        while (vT.size() < 35)
            vT.emplace_back(0u, HOUSE_MIN_PLEDGE, 1u);
        mapStart[nX] = x;
        CHouse y;
        y.nHouseID = nY;
        HousePartner p;
        p.vOutPledge = {COutPoint(uint256S("a1"), 0), COutPoint(uint256S("a2"), 0)};
        y.vPartner.Add(p);
        std::vector<CEscrowTranche>& vTy = y.vEscrowTranche.Edit();
        while (vTy.size() < 51)
            vTy.emplace_back(0u, HOUSE_MIN_PLEDGE, 1u);
        mapStart[nY] = y;
        CHouse sm;
        sm.nHouseID = nS;
        HousePartner q;
        q.vOutPledge = {COutPoint(uint256S("b1"), 0)};
        sm.vPartner.Add(q);
        sm.vEscrowTranche.Edit().emplace_back(0u, HOUSE_MIN_PLEDGE, 1u);
        mapStart[nS] = sm;
    }
    BOOST_REQUIRE_EQUAL(HousePartnersBytes(mapStart[nX]), 1024U);
    BOOST_REQUIRE_EQUAL(HousePartnersBytes(mapStart[nY]), 1025U);
    BOOST_REQUIRE_EQUAL(HousePartnersBytes(mapStart[nS]), 189U);
    BOOST_CHECK_EQUAL(HousePartnersReadUnits(&mapStart[nX]), 10U);
    BOOST_CHECK_EQUAL(HousePartnersReadUnits(&mapStart[nY]), 20U);
    BOOST_CHECK_EQUAL(HousePartnersReadUnits(&mapStart[nS]), 10U);
    BOOST_CHECK_EQUAL(HousePartnersReadUnits(nullptr), 0U);
    BOOST_CHECK_EQUAL(HousePartnersWriteUnits(&mapStart[nX]) + HousePartnersReadUnits(&mapStart[nX]),
                      HOUSE_PARTNERS_READ_UNITS + HOUSE_PARTNERS_WRITE_UNITS);
    BOOST_CHECK_EQUAL(HousePartnersWriteUnits(&mapStart[nY]) + HousePartnersReadUnits(&mapStart[nY]),
                      2 * (HOUSE_PARTNERS_READ_UNITS + HOUSE_PARTNERS_WRITE_UNITS));
    auto fnAttest = [](uint32_t nID, uint8_t nTag) {   // a house op naming nID (its leading id): no walk, no rewrite
        CMutableTransaction m;
        m.nVersion = TRANSACTION_HOUSE_VERSION;
        m.nHouseOp = HOUSE_OP_ATTEST;
        m.vchHousePayload.resize(8, nTag);
        WriteLE32(m.vchHousePayload.data(), nID);
        return CTransaction(m);
    };
    CMutableTransaction mReg;   // a registration names no house: the house it creates has no record at the block's start
    mReg.nVersion = TRANSACTION_HOUSE_VERSION;
    mReg.nHouseOp = HOUSE_OP_REGISTER;
    mReg.vchHousePayload.resize(8, 0);
    WriteLE32(mReg.vchHousePayload.data(), nNew);
    const std::vector<CTransaction> vtx = {fnAttest(nX, 1), fnAttest(nY, 2), CTransaction(mReg), fnAttest(nNew, 3),
                                           fnAttest(nS, 4), fnAttest(nX, 5)};
    // Each house's header group once, with the first op naming it (the registration's new house: its own)
    const uint64_t Hd = HOUSE_HEADER_WRITE_UNITS;
    const std::vector<uint64_t> vWant = {10 + Hd, 20 + Hd, Hd, Hd, 10 + Hd, 0};
    uint64_t nRows = 0;   // each transaction's row (its base and per-KiB walk units) beside the reads
    for (const CTransaction& tx : vtx)
        nRows += BcBase(tx);
    auto fnMeter = [&](std::map<uint32_t, CHouse>* pMap) {
        return BlockWalkMeter(1000, [pMap](uint32_t n, CHouse& h) {
            const auto it = pMap->find(n);
            if (it == pMap->end())
                return false;
            h = it->second;
            return true;
        }, [](uint32_t) { return (uint64_t)0; }, NoBills, true);
    };
    {
        // In block order: each transaction's charge; the block-start records only (a change to the map after the
        // first charge, as the block's own write would make, charges nothing more).
        std::map<uint32_t, CHouse> mapLive = mapStart;
        BlockWalkMeter meter = fnMeter(&mapLive);
        for (size_t i = 0; i < vtx.size(); i++) {
            BOOST_CHECK_MESSAGE(meter.Add(vtx[i]) == vWant[i] + BcBase(vtx[i]), strprintf("transaction %u", i));
            if (i == 0) {
                std::vector<CEscrowTranche>& vT = mapLive[nX].vEscrowTranche.Edit();
                while (vT.size() < 200)
                    vT.emplace_back(0u, HOUSE_MIN_PLEDGE, 1u);
            }
        }
        BOOST_CHECK_EQUAL(meter.Total(), nRows + 40 + 5 * Hd);
    }
    // Every order the same total
    std::vector<size_t> idx(vtx.size());
    for (size_t i = 0; i < idx.size(); i++)
        idx[i] = i;
    int nOrders = 0;
    do {
        std::map<uint32_t, CHouse> mapLive = mapStart;
        BlockWalkMeter meter = fnMeter(&mapLive);
        for (size_t i : idx)
            meter.Add(vtx[i]);
        BOOST_CHECK_EQUAL(meter.Total(), nRows + 40 + 5 * Hd);
        nOrders++;
    } while (std::next_permutation(idx.begin(), idx.end()));
    BOOST_CHECK_EQUAL(nOrders, 720);
}

// The partner record read of a house a transaction reads whole without naming it (PartnersReadByTx: a CLAIM_REGISTER,
// the note and the deposit forms, and a TOKEN_KEYSET; their payload's leading house id): HousePartnersReadUnits of the
// block-start record, no ledger read, once a house a block whichever transaction reads or names it first. X counts
// exactly 1,024 bytes (10 units) and holds 64 ledger entries, Y 1,025 (20), S 189 (10); no house N (0). The read set
// (PartnersRead, the house record read guard's) holds them all; the named set (the ledger read guard's) only the houses
// named. Every order of the block's transactions charges the same.
BOOST_AUTO_TEST_CASE(block_cost_partner_read_of_unnamed_houses)
{
    const uint32_t nX = 2871, nY = 2872, nS = 2873, nN = 2874;
    std::map<uint32_t, CHouse> mapStart;
    {
        CHouse x;
        x.nHouseID = nX;
        for (int i = 0; i < 4; i++)
            x.vPartner.Add(HousePartner());
        std::vector<CEscrowTranche>& vT = x.vEscrowTranche.Edit();
        while (vT.size() < 35)
            vT.emplace_back(0u, HOUSE_MIN_PLEDGE, 1u);
        mapStart[nX] = x;
        CHouse y;
        y.nHouseID = nY;
        HousePartner p;
        p.vOutPledge = {COutPoint(uint256S("a1"), 0), COutPoint(uint256S("a2"), 0)};
        y.vPartner.Add(p);
        std::vector<CEscrowTranche>& vTy = y.vEscrowTranche.Edit();
        while (vTy.size() < 51)
            vTy.emplace_back(0u, HOUSE_MIN_PLEDGE, 1u);
        mapStart[nY] = y;
        CHouse sm;
        sm.nHouseID = nS;
        HousePartner q;
        q.vOutPledge = {COutPoint(uint256S("b1"), 0)};
        sm.vPartner.Add(q);
        sm.vEscrowTranche.Edit().emplace_back(0u, HOUSE_MIN_PLEDGE, 1u);
        mapStart[nS] = sm;
    }
    BOOST_REQUIRE_EQUAL(HousePartnersBytes(mapStart[nX]), 1024U);
    BOOST_REQUIRE_EQUAL(HousePartnersBytes(mapStart[nY]), 1025U);
    BOOST_REQUIRE_EQUAL(HousePartnersBytes(mapStart[nS]), 189U);
    auto fnPayload = [](uint32_t nID, uint8_t nTag) {
        std::vector<unsigned char> v(8, nTag);
        WriteLE32(v.data(), nID);
        return v;
    };
    auto fnNoteOp = [&](uint8_t nOp, uint32_t nID, uint8_t nTag) {
        CMutableTransaction m;
        m.nVersion = TRANSACTION_NOTE_VERSION;
        m.nNoteOp = nOp;
        m.vchNotePayload = fnPayload(nID, nTag);
        return CTransaction(m);
    };
    auto fnDepositRegister = [&](uint32_t nID, uint8_t nTag) {
        CMutableTransaction m;
        m.nVersion = TRANSACTION_DEPOSIT_VERSION;
        m.nDepositOp = DEPOSIT_OP_CLAIM_REGISTER;
        m.vchDepositPayload = fnPayload(nID, nTag);
        return CTransaction(m);
    };
    auto fnAttest = [&](uint32_t nID, uint8_t nTag) {   // a house op naming nID (its slot)
        CMutableTransaction m;
        m.nVersion = TRANSACTION_HOUSE_VERSION;
        m.nHouseOp = HOUSE_OP_ATTEST;
        m.vchHousePayload = fnPayload(nID, nTag);
        return CTransaction(m);
    };
    const CTransaction regX = fnNoteOp(NOTE_OP_CLAIM_REGISTER, nX, 1), attestX = fnAttest(nX, 2);
    const CTransaction regY = fnDepositRegister(nY, 3), keysetY = fnNoteOp(NOTE_OP_TOKEN_KEYSET, nY, 4);
    const CTransaction attestS = fnAttest(nS, 5), regS = fnNoteOp(NOTE_OP_CLAIM_REGISTER, nS, 6);
    const CTransaction keysetN = fnNoteOp(NOTE_OP_TOKEN_KEYSET, nN, 7);
    BOOST_CHECK_EQUAL(PartnersReadByTx(regX), nX);
    BOOST_CHECK_EQUAL(PartnersReadByTx(regY), nY);
    BOOST_CHECK_EQUAL(PartnersReadByTx(keysetY), nY);
    BOOST_CHECK_EQUAL(PartnersReadByTx(attestX), 0U);
    BOOST_CHECK(HousesNamedByTx(regX).empty() && HousesNamedByTx(regY).empty() && HousesNamedByTx(keysetN).empty());
    const uint64_t nLedgerX = SHORTFALL_LEDGER_BLOCK_READ_UNITS + SHORTFALL_LEDGER_READ_UNITS;   // 64 entries
    auto fnMeter = [&]() {
        return BlockWalkMeter(1000, [&mapStart](uint32_t n, CHouse& h) {
            const auto it = mapStart.find(n);
            if (it == mapStart.end())
                return false;
            h = it->second;
            return true;
        }, [nX](uint32_t n) { return n == nX ? (uint64_t)64 : (uint64_t)0; }, NoBills, true);
    };
    // In this order: X read unnamed (10), then named (its ledger alone); Y read twice unnamed (20, then 0); S named
    // (10), then read unnamed (0); N read, no record (0)
    const std::vector<CTransaction> vtx = {regX, attestX, regY, keysetY, attestS, regS, keysetN};
    // and each house's header group with the first op that may write it (the registrations and ATTESTs; a keyset none)
    const uint64_t Hd = HOUSE_HEADER_WRITE_UNITS;
    const std::vector<uint64_t> vWant = {10 + Hd, nLedgerX, 20 + Hd, 0, 10 + Hd, 0, 0};
    uint64_t nRows = 0;   // each transaction's row (its base and per-KiB walk units) beside the reads
    for (const CTransaction& tx : vtx)
        nRows += BcBase(tx);
    {
        BlockWalkMeter meter = fnMeter();
        for (size_t i = 0; i < vtx.size(); i++)
            BOOST_CHECK_MESSAGE(meter.Add(vtx[i]) == vWant[i] + BcBase(vtx[i]), strprintf("transaction %u", i));
        BOOST_CHECK_EQUAL(meter.Total(), nRows + 40 + nLedgerX + 3 * Hd);
        BOOST_CHECK(meter.PartnersRead() == std::set<uint32_t>({nX, nY, nS, nN}));
        BOOST_CHECK(meter.Named() == std::set<uint32_t>({nX, nS}));
    }
    // A registration alone at X: its partner record's read, no ledger read
    {
        BlockWalkMeter meter = fnMeter();
        BOOST_CHECK_EQUAL(meter.Add(regX), BcBase(regX) + 10 + Hd);
        BOOST_CHECK(meter.Named().empty());
    }
    // A package: its transactions charged as if added one by one
    {
        BlockWalkMeter meter = fnMeter();
        BlockWalkMeter::Pending pending;
        BOOST_CHECK_EQUAL(meter.Units(attestS, pending) + meter.Units(regS, pending) + meter.Units(regY, pending) +
                              meter.Units(keysetY, pending),
                          BcBase(attestS) + BcBase(regS) + BcBase(regY) + BcBase(keysetY) + 30 + 2 * Hd);
    }
    // Every order the same total
    std::vector<size_t> idx(vtx.size());
    for (size_t i = 0; i < idx.size(); i++)
        idx[i] = i;
    int nOrders = 0;
    do {
        BlockWalkMeter meter = fnMeter();
        for (size_t i : idx)
            meter.Add(vtx[i]);
        BOOST_CHECK_EQUAL(meter.Total(), nRows + 40 + nLedgerX + 3 * Hd);
        nOrders++;
    } while (std::next_permutation(idx.begin(), idx.end()));
    BOOST_CHECK_EQUAL(nOrders, 5040);
}

// The partner record charge (BlockWalkMeter): HOUSE_PARTNERS_READ_UNITS (10) a KiB of the record as the block found it,
// at least one (none for a house with no record), once a house a block, for the first transaction that names the house;
// and HOUSE_PARTNERS_WRITE_UNITS (49) a KiB more, at least one, once a house a block, for the first transaction that
// may rewrite it (PartnersRewrittenByTx: TOPUP, ADMIT, EXIT, WINDDOWN, CLOSE, RECLAIM, a pledge ESCROW_MERGE; a snapshot
// op only where the block-start record is insolvent with no snapshot taken). Houses seeded: A at 8,192 bytes as counted
// (four partners, 196 pledges, 42 tranches: 80 units a read, 392 a rewrite), A2 one tranche more (8,208: 90 and 441),
// B a solo house (189: 10 and 49), C insolvent with no snapshot, D insolvent with its snapshot taken (each 10 and 49),
// and no house 2899 (a read of none, a rewrite of one KiB: 49). Every order of the block's transactions charges the
// same; a package is charged as its transactions added one by one; units off: none, every house a transaction may
// rewrite the record of, no record read.
BOOST_AUTO_TEST_CASE(block_cost_partner_record_charge)
{
    const uint64_t Wp = HOUSE_PARTNERS_WRITE_UNITS;   // a rewrite's units a KiB of the record as the block found it
    const uint32_t nA = 2801, nA2 = 2802, nB = 2803, nC = 2804, nD = 2805, nNone = 2899;
    {
        LOCK(cs_main);
        COutPoint outPledge;
        std::vector<COutPoint> vChange;
        for (const uint32_t nID : {nA, nA2}) {
            const size_t nTranches = nID == nA ? 42 : 43;
            const CHouse h = SeedHouse(nID, 0, false, 0, 0, 3, outPledge, vChange, [&](CHouse& x) {
                for (int k = 0; k < 3; k++)
                    x.vPartner.Edit(0).vOutPledge.push_back(NewOut());
                std::vector<CEscrowTranche>& vTranche = x.vEscrowTranche.Edit();
                while (vTranche.size() < nTranches)
                    vTranche.emplace_back(0u, HOUSE_MIN_PLEDGE, 1u);
            });
            BOOST_REQUIRE_EQUAL(HousePartnersBytes(h), nID == nA ? 8192U : 8208U);
        }
        SeedHouse(nB, 0, false, 0, 0, 0, outPledge, vChange);
        SeedHouse(nC, 2, false, 0, 0, 0, outPledge, vChange);
        SeedHouse(nD, 2, true, 0, 0, 0, outPledge, vChange);
    }
    const int nHeight = chainActive.Height() + 1;
    std::map<uint32_t, int> mapReads;
    const std::function<bool(uint32_t, CHouse&)> fnAtStart = [&](uint32_t n, CHouse& h) {
        mapReads[n]++;
        LOCK(cs_main);
        return phousetree->GetHouse(n, h);
    };
    auto fnNoLedger = [](uint32_t) { return (uint64_t)0; };
    const std::vector<unsigned char> vchTail(40, 0);
    auto Op = [&](int nVersion, uint8_t nOp, uint32_t nHouse, int nList = -1) {
        std::vector<unsigned char> v = BcIds({nHouse});
        v.insert(v.end(), vchTail.begin(), vchTail.end());
        if (nList >= 0)
            v[4] = (unsigned char)nList;
        return BcOp(nVersion, nOp, v);
    };
    const int H = TRANSACTION_HOUSE_VERSION, N = TRANSACTION_NOTE_VERSION, D = TRANSACTION_DEPOSIT_VERSION;
    // The ops that may rewrite it, and those that never do
    for (const uint8_t nOp : {HOUSE_OP_TOPUP, HOUSE_OP_ADMIT, HOUSE_OP_EXIT, HOUSE_OP_WINDDOWN, HOUSE_OP_CLOSE,
                              HOUSE_OP_RECLAIM}) {
        bool fSnapshot = true;
        BOOST_CHECK_EQUAL(PartnersRewrittenByTx(Op(H, nOp, nA), fSnapshot), nA);
        BOOST_CHECK(!fSnapshot);
    }
    bool fSnapshot = false;
    BOOST_CHECK_EQUAL(PartnersRewrittenByTx(Op(H, HOUSE_OP_ESCROW_MERGE, nA, HOUSE_ESCROW_LIST_PLEDGE), fSnapshot), nA);
    for (const uint8_t nList : {HOUSE_ESCROW_LIST_CHANGE, HOUSE_ESCROW_LIST_RESERVE})
        BOOST_CHECK_EQUAL(PartnersRewrittenByTx(Op(H, HOUSE_OP_ESCROW_MERGE, nA, nList), fSnapshot), 0U);
    for (const uint8_t nOp : {HOUSE_OP_REGISTER, HOUSE_OP_ATTEST, HOUSE_OP_DEFER, HOUSE_OP_RELEASE, HOUSE_OP_REGISTER_MO,
                              HOUSE_OP_MEMBER_ADD, HOUSE_OP_MEMBER_REMOVE, HOUSE_OP_MEMBER_PURGE, HOUSE_OP_RATE,
                              HOUSE_OP_CHARTER, HOUSE_OP_VAULT})
        BOOST_CHECK_EQUAL(PartnersRewrittenByTx(Op(H, nOp, nA), fSnapshot), 0U);
    for (const auto& op : std::vector<std::pair<int, uint8_t>>{{N, NOTE_OP_CLAIM}, {N, NOTE_OP_SWAP_CLAIM},
                                                                {N, NOTE_OP_TOKEN_COLLECT}, {N, NOTE_OP_CLAIM_COLLECT},
                                                                {D, DEPOSIT_OP_CLAIM}}) {
        fSnapshot = false;
        BOOST_CHECK_EQUAL(PartnersRewrittenByTx(Op(op.first, op.second, nC), fSnapshot), nC);
        BOOST_CHECK(fSnapshot);
    }
    for (const auto& op : std::vector<std::pair<int, uint8_t>>{{N, NOTE_OP_REDEEM}, {N, NOTE_OP_DEMAND},
                                                                {N, NOTE_OP_SWAP_PAY}, {N, NOTE_OP_PROTEST},
                                                                {D, DEPOSIT_OP_DEMAND}})
        BOOST_CHECK_EQUAL(PartnersRewrittenByTx(Op(op.first, op.second, nC), fSnapshot), 0U);
    std::vector<unsigned char> vchShort = BcIds({nA});
    vchShort.pop_back();
    BOOST_CHECK_EQUAL(PartnersRewrittenByTx(BcOp(H, HOUSE_OP_TOPUP, vchShort), fSnapshot), 0U);   // its check refuses it
    // The charge, house by house, in one order
    const uint64_t nSnapshotC = TxWalkUnits(Op(N, NOTE_OP_CLAIM, nC), nHeight, fnAtStart);
    BOOST_REQUIRE(nSnapshotC > 0);
    const uint64_t nMergeA = TxWalkUnits(Op(H, HOUSE_OP_ESCROW_MERGE, nA, HOUSE_ESCROW_LIST_PLEDGE), nHeight, fnAtStart);
    // Each op's row and per-entry charges beside the record charges below (an uncounted reader: the read count is the
    // fUnits-off case's)
    const std::function<bool(uint32_t, CHouse&)> fnPeek = [](uint32_t n, CHouse& h) {
        LOCK(cs_main);
        return phousetree->GetHouse(n, h);
    };
    auto Terms = [&](const CTransaction& tx) { return BcRowTerms(tx, nHeight, fnPeek); };
    const uint64_t Hd = HOUSE_HEADER_WRITE_UNITS;   // each house's header group, with its first op
    struct Step { CTransaction tx; uint64_t nWant; };
    const std::vector<Step> vStep = {
        {Op(H, HOUSE_OP_TOPUP, nA), 80 + 8 * Wp + Hd},                            // 8 KiB, read and rewritten
        {Op(H, HOUSE_OP_ESCROW_MERGE, nA, HOUSE_ESCROW_LIST_PLEDGE), nMergeA},  // A's record charged already
        {Op(H, HOUSE_OP_EXIT, nA), 0},
        {Op(H, HOUSE_OP_TOPUP, nA2), 90 + 9 * Wp + Hd},                           // one tranche past 8 KiB
        {Op(H, HOUSE_OP_TOPUP, nB), 10 + Wp + Hd},                                // under one KiB: one
        {Op(H, HOUSE_OP_ESCROW_MERGE, nB, HOUSE_ESCROW_LIST_CHANGE), 1},         // no rewrite
        {Op(H, HOUSE_OP_TOPUP, nNone), 0 + Wp + Hd},                              // none at the start: no read, one
        {Op(N, NOTE_OP_CLAIM, nC), nSnapshotC + 10 + Wp + Hd},                    // takes the snapshot
        {Op(H, HOUSE_OP_CLOSE, nC), TxWalkUnits(Op(H, HOUSE_OP_CLOSE, nC), nHeight, fnAtStart)},
        {Op(N, NOTE_OP_CLAIM, nD), 10 + Hd},                                      // the snapshot is taken: a read only
        {Op(H, HOUSE_OP_TOPUP, nD), Wp},                                          // D's first rewrite
    };
    std::set<uint32_t> setWantCharged = {nA, nA2, nB, nNone, nC, nD};
    uint64_t nWantTotal = 0;
    {
        BlockWalkMeter meter(nHeight, fnAtStart, fnNoLedger, NoBills, true);
        for (const Step& st : vStep) {
            BOOST_CHECK_EQUAL(meter.Add(st.tx), st.nWant + Terms(st.tx));
            nWantTotal += st.nWant + Terms(st.tx);
        }
        BOOST_CHECK_EQUAL(meter.Total(), nWantTotal);
        BOOST_CHECK(meter.PartnersCharged() == setWantCharged);
    }
    uint64_t nTerms = 0;
    for (const Step& st : vStep)
        nTerms += Terms(st.tx);
    BOOST_CHECK_EQUAL(nWantTotal, 80 + 8 * Wp + nMergeA + 90 + 9 * Wp + 10 + Wp + 1 + Wp + nSnapshotC + 10 + Wp +
                                      TxWalkUnits(Op(H, HOUSE_OP_CLOSE, nC), nHeight, fnAtStart) + 10 + Wp + nTerms +
                                      6 * Hd);
    // Every order the same: the reverse, and shuffles
    std::vector<size_t> vOrder(vStep.size());
    for (size_t i = 0; i < vOrder.size(); i++)
        vOrder[i] = i;
    FastRandomContext rng(uint256S("b10c0057"));
    for (int nRun = 0; nRun < 40; nRun++) {
        if (nRun == 0)
            std::reverse(vOrder.begin(), vOrder.end());
        else
            for (size_t i = vOrder.size() - 1; i > 0; i--)
                std::swap(vOrder[i], vOrder[rng.randrange(i + 1)]);
        BlockWalkMeter meter(nHeight, fnAtStart, fnNoLedger, NoBills, true);
        for (const size_t i : vOrder)
            meter.Add(vStep[i].tx);
        BOOST_CHECK_EQUAL(meter.Total(), nWantTotal);
        BOOST_CHECK(meter.PartnersCharged() == setWantCharged);
    }
    // A package: each transaction's units after the earlier ones, nothing charged until added
    {
        BlockWalkMeter meter(nHeight, fnAtStart, fnNoLedger, NoBills, true);
        BlockWalkMeter::Pending pending;
        const CTransaction txTopup = Op(H, HOUSE_OP_TOPUP, nA);
        const CTransaction txMerge = Op(H, HOUSE_OP_ESCROW_MERGE, nA, HOUSE_ESCROW_LIST_PLEDGE);
        BOOST_CHECK_EQUAL(meter.Units(txTopup, pending), 80 + 8 * Wp + Hd + Terms(txTopup));
        BOOST_CHECK_EQUAL(meter.Units(txMerge, pending), nMergeA + Terms(txMerge));
        BOOST_CHECK(pending.setPartners == std::set<uint32_t>{nA});
        BOOST_CHECK_EQUAL(meter.Total(), 0U);
        BOOST_CHECK(meter.PartnersCharged().empty());
        BOOST_CHECK_EQUAL(meter.Add(txMerge), nMergeA + 80 + 8 * Wp + Hd + Terms(txMerge));
    }
    // Units off: none, every house a transaction may rewrite the record of (D's CLAIM included), no record read
    mapReads.clear();
    {
        BlockWalkMeter names(nHeight, fnAtStart, fnNoLedger, NoBills, false);
        for (const Step& st : vStep)
            BOOST_CHECK_EQUAL(names.Add(st.tx), 0U);
        BOOST_CHECK(names.PartnersCharged() == setWantCharged);
        names.Add(Op(N, NOTE_OP_CLAIM, 2898));
        BOOST_CHECK(names.PartnersCharged().count(2898));
    }
    BOOST_CHECK(mapReads.empty());
}

// The partner record charge at connect, from the family switch, at a house of 8,192 bytes as counted (80 units a read,
// 392 a rewrite) whose partner 1 holds two live pledge coins: a TOPUP (partner 0) and a pledge MERGE (partner 1) in
// either order are both valid and charged the same, the record once at its block-start size. The TOPUP alone is
// charged 472 beside its row and connects, and the record it leaves counts more (8,244 bytes: 441 for a rewrite charged
// at its end).
BOOST_AUTO_TEST_CASE(block_cost_partner_record_charge_at_connect)
{
    const uint64_t Wp = HOUSE_PARTNERS_WRITE_UNITS;   // a rewrite's units a KiB of the record as the block found it
    MineEmpty(2);
    struct HeightScope {
        const int n = Params().GetConsensus().nFamilyRuleHeight;
        ~HeightScope() { UpdateFamilyRuleHeight(n); }
    } restore;
    const uint32_t nID = 2811;
    CTransactionRef txTopup, txMerge;
    {
        LOCK(cs_main);
        COutPoint outPledge;
        std::vector<COutPoint> vChange;
        std::pair<COutPoint, COutPoint> live;
        uint256 houseID;
        const CHouse h = SeedHouse(nID, 0, false, 0, 0, 3, outPledge, vChange, [&](CHouse& x) {
            for (int k = 0; k < 3; k++)
                x.vPartner.Edit(0).vOutPledge.push_back(NewOut());
            std::vector<CEscrowTranche>& vTranche = x.vEscrowTranche.Edit();
            while (vTranche.size() < 42)
                vTranche.emplace_back(0u, HOUSE_MIN_PLEDGE, 1u);
            HousePartner& p = x.vPartner.Edit(1);
            p.vOutPledge.resize(MAX_HOUSE_PLEDGE_OUTPOINTS - 2);
            live = std::make_pair(Escrow(nID, x.houseID, HOUSE_MIN_PLEDGE), Escrow(nID, x.houseID, HOUSE_MIN_PLEDGE));
            p.vOutPledge.push_back(live.first);
            p.vOutPledge.push_back(live.second);
            std::sort(p.vOutPledge.begin(), p.vOutPledge.end());
            p.amountPledge = 2 * HOUSE_MIN_PLEDGE;
        });
        BOOST_REQUIRE_EQUAL(HousePartnersBytes(h), 8192U);
        BOOST_REQUIRE_EQUAL(HousePartnersWriteUnits(&h), 8 * Wp);
        txTopup = Topup(h, 9601);
        txMerge = BcMerge(h, HOUSE_ESCROW_LIST_PLEDGE, {{live.first, HOUSE_MIN_PLEDGE}, {live.second, HOUSE_MIN_PLEDGE}});
        UpdateFamilyRuleHeight(chainActive.Height() + 1);
    }
    const std::function<bool(uint32_t, CHouse&)> fnAtStart = [](uint32_t n, CHouse& h) {
        return phousetree->GetHouse(n, h);
    };
    uint64_t nUnits[2] = {0, 0};
    for (int fMergeFirst = 0; fMergeFirst < 2; fMergeFirst++) {
        const std::vector<CTransactionRef> vtx = fMergeFirst ? std::vector<CTransactionRef>{txMerge, txTopup}
                                                             : std::vector<CTransactionRef>{txTopup, txMerge};
        const CBlock block = NextBlock(vtx);
        LOCK(cs_main);
        BlockWalkMeter meter(chainActive.Height() + 1, fnAtStart, [](uint32_t) { return (uint64_t)0; }, NoBills, true);
        for (const CTransactionRef& tx : vtx)
            meter.Add(*tx);
        nUnits[fMergeFirst] = meter.Total();
        CValidationState state;
        BOOST_CHECK_MESSAGE(TestBlockValidity(state, Params(), block, chainActive.Tip(), true, false),
                            strprintf("the TOPUP and the pledge MERGE, %s first: %s", fMergeFirst ? "the MERGE" : "the TOPUP",
                                      FormatStateMessage(state)));
    }
    BOOST_CHECK_EQUAL(nUnits[0], nUnits[1]);
    {
        LOCK(cs_main);
        BOOST_CHECK_EQUAL(nUnits[0], TxWalkUnits(*txMerge, chainActive.Height() + 1, fnAtStart) + 80 + 8 * Wp +
                                         BcBase(*txTopup) + BcBase(*txMerge) + HOUSE_HEADER_WRITE_UNITS);
    }
    const CBlock block = NextBlock({txTopup});
    {
        LOCK(cs_main);
        BlockWalkMeter meter(chainActive.Height() + 1, fnAtStart, [](uint32_t) { return (uint64_t)0; }, NoBills, true);
        BOOST_CHECK_EQUAL(meter.Add(*txTopup), BcBase(*txTopup) + 80 + 8 * Wp + HOUSE_HEADER_WRITE_UNITS);
    }
    sidechain_test::ProcessBlockWithoutMainchain(std::make_shared<const CBlock>(block));
    LOCK(cs_main);
    BOOST_REQUIRE_MESSAGE(chainActive.Tip()->GetBlockHash() == block.GetHash(), "the TOPUP's block didn't connect");
    CHouse hAfter;
    BOOST_REQUIRE(phousetree->GetHouse(nID, hAfter));
    BOOST_CHECK_EQUAL(HousePartnersBytes(hAfter), 8244U);
    BOOST_CHECK_EQUAL(HousePartnersWriteUnits(&hAfter), 9 * Wp);
}

// The bill record charge (BlockWalkMeter, BillReadByTx): every bill op but ISSUE reads its bill (the leading id, the
// bill slot's bytes); the block's first op on an existing bill pays BILL_READ_UNITS + BILL_WRITE_UNITS (10 + 43) a KiB
// of the record as the block found it (BillRecordBytes, its stored size), rounded up; no bill, none. Bills seeded: A
// of exactly 1,024 bytes (53), A2 of 1,025 (106), C at 46 links with a 4,096-byte body (10,995: 583), and no bill
// 59999. Every order charges the same; a package is charged as its transactions added one by one; units off: the bills
// alone, no record read. The charge of bills of 0 to 3 links at bodies of 64, 1,024 and 4,096 bytes, recorded.
BOOST_AUTO_TEST_CASE(block_cost_bill_record_charge)
{
    const uint64_t Wb = BILL_READ_UNITS + BILL_WRITE_UNITS;   // a KiB of the record as the block found it
    const uint32_t nA = 59001, nA2 = 59002, nC = 59003, nNone = 59999;
    std::vector<unsigned char> vchTail(40, 0);
    auto Op = [&](uint8_t nOp, uint32_t nBill) {
        std::vector<unsigned char> v = BcIds({nBill});
        v.insert(v.end(), vchTail.begin(), vchTail.end());
        return BcOp(TRANSACTION_BILL_VERSION, nOp, v);
    };
    // The ops that read a bill, and those that don't
    for (uint8_t nOp = BILL_OP_ENDORSE; nOp <= BILL_OP_TITLE_RELEASE; nOp++)
        BOOST_CHECK_EQUAL(BillReadByTx(Op(nOp, nA)), nA);
    BOOST_CHECK_EQUAL(BillReadByTx(Op(BILL_OP_ISSUE, nA)), 0U);   // a new bill: no record read
    BOOST_CHECK_EQUAL(BillReadByTx(BcOp(TRANSACTION_BILL_VERSION, BILL_OP_CLAIM, {1, 2, 3})), 0U);
    BOOST_CHECK_EQUAL(BillReadByTx(BcOp(TRANSACTION_HOUSE_VERSION, HOUSE_OP_TOPUP, BcIds({nA}))), 0U);
    BOOST_CHECK_EQUAL(BillReadByTx(BcOp(TRANSACTION_NOTE_VERSION, NOTE_OP_REDEEM, BcIds({nA}))), 0U);
    BOOST_CHECK_EQUAL(BillRecordUnits(nullptr), 0U);
    // The bills
    std::map<uint32_t, CBill> mapBill;
    {
        CKey keyHolder;
        COutPoint outTitle;
        const CBill probe = SeedBill(nA, 0, 300, keyHolder, outTitle);
        const size_t nBody = 300 + 1024 - BillRecordBytes(probe);
        mapBill[nA] = SeedBill(nA, 0, nBody, keyHolder, outTitle);
        mapBill[nA2] = SeedBill(nA2, 0, nBody + 1, keyHolder, outTitle);
        mapBill[nC] = SeedBill(nC, 46, MAX_BILL_BODY_BYTES, keyHolder, outTitle);
    }
    BOOST_REQUIRE_EQUAL(BillRecordBytes(mapBill[nA]), 1024U);
    BOOST_REQUIRE_EQUAL(BillRecordBytes(mapBill[nA2]), 1025U);
    BOOST_REQUIRE_EQUAL(BillRecordBytes(mapBill[nC]), 10995U);
    {
        CBill b;
        LOCK(cs_main);
        BOOST_REQUIRE(pbilltree->GetBill(nA, b));
        BOOST_CHECK_EQUAL(BillRecordBytes(b), 1024U);   // as stored
    }
    BOOST_CHECK_EQUAL(BillRecordUnits(&mapBill[nA]), Wb);
    BOOST_CHECK_EQUAL(BillRecordUnits(&mapBill[nA2]), 2 * Wb);
    BOOST_CHECK_EQUAL(BillRecordUnits(&mapBill[nC]), 11 * Wb);
    std::map<uint32_t, int> mapReads;
    const std::function<bool(uint32_t, CBill&)> fnBill = [&](uint32_t n, CBill& b) {
        mapReads[n]++;
        LOCK(cs_main);
        return pbilltree->GetBill(n, b);
    };
    auto fnNoHouse = [](uint32_t, CHouse&) { return false; };
    auto fnNoLedger = [](uint32_t) { return (uint64_t)0; };
    const int nHeight = 1000;
    // Each op's record charge, and its base (the op table's, charged once an op whatever its bill)
    struct Step { CTransaction tx; uint64_t nWant; };
    auto St = [](const CTransaction& tx, uint64_t nRecord) { return Step{tx, nRecord + BcBase(tx)}; };
    const std::vector<Step> vStep = {
        St(Op(BILL_OP_ENDORSE, nA), Wb),        // 1,024 bytes: one KiB
        St(Op(BILL_OP_CLAIM, nA), 0),           // charged already (the bill slot refuses a second op; the meter charges once)
        St(Op(BILL_OP_RETIRE, nA2), 2 * Wb),    // one byte past
        St(Op(BILL_OP_CLAIM, nC), 11 * Wb),     // 46 links
        St(Op(BILL_OP_ENDORSE, nNone), 0),      // no bill at the start
        St(Op(BILL_OP_ISSUE, nC), 0),           // reads no record (and this payload doesn't decode: no write)
    };
    uint64_t nBases = 0;
    for (const Step& st : vStep)
        nBases += BcBase(st.tx);
    const std::set<uint32_t> setWant = {nA, nA2, nC, nNone};
    uint64_t nWantTotal = 0;
    {
        BlockWalkMeter meter(nHeight, fnNoHouse, fnNoLedger, fnBill, true);
        for (const Step& st : vStep) {
            BOOST_CHECK_EQUAL(meter.Add(st.tx), st.nWant);
            nWantTotal += st.nWant;
        }
        BOOST_CHECK_EQUAL(meter.Total(), nWantTotal);
        BOOST_CHECK(meter.BillsCharged() == setWant);
    }
    BOOST_CHECK_EQUAL(nWantTotal, Wb + 2 * Wb + 11 * Wb + nBases);
    BOOST_CHECK(mapReads == (std::map<uint32_t, int>{{nA, 1}, {nA2, 1}, {nC, 1}, {nNone, 1}}));
    std::vector<size_t> vOrder(vStep.size());
    for (size_t i = 0; i < vOrder.size(); i++)
        vOrder[i] = i;
    int nOrders = 0;
    do {
        BlockWalkMeter meter(nHeight, fnNoHouse, fnNoLedger, fnBill, true);
        for (const size_t i : vOrder)
            meter.Add(vStep[i].tx);
        BOOST_CHECK_EQUAL(meter.Total(), nWantTotal);
        BOOST_CHECK(meter.BillsCharged() == setWant);
        nOrders++;
    } while (std::next_permutation(vOrder.begin(), vOrder.end()));
    BOOST_CHECK_EQUAL(nOrders, 720);
    // A package: each transaction's units after the earlier ones, nothing charged until added
    {
        BlockWalkMeter meter(nHeight, fnNoHouse, fnNoLedger, fnBill, true);
        BlockWalkMeter::Pending pending;
        const uint64_t nEndorse = GetOpRule(TRANSACTION_BILL_VERSION, BILL_OP_ENDORSE).nBaseWalkUnits;
        const uint64_t nClaim = GetOpRule(TRANSACTION_BILL_VERSION, BILL_OP_CLAIM).nBaseWalkUnits;
        BOOST_CHECK_EQUAL(meter.Units(Op(BILL_OP_ENDORSE, nC), pending), 11 * Wb + nEndorse);
        BOOST_CHECK_EQUAL(meter.Units(Op(BILL_OP_CLAIM, nC), pending), nClaim);
        BOOST_CHECK(pending.setBills == std::set<uint32_t>{nC});
        BOOST_CHECK_EQUAL(meter.Total(), 0U);
        BOOST_CHECK(meter.BillsCharged().empty());
        BOOST_CHECK_EQUAL(meter.Add(Op(BILL_OP_CLAIM, nC)), 11 * Wb + nClaim);
        BOOST_CHECK_EQUAL(meter.Add(Op(BILL_OP_ENDORSE, nC)), nEndorse);
    }
    // Units off: the bills, no record read
    mapReads.clear();
    {
        BlockWalkMeter names(nHeight, fnNoHouse, fnNoLedger, fnBill, false);
        for (const Step& st : vStep)
            BOOST_CHECK_EQUAL(names.Add(st.tx), 0U);
        BOOST_CHECK(names.BillsCharged() == setWant);
    }
    BOOST_CHECK(mapReads.empty());
    // Bills of 0 to 3 links
    uint32_t nID = 59100;
    for (const size_t nBody : {(size_t)64, (size_t)1024, MAX_BILL_BODY_BYTES}) {
        std::string str;
        for (size_t nLinks = 0; nLinks <= 3; nLinks++) {
            CKey keyHolder;
            COutPoint outTitle;
            const CBill b = SeedBill(nID++, nLinks, nBody, keyHolder, outTitle);
            str += strprintf("%s%u links %u bytes %u units", nLinks ? ", " : "", nLinks, BillRecordBytes(b),
                             BillRecordUnits(&b));
        }
        BOOST_TEST_MESSAGE("block cost: a bill op at a bill with a " << nBody << "-byte body: " << str);
    }
}

// The bill record charge at the budget's edge, from the family switch: CLAIMs of bills at 46 links with 4,096-byte
// bodies (10,995 bytes: 583 units each, the read and the rewrite, and CLAIM's base), each bill its own: as many as the
// walk budget holds taken, one more refused (bad-blk-walk-units, 100); below the switch all are taken. Pooled, from the
// switch the template holds as many as the budget does and connects, the next holds the last, and nothing is left in
// the pool.
BOOST_AUTO_TEST_CASE(block_cost_bill_record_budget)
{
    struct HeightScope {
        const int n = Params().GetConsensus().nFamilyRuleHeight;
        ~HeightScope() { UpdateFamilyRuleHeight(n); }
    } restore;
    struct StandardScope {
        const bool f = fRequireStandard;
        StandardScope() { fRequireStandard = false; }
        ~StandardScope() { fRequireStandard = f; }
    } standard;
    MineEmpty(2);
    const uint64_t nRecord = 11 * (BILL_READ_UNITS + BILL_WRITE_UNITS),
                   nEach = nRecord + GetOpRule(TRANSACTION_BILL_VERSION, BILL_OP_CLAIM).nBaseWalkUnits;
    const size_t nFit = MAX_BLOCK_WALK_UNITS / nEach, nBills = nFit + 1;
    BOOST_REQUIRE(nFit * 2 > nBills && nFit <= 1652U);
    std::vector<CTransactionRef> vClaim;
    for (size_t k = 0; k < nBills; k++) {
        CKey keyHolder;
        COutPoint outTitle;
        const CBill bill = SeedBill(62000 + (uint32_t)k, 46, MAX_BILL_BODY_BYTES, keyHolder, outTitle, true);
        if (k == 0)
            BOOST_REQUIRE_EQUAL(BillRecordUnits(&bill), nRecord);
        vClaim.push_back(ClaimBill(bill, keyHolder));
    }
    auto fnVerdict = [&](const std::vector<CTransactionRef>& vtx, int* pnScore) {
        const CBlock block = NextBlock(vtx);
        LOCK(cs_main);
        CValidationState state;
        if (TestBlockValidity(state, Params(), block, chainActive.Tip(), true, false))
            return std::string();
        state.IsInvalid(*pnScore);
        return state.GetRejectReason();
    };
    const std::vector<CTransactionRef> vFirst(vClaim.begin(), vClaim.end() - 1);
    int nScore = 0;
    UpdateFamilyRuleHeight(Consensus::FAMILY_RULE_HEIGHT_NEVER);
    BOOST_CHECK_EQUAL(fnVerdict(vClaim, &nScore), "");
    {
        LOCK(cs_main);
        UpdateFamilyRuleHeight(chainActive.Height() + 1);
    }
    BOOST_CHECK_EQUAL(fnVerdict(vClaim, &nScore), "bad-blk-walk-units");
    BOOST_CHECK_EQUAL(nScore, 100);
    BOOST_CHECK_EQUAL(fnVerdict(vFirst, &nScore), "");

    // The pool
    for (const CTransactionRef& tx : vClaim) {
        LOCK(cs_main);
        CValidationState state;
        BOOST_REQUIRE_MESSAGE(AcceptToMemoryPool(mempool, state, tx, nullptr, nullptr, true /* bypass_limits */, 0),
                              "a CLAIM wasn't pooled: " + FormatStateMessage(state));
    }
    std::set<uint256> setMined;
    for (int nBlock = 0; nBlock < 4 && mempool.size() > 0; nBlock++) {
        CBlock block;
        std::string strError;
        BOOST_REQUIRE_MESSAGE(BlockAssembler(Params()).GenerateBMMBlock(block, strError, nullptr,
            std::vector<CMutableTransaction>(), uint256(), CScript() << OP_TRUE), strError);
        BOOST_CHECK_EQUAL(block.vtx.size() - 1, nBlock == 0 ? nFit : 1U);
        int nBefore = 0;
        {
            LOCK(cs_main);
            nBefore = chainActive.Height();
            block.nTime = chainActive.Tip()->GetMedianTimePast() + 1;
            block.hashMerkleRoot = BlockMerkleRoot(block);
        }
        for (size_t i = 1; i < block.vtx.size(); i++)
            setMined.insert(block.vtx[i]->GetHash());
        sidechain_test::ProcessBlockWithoutMainchain(std::make_shared<const CBlock>(block));
        LOCK(cs_main);
        BOOST_REQUIRE_MESSAGE(chainActive.Height() == nBefore + 1, "a template didn't connect");
    }
    BOOST_CHECK_EQUAL(setMined.size(), nBills);
    BOOST_CHECK_EQUAL(mempool.size(), 0U);
}

// A bill ISSUE reads its reference house's header alone, through the views the whole read takes (the block's stage,
// its new houses, the house DB): with a TOPUP of that house earlier in the block (the staged record), after it, and
// alone (the house DB), the block is valid, the header read agrees with the whole record's (-checkstages, txdb.h
// CheckHouseHeaderRead, on in the unit tests) and the walk units charge the reference house nothing.
BOOST_AUTO_TEST_CASE(block_cost_header_reads_house_op_first)
{
    MineEmpty(2);
    struct Restore {
        const int n = Params().GetConsensus().nFamilyRuleHeight;
        const uint64_t nRate = g_nHouseRateTestOverride;
        ~Restore()
        {
            UpdateFamilyRuleHeight(n);
            g_nHouseRateTestOverride = nRate;
        }
    } restore;
    g_nHouseRateTestOverride = 0;
    const uint32_t nID = 2911;
    CHouse h;
    {
        LOCK(cs_main);
        COutPoint outPledge;
        std::vector<COutPoint> vChange;
        h = SeedHouse(nID, 0, false, 0, 0, 20, outPledge, vChange);
        SeedRate(nID);
        UpdateFamilyRuleHeight(chainActive.Height() + 1);
    }
    MineEmpty(1);   // the rate in effect
    BOOST_REQUIRE(HousePartnersBytes(h) > 1024);
    const CKey drawer = BcKey(29, 1), acceptor = BcKey(29, 2), holder = BcKey(29, 3);
    CTransactionRef txTopup, txIssue, txIssueAlone;
    {
        LOCK(cs_main);
        BOOST_REQUIRE(phousetree->GetHouse(nID, h));
        txTopup = Topup(h, 9701);
        txIssue = BillIssueNaming(h, drawer, acceptor, holder, 1);
        txIssueAlone = BillIssueNaming(h, drawer, acceptor, holder, 2);
    }
    const std::function<bool(uint32_t, CHouse&)> fnAtStart = [](uint32_t n, CHouse& x) {
        return phousetree->GetHouse(n, x);
    };
    for (int nOrder = 0; nOrder < 3; nOrder++) {
        const std::vector<CTransactionRef> vtx = nOrder == 0 ? std::vector<CTransactionRef>{txTopup, txIssue}
                                               : nOrder == 1 ? std::vector<CTransactionRef>{txIssue, txTopup}
                                                             : std::vector<CTransactionRef>{txIssueAlone};
        const CBlock block = NextBlock(vtx);
        LOCK(cs_main);
        phousetree->ClearHouseCache();
        CValidationState state;
        BOOST_CHECK_MESSAGE(TestBlockValidity(state, Params(), block, chainActive.Tip(), true, false),
                            strprintf("order %d: %s", nOrder, FormatStateMessage(state)));
        BlockWalkMeter meter(chainActive.Height() + 1, fnAtStart, [](uint32_t) { return (uint64_t)0; }, NoBills, true);
        uint64_t nIssueUnits = 0;
        for (const CTransactionRef& tx : vtx) {
            const uint64_t n = meter.Add(*tx);
            if (tx->nVersion == TRANSACTION_BILL_VERSION)
                nIssueUnits = n;
        }
        // Its new record's write alone (one KiB) and its base, nothing for the reference house
        BOOST_CHECK_MESSAGE(nIssueUnits == BILL_WRITE_UNITS + BcBase(*txIssue),
                            strprintf("order %d: the ISSUE's walk units %u", nOrder, nIssueUnits));
    }
    // The ISSUE connected: the record it wrote is the size BillIssueRecordBytes gives
    {
        const CBlock block = NextBlock({txIssueAlone});
        sidechain_test::ProcessBlockWithoutMainchain(std::make_shared<const CBlock>(block));
        LOCK(cs_main);
        BOOST_REQUIRE(chainActive.Tip()->GetBlockHash() == block.GetHash());
        BillIssue issue;
        BOOST_REQUIRE(DecodeBillPayload(txIssueAlone->vchBillPayload, issue));
        uint32_t nNew = 0;
        BOOST_REQUIRE(pbilltree->GetBillIDByHash(BillIDFromBody(issue.vchEncryptedBody), nNew));
        CBill stored;
        BOOST_REQUIRE(pbilltree->GetBill(nNew, stored));
        BOOST_CHECK_EQUAL(BillIssueRecordBytes(issue), BillRecordBytes(stored));
        BOOST_CHECK_EQUAL(BillIssueWriteUnits(*txIssueAlone), BILL_WRITE_UNITS);
        issue.vchEncryptedBody.assign(MAX_BILL_BODY_BYTES, 0xb0);   // the largest body: 5 KiB
        BOOST_CHECK_EQUAL((BillIssueRecordBytes(issue) + 1023) / 1024, 5U);
        CMutableTransaction mtx(*txIssueAlone);
        mtx.vchBillPayload = BcEnc(issue);
        BOOST_CHECK_EQUAL(BillIssueWriteUnits(CTransaction(mtx)), 5 * BILL_WRITE_UNITS);
        mtx.vchBillPayload.resize(10);   // doesn't decode
        BOOST_CHECK_EQUAL(BillIssueWriteUnits(CTransaction(mtx)), 0U);
        BOOST_CHECK_EQUAL(BillIssueWriteUnits(*txTopup), 0U);
    }
    // A header read of a house the DB doesn't hold finds nothing, as the whole read does.
    LOCK(cs_main);
    CHouseHeader none;
    BOOST_CHECK(!phousetree->GetHouseHeader(nID + 1, none));
    CHouse noneWhole;
    BOOST_CHECK(!phousetree->GetHouse(nID + 1, noneWhole));
}

// A house staged by its header alone: the stage answers its header, refuses a stale copy, refuses the whole record of a
// house staged by its header (and the header alone of one staged whole), and the block writes its 'D', its indexes and
// its lists' changes, and no key of its partner record.
BOOST_AUTO_TEST_CASE(block_cost_header_stage_writes_the_header_alone)
{
    const uint32_t nID = 2921, nOther = 2922;
    LOCK(cs_main);
    COutPoint outPledge;
    std::vector<COutPoint> vChange;
    const CHouse h = SeedHouse(nID, 0, false, 2, 0, 30, outPledge, vChange);
    SeedHouse(nOther, 0, false, 0, 0, 0, outPledge, vChange);
    BOOST_REQUIRE(HousePartnersBytes(h) > 2 * SIDEDB_CHUNK_BYTES);
    HouseBlockStage stage;
    CValidationState state;
    CHouseHeader header;
    BOOST_CHECK(!stage.GetHeader(nID, header));
    BOOST_REQUIRE(phousetree->GetHouseHeader(nID, header));
    BOOST_CHECK_EQUAL(header.nStageBase, 0U);
    const CHouseHeader headerStart = header;
    header.nTokenClaims += 3;
    header.EscrowListAdd(HOUSE_ESCROW_LIST_CHANGE, COutPoint(uint256S("c0ffee"), 7));
    BOOST_REQUIRE(stage.StageHeader(header, uint256(), state));
    CHouseHeader again;
    BOOST_REQUIRE(stage.GetHeader(nID, again));
    BOOST_CHECK_EQUAL(again.nTokenClaims, headerStart.nTokenClaims + 3);
    BOOST_CHECK_EQUAL(again.nStageBase, 1U);
    BOOST_CHECK(again.EscrowListed(HOUSE_ESCROW_LIST_CHANGE, COutPoint(uint256S("c0ffee"), 7)));
    CHouse whole;
    BOOST_CHECK(!stage.Get(nID, whole));   // no whole record staged
    BOOST_CHECK(!stage.StageHeader(headerStart, uint256(), state));   // stale: built on the block's start
    BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-house-stale-base");
    CValidationState state2;
    BOOST_REQUIRE(phousetree->GetHouse(nID, whole));
    BOOST_CHECK(!stage.Stage(whole, uint256(), state2));   // whole after the header alone
    CValidationState state3;
    CHouse other;
    BOOST_REQUIRE(phousetree->GetHouse(nOther, other));
    BOOST_REQUIRE(stage.Stage(other, uint256(), state3));
    CHouseHeader otherHeader;
    BOOST_REQUIRE(stage.GetHeader(nOther, otherHeader));   // its staged record's header
    BOOST_CHECK(!stage.StageHeader(otherHeader, uint256(), state3));   // the header alone after the whole record
    const std::vector<CHouseHeader> vHeader = stage.HeaderRecords();
    BOOST_REQUIRE_EQUAL(vHeader.size(), 1U);
    BOOST_REQUIRE_EQUAL(stage.Records().size(), 1U);
    SideDBBlockUndo writes;
    BOOST_REQUIRE(phousetree->BlockEffectsWrites({}, vHeader, nullptr, nullptr, nullptr, writes));
    const std::string strPartners = HouseDB::PartnersRecordKey(nID);
    std::string strHeaderKey = strPartners;
    strHeaderKey[0] = 'D';
    size_t nPartnerKeys = 0, nHeaderKeys = 0, nListKeys = 0;
    for (const SideDBBlockUndo::Before& b : writes.vBefore) {
        if (b.strKey.find(strPartners) <= 1)
            nPartnerKeys++;
        if (b.strKey.size() <= strHeaderKey.size() + 1 && b.strKey.find(strHeaderKey) <= 1)
            nHeaderKeys++;
        if (b.fPresent && b.strKey.find(strprintf("%c", 'O')) <= 1)
            nListKeys++;
    }
    BOOST_CHECK_EQUAL(nPartnerKeys, 0U);
    BOOST_CHECK_EQUAL(nHeaderKeys, 1U);
    BOOST_CHECK_EQUAL(nListKeys, 1U);
    BOOST_CHECK_EQUAL(writes.vBefore.size(), 4U);   // 'D', the hash and class indexes, the list's added coin
}

// Condition 1: each op's charge has a maximum below the budget. At the largest records the rules allow (64 partners
// of 64 pledges, 4,096; 4,096 tranches; each partner's merged coin of 128 parts; each escrow list at the cap, 16,384;
// a ledger of one lapse window's clock values, 12,961): CLOSE and the insolvent RECLAIM at a failed house with no
// snapshot (both walks and the partner record's rewrite), the snapshot's four other ops, SWAP_CLAIM there (the snapshot,
// the partner record and the ledger write), SWAP_PAY, TOPUP, ADMIT and EXIT, each also paying the partner record's read
// once (the house named); and settle NETs at 12,961 a house: the relay policy's most houses, and the most that fit.
// Each also pays its row's and per-entry charges; CLOSE, WINDDOWN and the insolvent RECLAIM, which walk both lists, fit
// only once ESCROW_MERGEs have shrunk lists at the cap. Each that fits the budget also fits the signature-check count
// with a whole tx's checks beside it (UNITS_WALK a walk unit), so the count never keeps a pooled tx out of every block.
BOOST_AUTO_TEST_CASE(block_cost_largest_ops_fit_an_empty_block)
{
    const uint32_t nID = 1901;
    const uint64_t P = (uint64_t)MAX_HOUSE_PARTNERS * MAX_HOUSE_PLEDGE_OUTPOINTS, L = 2 * HOUSE_ESCROW_LIST_MAX, E = 12961;
    BOOST_REQUIRE_EQUAL(P, 4096U);
    BOOST_REQUIRE_EQUAL(HOUSE_ESCROW_LIST_MAX, 16384U);
    CHouse hBig;
    {
        LOCK(cs_main);
        COutPoint outPledge;
        std::vector<COutPoint> vChange;
        hBig = SeedHouse(nID, 2, false, 0, 0, MAX_HOUSE_PARTNERS - 1, outPledge, vChange);
        while (hBig.vPartner[0].vOutPledge.size() < MAX_HOUSE_PLEDGE_OUTPOINTS)
            hBig.vPartner.Edit(0).vOutPledge.push_back(NewOut());
        hBig.escrowList[HOUSE_ESCROW_LIST_CHANGE].nCount = HOUSE_ESCROW_LIST_MAX;
        hBig.escrowList[HOUSE_ESCROW_LIST_RESERVE].nCount = HOUSE_ESCROW_LIST_MAX;
        std::vector<CEscrowTranche>& vTranche = hBig.vEscrowTranche.Edit();
        while (vTranche.size() < P)
            vTranche.emplace_back((uint32_t)(vTranche.size() % MAX_HOUSE_PARTNERS), HOUSE_MIN_PLEDGE, 1u);
        for (size_t i = 0; i < hBig.vPartner.size(); i++) {
            HousePartner& p = hBig.vPartner.Edit(i);
            p.outMerged = NewOut();
            p.amountMergedFounding = HOUSE_MIN_PLEDGE;
            for (uint32_t k = 0; k < MAX_HOUSE_PLEDGE_PARTS; k++)
                p.vMergedPart.emplace_back(1 + k, HOUSE_MIN_PLEDGE);
        }
    }
    const int nHeight = chainActive.Height() + 1;
    BOOST_REQUIRE_EQUAL(HouseEffectiveStatus(hBig, nHeight), HOUSE_STATUS_INSOLVENT);
    BOOST_REQUIRE(hBig.status != HOUSE_STATUS_INSOLVENT);   // no snapshot taken
    auto fnHouse = [&](uint32_t n, CHouse& h) {
        if (n != nID)
            return false;
        h = hBig;
        return true;
    };
    auto fnEntries = [&](uint32_t) { return E; };
    const std::vector<unsigned char> vchTail(40, 0);
    auto Op = [&](int nVersion, uint8_t nOp) {
        std::vector<unsigned char> v = BcIds({nID});
        v.insert(v.end(), vchTail.begin(), vchTail.end());
        return BcOp(nVersion, nOp, v);
    };
    auto Charge = [&](const CTransaction& tx) {
        BlockWalkMeter meter(nHeight, fnHouse, fnEntries, NoBills, true);
        return meter.Add(tx);
    };
    const uint64_t nWalls = P + L + 1, nSnapshot = 2 * P + L + 91 + 1, nLedger = BcRead(E),
                   nWrite = BcWrite(E) + BcStore(E);   // a ledger rewriter alone in a block: its rewrite and store
    BOOST_REQUIRE_EQUAL(nLedger, 2233U);
    BOOST_REQUIRE_EQUAL(nWrite, SHORTFALL_LEDGER_BLOCK_READ_UNITS + 203 * (SHORTFALL_LEDGER_WRITE_UNITS +
                                                                           SHORTFALL_LEDGER_STORE_UNITS));
    // The partner record as counted: 28 + 64 x 109 + 4,096 x 36 + 4,096 x 16 + 8,192 x 12 = 318,300 bytes, 311 KiB
    // Every op below names the house: its partner record read (nRead), once; a rewrite (nPartners) more
    const uint64_t nPartners = HousePartnersWriteUnits(&hBig), nRead = HousePartnersReadUnits(&hBig);
    BOOST_REQUIRE_EQUAL(HousePartnersBytes(hBig), 318300U);
    BOOST_REQUIRE_EQUAL(nPartners, 311 * HOUSE_PARTNERS_WRITE_UNITS);
    BOOST_REQUIRE_EQUAL(nRead, 3110U);
    std::vector<unsigned char> vchPledgeMerge = BcIds({nID});
    vchPledgeMerge.push_back(HOUSE_ESCROW_LIST_PLEDGE);
    struct Row { const char* psz; CTransaction tx; uint64_t nWant; bool fWalksLists; };
    const std::vector<Row> vRow = {
        {"CLOSE", Op(TRANSACTION_HOUSE_VERSION, HOUSE_OP_CLOSE), nWalls + nSnapshot + nPartners + nLedger + nRead, true},
        {"RECLAIM (insolvent)", Op(TRANSACTION_HOUSE_VERSION, HOUSE_OP_RECLAIM),
         nWalls + nSnapshot + nPartners + nLedger + nRead, true},
        {"WINDDOWN", Op(TRANSACTION_HOUSE_VERSION, HOUSE_OP_WINDDOWN), nWalls + nPartners + nLedger + nRead, true},
        {"note CLAIM", Op(TRANSACTION_NOTE_VERSION, NOTE_OP_CLAIM), nSnapshot + nPartners + nLedger + nRead, false},
        {"TOKEN_COLLECT", Op(TRANSACTION_NOTE_VERSION, NOTE_OP_TOKEN_COLLECT),
         nSnapshot + nPartners + nLedger + nRead, false},
        {"CLAIM_COLLECT", Op(TRANSACTION_NOTE_VERSION, NOTE_OP_CLAIM_COLLECT),
         nSnapshot + nPartners + nLedger + nRead, false},
        {"deposit CLAIM", Op(TRANSACTION_DEPOSIT_VERSION, DEPOSIT_OP_CLAIM),
         nSnapshot + nPartners + nLedger + nRead, false},
        {"SWAP_CLAIM", Op(TRANSACTION_NOTE_VERSION, NOTE_OP_SWAP_CLAIM),
         nSnapshot + nPartners + nLedger + nWrite + nRead, false},
        {"SWAP_PAY", Op(TRANSACTION_NOTE_VERSION, NOTE_OP_SWAP_PAY), nLedger + nWrite + nRead, false},
        {"pledge MERGE", BcOp(TRANSACTION_HOUSE_VERSION, HOUSE_OP_ESCROW_MERGE, vchPledgeMerge),
         1 + 64 * 4 + BcCeil64(P + 1) + nPartners + nLedger + nRead, false},
        {"TOPUP", Op(TRANSACTION_HOUSE_VERSION, HOUSE_OP_TOPUP), nPartners + nLedger + nRead, false},
        {"ADMIT", Op(TRANSACTION_HOUSE_VERSION, HOUSE_OP_ADMIT), nPartners + nLedger + nRead, false},
        {"EXIT", Op(TRANSACTION_HOUSE_VERSION, HOUSE_OP_EXIT), nPartners + nLedger + nRead, false},
    };
    // Each also pays its row's and per-entry charges (BcRowTerms) and its house's header group (BcHeaders). The three
    // that walk both lists pay ESCROW_LIST_WALK_UNITS a listed coin where their row may spend escrow at the height
    // (WINDDOWN only from the family switch): at lists of 16,384 each they don't fit an empty block until
    // permissionless ESCROW_MERGEs shrink the lists (standard transactions stop near 2,430 entries); at 1,215 a list
    // they fit.
    for (const Row& r : vRow) {
        const uint64_t n = Charge(r.tx);
        const bool fOver = r.fWalksLists && OpMaySpendHouseEscrow(GetOpRule(r.tx), nHeight);
        BOOST_CHECK_EQUAL(n, r.nWant + BcHeaders(r.tx) + BcRowTerms(r.tx, nHeight, fnHouse));
        BOOST_CHECK_MESSAGE((n <= MAX_BLOCK_WALK_UNITS) == !fOver, strprintf("%s: %u units", r.psz, n));
        if (n <= MAX_BLOCK_WALK_UNITS)
            BOOST_CHECK(UNITS_WALK * n + MAX_TX_CHECK_UNITS <= MAX_BLOCK_CHECK_UNITS);
        BOOST_TEST_MESSAGE("block cost: the largest " << r.psz << " is " << n << " walk units of "
                           << MAX_BLOCK_WALK_UNITS);
    }
    {
        const CHouse hFull = hBig;
        hBig.escrowList[HOUSE_ESCROW_LIST_CHANGE].nCount = 1215;
        hBig.escrowList[HOUSE_ESCROW_LIST_RESERVE].nCount = 1215;
        for (const Row& r : vRow) {
            if (!r.fWalksLists)
                continue;
            const uint64_t n = Charge(r.tx);
            BOOST_CHECK_MESSAGE(n <= MAX_BLOCK_WALK_UNITS, strprintf("%s at lists of 1,215: %u units", r.psz, n));
            BOOST_CHECK(UNITS_WALK * n + MAX_TX_CHECK_UNITS <= MAX_BLOCK_CHECK_UNITS);
            BOOST_TEST_MESSAGE("block cost: " << r.psz << " at lists of 1,215 is " << n << " walk units");
        }
        hBig = hFull;
    }
    BOOST_CHECK_EQUAL(nWalls + nSnapshot + nPartners + nLedger + nRead, 98499U);
    // Settle NETs at 12,961 entries a house: the policy's 100 houses, and the most that fit (a NET has no consensus cap
    // on houses: past that it doesn't fit an empty block)
    auto NetOf = [](uint64_t nHouses) {
        std::vector<uint32_t> vID;
        for (uint64_t k = 0; k < nHouses; k++)
            vID.push_back(5000 + (uint32_t)k);
        return BcNet(vID);
    };
    const uint64_t nEachHouse = nLedger + SETTLE_HOUSE_UNITS + HOUSE_HEADER_WRITE_UNITS;   // with its header group
    auto WantNet = [&](uint64_t nHouses) { return BcBase(NetOf(nHouses)) + nHouses * nEachHouse; };
    uint64_t nFit = (MAX_BLOCK_WALK_UNITS - GetOpRule(TRANSACTION_SETTLE_VERSION, SETTLE_OP_NET).nBaseWalkUnits) /
                    nEachHouse;
    while (nFit > 0 && WantNet(nFit) > MAX_BLOCK_WALK_UNITS)   // the tx's walk units a KiB
        nFit--;
    BOOST_REQUIRE(nFit >= MAX_SETTLE_NET_HOUSES_POLICY);
    for (uint64_t nHouses : {(uint64_t)MAX_SETTLE_NET_HOUSES_POLICY, nFit, nFit + 1}) {
        const uint64_t n = Charge(NetOf(nHouses));
        BOOST_CHECK_EQUAL(n, WantNet(nHouses));
        BOOST_CHECK_EQUAL(n <= MAX_BLOCK_WALK_UNITS, nHouses <= nFit);
        if (n <= MAX_BLOCK_WALK_UNITS)
            BOOST_CHECK(UNITS_WALK * n + MAX_TX_CHECK_UNITS <= MAX_BLOCK_CHECK_UNITS);
        BOOST_TEST_MESSAGE("block cost: a settle NET of " << nHouses << " houses at 12,961 entries is " << n
                           << " walk units");
    }
}

// The ledger charge at the budget's edge, from the family switch: six CLOSEs, each at a house of 63 dead partners and as
// many dead RESERVE entries as bring the six near the budget, and one ESCROW_MERGE at a house of one partner whose
// block-start ledger takes the rest to within one ledger unit (10): taken; at one holding one entry more (10 units
// more): refused (bad-blk-walk-units, 100). Below the switch both are taken. Pooled with the merge at the larger
// ledger, the template (charged from the tip's ledgers) holds the six CLOSEs and then the merge, and both blocks
// connect. Each figure is the meter's, so the charges' rates and the rows' bases can change under it.
BOOST_AUTO_TEST_CASE(block_cost_ledger_charge_budget)
{
    struct HeightScope {
        const int n = Params().GetConsensus().nFamilyRuleHeight;
        ~HeightScope() { UpdateFamilyRuleHeight(n); }
    } restore;
    struct StandardScope {
        const bool f = fRequireStandard;
        StandardScope() { fRequireStandard = false; }   // as on this chain's mainnet
        ~StandardScope() { fRequireStandard = f; }
    } standard;
    const uint32_t nNoCure = 2;
    MineEmpty((int)(nNoCure + Params().GetConsensus().nInsolventClaimWindow) - chainActive.Height() + 2);
    const size_t nDeadPartners = MAX_HOUSE_PARTNERS - 1, nCloses = 6;
    const uint32_t nTaken = 2201, nRefused = 2202;
    // The meter at the next height from the tip's houses and ledgers, over vtx in order
    auto Charge = [&](const std::vector<CTransactionRef>& vtx) {
        LOCK(cs_main);
        CUnitsView tip(punitsdb.get());
        BlockWalkMeter meter(chainActive.Height() + 1, [](uint32_t n, CHouse& hh) { return phousetree->GetHouse(n, hh); },
                             [&tip](uint32_t n) { return ShortfallLedgerEntries(tip, n); }, NoBills, true);
        for (const CTransactionRef& tx : vtx)
            meter.Add(*tx);
        return meter.Total();
    };
    std::vector<CTransactionRef> vClose;
    std::vector<CTransactionRef> vTaken, vRefused;
    {
        LOCK(cs_main);
        // A probe CLOSE with no dead entries sizes the lists: each dead RESERVE entry adds its walk (1) and its list
        // walk (ESCROW_LIST_WALK_UNITS), and the six leave about 2,500 for the merge and its ledger
        COutPoint outPledge;
        std::vector<COutPoint> vChange;
        const CHouse hProbe = SeedHouse(2099, nNoCure, true, 2, 0, nDeadPartners, outPledge, vChange);
        const uint64_t nProbe = Charge({MakeTransactionRef(Close(hProbe, outPledge, vChange))});
        const uint64_t nPerEntry = 1 + ESCROW_LIST_WALK_UNITS;
        BOOST_REQUIRE(nProbe * nCloses < MAX_BLOCK_WALK_UNITS - 2500);
        const size_t nList = (size_t)(((MAX_BLOCK_WALK_UNITS - 2500) / nCloses - nProbe) / nPerEntry);
        BOOST_REQUIRE(nList + 2 <= HOUSE_ESCROW_LIST_MAX);
        for (uint32_t k = 0; k < nCloses; k++) {
            const CHouse h = SeedHouse(2100 + k, nNoCure, true, 2, nList, nDeadPartners, outPledge, vChange);
            vClose.push_back(MakeTransactionRef(Close(h, outPledge, vChange)));
            BOOST_REQUIRE_EQUAL(Charge({vClose.back()}), nProbe + nList * nPerEntry);
        }
        for (const uint32_t nID : {nTaken, nRefused}) {
            const CHouse h = SeedHouse(nID, 0, false, 2, 0, 0, outPledge, vChange);
            HouseEscrowMerge m;
            m.nHouseID = nID;
            m.nList = HOUSE_ESCROW_LIST_CHANGE;
            CMutableTransaction mtx;
            mtx.nVersion = TRANSACTION_HOUSE_VERSION;
            mtx.nHouseOp = HOUSE_OP_ESCROW_MERGE;
            mtx.vchHousePayload = BcEnc(m);
            mtx.vin.push_back(CTxIn(vChange[0]));
            mtx.vin.push_back(CTxIn(vChange[1]));
            mtx.vin.push_back(CTxIn(Fund()));   // its fee
            mtx.vout.emplace_back(2 * COIN, HouseEscrowScript(h.houseID));
            mtx.vout.emplace_back(COIN - OP_FEE, BcP2PKH(0x4d));
            SignOwned(mtx);
            (nID == nTaken ? vTaken : vRefused).push_back(MakeTransactionRef(std::move(mtx)));
        }
    }
    auto With = [&](const std::vector<CTransactionRef>& vMerge) {
        std::vector<CTransactionRef> vtx(vClose);
        vtx.insert(vtx.end(), vMerge.begin(), vMerge.end());
        return vtx;
    };
    // Before the merges' houses hold a ledger: the ledger then takes the rest to within one ledger unit
    const uint64_t nNoLedger = Charge(With(vTaken));
    BOOST_REQUIRE_EQUAL(Charge(With(vRefused)), nNoLedger);
    BOOST_REQUIRE(nNoLedger + SHORTFALL_LEDGER_BLOCK_READ_UNITS + 10 <= MAX_BLOCK_WALK_UNITS);
    const size_t nTakenEntries =
        64 * (size_t)((MAX_BLOCK_WALK_UNITS - nNoLedger - SHORTFALL_LEDGER_BLOCK_READ_UNITS) / 10);
    const size_t nRefusedEntries = nTakenEntries + 1;
    // The two ledgers, as connected blocks leave them
    {
        LOCK(cs_main);
        CUnitsView v(punitsdb.get());
        for (const auto& e : {std::make_pair(nTaken, nTakenEntries), std::make_pair(nRefused, nRefusedEntries)}) {
            CShortfallLedger led;
            led.vEntry.reserve(e.second);
            for (size_t i = 0; i < e.second; i++)
                led.vEntry.emplace_back((int64_t)(1 + i), (uint64_t)1);
            v.Put(ShortfallLedgerKey(e.first), led);
        }
        std::map<UnitsKey, UnitsSlot> mapChange, mapBefore;
        v.GetChanges(mapChange, mapBefore);
        BOOST_REQUIRE(SideDBTestAccess::WriteBlock(*punitsdb, mapChange, mapBefore, chainActive.Tip()->GetBlockHash()));
        CUnitsView tip(punitsdb.get());
        BOOST_REQUIRE_EQUAL(ShortfallLedgerEntries(tip, nTaken), nTakenEntries);
        BOOST_REQUIRE_EQUAL(ShortfallLedgerEntries(tip, nRefused), nRefusedEntries);
    }
    const uint64_t nAtTaken = Charge(With(vTaken));
    BOOST_REQUIRE_EQUAL(nAtTaken, nNoLedger + BcRead(nTakenEntries));
    BOOST_REQUIRE(nAtTaken <= MAX_BLOCK_WALK_UNITS && nAtTaken + 10 > MAX_BLOCK_WALK_UNITS);
    BOOST_REQUIRE_EQUAL(Charge(With(vRefused)), nAtTaken + 10);
    auto fnVerdict = [&](const std::vector<CTransactionRef>& vMerge, int* pnScore) {
        std::vector<CTransactionRef> vtx(vClose);
        vtx.insert(vtx.end(), vMerge.begin(), vMerge.end());
        const CBlock block = NextBlock(vtx);
        LOCK(cs_main);
        CValidationState state;
        if (TestBlockValidity(state, Params(), block, chainActive.Tip(), true, false))
            return std::string();
        state.IsInvalid(*pnScore);
        return state.GetRejectReason();
    };
    int nScore = 0;
    UpdateFamilyRuleHeight(Consensus::FAMILY_RULE_HEIGHT_NEVER);
    BOOST_CHECK_EQUAL(fnVerdict(vTaken, &nScore), "");
    BOOST_CHECK_EQUAL(fnVerdict(vRefused, &nScore), "");
    UpdateFamilyRuleHeight(chainActive.Height() + 1);
    BOOST_CHECK_EQUAL(fnVerdict(vTaken, &nScore), "");
    BOOST_CHECK_EQUAL(fnVerdict(vRefused, &nScore), "bad-blk-walk-units");
    BOOST_CHECK_EQUAL(nScore, 100);

    // The pool: the CLOSEs and one merge at the larger ledger
    std::vector<CTransactionRef> vPool(vClose);
    vPool.push_back(vRefused[0]);
    for (const CTransactionRef& tx : vPool) {
        LOCK(cs_main);
        CValidationState state;
        BOOST_REQUIRE_MESSAGE(AcceptToMemoryPool(mempool, state, tx, nullptr, nullptr, true /* bypass_limits */, 0),
                              "an op wasn't pooled: " + FormatStateMessage(state));
    }
    std::set<uint256> setMined;
    for (int nBlock = 0; nBlock < 4 && mempool.size() > 0; nBlock++) {
        CBlock block;
        std::string strError;
        BOOST_REQUIRE_MESSAGE(BlockAssembler(Params()).GenerateBMMBlock(block, strError, nullptr,
            std::vector<CMutableTransaction>(), uint256(), CScript() << OP_TRUE), strError);
        BOOST_CHECK_EQUAL(block.vtx.size() - 1, nBlock == 0 ? vPool.size() - 1 : 1U);
        int nBefore = 0;
        {
            LOCK(cs_main);
            block.nTime = chainActive.Tip()->GetMedianTimePast() + 1;
            block.hashMerkleRoot = BlockMerkleRoot(block);
            nBefore = chainActive.Height();
        }
        for (size_t i = 1; i < block.vtx.size(); i++)
            setMined.insert(block.vtx[i]->GetHash());
        sidechain_test::ProcessBlockWithoutMainchain(std::make_shared<const CBlock>(block));
        LOCK(cs_main);
        BOOST_REQUIRE_MESSAGE(chainActive.Height() == nBefore + 1, "a template didn't connect");
    }
    BOOST_CHECK_EQUAL(setMined.size(), vPool.size());
    BOOST_CHECK_EQUAL(mempool.size(), 0U);
}

// The read guard: inside ConnectBlock's scopes, a block-start ledger read of a house the block's walk units haven't
// named is a miss (asserted under -checkstages, turned off here to count it, the read still served); a named house's
// read, and a so-far read, aren't.
BOOST_AUTO_TEST_CASE(block_cost_ledger_read_guard)
{
    LOCK(cs_main);
    const int64_t L = 60;
    CUnitsView start(nullptr), sofar(nullptr);
    CShortfallLedger led;
    led.vEntry = {{100, 5}, {150, 7}};
    start.Put(ShortfallLedgerKey(7), led);
    start.Put(ShortfallLedgerKey(8), led);
    sofar.Put(ShortfallLedgerKey(8), led);
    ReadViewScope views(&sofar, &start);
    ShortfallLedgerBlockScope block;
    std::set<uint32_t> setCharged{7};
    struct NoAssert {
        const bool f = g_fCheckStages;
        NoAssert() { g_fCheckStages = false; }
        ~NoAssert() { g_fCheckStages = f; }
    } noAssert;
    const uint64_t n0 = ShortfallLedgerChargeMisses();
    {
        ShortfallLedgerChargedScope guard(&setCharged);
        BOOST_CHECK_EQUAL(HouseLiveShortfallMgForChecks(ReadView::BlockStart, 7, 150, L), 12U);
        BOOST_CHECK_EQUAL(ShortfallLedgerChargeMisses(), n0);
        BOOST_CHECK_EQUAL(HouseLiveShortfallMgForChecks(ReadView::BlockStart, 8, 150, L), 12U);
        BOOST_CHECK_EQUAL(ShortfallLedgerChargeMisses(), n0 + 1);
        BOOST_CHECK_EQUAL(HouseLiveShortfallMgForChecks(ReadView::SoFar, 8, 150, L), 12U);
        BOOST_CHECK_EQUAL(ShortfallLedgerChargeMisses(), n0 + 1);
        setCharged.insert(8);
        BOOST_CHECK_EQUAL(HouseLiveShortfallMgForChecks(ReadView::BlockStart, 8, 150, L), 12U);
        BOOST_CHECK_EQUAL(ShortfallLedgerChargeMisses(), n0 + 1);
    }
    // No guard open: none counted
    BOOST_CHECK_EQUAL(HouseLiveShortfallMgForChecks(ReadView::BlockStart, 9, 150, L), 0U);
    BOOST_CHECK_EQUAL(ShortfallLedgerChargeMisses(), n0 + 1);
}

// The bill record read guard, as the house record's: inside its scope a bill record read (BillDB::GetBill) of a bill
// not in the charged set is a miss (its line kept here under -checkstages); a charged bill's read isn't, nor one inside
// a nested scope with no set, nor one with no scope open.
BOOST_AUTO_TEST_CASE(block_cost_bill_read_guard)
{
    std::vector<std::string> vKept;
    LOCK(cs_main);
    BOOST_REQUIRE(g_fCheckStages && g_fHousePartnersChargeMissesKept);
    BillChargeMissesTake(vKept);
    std::set<uint32_t> setCharged{7};
    const uint64_t n0 = BillChargeMisses();
    CBill b;
    {
        BillsChargedScope guard(&setCharged);
        pbilltree->GetBill(7, b);
        BOOST_CHECK_EQUAL(BillChargeMisses(), n0);
        pbilltree->GetBill(8, b);
        BOOST_CHECK_EQUAL(BillChargeMisses(), n0 + 1);
        {
            BillsChargedScope meter(nullptr);
            pbilltree->GetBill(9, b);
            BOOST_CHECK_EQUAL(BillChargeMisses(), n0 + 1);
        }
        pbilltree->GetBill(9, b);
        BOOST_CHECK_EQUAL(BillChargeMisses(), n0 + 2);
        setCharged.insert(9);
        pbilltree->GetBill(9, b);
        BOOST_CHECK_EQUAL(BillChargeMisses(), n0 + 2);
    }
    pbilltree->GetBill(10, b);
    BOOST_CHECK_EQUAL(BillChargeMisses(), n0 + 2);
    BOOST_CHECK_EQUAL(BillChargeMissesTake(vKept), 2U);
    BOOST_REQUIRE_EQUAL(vKept.size(), 2U);
    BOOST_CHECK(vKept[0].find("bill 8,") != std::string::npos);
    BOOST_CHECK(vKept[1].find("bill 9,") != std::string::npos);
}

// The house record read guard: inside its scope, a house record read (HouseDB::GetHouse) of a house not in the charged
// set is a miss (under -checkstages its line kept here, in place of the assert); a charged house's read isn't, nor a
// read inside a nested scope with no set (the walk meter's own), nor one with no scope open. (Every connect in the unit
// tests is checked: TestingSetup fails a case whose blocks made a miss.)
BOOST_AUTO_TEST_CASE(block_cost_house_read_guard)
{
    std::vector<std::string> vKept;
    {
        LOCK(cs_main);
        BOOST_REQUIRE(g_fCheckStages && g_fHousePartnersChargeMissesKept);
        HousePartnersChargeMissesTake(vKept);
        std::set<uint32_t> setCharged{7};
        const uint64_t n0 = HousePartnersChargeMisses();
        CHouse h;
        {
            HousePartnersChargedScope guard(&setCharged);
            phousetree->GetHouse(7, h);
            BOOST_CHECK_EQUAL(HousePartnersChargeMisses(), n0);
            phousetree->GetHouse(8, h);
            BOOST_CHECK_EQUAL(HousePartnersChargeMisses(), n0 + 1);
            {
                HousePartnersChargedScope meter(nullptr);
                phousetree->GetHouse(9, h);
                BOOST_CHECK_EQUAL(HousePartnersChargeMisses(), n0 + 1);
            }
            phousetree->GetHouse(9, h);
            BOOST_CHECK_EQUAL(HousePartnersChargeMisses(), n0 + 2);
            setCharged.insert(9);
            phousetree->GetHouse(9, h);
            BOOST_CHECK_EQUAL(HousePartnersChargeMisses(), n0 + 2);
        }
        phousetree->GetHouse(10, h);
        BOOST_CHECK_EQUAL(HousePartnersChargeMisses(), n0 + 2);
        BOOST_CHECK_EQUAL(HousePartnersChargeMissesTake(vKept), 2U);
        BOOST_REQUIRE_EQUAL(vKept.size(), 2U);
        BOOST_CHECK(vKept[0].find("house 8,") != std::string::npos);
        BOOST_CHECK(vKept[1].find("house 9,") != std::string::npos);
    }
}

// Reads of one house's ledger at 12,961 entries (one lapse window's clock values), as a block of small ops makes them
// (about 16,000 ops x 4 reads): the sums by clock against walking the decoded entries, and against decoding each read.
// Recorded, not asserted; off by default.
BOOST_AUTO_TEST_CASE(block_cost_ledger_sums_reads, *boost::unit_test::disabled())
{
    const size_t nEntries = 12961, nReads = 64000;
    CShortfallLedger led;
    for (size_t i = 0; i < nEntries; i++)
        led.vEntry.emplace_back((int64_t)(1000 + i), (uint64_t)(1 + i));
    const int64_t L = 12960, nAt = 1000 + (int64_t)nEntries;
    const ShortfallLedgerSums sums(led);
    uint64_t nCheck = 0;
    const int64_t tSums = MinMicros([&] {
        for (size_t r = 0; r < nReads; r++)
            nCheck += sums.LiveMg(nAt - (int64_t)(r % 7), L);
    }, 3);
    const int64_t tWalk = MinMicros([&] {
        for (size_t r = 0; r < nReads; r++) {
            const int64_t a = nAt - (int64_t)(r % 7);
            unsigned __int128 n = 0;
            for (const auto& e : led.vEntry)
                if (e.first <= a && e.first + L >= a)
                    n += e.second;
            nCheck += (uint64_t)std::min<unsigned __int128>(n, (unsigned __int128)MAX_MONEY);
        }
    }, 3);
    CUnitsView units(nullptr);
    units.Put(ShortfallLedgerKey(1), led);
    const size_t nDecodeReads = 1000;
    const int64_t tDecode = MinMicros([&] {
        for (size_t r = 0; r < nDecodeReads; r++)
            nCheck += HouseLiveShortfallMg(units, 1, nAt - (int64_t)(r % 7), L);
    }, 3);
    BOOST_CHECK(nCheck > 0);
    BOOST_TEST_MESSAGE("block cost: " << nReads << " reads of a " << nEntries << "-entry ledger: by the sums " << tSums
                       << " us; walking the decoded entries " << tWalk << " us; decoding each read "
                       << tDecode * (int64_t)(nReads / nDecodeReads) << " us (from " << nDecodeReads << " reads)");
}

namespace {

/** The block connected at the tip: its side-DB writes and undo record against strWant (one digest, BcWritesDigest),
 *  then its disconnect, which must put every side-DB byte back (mapBefore). cs_main held. */
void BcWritesUndoAndDisconnect(const CBlock& block, const std::map<std::string, std::string>& mapBefore,
                               const std::map<std::string, std::string>& mapAfter, const std::string& strWant,
                               const std::string& strTag)
{
    std::vector<std::string> vEntry;
    const std::string strDigest = BcWritesDigest(mapBefore, mapAfter, block.GetHash(), vEntry);
    BOOST_TEST_MESSAGE("block cost " << strTag << ": the block's side-DB writes and undo record, " << vEntry.size()
                       << " entries, digest " << strDigest);
    BOOST_CHECK_EQUAL(strDigest, strWant);
    if (strDigest != strWant) {
        for (const std::string& e : vEntry)
            BOOST_TEST_MESSAGE("block cost " << strTag << ": " << e);
    }
    CValidationState state;
    CBlockIndex* pindex = chainActive.Tip();
    BOOST_REQUIRE_MESSAGE(InvalidateBlock(state, Params(), pindex), FormatStateMessage(state));
    BOOST_REQUIRE(chainActive.Tip() == pindex->pprev);
    mempool.clear();
    const std::map<std::string, std::string> mapUndone = SideDBBytes();
    BOOST_CHECK(mapUndone == mapBefore);
    for (const auto& kv : mapBefore) {
        const auto it = mapUndone.find(kv.first);
        if (it == mapUndone.end() || it->second != kv.second)
            BOOST_TEST_MESSAGE("block cost " << strTag << ": after the disconnect, key " << BcHex(kv.first)
                               << " differs");
    }
    for (const auto& kv : mapUndone)
        if (!mapBefore.count(kv.first))
            BOOST_TEST_MESSAGE("block cost " << strTag << ": after the disconnect, key " << BcHex(kv.first)
                               << " is new");
}

} // namespace

// A block of pledge changes at three houses of three partners each (one slot op a house: a block holds one), interleaved
// with merges at the same houses, before and after the change: at house A partner 0's TOPUP then two merges, at house B
// a merge then the tail partner 2's RECLAIM of one of its pledges, at house C a merge, partner 1's TOPUP and a merge. Its
// side-DB writes and undo record are the bytes recorded on this commit (the digest below); each partner's pledges are
// the ones the ops leave; its disconnect puts every side-DB byte back. A change to what this block writes must
// re-record the digest knowingly.
// Re-recorded for the house record's v19 (the failed house's claim counts): the block's three house writes and three
// undo entries carry version 19 and the two counts (0) at the end. Each such value set back to v18 (version 18, the
// eight bytes dropped) gives the digest recorded before, 558aeab44c08e4903076cf065ea5b73cd85ab67ce5e5c70e6991f2f78b2552d7;
// no other entry changed.
// Re-recorded for the partner records in chunks: the block's three partner record writes and their three undo entries
// are each the record's chunk 0 (its key and a 4-byte index 0; the 13-byte head, then the record). Each set back to the
// record stored whole (its key, its bytes) gives the digest recorded before,
// 45440c5b8b2a406d9dbd1bcf2349f77c325e8ff7759f31a8961993fc612a9734; no other entry changed.
BOOST_AUTO_TEST_CASE(block_cost_stage_pledges_writes_and_undo_unchanged)
{
    static const std::string strDigestPledges = "3704522e62be2e7ad45a4362db135907e5bf0b3db64a0901d716b3292cb318cd";
    const uint32_t nA = 1821, nB = 1822, nC = 1823;
    const CAmount nTopup = HOUSE_MIN_PLEDGE;
    std::map<uint32_t, CHouse> mapHouse;
    std::map<uint32_t, std::vector<COutPoint>> mapChange;
    std::map<std::pair<uint32_t, uint32_t>, std::vector<COutPoint>> mapPledge;   // (house, partner)
    {
        LOCK(cs_main);
        for (uint32_t nID : {nA, nB, nC}) {
            CHouse hP;
            hP.nHouseID = nID;
            const std::string strClass = strprintf("bchouse%u", nID);
            hP.houseID = Hash(strClass.begin(), strClass.end());
            hP.nTier = HOUSE_TIER_MULTI_PARTNER;
            hP.nThresholdM = 1;
            hP.strClassID = strClass;
            hP.nDenomMgGold = 1000;
            hP.vchRedemptionDestPK = BcV(BcKey(nID, 0).GetPubKey());
            hP.status = HOUSE_STATUS_OPEN;
            hP.nRegisteredHeight = 1;
            hP.nLastAttestHeight = (uint32_t)chainActive.Height();
            hP.nMintedUnits = 0;   // nothing to cover: the tail RECLAIM's capital check passes
            const size_t nPledges[3] = {3, 2, 3};
            for (uint32_t k = 0; k < 3; k++) {
                HousePartner p;
                p.vchPubKey = BcV(BcKey(nID, k).GetPubKey());
                p.status = k == 2 ? HOUSE_PARTNER_TAIL : HOUSE_PARTNER_ACTIVE;
                p.nTailUnlockHeight = k == 2 ? 1 : 0;
                std::vector<COutPoint>& vPledge = mapPledge[std::make_pair(nID, k)];
                for (size_t i = 0; i < nPledges[k]; i++) {
                    vPledge.push_back(Escrow(nID, hP.houseID, nTopup));
                    p.amountPledge += nTopup;
                }
                p.vOutPledge = BcSorted(vPledge);
                hP.vPartner.Add(p);
                hP.vEscrowTranche.Edit().emplace_back(k, p.amountPledge, 1u);
            }
            for (int i = 0; i < 4; i++) {
                mapChange[nID].push_back(Escrow(nID, hP.houseID, COIN));
                hP.EscrowListAdd(HOUSE_ESCROW_LIST_CHANGE, mapChange[nID].back());
            }
            BOOST_REQUIRE(SideDBTestAccess::WriteHouse(*phousetree, hP));
            BOOST_REQUIRE(phousetree->GetHouse(nID, hP));
            BOOST_REQUIRE_EQUAL(HouseEffectiveStatus(hP, chainActive.Height() + 1), HOUSE_STATUS_OPEN);
            mapHouse[nID] = hP;
        }
        BOOST_REQUIRE(SideDBTestAccess::WriteLastHouseID(*phousetree, nC));
    }
    const COutPoint outFundA = sidechain_test::FundCoinForTest(9182, nTopup + COIN);
    const COutPoint outFundC = sidechain_test::FundCoinForTest(9183, nTopup + COIN);

    // A TOPUP by partner k of house nID (merging into its young tranche when the rules require it), from an OP_TRUE coin
    auto Topup = [&](uint32_t nID, uint32_t k, const COutPoint& outFund) {
        int nNext = 0;
        {
            LOCK(cs_main);
            nNext = chainActive.Height() + 1;
        }
        const CHouse& hP = mapHouse[nID];
        HouseTopup t;
        t.nHouseID = nID;
        t.nPartnerIndex = k;
        size_t nNewest = 0;
        if (HouseTopupMergeRequired(hP, k, nNext, nNewest)) {
            t.amountMergePrior = hP.vEscrowTranche[nNewest].amount;
            t.nMergePriorStart = hP.vEscrowTranche[nNewest].nStartHeight;
        }
        CMutableTransaction mtx;
        mtx.nVersion = TRANSACTION_HOUSE_VERSION;
        mtx.nHouseOp = HOUSE_OP_TOPUP;
        mtx.vin.push_back(CTxIn(outFund));
        mtx.vout.emplace_back(nTopup, HouseEscrowScript(hP.houseID));
        mtx.vout.emplace_back(COIN - OP_FEE, CScript() << OP_TRUE);
        mtx.vchHousePayload = BcEnc(t);
        BOOST_REQUIRE(BcKey(nID, k).Sign(HouseTopupSigHash(CTransaction(mtx), hP.houseID), t.vchSig));
        mtx.vchHousePayload = BcEnc(t);
        return MakeTransactionRef(mtx);
    };
    auto Merge = [&](uint32_t nID, size_t i) {
        return BcMerge(mapHouse[nID], HOUSE_ESCROW_LIST_CHANGE, {{mapChange[nID][i], COIN},
                                                                 {mapChange[nID][i + 1], COIN}});
    };
    const COutPoint outReclaimed = mapPledge[std::make_pair(nB, 2u)][1];
    CMutableTransaction mtxReclaim;
    mtxReclaim.nVersion = TRANSACTION_HOUSE_VERSION;
    mtxReclaim.nHouseOp = HOUSE_OP_RECLAIM;
    mtxReclaim.vin.push_back(CTxIn(outReclaimed));
    mtxReclaim.vout.emplace_back(nTopup - OP_FEE, BcP2PKH(0x53));
    {
        HouseReclaim rec;
        rec.nHouseID = nB;
        rec.nPartnerIndex = 2;
        rec.vchSig = {0x30};
        mtxReclaim.vchHousePayload = BcEnc(rec);
        rec.vchSig.clear();
        BOOST_REQUIRE(BcKey(nB, 2).Sign(HouseReclaimSigHash(CTransaction(mtxReclaim), mapHouse[nB].houseID),
                                        rec.vchSig));
        mtxReclaim.vchHousePayload = BcEnc(rec);
    }
    const CTransactionRef tTopA = Topup(nA, 0, outFundA);
    const CTransactionRef tTopC = Topup(nC, 1, outFundC);

    const CBlock block = NextBlock({tTopA, Merge(nA, 0), Merge(nB, 0), Merge(nC, 0), MakeTransactionRef(mtxReclaim),
                                    Merge(nA, 2), tTopC, Merge(nC, 2)});
    std::map<std::string, std::string> mapBefore, mapAfter;
    {
        LOCK(cs_main);
        CValidationState state;
        BOOST_REQUIRE_MESSAGE(TestBlockValidity(state, Params(), block, chainActive.Tip(), true, false),
                              "the block of pledge changes: " + FormatStateMessage(state));
        mapBefore = SideDBBytes();
    }
    sidechain_test::ProcessBlockWithoutMainchain(std::make_shared<const CBlock>(block));
    LOCK(cs_main);
    BOOST_REQUIRE_MESSAGE(chainActive.Tip()->GetBlockHash() == block.GetHash(), "the block of pledge changes connects");
    mapAfter = SideDBBytes();

    // The pledges the ops leave
    auto Pledges = [&](uint32_t nID, uint32_t k) {
        CHouse h;
        BOOST_REQUIRE(phousetree->GetHouse(nID, h));
        BOOST_REQUIRE(k < h.vPartner.size());
        return std::vector<COutPoint>(h.vPartner[k].vOutPledge.begin(), h.vPartner[k].vOutPledge.end());
    };
    std::map<std::pair<uint32_t, uint32_t>, std::vector<COutPoint>> mapWant = mapPledge;
    mapWant[std::make_pair(nA, 0u)].push_back(COutPoint(tTopA->GetHash(), 0));
    mapWant[std::make_pair(nC, 1u)].push_back(COutPoint(tTopC->GetHash(), 0));
    std::vector<COutPoint>& vWantB2 = mapWant[std::make_pair(nB, 2u)];
    vWantB2.erase(std::find(vWantB2.begin(), vWantB2.end(), outReclaimed));
    for (const auto& w : mapWant)
        BOOST_CHECK_MESSAGE(Pledges(w.first.first, w.first.second) == BcSorted(w.second),
                            strprintf("house %u partner %u: the pledges the ops leave", w.first.first, w.first.second));
    for (uint32_t nID : {nA, nB, nC}) {
        CHouse h;
        BOOST_REQUIRE(phousetree->GetHouse(nID, h));
        BOOST_CHECK_MESSAGE(h.EscrowListCount(HOUSE_ESCROW_LIST_CHANGE) == (nID == nB ? 3U : 2U),
                            strprintf("house %u: the change list the merges leave", nID));
    }

    BcWritesUndoAndDisconnect(block, mapBefore, mapAfter, strDigestPledges, "pledges");
    for (const auto& w : mapPledge)
        BOOST_CHECK_MESSAGE(Pledges(w.first.first, w.first.second) == BcSorted(w.second),
                            strprintf("house %u partner %u: the pledges after the disconnect", w.first.first,
                                      w.first.second));
}

namespace {
/** One block's two views of the houses, as ConnectBlock builds them: the stage, which each writer reads its house
 *  through and stages its result in, and the house DB, which a block-start reader reads (ReadHouse(BlockStart)).
 *  cs_main held. */
struct BcViews {
    HouseBlockStage stage;
    CUnitsView unitsSoFar{punitsdb.get()};
    CUnitsView unitsAtStart{punitsdb.get()};
    const std::function<bool(uint32_t, CHouse&)> fnAtStart = [](uint32_t n, CHouse& h) {
        return phousetree->GetHouse(n, h);
    };
    const std::function<bool(uint32_t, CHouse&)> fnSoFar = [this](uint32_t n, CHouse& h) {
        return stage.Get(n, h) || phousetree->GetHouse(n, h);
    };
    ReadViewScope scope{&unitsSoFar, &unitsAtStart, &fnAtStart};
};

/** A house writer in v's block: its check reads the house through the stage, and its record is staged, as ConnectBlock
 *  does. "" when both succeed. */
std::string BcStageWriter(BcViews& v, const CTransaction& tx, int nHeight)
{
    CValidationState state;
    CHouse houseOut;
    const std::function<bool(const uint256&)> fnNoHash = [](const uint256&) { return false; };
    const std::function<bool(const std::string&)> fnNoClass = [](const std::string&) { return false; };
    const std::function<bool(uint32_t, uint256&)> fnNoBlock = [](uint32_t, uint256&) { return false; };
    if (!CheckHouseOperation(tx, state, nHeight, v.fnSoFar, fnNoHash, fnNoClass, TipCoin, fnNoBlock, houseOut,
                             OpPath::BLOCK))
        return "refused " + state.GetRejectReason();
    if (!v.stage.Stage(houseOut, tx.GetHash(), state))
        return "not staged " + state.GetRejectReason();
    return "";
}

/** What a block-start reader of house nID reads in v's block: the partner record's bytes, whether the house is closed
 *  (a bill's TITLE_RELEASE and RECOURSE refuse a closed house), its effective status (a DEMAND's and a pool CREATE's
 *  gate) and partner k's approval of a digest (a pool CREATE's approvers, VerifyHouseApprovers). pHeld: the record. */
std::string BcReadAtStart(BcViews& v, uint32_t nID, int nHeight, uint32_t k, CHouse* pHeld = nullptr)
{
    CHouse h;
    if (!ReadHouse(ReadView::BlockStart, nID, h, v.fnSoFar))
        return "unknown";
    const uint256 hash = uint256S("b0b0");
    std::vector<unsigned char> vchSig;
    BOOST_REQUIRE(BcKey(nID, k).Sign(hash, vchSig));
    CValidationState state;
    const bool fApproved = VerifyHouseApprovers(h, {k}, {vchSig}, hash, 1, state, "bad-bc-approver");
    if (pHeld)
        *pHeld = h;
    return HexStr(SerializeHousePartners(h)) + strprintf(" closed=%d status=%c approved=%d", HouseClosed(h) ? 1 : 0,
                                                         HouseEffectiveStatus(h, nHeight), fApproved ? 1 : 0);
}

/** A writer of class strClass at house nID and a block-start reader of it (partner k's approval), in one block, both
 *  orders: the reader reads the house as the block found it either way, the writer's record is staged either way,
 *  and a record the reader already holds keeps what it read. Returns the block-start read. */
std::string BcBothOrders(const std::string& strClass, uint32_t nID, uint32_t k, const CTransaction& tx, int nHeight)
{
    std::string strStart;
    {
        BcViews v;
        strStart = BcReadAtStart(v, nID, nHeight, k);
    }
    BOOST_REQUIRE_MESSAGE(strStart != "unknown", strClass + ": the house");
    // The writer, then the reader
    {
        BcViews v;
        const std::string strWriter = BcStageWriter(v, tx, nHeight);
        BOOST_REQUIRE_MESSAGE(strWriter.empty(), strClass + ": the writer, first: " + strWriter);
        CHouse hSoFar, hStart;
        BOOST_REQUIRE(v.fnSoFar(nID, hSoFar) && phousetree->GetHouse(nID, hStart));
        BOOST_CHECK_MESSAGE(SerializeHousePartners(hSoFar) != SerializeHousePartners(hStart),
                            strClass + ": the writer changed the partner record");
        BOOST_CHECK_MESSAGE(BcReadAtStart(v, nID, nHeight, k) == strStart,
                            strClass + ": the reader after the writer reads the house as the block found it");
    }
    // The reader, then the writer
    {
        BcViews v;
        CHouse hHeld;
        BOOST_CHECK_MESSAGE(BcReadAtStart(v, nID, nHeight, k, &hHeld) == strStart, strClass + ": the reader, first");
        const std::string strHeld = SerializeHousePartners(hHeld);
        const std::string strWriter = BcStageWriter(v, tx, nHeight);
        BOOST_REQUIRE_MESSAGE(strWriter.empty(), strClass + ": the writer, second: " + strWriter);
        BOOST_CHECK_MESSAGE(SerializeHousePartners(hHeld) == strHeld,
                            strClass + ": the reader's record keeps what it read");
        BOOST_CHECK_MESSAGE(BcReadAtStart(v, nID, nHeight, k) == strStart,
                            strClass + ": a block-start read after the writer");
    }
    CHouse hDB;
    BOOST_REQUIRE(phousetree->GetHouse(nID, hDB));
    BOOST_CHECK_MESSAGE(HexStr(SerializeHousePartners(hDB)) == strStart.substr(0, strStart.find(' ')),
                        strClass + ": the house DB's record is as it was");
    return strStart;
}
} // namespace

// Each writer of a house's partners and tranches, beside a block-start reader of the same house in one block, both
// orders (the views ConnectBlock gives them: the stage for the writer, the house DB for the reader). Copies of a record
// share its partners (HousePartnerList) and its tranche list (HouseSharedList), so this checks that no writer's change
// reaches the record the block started from:
// the reader's verdict (the partner record, closed, status, a partner's approval) is the same either way, and a record
// the reader holds keeps what it read. Writers: TOPUP, EXIT, a tail RECLAIM, ADMIT and WINDDOWN at an open house of
// three partners; from the family rules' switch, a pledge MERGE that folds its partner's tranches; the partners'
// settle at a failed house with nothing owed (it takes the snapshot: materialization's fields, and every partner
// settled); CLOSE at a failed house past its claim window. REGISTER makes a new record (no copy to share), and its
// house has no block-start record.
BOOST_AUTO_TEST_CASE(block_cost_shared_lists_writer_and_block_start_reader_both_orders)
{
    const uint32_t nOpen = 1911, nSettle = 1912, nClose = 1913, nMergeHouse = 1914, nNoCure = 2;
    const CAmount nPledge = HOUSE_MIN_PLEDGE;
    MineEmpty(2 + (int)HOUSE_RAMP_FULL_PERIODS);   // tranches from heights 1 and 2 fully ramped (one-block periods)
    LOCK(cs_main);
    const int nSpendHeight = chainActive.Height() + 1;
    // The open house: partners 0 and 1 active, 2 a tail partner past its unlock height, two pledges each
    CHouse hOpen;
    std::vector<COutPoint> vPledge[3];
    {
        hOpen.nHouseID = nOpen;
        const std::string strClass = "bchouse1911";
        hOpen.houseID = Hash(strClass.begin(), strClass.end());
        hOpen.nTier = HOUSE_TIER_MULTI_PARTNER;
        hOpen.nThresholdM = 1;
        hOpen.strClassID = strClass;
        hOpen.nDenomMgGold = 1000;
        hOpen.vchRedemptionDestPK = BcV(BcKey(nOpen, 0).GetPubKey());
        hOpen.status = HOUSE_STATUS_OPEN;
        hOpen.nRegisteredHeight = 1;
        hOpen.nLastAttestHeight = (uint32_t)chainActive.Height();
        hOpen.nMintedUnits = 0;   // nothing owed: EXIT's, RECLAIM's and WINDDOWN's checks pass
        std::vector<HousePartner> vPartner;
        std::vector<CEscrowTranche> vTranche;
        for (uint32_t k = 0; k < 3; k++) {
            HousePartner p;
            p.vchPubKey = BcV(BcKey(nOpen, k).GetPubKey());
            p.status = k == 2 ? HOUSE_PARTNER_TAIL : HOUSE_PARTNER_ACTIVE;
            p.nTailUnlockHeight = k == 2 ? 1 : 0;
            for (int i = 0; i < 2; i++) {
                vPledge[k].push_back(Escrow(nOpen, hOpen.houseID, nPledge));
                p.amountPledge += nPledge;
            }
            p.vOutPledge = BcSorted(vPledge[k]);
            vPartner.push_back(p);
            vTranche.emplace_back(k, p.amountPledge, 1u);
        }
        hOpen.vPartner.Adopt(std::move(vPartner));
        hOpen.vEscrowTranche.Adopt(std::move(vTranche));
        BOOST_REQUIRE(SideDBTestAccess::WriteHouse(*phousetree, hOpen));
        BOOST_REQUIRE(phousetree->GetHouse(nOpen, hOpen));
        BOOST_REQUIRE_EQUAL(HouseEffectiveStatus(hOpen, nSpendHeight), HOUSE_STATUS_OPEN);
    }
    auto fnSigned = [&](CMutableTransaction& mtx) {
        SignOwned(mtx);
        return CTransaction(mtx);
    };
    // TOPUP by partner 0
    {
        HouseTopup t;
        t.nHouseID = nOpen;
        t.nPartnerIndex = 0;
        size_t nNewest = 0;
        if (HouseTopupMergeRequired(hOpen, 0, nSpendHeight, nNewest)) {
            t.amountMergePrior = hOpen.vEscrowTranche[nNewest].amount;
            t.nMergePriorStart = hOpen.vEscrowTranche[nNewest].nStartHeight;
        }
        CMutableTransaction mtx;
        mtx.nVersion = TRANSACTION_HOUSE_VERSION;
        mtx.nHouseOp = HOUSE_OP_TOPUP;
        mtx.vin.push_back(CTxIn(Fund(nPledge + COIN)));
        mtx.vout.emplace_back(nPledge, HouseEscrowScript(hOpen.houseID));
        mtx.vout.emplace_back(COIN - OP_FEE, BcP2PKH(0x61));
        mtx.vchHousePayload = BcEnc(t);
        BOOST_REQUIRE(BcKey(nOpen, 0).Sign(HouseTopupSigHash(CTransaction(mtx), hOpen.houseID), t.vchSig));
        mtx.vchHousePayload = BcEnc(t);
        BcBothOrders("TOPUP", nOpen, 1, fnSigned(mtx), nSpendHeight);
    }
    // EXIT by partner 1 (its own signature); the reader asks partner 1's approval
    {
        HouseExit ex;
        ex.nHouseID = nOpen;
        ex.nPartnerIndex = 1;
        CMutableTransaction mtx;
        mtx.nVersion = TRANSACTION_HOUSE_VERSION;
        mtx.nHouseOp = HOUSE_OP_EXIT;
        mtx.vin.push_back(CTxIn(Fund()));
        mtx.vout.emplace_back(COIN - OP_FEE, BcP2PKH(0x62));
        ex.vchPartnerSig = {0x30};
        mtx.vchHousePayload = BcEnc(ex);
        ex.vchPartnerSig.clear();
        BOOST_REQUIRE(BcKey(nOpen, 1).Sign(HouseExitSigHash(CTransaction(mtx), hOpen.houseID), ex.vchPartnerSig));
        mtx.vchHousePayload = BcEnc(ex);
        const std::string strStart = BcBothOrders("EXIT", nOpen, 1, fnSigned(mtx), nSpendHeight);
        BOOST_CHECK(strStart.find("approved=1") != std::string::npos);   // partner 1 active as the block found it
    }
    // The tail partner 2's RECLAIM of one pledge
    {
        CMutableTransaction mtx;
        mtx.nVersion = TRANSACTION_HOUSE_VERSION;
        mtx.nHouseOp = HOUSE_OP_RECLAIM;
        mtx.vin.push_back(CTxIn(vPledge[2][0]));
        mtx.vout.emplace_back(nPledge - OP_FEE, BcP2PKH(0x63));
        HouseReclaim rec;
        rec.nHouseID = nOpen;
        rec.nPartnerIndex = 2;
        rec.vchSig = {0x30};
        mtx.vchHousePayload = BcEnc(rec);
        rec.vchSig.clear();
        BOOST_REQUIRE(BcKey(nOpen, 2).Sign(HouseReclaimSigHash(CTransaction(mtx), hOpen.houseID), rec.vchSig));
        mtx.vchHousePayload = BcEnc(rec);
        BcBothOrders("tail RECLAIM", nOpen, 1, CTransaction(mtx), nSpendHeight);
    }
    // ADMIT of a fourth partner (key 3), approved by partner 0; the reader asks the new partner's approval
    {
        HouseAdmit ad;
        ad.nHouseID = nOpen;
        ad.vchNewPubKey = BcV(BcKey(nOpen, 3).GetPubKey());
        ad.nExpiryHeight = (uint32_t)nSpendHeight + 10;
        const uint256 sighash = HouseAdmitSigHash(hOpen.houseID, ad.vchNewPubKey, nPledge, ad.nExpiryHeight);
        BOOST_REQUIRE(BcKey(nOpen, 3).Sign(sighash, ad.vchNewSig));
        std::vector<unsigned char> vchApprove;
        BOOST_REQUIRE(BcKey(nOpen, 0).Sign(sighash, vchApprove));
        ad.vApproverIndex = {0};
        ad.vApproverSig = {vchApprove};
        CMutableTransaction mtx;
        mtx.nVersion = TRANSACTION_HOUSE_VERSION;
        mtx.nHouseOp = HOUSE_OP_ADMIT;
        mtx.vin.push_back(CTxIn(Fund(nPledge + COIN)));
        mtx.vout.emplace_back(nPledge, HouseEscrowScript(hOpen.houseID));
        mtx.vout.emplace_back(COIN - OP_FEE, BcP2PKH(0x64));
        mtx.vchHousePayload = BcEnc(ad);
        const std::string strStart = BcBothOrders("ADMIT", nOpen, 3, fnSigned(mtx), nSpendHeight);
        BOOST_CHECK(strStart.find("approved=0") != std::string::npos);   // no partner 3 as the block found it
    }
    // WINDDOWN (every active partner to the tail: status changes), approved by partner 0; the reader asks partner 0's
    {
        HouseWinddown wd;
        wd.nHouseID = nOpen;
        wd.vApproverIndex = {0};
        wd.vApproverSig = {{0x30}};
        CMutableTransaction mtx;
        mtx.nVersion = TRANSACTION_HOUSE_VERSION;
        mtx.nHouseOp = HOUSE_OP_WINDDOWN;
        mtx.vin.push_back(CTxIn(Fund()));
        mtx.vout.emplace_back(COIN - OP_FEE, BcP2PKH(0x65));
        mtx.vchHousePayload = BcEnc(wd);
        wd.vApproverSig[0].clear();
        BOOST_REQUIRE(BcKey(nOpen, 0).Sign(HouseWinddownSigHash(CTransaction(mtx), hOpen.houseID), wd.vApproverSig[0]));
        mtx.vchHousePayload = BcEnc(wd);
        const std::string strStart = BcBothOrders("WINDDOWN", nOpen, 0, fnSigned(mtx), nSpendHeight);
        BOOST_CHECK(strStart.find("status=o approved=1") != std::string::npos);
    }
    // A pledge MERGE by partner 1 of a house of three partners, from the family rules' switch: it writes partner 1's
    // pledges and merged coin, and folds partner 1's two fully ramped tranches into one (the tranche list's writer)
    {
        struct HeightScope {
            const int n = Params().GetConsensus().nFamilyRuleHeight;
            ~HeightScope() { UpdateFamilyRuleHeight(n); }
        } restore;
        UpdateFamilyRuleHeight(nSpendHeight);
        CHouse hMerge;
        hMerge.nHouseID = nMergeHouse;
        const std::string strClass = "bchouse1914";
        hMerge.houseID = Hash(strClass.begin(), strClass.end());
        hMerge.nTier = HOUSE_TIER_MULTI_PARTNER;
        hMerge.nThresholdM = 1;
        hMerge.strClassID = strClass;
        hMerge.nDenomMgGold = 1000;
        hMerge.vchRedemptionDestPK = BcV(BcKey(nMergeHouse, 0).GetPubKey());
        hMerge.status = HOUSE_STATUS_OPEN;
        hMerge.nRegisteredHeight = 1;
        hMerge.nLastAttestHeight = (uint32_t)chainActive.Height();
        std::vector<HousePartner> vPartner;
        std::vector<CEscrowTranche> vTranche;
        std::vector<COutPoint> vMergeIn;
        for (uint32_t k = 0; k < 3; k++) {
            HousePartner p;
            p.vchPubKey = BcV(BcKey(nMergeHouse, k).GetPubKey());
            p.status = HOUSE_PARTNER_ACTIVE;
            std::vector<COutPoint> vOut;
            for (int i = 0; i < 2; i++) {
                vOut.push_back(Escrow(nMergeHouse, hMerge.houseID, nPledge));
                p.amountPledge += nPledge;
                vTranche.emplace_back(k, nPledge, 1u + (uint32_t)i);   // one tranche a pledge, both fully ramped
            }
            if (k == 1)
                vMergeIn = vOut;
            p.vOutPledge = BcSorted(vOut);
            vPartner.push_back(p);
        }
        hMerge.vPartner.Adopt(std::move(vPartner));
        hMerge.vEscrowTranche.Adopt(std::move(vTranche));
        BOOST_REQUIRE(SideDBTestAccess::WriteHouse(*phousetree, hMerge));
        BOOST_REQUIRE(phousetree->GetHouse(nMergeHouse, hMerge));
        const CTransactionRef tx = BcMerge(hMerge, HOUSE_ESCROW_LIST_PLEDGE, {{vMergeIn[0], nPledge},
                                                                            {vMergeIn[1], nPledge}});
        BcBothOrders("pledge MERGE", nMergeHouse, 1, *tx, nSpendHeight);
        // The writer's record: partner 1's tranches folded, the others' kept; the block-start record's untouched
        BcViews v;
        BOOST_REQUIRE(BcStageWriter(v, *tx, nSpendHeight).empty());
        CHouse hSoFar, hStart;
        BOOST_REQUIRE(v.fnSoFar(nMergeHouse, hSoFar));
        BOOST_REQUIRE(ReadHouse(ReadView::BlockStart, nMergeHouse, hStart, v.fnSoFar));
        BOOST_CHECK_EQUAL(hSoFar.vEscrowTranche.size(), 5U);
        BOOST_CHECK_EQUAL(hStart.vEscrowTranche.size(), 6U);
        BOOST_CHECK_EQUAL(hSoFar.vPartner[1].vOutPledge.size(), 1U);
        BOOST_CHECK_EQUAL(hStart.vPartner[1].vOutPledge.size(), 2U);
        BOOST_CHECK(hStart.vPartner[1].outMerged.IsNull());
        BOOST_CHECK(hSoFar.vPartner.SharesWith(hStart.vPartner, 0) && hSoFar.vPartner.SharesWith(hStart.vPartner, 2));
        BOOST_CHECK(!hSoFar.vPartner.SharesWith(hStart.vPartner, 1));
    }
    // The partners' settle at a failed house with nothing owed and no snapshot yet: it takes the snapshot
    // (materialization's fields) and settles every partner
    {
        COutPoint outPledge;
        std::vector<COutPoint> vChange;
        CHouse h = SeedHouse(nSettle, nNoCure, false, 1, 0, 0, outPledge, vChange);
        h.nMintedUnits = 0;
        BOOST_REQUIRE(SideDBTestAccess::WriteHouse(*phousetree, h));
        BOOST_REQUIRE(phousetree->GetHouse(nSettle, h));
        BOOST_REQUIRE_EQUAL(HouseEffectiveStatus(h, nSpendHeight), HOUSE_STATUS_INSOLVENT);
        BOOST_REQUIRE(h.status != HOUSE_STATUS_INSOLVENT);   // no snapshot stored
        CHouse c = h;
        BOOST_REQUIRE(MaterializeInsolvency(c, nSpendHeight, TipCoin, OpPath::BLOCK));
        const CAmount amountLive = 10 * COIN + (CAmount)vChange.size() * COIN;
        const CAmount amountSenior = SeniorSatsReserved(c.nInsolventUnits + c.nInsolventDepositPrincipal,
                                                        c.nInsolventGoldMg, c.amountInsolventPot,
                                                        c.nInsolventSatsPerGram);
        const CAmount amountResidual = c.amountInsolventPot > amountSenior ? c.amountInsolventPot - amountSenior : 0;
        const CAmount amountToPartners = std::min(amountResidual, amountLive);
        std::vector<std::pair<size_t, CAmount>> vShare;
        CAmount amountShareSum = 0;
        HouseResidualShares(c, amountToPartners, vShare, amountShareSum);
        BOOST_REQUIRE(!vShare.empty());
        vShare.back().second += amountToPartners - amountShareSum;
        CMutableTransaction mtx;
        mtx.nVersion = TRANSACTION_HOUSE_VERSION;
        mtx.nHouseOp = HOUSE_OP_RECLAIM;
        mtx.vin.push_back(CTxIn(outPledge));
        for (const COutPoint& o : vChange)
            mtx.vin.push_back(CTxIn(o));
        for (const auto& sh : vShare)
            mtx.vout.emplace_back(sh.second, NoteScriptForPubKey(c.vPartner[sh.first].vchPubKey));
        if (amountLive > amountToPartners)
            mtx.vout.emplace_back(amountLive - amountToPartners, MutualFundScript());
        HouseReclaim rec;
        rec.nHouseID = nSettle;
        rec.nPartnerIndex = 0;
        rec.vchSig = {0x30};
        mtx.vchHousePayload = BcEnc(rec);
        rec.vchSig.clear();
        BOOST_REQUIRE(BcKey(nSettle, 0).Sign(HouseReclaimSigHash(CTransaction(mtx), h.houseID), rec.vchSig));
        mtx.vchHousePayload = BcEnc(rec);
        const std::string strStart = BcBothOrders("the settle (snapshot)", nSettle, 0, CTransaction(mtx), nSpendHeight);
        BOOST_CHECK(strStart.find("closed=0") != std::string::npos);
    }
    // CLOSE at a failed house (snapshot taken) past its claim window: every partner settles
    {
        COutPoint outPledge;
        std::vector<COutPoint> vChange;
        const CHouse h = SeedHouse(nClose, nNoCure, true, 1, 0, 0, outPledge, vChange);
        const int nPast = (int)(nNoCure + Params().GetConsensus().nInsolventClaimWindow) + 2;
        BOOST_REQUIRE((uint32_t)nPast >= HouseClaimWindowCloses(h, nPast));
        CMutableTransaction mtx = Close(h, outPledge, vChange);
        const std::string strStart = BcBothOrders("CLOSE", nClose, 0, CTransaction(mtx), nPast);
        BOOST_CHECK(strStart.find("closed=0 status=i") != std::string::npos);
    }
}

// The largest house record (64 partners x 64 pledges, 4,096 tranches) against a one-pledge house, per op, in
// ConnectBlock: 1,000 ESCROW_MERGEs (no slot: a block holds as many at one house as fit, 6,805), and a tail RECLAIM
// that spends one pledge (it takes the house's slot; its check walks the other partners' pledges and, through the
// capital check, every tranche); a block of pledge MERGEs, one a partner, from the switch, at a house of one tranche
// and at the largest house (each folds its partner's 64 tranches: the tranche list, shared whole, is copied by the
// fold's edit and by the staged copy), and the fold alone; a copy of the record, shared and whole, and of its tranche
// list; and
// HouseCapitalForChecks alone at both houses (the capacity read of MINT, DISCOUNT, ORIGINATE, EXIT, SWAP's spread and
// the tail RECLAIM: slot ops all). The unit fixture's capital override is off throughout, so the capacity reads walk
// the tranches. On the unit tests' clock (windows count blocks: no ClockAt reads; run7_2_tranche_capital_cost times
// the walk on the real clock). Recorded, not asserted; off by default.
BOOST_AUTO_TEST_CASE(block_cost_largest_house_per_op, *boost::unit_test::disabled())
{
    // The capacity read as a node makes it (the fixture's capital override answers it without the walk); the fixture's
    // rate stays
    struct CapitalOverrideScope {
        const std::function<void(const CHouse&, int, CHouseCapital&)> fn = g_fnCapitalForChecksTestOverride;
        CapitalOverrideScope() { g_fnCapitalForChecksTestOverride = nullptr; }
        ~CapitalOverrideScope() { g_fnCapitalForChecksTestOverride = fn; }
    } capitalScope;
    MineEmpty(51 + (int)HOUSE_RAMP_FULL_PERIODS);   // every tranche below (from heights 1 to 50) fully ramped
    const size_t nMerges = 1000;
    const uint32_t nSmall = 1931, nBig = 1932;
    std::vector<CTransactionRef> vMergeSmall, vMergeBig;
    CTransactionRef txReclaimSmall, txReclaimBig;
    CHouse hSmall, hBig;
    {
        LOCK(cs_main);
        for (uint32_t nID : {nSmall, nBig}) {
            const bool fBig = nID == nBig;
            COutPoint outPledge;
            std::vector<COutPoint> vChange;
            CHouse h = SeedHouse(nID, 0, false, 2 * nMerges, 0, fBig ? MAX_HOUSE_PARTNERS - 1 : 0, outPledge, vChange);
            // One of partner 0's pledges is a live coin its RECLAIM spends (a RECLAIM spends at least one escrow coin)
            const COutPoint outOwn = Escrow(nID, h.houseID, HOUSE_MIN_PLEDGE);
            {
                HousePartner& p0 = h.vPartner.Edit(0);
                p0.status = HOUSE_PARTNER_TAIL;
                p0.nTailUnlockHeight = 1;
                p0.vOutPledge.push_back(outOwn);
                if (fBig)
                    while (p0.vOutPledge.size() < MAX_HOUSE_PLEDGE_OUTPOINTS)
                        p0.vOutPledge.push_back(NewOut());
                std::sort(p0.vOutPledge.begin(), p0.vOutPledge.end());
                std::vector<CEscrowTranche>& vTranche = h.vEscrowTranche.Edit();
                while (fBig && vTranche.size() < (size_t)MAX_HOUSE_PARTNERS * MAX_HOUSE_PLEDGE_OUTPOINTS)
                    vTranche.emplace_back((uint32_t)(vTranche.size() % MAX_HOUSE_PARTNERS), HOUSE_MIN_PLEDGE,
                                          1u + (uint32_t)(vTranche.size() % 50));
            }
            h.nMintedUnits = 0;   // nothing to cover: the tail RECLAIM's capital check passes after its walk
            BOOST_REQUIRE(SideDBTestAccess::WriteHouse(*phousetree, h));
            BOOST_REQUIRE(phousetree->GetHouse(nID, h));
            std::vector<CTransactionRef>& vMerge = fBig ? vMergeBig : vMergeSmall;
            for (size_t i = 0; i < nMerges; i++)
                vMerge.push_back(BcMerge(h, HOUSE_ESCROW_LIST_CHANGE, {{vChange[2 * i], COIN},
                                                                      {vChange[2 * i + 1], COIN}}));
            CMutableTransaction mtx;
            mtx.nVersion = TRANSACTION_HOUSE_VERSION;
            mtx.nHouseOp = HOUSE_OP_RECLAIM;
            mtx.vin.push_back(CTxIn(outOwn));
            mtx.vin.push_back(CTxIn(Fund()));
            mtx.vout.emplace_back(HOUSE_MIN_PLEDGE + COIN - OP_FEE, BcP2PKH(0x71));
            HouseReclaim rec;
            rec.nHouseID = nID;
            rec.nPartnerIndex = 0;
            rec.vchSig = {0x30};
            mtx.vchHousePayload = BcEnc(rec);
            rec.vchSig.clear();
            BOOST_REQUIRE(BcKey(nID, 0).Sign(HouseReclaimSigHash(CTransaction(mtx), h.houseID), rec.vchSig));
            mtx.vchHousePayload = BcEnc(rec);
            SignOwned(mtx);
            (fBig ? txReclaimBig : txReclaimSmall) = MakeTransactionRef(mtx);
            (fBig ? hBig : hSmall) = h;
        }
    }
    // Pledge MERGEs: at the largest house, and at a house of as many pledges with one tranche (partner 0's), partners
    // 1 to 63 each hold two live pledge coins (the rest of their 64 are spent) and pledge 64 x HOUSE_MIN_PLEDGE, so
    // each partner's pledge MERGE spends both and, at the largest house, folds its 64 fully ramped tranches into one.
    const uint32_t nMid = 1933;
    CHouse hMid;
    std::vector<CTransactionRef> vPledgeMergeMid, vPledgeMergeBig;
    {
        LOCK(cs_main);
        COutPoint outPledgeMid;
        std::vector<COutPoint> vChangeMid;
        hMid = SeedHouse(nMid, 0, false, 0, 0, MAX_HOUSE_PARTNERS - 1, outPledgeMid, vChangeMid);
        for (CHouse* ph : {&hMid, &hBig}) {
            CHouse& h = *ph;
            std::vector<CTransactionRef>& vPledgeMerge = ph == &hBig ? vPledgeMergeBig : vPledgeMergeMid;
            std::vector<std::pair<COutPoint, COutPoint>> vLive(h.vPartner.size());
            for (uint32_t k = 1; k < h.vPartner.size(); k++) {
                HousePartner& p = h.vPartner.Edit(k);
                p.vOutPledge.resize(MAX_HOUSE_PLEDGE_OUTPOINTS - 2);
                vLive[k] = std::make_pair(Escrow(h.nHouseID, h.houseID, HOUSE_MIN_PLEDGE),
                                          Escrow(h.nHouseID, h.houseID, HOUSE_MIN_PLEDGE));
                p.vOutPledge.push_back(vLive[k].first);
                p.vOutPledge.push_back(vLive[k].second);
                std::sort(p.vOutPledge.begin(), p.vOutPledge.end());
                p.amountPledge = (CAmount)MAX_HOUSE_PLEDGE_OUTPOINTS * HOUSE_MIN_PLEDGE;
            }
            BOOST_REQUIRE(SideDBTestAccess::WriteHouse(*phousetree, h));
            BOOST_REQUIRE(phousetree->GetHouse(h.nHouseID, h));
            for (uint32_t k = 1; k < h.vPartner.size(); k++)
                vPledgeMerge.push_back(BcMerge(h, HOUSE_ESCROW_LIST_PLEDGE, {{vLive[k].first, HOUSE_MIN_PLEDGE},
                                                                           {vLive[k].second, HOUSE_MIN_PLEDGE}}));
        }
    }
    size_t nPledgesBig = 0;
    for (const HousePartner& p : hBig.vPartner)
        nPledgesBig += p.vOutPledge.size();
    const int64_t tMergeSmall = CheckTimed(NextBlock(vMergeSmall), 3, "1,000 merges at the one-pledge house");
    const int64_t tMergeBig = CheckTimed(NextBlock(vMergeBig), 3, "1,000 merges at the largest house");
    BOOST_TEST_MESSAGE("block cost: 1000 merges: ConnectBlock " << tMergeSmall << " us at a one-pledge house, "
                       << tMergeBig << " us at a house of " << nPledgesBig << " pledges and "
                       << hBig.vEscrowTranche.size() << " tranches ("
                       << (tMergeBig - tMergeSmall) * 1000 / (int64_t)nMerges << " ns more a merge)");
    const int64_t tReclaimSmall = CheckTimed(NextBlock({txReclaimSmall}), 5,
                                             "the tail RECLAIM at the one-pledge house");
    const int64_t tReclaimBig = CheckTimed(NextBlock({txReclaimBig}), 5, "the tail RECLAIM at the largest house");
    BOOST_TEST_MESSAGE("block cost: a tail RECLAIM spending one pledge: ConnectBlock " << tReclaimSmall
                       << " us at a one-pledge house, " << tReclaimBig << " us at the largest house");
    const int64_t tMix = CheckTimed(NextBlock([&] {
        std::vector<CTransactionRef> v(vMergeBig);
        v.push_back(txReclaimBig);
        return v;
    }()), 3, "the largest house's merges and its tail RECLAIM");
    BOOST_TEST_MESSAGE("block cost: the largest house's 1000 merges and its tail RECLAIM in one block: ConnectBlock "
                       << tMix << " us");
    // A block of pledge MERGEs, one for each of partners 1 to 63 (two of one partner would share an input), from the
    // family rules' switch: at the house of one tranche and at the largest (each folds 64 tranches into one). Then the
    // fold alone at the largest house at the blocks' height, on a copy (its tranche list shared with the record until
    // the fold edits it): it folds there, so each MERGE of the block folds.
    // Beside them, a copy of the record: as stored (sharing every partner and the tranche list), and with every
    // partner and the tranche list handed out (what each stage Get and Stage cost when copies didn't share).
    {
        struct HeightScope {
            const int n = Params().GetConsensus().nFamilyRuleHeight;
            ~HeightScope() { UpdateFamilyRuleHeight(n); }
        } restore;
        UpdateFamilyRuleHeight(chainActive.Height() + 1);
        const int64_t nOps = (int64_t)vPledgeMergeBig.size();
        const int64_t tPledgeMid = CheckTimed(NextBlock(vPledgeMergeMid), 5,
                                              "the pledge MERGEs at the one-tranche house");
        const int64_t tPledgeBig = CheckTimed(NextBlock(vPledgeMergeBig), 5, "the pledge MERGEs at the largest house");
        BOOST_TEST_MESSAGE("block cost: " << nOps << " pledge MERGEs: ConnectBlock " << tPledgeMid
                           << " us at a house of " << hMid.vEscrowTranche.size() << " tranche, " << tPledgeBig
                           << " us at the largest house ("
                           << hBig.vEscrowTranche.size() << " tranches, 64 a partner, each MERGE folding 64): "
                           << (tPledgeBig - tPledgeMid) * 1000 / nOps << " ns more a MERGE; at 6805 a block, "
                           << tPledgeBig * 6805 / nOps / 1000 << " ms");
        LOCK(cs_main);
        const int nSpend = chainActive.Height() + 1;
        size_t nAfter = 0;
        const int64_t tFold = MinMicros([&] {
            CHouse c = hBig;
            BOOST_REQUIRE(HouseFoldRampedTranches(hBig, c, 1, nSpend));
            nAfter = c.vEscrowTranche.size();
        }, 9);
        BOOST_CHECK_EQUAL(nAfter, hBig.vEscrowTranche.size() - (MAX_HOUSE_PLEDGE_OUTPOINTS - 1));
        BOOST_TEST_MESSAGE("block cost: HouseFoldRampedTranches at the largest house, one partner's 64 into one: "
                           << tFold << " us");
        const size_t nPartners = hBig.vPartner.size();
        const int nCopies = 100;
        CHouse hOwn = hBig;
        for (size_t k = 0; k < nPartners; k++)
            hOwn.vPartner.Edit(k);
        hOwn.vEscrowTranche.Edit();
        size_t nSeen = 0;
        const int64_t tShared = MinMicros([&] {
            for (int i = 0; i < nCopies; i++) {
                const CHouse c = hBig;
                nSeen += c.vPartner.size();
            }
        }, 9);
        const int64_t tOwn = MinMicros([&] {
            for (int i = 0; i < nCopies; i++) {
                const CHouse c = hOwn;
                nSeen += c.vPartner.size();
            }
        }, 9);
        const int64_t tTranches = MinMicros([&] {
            for (int i = 0; i < nCopies; i++) {
                const HouseSharedList<CEscrowTranche> c = hOwn.vEscrowTranche;
                nSeen += c.size();
            }
        }, 9);
        BOOST_CHECK(nSeen != 0);
        BOOST_TEST_MESSAGE("block cost: a copy of the largest house's record: " << tShared * 1000 / nCopies
                           << " ns sharing its partners and tranches, " << tOwn * 1000 / nCopies
                           << " ns copying them all; its " << hOwn.vEscrowTranche.size() << " tranches alone, copied: "
                           << tTranches * 1000 / nCopies << " ns");
    }
    LOCK(cs_main);
    const int nSpendHeight = chainActive.Height() + 1;
    for (const CHouse* p : {&hSmall, &hBig}) {
        CHouseCapital cap;
        const int64_t t = MinMicros([&] { BOOST_REQUIRE(HouseCapitalForChecks(*p, nSpendHeight, 0, cap)); }, 15);
        BOOST_TEST_MESSAGE("block cost: HouseCapitalForChecks at a house of " << p->vEscrowTranche.size()
                           << " tranches: " << t << " us");
    }
}

// Blocks of pledge MERGEs, from the switch, each spending its partner's two live pledge coins and reading the coins of
// the partner's other 62 pledge outpoints (spent): one house's 63 (one a partner, the most a block holds at a house) and
// 8 houses' 504, at houses as SeedHouse makes them (one tranche) and at houses of 4,096 tranches (each MERGE folds its
// partner's 64). A MERGE's time is the slope between the two blocks; beside it, its charge, the most MERGEs a block holds
// at that charge (or by weight), and that block's time; and the same at one unit a pledge coin read. Recorded, not
// asserted; off by default.
BOOST_AUTO_TEST_CASE(block_cost_pledge_merges, *boost::unit_test::disabled())
{
    MineEmpty(51 + (int)HOUSE_RAMP_FULL_PERIODS);   // every tranche below (from heights 1 to 50) fully ramped
    const size_t nHouses = 8;
    std::vector<CTransactionRef> vOne[2], vAll[2];   // [at the houses of 4,096 tranches]
    uint64_t nTranches[2] = {0, 0};
    {
        LOCK(cs_main);
        for (int fBig = 0; fBig < 2; fBig++) {
            for (size_t k = 0; k < nHouses; k++) {
                const uint32_t nID = 2400 + 100 * (uint32_t)fBig + (uint32_t)k;
                COutPoint outPledge;
                std::vector<COutPoint> vChange;
                CHouse h = SeedHouse(nID, 0, false, 0, 0, MAX_HOUSE_PARTNERS - 1, outPledge, vChange);
                std::vector<CEscrowTranche>& vTranche = h.vEscrowTranche.Edit();
                while (fBig && vTranche.size() < (size_t)MAX_HOUSE_PARTNERS * MAX_HOUSE_PLEDGE_OUTPOINTS)
                    vTranche.emplace_back((uint32_t)(vTranche.size() % MAX_HOUSE_PARTNERS), HOUSE_MIN_PLEDGE,
                                          1u + (uint32_t)(vTranche.size() % 50));
                std::vector<std::pair<COutPoint, COutPoint>> vLive(h.vPartner.size());
                for (uint32_t p = 1; p < h.vPartner.size(); p++) {
                    HousePartner& partner = h.vPartner.Edit(p);
                    partner.vOutPledge.resize(MAX_HOUSE_PLEDGE_OUTPOINTS - 2);
                    vLive[p] = std::make_pair(Escrow(nID, h.houseID, HOUSE_MIN_PLEDGE),
                                              Escrow(nID, h.houseID, HOUSE_MIN_PLEDGE));
                    partner.vOutPledge.push_back(vLive[p].first);
                    partner.vOutPledge.push_back(vLive[p].second);
                    std::sort(partner.vOutPledge.begin(), partner.vOutPledge.end());
                    partner.amountPledge = (CAmount)MAX_HOUSE_PLEDGE_OUTPOINTS * HOUSE_MIN_PLEDGE;
                }
                BOOST_REQUIRE(SideDBTestAccess::WriteHouse(*phousetree, h));
                BOOST_REQUIRE(phousetree->GetHouse(nID, h));
                nTranches[fBig] = h.vEscrowTranche.size();
                for (uint32_t p = 1; p < h.vPartner.size(); p++) {
                    const CTransactionRef tx = BcMerge(h, HOUSE_ESCROW_LIST_PLEDGE, {{vLive[p].first, HOUSE_MIN_PLEDGE},
                                                                                {vLive[p].second, HOUSE_MIN_PLEDGE}});
                    if (k == 0)
                        vOne[fBig].push_back(tx);
                    vAll[fBig].push_back(tx);
                }
            }
        }
    }
    struct HeightScope {
        const int n = Params().GetConsensus().nFamilyRuleHeight;
        ~HeightScope() { UpdateFamilyRuleHeight(n); }
    } restore;
    UpdateFamilyRuleHeight(chainActive.Height() + 1);
    const std::function<bool(uint32_t, CHouse&)> fnAtStart = [](uint32_t n, CHouse& h) {
        return phousetree->GetHouse(n, h);
    };
    for (int fBig = 0; fBig < 2; fBig++) {
        const std::string strAt = strprintf("at houses of %u tranches", (unsigned)nTranches[fBig]);
        const int64_t tOne = CheckTimed(NextBlock(vOne[fBig]), 5, "63 pledge MERGEs " + strAt);
        const int64_t tAll = CheckTimed(NextBlock(vAll[fBig]), 3, "504 pledge MERGEs " + strAt);
        const int64_t nNs = (tAll - tOne) * 1000 / (int64_t)(vAll[fBig].size() - vOne[fBig].size());
        uint64_t nUnits = 0;
        {
            LOCK(cs_main);
            nUnits = TxWalkUnits(*vOne[fBig][0], chainActive.Height() + 1, fnAtStart);
        }
        BOOST_CHECK_EQUAL(nUnits, 1 + MAX_HOUSE_PLEDGE_OUTPOINTS * PLEDGE_COIN_READ_UNITS +
                                      (nTranches[fBig] + TRANCHES_A_UNIT) / TRANCHES_A_UNIT);
        const uint64_t nByWeight = MAX_BLOCK_WEIGHT / (uint64_t)GetTransactionWeight(*vOne[fBig][0]);
        const uint64_t nAtOneUnit = nUnits - MAX_HOUSE_PLEDGE_OUTPOINTS * (PLEDGE_COIN_READ_UNITS - 1);
        for (const uint64_t n : {nUnits, nAtOneUnit}) {
            const uint64_t nFit = std::min(MAX_BLOCK_WALK_UNITS / n, nByWeight);
            BOOST_TEST_MESSAGE("block cost: a pledge MERGE " << strAt << ": " << nNs << " ns (63: " << tOne
                               << " us, 504: " << tAll << " us); at " << n << " units a block holds " << nFit
                               << " (by weight " << nByWeight << "): " << (int64_t)nFit * nNs / 1000000 << " ms");
        }
    }
}

// (g) A shortfall add at a ledger of 12,961 entries (one lapse window's clock values), in its parts: the read (the
// record's bytes and their decode), the prune (the copy into vKeep and back), the write (the encode and the record's
// bytes); and blocks of short SWAP_PAYs from the switch, as many as the walk units let in, each adding a shortfall at a
// house whose ledger holds 12,960 entries: at as many houses (4,476 units each besides SWAP_PAY's row: the house's
// ledger named, 2,233, 10 a unit and the block read's 203, its partner record read, 10, and the add, 2,233) and at one
// house (the house named once, then 2,233 an add and the row).
// The same two blocks with a large undo record keyed just after the chain clock record (a young chain's units DB, with
// no rate-day, vault or demand record between them, can hold one after a block of large adds), -checkstages off (it
// checks each memo value against a fresh read): the clock read once a view a block, and with its memo off, at each
// read. Then on a units DB laid out as a chain's (rate-day and vault records between the chain clock and the undo
// records, each seeding's undo record kept whole), ledgers of 64 m - 1 entries (63, 255, 511, 4,095), as many pays as
// the walk units or the weight let in, each at its own house. SWAP_PAY changes no house record, so a block may hold many
// at one house. The one-house block's ledger, add by add and connected: one entry more, at the block's clock.
BOOST_AUTO_TEST_CASE(block_cost_swap_pay_blocks, *boost::unit_test::disabled())
{
    const size_t E = 12961;
    {
        const uint32_t nID = 7;
        CUnitsView units(nullptr);
        CShortfallLedger led;
        for (size_t i = 0; i < E; i++)
            led.vEntry.emplace_back((int64_t)(1000 + i), (uint64_t)(1 + i));
        units.Put(ShortfallLedgerKey(nID), led);
        const int64_t nNow = 1000 + (int64_t)E - 1, nLapse = 1000000;
        CShortfallLedger got;
        const int64_t tGet = MinMicros([&] {
            got = CShortfallLedger();
            BOOST_REQUIRE(units.Get(ShortfallLedgerKey(nID), got));
        }, 9);
        const int64_t tPrune = MinMicros([&] {
            std::vector<std::pair<int64_t, uint64_t>> vKeep;
            for (const auto& e : got.vEntry)
                if (e.first + nLapse >= nNow)
                    vKeep.push_back(e);
            got.vEntry = vKeep;
        }, 9);
        const int64_t tPut = MinMicros([&] { units.Put(ShortfallLedgerKey(nID), got); }, 9);
        UnitsValue raw;
        BOOST_REQUIRE(units.GetRaw(ShortfallLedgerKey(nID), raw));
        const int64_t tRaw = MinMicros([&] {
            UnitsValue r;
            BOOST_REQUIRE(units.GetRaw(ShortfallLedgerKey(nID), r));
        }, 9);
        CSwapRecord rec;
        rec.nHouseID = nID;
        rec.nUnits = 12000;
        rec.nBid0 = 1200;
        rec.vchPayoutScript = {0x51};
        const uint256 lock = uint256S("5f");
        SwapOpen(units, lock, rec);
        const int64_t tSettle = MinMicros([&] { SwapSettle(units, lock, SWAP_PAID, 1000, 0, nNow, nLapse, true); }, 9);
        BOOST_TEST_MESSAGE("block cost (g): a shortfall add at " << E << " entries (" << raw.size() << " bytes): read "
                           << tGet << " us (of it the bytes' copy " << tRaw << " us), prune " << tPrune << " us, write "
                           << tPut << " us; the add whole " << tSettle << " us");
    }
    struct HeightScope {
        const int n = Params().GetConsensus().nFamilyRuleHeight;
        ~HeightScope() { UpdateFamilyRuleHeight(n); }
    } restore;
    const uint64_t UNITS = 12000, SHORT = 2000;   // 12 g demanded at a bid of 1,200, paid at the bid now (1,000)
    const size_t EB = 12960;   // the window's clock values below the block's: its first add at a house opens an entry
    // Each house is named once: its ledger and its partner record (one partner, under one KiB) read, its ledger stored
    // and its header group written; each pay its add and SWAP_PAY's row (its base; the row has no per-KiB term)
    const OpRule& rPay = GetOpRule(TRANSACTION_NOTE_VERSION, NOTE_OP_SWAP_PAY);
    BOOST_REQUIRE_EQUAL(rPay.nKiBWalkUnits, 0U);
    const uint64_t nRow = rPay.nBaseWalkUnits;
    const uint64_t nRead = BcRead(EB) + HOUSE_PARTNERS_READ_UNITS, nWrite = BcWrite(EB) + nRow;
    const uint64_t nStore = BcStore(EB) + HOUSE_HEADER_WRITE_UNITS;
    const size_t nHouses = MAX_BLOCK_WALK_UNITS / (nRead + nStore + nWrite),
                 nAtOne = (MAX_BLOCK_WALK_UNITS - nRead - nStore) / nWrite;
    BOOST_REQUIRE_EQUAL(nRead + nWrite - nRow, 4476U);
    const uint32_t nOne = 2999;
    std::vector<CTransactionRef> vMany, vOne, vSweep;
    int64_t nClockTip = 0;
    size_t nByWeight = 0;
    auto fnLock = [](uint32_t nID, size_t i) {
        return ArithToUint256(arith_uint256(0x5bf00000ULL + (uint64_t)nID * 4096 + i));
    };
    // n entries, one a clock value, at the n clock values up to the tip's: all inside the next block's window
    auto fnLedger = [&](size_t n) {
        CShortfallLedger led;
        led.vEntry.reserve(n);
        for (size_t i = 0; i < n; i++)
            led.vEntry.emplace_back(nClockTip - (int64_t)n + 1 + (int64_t)i, SHORT);
        return led;
    };
    auto fnSeedHouse = [&](uint32_t nID) {
        COutPoint outPledge;
        std::vector<COutPoint> vChange;
        SeedHouse(nID, 0, false, 0, 0, 0, outPledge, vChange);
    };
    {
        LOCK(cs_main);
        CUnitsView v(punitsdb.get());
        CChainClock clock;
        BOOST_REQUIRE(GetChainClock(v, clock));
        nClockTip = ClockAtHeight(chainActive.Height()).Value();
        auto fnPay = [&](uint32_t nID, size_t i) { return ShortSwapPay(v, clock, nID, fnLock(nID, i)); };
        const CShortfallLedger led = fnLedger(EB);
        for (size_t k = 0; k <= nHouses; k++) {
            const uint32_t nID = k == nHouses ? nOne : 3000 + (uint32_t)k;
            fnSeedHouse(nID);
            v.Put(ShortfallLedgerKey(nID), led);
            const size_t nPays = k == nHouses ? nAtOne : 1;
            for (size_t i = 0; i < nPays; i++)
                (k == nHouses ? vOne : vMany).push_back(fnPay(nID, i));
            v.Put(SwapPendingKey(nID), (uint64_t)(nPays * UNITS));
        }
        // The sweep's houses: as many as the block's weight lets pay, each once
        nByWeight = (MAX_BLOCK_WEIGHT - 40000) / ((size_t)GetTransactionWeight(*vMany[0]) + 8);
        for (size_t k = 0; k < nByWeight; k++) {
            const uint32_t nID = 8000 + (uint32_t)k;
            fnSeedHouse(nID);
            vSweep.push_back(fnPay(nID, 0));
            v.Put(SwapPendingKey(nID), UNITS);
        }
        WriteUnitsSeed(v);
        UpdateFamilyRuleHeight(chainActive.Height() + 1);
    }
    CompactSideDB();
    const std::string strNeighbours = ClockNeighbours(4);   // its checks log too: not inside a message
    BOOST_TEST_MESSAGE("block cost (g): the keys after the chain clock record: " << strNeighbours);
    auto fnUnits = [&](const CBlock& block) {
        LOCK(cs_main);
        const std::function<bool(uint32_t, CHouse&)> fnAtStart = [](uint32_t n, CHouse& h) {
            return phousetree->GetHouse(n, h);
        };
        CUnitsView v(punitsdb.get());
        BlockWalkMeter meter(chainActive.Height() + 1, fnAtStart,
                             [&](uint32_t n) { return ShortfallLedgerEntries(v, n); }, NoBills, true);
        for (size_t i = 1; i < block.vtx.size(); i++)
            meter.Add(*block.vtx[i]);
        return meter.Total();
    };
    const CBlock blockMany = NextBlock(vMany), blockOne = NextBlock(vOne);
    BOOST_CHECK_EQUAL(fnUnits(blockMany), nHouses * (nRead + nStore + nWrite));
    BOOST_CHECK_EQUAL(fnUnits(blockOne), nRead + nStore + nAtOne * nWrite);
    const std::string strMany = strprintf("%u SWAP_PAYs at %u houses", nHouses, nHouses);
    const std::string strOne = strprintf("%u SWAP_PAYs at one house", nAtOne);
    const int64_t tManyFirst = CheckOnce(blockMany, strMany);
    const int64_t tMany = CheckTimed(blockMany, 3, strMany);
    const int64_t tOneFirst = CheckOnce(blockOne, strOne);
    const int64_t tOne = CheckTimed(blockOne, 3, strOne);
    BOOST_TEST_MESSAGE("block cost (g): " << nHouses << " short SWAP_PAYs at " << nHouses << " houses of " << EB
                       << " ledger entries (" << fnUnits(blockMany) << " units): ConnectBlock " << tMany << " us ("
                       << tMany * 1000 / (int64_t)nHouses << " ns a pay; first check " << tManyFirst << " us)");
    BOOST_TEST_MESSAGE("block cost (g): " << nAtOne << " at one such house (" << fnUnits(blockOne) << " units): "
                       << tOne << " us (" << tOne * 1000 / (int64_t)nAtOne << " ns a pay; first check " << tOneFirst
                       << " us)");
    // The two blocks with a large undo record keyed just after the chain clock record: nHouses before-images of ledgers
    // of 12,961 entries (a full block of adds at as many houses leaves as much), under the first undo key
    {
        struct CheckStagesOff {
            const bool f = g_fCheckStages;
            CheckStagesOff() { g_fCheckStages = false; }
            ~CheckStagesOff() { g_fCheckStages = f; }
        } stagesOff;
        struct MemoOn {
            ~MemoOn() { SetChainClockMemoForTest(true); }
        } memoOn;
        const UnitsKey keyUndo = UnitsKey(UNITS_BLOCK_UNDO).Hash(uint256());
        size_t nUndoBytes = 0;
        {
            LOCK(cs_main);
            CUnitsBlockUndo undo;
            CDataStream ss(SER_DISK, CLIENT_VERSION);
            ss << fnLedger(E);
            const UnitsValue value(ss.begin(), ss.end());
            for (size_t k = 0; k < nHouses; k++)
                undo.vBefore.emplace_back(ShortfallLedgerKey(90000 + (uint32_t)k), UnitsSlot(value));
            nUndoBytes = nHouses * value.size();
            BOOST_REQUIRE(SideDBTestAccess::Write(*punitsdb, keyUndo, undo));
        }
        CompactSideDB();
        const std::string strBeside = ClockNeighbours(2);
        BOOST_TEST_MESSAGE("block cost (g): a large undo record (" << nUndoBytes << " bytes of before-images) keyed"
                           << " after the chain clock record: " << strBeside);
        auto fnReads = [](const std::function<void()>& fn) {
            const uint64_t n0 = ChainClockReadsForTest();
            fn();
            return ChainClockReadsForTest() - n0;
        };
        int64_t tManyMemoFirst = 0, tManyMemo = 0, tOneMemoFirst = 0, tOneMemo = 0, tManyOff = 0, tOneOff = 0;
        const uint64_t nReadsMany = fnReads([&] { tManyMemoFirst = CheckOnce(blockMany, strMany); });
        tManyMemo = CheckTimed(blockMany, 3, strMany);
        const uint64_t nReadsOne = fnReads([&] { tOneMemoFirst = CheckOnce(blockOne, strOne); });
        tOneMemo = CheckTimed(blockOne, 3, strOne);
        SetChainClockMemoForTest(false);
        const uint64_t nReadsManyOff = fnReads([&] { tManyOff = CheckOnce(blockMany, strMany); });
        const uint64_t nReadsOneOff = fnReads([&] { tOneOff = CheckOnce(blockOne, strOne); });
        SetChainClockMemoForTest(true);
        BOOST_CHECK(nReadsMany < nReadsManyOff);
        BOOST_CHECK(nReadsOne < nReadsOneOff);
        BOOST_TEST_MESSAGE("block cost (g): beside the large undo record, -checkstages off: " << strMany << " "
                           << tManyMemo << " us (first check " << tManyMemoFirst << " us, " << nReadsMany
                           << " chain clock reads), memo off " << tManyOff << " us (" << nReadsManyOff << " reads); "
                           << strOne << " " << tOneMemo << " us (first check " << tOneMemoFirst << " us, " << nReadsOne
                           << " reads), memo off " << tOneOff << " us (" << nReadsOneOff << " reads)");
        BOOST_REQUIRE(SideDBTestAccess::Erase(*punitsdb, keyUndo));
        CompactSideDB();
    }
    // A chain's layout: each house's rate days (seven a series) and vault sequence, between the chain clock record and
    // the undo records
    {
        LOCK(cs_main);
        CUnitsView v(punitsdb.get());
        std::vector<uint32_t> vID;
        for (size_t k = 0; k < nHouses; k++)
            vID.push_back(3000 + (uint32_t)k);
        vID.push_back(nOne);
        for (size_t k = 0; k < nByWeight; k++)
            vID.push_back(8000 + (uint32_t)k);
        CRateDay day;
        day.nMaxBid = 1000;
        day.nMaxAsk = 1100;
        for (const uint32_t nID : vID) {
            for (uint32_t d = 0; d < 7; d++) {
                v.Put(RateDayKey(nID, 20000 + d, RATE_SERIES_ECX), day);
                v.Put(RateDayKey(nID, 20000 + d, RATE_SERIES_USD), day);
            }
            v.Put(HouseVaultSeqKey(nID), (uint64_t)1);
        }
        WriteUnitsSeed(v);
    }
    CompactSideDB();
    const std::string strLaidOut = ClockNeighbours(2);
    BOOST_TEST_MESSAGE("block cost (g): laid out as a chain's, the keys after the chain clock record: " << strLaidOut);
    // Smaller ledgers, 64 m - 1 entries (the most m units count), each pay at its own house: as many pays as the walk
    // units (the read and the add, each 10 m and the block read's 203, the house's partner record read, 10, the store,
    // the header group and the row) or the weight let in; each seeding's before-images kept in the tip's undo record
    for (const uint64_t m : {1, 4, 8, 64}) {
        const size_t nE = (size_t)(64 * m - 1);
        const uint64_t nEach = BcRead(nE) + BcWrite(nE) + BcStore(nE) + HOUSE_PARTNERS_READ_UNITS + nRow +
                               HOUSE_HEADER_WRITE_UNITS;
        BOOST_REQUIRE_EQUAL(nEach - nRow - HOUSE_HEADER_WRITE_UNITS, 416 + (20 + SHORTFALL_LEDGER_STORE_UNITS) * m);
        const size_t n = std::min(nByWeight, (size_t)(MAX_BLOCK_WALK_UNITS / nEach));
        {
            LOCK(cs_main);
            CUnitsView v(punitsdb.get());
            const CShortfallLedger led = fnLedger(nE);
            for (size_t k = 0; k < n; k++)
                v.Put(ShortfallLedgerKey(8000 + (uint32_t)k), led);
            std::map<UnitsKey, UnitsSlot> mapChange, mapBefore;
            v.GetChanges(mapChange, mapBefore);
            BOOST_REQUIRE(SideDBTestAccess::WriteBlock(*punitsdb, mapChange, mapBefore,
                                                       chainActive.Tip()->GetBlockHash()));
        }
        CompactSideDB();
        const CBlock block = NextBlock(std::vector<CTransactionRef>(vSweep.begin(), vSweep.begin() + n));
        const uint64_t nUnits = fnUnits(block);
        BOOST_CHECK_EQUAL(nUnits, n * nEach);
        const std::string strSweep = strprintf("%u SWAP_PAYs at houses of %u entries", n, nE);
        const int64_t tFirst = CheckOnce(block, strSweep);
        const int64_t t = CheckTimed(block, 3, strSweep);
        // Its parts, a pass over its houses on fresh views over the units DB: each ledger's length (the walk units'
        // read), and each add (SwapSettle, on one view, as the block's)
        int64_t tLen = 0, tAdd = 0;
        {
            LOCK(cs_main);
            int64_t t0 = GetTimeMicros();
            {
                CUnitsView v(punitsdb.get());
                for (size_t k = 0; k < n; k++)
                    BOOST_CHECK_EQUAL(ShortfallLedgerEntries(v, 8000 + (uint32_t)k), nE);
            }
            tLen = GetTimeMicros() - t0;
            t0 = GetTimeMicros();
            {
                CUnitsView v(punitsdb.get());
                for (size_t k = 0; k < n; k++)
                    SwapSettle(v, fnLock(8000 + (uint32_t)k, 0), SWAP_PAID, 1000, 0, nClockTip + 1, 12960, true);
            }
            tAdd = GetTimeMicros() - t0;
        }
        BOOST_TEST_MESSAGE("block cost (g): " << n << " short SWAP_PAYs at " << n << " houses of " << nE
                           << " ledger entries (" << nUnits << " units; by weight " << nByWeight << "): ConnectBlock "
                           << t << " us (" << t * 1000 / (int64_t)n << " ns a pay; first check " << tFirst
                           << " us; of it the length read " << tLen * 1000 / (int64_t)n << " ns, the add "
                           << tAdd * 1000 / (int64_t)n << " ns)");
    }
    // The one-house block's adds, one by one on a view over the units DB as ConnectBlock's: the first opens the
    // block's entry (E + 1), each later one joins it
    {
        LOCK(cs_main);
        CUnitsView v(punitsdb.get());
        BOOST_REQUIRE_EQUAL(ShortfallLedgerEntries(v, nOne), EB);
        size_t nMost = 0;
        for (size_t i = 0; i < nAtOne; i++) {
            SwapSettle(v, fnLock(nOne, i), SWAP_PAID, 1000, 0, nClockTip + 1, 12960, true);
            const size_t nNow = (size_t)ShortfallLedgerEntries(v, nOne);
            BOOST_CHECK_EQUAL(nNow, EB + 1);
            nMost = std::max(nMost, nNow);
        }
        BOOST_TEST_MESSAGE("block cost (g): the one-house block's " << nAtOne << " adds, one by one: " << EB
                           << " entries before, at most " << nMost << " after any");
    }
    // The one-house block connected: one entry more, at the block's clock, holding every add
    sidechain_test::ProcessBlockWithoutMainchain(std::make_shared<const CBlock>(blockOne));
    LOCK(cs_main);
    BOOST_REQUIRE(chainActive.Tip()->GetBlockHash() == blockOne.GetHash());
    const int64_t nClock = ClockAtHeight(chainActive.Height()).Value();
    BOOST_REQUIRE_EQUAL(nClock, nClockTip + 1);
    CUnitsView v(punitsdb.get());
    CShortfallLedger led;
    BOOST_REQUIRE(v.Get(ShortfallLedgerKey(nOne), led));
    BOOST_CHECK_EQUAL(led.vEntry.size(), EB + 1);
    BOOST_CHECK_EQUAL(led.vEntry.back().first, nClock);
    BOOST_CHECK_EQUAL(led.vEntry.back().second, nAtOne * SHORT);
    BOOST_TEST_MESSAGE("block cost (g): the house's ledger after the block: " << led.vEntry.size() << " entries, the last"
                       << " at the block's clock " << nClock << " holding " << led.vEntry.back().second << " mg");
}

// (h) A settle NET naming as many houses whose ledgers hold 12,961 entries (one lapse window's clock values) as the walk
// units let in, past the NET row's base and its walk units a KiB of the tx: 2,243 units each (the ledger's, 10 a unit and
// the block read's 203, and the partner record's read, 10) and SETTLE_HOUSE_UNITS, in a ring (each house presents the
// next one's notes, so every position nets to nothing), one approver and a presenter a house. And the same block once the
// ledgers are gone.
BOOST_AUTO_TEST_CASE(block_cost_settle_net_block, *boost::unit_test::disabled())
{
    struct HeightScope {
        const int n = Params().GetConsensus().nFamilyRuleHeight;
        ~HeightScope() { UpdateFamilyRuleHeight(n); }
    } restore;
    const size_t E = 12961;
    const uint64_t nRead = BcRead(E) + HOUSE_PARTNERS_READ_UNITS, U = 1000;   // each house's partner record under 1 KiB
    const OpRule& rule = GetOpRule(TRANSACTION_SETTLE_VERSION, SETTLE_OP_NET);
    const uint64_t nNetBase = rule.nBaseWalkUnits;
    // The houses seeded: the most the units let in past the base alone. The NET names the most of them its walk units a
    // KiB of the tx let in too.
    const size_t H0 = (MAX_BLOCK_WALK_UNITS - nNetBase) / (nRead + SETTLE_HOUSE_UNITS);
    size_t H = H0;
    CMutableTransaction mtx;
    {
        LOCK(cs_main);
        const int64_t nClockTip = ClockAtHeight(chainActive.Height()).Value();
        CShortfallLedger led;
        for (size_t i = 0; i < E; i++)
            led.vEntry.emplace_back(nClockTip - 12960 + (int64_t)i, (uint64_t)1);
        CUnitsView v(punitsdb.get());
        std::vector<CHouse> vHouse;
        std::vector<CKey> vPresenter;
        for (size_t k = 0; k < H0; k++) {
            const uint32_t nID = 6000 + (uint32_t)k;
            COutPoint outPledge;
            std::vector<COutPoint> vChange;
            vHouse.push_back(SeedHouse(nID, 0, false, 0, 0, 0, outPledge, vChange, [&](CHouse& h) {
                h.nMintedUnits = 10 * U;
                h.amountLastAttestReserves = 10 * COIN;
                h.nLastAttestHeight = (uint32_t)chainActive.Height();
            }));
            v.Put(ShortfallLedgerKey(nID), led);
            vPresenter.push_back(BcKey(nID, 900));
            keystore.AddKey(vPresenter.back());
        }
        WriteUnitsSeed(v);
        CompactSideDB();
        // The NET of the first h houses, signed
        auto Build = [&](size_t h) -> CMutableTransaction {
            CMutableTransaction m;
            SettleNet n;
            std::vector<uint256> vCanonical;
            for (size_t k = 0; k < h; k++) {
                n.vHouseID.push_back(vHouse[k].nHouseID);
                n.vReceive.push_back(0);
                n.vPrevMintedUnits.push_back(vHouse[k].nMintedUnits);
                n.vPrevLastSettleHeight.push_back(vHouse[k].nLastSettleHeight);
                n.vPresentKey.push_back(BcV(vPresenter[k].GetPubKey()));
                n.vPresentSig.push_back(std::vector<unsigned char>(72, 0x30));
                n.vApproverIndex.push_back(std::vector<uint32_t>{0});
                n.vApproverSig.push_back(std::vector<std::vector<unsigned char>>{std::vector<unsigned char>(72, 0x30)});
                vCanonical.push_back(vHouse[k].houseID);
                // ascending (presenter, issuer): house k presents house k + 1's notes (the last, the first's)
                SettleNetBundle b;
                b.nPresenter = vHouse[k].nHouseID;
                b.nIssuer = vHouse[(k + 1) % h].nHouseID;
                b.nUnits = U;
                b.nCount = 1;
                n.vBundle.push_back(b);
                const COutPoint o = NewOut();   // the issuer's note on the presenter's key
                const CScript script = GetScriptForDestination(vPresenter[k].GetPubKey().GetID());
                Coin coin(CTxOut(NOTE_DUST_VALUE, script), 1, false, false, false, uint256());
                coin.SetNote(b.nIssuer, U);
                pcoinsTip->AddCoin(o, std::move(coin), false);
                mapOwned[o] = CTxOut(NOTE_DUST_VALUE, script);
                m.vin.push_back(CTxIn(o));
            }
            n.nExpiryHeight = (uint32_t)chainActive.Height() + 10;
            m.nVersion = TRANSACTION_SETTLE_VERSION;
            m.nSettleOp = SETTLE_OP_NET;
            m.vin.push_back(CTxIn(Fund()));
            m.vout.emplace_back(COIN - OP_FEE, BcP2PKH(0x66));
            m.vchSettlePayload = BcEnc(n);
            const uint256 sighash = SettleNetSigHash(CTransaction(m), SettleHousesID(vCanonical));
            for (size_t k = 0; k < h; k++) {
                BOOST_REQUIRE(BcKey(vHouse[k].nHouseID, 0).Sign(sighash, n.vApproverSig[k][0]));
                BOOST_REQUIRE(vPresenter[k].Sign(sighash, n.vPresentSig[k]));
            }
            m.vchSettlePayload = BcEnc(n);
            SignOwned(m);
            return m;
        };
        mtx = Build(H);
        while (nNetBase + H * (nRead + SETTLE_HOUSE_UNITS + HOUSE_HEADER_WRITE_UNITS) +
                   TxKiBWalkUnits(rule, CTransaction(mtx)) >
               MAX_BLOCK_WALK_UNITS)
            mtx = Build(--H);
        BOOST_REQUIRE(H >= MAX_SETTLE_NET_HOUSES_POLICY);
        UpdateFamilyRuleHeight(chainActive.Height() + 1);
    }
    const CTransactionRef tx = MakeTransactionRef(mtx);
    const CBlock block = NextBlock({tx});
    {
        LOCK(cs_main);
        const std::function<bool(uint32_t, CHouse&)> fnAtStart = [](uint32_t n, CHouse& h) {
            return phousetree->GetHouse(n, h);
        };
        CUnitsView v(punitsdb.get());
        BlockWalkMeter meter(chainActive.Height() + 1, fnAtStart,
                             [&](uint32_t n) { return ShortfallLedgerEntries(v, n); }, NoBills, true);
        BOOST_CHECK_EQUAL(meter.Add(*tx), nNetBase + H * (nRead + SETTLE_HOUSE_UNITS + HOUSE_HEADER_WRITE_UNITS) +
                                              TxKiBWalkUnits(rule, *tx));
        BOOST_CHECK(meter.Total() <= MAX_BLOCK_WALK_UNITS);
        BOOST_CHECK_EQUAL(nRead, 2243U);
    }
    const int64_t tFirst = CheckOnce(block, strprintf("a settle NET of %u houses", H));
    const int64_t t = CheckTimed(block, 3, strprintf("a settle NET of %u houses", H));
    // Its ledger reads in parts, a house at a time on fresh views over the units DB (the least of three passes over the
    // houses): the length (the walk units' read), the record decoded, and its sums by clock (ShortfallLedgerSums)
    {
        LOCK(cs_main);
        const int64_t nClockNow = ClockAtHeight(chainActive.Height()).Value() + 1;
        int64_t tLen = std::numeric_limits<int64_t>::max(), tRec = tLen, tSums = tLen;
        uint64_t nLive = 0;
        for (int r = 0; r < 3; r++) {
            int64_t aLen = 0, aRec = 0, aSums = 0;
            for (size_t k = 0; k < H; k++) {
                const uint32_t nID = 6000 + (uint32_t)k;
                CUnitsView v(punitsdb.get());
                const int64_t t0 = GetTimeMicros();
                BOOST_CHECK_EQUAL(ShortfallLedgerEntries(v, nID), E);
                const int64_t t1 = GetTimeMicros();
                CShortfallLedger led;
                BOOST_REQUIRE(v.GetRecord(ShortfallLedgerKey(nID), led) == ReadResult::Found);
                const int64_t t2 = GetTimeMicros();
                const ShortfallLedgerSums sums(led);
                nLive += sums.LiveMg(nClockNow, 12960);
                const int64_t t3 = GetTimeMicros();
                aLen += t1 - t0;
                aRec += t2 - t1;
                aSums += t3 - t2;
            }
            tLen = std::min(tLen, aLen);
            tRec = std::min(tRec, aRec);
            tSums = std::min(tSums, aSums);
        }
        BOOST_CHECK(nLive > 0);
        BOOST_TEST_MESSAGE("block cost (h): a house's ledger of " << E << " entries, read: its length "
                           << tLen * 1000 / (int64_t)H << " ns, its record decoded " << tRec * 1000 / (int64_t)H
                           << " ns, its sums by clock " << tSums * 1000 / (int64_t)H << " ns");
    }
    {
        LOCK(cs_main);
        CUnitsView v(punitsdb.get());
        for (size_t k = 0; k < H0; k++)
            v.Erase(ShortfallLedgerKey(6000 + (uint32_t)k));
        WriteUnitsSeed(v);
    }
    CompactSideDB();
    const int64_t tNone = CheckTimed(block, 3, "the settle NET with no ledgers");
    BOOST_TEST_MESSAGE("block cost (h): a settle NET of " << H << " houses of " << E << " ledger entries ("
                       << H * nRead << " units; " << GetTransactionWeight(*tx) << " weight, " << tx->vin.size()
                       << " inputs): ConnectBlock " << t << " us (first check " << tFirst << " us); with no ledgers "
                       << tNone << " us: the ledgers " << (t - tNone) * 1000 / (int64_t)H << " ns a house");
}

// (i) Short SWAP_PAYs at houses whose ledgers hold one entry, each house keyed just before one whose ledger holds
// 12,961 (house ids in pairs, so the small record and the large one share a LevelDB block), 473 units each and the row
// (the read and the add, each 10 and the block read's 203, the store's 37, the partner record's read, 10, and
// SWAP_PAY's base): 1,000
// of them are over the walk budget, refused; as many as the walk units let in, the block and one small ledger's length
// read, against the same once the large ledgers are gone.
BOOST_AUTO_TEST_CASE(block_cost_small_ledgers_beside_large, *boost::unit_test::disabled())
{
    struct HeightScope {
        const int n = Params().GetConsensus().nFamilyRuleHeight;
        ~HeightScope() { UpdateFamilyRuleHeight(n); }
    } restore;
    const size_t K = 1000, EL = 12961;
    const uint64_t SHORT = 2000;
    const OpRule& rPay = GetOpRule(TRANSACTION_NOTE_VERSION, NOTE_OP_SWAP_PAY);
    BOOST_REQUIRE_EQUAL(rPay.nKiBWalkUnits, 0U);
    const uint64_t nEach = BcRead(1) + BcWrite(1) + BcStore(1) + HOUSE_PARTNERS_READ_UNITS + rPay.nBaseWalkUnits +
                           HOUSE_HEADER_WRITE_UNITS;
    const size_t nFit = MAX_BLOCK_WALK_UNITS / nEach;
    BOOST_REQUIRE_EQUAL(nEach - rPay.nBaseWalkUnits, 436U + SHORTFALL_LEDGER_STORE_UNITS + HOUSE_HEADER_WRITE_UNITS);
    BOOST_REQUIRE(K * nEach > MAX_BLOCK_WALK_UNITS);
    std::vector<CTransactionRef> vtx;
    {
        LOCK(cs_main);
        CUnitsView v(punitsdb.get());
        CChainClock clock;
        BOOST_REQUIRE(GetChainClock(v, clock));
        const int64_t nClockTip = ClockAtHeight(chainActive.Height()).Value();
        CShortfallLedger ledSmall, ledLarge;
        ledSmall.vEntry.emplace_back(nClockTip, SHORT);
        for (size_t i = 0; i < EL; i++)
            ledLarge.vEntry.emplace_back(nClockTip - 12960 + (int64_t)i, SHORT);
        for (size_t k = 0; k < K; k++) {
            const uint32_t nSmall = 20000 + 2 * (uint32_t)k, nLarge = nSmall + 1;
            COutPoint outPledge;
            std::vector<COutPoint> vChange;
            SeedHouse(nSmall, 0, false, 0, 0, 0, outPledge, vChange);
            v.Put(ShortfallLedgerKey(nSmall), ledSmall);
            v.Put(ShortfallLedgerKey(nLarge), ledLarge);
            vtx.push_back(ShortSwapPay(v, clock, nSmall, ArithToUint256(arith_uint256(0x5bd00000ULL + k))));
            v.Put(SwapPendingKey(nSmall), (uint64_t)12000);
        }
        WriteUnitsSeed(v);
        UpdateFamilyRuleHeight(chainActive.Height() + 1);
    }
    CompactSideDB();
    const std::string strNeighbours = ClockNeighbours(4);   // its checks log too: not inside a message
    BOOST_TEST_MESSAGE("block cost (i): the keys after the chain clock record: " << strNeighbours);
    const CBlock block = NextBlock(std::vector<CTransactionRef>(vtx.begin(), vtx.begin() + nFit));
    const CBlock blockAll = NextBlock(vtx);
    auto fnUnits = [&](const CBlock& b) {
        LOCK(cs_main);
        const std::function<bool(uint32_t, CHouse&)> fnAtStart = [](uint32_t n, CHouse& h) {
            return phousetree->GetHouse(n, h);
        };
        CUnitsView v(punitsdb.get());
        BlockWalkMeter meter(chainActive.Height() + 1, fnAtStart,
                             [&](uint32_t n) { return ShortfallLedgerEntries(v, n); }, NoBills, true);
        for (size_t i = 1; i < b.vtx.size(); i++)
            meter.Add(*b.vtx[i]);
        return meter.Total();
    };
    BOOST_CHECK_EQUAL(fnUnits(block), nFit * nEach);
    BOOST_CHECK_EQUAL(fnUnits(blockAll), K * nEach);
    // The block the walk units let in fits the signature-check count too: its checks and UNITS_WALK a walk unit
    {
        LOCK(cs_main);
        uint64_t nChecks = 0;
        for (size_t i = 1; i < block.vtx.size(); i++)
            nChecks += GetTxCheckUnits(*block.vtx[i], *pcoinsTip, SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS);
        const uint64_t nCount = nChecks + UNITS_WALK * fnUnits(block);
        BOOST_TEST_MESSAGE("block cost (i): the " << nFit << " pays' count: " << FormatCheckUnits(nChecks)
                           << " checks and " << FormatCheckUnits(UNITS_WALK * fnUnits(block)) << " for the walk units, "
                           << FormatCheckUnits(nCount) << " of " << FormatCheckUnits(MAX_BLOCK_CHECK_UNITS));
        BOOST_CHECK(nCount <= MAX_BLOCK_CHECK_UNITS);
    }
    int64_t tAll = 0;
    {
        LOCK(cs_main);
        CValidationState state;
        const int64_t t0 = GetTimeMicros();
        BOOST_CHECK(!TestBlockValidity(state, Params(), blockAll, chainActive.Tip(), true, false));
        tAll = GetTimeMicros() - t0;
        int nScore = 0;
        BOOST_CHECK(state.IsInvalid(nScore));
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-blk-walk-units");
        BOOST_CHECK_EQUAL(nScore, 100);
    }
    // A pass over the small ledgers' lengths on a fresh view over the units DB (the walk units' read)
    auto fnLengths = [&]() {
        LOCK(cs_main);
        CUnitsView v(punitsdb.get());
        const int64_t t0 = GetTimeMicros();
        for (size_t k = 0; k < K; k++)
            BOOST_CHECK_EQUAL(ShortfallLedgerEntries(v, 20000 + 2 * (uint32_t)k), 1U);
        return GetTimeMicros() - t0;
    };
    const int64_t tLenBeside = fnLengths();
    const int64_t tBesideFirst = CheckOnce(block, "short SWAP_PAYs at small ledgers beside large ones");
    const int64_t tBeside = CheckTimed(block, 3, "short SWAP_PAYs at small ledgers beside large ones");
    {
        LOCK(cs_main);
        CUnitsView v(punitsdb.get());
        for (size_t k = 0; k < K; k++)
            v.Erase(ShortfallLedgerKey(20000 + 2 * (uint32_t)k + 1));
        WriteUnitsSeed(v);
    }
    CompactSideDB();
    const int64_t tLenAlone = fnLengths();
    const int64_t tAlone = CheckTimed(block, 3, "short SWAP_PAYs at small ledgers alone");
    BOOST_TEST_MESSAGE("block cost (i): " << K << " short SWAP_PAYs at houses of one ledger entry, each keyed beside a"
                       << " ledger of " << EL << " entries: " << K * nEach << " units, refused in " << tAll << " us");
    BOOST_TEST_MESSAGE("block cost (i): " << nFit << " short SWAP_PAYs at houses of one ledger entry (" << nFit * nEach
                       << " units): each keyed beside a ledger of " << EL << " entries, ConnectBlock " << tBeside
                       << " us (" << tBeside * 1000 / (int64_t)nFit << " ns a pay; first check " << tBesideFirst
                       << " us; a length read " << tLenBeside * 1000 / (int64_t)K << " ns); with those gone " << tAlone
                       << " us (" << tAlone * 1000 / (int64_t)nFit << " ns a pay; a length read "
                       << tLenAlone * 1000 / (int64_t)K << " ns)");
}

// The chain clock, read once a block: inside ConnectBlock's tx loop each units view's chain clock record is read once and
// served after from the memo (under -checkstages each value served is checked against a fresh read). The same blocks
// with the memo on and off: the same verdicts, a valid block and one refused; the valid one connected with it off,
// disconnected and connected again with it on, the same side-DB bytes; and fewer record reads with it on.
BOOST_AUTO_TEST_CASE(block_cost_chain_clock_read_once_a_block)
{
    struct HeightScope {
        const int n = Params().GetConsensus().nFamilyRuleHeight;
        ~HeightScope() { UpdateFamilyRuleHeight(n); }
    } restore;
    struct MemoOn {
        ~MemoOn() { SetChainClockMemoForTest(true); }
    } memoOn;
    const size_t nHouses = 6, nEach = 4;
    std::vector<CTransactionRef> vtx;
    CTransactionRef txNoSwap;
    {
        LOCK(cs_main);
        CUnitsView v(punitsdb.get());
        CChainClock clock;
        BOOST_REQUIRE(GetChainClock(v, clock));
        const int64_t nClockTip = ClockAtHeight(chainActive.Height()).Value();
        for (size_t k = 0; k < nHouses; k++) {
            const uint32_t nID = 4400 + (uint32_t)k;
            COutPoint outPledge;
            std::vector<COutPoint> vChange;
            SeedHouse(nID, 0, false, 0, 0, 0, outPledge, vChange);
            CShortfallLedger led;
            for (size_t i = 0; i < 3 * k; i++)
                led.vEntry.emplace_back(nClockTip - (int64_t)(3 * k) + 1 + (int64_t)i, (uint64_t)2000);
            if (!led.vEntry.empty())
                v.Put(ShortfallLedgerKey(nID), led);
            for (size_t i = 0; i < nEach; i++)
                vtx.push_back(ShortSwapPay(v, clock, nID, ArithToUint256(arith_uint256(0x5be00000ULL + nID * 16 + i))));
            v.Put(SwapPendingKey(nID), (uint64_t)(nEach * 12000));
        }
        CUnitsView scratch(punitsdb.get());   // a pay whose swap the units DB never holds
        txNoSwap = ShortSwapPay(scratch, clock, 4400, ArithToUint256(arith_uint256(0x5be0ffffULL)));
        WriteUnitsSeed(v);
        UpdateFamilyRuleHeight(chainActive.Height() + 1);
    }
    std::vector<CTransactionRef> vtxBad(vtx);
    vtxBad.push_back(txNoSwap);
    const CBlock block = NextBlock(vtx), blockBad = NextBlock(vtxBad);
    auto fnVerdict = [&](const CBlock& b, uint64_t& nReads) {
        LOCK(cs_main);
        CValidationState state;
        const uint64_t n0 = ChainClockReadsForTest();
        const bool fValid = TestBlockValidity(state, Params(), b, chainActive.Tip(), true, false);
        nReads = ChainClockReadsForTest() - n0;
        int nScore = 0;
        state.IsInvalid(nScore);
        return strprintf("%d/%s/%d", fValid ? 1 : 0, state.GetRejectReason(), nScore);
    };
    uint64_t nOn = 0, nOff = 0, nBadOn = 0, nBadOff = 0;
    const std::string strOn = fnVerdict(block, nOn), strBadOn = fnVerdict(blockBad, nBadOn);
    SetChainClockMemoForTest(false);
    const std::string strOff = fnVerdict(block, nOff), strBadOff = fnVerdict(blockBad, nBadOff);
    BOOST_CHECK_EQUAL(strOn, "1//0");
    BOOST_CHECK_EQUAL(strOn, strOff);
    BOOST_CHECK(strBadOn.compare(0, 2, "0/") == 0);
    BOOST_CHECK_EQUAL(strBadOn, strBadOff);
    BOOST_CHECK(nOff >= vtx.size());
    BOOST_CHECK(nOn < nOff);
    BOOST_CHECK(nBadOn < nBadOff);
    BOOST_TEST_MESSAGE("block cost: the chain clock record read " << nOn << " times in a block of " << vtx.size()
                       << " SWAP_PAYs with its memo, " << nOff << " without; refused (" << strBadOn << "): " << nBadOn
                       << " and " << nBadOff);

    // Connected with the memo off, disconnected, connected again with it on: the same side-DB bytes
    const std::map<std::string, std::string> mapBefore = SideDBBytes();
    BOOST_REQUIRE(sidechain_test::ProcessBlockWithoutMainchain(std::make_shared<const CBlock>(block)));
    CBlockIndex* pindex = nullptr;
    {
        LOCK(cs_main);
        BOOST_REQUIRE(chainActive.Tip()->GetBlockHash() == block.GetHash());
        pindex = chainActive.Tip();
    }
    const std::map<std::string, std::string> mapOff = SideDBBytes();
    BOOST_CHECK(mapOff != mapBefore);
    {
        LOCK(cs_main);
        CValidationState state;
        BOOST_REQUIRE_MESSAGE(InvalidateBlock(state, Params(), pindex), FormatStateMessage(state));
        BOOST_REQUIRE(chainActive.Tip() == pindex->pprev);
        ResetBlockFailureFlags(pindex);
    }
    mempool.clear();
    BOOST_CHECK(SideDBBytes() == mapBefore);
    SetChainClockMemoForTest(true);
    BOOST_REQUIRE(sidechain_test::ProcessBlockWithoutMainchain(std::make_shared<const CBlock>(block)));
    {
        LOCK(cs_main);
        BOOST_REQUIRE(chainActive.Tip()->GetBlockHash() == block.GetHash());
    }
    BOOST_CHECK(SideDBBytes() == mapOff);
}

// The CLOSEs and plain pays against one core: the CLOSEs walking about 400,000 dead entries (block (c), the walk units' worth)
// and the rest of the block's weight in plain pays (one P2PKH coin to one P2PKH output, signed), in one block, script
// checks on this thread (no check queue); first check (no script or signature cached) and warm. The CLOSEs alone and
// the pays alone (their own coins), the same way.
BOOST_AUTO_TEST_CASE(block_cost_closes_and_plain_pays, *boost::unit_test::disabled())
{
    struct ScriptThreads {
        const int n = nScriptCheckThreads;
        ScriptThreads() { nScriptCheckThreads = 0; }
        ~ScriptThreads() { nScriptCheckThreads = n; }
    } threads;
    const uint32_t nNoCure = 2;
    MineEmpty((int)(nNoCure + Params().GetConsensus().nInsolventClaimWindow) - chainActive.Height() + 2);
    const size_t nList = 16384;
    std::vector<CTransactionRef> vClose;
    size_t nEntries = 0;
    {
        LOCK(cs_main);
        for (uint32_t k = 0; nEntries + nList <= 400000; k++) {
            COutPoint outPledge;
            std::vector<COutPoint> vChange;
            const CHouse h = SeedHouse(1500 + k, nNoCure, true, 2, nList, 0, outPledge, vChange);
            vClose.push_back(MakeTransactionRef(Close(h, outPledge, vChange)));
            nEntries += nList;
        }
    }
    auto fnPay = [&]() {
        CMutableTransaction mtx;
        mtx.vin.push_back(CTxIn(Fund()));
        mtx.vout.emplace_back(COIN - 10000, BcP2PKH(0x71));
        SignOwned(mtx);
        return MakeTransactionRef(std::move(mtx));
    };
    const CBlock blockCloses = NextBlock(vClose);
    const CTransactionRef txProbe = fnPay();
    const size_t nPayWeight = (size_t)GetTransactionWeight(*txProbe);
    // Each pay's weight within a signature's few bytes of the probe's
    const size_t nPays = (MAX_BLOCK_WEIGHT - (size_t)GetBlockWeight(blockCloses) - 8000) / (nPayWeight + 8);
    std::vector<CTransactionRef> vBoth(vClose), vPays;
    for (size_t i = 0; i < nPays; i++) {
        vBoth.push_back(fnPay());
        vPays.push_back(fnPay());
    }
    const CBlock blockBoth = NextBlock(vBoth), blockPays = NextBlock(vPays);
    BOOST_REQUIRE((size_t)GetBlockWeight(blockBoth) <= MAX_BLOCK_WEIGHT);
    const int64_t tClosesFirst = CheckOnce(blockCloses, "the CLOSEs");
    const int64_t tCloses = CheckTimed(blockCloses, 3, "the CLOSEs");
    const int64_t tPaysFirst = CheckOnce(blockPays, "the plain pays");
    const int64_t tPays = CheckTimed(blockPays, 3, "the plain pays");
    const int64_t tBothFirst = CheckOnce(blockBoth, "the CLOSEs and the plain pays");
    const int64_t tBoth = CheckTimed(blockBoth, 3, "the CLOSEs and the plain pays");
    BOOST_TEST_MESSAGE("block cost: CLOSEs and plain pays, one core: " << vClose.size() << " CLOSEs walking " << nEntries
                       << " dead entries and " << nPays << " plain pays (" << nPayWeight << " weight each; the block "
                       << GetBlockWeight(blockBoth) << "): first check " << tBothFirst << " us, warm " << tBoth
                       << " us; the CLOSEs alone first " << tClosesFirst << " us, warm " << tCloses
                       << " us; the pays alone first " << tPaysFirst << " us, warm " << tPays << " us");
}

// A small record's read when a large value is keyed just after it (LevelDB keeps the value in the small record's data
// block): a point read on a fresh view, its first (the block not yet cached) and warm (cached while the block fits the
// cache), and a scan from it (an iterator: no cache fill, the block read and checksummed each time); with no large
// value, and at 207,376 bytes (the largest ledger), 1 MiB, 4 MiB and 18,456,731 bytes (89 before-images of the largest
// ledger, a block of adds at the budget).
BOOST_AUTO_TEST_CASE(block_cost_neighbour_reads, *boost::unit_test::disabled())
{
    LOCK(cs_main);
    const UnitsKey prefix = UnitsKey(UNITS_TEST).U32(0x7000);
    const UnitsKey keySmall = UnitsKey(UNITS_TEST).U32(0x7000).U32(1), keyLarge = UnitsKey(UNITS_TEST).U32(0x7000).U32(2);
    for (const size_t nLarge : {(size_t)0, (size_t)207376, (size_t)1 << 20, (size_t)4 << 20, (size_t)18456731}) {
        BOOST_REQUIRE(SideDBTestAccess::Write(*punitsdb, keySmall, UnitsValue(8, 0x11)));
        if (nLarge)
            BOOST_REQUIRE(SideDBTestAccess::Write(*punitsdb, keyLarge, UnitsValue(nLarge, 0x22)));
        else
            BOOST_REQUIRE(SideDBTestAccess::Erase(*punitsdb, keyLarge));
        CompactSideDB();
        auto fnGet = [&]() {
            CUnitsView v(punitsdb.get());
            UnitsValue r;
            BOOST_REQUIRE(v.GetRaw(keySmall, r));
        };
        const int64_t t0 = GetTimeMicros();
        fnGet();
        const int64_t tFirst = GetTimeMicros() - t0;
        const int64_t tWarm = MinMicros(fnGet, 9);
        const int64_t tScan = MinMicros([&] {
            CUnitsView v(punitsdb.get());
            BOOST_REQUIRE(!v.Scan(prefix, keySmall, 1).empty());
        }, 9);
        BOOST_TEST_MESSAGE("block cost: a small record's read with " << nLarge << " bytes keyed after it: point read "
                           << "first " << tFirst << " us, warm " << tWarm << " us; a scan from it " << tScan << " us");
    }
    BOOST_REQUIRE(SideDBTestAccess::Erase(*punitsdb, keySmall));
    BOOST_REQUIRE(SideDBTestAccess::Erase(*punitsdb, keyLarge));
    CompactSideDB();
}

// The block undo record with the lowest key (the lowest block hash) comes just after the side DB's root marker and the
// units records that sort last, here one house's rate record. A bill ISSUE reads its reference house's rate at connect
// and takes no house slot, so a block holds as many as its weight allows, all naming one house. On disk, as on a node
// (SideDBToDisk). Timed with no undo record at the first undo key, then with a record of each size there, in chunks,
// compacted; then with the rate record and a record of 4 MiB and of 18,456,731 bytes written in one batch (as a block
// writes a record beside its own writes) and flushed from LevelDB's memory table to a table file, before any
// compaction.
BOOST_AUTO_TEST_CASE(block_cost_first_undo_neighbour_reads, *boost::unit_test::disabled())
{
    struct Restore {
        const uint64_t nRate = g_nHouseRateTestOverride;
        const int nThreads = nScriptCheckThreads;
        const int nFamily = Params().GetConsensus().nFamilyRuleHeight;
        ~Restore()
        {
            g_nHouseRateTestOverride = nRate;
            nScriptCheckThreads = nThreads;
            UpdateFamilyRuleHeight(nFamily);
        }
    } restore;
    g_nHouseRateTestOverride = 0;   // the house's posted rate, read from its record
    nScriptCheckThreads = 0;        // one core
    const uint32_t H = 0x00fffff0;  // its rate record sorts after every other house's
    {
        LOCK(cs_main);
        UpdateFamilyRuleHeight(chainActive.Height() + 1);   // the per-block budgets on (an ISSUE's expiry is valid)
        SideDBToDisk();
        COutPoint outPledge;
        std::vector<COutPoint> vChange;
        SeedHouse(H, 0, false, 0, 0, 0, outPledge, vChange);
        SeedRate(H);
    }
    MineEmpty(1);   // the rate in effect
    const CKey drawer = BcKey(H, 101), acceptor = BcKey(H, 102), holder = BcKey(H, 103);
    std::vector<CTransactionRef> vtx;
    {
        LOCK(cs_main);
        CHouse ref;
        BOOST_REQUIRE(phousetree->GetHouse(H, ref));
        uint64_t nWeight = 0;
        for (uint32_t i = 0;; i++) {
            CTransactionRef tx = BillIssueNaming(ref, drawer, acceptor, holder, i);
            const uint64_t w = GetTransactionWeight(*tx);
            if (nWeight + w + 8000 > MAX_BLOCK_WEIGHT)
                break;   // room for the coinbase
            nWeight += w;
            vtx.push_back(tx);
        }
    }
    const CBlock block = NextBlock(vtx);
    BOOST_REQUIRE(GetBlockWeight(block) <= MAX_BLOCK_WEIGHT);
    const std::string strUndo = SideDBUndoRecordKey(uint256()) + std::string("\0\0\0\x01", 4);   // up to its chunk 1
    const UnitsKey keyRate = HouseRateKey(H);
    std::string strRate(1, (char)SIDEDB_NS_UNITS);
    strRate.append(keyRate.v.begin(), keyRate.v.end());
    for (const size_t nLarge : {(size_t)0, (size_t)207376, (size_t)1 << 20, (size_t)4 << 20, (size_t)18456731}) {
        int64_t tReadFirst = 0, tRead = 0;
        std::string strKeys;
        {
            LOCK(cs_main);
            PutUndoChunks(uint256(), nLarge, true);
            strKeys = RawKeysBetween(strRate, strUndo);
            auto fnRead = [&] {
                CUnitsView v(punitsdb.get());
                CHouseRate r;
                BOOST_REQUIRE(v.Get(keyRate, r));
            };
            const int64_t t0 = GetTimeMicros();
            fnRead();
            tReadFirst = GetTimeMicros() - t0;
            tRead = MinMicros(fnRead, 9);
        }
        const int64_t tFirst = CheckOnce(block, "the ISSUE block");
        const int64_t tBlock = CheckTimed(block, 2, "the ISSUE block");
        BOOST_TEST_MESSAGE("block cost: " << vtx.size() << " bill ISSUEs naming one house, weight "
                           << GetBlockWeight(block) << ", " << nLarge << " bytes at the first undo key; keys from the "
                           << "rate record: " << strKeys << "; one rate read first " << tReadFirst << " us, then "
                           << tRead << " us; the block first " << tFirst / 1000 << " ms, then " << tBlock / 1000
                           << " ms");
    }
    // Written in one batch with the rate record, then flushed to a table file (a small write after it moves LevelDB's
    // memory table out; the flush runs on LevelDB's own thread), no compaction
    for (const size_t nLarge : {(size_t)4 << 20, (size_t)18456731}) {
        int64_t tReadFirst = 0, tRead = 0;
        std::string strKeys, strFiles;
        {
            LOCK(cs_main);
            PutUndoChunks(uint256(), 0, true);
            std::string strRateValue;
            BOOST_REQUIRE(psidedbroot->ReadSerialized(strRate, strRateValue));
            PutUndoChunks(uint256(), nLarge, false, {{strRate, strRateValue}});
            auto fnRead = [&] {
                CUnitsView v(punitsdb.get());
                CHouseRate r;
                BOOST_REQUIRE(v.Get(keyRate, r));
            };
            const std::string strTiny = std::string(1, (char)SIDEDB_NS_UNITS) + std::string(1, (char)UNITS_TEST) + "flush";
            PutUndoChunks(uint256S("01"), 0, false, {{strTiny, std::string(1, '\x01')}});
            // Read as soon as the flushed table (one file holding the batch) is there, before LevelDB compacts it
            const fs::path dir = GetDataDir() / "blocks" / "sidedb-disk";
            auto fnFlushed = [&] {
                for (fs::directory_iterator it(dir); it != fs::directory_iterator(); ++it) {
                    boost::system::error_code ec;
                    if (it->path().extension() == ".ldb" && fs::file_size(it->path(), ec) >= nLarge && !ec)
                        return true;
                }
                return false;
            };
            int nWait = 0;
            while (!fnFlushed() && nWait++ < 2500)
                MilliSleep(2);
            const std::string strAtFlush = SideDBFiles();
            const int64_t t0 = GetTimeMicros();
            fnRead();
            tReadFirst = GetTimeMicros() - t0;
            tRead = MinMicros(fnRead, 9);
            const bool fStill = fnFlushed();
            strFiles = strprintf("read at %s, the flushed table %s after the reads", strAtFlush,
                                 fStill ? "still there" : "compacted away");
            MilliSleep(5000);
            strFiles += "; at the block check " + SideDBFiles();
            strKeys = RawKeysBetween(strRate, strUndo);
        }
        const int64_t tFirst = CheckOnce(block, "the ISSUE block");
        const int64_t tBlock = CheckTimed(block, 2, "the ISSUE block");
        BOOST_TEST_MESSAGE("block cost: " << vtx.size() << " bill ISSUEs naming one house, " << nLarge << " bytes at the "
                           << "first undo key written with the rate record and flushed, not compacted (" << strFiles
                           << "); keys from the rate record: " << strKeys << "; one rate read first " << tReadFirst
                           << " us, then " << tRead << " us; the block first " << tFirst / 1000 << " ms, then "
                           << tBlock / 1000 << " ms");
    }
    LOCK(cs_main);
    PutUndoChunks(uint256(), 0, false);
    PutRootValue(std::string(1, (char)SIDEDB_NS_UNITS) + std::string(1, (char)UNITS_TEST) + "flush", 0);
}

// A block of adds at the per-block budgets connected and disconnected, on disk: short SWAP_PAYs at as many houses as the
// walk units let in, whose ledgers hold 12,960 entries, so its undo record holds as many ledgers' before-images (207 KB
// each) in chunks. Timed: the block's check (no write); its connect (the check, then its undo record's chunks and its
// writes in one synced batch); the next block's check (an empty block, while LevelDB flushes the batch); the record's
// read from its chunks and its decode; a record of the same size written alone; and the block's disconnect
// (InvalidateBlock: the restore from the chunks, the coins, the transactions back to the mempool).
BOOST_AUTO_TEST_CASE(block_cost_undo_chunks_write_and_disconnect, *boost::unit_test::disabled())
{
    struct HeightScope {
        const int n = Params().GetConsensus().nFamilyRuleHeight;
        ~HeightScope() { UpdateFamilyRuleHeight(n); }
    } restore;
    const uint64_t UNITS = 12000, SHORT = 2000;
    const size_t EB = 12960;
    const OpRule& rPay = GetOpRule(TRANSACTION_NOTE_VERSION, NOTE_OP_SWAP_PAY);
    BOOST_REQUIRE_EQUAL(rPay.nKiBWalkUnits, 0U);
    const size_t nHouses =
        MAX_BLOCK_WALK_UNITS /
        (BcRead(EB) + BcWrite(EB) + BcStore(EB) + HOUSE_PARTNERS_READ_UNITS + rPay.nBaseWalkUnits);
    std::vector<CTransactionRef> vtx;
    {
        LOCK(cs_main);
        CUnitsView v(punitsdb.get());
        CChainClock clock;
        BOOST_REQUIRE(GetChainClock(v, clock));
        const int64_t nClockTip = ClockAtHeight(chainActive.Height()).Value();
        CShortfallLedger led;
        for (size_t i = 0; i < EB; i++)
            led.vEntry.emplace_back(nClockTip - (int64_t)EB + 1 + (int64_t)i, SHORT);
        for (size_t k = 0; k < nHouses; k++) {
            const uint32_t nID = 3000 + (uint32_t)k;
            COutPoint outPledge;
            std::vector<COutPoint> vChange;
            SeedHouse(nID, 0, false, 0, 0, 0, outPledge, vChange);
            v.Put(ShortfallLedgerKey(nID), led);
            vtx.push_back(ShortSwapPay(v, clock, nID, ArithToUint256(arith_uint256(0x5bf00000ULL + (uint64_t)nID * 4096))));
            v.Put(SwapPendingKey(nID), UNITS);
        }
        WriteUnitsSeed(v);
        UpdateFamilyRuleHeight(chainActive.Height() + 1);
    }
    CompactSideDB();
    const CBlock block = NextBlock(vtx);
    const std::string strWhat = strprintf("%u SWAP_PAYs at %u houses", nHouses, nHouses);
    const int64_t tCheckFirst = CheckOnce(block, strWhat);
    const int64_t tCheck = CheckTimed(block, 3, strWhat);
    uint64_t nDirBefore = 0;
    const std::string strFilesBefore = SideDBFiles(&nDirBefore);
    const uint64_t nWritten0 = BcWrittenBytes();
    int64_t t0 = GetTimeMicros();
    sidechain_test::ProcessBlockWithoutMainchain(std::make_shared<const CBlock>(block));
    const int64_t tConnect = GetTimeMicros() - t0;
    const uint64_t nWrittenConnect = BcWrittenBytes() - nWritten0;
    CBlockIndex* pindex = nullptr;
    {
        LOCK(cs_main);
        BOOST_REQUIRE_MESSAGE(chainActive.Tip()->GetBlockHash() == block.GetHash(), "the block didn't connect");
        pindex = chainActive.Tip();
    }
    {
        uint64_t nBatch = 0;
        const std::string strKinds = BlockWritesByKind(block, nBatch);
        BOOST_TEST_MESSAGE("block cost: " << strWhat << " connected: " << nWrittenConnect << " bytes written, "
                           << nWrittenConnect / (nHouses * (BcRead(EB) + BcWrite(EB) + BcStore(EB) +
                                                             HOUSE_PARTNERS_READ_UNITS))
                           << " a walk unit; the side DB batch " << nBatch << " bytes: " << strKinds);
    }
    const CBlock blockNext = NextBlock({});
    const int64_t tNext = CheckOnce(blockNext, "the next block");
    std::string strRecord, strWhy;
    uint32_t nChunks = 0;
    int64_t tRead = 0, tDecode = 0, tWriteAlone = 0;
    {
        LOCK(cs_main);
        t0 = GetTimeMicros();
        BOOST_REQUIRE(ReadSideDBUndoRecordBytes(*psidedbroot, block.GetHash(), strRecord, strWhy, &nChunks) ==
                      ReadResult::Found);
        tRead = GetTimeMicros() - t0;
        t0 = GetTimeMicros();
        SideDBBlockUndo undo;
        BOOST_REQUIRE(ReadSideDBBlockUndo(*psidedbroot, block.GetHash(), undo));
        tDecode = GetTimeMicros() - t0 - tRead;
    }
    MilliSleep(5000);   // LevelDB's flushes and compactions of the connect's batch
    uint64_t nDirAfter = 0;
    const std::string strFilesAfter = SideDBFiles(&nDirAfter);
    const uint64_t nWrittenSettled = BcWrittenBytes() - nWritten0;
    // A record of the same size written alone, in chunks and as one value, and read back each way: before each, a small
    // write moves LevelDB's memory table out, and its flush is let finish
    auto fnSettle = [&] {
        {
            LOCK(cs_main);
            const std::string strTiny = std::string(1, (char)SIDEDB_NS_UNITS) + std::string(1, (char)UNITS_TEST) + "settle";
            CDBBatch batch(*psidedbroot);
            batch.WriteSerialized(strTiny, std::string(1, '\x01'));
            BOOST_REQUIRE(CommitSideDBOutsideBlock(*psidedbroot, batch, "test: a value", true));
        }
        MilliSleep(5000);
    };
    int64_t tWriteOne = 0, tReadOne = 0, tReadSettled = 0;
    fnSettle();
    {
        LOCK(cs_main);
        t0 = GetTimeMicros();
        BOOST_REQUIRE(ReadSideDBUndoRecordBytes(*psidedbroot, block.GetHash(), strRecord, strWhy, &nChunks) ==
                      ReadResult::Found);
        tReadSettled = GetTimeMicros() - t0;
        t0 = GetTimeMicros();
        fnSettle();   // takes cs_main itself; recursive
        t0 = GetTimeMicros();
        PutUndoChunks(uint256S("5bfe"), strRecord.size(), false);
        tWriteAlone = GetTimeMicros() - t0;
    }
    fnSettle();
    {
        LOCK(cs_main);
        PutUndoChunks(uint256S("5bfe"), 0, false);
    }
    fnSettle();
    {
        LOCK(cs_main);
        const std::string strOneKey = SideDBUndoRecordKey(uint256S("5bff"));
        t0 = GetTimeMicros();
        {
            CDBBatch batch(*psidedbroot);
            batch.WriteSerialized(strOneKey, strRecord);
            BOOST_REQUIRE(CommitSideDBOutsideBlock(*psidedbroot, batch, "test: a value", true));
        }
        tWriteOne = GetTimeMicros() - t0;
        fnSettle();
        std::string str;
        t0 = GetTimeMicros();
        BOOST_REQUIRE(psidedbroot->ReadSerialized(strOneKey, str));
        tReadOne = GetTimeMicros() - t0;
        PutRootValue(strOneKey, 0);
    }
    MilliSleep(5000);
    int64_t tDisconnect = 0;
    {
        LOCK(cs_main);
        const uint64_t nW0 = BcWrittenBytes();
        CValidationState state;
        t0 = GetTimeMicros();
        BOOST_REQUIRE(InvalidateBlock(state, Params(), pindex));
        tDisconnect = GetTimeMicros() - t0;
        BOOST_REQUIRE(chainActive.Tip() == pindex->pprev);
        BOOST_CHECK(!HaveSideDBUndoRecord(*psidedbroot, block.GetHash()));
        CUnitsView v(punitsdb.get());
        BOOST_CHECK_EQUAL(ShortfallLedgerEntries(v, 3000), EB);
        BOOST_TEST_MESSAGE("block cost: the disconnect wrote " << BcWrittenBytes() - nW0 << " bytes");
    }
    BOOST_TEST_MESSAGE("block cost: " << strWhat << " of " << EB << " ledger entries (weight " << GetBlockWeight(block)
                       << "): check first " << tCheckFirst / 1000 << " ms, then " << tCheck / 1000 << " ms; connected "
                       << tConnect / 1000 << " ms (" << nWrittenConnect << " bytes written); its undo record "
                       << strRecord.size() << " bytes in " << nChunks << " chunks, read " << tRead / 1000
                       << " ms (settled " << tReadSettled / 1000 << " ms; as one value " << tReadOne / 1000
                       << " ms) and decoded " << tDecode / 1000 << " ms; the same size written alone, settled, in chunks "
                       << tWriteAlone / 1000 << " ms, as one value " << tWriteOne / 1000
                       << " ms; the next block's check " << tNext / 1000 << " ms; disconnected " << tDisconnect / 1000
                       << " ms. On disk before " << strFilesBefore << ", after the connect settled " << strFilesAfter
                       << " (" << nWrittenSettled << " bytes written by then)");
}

// The side DB on disk after many blocks each writing a record of 18,456,731 bytes in chunks with 89 values of 207,376
// bytes (a block of ledger adds at the per-block budgets: its writes and its undo record), the record of the block
// kDepth back erased in each (the pruning), at a depth of 20 instead of 2,016: the directory's bytes at the depth and
// after three times as many blocks, the bytes written per block, and each block's batch time.
BOOST_AUTO_TEST_CASE(block_cost_undo_chunks_on_disk, *boost::unit_test::disabled())
{
    LOCK(cs_main);
    const size_t kDepth = 20, kBlocks = 60, nUndo = 18456731, nValues = 89, nValue = 207376;
    uint64_t nDir0 = 0;
    const std::string strFiles0 = SideDBFiles(&nDir0);
    const uint64_t nW0 = BcWrittenBytes();
    std::vector<int64_t> vBatch;
    std::string strAtDepth;
    uint64_t nDirAtDepth = 0, nDirMost = 0;
    std::vector<int64_t> vStage;
    for (size_t b = 1; b <= kBlocks; b++) {
        const int64_t tStart = GetTimeMicros();
        CDBBatch batch(*psidedbroot);
        for (size_t k = 0; k < nValues; k++) {
            std::string strKey = std::string(1, (char)SIDEDB_NS_UNITS) + std::string(1, (char)UNITS_TEST);
            strKey += strprintf("v%04u", (unsigned)k);
            batch.WriteSerialized(strKey, std::string(nValue, (char)(b & 0xff)));
        }
        const uint256 hash = ArithToUint256(arith_uint256(0x5bd00000ULL + b));
        StageSideDBUndoChunks(batch, 'u', hash, std::string(nUndo, (char)(b & 0xff)));
        if (b > kDepth)
            StageEraseSideDBUndoRecord(batch, *psidedbroot, ArithToUint256(arith_uint256(0x5bd00000ULL + b - kDepth)));
        const int64_t t0 = GetTimeMicros();
        vStage.push_back(t0 - tStart);
        BOOST_REQUIRE(CommitSideDBOutsideBlock(*psidedbroot, batch, "test: a block's writes", true));
        vBatch.push_back(GetTimeMicros() - t0);
        uint64_t nDir = 0;
        SideDBFiles(&nDir);
        nDirMost = std::max(nDirMost, nDir);
        if (b == kDepth) {
            MilliSleep(5000);
            strAtDepth = SideDBFiles(&nDirAtDepth);
        }
    }
    MilliSleep(5000);
    uint64_t nDirEnd = 0;
    const std::string strEnd = SideDBFiles(&nDirEnd);
    const uint64_t nWritten = BcWrittenBytes() - nW0;
    std::vector<int64_t> vSorted = vBatch, vStageSorted = vStage;
    std::sort(vSorted.begin(), vSorted.end());
    std::sort(vStageSorted.begin(), vStageSorted.end());
    BOOST_TEST_MESSAGE("block cost: " << kBlocks << " blocks of " << nValues << " values of " << nValue << " bytes and a "
                       << nUndo << "-byte undo record in chunks, kept " << kDepth << " deep: before " << strFiles0
                       << "; at the depth " << strAtDepth << "; at the end " << strEnd << "; the directory's most "
                       << nDirMost << " bytes; written " << nWritten << " bytes (" << nWritten / kBlocks
                       << " a block); a block's staging (the pruning's scan included) median "
                       << vStageSorted[vStageSorted.size() / 2] / 1000 << " ms, most " << vStageSorted.back() / 1000
                       << " ms; its commit median " << vSorted[vSorted.size() / 2] / 1000 << " ms, most "
                       << vSorted.back() / 1000 << " ms");
    // Cleanup: the records and values erased
    CDBBatch batch(*psidedbroot);
    for (size_t b = kBlocks - kDepth + 1; b <= kBlocks; b++)
        StageEraseSideDBUndoRecord(batch, *psidedbroot, ArithToUint256(arith_uint256(0x5bd00000ULL + b)));
    for (size_t k = 0; k < nValues; k++)
        batch.EraseSerialized(std::string(1, (char)SIDEDB_NS_UNITS) + std::string(1, (char)UNITS_TEST) +
                              strprintf("v%04u", (unsigned)k));
    BOOST_REQUIRE(CommitSideDBOutsideBlock(*psidedbroot, batch, "test: a block's writes", true));
}

// House partner records ('P': one record a house, keyed by the house id little-endian, stored in chunks; 152,067 bytes at
// 64 partners of 64 pledges, 216,581 with 4,096 tranches, 318,278 at the most). (1) A small house's record read as the
// node reads it (put together from its chunks) with a large record keyed just after it, in chunks as the node writes
// it, then stored whole as before chunks; compacted, on disk. (2) Blocks of TOPUPs, one at each of n houses of 64
// partners (partner 0 with one pledge and one tranche, partners 1 to 63 with 64 pledges and 64 tranches each), n up to
// 64 or the walk budget's, timed in ConnectBlock, and the largest connected (each record's chunks written and their
// before-images in the undo record).
BOOST_AUTO_TEST_CASE(block_cost_partner_records, *boost::unit_test::disabled())
{
    auto fnPartnerKey = [](uint32_t nID) { return std::string(1, (char)SIDEDB_NS_HOUSE) + HouseDB::PartnersRecordKey(nID); };
    {
        LOCK(cs_main);
        const uint32_t nSmall = 0x00000011, nLarge = 0x00000111;   // little-endian: the small key sorts just before
        COutPoint outPledge;
        std::vector<COutPoint> vChange;
        SeedHouse(nSmall, 0, false, 0, 0, 0, outPledge, vChange);
        const std::string strSmall = fnPartnerKey(nSmall), strLarge = fnPartnerKey(nLarge);
        for (const bool fWhole : {false, true}) {
            for (const size_t nBytes : {(size_t)0, (size_t)152067, (size_t)216581, (size_t)318278}) {
                if (fWhole) {
                    PutRootChunks(strLarge, 0);
                    PutRootValue(strLarge, nBytes);
                } else {
                    PutRootChunks(strLarge, nBytes);
                }
                const std::string strKeys = RawKeysBetween(strSmall, SideDBChunkKey(strLarge, 1));   // to its chunk 1
                auto fnRead = [&] {
                    CHouse h;
                    BOOST_REQUIRE(phousetree->GetHouse(nSmall, h));
                    phousetree->ClearHouseCache();
                };
                phousetree->ClearHouseCache();
                const int64_t t0 = GetTimeMicros();
                fnRead();
                const int64_t tFirst = GetTimeMicros() - t0;
                const int64_t tRead = MinMicros(fnRead, 9);
                BOOST_TEST_MESSAGE("block cost: a small house's partner record read with " << nBytes << " bytes keyed "
                                   << "after it" << (fWhole ? " stored whole" : " in chunks") << " (" << strKeys
                                   << "): the house read first " << tFirst << " us, then " << tRead << " us");
            }
            PutRootValue(strLarge, 0);
            PutRootChunks(strLarge, 0);
        }
    }
    MineEmpty(2);
    struct HeightScope {
        const int n = Params().GetConsensus().nFamilyRuleHeight;
        ~HeightScope() { UpdateFamilyRuleHeight(n); }
    } restore;
    size_t nMost = 64;   // at most the budget's TOPUPs
    std::vector<CTransactionRef> vTopup;   // one a house: nMost for the blocks of 1, 16 and nMost, then nFull + 1 more
    size_t nRecordBytes = 0, nFull = 0;
    uint64_t nUnits = 0;   // a TOPUP's walk units: its house's partner record read and rewrite and its row (no ledger)
    const OpRule& rTopup = GetOpRule(TRANSACTION_HOUSE_VERSION, HOUSE_OP_TOPUP);
    BOOST_REQUIRE_EQUAL(rTopup.nKiBWalkUnits, 0U);
    BOOST_REQUIRE_EQUAL(rTopup.nTrancheWalkUnits, 0U);
    {
        LOCK(cs_main);
        const int nNext = chainActive.Height() + 1;
        for (size_t k = 0; k < nMost + nFull + 1; k++) {
            const uint32_t nID = 4100 + (uint32_t)k;
            COutPoint outPledge;
            std::vector<COutPoint> vChange;
            const CHouse h = SeedHouse(nID, 0, false, 0, 0, MAX_HOUSE_PARTNERS - 1, outPledge, vChange, [](CHouse& hEdit) {
                std::vector<CEscrowTranche>& vTranche = hEdit.vEscrowTranche.Edit();
                for (uint32_t p = 1; p < MAX_HOUSE_PARTNERS; p++)
                    for (uint32_t t = 0; t < MAX_HOUSE_PLEDGE_OUTPOINTS; t++)
                        vTranche.emplace_back(p, HOUSE_MIN_PLEDGE, 1u + (t % 50));
            });
            if (k == 0) {
                nRecordBytes = PartnersRecordBytes(nID);
                nUnits = HousePartnersReadUnits(&h) + HousePartnersWriteUnits(&h) + rTopup.nBaseWalkUnits;
                nFull = MAX_BLOCK_WALK_UNITS / nUnits;
                nMost = std::min(nMost, nFull);
            }
            BOOST_REQUIRE_EQUAL(HousePartnersReadUnits(&h) + HousePartnersWriteUnits(&h) + rTopup.nBaseWalkUnits,
                                nUnits);
            HouseTopup t;
            t.nHouseID = nID;
            t.nPartnerIndex = 0;
            size_t nNewest = 0;
            if (HouseTopupMergeRequired(h, 0, nNext, nNewest)) {
                t.amountMergePrior = h.vEscrowTranche[nNewest].amount;
                t.nMergePriorStart = h.vEscrowTranche[nNewest].nStartHeight;
            }
            CMutableTransaction mtx;
            mtx.nVersion = TRANSACTION_HOUSE_VERSION;
            mtx.nHouseOp = HOUSE_OP_TOPUP;
            mtx.vin.push_back(CTxIn(sidechain_test::FundCoinForTest(9300 + (int)k, HOUSE_MIN_PLEDGE + COIN)));
            mtx.vout.emplace_back(HOUSE_MIN_PLEDGE, HouseEscrowScript(h.houseID));
            mtx.vout.emplace_back(COIN - OP_FEE, CScript() << OP_TRUE);
            mtx.vchHousePayload = BcEnc(t);
            BOOST_REQUIRE(BcKey(nID, 0).Sign(HouseTopupSigHash(CTransaction(mtx), h.houseID), t.vchSig));
            mtx.vchHousePayload = BcEnc(t);
            vTopup.push_back(MakeTransactionRef(mtx));
        }
        UpdateFamilyRuleHeight(chainActive.Height() + 1);
    }
    CompactSideDB();
    std::map<size_t, int64_t> mapCheck;
    for (const size_t n : {(size_t)1, (size_t)16, nMost}) {
        const CBlock block = NextBlock(std::vector<CTransactionRef>(vTopup.begin(), vTopup.begin() + n));
        const std::string strWhat = strprintf("%u TOPUPs at %u houses", n, n);
        const int64_t tFirst = CheckOnce(block, strWhat);
        const int64_t t = CheckTimed(block, 3, strWhat);
        mapCheck[n] = t;
        BOOST_TEST_MESSAGE("block cost: " << strWhat << " of " << nRecordBytes << "-byte partner records (weight "
                           << GetBlockWeight(block) << ", one TOPUP " << GetTransactionWeight(*vTopup[0])
                           << "): check first " << tFirst / 1000 << " ms, then " << t / 1000 << " ms");
    }
    auto fnUndo = [&](const CBlock& block, uint32_t& nChunks) {
        LOCK(cs_main);
        std::string strRecord, strWhy;
        BOOST_REQUIRE(ReadSideDBUndoRecordBytes(*psidedbroot, block.GetHash(), strRecord, strWhy, &nChunks) ==
                      ReadResult::Found);
        return strRecord.size();
    };
    const CBlock block = NextBlock(std::vector<CTransactionRef>(vTopup.begin(), vTopup.begin() + nMost));
    uint64_t nWritten = 0;
    uint32_t nChunks = 0;
    const int64_t tConnect = ConnectMeasured(block, "the TOPUP block", nWritten);
    const size_t nUndo = fnUndo(block, nChunks);
    BOOST_TEST_MESSAGE("block cost: " << nMost << " TOPUPs (" << nMost * nUnits << " walk units) connected: "
                       << tConnect / 1000 << " ms (" << nWritten << " bytes written; its undo record " << nUndo
                       << " bytes in " << nChunks << " chunks); a TOPUP's check at such a house, from the blocks of 16 "
                       << "and " << nMost << ": " << (mapCheck[nMost] - mapCheck[16]) / (int64_t)(nMost - 16) << " us");
    // The budget's block: a TOPUP at each of nFull more such houses; nFull + 1 refused
    const std::vector<CTransactionRef> vFull(vTopup.begin() + nMost, vTopup.begin() + nMost + nFull);
    {
        LOCK(cs_main);
        CValidationState state;
        BOOST_CHECK(!TestBlockValidity(state, Params(), NextBlock(std::vector<CTransactionRef>(vTopup.begin() + nMost,
                                                                                          vTopup.end())),
                                       chainActive.Tip(), true, false));
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-blk-walk-units");
    }
    // It fits the signature-check count too: its checks and UNITS_WALK a walk unit
    {
        LOCK(cs_main);
        uint64_t nChecks = 0, nWalk = 0;
        BcBlockCount(vFull, nChecks, nWalk);
        BOOST_TEST_MESSAGE("block cost: the budget's " << nFull << " TOPUPs' count: " << FormatCheckUnits(nChecks)
                           << " checks and " << FormatCheckUnits(UNITS_WALK * nWalk) << " for " << nWalk
                           << " walk units, " << FormatCheckUnits(BcCount(nChecks, nWalk)) << " of "
                           << FormatCheckUnits(MAX_BLOCK_CHECK_UNITS));
        BOOST_CHECK(BcCount(nChecks, nWalk) <= MAX_BLOCK_CHECK_UNITS);
    }
    const CBlock blockFull = NextBlock(vFull);
    const std::string strFull = strprintf("the budget's %u TOPUPs", nFull);
    const int64_t tFullFirst = CheckOnce(blockFull, strFull);
    const int64_t tFullCheck = CheckTimed(blockFull, 3, strFull);
    CompactSideDB();   // the block before's writes filed, as the ledger block's measure has them
    uint64_t nFullWritten = 0, nFullBatch = 0;
    uint32_t nFullChunks = 0;
    int64_t nFullCommit = 0, nFullKindsLog = 0;
    const int64_t tFullConnect = ConnectMeasured(blockFull, strFull, nFullWritten, nFullCommit, nFullKindsLog);
    const size_t nFullUndo = fnUndo(blockFull, nFullChunks);
    const std::string strKinds = BlockWritesByKind(blockFull, nFullBatch);
    BOOST_TEST_MESSAGE("block cost: " << strFull << " at " << nFull << " houses (" << nFull * nUnits << " walk units, "
                       << nUnits << " each; weight " << GetBlockWeight(blockFull) << "; " << nFull + 1
                       << " refused): check first " << tFullFirst / 1000 << " ms, then " << tFullCheck / 1000
                       << " ms; connected " << tFullConnect / 1000 << " ms, of which the side DB commit "
                       << nFullCommit / 1000 << " ms (" << nFullWritten << " bytes written, "
                       << nFullWritten / (nFull * nUnits) << " a walk unit; its undo record " << nFullUndo
                       << " bytes in " << nFullChunks << " chunks); the side DB batch " << nFullBatch << " bytes: "
                       << strKinds);
}

// Five of the budget's TOPUP blocks in a row, as fast as they connect, at the same houses (64 partners, 4,096 tranches,
// a 213 KB partner record each): each block a TOPUP at each house, built on the one before. On disk with
// bc-sidedb-on-disk. For each block: the time to connect it, its side DB commit, its regtest write kinds log line (which
// reads its undo record back; no node off regtest does), the bytes written, and the time since the first began.
BOOST_AUTO_TEST_CASE(block_cost_budget_blocks_in_a_row, *boost::unit_test::disabled())
{
    MineEmpty(2);
    struct HeightScope {
        const int n = Params().GetConsensus().nFamilyRuleHeight;
        ~HeightScope() { UpdateFamilyRuleHeight(n); }
    } restore;
    const uint32_t nFirst = 4400;
    const OpRule& rTopup = GetOpRule(TRANSACTION_HOUSE_VERSION, HOUSE_OP_TOPUP);
    BOOST_REQUIRE_EQUAL(rTopup.nKiBWalkUnits, 0U);
    BOOST_REQUIRE_EQUAL(rTopup.nTrancheWalkUnits, 0U);
    const uint64_t nRow = rTopup.nBaseWalkUnits;   // a TOPUP's row besides its partner record's read and rewrite
    size_t nHouses = 0;
    {
        LOCK(cs_main);
        for (size_t k = 0; k == 0 || k < nHouses; k++) {
            COutPoint outPledge;
            std::vector<COutPoint> vChange;
            const CHouse h = SeedHouse(nFirst + (uint32_t)k, 0, false, 0, 0, MAX_HOUSE_PARTNERS - 1, outPledge, vChange,
                                       [](CHouse& hEdit) {
                std::vector<CEscrowTranche>& vTranche = hEdit.vEscrowTranche.Edit();
                for (uint32_t p = 1; p < MAX_HOUSE_PARTNERS; p++)
                    for (uint32_t t = 0; t < MAX_HOUSE_PLEDGE_OUTPOINTS; t++)
                        vTranche.emplace_back(p, HOUSE_MIN_PLEDGE, 1u + (t % 50));
            });
            if (k == 0)
                nHouses = MAX_BLOCK_WALK_UNITS / (HousePartnersReadUnits(&h) + HousePartnersWriteUnits(&h) + nRow);
        }
        UpdateFamilyRuleHeight(chainActive.Height() + 1);
    }
    CompactSideDB();
    const int nBlocks = 5;
    const int64_t tStart = GetTimeMicros();
    for (int b = 0; b < nBlocks; b++) {
        std::vector<CTransactionRef> vTopup;
        uint64_t nUnits = 0;
        {
            LOCK(cs_main);
            const int nNext = chainActive.Height() + 1;
            for (size_t k = 0; k < nHouses; k++) {
                const uint32_t nID = nFirst + (uint32_t)k;
                CHouse h;
                BOOST_REQUIRE(phousetree->GetHouse(nID, h));
                const uint64_t nEach = HousePartnersReadUnits(&h) + HousePartnersWriteUnits(&h) + nRow;
                if (nUnits + nEach > MAX_BLOCK_WALK_UNITS)
                    break;
                nUnits += nEach;
                HouseTopup t;
                t.nHouseID = nID;
                t.nPartnerIndex = 0;
                size_t nNewest = 0;
                if (HouseTopupMergeRequired(h, 0, nNext, nNewest)) {
                    t.amountMergePrior = h.vEscrowTranche[nNewest].amount;
                    t.nMergePriorStart = h.vEscrowTranche[nNewest].nStartHeight;
                }
                CMutableTransaction mtx;
                mtx.nVersion = TRANSACTION_HOUSE_VERSION;
                mtx.nHouseOp = HOUSE_OP_TOPUP;
                mtx.vin.push_back(CTxIn(sidechain_test::FundCoinForTest(20000 + 1000 * b + (int)k, HOUSE_MIN_PLEDGE + COIN)));
                mtx.vout.emplace_back(HOUSE_MIN_PLEDGE, HouseEscrowScript(h.houseID));
                mtx.vout.emplace_back(COIN - OP_FEE, CScript() << OP_TRUE);
                mtx.vchHousePayload = BcEnc(t);
                BOOST_REQUIRE(BcKey(nID, 0).Sign(HouseTopupSigHash(CTransaction(mtx), h.houseID), t.vchSig));
                mtx.vchHousePayload = BcEnc(t);
                vTopup.push_back(MakeTransactionRef(mtx));
            }
        }
        const CBlock block = NextBlock(vTopup);
        const std::string strWhat = strprintf("budget block %d of %d (%u TOPUPs, %u walk units)", b + 1, nBlocks,
                                              vTopup.size(), nUnits);
        const int64_t tBegin = GetTimeMicros() - tStart;
        uint64_t nWritten = 0;
        int64_t nCommit = 0, nKindsLog = 0;
        const int64_t tConnect = ConnectMeasured(block, strWhat, nWritten, nCommit, nKindsLog);
        BOOST_TEST_MESSAGE("block cost: " << strWhat << ", begun at " << tBegin / 1000 << " ms: connected "
                           << tConnect / 1000 << " ms, of which the side DB commit " << nCommit / 1000
                           << " ms and the regtest write kinds log " << nKindsLog / 1000 << " ms; " << nWritten
                           << " bytes written");
    }
    BOOST_TEST_MESSAGE("block cost: " << nBlocks << " budget blocks in " << (GetTimeMicros() - tStart) / 1000
                       << " ms, building each block's transactions included");
}

namespace {
/** From vPool[nNext], in order, as many txs as the next block's walk budget takes (the meter BcBlockCount uses, from
 *  the tip's records) and nWeightCap of its weight (by default all but 20,000, for the header and the coinbase); nNext
 *  moves past them, nWalk is their walk units. cs_main held. */
std::vector<CTransactionRef> BcFillWalkBudget(const std::vector<CTransactionRef>& vPool, size_t& nNext, uint64_t& nWalk,
                                              uint64_t nCap = MAX_BLOCK_WALK_UNITS,
                                              uint64_t nWeightCap = MAX_BLOCK_WEIGHT - 20000)
{
    CUnitsView units(punitsdb.get());
    BlockWalkMeter meter(chainActive.Height() + 1, [](uint32_t n, CHouse& h) { return phousetree->GetHouse(n, h); },
                         [&units](uint32_t n) { return ShortfallLedgerEntries(units, n); },
                         [](uint32_t n, CBill& b) { return pbilltree->GetBill(n, b); }, true,
                         [&units](const COutPoint& out) {
                             uint64_t nFrozen = 0;
                             return units.Get(IssuedFrozenKey(out.hash, out.n), nFrozen);
                         });
    std::vector<CTransactionRef> vtx;
    nWalk = 0;
    uint64_t nWeight = 0;
    for (; nNext < vPool.size(); nNext++) {
        nWeight += GetTransactionWeight(*vPool[nNext]);
        if (nWeight > nWeightCap)
            break;
        meter.Add(*vPool[nNext]);
        if (meter.Total() > nCap)
            break;
        nWalk = meter.Total();
        vtx.push_back(vPool[nNext]);
    }
    return vtx;
}

/** The on-disk side DB's table files (.ldb): their count and bytes; and its write-ahead log's (.log) bytes. */
std::string BcSideDBFiles()
{
    const fs::path dir = GetDataDir() / "blocks" / "sidedb-disk";
    uint64_t nTables = 0, nTableBytes = 0, nLogBytes = 0;
    if (fs::exists(dir))
        for (fs::directory_iterator it(dir), end; it != end; ++it) {
            const std::string strExt = it->path().extension().string();
            if (strExt == ".ldb") {
                nTables++;
                nTableBytes += fs::file_size(it->path());
            } else if (strExt == ".log") {
                nLogBytes += fs::file_size(it->path());
            }
        }
    return strprintf("%u table files, %u bytes; the log %u bytes", nTables, nTableBytes, nLogBytes);
}

/** The L1 for -- bc-deposit-fill: each L1 block's deposits as the enforcer lists them; a window of more than one block
 *  has no deposits, and every bundle paid so far (vPaid, -- bc-bundle-events); no BMM answers (UNKNOWN, as for every
 *  test block). The node's oracle for its lifetime. */
struct BcDepositL1 : public L1Oracle {
    std::map<uint256, L1PegEvents> mapEvents;
    std::vector<L1WithdrawalEvent> vPaid;
    BcDepositL1() { SetL1OracleForTest(this); }
    ~BcDepositL1() { SetL1OracleForTest(nullptr); }
    L1Answer EventsInWindow(const uint256& hashStart, const uint256& hashEnd, L1PegEvents& events) override
    {
        const auto it = hashStart == hashEnd ? mapEvents.find(hashStart) : mapEvents.end();
        events = it == mapEvents.end() ? L1PegEvents() : it->second;
        if (hashStart != hashEnd)
            events.vWithdrawal = vPaid;
        return L1Answer::YES;
    }
    L1Answer BmmCommitment(const uint256&, const uint256&) override { return L1Answer::UNKNOWN; }
    L1Answer BmmBlockTime(const uint256&, const uint256&, uint32_t& nTime) override
    {
        nTime = 0;
        return L1Answer::UNKNOWN;
    }
};

/** -- bc-deposit-fill: each block's coinbase filled to the weight with the smallest credited deposits (a FreeBank
 *  address, twice the deposit fee: a payout of the fee), each an L1 deposit spending the treasury's last output (the
 *  BitcoinX layout, regtest's), chained across the blocks; block b names its own L1 block, after its deposits'. With
 *  -- bc-deposit-uncredited, the smallest uncredited ones instead: a destination that doesn't decode ("x"), the L1
 *  deposit's one other output a P2PKH change, 100,000 sats: no payout and no fee, a record and a refund row each
 *  (MakeDepositRefund). */
struct BcDepositFill {
    BcDepositL1 l1;
    std::string strDest;
    COutPoint ctip;   // the treasury's last output (null: none yet)
    CAmount nTreasury = 0;
    uint64_t nSeq = 0;
    const bool fUncredited = RunArgAsked("bc-deposit-uncredited");
    explicit BcDepositFill(int nBlocks)
    {
        CKey key;
        key.MakeNewKey(true);
        strDest = fUncredited ? "x" : EncodeDestination(key.GetPubKey().GetID());
        std::deque<uint256> deqMain{ArithToUint256(arith_uint256(0xb1000000))};
        for (int b = 0; b < nBlocks; b++) {
            deqMain.push_back(DepositsL1(b));
            deqMain.push_back(OwnL1(b));
        }
        bmmCache.ReplaceMainBlockCache(deqMain);
    }
    ~BcDepositFill() { bmmCache.ResetMainBlockCache(); }
    static uint256 DepositsL1(int b) { return ArithToUint256(arith_uint256(0xb1d00000 + b)); }
    static uint256 OwnL1(int b) { return ArithToUint256(arith_uint256(0xb1e00000 + b)); }
    SidechainDeposit Next(int b)
    {
        // An uncredited deposit gets its refund row at the highest refund fee (D-2026-12-30-1), so each makes one
        const CAmount nAmount = fUncredited ? DepositRefundFee(DEPOSIT_REFUND_WAITING_COUNTED) + 100000
                                            : 2 * SIDECHAIN_DEPOSIT_FEE;
        CMutableTransaction dtx;
        dtx.nVersion = 2;
        dtx.vin.push_back(CTxIn(ctip.IsNull() ? COutPoint(ArithToUint256(arith_uint256(0xb1c0)), 0) : ctip));
        const std::vector<unsigned char> vchDest(strDest.begin(), strDest.end());
        dtx.vout.push_back(CTxOut(0, CScript() << OP_RETURN << vchDest));
        nTreasury += nAmount;
        CScript scriptTreasury;   // OP_DRIVECHAIN <slot byte>
        scriptTreasury.push_back(OP_NOP5);
        scriptTreasury.push_back((unsigned char)THIS_SIDECHAIN);
        dtx.vout.push_back(CTxOut(nTreasury, scriptTreasury));
        if (fUncredited) {   // the refund's destination: the L1 deposit's one other output
            const CKeyID idChange(uint160(std::vector<unsigned char>(20, 0x5e)));
            dtx.vout.push_back(CTxOut(1000, GetScriptForDestination(idChange)));
        }
        SidechainDeposit d;
        d.nSidechain = THIS_SIDECHAIN;
        d.strDest = strDest;
        d.amtUserPayout = nAmount;
        d.dtx = dtx;
        d.nBurnIndex = 1;
        d.nTx = 1;
        d.hashMainchainBlock = DepositsL1(b);
        ctip = COutPoint(CTransaction(dtx).GetHash(), 1);
        L1DepositEvent ev;
        ev.hashMainBlock = d.hashMainchainBlock;
        ev.outpoint = ctip;
        ev.nSequence = nSeq++;
        ev.nValue = nAmount;
        ev.vchAddress.assign(strDest.begin(), strDest.end());
        l1.mapEvents[d.hashMainchainBlock].vDeposit.push_back(ev);
        return d;
    }
    /** block's coinbase given as many deposits as its weight takes, less nSlack, as the builder adds them (the fee to
     *  vout[0], the payout, the record; -- bc-deposit-max=N: N at most); block b's own L1 block named; resealed.
     *  Returns their count and bytes. */
    size_t Fill(CBlock& block, int b, uint64_t& nRecordBytes, uint64_t nSlack = 4000)
    {
        CMutableTransaction cb(*block.vtx[0]);
        const uint64_t nBase = GetBlockWeight(block);
        const uint64_t nMost = RunArgNumber("bc-deposit-max=", std::numeric_limits<uint32_t>::max());
        size_t n = 0;
        uint64_t nEach = 0;
        nRecordBytes = 0;
        while (true) {
            if (nEach != 0 && nBase + (n + 1) * nEach + nSlack > MAX_BLOCK_WEIGHT)
                break;
            if (n >= nMost)   // -- bc-deposit-max=N: N at most
                break;
            const SidechainDeposit d = Next(b);
            CTxOut out;
            const CTxOut outRecord(0, d.GetScript());
            if (fUncredited) {
                BOOST_REQUIRE(!GetDepositPayoutOutput(d, out));
                SidechainWithdrawal refund;
                BOOST_REQUIRE(MakeDepositRefund(d, chainActive.Height() + 1, (unsigned int)n,
                                                DEPOSIT_REFUND_WAITING_COUNTED, refund));
                cb.vout.push_back(outRecord);
                nEach = WITNESS_SCALE_FACTOR * ::GetSerializeSize(outRecord, SER_NETWORK, PROTOCOL_VERSION);
            } else {
                BOOST_REQUIRE(GetDepositPayoutOutput(d, out));
                cb.vout[0].nValue += SIDECHAIN_DEPOSIT_FEE;
                cb.vout.push_back(out);
                cb.vout.push_back(outRecord);
                nEach = WITNESS_SCALE_FACTOR * (::GetSerializeSize(out, SER_NETWORK, PROTOCOL_VERSION) +
                                                ::GetSerializeSize(outRecord, SER_NETWORK, PROTOCOL_VERSION));
            }
            nRecordBytes += ::GetSerializeSize(d, SER_DISK, CLIENT_VERSION);
            n++;
        }
        block.vtx[0] = MakeTransactionRef(std::move(cb));
        block.hashMainchainBlock = OwnL1(b);
        block.hashMerkleRoot = BlockMerkleRoot(block);
        BOOST_REQUIRE(GetBlockWeight(block) <= MAX_BLOCK_WEIGHT);
        return n;
    }
};

/** -- bc-bundle-events: nBundles bundles' worth of user withdrawal rows, unspent, written to the side DB as a seeding: each
 *  as many as a bundle lists (its payout the smallest output a bundle pays, P2WPKH where the L1 address decodes, so the
 *  most to a bundle), its refund destination a FreeBank bech32 script-hash address, its fee distinct. cs_main held.
 *  Returns the rows written. */
size_t BcSeedBundleRows(size_t nBundles)
{
    SidechainWithdrawal w;
    w.nSidechain = THIS_SIDECHAIN;
    w.strRefundDestination = EncodeDestination(WitnessV0ScriptHash(uint256S("7b")));
    w.amount = 100000;
    w.mainchainFee = 1000;
    w.status = WITHDRAWAL_UNSPENT;
    const std::vector<unsigned char> vch20(20, 0x7b);
    for (const CScript& spk : {CScript() << OP_0 << vch20, CScript() << OP_HASH160 << vch20 << OP_EQUAL,
                               CScript() << OP_DUP << OP_HASH160 << vch20 << OP_EQUALVERIFY << OP_CHECKSIG}) {
        w.strDestination = EncodeMainchainAddress(spk);
        if (!WithdrawalPayoutRefused(w) && WithdrawalPayoutScript(w) == spk)
            break;
        BOOST_TEST_MESSAGE("block cost (r): a withdrawal row to " << w.strDestination << " (" << HexStr(spk)
                           << ") is not paid as that script");
        w.strDestination.clear();
    }
    BOOST_REQUIRE(!w.strDestination.empty());
    // How many one bundle lists: its transaction's outputs up to MAX_WITHDRAWAL_BUNDLE_WEIGHT
    CMutableTransaction mtx;
    mtx.nVersion = 2;
    mtx.vin.resize(1);
    mtx.vin[0].scriptSig = CScript() << OP_0;
    mtx.vout.push_back(CTxOut(0, CScript() << OP_RETURN << CScriptNum(1LL << 40)));
    size_t nEach = 0;
    while (true) {
        mtx.vout.push_back(CTxOut(w.amount, WithdrawalPayoutScript(w)));
        if (GetTransactionWeight(CTransaction(mtx)) > MAX_WITHDRAWAL_BUNDLE_WEIGHT)
            break;
        nEach++;
    }
    const size_t nRows = nBundles * nEach;
    std::vector<SidechainWithdrawal> v;
    for (size_t i = 0; i < nRows; i++) {
        w.mainchainFee = 1000 + (CAmount)i;
        w.hashBlindTx = ArithToUint256(arith_uint256(0xb7a00000ULL + i));
        v.push_back(w);
        if (v.size() == 4000 || i + 1 == nRows) {
            BOOST_REQUIRE(SideDBTestAccess::WriteWithdrawalUpdate(*psidechaintree, v));
            v.clear();
        }
    }
    BOOST_TEST_MESSAGE(strprintf("block cost (r): %u withdrawal rows seeded, %u a bundle, each row %u bytes", nRows, nEach,
                                 ::GetSerializeSize(w, SER_DISK, CLIENT_VERSION)));
    return nRows;
}

/** Five blocks in a row (-- bc-blocks-in-a-row=N: N) from vPool, each as many of its txs in order as the walk budget
 *  takes, connected as fast as they connect after one compaction (block_cost_budget_blocks_in_a_row's shape): with
 *  -- bc-sync, sync(2) once before the first; with -- bc-with-checks, each block's count filled with spends at a
 *  66-check input's units a check (WitnessChecksTxs, as block_cost_walk_and_check_budgets_together fills it; the case
 *  makes segwit active and drops the standardness rules). For each block: its connect and side DB commit, the regtest
 *  write kinds log, the bytes written, the disks' writes by every process and their busy time meanwhile, the side DB's
 *  files after it, LevelDB's memory estimate after it (block cache and memtables), and the time since the first began.
 *  With -- bc-deposit-fill, each block's coinbase then filled to the weight with deposits (BcDepositFill). With
 *  -- bc-bundle-events too, a withdrawal bundle event in every block: user withdrawal rows seeded for a bundle every
 *  two blocks (BcSeedBundleRows), the template's bundle paid on the L1 once its block connects, so the next template
 *  marks it paid and the one after makes the next bundle; each block's event logged, with the unspent rows then (the
 *  seeded ones not yet bundled and every uncredited deposit's refund row not yet bundled).
 *  On disk, the seed is first laid out again as a node's side DB is after long use (BcSetup::SideDBRelaid; -- bc-seed-
 *  one-table: not, the seeding write left in one table), and the idle switch's thread started, as init starts it.
 *  With -- bc-round=N -- bc-round-gap-ms=M, an idle M ms after every N blocks (rounds of N in one run, the side DB's
 *  memtable carried from round to round; -- bc-first-round=F: the first round F blocks), in which the scheduler's task
 *  (SideDBIdleSwitch) is called each second, as init's scheduler calls it (-- bc-no-idle-switch: no thread, the switch
 *  never handed over); the next block begins when the idle ends, the switch or LevelDB's compactions under way or not.
 *  With -- bc-pair-gap-ms=X too, an idle X ms after each round's first block, the same way (pairs, with -- bc-round=2).
 *  With -- bc-settle-ms=S, an idle S ms before the first block, the same way (the disk settled after the seed's layout);
 *  with -- bc-last-gap-ms=L, the idle before the last round L ms instead of M.
 *  For each idle: when the switch was handed over, ran and ended, and when LevelDB's compactions ended
 *  (BcSideDBSettled). For each block also: the switch or the compactions under way at its start; its side DB batch's
 *  bytes and LevelDB's memory just before and after the batch's write (g_sideDBLastBlockWrites), the memtable's growth
 *  checked against the batch's SideDBMemtableGrowthBound (2% over, as -checkstages) and logged as a share of it and of
 *  SIDEDB_BLOCK_MEMTABLE_MAX_BYTES.
 *  LevelDB's own log (its compactions, and the files at each level after each) goes to the console from the compaction
 *  on. */
void BcWalkBlocksInARow(BcSetup& s, const std::vector<CTransactionRef>& vPool, const std::string& strKind)
{
    struct LogScope {
        const bool fConsole = fPrintToConsole;
        const uint32_t nCategories = logCategories.load();
        LogScope()
        {
            fPrintToConsole = true;
            logCategories |= BCLog::LEVELDB;
        }
        ~LogScope()
        {
            fPrintToConsole = fConsole;
            logCategories = nCategories;
        }
    } logs;
    const bool fBundles = RunArgAsked("bc-bundle-events");
    size_t nSeededRows = 0;
    if (fBundles) {
        BOOST_REQUIRE_MESSAGE(RunArgAsked("bc-deposit-fill"), "-- bc-bundle-events needs -- bc-deposit-fill's L1");
        LOCK(cs_main);
        nSeededRows = BcSeedBundleRows((size_t)RunArgNumber("bc-blocks-in-a-row=", 5) / 2 + 2);
    }
    // On disk, the seed laid out as a node's side DB is after long use (-- bc-seed-one-table: as written, its
    // seeding write one table)
    if (s.fSideDBOnDisk && !RunArgAsked("bc-seed-one-table")) {
        LOCK(cs_main);
        const std::string strRelaid = s.SideDBRelaid();
        BOOST_TEST_MESSAGE("block cost (r): " << strKind << ": the side DB " << strRelaid);
    } else {
        s.CompactSideDB();
    }
    // The idle switch's thread, as init starts it (-- bc-no-idle-switch: not started, the switch never handed over)
    struct IdleThread {
        const bool fOn = !RunArgAsked("bc-no-idle-switch");
        IdleThread()
        {
            if (fOn)
                StartSideDBIdleThread();
        }
        ~IdleThread()
        {
            if (fOn)
                StopSideDBIdleThread();
        }
    } idle;
    if (RunArgAsked("bc-sync")) {
#if defined(__linux__)
        const int64_t t0 = GetTimeMicros();
        sync();
        BOOST_TEST_MESSAGE("block cost (r): " << strKind << ": synced in " << (GetTimeMicros() - t0) / 1000 << " ms");
#endif
    }
    BOOST_TEST_MESSAGE("block cost (r): " << strKind << ": before the first block, the side DB " << BcSideDBFiles()
                       << "; its write buffer " << BcSideDBWriteBuffer() << " bytes; LevelDB's memory "
                       << psidedbroot->DynamicMemoryUsage() << " bytes");
    const int nBlocks = (int)RunArgNumber("bc-blocks-in-a-row=", 5);
    const bool fChecks = RunArgAsked("bc-with-checks");
    // -- bc-no-checkstages: the blocks connect without -checkstages, as a node runs by default, so the times leave out
    // its stage asserts and the bundle builder's reference fill (which reads every withdrawal row)
    struct CheckStagesFor {
        const bool fWas;
        explicit CheckStagesFor(bool fOn) : fWas(g_fCheckStages) { g_fCheckStages = fOn; }
        ~CheckStagesFor() { g_fCheckStages = fWas; }
    } checkStages(g_fCheckStages && !RunArgAsked("bc-no-checkstages"));
    std::unique_ptr<BcDepositFill> pDeposits;
    if (RunArgAsked("bc-deposit-fill"))
        pDeposits.reset(new BcDepositFill(nBlocks));
    // -- bc-walk-fill-pct=N: each block's ops to N% of the walk budget, its checks as for a full one (a block at a
    // byte target N% of this one's: the same walk units, N% of the ops); 0: no ops, the count all spends
    const uint64_t nFillPct = std::min<uint64_t>(100, RunArgNumber("bc-walk-fill-pct=", 100));
    const uint64_t nCap = MAX_BLOCK_WALK_UNITS / 100 * nFillPct;
    if (nFillPct < 100)
        BOOST_TEST_MESSAGE("block cost (r): " << strKind << ": each block's ops to " << nFillPct << "% of the walk "
                           << "budget (" << nCap << " units), its checks as for a full one");
    uint64_t nPerCheck = 0;
    if (fChecks) {
        LOCK(cs_main);
        uint64_t nProbeWalk = 0;
        BcBlockCount(s.WitnessChecksTxs(66), nPerCheck, nProbeWalk);
        nPerCheck = (nPerCheck + 65) / 66;
        BOOST_REQUIRE(nPerCheck > 0);
    }
    size_t nMemMax = 0;
    size_t nNext = 0;
    const int nRound = (int)RunArgNumber("bc-round=", 0);
    const int nFirst = (int)RunArgNumber("bc-first-round=", nRound > 0 ? nRound : 0);   // the first round's blocks
    const int64_t nGapMs = (int64_t)RunArgNumber("bc-round-gap-ms=", 0);
    const int64_t nPairGapMs = (int64_t)RunArgNumber("bc-pair-gap-ms=", 0);
    const int64_t nSettleMs = (int64_t)RunArgNumber("bc-settle-ms=", 0);
    const int64_t nLastGapMs = (int64_t)RunArgNumber("bc-last-gap-ms=", nGapMs);
    const uint64_t nOpWeightCap = RunArgNumber("bc-op-weight-max=", MAX_BLOCK_WEIGHT - 20000);   // the ops' weight
    uint256 hashBundleLast;   // the last bundle the template made (-- bc-bundle-events)
    char chBundleLast = 0;    // and its status after the last block
    size_t nRefundRows = 0, nBundledUser = 0, nBundledRefund = 0;
    const int64_t tStart = GetTimeMicros();
    for (int b = 0; b < nBlocks; b++) {
        const int nAt = nRound <= 0 || b == 0 ? -1 : b < nFirst ? b : (b - nFirst) % nRound;   // its place in its round
        const bool fLastRound = nAt == 0 && b + nRound >= nBlocks;
        const int64_t nIdleMs = b == 0 ? nSettleMs : nAt == 0 ? (fLastRound ? nLastGapMs : nGapMs) : nAt == 1 ? nPairGapMs : 0;
        if (nIdleMs > 0) {
            // The scheduler's task each second, as init's scheduler runs it; the switch runs on its own thread, and the
            // next block begins when the idle ends, the switch or LevelDB's compactions under way or not
            const size_t nMemGap = psidedbroot->DynamicMemoryUsage();
            const uint64_t nEndedBefore = SideDBIdleSwitchLast().nEnded, nDroppedBefore = SideDBIdleSwitchLast().nDropped;
            const int64_t tGap = GetTimeMicros();
            int64_t nHandedMs = -1, nSettledMs = -1;
            for (int64_t nSlept = 0; nSlept < nIdleMs;) {
                const int64_t nStep = std::min<int64_t>(100, nIdleMs - nSlept);
                MilliSleep(nStep);
                nSlept += nStep;
                if (nSlept % 1000 == 0 && idle.fOn && SideDBIdleSwitch() && nHandedMs < 0)
                    nHandedMs = nSlept;
                if (nHandedMs >= 0 && nSettledMs < 0 && !SideDBIdleSwitchLast().fBusy && BcSideDBSettled(*psidedbroot))
                    nSettledMs = (GetTimeMicros() - tGap) / 1000;
            }
            const SideDBIdleSwitchTimes t = SideDBIdleSwitchLast();
            std::string strSwitch = "no idle switch";
            if (nHandedMs >= 0) {
                strSwitch = strprintf("the idle switch handed over at %d ms of it", nHandedMs);
                if (t.nEnded > nEndedBefore && !t.fBusy)
                    strSwitch += strprintf(", run from %d to %d ms of it (%d ms)", (t.nBegin - tGap) / 1000,
                                           (t.nEnd - tGap) / 1000, (t.nEnd - t.nBegin) / 1000);
                else if (t.fBusy && t.nEnd == 0 && t.nBegin >= tGap)
                    strSwitch += strprintf(", begun at %d ms of it and running at its end", (t.nBegin - tGap) / 1000);
                else
                    strSwitch += ", not yet begun at its end";
                if (t.nDropped > nDroppedBefore)
                    strSwitch += strprintf(" (%u dropped as they began)", t.nDropped - nDroppedBefore);
                strSwitch += nSettledMs >= 0 ? strprintf("; LevelDB's compactions ended by %d ms of it", nSettledMs)
                                             : std::string("; LevelDB's compactions under way at its end");
            }
            BOOST_TEST_MESSAGE("block cost (r): " << strKind << ": idle " << nIdleMs << " ms before block " << b + 1
                               << ", " << strSwitch << "; LevelDB's memory " << nMemGap << " bytes before it, "
                               << psidedbroot->DynamicMemoryUsage() << " after; the levels (level:files/MiB) "
                               << BcSideDBLevels(*psidedbroot));
        }
        std::vector<CTransactionRef> vtx;
        uint64_t nWalk = 0;
        {
            LOCK(cs_main);
            vtx = BcFillWalkBudget(vPool, nNext, nWalk, nCap, nOpWeightCap);
        }
        BOOST_REQUIRE(!vtx.empty() || nFillPct == 0);
        const size_t nOps = vtx.size();
        uint64_t nSpendChecks = 0, nCount = 0;
        if (fChecks) {
            LOCK(cs_main);
            uint64_t nOpChecks = 0, nOpWalk = 0;
            BcBlockCount(vtx, nOpChecks, nOpWalk);
            BOOST_REQUIRE(BcCount(nOpChecks, nOpWalk) <= MAX_BLOCK_CHECK_UNITS);
            const uint64_t nWalkCounted = nFillPct == 0 ? 0 : nFillPct < 100 ? MAX_BLOCK_WALK_UNITS : nOpWalk;
            nSpendChecks = (MAX_BLOCK_CHECK_UNITS - BcCount(nOpChecks, nWalkCounted)) / nPerCheck;
            for (const CTransactionRef& tx : s.WitnessChecksTxs(nSpendChecks))
                vtx.push_back(tx);
            uint64_t nChecksAll = 0, nWalkAll = 0;
            BcBlockCount(vtx, nChecksAll, nWalkAll);
            BOOST_REQUIRE_EQUAL(nWalkAll, nOpWalk);
            nCount = BcCount(nChecksAll, nWalkAll);
            BOOST_REQUIRE(nCount <= MAX_BLOCK_CHECK_UNITS);
        }
        CBlock block = s.NextBlock(vtx);
        size_t nDeposits = 0;
        uint64_t nDepositBytes = 0;
        if (pDeposits)
            nDeposits = pDeposits->Fill(block, b, nDepositBytes);
        const std::string strWhat = strprintf("%s, block %d of %d (%u ops, %u walk units, %u deposits of %u record "
                                              "bytes, weight %u)", strKind, b + 1, nBlocks, nOps, nWalk, nDeposits,
                                              nDepositBytes, GetBlockWeight(block));
        const int64_t tBegin = GetTimeMicros() - tStart;
        {
            const SideDBIdleSwitchTimes t = SideDBIdleSwitchLast();
            const bool fSwitch = t.fBusy && t.nEnd == 0 && t.nBegin > 0;
            const bool fSettled = BcSideDBSettled(*psidedbroot);
            if (fSwitch || !fSettled)
                BOOST_TEST_MESSAGE("block cost (r): " << strWhat << ": at its start, "
                                   << (fSwitch ? strprintf("the idle switch %d ms under way", (GetTimeMicros() -
                                       t.nBegin) / 1000) : std::string("no idle switch under way")) << ", LevelDB's "
                                   "compactions " << (fSettled ? "ended" : "under way"));
        }
        // -- bc-bundle-events: where this block may make a new bundle, replication's bundle build (it reads every unspent
        // withdrawal row) timed alone first, at the tip, the cache as this block's template left it
        int64_t nReplicaMicros = -1;
        if (fBundles && chBundleLast != WITHDRAWAL_BUNDLE_CREATED) {
            LOCK(cs_main);
            CTransactionRef txBundle, txBundleData;
            const int64_t t0 = GetTimeMicros();
            CreateWithdrawalBundleTx(chainActive.Height() + 1, txBundle, txBundleData, true /* fReplicationCheck */);
            nReplicaMicros = GetTimeMicros() - t0;
            BOOST_TEST_MESSAGE("block cost (r): " << strWhat << ": replication's bundle build alone, before it, at "
                               << (nSeededRows - nBundledUser) + (nRefundRows - nBundledRefund) << " unspent rows: "
                               << nReplicaMicros / 1000 << " ms");
        }
        uint64_t nWritten = 0, nSectors0, nBusy0, nSectors1, nBusy1;
        int64_t nCommit = 0, nKindsLog = 0;
        BcDiskStats(nSectors0, nBusy0);
        const int64_t tConnect = s.ConnectMeasured(block, strWhat, nWritten, nCommit, nKindsLog);
        BcDiskStats(nSectors1, nBusy1);
        const uint64_t nAll = 512 * (nSectors1 - nSectors0);
        const size_t nMem = psidedbroot->DynamicMemoryUsage();
        nMemMax = std::max(nMemMax, nMem);
        if (fChecks)
            BOOST_TEST_MESSAGE("block cost (r): " << strWhat << ": with " << nSpendChecks << " checks of spends, the "
                               "count " << FormatCheckUnits(nCount) << " of "
                               << FormatCheckUnits(MAX_BLOCK_CHECK_UNITS));
        BOOST_TEST_MESSAGE("block cost (r): " << strWhat << ": LevelDB's memory after it " << nMem << " bytes");
        if (fBundles) {
            LOCK(cs_main);
            if (pDeposits->fUncredited)
                nRefundRows += nDeposits;
            std::string strEvent = "no bundle event";
            uint256 hash;
            SidechainWithdrawalBundle bundle;
            if (psidechaintree->GetLastWithdrawalBundleHash(hash) && !hash.IsNull() &&
                psidechaintree->GetWithdrawalBundle(hash, bundle)) {
                if (hash != hashBundleLast && bundle.status == WITHDRAWAL_BUNDLE_CREATED) {
                    // The fill (D-2026-12-30-1): up to RESERVED_REFUND_PLACES refunds, then user rows, then more
                    // refunds; counted from the rows waiting, not read, so the next block finds the cache as a node's
                    // would (the users the fill can have taken, at most)
                    const size_t nRows = bundle.vWithdrawalID.size();
                    const size_t nReserved = std::min(std::min(nRefundRows - nBundledRefund,
                                                               (size_t)RESERVED_REFUND_PLACES), nRows);
                    const size_t nUser = std::min(nRows - nReserved, nSeededRows - nBundledUser);
                    const size_t nRefunds = nRows - nUser;
                    nBundledUser += bundle.vWithdrawalID.size() - nRefunds;
                    nBundledRefund += nRefunds;
                    strEvent = strprintf("a new bundle of %u withdrawals (%u refunds), its record %u bytes",
                                         bundle.vWithdrawalID.size(), nRefunds,
                                         ::GetSerializeSize(bundle, SER_DISK, CLIENT_VERSION));
                    // Paid on the L1 in the next block's deposits' L1 block: the next template marks it
                    L1WithdrawalEvent ev;
                    ev.m6id = BundleM6id(bundle.tx);
                    ev.hashMainBlock = BcDepositFill::DepositsL1(b + 1);
                    ev.status = 'S';
                    pDeposits->l1.vPaid.push_back(ev);
                } else if (hash == hashBundleLast && chBundleLast == WITHDRAWAL_BUNDLE_CREATED &&
                           bundle.status == WITHDRAWAL_BUNDLE_SPENT) {
                    strEvent = strprintf("bundle %s marked paid (%u withdrawals)", hash.ToString().substr(0, 12),
                                         bundle.vWithdrawalID.size());
                }
                hashBundleLast = hash;
                chBundleLast = bundle.status;
            }
            BOOST_TEST_MESSAGE("block cost (r): " << strWhat << ": " << strEvent << "; the unspent withdrawal rows after "
                               "it " << nSeededRows - nBundledUser << " seeded and " << nRefundRows - nBundledRefund
                               << " deposit refunds");
        }
        const SideDBBlockWritesStats w = g_sideDBLastBlockWrites;
        BOOST_TEST_MESSAGE("block cost (r): " << strWhat << ": the side DB batch " << w.nBatchBytes << " bytes; LevelDB's "
                           "memory " << w.nMemBefore << " before its write, " << w.nMemAfter << " after");
        if (w.nMemAfter >= w.nMemBefore) {
            const uint64_t nGrowth = w.nMemAfter - w.nMemBefore;
            const uint64_t nBound = SideDBMemtableGrowthBound(w.nBatchBytes, w.nEntries);
            BOOST_TEST_MESSAGE("block cost (r): " << strWhat << ": the side DB batch's " << w.nEntries << " entries; the "
                               "memtable's growth " << nGrowth << " bytes, " << strprintf("%.1f", 100.0 * nGrowth /
                               std::max<uint64_t>(nBound, 1)) << "% of its bound " << nBound << " and " << strprintf("%.1f",
                               100.0 * nGrowth / SIDEDB_BLOCK_MEMTABLE_MAX_BYTES) << "% of a block's most; its bound "
                               << strprintf("%.1f", 100.0 * nBound / SIDEDB_BLOCK_MEMTABLE_MAX_BYTES) << "% of the most");
            BOOST_CHECK_MESSAGE(w.nBatchBytes < (1 << 20) || nGrowth * 100 <= nBound * 102,
                                strWhat << ": the memtable grew " << nGrowth << " bytes for a batch of " << w.nBatchBytes
                                << " in " << w.nEntries << " entries, past its bound " << nBound);
        }
        BOOST_TEST_MESSAGE("block cost (r): " << strWhat << ", begun at " << tBegin / 1000 << " ms: connected "
                           << tConnect / 1000 << " ms, of which the side DB commit " << nCommit / 1000 << " ms and the "
                           "regtest write kinds log " << nKindsLog / 1000 << " ms; " << nWritten << " bytes written; the "
                           "disks meanwhile " << nAll << " bytes written by every process (" << (nAll > nWritten ? nAll -
                           nWritten : 0) << " beyond this one's), busy " << nBusy1 - nBusy0 << " ms; the side DB after "
                           "it " << BcSideDBFiles());
    }
    BOOST_TEST_MESSAGE("block cost (r): " << strKind << ": " << nBlocks << " blocks in " << (GetTimeMicros() - tStart) / 1000
                       << " ms, building each block's transactions included; LevelDB's memory at most " << nMemMax
                       << " bytes after a block");
}
} // namespace

// Five ledger blocks in a row (-- bc-blocks-in-a-row=N: N) of block_cost_walk_and_check_budgets_together's SWAP_PAY
// kind (short SWAP_PAYs at ledgers of 12,960 entries, each at its own house, as many as the walk budget takes),
// BcWalkBlocksInARow; on disk with -- bc-sidedb-on-disk.
BOOST_AUTO_TEST_CASE(block_cost_ledger_blocks_in_a_row, *boost::unit_test::disabled())
{
    struct Restore {
        const int nThreads = nScriptCheckThreads;
        const int nFamily = Params().GetConsensus().nFamilyRuleHeight;
        const bool fStandard = fRequireStandard;
        const Consensus::BIP9Deployment segwit = Params().GetConsensus().vDeployments[Consensus::DEPLOYMENT_SEGWIT];
        ~Restore()
        {
            nScriptCheckThreads = nThreads;
            UpdateFamilyRuleHeight(nFamily);
            fRequireStandard = fStandard;
            UpdateVersionBitsParameters(Consensus::DEPLOYMENT_SEGWIT, segwit.nStartTime, segwit.nTimeout);
        }
    } restore;
    nScriptCheckThreads = 0;
    fRequireStandard = false;
    UpdateVersionBitsParameters(Consensus::DEPLOYMENT_SEGWIT, Consensus::BIP9Deployment::ALWAYS_ACTIVE,
                                Consensus::BIP9Deployment::NO_TIMEOUT);   // -- bc-with-checks: the spends are P2WSH
    MineEmpty(2);
    const uint64_t UNITS = 12000;
    const size_t EB = 12960;
    std::vector<CTransactionRef> vPay;
    {
        LOCK(cs_main);
        CUnitsView v(punitsdb.get());
        CChainClock clock;
        BOOST_REQUIRE(GetChainClock(v, clock));
        const int64_t nClockTip = ClockAtHeight(chainActive.Height()).Value();
        CShortfallLedger led;
        for (size_t i = 0; i < EB; i++)
            led.vEntry.emplace_back(nClockTip - (int64_t)EB + 1 + (int64_t)i, 2000);
        const size_t nPays = RunArgNumber("bc-blocks-in-a-row=", 5) *
                             (MAX_BLOCK_WALK_UNITS /
                              (BcRead(EB) + BcWrite(EB) + BcStore(EB) + HOUSE_PARTNERS_READ_UNITS)) + 10;
        for (size_t k = 0; k < nPays; k++) {
            const uint32_t nID = 4900 + (uint32_t)k;
            COutPoint outPledge;
            std::vector<COutPoint> vChange;
            SeedHouse(nID, 0, false, 0, 0, 0, outPledge, vChange);
            v.Put(ShortfallLedgerKey(nID), led);
            vPay.push_back(ShortSwapPay(v, clock, nID, ArithToUint256(arith_uint256(0x5c100000ULL + (uint64_t)nID))));
            v.Put(SwapPendingKey(nID), UNITS);
        }
        WriteUnitsSeed(v);
        UpdateFamilyRuleHeight(chainActive.Height() + 1);
    }
    BcWalkBlocksInARow(*this, vPay, strprintf("SWAP_PAYs at ledgers of %u entries", EB));
}

// Five 'B' rewrite blocks in a row (-- bc-blocks-in-a-row=N: N) of block_cost_walk_and_check_budgets_together's
// CLAIM kind (CLAIMs of bills at 46 links with 4,096-byte bodies, past their grace, each its own bill, as many as the
// walk budget takes), BcWalkBlocksInARow; on disk with -- bc-sidedb-on-disk.
BOOST_AUTO_TEST_CASE(block_cost_bill_claim_blocks_in_a_row, *boost::unit_test::disabled())
{
    struct Restore {
        const int nThreads = nScriptCheckThreads;
        const int nFamily = Params().GetConsensus().nFamilyRuleHeight;
        const bool fStandard = fRequireStandard;
        const Consensus::BIP9Deployment segwit = Params().GetConsensus().vDeployments[Consensus::DEPLOYMENT_SEGWIT];
        ~Restore()
        {
            nScriptCheckThreads = nThreads;
            UpdateFamilyRuleHeight(nFamily);
            fRequireStandard = fStandard;
            UpdateVersionBitsParameters(Consensus::DEPLOYMENT_SEGWIT, segwit.nStartTime, segwit.nTimeout);
        }
    } restore;
    nScriptCheckThreads = 0;
    fRequireStandard = false;
    UpdateVersionBitsParameters(Consensus::DEPLOYMENT_SEGWIT, Consensus::BIP9Deployment::ALWAYS_ACTIVE,
                                Consensus::BIP9Deployment::NO_TIMEOUT);   // -- bc-with-checks: the spends are P2WSH
    MineEmpty(2);
    {
        LOCK(cs_main);
        UpdateFamilyRuleHeight(chainActive.Height() + 1);
    }
    std::vector<CTransactionRef> vClaim;
    uint32_t nBill = 61000;
    size_t nClaims = 1;
    for (size_t k = 0; k < nClaims; k++) {
        CKey keyHolder;
        COutPoint outTitle;
        const CBill bill = SeedBill(nBill++, BILL_ENDORSE_MAX_LINKS, MAX_BILL_BODY_BYTES, keyHolder, outTitle, true);
        vClaim.push_back(ClaimBill(bill, keyHolder));
        if (k == 0) {
            uint64_t nChecks = 0, nEach = 0;
            {
                LOCK(cs_main);
                BcBlockCount(vClaim, nChecks, nEach);
            }
            BOOST_REQUIRE(nEach > 0);
            nClaims = RunArgNumber("bc-blocks-in-a-row=", 5) *
                      std::min<size_t>(MAX_BLOCK_WALK_UNITS / nEach,
                                       (MAX_BLOCK_WEIGHT / 2) / (GetTransactionWeight(*vClaim[0]) + 8)) + 10;
        }
    }
    BcWalkBlocksInARow(*this, vClaim, strprintf("CLAIMs of bills at %u links", BILL_ENDORSE_MAX_LINKS));
}

// Five header group blocks in a row (-- bc-blocks-in-a-row=N: N): CLOSEs of failed houses of SeedHouse's shape (two
// live CHANGE coins, no dead entries), each at its own house, as many as the walk budget takes: thousands of houses a
// block, each a header group write ('D' with 'E' and 'G') and its partner record's, BcWalkBlocksInARow; on disk with
// -- bc-sidedb-on-disk.
BOOST_AUTO_TEST_CASE(block_cost_close_blocks_in_a_row, *boost::unit_test::disabled())
{
    struct Restore {
        const int nThreads = nScriptCheckThreads;
        const int nFamily = Params().GetConsensus().nFamilyRuleHeight;
        const bool fStandard = fRequireStandard;
        const Consensus::BIP9Deployment segwit = Params().GetConsensus().vDeployments[Consensus::DEPLOYMENT_SEGWIT];
        ~Restore()
        {
            nScriptCheckThreads = nThreads;
            UpdateFamilyRuleHeight(nFamily);
            fRequireStandard = fStandard;
            UpdateVersionBitsParameters(Consensus::DEPLOYMENT_SEGWIT, segwit.nStartTime, segwit.nTimeout);
        }
    } restore;
    nScriptCheckThreads = 0;
    fRequireStandard = false;
    UpdateVersionBitsParameters(Consensus::DEPLOYMENT_SEGWIT, Consensus::BIP9Deployment::ALWAYS_ACTIVE,
                                Consensus::BIP9Deployment::NO_TIMEOUT);   // -- bc-with-checks: the spends are P2WSH
    const uint32_t nNoCure = 2;
    MineEmpty((int)(nNoCure + Params().GetConsensus().nInsolventClaimWindow) - chainActive.Height() + 2);
    std::vector<CTransactionRef> vClose;
    {
        LOCK(cs_main);
        const uint64_t nEach = BcCloseBaseUnits(*this, 69999, nNoCure);
        BOOST_REQUIRE(nEach > HOUSE_HEADER_WRITE_UNITS);
        const size_t nHouses = RunArgNumber("bc-blocks-in-a-row=", 5) * (MAX_BLOCK_WALK_UNITS / nEach) + 10;
        BOOST_TEST_MESSAGE("block cost (r): CLOSEs of bare failed houses: " << nEach << " walk units each, "
                           << MAX_BLOCK_WALK_UNITS / nEach << " a block; seeding " << nHouses << " houses");
        for (size_t k = 0; k < nHouses; k++) {
            COutPoint outPledge;
            std::vector<COutPoint> vChange;
            const CHouse h = SeedHouse(70000 + (uint32_t)k, nNoCure, true, 2, 0, 0, outPledge, vChange);
            vClose.push_back(MakeTransactionRef(Close(h, outPledge, vChange)));
        }
    }
    UpdateFamilyRuleHeight(chainActive.Height() + 1);
    BcWalkBlocksInARow(*this, vClose, "CLOSEs of bare failed houses");
}

// Five header blocks in a row (-- bc-blocks-in-a-row=N: N): note TOKEN_COLLECTs of claims after the token claim
// window, owed nothing (each house insolvent, its snapshot taken and its pot emptied, so no escrow moves), -- bc-token-
// claims=C claims each (1 by default: the most houses a block, each its header group's write; 100, MAX_TOKEN_COLLECT_
// ENTRIES: the most claim records a block), each at its own house, as many as the walk budget takes,
// BcWalkBlocksInARow; on disk with -- bc-sidedb-on-disk.
BOOST_AUTO_TEST_CASE(block_cost_token_collect_blocks_in_a_row, *boost::unit_test::disabled())
{
    struct Restore {
        const int nThreads = nScriptCheckThreads;
        const int nFamily = Params().GetConsensus().nFamilyRuleHeight;
        const bool fStandard = fRequireStandard;
        const Consensus::BIP9Deployment segwit = Params().GetConsensus().vDeployments[Consensus::DEPLOYMENT_SEGWIT];
        ~Restore()
        {
            nScriptCheckThreads = nThreads;
            UpdateFamilyRuleHeight(nFamily);
            fRequireStandard = fStandard;
            UpdateVersionBitsParameters(Consensus::DEPLOYMENT_SEGWIT, segwit.nStartTime, segwit.nTimeout);
        }
    } restore;
    nScriptCheckThreads = 0;
    fRequireStandard = false;
    UpdateVersionBitsParameters(Consensus::DEPLOYMENT_SEGWIT, Consensus::BIP9Deployment::ALWAYS_ACTIVE,
                                Consensus::BIP9Deployment::NO_TIMEOUT);   // -- bc-with-checks: the spends are P2WSH
    MineEmpty(2);
    {
        LOCK(cs_main);
        UpdateFamilyRuleHeight(chainActive.Height() + 1);
    }
    const size_t nClaims = std::min<size_t>(std::max<size_t>(RunArgNumber("bc-token-claims=", 1), 1),
                                            MAX_TOKEN_COLLECT_ENTRIES);
    const bool fLargestHeader = RunArgAsked("bc-largest-header");
    const int nAfterWindow = Params().GetConsensus().nTokenClaimWindow + 6;
    const CScript scriptPayout = BcP2PKH(0x4a);
    // Houses [nFirst, nFirst + n) rated, then failed at the tip (the snapshot taken, the pot emptied), each with
    // nClaims token claims recorded (and its header at its largest with -- bc-largest-header), then the claim window
    // run out. cs_main not held.
    auto fnSeed = [&](uint32_t nFirst, size_t n) {
        {
            LOCK(cs_main);
            for (size_t k = 0; k < n; k++)
                SeedRate(nFirst + (uint32_t)k);   // below the failure: the snapshot prices at the 90 days' highest bid
        }
        MineEmpty(3);
        {
            LOCK(cs_main);
            const uint32_t nE = (uint32_t)chainActive.Height() - 1;
            std::vector<CHouse> vHouse;
            TokenEffects eff;
            auto fnWrite = [&] {
                BOOST_REQUIRE(SideDBTestAccess::WriteBlockEffects(*phousetree, vHouse, nullptr,
                                                                  chainActive.Tip()->GetBlockHash(), nullptr, &eff,
                                                                  nullptr));
                vHouse.clear();
                eff = TokenEffects();
            };
            for (size_t k = 0; k < n; k++) {
                const uint32_t nID = nFirst + (uint32_t)k;
                COutPoint outPledge;
                std::vector<COutPoint> vChange;
                CHouse h = SeedHouse(nID, nE, false, 0, 0, 0, outPledge, vChange, [&](CHouse& x) {
                    x.nMintedUnits = 1024 * nClaims;
                    x.nTokenUnits = 1024 * nClaims;
                    x.nTokenClaimed = 1024 * nClaims;
                    x.nTokenClaims = (uint32_t)nClaims;
                    if (fLargestHeader)
                        BcLargestHeader(x);
                });
                BOOST_REQUIRE(MaterializeInsolvency(h, chainActive.Height() + 1, TipCoin, OpPath::BLOCK));
                h.amountInsolventPot = 0;
                BOOST_REQUIRE(SideDBTestAccess::WriteHouse(*phousetree, h));
                BOOST_REQUIRE(phousetree->GetHouse(nID, h));
                for (size_t i = 0; i < nClaims; i++) {
                    CTokenClaim rec;
                    rec.nAmount = 1024;
                    rec.vchPayoutScript.assign(scriptPayout.begin(), scriptPayout.end());
                    rec.nHeight = nE + 1;
                    const std::string str = strprintf("bc y %u %u", nID, (unsigned)i);
                    eff.mapClaim[std::make_pair(nID, Hash(str.begin(), str.end()))] = rec;
                }
                vHouse.push_back(h);
                if (vHouse.size() == 500)
                    fnWrite();
            }
            if (!vHouse.empty())
                fnWrite();
        }
        MineEmpty(nAfterWindow);
    };
    auto fnCollect = [&](uint32_t nID) {
        NoteTokenCollect col;
        col.nHouseID = nID;
        for (size_t i = 0; i < nClaims; i++) {
            const std::string str = strprintf("bc y %u %u", nID, (unsigned)i);
            col.vY.push_back(Hash(str.begin(), str.end()));
        }
        std::sort(col.vY.begin(), col.vY.end());
        CMutableTransaction mtx;
        mtx.nVersion = TRANSACTION_NOTE_VERSION;
        mtx.nNoteOp = NOTE_OP_TOKEN_COLLECT;
        mtx.vchNotePayload = BcEnc(col);
        mtx.vin.push_back(CTxIn(Fund()));
        mtx.vout.emplace_back(COIN - OP_FEE, BcP2PKH(0x4b));
        SignOwned(mtx);
        return MakeTransactionRef(std::move(mtx));
    };
    const uint32_t nFirst = 80000;
    fnSeed(nFirst, 1);
    std::vector<CTransactionRef> vCol;
    uint64_t nEach = 0;
    {
        LOCK(cs_main);
        vCol.push_back(fnCollect(nFirst));
        uint64_t nChecks = 0;
        BcBlockCount(vCol, nChecks, nEach);
    }
    BOOST_REQUIRE(nEach > HOUSE_HEADER_WRITE_UNITS);
    const size_t nHouses = RunArgNumber("bc-blocks-in-a-row=", 5) * (MAX_BLOCK_WALK_UNITS / nEach) + 10;
    BOOST_TEST_MESSAGE("block cost (r): TOKEN_COLLECTs of " << nClaims << " claims: " << nEach << " walk units each, "
                       << MAX_BLOCK_WALK_UNITS / nEach << " a block; seeding " << nHouses << " houses");
    fnSeed(nFirst + 1, nHouses - 1);
    {
        LOCK(cs_main);
        for (size_t k = 1; k < nHouses; k++)
            vCol.push_back(fnCollect(nFirst + (uint32_t)k));
    }
    std::string strHeader;
    if (fLargestHeader) {
        LOCK(cs_main);
        CHouseHeader header;
        BOOST_REQUIRE(phousetree->GetHouseHeader(nFirst, header));
        CDataStream ss(SER_DISK, CLIENT_VERSION);
        ss << header;
        strHeader = strprintf(", headers of %u bytes", ss.size());
    }
    BcWalkBlocksInARow(*this, vCol, strprintf("TOKEN_COLLECTs of %u claims, owed nothing%s", nClaims, strHeader));
}

// Bill ISSUEs filling a block, each reading its reference house's header (HouseDB::GetHouseHeader: one 'D' read on a
// cache miss, the partner record not read): round-robin over 205 houses of the largest partner records and the largest
// header; each at its own house of 2,000 with the largest header (every read a miss); and all at one small house. The
// house cache cleared before each check, the header cross-check off; on disk with -- bc-sidedb-on-disk.
BOOST_AUTO_TEST_CASE(block_cost_header_reads_named, *boost::unit_test::disabled())
{
    struct Restore {
        const uint64_t nRate = g_nHouseRateTestOverride;
        const int nThreads = nScriptCheckThreads;
        const int nFamily = Params().GetConsensus().nFamilyRuleHeight;
        const bool fCheck = g_fCheckHouseHeaderReads;
        ~Restore()
        {
            g_nHouseRateTestOverride = nRate;
            nScriptCheckThreads = nThreads;
            UpdateFamilyRuleHeight(nFamily);
            g_fCheckHouseHeaderReads = fCheck;
        }
    } restore;
    g_nHouseRateTestOverride = 0;
    nScriptCheckThreads = 0;
    const size_t nLarge = 205, nMany = 2000;
    std::vector<uint32_t> vLarge, vMany;
    const uint32_t nSmall = 9999;
    size_t nRecordBytes = 0, nHeaderBytes = 0;
    {
        LOCK(cs_main);
        UpdateFamilyRuleHeight(chainActive.Height() + 1);
        for (size_t k = 0; k < nLarge; k++) {
            const uint32_t nID = 6000 + (uint32_t)k;
            SeedLargestHouse(nID, BcLargestHeader);
            SeedRate(nID);
            vLarge.push_back(nID);
        }
        for (size_t k = 0; k < nMany; k++) {
            const uint32_t nID = 20000 + (uint32_t)k;
            COutPoint outPledge;
            std::vector<COutPoint> vChange;
            SeedHouse(nID, 0, false, 0, 0, 0, outPledge, vChange, BcLargestHeader);
            SeedRate(nID);
            vMany.push_back(nID);
        }
        COutPoint outPledge;
        std::vector<COutPoint> vChange;
        SeedHouse(nSmall, 0, false, 0, 0, 0, outPledge, vChange);
        SeedRate(nSmall);
        nRecordBytes = PartnersRecordBytes(vLarge[0]);
        CHouseHeader header;
        BOOST_REQUIRE(phousetree->GetHouseHeader(vMany[0], header));
        CDataStream ss(SER_DISK, CLIENT_VERSION);
        ss << header;
        nHeaderBytes = ss.size();
    }
    MineEmpty(1);   // the rates in effect
    CompactSideDB();
    g_fCheckHouseHeaderReads = false;   // each header read alone, as on a node
    const CKey drawer = BcKey(6, 101), acceptor = BcKey(6, 102), holder = BcKey(6, 103);
    // How many ISSUEs fill a block (by weight, the coinbase's share left)
    size_t nFit = 0;
    {
        LOCK(cs_main);
        CHouse ref;
        BOOST_REQUIRE(phousetree->GetHouse(nSmall, ref));
        const size_t nWeight = GetTransactionWeight(*BillIssueNaming(ref, drawer, acceptor, holder, 29999));
        nFit = (MAX_BLOCK_WEIGHT - 20000) / (nWeight + 8);   // the largest body number, a margin for the coinbase
        BOOST_TEST_MESSAGE("block cost: an ISSUE weighs " << nWeight << "; " << nFit << " fill a block");
    }
    std::map<int, int64_t> mapCheck;
    for (int nCase = 0; nCase < 3; nCase++) {
        std::vector<CTransactionRef> vtx;
        {
            LOCK(cs_main);
            for (size_t k = 0; k < nFit; k++) {
                const uint32_t nRef = nCase == 0 ? vLarge[k % nLarge] : nCase == 1 ? vMany[k % nMany] : nSmall;
                CHouse ref;
                BOOST_REQUIRE(phousetree->GetHouse(nRef, ref));
                vtx.push_back(BillIssueNaming(ref, drawer, acceptor, holder, 10000 * (uint32_t)nCase + (uint32_t)k));
            }
        }
        const CBlock block = NextBlock(vtx);
        const std::string strWhat = nCase == 0 ? strprintf("%u ISSUEs round-robin over %u houses of the largest partner "
                                                            "records (%u bytes) and headers (%u bytes)", nFit, nLarge,
                                                            nRecordBytes, nHeaderBytes)
                                  : nCase == 1 ? strprintf("%u ISSUEs, each at its own house of the largest header (%u "
                                                            "bytes)", nFit, nHeaderBytes)
                                               : strprintf("%u ISSUEs at one small house", nFit);
        auto fnCheck = [&] {
            LOCK(cs_main);
            phousetree->ClearHouseCache();
            CValidationState state;
            const int64_t t0 = GetTimeMicros();
            const bool fValid = TestBlockValidity(state, Params(), block, chainActive.Tip(), true, false);
            const int64_t t = GetTimeMicros() - t0;
            BOOST_REQUIRE_MESSAGE(fValid, strWhat + ": " + FormatStateMessage(state));
            return t;
        };
        const int64_t tFirst = fnCheck();
        int64_t t = std::numeric_limits<int64_t>::max();
        for (int i = 0; i < 3; i++)
            t = std::min(t, fnCheck());
        mapCheck[nCase] = t;
        BOOST_TEST_MESSAGE("block cost: " << strWhat << ", weight " << GetBlockWeight(block) << ": check first "
                           << tFirst / 1000 << " ms, then " << t / 1000 << " ms");
    }
    BOOST_TEST_MESSAGE("block cost: the header reads over one small house's: round-robin over the largest "
                       << (mapCheck[0] - mapCheck[2]) / 1000 << " ms, 2,000 houses " << (mapCheck[1] - mapCheck[2]) / 1000
                       << " ms (" << (mapCheck[1] - mapCheck[2]) / (int64_t)nFit << " us an ISSUE)");
}

// Bill blocks at the bill chain's cap from the family rules' switch (46 links: BILL_ENDORSE_MAX_LINKS), one op a bill
// a block (the bill slot), each bill its own, its body 4,096 bytes and every signature the longest:
// - the fee sum: an endorsement's fee floor at the 46th link is 107,374 ECX, so a block's fees (at most MAX_MONEY)
//   take 195 such ENDORSEs and refuse 196 (bad-txns-accumulated-fee-outofrange);
// - the ENDORSE block with the most bill bytes the fee sum and the walk units take: as many ENDORSEs as the weight and
//   the bill record charge (BillRecordUnits) let in, each taking its bill to the longest chain whose floors the sum
//   takes (L links, as many as fit at L + 1);
// - the CLAIM blocks: each holder takes a bond past its bill's grace (no floor; the bond coin alone in), each bill at
//   the cap and at 16 links (below the endorsement floor), as many as the weight takes below the switch (no walk
//   budget) and as many as the weight and the walk units take from it. Each reads its bill whole and rewrites it.
// Compacted before each; on disk with -- bc-sidedb-on-disk: the check first and warm, then the block connected (its
// commit, the bytes written and the side DB batch by kind). Recorded, not asserted (but the fee sum's verdicts).
BOOST_AUTO_TEST_CASE(block_cost_bill_blocks_at_the_chain_cap, *boost::unit_test::disabled())
{
    struct Restore {
        const int nThreads = nScriptCheckThreads;
        const int nFamily = Params().GetConsensus().nFamilyRuleHeight;
        ~Restore()
        {
            nScriptCheckThreads = nThreads;
            UpdateFamilyRuleHeight(nFamily);
        }
    } restore;
    nScriptCheckThreads = 0;
    {
        LOCK(cs_main);
        UpdateFamilyRuleHeight(chainActive.Height() + 1);
    }
    const size_t LINKS = 46;   // BILL_ENDORSE_MAX_LINKS
    auto fnFee = [](size_t nLinks) { return std::max<CAmount>(OP_FEE, BillEndorseFeeFloor(nLinks)); };
    auto fnVerdict = [&](const std::vector<CTransactionRef>& vtx) {
        const CBlock block = NextBlock(vtx);
        LOCK(cs_main);
        CValidationState state;
        TestBlockValidity(state, Params(), block, chainActive.Tip(), true, false);
        return state.GetRejectReason();
    };
    uint32_t nBill = 61000;
    // The fee sum at the cap
    BOOST_CHECK_EQUAL(MAX_MONEY / fnFee(LINKS), 195);
    {
        std::vector<CTransactionRef> vtx;
        for (size_t k = 0; k < 196; k++) {
            CKey keyHolder, keyTo;
            COutPoint outTitle;
            const CBill bill = SeedBill(nBill++, LINKS - 1, 64, keyHolder, outTitle);
            vtx.push_back(EndorseBill(bill, LINKS - 1, keyHolder, outTitle, keyTo, fnFee(LINKS)));
        }
        BOOST_CHECK_EQUAL(fnVerdict(std::vector<CTransactionRef>(vtx.begin(), vtx.begin() + 195)), "");
        BOOST_CHECK_EQUAL(fnVerdict(vtx), "bad-txns-accumulated-fee-outofrange");
    }
    auto fnMeasure = [&](const std::vector<CTransactionRef>& vtx, const std::string& strWhatIn, size_t nBillBytes) {
        const CBlock block = NextBlock(vtx);
        CompactSideDB();
        const std::string strWhat = strprintf("%s, weight %u", strWhatIn, GetBlockWeight(block));
        const int64_t tFirst = CheckOnce(block, strWhat);
        const int64_t tCheck = CheckTimed(block, 3, strWhat);
        CompactSideDB();
        uint64_t nWritten = 0, nBatch = 0;
        int64_t nCommit = 0, nKindsLog = 0;
        const int64_t tConnect = ConnectMeasured(block, strWhat, nWritten, nCommit, nKindsLog);
        const std::string strKinds = BlockWritesByKind(block, nBatch);
        BOOST_TEST_MESSAGE("block cost: " << strWhat << ": " << nBillBytes << " bytes of bills read and rewritten; check "
                           "first " << tFirst / 1000 << " ms, then " << tCheck / 1000 << " ms; connected "
                           << tConnect / 1000 << " ms, of which the side DB commit " << nCommit / 1000 << " ms; "
                           << nWritten << " bytes written, the side DB batch " << nBatch << " bytes: " << strKinds);
    };
    auto fnBillBytes = [](const CBill& bill) {
        CDataStream ss(SER_DISK, CLIENT_VERSION);
        ss << bill;
        return ss.size();
    };
    // The ENDORSE block with the most bill bytes
    {
        size_t nWeight = 0;
        {
            CKey keyHolder, keyTo;
            COutPoint outTitle;
            const CBill bill = SeedBill(nBill++, LINKS - 1, MAX_BILL_BODY_BYTES, keyHolder, outTitle);
            nWeight = GetTransactionWeight(*EndorseBill(bill, LINKS - 1, keyHolder, outTitle, keyTo, fnFee(LINKS)));
        }
        // The units of an ENDORSE taking a bill to nLinks: its record at nLinks - 1
        auto fnUnits = [&](size_t nLinks) {
            CBill b;
            b.vchEncryptedBody.assign(MAX_BILL_BODY_BYTES, 0xb0);
            b.vchDrawerPubKey = b.vchAcceptorPubKey = b.vchHolderPubKey = std::vector<unsigned char>(33, 2);
            BillEndorsement e;
            e.vchFrom = e.vchTo = std::vector<unsigned char>(33, 2);
            e.vchSig.assign(71, 0x30);
            b.vEndorsement.assign(nLinks - 1, e);
            return BillRecordUnits(&b) + GetOpRule(TRANSACTION_BILL_VERSION, BILL_OP_ENDORSE).nBaseWalkUnits;
        };
        size_t nFit = (MAX_BLOCK_WEIGHT - 20000) / (nWeight + 8);   // a margin for the coinbase
        size_t L = LINKS;
        for (;;) {
            L = LINKS;
            while ((CAmount)nFit * fnFee(L) > MAX_MONEY)
                L--;
            const size_t nFitUnits = MAX_BLOCK_WALK_UNITS / fnUnits(L == LINKS ? L : L + 1);
            if (nFitUnits >= nFit)
                break;
            nFit = nFitUnits;
        }
        const size_t nUp = L == LINKS ? 0 : std::min<size_t>(nFit, (MAX_MONEY - (CAmount)nFit * fnFee(L)) /
                                                                       (fnFee(L + 1) - fnFee(L)));
        std::vector<CTransactionRef> vtx;
        size_t nBillBytes = 0;
        CAmount nFees = 0;
        for (size_t k = 0; k < nFit; k++) {
            const size_t nLinks = k < nUp ? L + 1 : L;
            CKey keyHolder, keyTo;
            COutPoint outTitle;
            const CBill bill = SeedBill(nBill++, nLinks - 1, MAX_BILL_BODY_BYTES, keyHolder, outTitle);
            vtx.push_back(EndorseBill(bill, nLinks - 1, keyHolder, outTitle, keyTo, fnFee(nLinks)));
            nBillBytes += fnBillBytes(bill) + 144;
            nFees += fnFee(nLinks);
        }
        BOOST_REQUIRE(nFees <= MAX_MONEY);
        uint64_t nUnits = 0;
        {
            LOCK(cs_main);
            BlockWalkMeter meter(chainActive.Height() + 1, [](uint32_t, CHouse&) { return false; },
                                 [](uint32_t) { return (uint64_t)0; },
                                 [](uint32_t n, CBill& b) { return pbilltree->GetBill(n, b); }, true);
            for (const CTransactionRef& tx : vtx)
                meter.Add(*tx);
            nUnits = meter.Total();
        }
        BOOST_REQUIRE(nUnits <= MAX_BLOCK_WALK_UNITS);
        fnMeasure(vtx, strprintf("%u ENDORSEs (each %u weight), %u to %u links and %u to %u (fees %u of MAX_MONEY's %u; "
                                 "%u walk units)", nFit, nWeight, nUp, L + 1, nFit - nUp, L, nFees, MAX_MONEY, nUnits),
                  nBillBytes);
    }
    // The CLAIM blocks: bills at the cap (46 links) and at 16 (no endorsement fee floor to 16), each without the walk
    // budget (below the switch: as many as the weight takes) and with it
    for (const size_t nLinks : {LINKS, (size_t)16}) {
        for (const bool fBudget : {false, true}) {
            size_t nWeight = 0, nRecordBytes = 0;
            uint64_t nEach = 0;
            {
                CKey keyHolder;
                COutPoint outTitle;
                const CBill bill = SeedBill(nBill++, nLinks, MAX_BILL_BODY_BYTES, keyHolder, outTitle, true);
                nWeight = GetTransactionWeight(*ClaimBill(bill, keyHolder));
                nRecordBytes = fnBillBytes(bill);
                nEach = BillRecordUnits(&bill) + GetOpRule(TRANSACTION_BILL_VERSION, BILL_OP_CLAIM).nBaseWalkUnits;
            }
            size_t nFit = (MAX_BLOCK_WEIGHT - 20000) / (nWeight + 8);
            if (fBudget)
                nFit = std::min<size_t>(nFit, MAX_BLOCK_WALK_UNITS / nEach);
            std::vector<CTransactionRef> vtx;
            for (size_t k = 0; k < nFit; k++) {
                CKey keyHolder;
                COutPoint outTitle;
                const CBill bill = SeedBill(nBill++, nLinks, MAX_BILL_BODY_BYTES, keyHolder, outTitle, true);
                vtx.push_back(ClaimBill(bill, keyHolder));
            }
            {
                LOCK(cs_main);
                UpdateFamilyRuleHeight(fBudget ? chainActive.Height() + 1 : Consensus::FAMILY_RULE_HEIGHT_NEVER);
            }
            fnMeasure(vtx, strprintf("%u CLAIMs (each %u weight) of bills at %u links (%u bytes; %u walk units each), %s",
                                     nFit, nWeight, nLinks, nRecordBytes, nEach,
                                     fBudget ? "with the walk budget" : "without it"), nFit * nRecordBytes);
            LOCK(cs_main);
            UpdateFamilyRuleHeight(chainActive.Height() + 1);
        }
    }
}

// Bill blocks of the smallest bills, from the family switch, as many ops as the weight and the walk budget take: CLAIMs and ENDORSEs of bills with a 64-byte body and no endorsement, ISSUEs of short bodies at one reference
// house, and DISCOUNTs of such bills, each into its own house; and a block of plain spends for comparison. Each block's walk units (the block's meter) and its payload signature checks (FbVerifyStrict calls in
// the connect); compacted before each; on disk with -- bc-sidedb-on-disk: the check first and warm, then the block
// connected (its commit, the regtest write kinds log, the bytes written and the side DB batch by kind). Recorded.
BOOST_AUTO_TEST_CASE(block_cost_small_bill_blocks, *boost::unit_test::disabled())
{
    struct Restore {
        const uint64_t nRate = g_nHouseRateTestOverride;
        const std::function<void(const CHouse&, int, CHouseCapital&)> fnCapital = g_fnCapitalForChecksTestOverride;
        const int nThreads = nScriptCheckThreads;
        const int nFamily = Params().GetConsensus().nFamilyRuleHeight;
        ~Restore()
        {
            g_nHouseRateTestOverride = nRate;
            g_fnCapitalForChecksTestOverride = fnCapital;
            nScriptCheckThreads = nThreads;
            UpdateFamilyRuleHeight(nFamily);
        }
    } restore;
    g_nHouseRateTestOverride = 0;
    nScriptCheckThreads = 0;
    const uint32_t nRef = 9998;
    {
        LOCK(cs_main);
        UpdateFamilyRuleHeight(chainActive.Height() + 1);
        COutPoint outPledge;
        std::vector<COutPoint> vChange;
        SeedHouse(nRef, 0, false, 0, 0, 0, outPledge, vChange);
        SeedRate(nRef);
    }
    MineEmpty(1);   // the rate in effect
    auto fnMeasure = [&](const std::vector<CTransactionRef>& vtx, const std::string& strWhatIn) {
        const CBlock block = NextBlock(vtx);
        uint64_t nUnits = 0;
        {
            LOCK(cs_main);
            BlockWalkMeter meter(chainActive.Height() + 1,
                                 [](uint32_t n, CHouse& h) { return phousetree->GetHouse(n, h); },
                                 [](uint32_t) { return (uint64_t)0; },
                                 [](uint32_t n, CBill& b) { return pbilltree->GetBill(n, b); }, true);
            for (const CTransactionRef& tx : vtx)
                meter.Add(*tx);
            nUnits = meter.Total();
        }
        BOOST_REQUIRE(nUnits <= MAX_BLOCK_WALK_UNITS);
        CompactSideDB();
        const std::string strWhat = strprintf("%s, weight %u, %u walk units", strWhatIn, GetBlockWeight(block), nUnits);
        const int64_t tFirst = CheckOnce(block, strWhat);
        const int64_t tCheck = CheckTimed(block, 3, strWhat);
        CompactSideDB();
        uint64_t nWritten = 0, nBatch = 0;
        int64_t nCommit = 0, nKindsLog = 0;
        const uint64_t nVerify0 = FbVerifyStrictCalls();
        const int64_t tConnect = ConnectMeasured(block, strWhat, nWritten, nCommit, nKindsLog);
        const uint64_t nVerifies = FbVerifyStrictCalls() - nVerify0;
        const std::string strKinds = BlockWritesByKind(block, nBatch);
        BOOST_TEST_MESSAGE("block cost: " << strWhat << ": check first " << tFirst / 1000 << " ms, then "
                           << tCheck / 1000 << " ms; connected " << tConnect / 1000 << " ms, of which the side DB "
                           "commit " << nCommit / 1000 << " ms and the kinds log " << nKindsLog / 1000 << " ms; "
                           << nVerifies << " payload signature checks in the connect; " << nWritten << " bytes "
                           "written, the side DB batch " << nBatch << " bytes: " << strKinds);
    };
    uint32_t nBill = 64000;
    // CLAIMs of the smallest bills
    {
        std::vector<CTransactionRef> vtx;
        size_t nFit = 0, nRecordBytes = 0;
        for (size_t k = 0; k == 0 || k < nFit; k++) {
            CKey keyHolder;
            COutPoint outTitle;
            const CBill bill = SeedBill(nBill++, 0, 64, keyHolder, outTitle, true);
            vtx.push_back(ClaimBill(bill, keyHolder));
            if (k == 0) {
                nFit = FitAlone(*vtx[0]);
                nRecordBytes = BillRecordBytes(bill);
            }
        }
        fnMeasure(vtx, strprintf("%u CLAIMs of bills of %u bytes (a 64-byte body, no endorsement)", vtx.size(),
                                 nRecordBytes));
    }
    // ENDORSEs of the smallest bills (to one link: no fee floor)
    {
        std::vector<CTransactionRef> vtx;
        size_t nFit = 0;
        for (size_t k = 0; k == 0 || k < nFit; k++) {
            CKey keyHolder, keyTo;
            COutPoint outTitle;
            const CBill bill = SeedBill(nBill++, 0, 64, keyHolder, outTitle);
            vtx.push_back(EndorseBill(bill, 0, keyHolder, outTitle, keyTo, OP_FEE));
            if (k == 0)
                nFit = FitAlone(*vtx[0]);
        }
        fnMeasure(vtx, strprintf("%u ENDORSEs of bills with a 64-byte body and no endorsement", vtx.size()));
    }
    // ISSUEs of short bodies
    {
        const CKey drawer = BcKey(7, 101), acceptor = BcKey(7, 102), holder = BcKey(7, 103);
        std::vector<CTransactionRef> vtx;
        {
            LOCK(cs_main);
            CHouse ref;
            BOOST_REQUIRE(phousetree->GetHouse(nRef, ref));
            const size_t nFit = FitAlone(*BillIssueNaming(ref, drawer, acceptor, holder, 49999));
            for (size_t k = 0; k < nFit; k++)
                vtx.push_back(BillIssueNaming(ref, drawer, acceptor, holder, 40000 + (uint32_t)k));
        }
        fnMeasure(vtx, strprintf("%u ISSUEs of short bodies at one reference house", vtx.size()));
    }
    // DISCOUNTs, each into its own house (one partner, threshold 1, a rate posted, its till one reserve proof of a
    // coin), of a bill with a 64-byte body and no endorsement, 900 units of notes to the seller: as many as the weight
    // and the walk budget take. The capital from each op's own proofs, as on a chain.
    {
        g_fnCapitalForChecksTestOverride = nullptr;
        const uint32_t nHouse0 = 30000;
        auto fnHouse = [&](uint32_t nID) {   // cs_main held
            const CKey key = BcKey(nID, 0);
            CHouse h;
            h.nHouseID = nID;
            const std::string strClass = strprintf("bchouse%u", nID);
            h.houseID = Hash(strClass.begin(), strClass.end());
            h.nTier = HOUSE_TIER_BONDED_SOLO;
            h.nThresholdM = 1;
            h.strClassID = strClass;
            h.nDenomMgGold = 1000;
            h.vchRedemptionDestPK = BcV(key.GetPubKey());
            h.status = HOUSE_STATUS_OPEN;
            h.nRegisteredHeight = 1;
            h.nLastAttestHeight = (uint32_t)chainActive.Height();
            HousePartner p;
            p.vchPubKey = BcV(key.GetPubKey());
            p.status = HOUSE_PARTNER_ACTIVE;
            p.vOutPledge.push_back(Escrow(nID, h.houseID, HOUSE_MIN_PLEDGE));
            p.amountPledge = HOUSE_MIN_PLEDGE;
            h.vEscrowTranche.Edit().emplace_back(0u, HOUSE_MIN_PLEDGE, 1u);
            h.vPartner.Add(p);
            BOOST_REQUIRE(SideDBTestAccess::WriteHouse(*phousetree, h));
            SeedRate(nID);
        };
        auto fnDiscount = [&](uint32_t nID, uint32_t nBillID) {   // cs_main not held
            CKey keyHolder;
            COutPoint outTitle;
            CBill bill = SeedBill(nBillID, 0, 64, keyHolder, outTitle);
            LOCK(cs_main);
            bill.nMaturityHeight = (uint32_t)chainActive.Height() + 100;   // within the collection window
            BOOST_REQUIRE(SideDBTestAccess::WriteBills(*pbilltree, {bill}));
            CHouse h;
            BOOST_REQUIRE(phousetree->GetHouse(nID, h));
            BillDiscount d;
            d.nBillID = bill.nBillID;
            d.nHouseID = nID;
            d.amountPrice = 900;
            d.amountFace = bill.amount;
            d.nBillMaturityHeight = bill.nMaturityHeight;
            d.nNoteOutputs = 1;
            d.vUnits = {900};
            d.vchCustodyPubKey = h.vchRedemptionDestPK;
            d.nExpiryHeight = (uint32_t)chainActive.Height() + 10;
            d.nAsOfHeight = (uint32_t)chainActive.Height() - 1;
            const CKey keyTill = BcKey(nID, 1000);
            AttestProof proof;
            proof.outpoint = NewOut();
            pcoinsTip->AddCoin(proof.outpoint, Coin(CTxOut(COIN, GetScriptForDestination(keyTill.GetPubKey().GetID())),
                                                    1, false, false, false, uint256()), false);
            proof.vchPubKey = BcV(keyTill.GetPubKey());
            BOOST_REQUIRE(keyTill.Sign(HouseAttestChallenge(h.houseID, d.nAsOfHeight,
                                                            chainActive[d.nAsOfHeight]->GetBlockHash(), proof.outpoint),
                                       proof.vchSig));
            d.vReserveProofs = {proof};
            d.nPrevMintedUnits = h.nMintedUnits;
            d.nPrevLoanBookFace = h.nLoanBookFace;
            d.nPrevLoanWtMatHi = h.nLoanWtMatHi;
            d.nPrevLoanWtMatLo = h.nLoanWtMatLo;
            d.endorsement.vchFrom = bill.vchHolderPubKey;
            d.endorsement.vchTo = d.vchCustodyPubKey;
            d.endorsement.nAtHeight = (uint32_t)chainActive.Height();
            BOOST_REQUIRE(keyHolder.Sign(BillEndorseSigHash(bill.billID, d.endorsement.vchFrom, d.endorsement.vchTo,
                                                            d.endorsement.nAtHeight, 0),
                                         d.endorsement.vchSig));
            d.vchSellerSig.assign(71, 0x30);   // the binding leaves the signatures out
            d.vApproverIndex = {0};
            d.vApproverSig = {std::vector<unsigned char>(71, 0x30)};
            CMutableTransaction mtx;
            mtx.nVersion = TRANSACTION_BILL_VERSION;
            mtx.nBillOp = BILL_OP_DISCOUNT;
            mtx.vin.push_back(CTxIn(outTitle));
            mtx.vin.push_back(CTxIn(Fund()));
            mtx.vout.emplace_back(BILL_TITLE_VALUE, BillScriptForPubKey(d.vchCustodyPubKey));
            mtx.vout.emplace_back(NOTE_DUST_VALUE, BillScriptForPubKey(bill.vchHolderPubKey));
            mtx.vout.emplace_back(COIN - OP_FEE, BcP2PKH(0x5d));
            mtx.vchBillPayload = BcEnc(d);
            const uint256 sighash = BillDiscountSigHash(CTransaction(mtx), bill.billID, h.houseID);
            BOOST_REQUIRE(keyHolder.Sign(BillDiscountSellerSigHash(sighash, d.endorsement), d.vchSellerSig));
            BOOST_REQUIRE(BcKey(nID, 0).Sign(sighash, d.vApproverSig[0]));
            mtx.vchBillPayload = BcEnc(d);
            SignOwned(mtx);
            return MakeTransactionRef(std::move(mtx));
        };
        size_t nFit = 0;
        {
            LOCK(cs_main);
            fnHouse(nHouse0);
        }
        nFit = FitAlone(*fnDiscount(nHouse0, nBill++));
        {
            LOCK(cs_main);
            for (size_t k = 1; k < nFit; k++)
                fnHouse(nHouse0 + (uint32_t)k);
        }
        MineEmpty(1);   // the rates in effect
        std::vector<CTransactionRef> vtx;
        for (size_t k = 0; k < nFit; k++)
            vtx.push_back(fnDiscount(nHouse0 + (uint32_t)k, nBill++));
        // The house reads a DISCOUNT's check makes, each alone, a mean over the block's houses (twice: the second warm)
        for (int nPass = 0; nPass < 2; nPass++) {
            LOCK(cs_main);
            const int nHeight = chainActive.Height() + 1;
            const int64_t nFresh = (int64_t)Params().GetConsensus().GramAt(nHeight).nRateRefreshSecs;
            CUnitsView units(punitsdb.get());
            ReadViewScope scope(&units);
            int64_t tHouse = 0, tFresh = 0, tCap = 0, tTill = 0, tRange = 0, tMatch = 0;
            for (size_t k = 0; k < nFit; k++) {
                CHouse h;
                const int64_t t0 = GetTimeMicros();
                BOOST_REQUIRE(phousetree->GetHouse(nHouse0 + (uint32_t)k, h));
                const int64_t t1 = GetTimeMicros();
                BOOST_REQUIRE(HouseRateFreshForChecks(ReadView::SoFar, h.nHouseID, nHeight, nFresh));
                const int64_t t2 = GetTimeMicros();
                BOOST_REQUIRE(CapitalCapUnits(h, nHeight) >= 900);
                const int64_t t3 = GetTimeMicros();
                BOOST_REQUIRE(TillCapUnits(h, nHeight, COIN) >= 900);
                const int64_t t4 = GetTimeMicros();
                BOOST_REQUIRE(HouseIssueFitsMoneyRange(h, 900, nHeight));
                const int64_t t5 = GetTimeMicros();
                HouseMatchFundingOK(h, nHeight);
                const int64_t t6 = GetTimeMicros();
                tHouse += t1 - t0;
                tFresh += t2 - t1;
                tCap += t3 - t2;
                tTill += t4 - t3;
                tRange += t5 - t4;
                tMatch += t6 - t5;
            }
            const int64_t n = (int64_t)nFit;
            BOOST_TEST_MESSAGE("block cost: a DISCOUNT's house reads, each alone, a mean over " << nFit << " houses"
                               << (nPass ? " (warm)" : "") << ": the house record " << tHouse * 1000 / n
                               << " ns, its rate's age " << tFresh * 1000 / n << " ns, the capital cap " << tCap * 1000 / n
                               << " ns, the till cap " << tTill * 1000 / n << " ns, the money range " << tRange * 1000 / n
                               << " ns, match funding " << tMatch * 1000 / n << " ns");
        }
        fnMeasure(vtx, strprintf("%u DISCOUNTs, each into its own house, of bills with a 64-byte body and no "
                                 "endorsement", vtx.size()));
    }
    // Plain spends for comparison: one P2PKH coin in, one P2PKH out, as many as the weight takes
    {
        std::vector<CTransactionRef> vtx;
        size_t nFit = 0;
        for (size_t k = 0; k == 0 || k < nFit; k++) {
            CMutableTransaction mtx;
            mtx.vin.push_back(CTxIn(Fund()));
            mtx.vout.emplace_back(COIN - OP_FEE, BcP2PKH(0x5c));
            SignOwned(mtx);
            vtx.push_back(MakeTransactionRef(std::move(mtx)));
            if (k == 0)
                nFit = (MAX_BLOCK_WEIGHT - 20000) / (GetTransactionWeight(*vtx[0]) + 8);
        }
        fnMeasure(vtx, strprintf("%u plain spends, one P2PKH coin in and one out", vtx.size()));
    }
    // One payload signature check alone (the plain check, as in a connect), three passes of 6000 distinct hashes
    {
        const CKey key = BcKey(7, 104);
        const CPubKey pub = key.GetPubKey();
        std::vector<uint256> vHash;
        std::vector<std::vector<unsigned char>> vSig;
        for (int k = 0; k < 6000; k++) {
            vHash.push_back(SerializeHash((uint32_t)k));
            vSig.emplace_back();
            BOOST_REQUIRE(key.Sign(vHash.back(), vSig.back()));
        }
        std::vector<int64_t> vPass;
        for (int nPass = 0; nPass < 3; nPass++) {
            const int64_t t0 = GetTimeMicros();
            for (size_t k = 0; k < vHash.size(); k++)
                BOOST_REQUIRE(FbVerifyStrict(pub, vHash[k], vSig[k]));
            vPass.push_back(GetTimeMicros() - t0);
        }
        BOOST_TEST_MESSAGE("block cost: one payload signature check, " << vHash.size() << " in a pass: "
                           << vPass[0] * 1000 / (int64_t)vHash.size() << ", " << vPass[1] * 1000 / (int64_t)vHash.size()
                           << ", " << vPass[2] * 1000 / (int64_t)vHash.size() << " ns");
    }
}

// SWAP_PAYs from the family rules' switch, each at its own house of the largest partner record (SeedLargestHouse), as
// many as the walk units let in: each house named once (its partner record's read at its block-start size, 10 a KiB)
// and its shortfall add (a new ledger). One more is refused. SWAP_PAY changes no house record. The house cache cleared
// before each check; on disk with -- bc-sidedb-on-disk: the check first and warm, then the block connected.
BOOST_AUTO_TEST_CASE(block_cost_largest_partner_records_named, *boost::unit_test::disabled())
{
    struct Restore {
        const int nThreads = nScriptCheckThreads;
        const int nFamily = Params().GetConsensus().nFamilyRuleHeight;
        ~Restore()
        {
            nScriptCheckThreads = nThreads;
            UpdateFamilyRuleHeight(nFamily);
        }
    } restore;
    nScriptCheckThreads = 0;
    const size_t nSeed = 140;
    const uint64_t UNITS = 12000;
    std::vector<CTransactionRef> vPay;
    size_t nRecordBytes = 0;
    {
        LOCK(cs_main);
        for (size_t k = 0; k < nSeed; k++)
            SeedLargestHouse(9000 + (uint32_t)k);
        nRecordBytes = PartnersRecordBytes(9000);
        CUnitsView v(punitsdb.get());
        CChainClock clock;
        BOOST_REQUIRE(GetChainClock(v, clock));
        for (size_t k = 0; k < nSeed; k++) {
            const uint32_t nID = 9000 + (uint32_t)k;
            vPay.push_back(ShortSwapPay(v, clock, nID, ArithToUint256(arith_uint256(0x5c000000ULL + nID))));
            v.Put(SwapPendingKey(nID), UNITS);
        }
        WriteUnitsSeed(v);
        UpdateFamilyRuleHeight(chainActive.Height() + 1);
    }
    CompactSideDB();
    auto fnUnits = [&](const std::vector<CTransactionRef>& vtx) {
        LOCK(cs_main);
        const std::function<bool(uint32_t, CHouse&)> fnAtStart = [](uint32_t n, CHouse& h) {
            return phousetree->GetHouse(n, h);
        };
        CUnitsView v(punitsdb.get());
        BlockWalkMeter meter(chainActive.Height() + 1, fnAtStart,
                             [&](uint32_t n) { return ShortfallLedgerEntries(v, n); }, NoBills, true);
        for (const CTransactionRef& tx : vtx)
            meter.Add(*tx);
        return meter.Total();
    };
    const uint64_t nEach = fnUnits({vPay[0]});
    const size_t n = (size_t)(MAX_BLOCK_WALK_UNITS / nEach);
    BOOST_REQUIRE(n < nSeed);
    const std::vector<CTransactionRef> vIn(vPay.begin(), vPay.begin() + n), vOver(vPay.begin(), vPay.begin() + n + 1);
    BOOST_CHECK_EQUAL(fnUnits(vIn), n * nEach);
    {
        const CBlock blockOver = NextBlock(vOver);
        LOCK(cs_main);
        CValidationState state;
        BOOST_CHECK(!TestBlockValidity(state, Params(), blockOver, chainActive.Tip(), true, false));
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-blk-walk-units");
    }
    const CBlock block = NextBlock(vIn);
    const std::string strWhat = strprintf("%u SWAP_PAYs at %u houses of %u-byte partner records (%u walk units, %u "
                                          "each; weight %u)", n, n, nRecordBytes, n * nEach, nEach,
                                          GetBlockWeight(block));
    auto fnCheck = [&] {
        LOCK(cs_main);
        phousetree->ClearHouseCache();
        CValidationState state;
        const int64_t t0 = GetTimeMicros();
        const bool fValid = TestBlockValidity(state, Params(), block, chainActive.Tip(), true, false);
        const int64_t t = GetTimeMicros() - t0;
        BOOST_REQUIRE_MESSAGE(fValid, strWhat + ": " + FormatStateMessage(state));
        return t;
    };
    const int64_t tFirst = fnCheck();
    int64_t tCheck = std::numeric_limits<int64_t>::max();
    for (int i = 0; i < 3; i++)
        tCheck = std::min(tCheck, fnCheck());
    {
        LOCK(cs_main);
        phousetree->ClearHouseCache();
    }
    uint64_t nWritten = 0;
    int64_t nCommit = 0, nKindsLog = 0;
    const int64_t tConnect = ConnectMeasured(block, strWhat, nWritten, nCommit, nKindsLog);
    BOOST_TEST_MESSAGE("block cost: " << strWhat << ": check first " << tFirst / 1000 << " ms, then " << tCheck / 1000
                       << " ms; connected " << tConnect / 1000 << " ms, of which the side DB commit " << nCommit / 1000
                       << " ms; " << nWritten << " bytes written; one more refused");
}

// The walk units' budget blocks, one core, from the family switch, each as many ops as the walk units let in with
// checks filling the rest of the signature-check count (which holds the block's walk units, UNITS_WALK each): the TOPUP
// block (TOPUPs at houses of 64 partners and 4,096 tranches), the ledger block (short SWAP_PAYs at ledgers of 12,960
// entries), the 'B' rewrite block (CLAIMs of bills at 46 links with 4,096-byte bodies) and the CLOSE block (24 houses
// of as many dead list entries as the walk units take); then the checks alone. The checks: P2WSH spends of 66 CHECKSIGs an input whose signatures
// are DER-valid and don't verify (WitnessChecksTxs). Each block on a compacted side DB (on disk with --
// bc-sidedb-on-disk), connected cold (no check first, so no script result is cached) with its side DB commit, the
// bytes written and the side DB batch by kind; with -- bc-check-only, TestBlockValidity once instead (no script result
// cached; nothing connected). A walk unit's cost: the block's time less its checks at the checks-alone block's time a
// unit, over its walk units, in the unit carried to the run by SHA-256 samples, one before each timed block
// (test/block_cost_unit.h): BC_BAR_COLD_UNIT_NS for the connect, BC_BAR_UNIT_NS for TestBlockValidity. Checked:
// UNITS_WALK at least 1.15 times it, and each block at most its method's bar (BC_BAR_COLD_MS, BC_BAR_MS, carried) with
// 7.5% for parses. Before each timed block, on Linux: with -- bc-sync, sync(2) (its time logged); with -- bc-evict-ldb,
// the side DB's table files dropped from the page cache (EvictSideDBTables). Each connect also logs the disks' bytes
// written by every process meanwhile and their busy time (BcDiskStats).
BOOST_AUTO_TEST_CASE(block_cost_walk_and_check_budgets_together, *boost::unit_test::disabled())
{
    struct Restore {
        const int nThreads = nScriptCheckThreads;
        const int nFamily = Params().GetConsensus().nFamilyRuleHeight;
        const bool fStandard = fRequireStandard;
        const Consensus::BIP9Deployment segwit = Params().GetConsensus().vDeployments[Consensus::DEPLOYMENT_SEGWIT];
        ~Restore()
        {
            nScriptCheckThreads = nThreads;
            UpdateFamilyRuleHeight(nFamily);
            fRequireStandard = fStandard;
            UpdateVersionBitsParameters(Consensus::DEPLOYMENT_SEGWIT, segwit.nStartTime, segwit.nTimeout);
        }
    } restore;
    nScriptCheckThreads = 0;
    fRequireStandard = false;
    UpdateVersionBitsParameters(Consensus::DEPLOYMENT_SEGWIT, Consensus::BIP9Deployment::ALWAYS_ACTIVE,
                                Consensus::BIP9Deployment::NO_TIMEOUT);   // the spends are P2WSH
    const bool fCheckOnly = RunArgAsked("bc-check-only");
    const uint32_t nNoCure = 2;
    MineEmpty(std::max(2, (int)(nNoCure + Params().GetConsensus().nInsolventClaimWindow) - chainActive.Height() + 2));
    const uint64_t UNITS = 12000;
    const size_t EB = 12960;
    size_t nList = 0;
    std::vector<CTransactionRef> vTopup, vPay, vClose;
    size_t nRecordBytes = 0;
    {
        LOCK(cs_main);
        const int nNext = chainActive.Height() + 1;
        size_t nFull = 1;
        for (size_t k = 0; k < nFull; k++) {
            const uint32_t nID = 4700 + (uint32_t)k;
            COutPoint outPledge;
            std::vector<COutPoint> vChange;
            const CHouse h = SeedHouse(nID, 0, false, 0, 0, MAX_HOUSE_PARTNERS - 1, outPledge, vChange, [](CHouse& hEdit) {
                std::vector<CEscrowTranche>& vTranche = hEdit.vEscrowTranche.Edit();
                for (uint32_t p = 1; p < MAX_HOUSE_PARTNERS; p++)
                    for (uint32_t t = 0; t < MAX_HOUSE_PLEDGE_OUTPOINTS; t++)
                        vTranche.emplace_back(p, HOUSE_MIN_PLEDGE, 1u + (t % 50));
            });
            if (k == 0) {
                nRecordBytes = PartnersRecordBytes(nID);
                nFull = MAX_BLOCK_WALK_UNITS / (HousePartnersReadUnits(&h) + HousePartnersWriteUnits(&h));
            }
            HouseTopup t;
            t.nHouseID = nID;
            t.nPartnerIndex = 0;
            size_t nNewest = 0;
            if (HouseTopupMergeRequired(h, 0, nNext, nNewest)) {
                t.amountMergePrior = h.vEscrowTranche[nNewest].amount;
                t.nMergePriorStart = h.vEscrowTranche[nNewest].nStartHeight;
            }
            CMutableTransaction mtx;
            mtx.nVersion = TRANSACTION_HOUSE_VERSION;
            mtx.nHouseOp = HOUSE_OP_TOPUP;
            mtx.vin.push_back(CTxIn(Fund(HOUSE_MIN_PLEDGE + COIN)));
            mtx.vout.emplace_back(HOUSE_MIN_PLEDGE, HouseEscrowScript(h.houseID));
            mtx.vout.emplace_back(COIN - OP_FEE, CScript() << OP_TRUE);
            mtx.vchHousePayload = BcEnc(t);
            BOOST_REQUIRE(BcKey(nID, 0).Sign(HouseTopupSigHash(CTransaction(mtx), h.houseID), t.vchSig));
            mtx.vchHousePayload = BcEnc(t);
            SignOwned(mtx);
            vTopup.push_back(MakeTransactionRef(mtx));
        }
        CUnitsView v(punitsdb.get());
        CChainClock clock;
        BOOST_REQUIRE(GetChainClock(v, clock));
        const int64_t nClockTip = ClockAtHeight(chainActive.Height()).Value();
        CShortfallLedger led;
        for (size_t i = 0; i < EB; i++)
            led.vEntry.emplace_back(nClockTip - (int64_t)EB + 1 + (int64_t)i, 2000);
        const size_t nPays =
            MAX_BLOCK_WALK_UNITS / (BcRead(EB) + BcWrite(EB) + BcStore(EB) + HOUSE_PARTNERS_READ_UNITS);
        for (size_t k = 0; k < nPays; k++) {
            const uint32_t nID = 4900 + (uint32_t)k;
            COutPoint outPledge;
            std::vector<COutPoint> vChange;
            SeedHouse(nID, 0, false, 0, 0, 0, outPledge, vChange);
            v.Put(ShortfallLedgerKey(nID), led);
            vPay.push_back(ShortSwapPay(v, clock, nID, ArithToUint256(arith_uint256(0x5c100000ULL + (uint64_t)nID))));
            v.Put(SwapPendingKey(nID), UNITS);
        }
        WriteUnitsSeed(v);
        UpdateFamilyRuleHeight(chainActive.Height() + 1);
        // The CLOSEs: 24 houses, each insolvent past its claim window, of as many dead entries as the walk units take
        nList = (MAX_BLOCK_WALK_UNITS / 24 - BcCloseBaseUnits(*this, 1799, nNoCure)) / BC_CLOSE_ENTRY_UNITS;
        size_t nCloses = 1;
        for (size_t k = 0; k < nCloses; k++) {
            COutPoint outPledge;
            std::vector<COutPoint> vChange;
            const CHouse h = SeedHouse(1700 + (uint32_t)k, nNoCure, true, 2, nList, 0, outPledge, vChange);
            vClose.push_back(MakeTransactionRef(Close(h, outPledge, vChange)));
            if (k == 0) {
                uint64_t nChecks = 0, nEach = 0;
                BcBlockCount(vClose, nChecks, nEach);
                BOOST_REQUIRE(nEach > 0);
                nCloses = MAX_BLOCK_WALK_UNITS / nEach;
            }
        }
    }
    // The CLAIMs: bills at the chain's cap, past their grace, as many as the walk units take
    std::vector<CTransactionRef> vClaim;
    size_t nBillBytes = 0;
    {
        uint32_t nBill = 61000;
        size_t nClaims = 1;
        for (size_t k = 0; k < nClaims; k++) {
            CKey keyHolder;
            COutPoint outTitle;
            const CBill bill = SeedBill(nBill++, BILL_ENDORSE_MAX_LINKS, MAX_BILL_BODY_BYTES, keyHolder, outTitle, true);
            vClaim.push_back(ClaimBill(bill, keyHolder));
            if (k == 0) {
                CDataStream ss(SER_DISK, CLIENT_VERSION);
                ss << bill;
                nBillBytes = ss.size();
                uint64_t nChecks = 0, nEach = 0;
                {
                    LOCK(cs_main);
                    BcBlockCount(vClaim, nChecks, nEach);
                }
                BOOST_REQUIRE(nEach > 0);
                nClaims = std::min<size_t>(MAX_BLOCK_WALK_UNITS / nEach,
                                           (MAX_BLOCK_WEIGHT / 2) / (GetTransactionWeight(*vClaim[0]) + 8));
            }
        }
    }
    // Each kind's ops as the meter counts them: the last ones left out past the walk budget
    for (std::vector<CTransactionRef>* pv : {&vTopup, &vPay, &vClaim, &vClose}) {
        LOCK(cs_main);
        uint64_t nChecks = 0, nWalk = 0;
        BcBlockCount(*pv, nChecks, nWalk);
        while (nWalk > MAX_BLOCK_WALK_UNITS) {
            pv->pop_back();
            BcBlockCount(*pv, nChecks, nWalk);
        }
        BOOST_REQUIRE(!pv->empty());
    }
    // The ops' own count (their checks, and UNITS_WALK for each walk unit), and the spends making the rest: as many
    // checks as fit the room at a 66-check input's units a check
    auto fnWithChecks = [&](const std::vector<CTransactionRef>& vOps, uint64_t& nChecks, uint64_t& nWalk) {
        LOCK(cs_main);
        uint64_t nOpChecks = 0;
        BcBlockCount(vOps, nOpChecks, nWalk);
        BOOST_REQUIRE(nWalk <= MAX_BLOCK_WALK_UNITS);
        const uint64_t nOpCount = BcCount(nOpChecks, nWalk);
        BOOST_REQUIRE(nOpCount <= MAX_BLOCK_CHECK_UNITS);
        uint64_t nPerCheck = 0, nWalkProbe = 0;
        BcBlockCount(WitnessChecksTxs(66), nPerCheck, nWalkProbe);
        nPerCheck = (nPerCheck + 65) / 66;
        const uint64_t nRoomChecks = (MAX_BLOCK_CHECK_UNITS - nOpCount) / nPerCheck;
        std::vector<CTransactionRef> vtx = vOps;
        for (const CTransactionRef& tx : WitnessChecksTxs(nRoomChecks))
            vtx.push_back(tx);
        uint64_t nWalkAll = 0;
        BcBlockCount(vtx, nChecks, nWalkAll);
        BOOST_REQUIRE_EQUAL(nWalkAll, nWalk);
        BOOST_REQUIRE(BcCount(nChecks, nWalk) <= MAX_BLOCK_CHECK_UNITS);
        BOOST_TEST_MESSAGE("block cost (w): the block's count " << FormatCheckUnits(BcCount(nChecks, nWalk)) << " of "
                           << FormatCheckUnits(MAX_BLOCK_CHECK_UNITS) << ": " << nWalk << " walk units ("
                           << FormatCheckUnits(UNITS_WALK * nWalk) << "), the ops' checks "
                           << FormatCheckUnits(nOpChecks) << ", " << nRoomChecks << " checks of spends");
        return vtx;
    };
    std::string strImpl;
    BOOST_REQUIRE_MESSAGE(BcShaImplementationOk(strImpl), "CSHA256 runs " + strImpl);
    BcLiveUnit unit;
    struct Timed {
        std::string strWhat;
        uint64_t nChecks;
        uint64_t nWalk;
        int64_t t;
        int64_t tCommit;
    };
    std::vector<Timed> vTimed;
    auto fnTime = [&](const std::vector<CTransactionRef>& vOps, const std::string& strWhatIn) {
        Timed r{"", 0, 0, 0, 0};
        const std::vector<CTransactionRef> vtx = fnWithChecks(vOps, r.nChecks, r.nWalk);
        const CBlock block = NextBlock(vtx);
        BOOST_REQUIRE((size_t)GetBlockWeight(block) <= MAX_BLOCK_WEIGHT);
        r.strWhat = strprintf("%s, weight %u", strWhatIn, GetBlockWeight(block));
        CompactSideDB();
        unit.Sample();
        std::string strEvicted;
        {
            LOCK(cs_main);
            if (RunArgAsked("bc-sync")) {   // the dirty pages the seeding left written back first (sync(2))
#if defined(__linux__)
                const int64_t t0 = GetTimeMicros();
                sync();
                BOOST_TEST_MESSAGE("block cost (w): " << r.strWhat << ": synced in " << (GetTimeMicros() - t0) / 1000
                                   << " ms");
#endif
            }
            strEvicted = EvictSideDBTables();
        }
        if (!strEvicted.empty())
            BOOST_TEST_MESSAGE("block cost (w): " << r.strWhat << ": evicted, " << strEvicted);
        uint64_t nSectors0, nBusy0, nSectors1, nBusy1;
        BcDiskStats(nSectors0, nBusy0);
        if (fCheckOnly) {
            r.t = CheckOnce(block, r.strWhat);
            BOOST_TEST_MESSAGE("block cost (w): " << r.strWhat << ": TestBlockValidity once " << r.t / 1000 << " ms");
        } else {
            uint64_t nWritten = 0, nBatch = 0;
            int64_t nKindsLog = 0;
            r.t = ConnectMeasured(block, r.strWhat, nWritten, r.tCommit, nKindsLog);
            const std::string strKinds = BlockWritesByKind(block, nBatch);
            BOOST_TEST_MESSAGE("block cost (w): " << r.strWhat << ": connected cold " << r.t / 1000 << " ms, of which "
                               "the side DB commit " << r.tCommit / 1000 << " ms; " << nWritten << " bytes written, the "
                               "side DB batch " << nBatch << " bytes: " << strKinds);
            BcDiskStats(nSectors1, nBusy1);
            const uint64_t nAll = 512 * (nSectors1 - nSectors0);
            BOOST_TEST_MESSAGE("block cost (w): " << r.strWhat << ": the disks meanwhile: " << nAll << " bytes written by "
                               "every process (" << (nAll > nWritten ? nAll - nWritten : 0) << " beyond this one's), busy "
                               << nBusy1 - nBusy0 << " ms");
        }
        vTimed.push_back(r);
    };
    fnTime(vTopup, strprintf("%u TOPUPs at houses of %u-byte partner records", vTopup.size(), nRecordBytes));
    fnTime(vPay, strprintf("%u SWAP_PAYs at ledgers of %u entries", vPay.size(), EB));
    fnTime(vClaim, strprintf("%u CLAIMs of bills at %u links (%u-byte records)", vClaim.size(), BILL_ENDORSE_MAX_LINKS,
                             nBillBytes));
    fnTime(vClose, strprintf("%u CLOSEs of houses of %u dead list entries", vClose.size(), nList));
    fnTime({}, "the checks alone");

    const Timed& alone = vTimed.back();
    const double dAloneNs = alone.t * 1000.0 / alone.nChecks;
    const double dUnitNs = fCheckOnly ? unit.BarUnitNs() : unit.BarColdUnitNs();
    const double dBar = fCheckOnly ? unit.BarMs() : unit.BarColdMs();
    BOOST_TEST_MESSAGE("block cost (w): " + unit.Describe());
    BOOST_TEST_MESSAGE(strprintf("block cost (w): %s; the checks alone %.1f ms, %.1f ns a unit (%.2fx the carried unit, "
                                 "%.1f ns); the carried bar %.1f ms, with 7.5%% for parses %.1f ms",
                                 fCheckOnly ? "TestBlockValidity once" : "connected cold, side DB commit included",
                                 alone.t / 1000.0, dAloneNs, dAloneNs / dUnitNs, dUnitNs, dBar, dBar * 1.075));
    double dMost = 0;
    for (size_t i = 0; i + 1 < vTimed.size(); i++) {
        const Timed& r = vTimed[i];
        const double dMs = r.t / 1000.0;
        const double dWalkNs = (r.t * 1000.0 - r.nChecks * dAloneNs) / r.nWalk;
        const double dUnits = dWalkNs / dUnitNs;
        dMost = std::max(dMost, dUnits);
        BOOST_TEST_MESSAGE(strprintf("block cost (w): %s: %.1f ms (side DB commit %.1f ms), %.2fx the checks alone, "
                                     "%.2fx the bar with parses; %u walk units, %u checks' units; a walk unit %.0f ns, "
                                     "%.2f units, 1.15x that %.2f", r.strWhat, dMs, r.tCommit / 1000.0,
                                     (double)r.t / alone.t, dMs / (dBar * 1.075), r.nWalk, r.nChecks, dWalkNs, dUnits,
                                     1.15 * dUnits));
        BOOST_CHECK_MESSAGE(UNITS_WALK >= 1.15 * dUnits, strprintf("%s: a walk unit %.2f units", r.strWhat, dUnits));
        BOOST_CHECK_MESSAGE(dMs <= dBar * 1.075, strprintf("%s: %.2fx the bar with parses", r.strWhat,
                                                           dMs / (dBar * 1.075)));
    }
    BOOST_TEST_MESSAGE(strprintf("block cost (w): UNITS_WALK %u; the dearest walk unit %.2f units, 1.15x that %.2f",
                                 UNITS_WALK, dMost, 1.15 * dMost));
}

// A house member record ('Y': the house id and a key id, 8 bytes, a point read by GetHouseMember) read with a value of
// each size keyed just after it; compacted, on disk.
BOOST_AUTO_TEST_CASE(block_cost_member_record_neighbour, *boost::unit_test::disabled())
{
    LOCK(cs_main);
    const uint32_t nHouse = 0x00000021;
    const uint160 keyid = BcKey(nHouse, 0).GetPubKey().GetID();
    BOOST_REQUIRE(SideDBTestAccess::Write(*phousetree, std::make_pair('Y', std::make_pair(nHouse, keyid)),
                                          CHouseMember(1, 0)));
    CDataStream ss(SER_DISK, CLIENT_VERSION);
    ss << std::make_pair('Y', std::make_pair(nHouse, keyid));
    const std::string strMember = std::string(1, (char)SIDEDB_NS_HOUSE) + std::string(ss.begin(), ss.end());
    const std::string strAfter = strMember + std::string(1, '\0');   // sorts just after it
    for (const size_t nBytes : {(size_t)0, (size_t)4096, (size_t)8484, (size_t)207376, (size_t)318278}) {
        PutRootValue(strAfter, nBytes);
        const std::string strKeys = RawKeysBetween(strMember, strAfter);
        auto fnRead = [&] {
            CHouseMember rec;
            BOOST_REQUIRE(phousetree->GetHouseMember(nHouse, keyid, rec));
        };
        const int64_t t0 = GetTimeMicros();
        fnRead();
        const int64_t tFirst = GetTimeMicros() - t0;
        const int64_t tRead = MinMicros(fnRead, 9);
        BOOST_TEST_MESSAGE("block cost: a house member record read with " << nBytes << " bytes keyed after it ("
                           << strKeys << "): first " << tFirst << " us, then " << tRead << " us");
    }
    PutRootValue(strAfter, 0);
    BOOST_TEST_MESSAGE("block cost: the keys after the last member record in this chain: "
                       << RawKeysBetween(strMember, std::string(1, (char)SIDEDB_NS_UNITS) + "C"));
}


// Each record kind stored whole with a largest value over SIDEDB_CHUNK_BYTES (an exemption in the record kinds' table,
// sidedb_records.cpp): a small record of the kind read with nothing, then with a value of the kind's largest, keyed just
// after it; compacted. The three values are written in one batch: a 5,000-byte value keyed just before the small record
// ends the LevelDB block before it, so the small record leads its block and the large value joins that block (the
// layout that reads the most with it; written apart, compaction can leave the large value in a table file of its own).
BOOST_AUTO_TEST_CASE(block_cost_exempt_kinds_neighbour_reads, *boost::unit_test::disabled())
{
    LOCK(cs_main);
    auto fnPut = [&](const std::vector<std::pair<std::string, size_t>>& vValue) {
        CDBBatch batch(*psidedbroot);
        for (const auto& kv : vValue) {
            if (kv.second)
                batch.WriteSerialized(kv.first, std::string(kv.second, '\x22'));
            else
                batch.EraseSerialized(kv.first);
        }
        BOOST_REQUIRE(CommitSideDBOutsideBlock(*psidedbroot, batch, "test: root values", true));
        CompactSideDB();
    };
    for (const SideDBRecordKind& k : SideDBRecordKinds()) {
        if (!k.pszExempt)
            continue;
        std::string strSmall;
        if (k.chNamespace)
            strSmall.push_back(k.chNamespace);
        strSmall.push_back((char)k.chPrefix);
        const std::string strBefore = strSmall + std::string(3, '\x7f') + std::string(1, '\x7e');   // sorts just before
        strSmall += std::string(4, '\x7f');
        const std::string strLarge = strSmall + std::string(1, '\0');   // sorts just after it
        for (const size_t nBytes : {(size_t)0, k.nMaxBytes}) {
            fnPut({{strBefore, 5000}, {strSmall, 8}, {strLarge, nBytes}});
            auto fnRead = [&] {
                std::string str;
                BOOST_REQUIRE(psidedbroot->ReadSerialized(strSmall, str));
            };
            const int64_t t0 = GetTimeMicros();
            fnRead();
            const int64_t tFirst = GetTimeMicros() - t0;
            const int64_t tRead = MinMicros(fnRead, 9);
            BOOST_TEST_MESSAGE("block cost: " << k.pszName << ": a small record's read with " << nBytes
                               << " bytes keyed after it: first " << tFirst << " us, then " << tRead << " us ("
                               << SideDBFiles() << ")");
            fnPut({{strBefore, 0}, {strSmall, 0}, {strLarge, 0}});
        }
    }
}

// Writes of one house's partner record in one block: two TOPUPs at one house (refused: one house-slot op a house a
// block); a TOPUP alone, connected; and a TOPUP with 63 pledge MERGEs (no slot) at a twin house, connected. Each house
// has 64 partners, 4,096 tranches, and partners 1 to 63 hold two live pledge coins and 62 spent outpoints each. The
// bytes written by each connect and the partner record's size before and after.
BOOST_AUTO_TEST_CASE(block_cost_partner_record_writes_at_one_house, *boost::unit_test::disabled())
{
    MineEmpty(51 + (int)HOUSE_RAMP_FULL_PERIODS);   // every tranche below (from heights 1 to 50) fully ramped
    auto fnRecordBytes = [&](uint32_t nID) {
        LOCK(cs_main);
        return PartnersRecordBytes(nID);
    };
    struct HeightScope {
        const int n = Params().GetConsensus().nFamilyRuleHeight;
        ~HeightScope() { UpdateFamilyRuleHeight(n); }
    } restore;
    const uint32_t nAlone = 2700, nWith = 2701;
    std::vector<CTransactionRef> vMerge;
    CTransactionRef txAlone, txWith, txSecond;
    {
        LOCK(cs_main);
        for (const uint32_t nID : {nAlone, nWith}) {
            COutPoint outPledge;
            std::vector<COutPoint> vChange;
            CHouse h = SeedHouse(nID, 0, false, 0, 0, MAX_HOUSE_PARTNERS - 1, outPledge, vChange);
            std::vector<CEscrowTranche>& vTranche = h.vEscrowTranche.Edit();
            while (vTranche.size() < (size_t)MAX_HOUSE_PARTNERS * MAX_HOUSE_PLEDGE_OUTPOINTS)
                vTranche.emplace_back((uint32_t)(vTranche.size() % MAX_HOUSE_PARTNERS), HOUSE_MIN_PLEDGE,
                                      1u + (uint32_t)(vTranche.size() % 50));
            std::vector<std::pair<COutPoint, COutPoint>> vLive(h.vPartner.size());
            for (uint32_t p = 1; p < h.vPartner.size(); p++) {
                HousePartner& partner = h.vPartner.Edit(p);
                partner.vOutPledge.resize(MAX_HOUSE_PLEDGE_OUTPOINTS - 2);
                vLive[p] = std::make_pair(Escrow(nID, h.houseID, HOUSE_MIN_PLEDGE),
                                          Escrow(nID, h.houseID, HOUSE_MIN_PLEDGE));
                partner.vOutPledge.push_back(vLive[p].first);
                partner.vOutPledge.push_back(vLive[p].second);
                std::sort(partner.vOutPledge.begin(), partner.vOutPledge.end());
                partner.amountPledge = (CAmount)MAX_HOUSE_PLEDGE_OUTPOINTS * HOUSE_MIN_PLEDGE;
            }
            BOOST_REQUIRE(SideDBTestAccess::WriteHouse(*phousetree, h));
            BOOST_REQUIRE(phousetree->GetHouse(nID, h));
            if (nID == nAlone) {
                txAlone = Topup(h, 9500);
                continue;
            }
            txWith = Topup(h, 9501);
            txSecond = Topup(h, 9502, true);
            for (uint32_t p = 1; p < h.vPartner.size(); p++)
                vMerge.push_back(BcMerge(h, HOUSE_ESCROW_LIST_PLEDGE, {{vLive[p].first, HOUSE_MIN_PLEDGE},
                                                                    {vLive[p].second, HOUSE_MIN_PLEDGE}}));
        }
        UpdateFamilyRuleHeight(chainActive.Height() + 1);
    }
    CompactSideDB();
    {
        const CBlock block = NextBlock({txWith, txSecond});
        LOCK(cs_main);
        CValidationState state;
        BOOST_CHECK(!TestBlockValidity(state, Params(), block, chainActive.Tip(), true, false));
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-house-multiple-ops");
        BOOST_TEST_MESSAGE("block cost: two TOPUPs at one house in one block: " << FormatStateMessage(state));
    }
    const size_t nAloneBefore = fnRecordBytes(nAlone), nWithBefore = fnRecordBytes(nWith);
    uint64_t nAloneWritten = 0, nWithWritten = 0;
    const CBlock blockAlone = NextBlock({txAlone});
    const int64_t tAlone = ConnectMeasured(blockAlone, "the TOPUP alone", nAloneWritten);
    std::vector<CTransactionRef> vWith{txWith};
    vWith.insert(vWith.end(), vMerge.begin(), vMerge.end());
    const CBlock blockWith = NextBlock(vWith);
    const int64_t tWith = ConnectMeasured(blockWith, "the TOPUP with 63 pledge MERGEs", nWithWritten);
    std::string strRecord, strWhy;
    {
        LOCK(cs_main);
        BOOST_REQUIRE(ReadSideDBUndoRecordBytes(*psidedbroot, blockWith.GetHash(), strRecord, strWhy) ==
                      ReadResult::Found);
    }
    const size_t nAloneAfter = fnRecordBytes(nAlone), nWithAfter = fnRecordBytes(nWith);
    BOOST_TEST_MESSAGE("block cost: a TOPUP alone at a house whose partner record is " << nAloneBefore << " bytes ("
                       << nAloneAfter << " after): connected in " << tAlone / 1000 << " ms, " << nAloneWritten
                       << " bytes written");
    BOOST_TEST_MESSAGE("block cost: a TOPUP and " << vMerge.size() << " pledge MERGEs at one house whose partner record "
                       << "is " << nWithBefore << " bytes (" << nWithAfter << " after): connected in "
                       << tWith / 1000 << " ms, " << nWithWritten << " bytes written; its undo record "
                       << strRecord.size() << " bytes");
}

// The legacy signature hash at full weight: one transaction of 50 inputs, each spending a bare script of 50 CHECKSIGs,
// each after an OP_CODESEPARATOR (each check hashes the transaction with its own script code, so the input's midstate
// store doesn't serve it): 2,500 checks, the per-transaction legacy count's limit. Data outputs pad it to the block's
// weight. Each signature is DER-valid and doesn't verify, so its check returns false and the script goes on. Before the
// family rules' switch the block is valid: one core, the first check (the script cache is empty). From the switch the
// signature-check count in units (GetTxCheckUnits, each check its digest's bytes) refuses the transaction before any
// script runs (bad-txns-sigchecks).
BOOST_AUTO_TEST_CASE(block_cost_legacy_checks_full_weight, *boost::unit_test::disabled())
{
    struct Restore {
        const int nThreads = nScriptCheckThreads;
        const int nFamily = Params().GetConsensus().nFamilyRuleHeight;
        ~Restore()
        {
            nScriptCheckThreads = nThreads;
            UpdateFamilyRuleHeight(nFamily);
        }
    } restore;
    nScriptCheckThreads = 0;
    CTransactionRef tx;
    {
        LOCK(cs_main);
        UpdateFamilyRuleHeight(Consensus::FAMILY_RULE_HEIGHT_NEVER);   // before the switch
        tx = LegacyChecksTx(MAX_BLOCK_WEIGHT - 8000);                   // room for the coinbase
    }
    const CBlock block = NextBlock({tx});
    BOOST_REQUIRE(GetBlockWeight(block) <= MAX_BLOCK_WEIGHT);
    const size_t nBytes = ::GetSerializeSize(*tx, SER_NETWORK, PROTOCOL_VERSION | SERIALIZE_TRANSACTION_NO_WITNESS);
    const int64_t tFirst = CheckOnce(block, "the legacy block before the switch");
    {
        LOCK(cs_main);
        UpdateFamilyRuleHeight(chainActive.Height() + 1);   // the per-block budgets and the count on
        CValidationState state;
        BOOST_CHECK(!TestBlockValidity(state, Params(), block, chainActive.Tip(), true, false));
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-txns-sigchecks");
    }
    BOOST_TEST_MESSAGE("block cost: one transaction of " << tx->vin.size() << " inputs x 50 legacy checks, " << nBytes
                       << " bytes (about that hashed a check), block weight " << GetBlockWeight(block)
                       << ": first check " << tFirst / 1000 << " ms, " << 2500.0 * nBytes / 1e9 << " GB hashed at most");
}

// The walk budget's CLOSEs (block (c)) with the rest of the weight in the legacy checks' transaction
// (LegacyChecksTx): the two budgets' shapes in one block, one core, the first check.
BOOST_AUTO_TEST_CASE(block_cost_closes_and_legacy_checks, *boost::unit_test::disabled())
{
    struct Restore {
        const int nThreads = nScriptCheckThreads;
        ~Restore() { nScriptCheckThreads = nThreads; }
    } restore;
    nScriptCheckThreads = 0;
    const uint32_t nNoCure = 2;
    MineEmpty((int)(nNoCure + Params().GetConsensus().nInsolventClaimWindow) - chainActive.Height() + 2);
    const size_t nList = 16384;
    std::vector<CTransactionRef> vClose;
    size_t nEntries = 0;
    {
        LOCK(cs_main);
        for (uint32_t k = 0; nEntries + nList <= 400000; k++) {
            COutPoint outPledge;
            std::vector<COutPoint> vChange;
            const CHouse h = SeedHouse(1500 + k, nNoCure, true, 2, nList, 0, outPledge, vChange);
            vClose.push_back(MakeTransactionRef(Close(h, outPledge, vChange)));
            nEntries += nList;
        }
    }
    const CBlock blockCloses = NextBlock(vClose);
    std::vector<CTransactionRef> vMix(vClose);
    {
        LOCK(cs_main);
        vMix.push_back(LegacyChecksTx(MAX_BLOCK_WEIGHT - (size_t)GetBlockWeight(blockCloses) - 8000));
    }
    const CBlock blockMix = NextBlock(vMix);
    BOOST_REQUIRE((size_t)GetBlockWeight(blockMix) <= MAX_BLOCK_WEIGHT);
    const size_t nBytes = ::GetSerializeSize(*vMix.back(), SER_NETWORK, PROTOCOL_VERSION | SERIALIZE_TRANSACTION_NO_WITNESS);
    const int64_t tMixFirst = CheckOnce(blockMix, "the CLOSEs and the legacy checks");
    const int64_t tCloses = CheckTimed(blockCloses, 3, "the CLOSEs");
    BOOST_TEST_MESSAGE("block cost: " << vClose.size() << " CLOSEs walking " << nEntries << " dead entries (weight "
                       << GetBlockWeight(blockCloses) << ") and the legacy checks' transaction of " << nBytes
                       << " bytes, block weight " << GetBlockWeight(blockMix) << ": first check " << tMixFirst / 1000
                       << " ms; the CLOSEs alone warm " << tCloses / 1000 << " ms");
}

namespace {

const unsigned int BC_WITNESS_FLAGS = SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS;

/** For a case's P2WSH coins: segwit on, fRequireStandard off (as on this chain's mainnet); both put back after, with
 *  the family switch's height. */
struct BcWitnessScope {
    const int nHeight = Params().GetConsensus().nFamilyRuleHeight;
    const int64_t nStart = Params().GetConsensus().vDeployments[Consensus::DEPLOYMENT_SEGWIT].nStartTime;
    const int64_t nTimeout = Params().GetConsensus().vDeployments[Consensus::DEPLOYMENT_SEGWIT].nTimeout;
    const bool fStandard = fRequireStandard;
    BcWitnessScope()
    {
        UpdateVersionBitsParameters(Consensus::DEPLOYMENT_SEGWIT, Consensus::BIP9Deployment::ALWAYS_ACTIVE,
                                    Consensus::BIP9Deployment::NO_TIMEOUT);
        fRequireStandard = false;
    }
    ~BcWitnessScope()
    {
        UpdateFamilyRuleHeight(nHeight);
        UpdateVersionBitsParameters(Consensus::DEPLOYMENT_SEGWIT, nStart, nTimeout);
        fRequireStandard = fStandard;
    }
};

/** `<push> OP_DROP ...` (the largest pushes that fit, up to 520 bytes, each dropped; an OP_NOP where none fits), then
 *  tail: exactly nSize bytes. */
CScript BcPaddedScript(size_t nSize, const CScript& tail)
{
    BOOST_REQUIRE(nSize >= tail.size());
    const auto fnPush = [](size_t d) { return (CScript() << std::vector<unsigned char>(d, 0x5a)).size(); };
    CScript s;
    while (s.size() + tail.size() < nSize) {
        const size_t nRoom = nSize - tail.size() - s.size();
        size_t d = std::min<size_t>(MAX_SCRIPT_ELEMENT_SIZE, nRoom);
        while (d > 0 && fnPush(d) + 1 > nRoom)
            d--;
        if (fnPush(d) + 1 <= nRoom)
            s << std::vector<unsigned char>(d, 0x5a) << OP_DROP;
        else
            s << OP_NOP;
    }
    s += tail;
    BOOST_REQUIRE_EQUAL(s.size(), nSize);
    return s;
}

/** A witness script with nChecks signature operations as the count counts them (OP_CHECKMULTISIGs with no key count
 *  before them, 20 each, then OP_CHECKSIGs) in a branch that never runs: it makes no check when run. */
CScript BcDeadChecksScript(unsigned int nChecks)
{
    CScript s;
    s << OP_0 << OP_IF;
    for (unsigned int k = 0; k < nChecks / 20; k++)
        s << OP_CHECKMULTISIG;
    for (unsigned int k = 0; k < nChecks % 20; k++)
        s << OP_CHECKSIG;
    s << OP_ENDIF << OP_1;
    return s;
}

/** A P2WSH coin of ws worth nValue, in the UTXO set. cs_main held. */
COutPoint BcWitnessCoin(BcSetup& s, const CScript& ws, CAmount nValue = COIN)
{
    const COutPoint o = s.NewOut();
    pcoinsTip->AddCoin(o, Coin(CTxOut(nValue, GetScriptForWitness(ws)), 1, false, false, false, uint256()), false);
    return o;
}

/** A tx counting nChecks checks exactly (BcDeadChecksScript inputs of up to 3,000, each script within the free bytes),
 *  none of them run, paying nFee, to OP_TRUE. cs_main held. */
CTransactionRef BcDeadChecksTx(BcSetup& s, unsigned int nChecks, CAmount nFee)
{
    CMutableTransaction tx;
    while (nChecks > 0) {
        const unsigned int n = std::min(nChecks, 3000u);
        const CScript ws = BcDeadChecksScript(n);
        tx.vin.emplace_back(BcWitnessCoin(s, ws));
        tx.vin.back().scriptWitness.stack.emplace_back(ws.begin(), ws.end());
        nChecks -= n;
    }
    tx.vout.emplace_back((CAmount)tx.vin.size() * COIN - nFee, CScript() << OP_TRUE);
    return MakeTransactionRef(std::move(tx));
}

/** A tx of one P2WSH input whose witness script, nSize bytes (520 to 3,600), holds two checks in a branch that never
 *  runs after its padding (BcPaddedScript): it counts 2,000 units and one for each 9 of the 4 x (nSize - 520) bytes its
 *  two signature digests can hash, rounded up. cs_main held. */
CTransactionRef BcTunerTx(BcSetup& s, size_t nSize, CAmount nFee)
{
    const CScript ws = BcPaddedScript(nSize, BcDeadChecksScript(2));
    CMutableTransaction tx;
    tx.vin.emplace_back(BcWitnessCoin(s, ws));
    tx.vin.back().scriptWitness.stack.emplace_back(ws.begin(), ws.end());
    tx.vout.emplace_back(COIN - nFee, CScript() << OP_TRUE);
    return MakeTransactionRef(std::move(tx));
}

/** The tuner tx (BcTunerTx) that counts exactly nUnits (2,000 to 3,369). cs_main held. */
CTransactionRef BcTunerFor(BcSetup& s, uint64_t nUnits, CAmount nFee)
{
    const auto fnUnits = [&](size_t nSize, CTransactionRef& tx) {
        tx = BcTunerTx(s, nSize, nFee);
        return GetTxCheckUnits(*tx, *pcoinsTip, BC_WITNESS_FLAGS);
    };
    size_t lo = MAX_SCRIPT_ELEMENT_SIZE, hi = WITNESS_SCRIPT_FREE_BYTES;
    CTransactionRef tx;
    while (lo < hi) {
        const size_t mid = (lo + hi) / 2;
        if (fnUnits(mid, tx) < nUnits)
            lo = mid + 1;
        else
            hi = mid;
    }
    BOOST_REQUIRE_EQUAL(fnUnits(lo, tx), nUnits);
    return tx;
}

/** vtx as the next block counts it from the switch (the coinbase left out): nChecks, the checks (GetTxCheckUnits under
 *  the witness flags, on the tip's coins), and nWalk, the walk units (BlockWalkMeter, from the tip's records: the
 *  block's start), in order. The block's count is nChecks + UNITS_WALK x nWalk. cs_main held. */
void BcBlockCount(const std::vector<CTransactionRef>& vtx, uint64_t& nChecks, uint64_t& nWalk)
{
    CUnitsView units(punitsdb.get());
    BlockWalkMeter meter(chainActive.Height() + 1, [](uint32_t n, CHouse& h) { return phousetree->GetHouse(n, h); },
                         [&units](uint32_t n) { return ShortfallLedgerEntries(units, n); },
                         [](uint32_t n, CBill& b) { return pbilltree->GetBill(n, b); }, true,
                         [&units](const COutPoint& out) {   // the frozen-units records, as ConnectBlock's meter reads them
                             uint64_t nFrozen = 0;
                             return units.Get(IssuedFrozenKey(out.hash, out.n), nFrozen);
                         });
    nChecks = 0;
    for (const CTransactionRef& tx : vtx) {
        if (tx->IsCoinBase())
            continue;
        nChecks += GetTxCheckUnits(*tx, *pcoinsTip, BC_WITNESS_FLAGS);
        meter.Add(*tx);
    }
    nWalk = meter.Total();
}

uint64_t BcCount(uint64_t nChecks, uint64_t nWalk) { return nChecks + UNITS_WALK * nWalk; }

/** The walk units of the CLOSE of a house of SeedHouse's failed shape (insolvent from nNoCure, its snapshot taken, two
 *  live CHANGE coins, no dead partners) with no dead entries, house nID its own: a CLOSE of such a house with n dead
 *  RESERVE entries counts n * BC_CLOSE_ENTRY_UNITS more. The meter's, from the family switch. cs_main held. */
uint64_t BcCloseBaseUnits(BcSetup& s, uint32_t nID, uint32_t nNoCure)
{
    COutPoint outPledge;
    std::vector<COutPoint> vChange;
    const CHouse h = s.SeedHouse(nID, nNoCure, true, 2, 0, 0, outPledge, vChange);
    const CTransactionRef tx = MakeTransactionRef(s.Close(h, outPledge, vChange));
    const int nSwitch = Params().GetConsensus().nFamilyRuleHeight;
    UpdateFamilyRuleHeight(chainActive.Height() + 1);
    uint64_t nChecks = 0, nWalk = 0;
    BcBlockCount({tx}, nChecks, nWalk);
    UpdateFamilyRuleHeight(nSwitch);
    return nWalk;
}

/** ConnectBlock's verdict on the next block holding vtx (TestBlockValidity): "" if valid, else its reason and *pnScore
 *  its score. cs_main not held. */
std::string BcVerdict(BcSetup& s, const std::vector<CTransactionRef>& vtx, int* pnScore = nullptr)
{
    const CBlock block = s.NextBlock(vtx);
    LOCK(cs_main);
    CValidationState state;
    if (TestBlockValidity(state, Params(), block, chainActive.Tip(), true, false))
        return std::string();
    int nScore = 0;
    state.IsInvalid(nScore);
    if (pnScore)
        *pnScore = nScore;
    return state.GetRejectReason();
}

/** tx into the pool (limits bypassed): "" or the state's message. cs_main not held. */
std::string BcPool(const CTransactionRef& tx)
{
    LOCK(cs_main);
    CValidationState state;
    return AcceptToMemoryPool(mempool, state, tx, nullptr, nullptr, true /* bypass_limits */, 0) ?
               std::string() : FormatStateMessage(state);
}

/** The tip's template (OP_TRUE coinbase), counted as the next block counts it (BcBlockCount) and connected: setTx its
 *  pooled txs, which leave the pool; nWeight its weight. cs_main not held. */
void BcMineTemplate(std::set<uint256>& setTx, uint64_t& nChecks, uint64_t& nWalk, uint64_t& nWeight)
{
    CBlock block;
    std::string strError;
    BOOST_REQUIRE_MESSAGE(BlockAssembler(Params()).GenerateBMMBlock(block, strError, nullptr,
        std::vector<CMutableTransaction>(), uint256(), CScript() << OP_TRUE), strError);
    int nBefore = 0;
    setTx.clear();
    {
        LOCK(cs_main);
        BcBlockCount(block.vtx, nChecks, nWalk);
        for (size_t i = 1; i < block.vtx.size(); i++)
            setTx.insert(block.vtx[i]->GetHash());
        block.nTime = chainActive.Tip()->GetMedianTimePast() + 1;
        block.hashMerkleRoot = BlockMerkleRoot(block);
        nBefore = chainActive.Height();
    }
    nWeight = GetBlockWeight(block);
    const size_t nPoolBefore = mempool.size();
    sidechain_test::ProcessBlockWithoutMainchain(std::make_shared<const CBlock>(block));
    LOCK(cs_main);
    BOOST_REQUIRE_MESSAGE(chainActive.Height() == nBefore + 1, "a template didn't connect");
    BOOST_CHECK_EQUAL(mempool.size(), nPoolBefore - setTx.size());
}

/** Each house's shortfall ledger into units: nEntries entries of 1 mg, one at each clock value up to the tip's (the
 *  caller writes them). cs_main held. */
void BcPutLedgers(CUnitsView& units, const std::vector<std::pair<uint32_t, size_t>>& vLedger)
{
    const int64_t nClockTip = ClockAtHeight(chainActive.Height()).Value();
    for (const auto& e : vLedger) {
        CShortfallLedger led;
        led.vEntry.reserve(e.second);
        for (size_t i = 0; i < e.second; i++)
            led.vEntry.emplace_back(nClockTip - (int64_t)(e.second - 1 - i), (uint64_t)1);
        units.Put(ShortfallLedgerKey(e.first), led);
    }
}

/** House nID (SeedHouse: open, one partner, two live CHANGE coins) and its ESCROW_MERGE of the two, with a fee coin.
 *  cs_main held. */
CTransactionRef BcSeedMerge(BcSetup& s, uint32_t nID)
{
    COutPoint outPledge;
    std::vector<COutPoint> vChange;
    const CHouse h = s.SeedHouse(nID, 0, false, 2, 0, 0, outPledge, vChange);
    HouseEscrowMerge m;
    m.nHouseID = nID;
    m.nList = HOUSE_ESCROW_LIST_CHANGE;
    CMutableTransaction mtx;
    mtx.nVersion = TRANSACTION_HOUSE_VERSION;
    mtx.nHouseOp = HOUSE_OP_ESCROW_MERGE;
    mtx.vchHousePayload = BcEnc(m);
    mtx.vin.push_back(CTxIn(vChange[0]));
    mtx.vin.push_back(CTxIn(vChange[1]));
    mtx.vin.push_back(CTxIn(s.Fund()));   // its fee
    mtx.vout.emplace_back(2 * COIN, HouseEscrowScript(h.houseID));
    mtx.vout.emplace_back(COIN - OP_FEE, BcP2PKH(0x4d));
    s.SignOwned(mtx);
    return MakeTransactionRef(std::move(mtx));
}

/** House nID (SeedHouse: open, one partner) with nPays pending swaps of 12 g, each demanded at a bid of 1,200 with its
 *  deadline reached, and their SWAP_PAYs at 1,000 (each 2,000 mg short), each from its own fee coin. The swap records
 *  and the pending sum go into units (the caller writes them). cs_main held. */
std::vector<CTransactionRef> BcSeedSwapPays(BcSetup& s, CUnitsView& units, uint32_t nID, size_t nPays)
{
    const uint64_t UNITS = 12000;
    COutPoint outPledge;
    std::vector<COutPoint> vChange;
    s.SeedHouse(nID, 0, false, 0, 0, 0, outPledge, vChange);
    CChainClock clock;
    BOOST_REQUIRE(GetChainClock(units, clock));
    const CScript scriptPayout = BcP2PKH(0x64);
    std::vector<CTransactionRef> vtx;
    for (size_t i = 0; i < nPays; i++) {
        const uint256 lock = ArithToUint256(arith_uint256(0x5bf00000ULL + (uint64_t)nID * 64 + i));
        CSwapRecord rec;
        rec.nHouseID = nID;
        rec.nUnits = UNITS;
        rec.nChainID = 1;
        rec.vchContract.assign(20, 0xc0);
        rec.vchEthAddress.assign(20, 0xea);
        rec.vchPayoutScript.assign(scriptPayout.begin(), scriptPayout.end());
        rec.nBid0 = 1200;
        rec.nDemandHeight = 1;
        rec.nDeadlineActive = clock.nActiveTime;   // reached: the payment is at the bid now
        rec.nStatus = SWAP_PENDING;
        units.Put(SwapKey(lock), rec);
        NoteSwapPay p;
        p.nHouseID = nID;
        p.hashLock = lock;
        p.nRateNamed = 1000;
        p.fWasProtested = 0;
        CMutableTransaction pay;
        pay.nVersion = TRANSACTION_NOTE_VERSION;
        pay.nNoteOp = NOTE_OP_SWAP_PAY;
        pay.vchNotePayload = BcEnc(p);
        pay.vin.push_back(CTxIn(s.Fund()));
        pay.vout.emplace_back((CAmount)UNITS, scriptPayout);   // 12 g at 1,000 sats a gram
        pay.vout.emplace_back(COIN - (CAmount)UNITS - OP_FEE, BcP2PKH(0x65));
        s.SignOwned(pay);
        vtx.push_back(MakeTransactionRef(std::move(pay)));
    }
    units.Put(SwapPendingKey(nID), (uint64_t)(nPays * UNITS));
    return vtx;
}

/** units' changes written as a connected block leaves them, once a case; then each ledger of vLedger holds its entries.
 *  cs_main held. */
void BcWriteUnits(CUnitsView& units, const std::vector<std::pair<uint32_t, size_t>>& vLedger)
{
    std::map<UnitsKey, UnitsSlot> mapChange, mapBefore;
    units.GetChanges(mapChange, mapBefore);
    BOOST_REQUIRE(SideDBTestAccess::WriteBlock(*punitsdb, mapChange, mapBefore, chainActive.Tip()->GetBlockHash()));
    CUnitsView tip(punitsdb.get());
    for (const auto& e : vLedger)
        BOOST_REQUIRE_EQUAL(ShortfallLedgerEntries(tip, e.first), e.second);
}

/** P2WSH 2-of-3 spends with real signatures (each input three checks, as the count counts a CHECKMULTISIG after its
 *  key count), while they fit nWeightRoom with 400 kept for each tx's own fields: txs of 200 inputs, then of 20 for
 *  the last 200,000 weight (the last tx takes what is left, at least 2 inputs); each tx pays nFeePerInput an input.
 *  Keys from BcKey(nKeySeed, k). cs_main held. */
std::vector<CTransactionRef> BcMultisigTxs(BcSetup& s, uint32_t nKeySeed, uint64_t nWeightRoom, CAmount nFeePerInput)
{
    std::vector<CKey> vKey;
    std::vector<CPubKey> vPub;
    for (uint32_t k = 0; k < 3; k++) {
        vKey.push_back(BcKey(nKeySeed, k));
        vPub.push_back(vKey.back().GetPubKey());
    }
    const CScript ws = GetScriptForMultisig(2, vPub);
    const auto fnTx = [&](int nIn) {
        CMutableTransaction tx;
        for (int k = 0; k < nIn; k++)
            tx.vin.emplace_back(BcWitnessCoin(s, ws));
        tx.vout.emplace_back((CAmount)nIn * (COIN - nFeePerInput), CScript() << OP_TRUE);
        const CTransaction txUnsigned(tx);   // a witness signature's digest leaves the witnesses out
        const PrecomputedTransactionData txdata(txUnsigned);
        for (int k = 0; k < nIn; k++) {
            const uint256 hash = SignatureHash(ws, txUnsigned, k, SIGHASH_ALL, COIN, SIGVERSION_WITNESS_V0, &txdata);
            std::vector<std::vector<unsigned char>>& stack = tx.vin[k].scriptWitness.stack;
            stack.emplace_back();   // CHECKMULTISIG's extra item
            for (int j = 0; j < 2; j++) {
                std::vector<unsigned char> vchSig;
                BOOST_REQUIRE(vKey[j].Sign(hash, vchSig));
                vchSig.push_back((unsigned char)SIGHASH_ALL);
                stack.push_back(vchSig);
            }
            stack.emplace_back(ws.begin(), ws.end());
        }
        return tx;
    };
    const uint64_t nPerInput =
        GetTransactionWeight(CTransaction(fnTx(2))) - GetTransactionWeight(CTransaction(fnTx(1)));
    std::vector<CTransactionRef> vtx;
    uint64_t nWeight = 0;
    while (true) {
        const uint64_t nRoom = nWeightRoom - nWeight;
        const int nIn = (int)std::min<uint64_t>(nRoom > 200000 ? 200 : 20, nRoom > 400 ? (nRoom - 400) / nPerInput : 0);
        if (nIn < 2)
            break;
        CMutableTransaction tx = fnTx(nIn);
        const uint64_t n = GetTransactionWeight(CTransaction(tx));
        if (nWeight + n > nWeightRoom)
            break;
        nWeight += n;
        vtx.push_back(MakeTransactionRef(std::move(tx)));
    }
    return vtx;
}

} // namespace

// The block's count holds its walk units (from the family switch): UNITS_WALK each beside its checks, within
// MAX_BLOCK_CHECK_UNITS. A block at both budgets at once: CLOSEs at failed houses past their claim window (houses of
// 1,024 dead RESERVE entries, and one of what the budget leaves) walking MAX_BLOCK_WALK_UNITS to within one listed
// coin's charge (each listed coin walked counts 1 and ESCROW_LIST_WALK_UNITS), and txs counting
// the checks that make its count exactly MAX_BLOCK_CHECK_UNITS (checks in a branch that never runs, and a tuner whose
// digest bytes set the last units).
// - ConnectBlock: that block is taken; with the tuner one unit more it is refused (bad-blk-sigchecks, 100) though its
//   checks alone are 4.4 million units under the cap; below the switch it is taken.
// - BlockAssembler, all of the second block's txs pooled: from the switch the first template keeps within both budgets,
//   connects and leaves a tx out; the next holds the rest, and nothing is left in the pool.
BOOST_AUTO_TEST_CASE(block_cost_walk_units_in_the_count)
{
    BcWitnessScope scope;
    const uint32_t nNoCure = 2;
    MineEmpty((int)(nNoCure + Params().GetConsensus().nInsolventClaimWindow) - chainActive.Height() + 2);
    const size_t nList = 1024;
    const uint64_t nPerEntry = BC_CLOSE_ENTRY_UNITS;
    std::vector<CTransactionRef> vClose;
    size_t nFull = 1;
    for (uint32_t k = 0; k < nFull; k++) {
        LOCK(cs_main);
        COutPoint outPledge;
        std::vector<COutPoint> vChange;
        const CHouse h = SeedHouse(2300 + k, nNoCure, true, 2, nList, 0, outPledge, vChange);
        vClose.push_back(MakeTransactionRef(Close(h, outPledge, vChange)));
        if (k == 0) {
            UpdateFamilyRuleHeight(chainActive.Height() + 1);
            uint64_t c = 0, w = 0;
            BcBlockCount(vClose, c, w);
            nFull = MAX_BLOCK_WALK_UNITS / w - 1;   // the last CLOSE takes between one and two of these
            BOOST_REQUIRE(nFull >= 1);
        }
    }
    {
        // The last CLOSE's dead entries: what the full CLOSEs leave of the budget, less a CLOSE's part that isn't its
        // entries, in entries
        LOCK(cs_main);
        uint64_t c = 0, w = 0;
        BcBlockCount({vClose[0]}, c, w);
        const uint64_t nFixed = w - nList * nPerEntry;
        const uint64_t nLastList = (MAX_BLOCK_WALK_UNITS - nFull * w - nFixed) / nPerEntry;
        BOOST_REQUIRE(nLastList >= nList && nLastList + 2 <= HOUSE_ESCROW_LIST_MAX);
        COutPoint outPledge;
        std::vector<COutPoint> vChange;
        const CHouse h = SeedHouse(2300 + (uint32_t)nFull, nNoCure, true, 2, nLastList, 0, outPledge, vChange);
        vClose.push_back(MakeTransactionRef(Close(h, outPledge, vChange)));
    }
    std::vector<CTransactionRef> vAt, vOver;
    uint64_t nCloseChecks = 0, nWalk = 0;
    {
        LOCK(cs_main);
        BcBlockCount(vClose, nCloseChecks, nWalk);
        BOOST_REQUIRE(nWalk <= MAX_BLOCK_WALK_UNITS && MAX_BLOCK_WALK_UNITS - nWalk < nPerEntry);
        const uint64_t nRest = MAX_BLOCK_CHECK_UNITS - nCloseChecks - UNITS_WALK * nWalk;
        const uint64_t nChecks = (nRest - 2000) / CHECK_UNITS;   // in dead-branch checks; the tuner the rest
        std::vector<CTransactionRef> vFill;
        for (uint64_t n = nChecks; n > 0;) {
            const unsigned int nTx = (unsigned int)std::min<uint64_t>(n, MAX_TX_SIG_CHECKS);
            vFill.push_back(BcDeadChecksTx(*this, nTx, 100000));
            n -= nTx;
        }
        const uint64_t nTuner = nRest - nChecks * CHECK_UNITS;
        BOOST_REQUIRE(nTuner >= 2000 && nTuner < 3000);
        vAt = vClose;
        vAt.insert(vAt.end(), vFill.begin(), vFill.end());
        vOver = vAt;
        vAt.push_back(BcTunerFor(*this, nTuner, 100000));
        vOver.push_back(BcTunerFor(*this, nTuner + 1, 100000));
        uint64_t c = 0, w = 0;
        BcBlockCount(vAt, c, w);
        BOOST_REQUIRE_EQUAL(w, nWalk);
        BOOST_REQUIRE_EQUAL(BcCount(c, w), MAX_BLOCK_CHECK_UNITS);
        BcBlockCount(vOver, c, w);
        BOOST_REQUIRE_EQUAL(BcCount(c, w), MAX_BLOCK_CHECK_UNITS + 1);
        // The checks alone are under the cap
        BOOST_CHECK_EQUAL(c, MAX_BLOCK_CHECK_UNITS + 1 - UNITS_WALK * nWalk);
        BOOST_TEST_MESSAGE("block cost: the block at both budgets: " << vAt.size() << " txs, " << nWalk
                           << " walk units (" << FormatCheckUnits(UNITS_WALK * nWalk) << " checks in the count), "
                           << FormatCheckUnits(c - 1) << " checks; its count " << FormatCheckUnits(BcCount(c - 1, w)));
    }
    int nScore = 0;
    BOOST_CHECK_EQUAL(BcVerdict(*this, vAt, &nScore), "");
    BOOST_CHECK_EQUAL(BcVerdict(*this, vOver, &nScore), "bad-blk-sigchecks");
    BOOST_CHECK_EQUAL(nScore, 100);
    UpdateFamilyRuleHeight(Consensus::FAMILY_RULE_HEIGHT_NEVER);
    BOOST_CHECK_EQUAL(BcVerdict(*this, vOver, &nScore), "");
    UpdateFamilyRuleHeight(chainActive.Height() + 1);

    // The pool: the second block's txs
    for (const CTransactionRef& tx : vOver)
        BOOST_REQUIRE_EQUAL(BcPool(tx), "");
    std::set<uint256> setMined;
    for (int nBlock = 0; nBlock < 4 && mempool.size() > 0; nBlock++) {
        std::set<uint256> setTx;
        uint64_t nChecks = 0, nBlockWalk = 0, nWeight = 0;
        BcMineTemplate(setTx, nChecks, nBlockWalk, nWeight);
        BOOST_TEST_MESSAGE("block cost: template " << nBlock + 1 << ": " << setTx.size() << " txs, " << nBlockWalk
                           << " walk units, its count " << FormatCheckUnits(BcCount(nChecks, nBlockWalk)));
        BOOST_CHECK(nBlockWalk <= MAX_BLOCK_WALK_UNITS);
        BOOST_CHECK(BcCount(nChecks, nBlockWalk) <= MAX_BLOCK_CHECK_UNITS);
        if (nBlock == 0)
            BOOST_CHECK(setTx.size() < vOver.size());
        setMined.insert(setTx.begin(), setTx.end());
        UpdateFamilyRuleHeight(chainActive.Height() + 1);
    }
    BOOST_CHECK_EQUAL(setMined.size(), vOver.size());
    BOOST_CHECK_EQUAL(mempool.size(), 0U);
}

// A near-full honest block of P2WSH 2-of-3 spends (as many as the weight allows, real signatures: about 95.7% of the
// count, as in sigcheck_budget_multisig_block) beside ordinary credit ops in the pool, from the family switch: 20
// SWAP_PAYs and 20 ESCROW_MERGEs, each at its own house whose shortfall ledger holds 12,960 entries (one at each clock
// value of a 90-day lapse).
// (a) The spends at the higher fee rate: the first template takes them, and the credit ops that don't fit wait.
// (b) The credit ops at the higher fee rate, with 16 CLOSEs at failed houses of as many dead entries as the walk budget
//     leaves them (one entry less each): the first template takes every credit op and the spends until the count
//     stops them (the weight would take the next), and the next template takes the rest.
// Each template keeps within both budgets and connects, and the pool ends empty.
BOOST_AUTO_TEST_CASE(block_cost_walk_units_beside_honest_multisig)
{
    BcWitnessScope scope;
    const uint32_t nNoCure = 2;
    MineEmpty((int)(nNoCure + Params().GetConsensus().nInsolventClaimWindow) - chainActive.Height() + 2);
    const size_t nPays = 20, nMerges = 20, nCloses = 16, E = 12960;
    for (const bool fCreditFirst : {false, true}) {
        const uint32_t nBase = fCreditFirst ? 2500 : 2400;
        std::set<uint256> setCredit, setSpends;
        std::vector<CTransactionRef> vPool;
        std::map<uint256, std::pair<uint64_t, uint64_t>> mapSpend;   // each spend's count and weight
        {
            LOCK(cs_main);
            CUnitsView units(punitsdb.get());
            std::vector<std::pair<uint32_t, size_t>> vLedger;
            for (uint32_t k = 0; k < nPays; k++) {
                const std::vector<CTransactionRef> v = BcSeedSwapPays(*this, units, nBase + k, 1);
                vPool.insert(vPool.end(), v.begin(), v.end());
                vLedger.emplace_back(nBase + k, E);
            }
            for (uint32_t k = 0; k < nMerges; k++) {
                vPool.push_back(BcSeedMerge(*this, nBase + 40 + k));
                vLedger.emplace_back(nBase + 40 + k, E);
            }
            BcPutLedgers(units, vLedger);
            BcWriteUnits(units, vLedger);
            if (fCreditFirst) {
                // Each CLOSE's dead entries: its share of what the pays and merges leave of the walk budget, less a
                // CLOSE's part that isn't its entries, in entries, one less
                uint64_t c = 0, w = 0;
                const auto fnCountAtSwitch = [&] {
                    const int nSwitch = Params().GetConsensus().nFamilyRuleHeight;
                    UpdateFamilyRuleHeight(chainActive.Height() + 1);
                    BcBlockCount(vPool, c, w);
                    UpdateFamilyRuleHeight(nSwitch);
                };
                fnCountAtSwitch();
                const uint64_t nFixed = BcCloseBaseUnits(*this, nBase + 99, nNoCure);
                const size_t nDead = ((MAX_BLOCK_WALK_UNITS - w) / nCloses - nFixed) / BC_CLOSE_ENTRY_UNITS - 1;
                for (uint32_t k = 0; k < nCloses; k++) {
                    COutPoint outPledge;
                    std::vector<COutPoint> vChange;
                    const CHouse h = SeedHouse(nBase + 80 + k, nNoCure, true, 2, nDead, 0, outPledge, vChange);
                    vPool.push_back(MakeTransactionRef(Close(h, outPledge, vChange)));
                }
                fnCountAtSwitch();
                BOOST_REQUIRE(w <= MAX_BLOCK_WALK_UNITS);
                BOOST_TEST_MESSAGE("block cost: (b) the credit ops: " << vPool.size() << " ops, " << nDead
                                   << " dead entries a CLOSE, " << w << " walk units at the switch");
            }
            for (const CTransactionRef& tx : vPool)
                setCredit.insert(tx->GetHash());
            // The spends, to a block's weight less the 4,000 reserve: 50,000 sats an input (about 480 sats a vbyte)
            // above the credit ops (10,000 sats on a few hundred vbytes), or 250 (about 2.4) below them
            const std::vector<CTransactionRef> vSpends =
                BcMultisigTxs(*this, 9400 + (fCreditFirst ? 1 : 0), MAX_BLOCK_WEIGHT - 4000,
                              fCreditFirst ? 250 : 50000);
            uint64_t c = 0, w = 0;
            BcBlockCount(vSpends, c, w);
            BOOST_TEST_MESSAGE("block cost: " << vSpends.size() << " txs of P2WSH 2-of-3 spends: "
                               << FormatCheckUnits(c)
                               << strprintf(" checks, %.1f%% of the count", 100.0 * c / MAX_BLOCK_CHECK_UNITS));
            BOOST_CHECK(c > MAX_BLOCK_CHECK_UNITS * 95 / 100 && c <= MAX_BLOCK_CHECK_UNITS);
            BOOST_CHECK_EQUAL(w, 0U);
            for (const CTransactionRef& tx : vSpends) {
                setSpends.insert(tx->GetHash());
                mapSpend[tx->GetHash()] = {GetTxCheckUnits(*tx, *pcoinsTip, BC_WITNESS_FLAGS),
                                           (uint64_t)GetTransactionWeight(*tx)};
            }
            vPool.insert(vPool.end(), vSpends.begin(), vSpends.end());
        }
        UpdateFamilyRuleHeight(chainActive.Height() + 1);
        for (const CTransactionRef& tx : vPool)
            BOOST_REQUIRE_EQUAL(BcPool(tx), "");
        std::set<uint256> setMined;
        for (int nBlock = 0; nBlock < 4 && mempool.size() > 0; nBlock++) {
            std::set<uint256> setTx;
            uint64_t nChecks = 0, nWalk = 0, nWeight = 0;
            BcMineTemplate(setTx, nChecks, nWalk, nWeight);
            size_t nCreditIn = 0, nSpendsIn = 0;
            for (const uint256& h : setTx) {
                nCreditIn += setCredit.count(h);
                nSpendsIn += setSpends.count(h);
            }
            const uint64_t nCount = BcCount(nChecks, nWalk);
            BOOST_TEST_MESSAGE("block cost: " << (fCreditFirst ? "(b)" : "(a)") << " template " << nBlock + 1 << ": "
                               << nSpendsIn << " txs of spends, " << nCreditIn << " credit ops; weight " << nWeight
                               << ", " << nWalk << " walk units, its count " << FormatCheckUnits(nCount)
                               << strprintf(" (%.1f%%)", 100.0 * nCount / MAX_BLOCK_CHECK_UNITS));
            BOOST_CHECK(nWalk <= MAX_BLOCK_WALK_UNITS);
            BOOST_CHECK(nCount <= MAX_BLOCK_CHECK_UNITS);
            if (nBlock == 0 && !fCreditFirst)
                BOOST_CHECK(nCreditIn < setCredit.size());   // the credit ops wait
            if (nBlock == 0 && fCreditFirst) {
                BOOST_CHECK_EQUAL(nCreditIn, setCredit.size());
                BOOST_CHECK(nSpendsIn < setSpends.size());
                // A spend left out that the count stopped, where the weight had room for it
                bool fCountStopped = false;
                for (const auto& e : mapSpend)
                    if (!setTx.count(e.first) && nCount + e.second.first > MAX_BLOCK_CHECK_UNITS &&
                            nWeight + e.second.second <= DEFAULT_BLOCK_MAX_WEIGHT)
                        fCountStopped = true;
                BOOST_CHECK(fCountStopped);
            }
            setMined.insert(setTx.begin(), setTx.end());
            UpdateFamilyRuleHeight(chainActive.Height() + 1);
        }
        BOOST_CHECK_EQUAL(setMined.size(), vPool.size());
        BOOST_CHECK_EQUAL(mempool.size(), 0U);
    }
}

// The honest effect: ordinary credit ops' checks (GetTxCheckUnits) and the units their walk units add (UNITS_WALK
// each, BlockWalkMeter from the house records at the block's start), at houses whose shortfall ledgers hold 0 to
// 12,960 entries (one entry a clock value: 144 a day, 12,960 the 90-day lapse): a SWAP_PAY, the first at its house in
// the block and a second like it; an ESCROW_MERGE, the same; a CLOSE at a failed house of 10 dead entries and of
// 1,000; a payment. The walk units are BlockWalkMeter's charges (asserted); the table, and the busy blocks the rows
// make, are recorded.
BOOST_AUTO_TEST_CASE(block_cost_walk_units_honest_effect)
{
    BcWitnessScope scope;
    const uint32_t nNoCure = 2;
    MineEmpty((int)(nNoCure + Params().GetConsensus().nInsolventClaimWindow) - chainActive.Height() + 2);
    const std::vector<size_t> vE = {0, 1, 144, 1008, 4320, 12960};
    struct Row {
        std::string strOp;
        size_t nE;
        CTransactionRef tx;
        uint64_t nWantFirst, nWantSecond;
        bool fSecond;
    };
    std::vector<Row> vRow;
    {
        LOCK(cs_main);
        CUnitsView units(punitsdb.get());
        std::vector<std::pair<uint32_t, size_t>> vLedger;
        for (size_t i = 0; i < vE.size(); i++) {
            const size_t e = vE[i];
            const uint32_t nPay = 2600 + (uint32_t)i, nMerge = 2620 + (uint32_t)i;
            vRow.push_back({"SWAP_PAY", e, BcSeedSwapPays(*this, units, nPay, 1)[0],
                            BcRead(e) + HOUSE_PARTNERS_READ_UNITS + BcWrite(e) + BcStore(e) + HOUSE_HEADER_WRITE_UNITS,
                            BcWrite(e), true});
            vRow.push_back({"ESCROW_MERGE", e, BcSeedMerge(*this, nMerge),
                            1 + HOUSE_PARTNERS_READ_UNITS + BcRead(e) + HOUSE_HEADER_WRITE_UNITS, 1, true});
            if (e > 0) {
                vLedger.emplace_back(nPay, e);
                vLedger.emplace_back(nMerge, e);
            }
        }
        BcPutLedgers(units, vLedger);
        BcWriteUnits(units, vLedger);
        uint32_t nID = 2640;
        for (const size_t nDead : {(size_t)10, (size_t)1000}) {
            COutPoint outPledge;
            std::vector<COutPoint> vChange;
            const CHouse h = SeedHouse(nID++, nNoCure, true, 2, nDead, 0, outPledge, vChange);
            vRow.push_back({strprintf("CLOSE (%u dead entries)", nDead), 0,
                            MakeTransactionRef(Close(h, outPledge, vChange)),
                            1 + 2 + nDead + 1 + HOUSE_PARTNERS_READ_UNITS + HOUSE_PARTNERS_WRITE_UNITS +
                                HOUSE_HEADER_WRITE_UNITS, 0, false});
        }
        CMutableTransaction pay;
        pay.vin.push_back(CTxIn(Fund()));
        pay.vout.emplace_back(COIN / 2, BcP2PKH(0x66));
        pay.vout.emplace_back(COIN / 2 - OP_FEE, BcP2PKH(0x67));
        SignOwned(pay);
        vRow.push_back({"a payment (P2PKH, 1 in, 2 out)", 0, MakeTransactionRef(std::move(pay)), 0, 0, false});
    }
    UpdateFamilyRuleHeight(chainActive.Height() + 1);
    LOCK(cs_main);
    CUnitsView units(punitsdb.get());
    const int nHeight = chainActive.Height() + 1;
    const auto fnHouse = [](uint32_t n, CHouse& h) { return phousetree->GetHouse(n, h); };
    uint64_t nPayChecks = 0, nPayWeight = 0, nPayTerms = 0, nMergeChecks = 0, nMergeWeight = 0, nMergeTerms = 0;
    for (const Row& r : vRow) {
        BlockWalkMeter meter(chainActive.Height() + 1,
                             [](uint32_t n, CHouse& h) { return phousetree->GetHouse(n, h); },
                             [&units](uint32_t n) { return ShortfallLedgerEntries(units, n); }, NoBills, true);
        const uint64_t nChecks = GetTxCheckUnits(*r.tx, *pcoinsTip, BC_WITNESS_FLAGS);
        const uint64_t nWeight = GetTransactionWeight(*r.tx);
        const uint64_t nTerms = BcRowTerms(*r.tx, nHeight, fnHouse);   // each op's, the first at its house or not
        for (int k = 0; k < (r.fSecond ? 2 : 1); k++) {
            const uint64_t nWalk = meter.Add(*r.tx);
            BOOST_CHECK_EQUAL(nWalk, (k == 0 ? r.nWantFirst : r.nWantSecond) + nTerms);
            BOOST_TEST_MESSAGE(strprintf("block cost: honest effect: %s%s, its house's ledger %u entries: %s checks, "
                                         "%u walk units, +%s (+%.1f%%); weight %u", r.strOp,
                                         k == 0 ? "" : " (a second at the house)", r.nE, FormatCheckUnits(nChecks),
                                         nWalk, FormatCheckUnits(UNITS_WALK * nWalk),
                                         100.0 * UNITS_WALK * nWalk / std::max<uint64_t>(nChecks, 1), nWeight));
        }
        if (r.nE == 12960 && r.strOp == "SWAP_PAY") {
            nPayChecks = nChecks;
            nPayWeight = nWeight;
            nPayTerms = nTerms;
        }
        if (r.nE == 12960 && r.strOp == "ESCROW_MERGE") {
            nMergeChecks = nChecks;
            nMergeWeight = nWeight;
            nMergeTerms = nTerms;
        }
    }
    BOOST_REQUIRE(nPayWeight > 0 && nMergeWeight > 0);
    // Busy blocks of these at houses of 12,960 entries, from the rows: as many as the weight (less the 4,000 reserve)
    // and the walk units' budget let in
    const uint64_t nRoom = MAX_BLOCK_WEIGHT - 4000, nRead = BcRead(12960) + HOUSE_PARTNERS_READ_UNITS,
                   nWrite = BcWrite(12960) + nPayTerms, nStore = BcStore(12960) + HOUSE_HEADER_WRITE_UNITS;
    const auto fnShape = [&](const std::string& strWhat, uint64_t nOps, uint64_t nChecks, uint64_t nWalk) {
        BOOST_TEST_MESSAGE(strprintf("block cost: honest effect: a block of %s: %u ops, %s checks (%.1f%% of the "
                                     "count), %u walk units; with them %s (%.1f%%)", strWhat, nOps,
                                     FormatCheckUnits(nChecks), 100.0 * nChecks / MAX_BLOCK_CHECK_UNITS, nWalk,
                                     FormatCheckUnits(BcCount(nChecks, nWalk)),
                                     100.0 * BcCount(nChecks, nWalk) / MAX_BLOCK_CHECK_UNITS));
        BOOST_CHECK(nWalk <= MAX_BLOCK_WALK_UNITS);
        BOOST_CHECK(BcCount(nChecks, nWalk) <= MAX_BLOCK_CHECK_UNITS);
    };
    // SWAP_PAYs at one house: its ledger read and stored and its header group written once, and each pay's rewrite
    // and row terms
    const uint64_t n1 = std::min(nRoom / nPayWeight, (MAX_BLOCK_WALK_UNITS - nRead - nStore) / nWrite);
    fnShape("SWAP_PAYs at one house", n1, n1 * nPayChecks, nRead + nStore + n1 * nWrite);
    // Each at its own house: a read, a store, a header group and a rewrite each
    const uint64_t n2 = std::min(nRoom / nPayWeight, MAX_BLOCK_WALK_UNITS / (nRead + nStore + nWrite));
    fnShape("SWAP_PAYs each at its own house", n2, n2 * nPayChecks, n2 * (nRead + nStore + nWrite));
    // ESCROW_MERGEs at one house: its ledger read and its header group once, and each merge's 1 and its row's terms
    // (its escrow list coins)
    const uint64_t nEachMerge = 1 + nMergeTerms;
    const uint64_t nOnce = nRead + HOUSE_HEADER_WRITE_UNITS;
    const uint64_t n3 = std::min(nRoom / nMergeWeight, (MAX_BLOCK_WALK_UNITS - nOnce) / nEachMerge);
    fnShape("ESCROW_MERGEs at one house", n3, n3 * nMergeChecks, nOnce + n3 * nEachMerge);
}

// The clock searches at depth (off by default: -- bc-clock-depth [bc-evict-ldb]): ClockDeadlineHeight over a chain of
// 2^19 clock records (ten years of blocks on main) on disk, each search spanning the whole history (2 + 19 reads), against
// searches over 1,024 to 2,047 blocks (2 + 10 or 11, as the base sweep's fixture reads them). Each run: the side DB
// compacted and, with bc-evict-ldb, its table files dropped from the page cache; then K searches, each its own start and
// span, timed one by one; then the same K again (warm). Its lines: per search, the reads, the median, 99th percentile and
// largest time, and the run's whole time.
BOOST_FIXTURE_TEST_CASE(block_cost_clock_search_depth, BcSetup)
{
    if (!RunArgAsked("bc-clock-depth"))
        return;
    LOCK(cs_main);
    const bool fClock = g_fClockIsHeightForTests, fParamsClock = Params().GetConsensus().fClockIsHeight;
    g_fClockIsHeightForTests = false;
    UpdateClockIsHeight(false);
    SideDBToDisk();
    const uint32_t N = 1u << 19;
    const uint32_t CHUNK = 1u << 16;
    for (uint32_t h0 = 1; h0 <= N; h0 += CHUNK) {
        CUnitsView units(punitsdb.get());
        for (uint32_t h = h0; h < h0 + CHUNK && h <= N; h++) {
            CClockAt at;
            at.nActive = at.nMono = (int64_t)h * 600;
            units.Put(ClockAtKey(h), at);
        }
        if (h0 + CHUNK > N) {
            CChainClock clock;
            clock.nHeight = N;
            clock.nActiveTime = clock.nMonoTime = (int64_t)N * 600;
            units.Put(ChainClockKey(), clock);
        }
        std::map<UnitsKey, UnitsSlot> mapChange, mapBefore;
        units.GetChanges(mapChange, mapBefore);
        BOOST_REQUIRE(SideDBTestAccess::WriteBlock(*punitsdb, mapChange, mapBefore, uint256S(strprintf("c10c%x", h0))));
    }
    {
        CUnitsView v(punitsdb.get());
        CClockAt at;
        BOOST_REQUIRE(v.Get(ClockAtKey(N), at) && at.nActive == (int64_t)N * 600);
    }
    const int K = 4000;
    auto fnRun = [&](const char* pszWhat, bool fDeep, uint64_t nSeed) {
        psidedbroot->CompactRange(std::vector<unsigned char>(), std::vector<unsigned char>(252, 0xff));
        const std::string strEvict = EvictSideDBTables();
        if (!strEvict.empty())
            BOOST_TEST_MESSAGE("clock depth: " << pszWhat << ": " << strEvict);
        for (int pass = 0; pass < 2; pass++) {
            FastRandomContext rng(uint256S(strprintf("%x", nSeed)));
            std::vector<double> vUs;
            vUs.reserve(K);
            uint64_t nReads = 0, nReadsMax = 0;
            const auto tRun = std::chrono::steady_clock::now();
            const uint64_t nServed0 = ClockIndexServedForTest();
            for (int k = 0; k < K; k++) {
                const uint32_t nStart = fDeep ? 1 + (uint32_t)rng.randrange(1000) : N - 1024 - (uint32_t)rng.randrange(1024);
                const uint64_t nSpan = 1 + rng.randrange(N - nStart);
                const uint64_t r0 = ClockRecordReadsForTest();
                const auto t0 = std::chrono::steady_clock::now();
                const Readout<uint32_t> r = ClockDeadlineHeight(nStart, nSpan, (int)N);
                const double d = std::chrono::duration<double, std::micro>(std::chrono::steady_clock::now() - t0).count();
                const uint64_t n = ClockRecordReadsForTest() - r0;
                BOOST_REQUIRE(r.IsKnown() && r.Value() == nStart + nSpan);
                vUs.push_back(d);
                nReads += n;
                nReadsMax = std::max(nReadsMax, n);
            }
            const double dRun = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - tRun).count();
            std::sort(vUs.begin(), vUs.end());
            BOOST_TEST_MESSAGE(strprintf("clock depth: %s %s: %d searches, reads %.2f a search (most %u; %.2f from the "
                                         "index), median %.2f us, p99 %.2f us, largest %.2f us, mean %.2f us; the run %.1f ms",
                                         pszWhat, pass == 0 ? "first" : "again", K, (double)nReads / K, nReadsMax,
                                         (double)(ClockIndexServedForTest() - nServed0) / K, vUs[K / 2],
                                         vUs[K * 99 / 100], vUs.back(), dRun * 1000 / K, dRun));
        }
    };
    fnRun("deep", true, 0xd1);
    fnRun("shallow", false, 0x51);
    fnRun("deep", true, 0xd2);
    fnRun("shallow", false, 0x52);
    // The clock index (units.h), attached as init attaches it (and again after each run's eviction reopens the units
    // DB): the same searches, timed as a node runs them (the cross-read is regtest's)
    g_fBcClockIndexOn = true;
    ClockIndexAttach(*punitsdb);
    BOOST_REQUIRE_EQUAL(ClockIndexHeights(), N);
    const bool fCheckIndex = g_fCheckClockIndex;
    g_fCheckClockIndex = false;
    const uint64_t nServed = ClockIndexServedForTest();
    fnRun("deep, index", true, 0xd1);
    fnRun("shallow, index", false, 0x51);
    fnRun("deep, index", true, 0xd2);
    fnRun("shallow, index", false, 0x52);
    BOOST_REQUIRE(ClockIndexServedForTest() > nServed);
    // A reload of the N heights (a failed write's, or damage's), cold (the side DB's tables evicted) and warm
    for (int i = 0; i < 2; i++) {
        if (i == 0) {
            psidedbroot->CompactRange(std::vector<unsigned char>(), std::vector<unsigned char>(252, 0xff));
            const std::string strEvict = EvictSideDBTables();
            if (!strEvict.empty())
                BOOST_TEST_MESSAGE("clock depth: reload: " << strEvict);
        }
        const auto t0 = std::chrono::steady_clock::now();
        ClockIndexDetach();
        ClockIndexAttach(*punitsdb);
        const double dMs = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();
        BOOST_REQUIRE_EQUAL(ClockIndexHeights(), N);
        BOOST_TEST_MESSAGE(strprintf("clock depth: a reload of the index's %u heights, %s: %.1f ms", N,
                                     i == 0 ? "cold" : "warm", dMs));
    }
    g_fBcClockIndexOn = false;
    g_fCheckClockIndex = fCheckIndex;
    ClockIndexDetach();
    g_fClockIsHeightForTests = fClock;
    UpdateClockIsHeight(fParamsClock);
}

BOOST_AUTO_TEST_SUITE_END()
