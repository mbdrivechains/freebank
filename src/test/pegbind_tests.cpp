// Copyright (c) 2026 The FreeBank developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// v0.2.17 validation rules (docs-local/SOFTFORK_V0216_DESIGN_DRAFT.md, revision
// 4, section 6.1): block-level tests of the peg rules. Every block here is the
// miner's own template with its coinbase or transactions edited by hand (what a
// modified producer can send), fed through ProcessNewBlock -> ConnectTip ->
// ConnectBlock like any relayed block (sidechain_test::ProcessBlockWithoutMainchain).
//
// The L1 answers come from seams, never from a mainchain: TestL1Oracle
// (SetL1OracleForTest) answers the L1Oracle questions YES/NO/UNKNOWN as each
// case needs (the peg events of L1 blocks, BMM commitments; L1ListsDeposit
// puts a deposit on the enforcer's list), FakeL1Client (SetL1ClientForTest)
// plays the L1 client, and MainCacheScope sets our list of L1 blocks.
//
// Every case runs in both L1 layouts: LEGACY (default regtest: `b4 82`
// treasury, [OP_RETURN dest][burn]) and CUSF (-cusfbundleformat=1: the
// `<op> 01 82 51` treasury, [burn][OP_RETURN address]).

#include "arith_uint256.h"
#include "base58.h"
#include "blockencodings.h"
#include "bmmcache.h"
#include "chainparams.h"
#include "clientversion.h"
#include "consensus/merkle.h"
#include "consensus/validation.h"
#include "consensus/tx_verify.h"
#include "key.h"
#include "keystore.h"
#include "l1client.h"
#include "miner.h"
#include <univalue.h>
#include "fs.h"
#include "policy/policy.h"
#include "hash.h"
#include "net.h"
#include "net_processing.h"
#include "netbase.h"
#include "protocol.h"
#include "random.h"
#include "refusal_ban.h"
#include "rpc/server.h"
#include "script/sign.h"
#include "script/standard.h"
#include "sidechain.h"
#include "sidechainclient.h"
#include "streams.h"
#include "txdb.h"
#include "uint256.h"
#include "util.h"
#include "utilstrencodings.h"
#include "utiltime.h"
#include "validation.h"
#include "warnings.h"

#include "test/test_bitcoin.h"
#include "test/sidechain_test_util.h"

#include <boost/test/unit_test.hpp>

#include <sys/stat.h>

#include <algorithm>
#include <cstdio>
#include <functional>
#include <cstdlib>
#include <map>
#include <set>
#include <string>
#include <vector>
#include <test/sidedb_test_access.h>

using namespace sidechain_test;

namespace {

enum class Layout { LEGACY, CUSF };

const char* LayoutName(Layout layout) { return layout == Layout::CUSF ? "CUSF" : "LEGACY"; }

/** Forces the L1 layout for one test and restores the default however the
 *  test exits. -cusfbundleformat is honoured on regtest only, which this
 *  fixture is. */
struct LayoutScope {
    explicit LayoutScope(Layout layout)
    {
        gArgs.ForceSetArg("-cusfbundleformat", layout == Layout::CUSF ? "1" : "0");
        BOOST_REQUIRE_EQUAL(UseCUSFBundleFormat(), layout == Layout::CUSF);
    }
    ~LayoutScope() { gArgs.ForceSetArg("-cusfbundleformat", "0"); }
};

/** The template builder bundles one withdrawal (the default is 10). */
struct MinWithdrawalScope {
    MinWithdrawalScope() { gArgs.ForceSetArg("-minwithdrawal", "1"); }
    ~MinWithdrawalScope() { gArgs.ForceSetArg("-minwithdrawal", std::to_string(DEFAULT_MIN_WITHDRAWAL_CREATE_BUNDLE)); }
};

/** The L1Oracle seam: every answer is UNKNOWN unless the test set it. Installs
 *  itself for its lifetime. */
struct TestL1Oracle : public L1Oracle {
    std::map<std::pair<uint256, uint256>, std::pair<L1Answer, L1PegEvents>> mapWindowEvents;
    // Any window not in mapWindowEvents: answered YES with eventsAnyWindow
    // once fAnyWindow is set (test blocks name no L1 block), else UNKNOWN
    bool fAnyWindow = false;
    L1PegEvents eventsAnyWindow;
    // With fWindowed, eventsAnyWindow's withdrawals are filtered to those whose L1 block lies inside the window asked
    // (by L1 list position), as the enforcer answers; off by default (most tests name no L1 block)
    bool fWindowed = false;
    int nWindowCalls = 0;
    std::map<std::pair<uint256, uint256>, int> mapWindowCalls;   // calls per window asked
    std::map<std::pair<uint256, uint256>, L1Answer> mapBmm;
    // v0.2.19 (7c): L1 block header times; a block not in it: UNKNOWN
    std::map<uint256, uint32_t> mapTime;
    int nTimeCalls = 0;

    TestL1Oracle() { SetL1OracleForTest(this); }
    ~TestL1Oracle() { SetL1OracleForTest(nullptr); }

    int nBmmCalls = 0;
    L1Answer BmmCommitment(const uint256& hashMainBlock, const uint256& hashBMM) override
    {
        nBmmCalls++;
        const auto it = mapBmm.find(std::make_pair(hashMainBlock, hashBMM));
        return it == mapBmm.end() ? L1Answer::UNKNOWN : it->second;
    }
    L1Answer BmmBlockTime(const uint256& hashMainBlock, const uint256& hashBMM, uint32_t& nTime) override
    {
        nTimeCalls++;
        const auto it = mapTime.find(hashMainBlock);
        if (it == mapTime.end())
            return L1Answer::UNKNOWN;
        nTime = it->second;
        return L1Answer::YES;
    }
    L1Answer EventsInWindow(const uint256& hashStart, const uint256& hashEnd, L1PegEvents& events) override
    {
        nWindowCalls++;
        mapWindowCalls[std::make_pair(hashStart, hashEnd)]++;
        const auto it = mapWindowEvents.find(std::make_pair(hashStart, hashEnd));
        if (it == mapWindowEvents.end()) {
            if (!fAnyWindow)
                return L1Answer::UNKNOWN;
            events = eventsAnyWindow;
            if (fWindowed) {
                const int nStart = bmmCache.GetMainchainBlockHeight(hashStart);
                const int nEnd = bmmCache.GetMainchainBlockHeight(hashEnd);
                events.vWithdrawal.clear();
                for (const L1WithdrawalEvent& ev : eventsAnyWindow.vWithdrawal) {
                    const int nPos = bmmCache.GetMainchainBlockHeight(ev.hashMainBlock);
                    if (nPos >= 0 && nPos >= nStart && nPos <= nEnd)
                        events.vWithdrawal.push_back(ev);
                }
            }
            return L1Answer::YES;
        }
        events = it->second.second;
        return it->second.first;
    }
};

/** This slot's treasury (CTIP) script in each layout. */
CScript TreasuryScript(Layout layout)
{
    if (layout == Layout::CUSF) // OP_NOP5 PUSH1 0x82 OP_TRUE (BIP300, alphanet, the regtest bench)
        return CScript() << OP_NOP5 << std::vector<unsigned char>{(unsigned char)THIS_SIDECHAIN} << OP_TRUE;
    CScript script; // BitcoinX: OP_DRIVECHAIN <slot byte>
    script.push_back(OP_NOP5);
    script.push_back((unsigned char)THIS_SIDECHAIN);
    return script;
}

CScript AddressScript(const std::string& strAddress)
{
    return CScript() << OP_RETURN << std::vector<unsigned char>(strAddress.begin(), strAddress.end());
}

/** An L1 deposit (M5): spends `vPrevout` (the previous CTIP first, if any)
 *  and leaves `nTreasury` in the treasury. Returns the dtx and its burn index. */
CMutableTransaction MakeDepositTx(Layout layout, const std::vector<COutPoint>& vPrevout, CAmount nTreasury,
                                  const std::string& strAddress, uint32_t& nBurnIndex)
{
    CMutableTransaction mtx;
    mtx.nVersion = 2;
    for (const COutPoint& out : vPrevout)
        mtx.vin.push_back(CTxIn(out));
    if (layout == Layout::CUSF) {
        mtx.vout.push_back(CTxOut(nTreasury, TreasuryScript(layout)));
        mtx.vout.push_back(CTxOut(0, AddressScript(strAddress)));
        nBurnIndex = 0;
    } else {
        mtx.vout.push_back(CTxOut(0, AddressScript(strAddress)));
        mtx.vout.push_back(CTxOut(nTreasury, TreasuryScript(layout)));
        nBurnIndex = 1;
    }
    return mtx;
}

/** The coinbase record of an L1 deposit (list it on the L1 with L1ListsDeposit). */
SidechainDeposit MakeDepositRecord(const CMutableTransaction& dtx, uint32_t nBurnIndex, const std::string& strDest,
                                   CAmount amt, const uint256& hashMainBlock, uint32_t nTx = 1)
{
    SidechainDeposit d;
    d.nSidechain = THIS_SIDECHAIN;
    d.strDest = strDest;
    d.amtUserPayout = amt;
    d.dtx = dtx;
    d.nBurnIndex = nBurnIndex;
    d.nTx = nTx;
    d.hashMainchainBlock = hashMainBlock;
    return d;
}

/** Appends a deposit record to a coinbase the way the builder does: the
 *  payout output (if one is owed) and the fee to vout[0], then the object. */
void AddDepositToCoinbase(CMutableTransaction& cb, const SidechainDeposit& d)
{
    CTxOut out;
    if (GetDepositPayoutOutput(d, out)) {
        cb.vout[0].nValue += SIDECHAIN_DEPOSIT_FEE;
        cb.vout.push_back(out);
    }
    cb.vout.push_back(CTxOut(0, d.GetScript()));
}

struct MainCacheScope {
    MainCacheScope(const std::deque<uint256>& deq) { bmmCache.ReplaceMainBlockCache(deq); }
    ~MainCacheScope() { bmmCache.ResetMainBlockCache(); }
};

/** v0.2.17 A1: the enforcer lists d as a deposit of its L1 block (adding
 *  nAdded to the treasury, the treasury's change number nSeq). */
void L1ListsDeposit(TestL1Oracle& oracle, const SidechainDeposit& d, CAmount nAdded, uint64_t nSeq,
                    const std::string& strAddress = "")
{
    auto& entry = oracle.mapWindowEvents[std::make_pair(d.hashMainchainBlock, d.hashMainchainBlock)];
    entry.first = L1Answer::YES;
    L1DepositEvent ev;
    ev.hashMainBlock = d.hashMainchainBlock;
    ev.outpoint = COutPoint(d.dtx.GetHash(), d.nBurnIndex);
    ev.nSequence = nSeq;
    ev.nValue = nAdded;
    const std::string& strDest = strAddress.empty() ? d.strDest : strAddress;
    ev.vchAddress.assign(strDest.begin(), strDest.end());
    entry.second.vDeposit.push_back(ev);
}

/** The block, with its own L1 block (its BMM) set to hashMain. */
std::shared_ptr<const CBlock> OnL1(const std::shared_ptr<const CBlock>& pblock, const uint256& hashMain)
{
    CBlock block = *pblock;
    block.hashMainchainBlock = hashMain;
    block.hashMerkleRoot = BlockMerkleRoot(block);
    return std::make_shared<const CBlock>(block);
}

/** A spendable FreeBank key and its address. */
struct TestKey {
    CKey key;
    std::string strAddress;
    CScript script;
    TestKey()
    {
        key.MakeNewKey(true);
        strAddress = EncodeDestination(key.GetPubKey().GetID());
        script = GetScriptForDestination(key.GetPubKey().GetID());
    }
};

/** One chain under test: the side DBs, the verdict recorder, the oracle, the
 *  L1 family and the layout, all restored when it goes out of scope. */
struct PegChain {
    const Layout layout;
    LayoutScope layoutScope;
    RegtestFamilyScope family;
    MinWithdrawalScope minWithdrawal;
    SideDBScope sideDBs;
    BlockCheckedRecorder checked;
    TestL1Oracle oracle;
    const CScript scriptCoinbase;
    int nNextCoin = 0;
    int nNextCoinbaseTag = 0;

    PegChain(Layout layoutIn, const CScript& scriptCoinbaseIn)
        : layout(layoutIn), layoutScope(layoutIn), scriptCoinbase(scriptCoinbaseIn)
    {
        BOOST_REQUIRE(gArgs.GetArg("-rpcuser", "").empty() && gArgs.GetArg("-rpcpassword", "").empty());
    }

    /** The miner's template on the tip (its own bundle, commits and header),
     *  plus `vtx`, with `mutate` applied to the coinbase. fDistinct tags the
     *  coinbase so a sibling at the same height gets another hash. */
    std::shared_ptr<const CBlock> Block(const std::vector<CTransactionRef>& vtx = {},
                                        const std::function<void(CMutableTransaction&)>& mutate = nullptr,
                                        bool fDistinct = false)
    {
        CBlock block;
        std::string strError;
        BOOST_REQUIRE_MESSAGE(BlockAssembler(Params()).GenerateBMMBlock(block, strError, nullptr,
            std::vector<CMutableTransaction>(), uint256(), scriptCoinbase), strError);
        {
            // The earliest valid timestamp (see sidechain_test::BlockWithTx)
            LOCK(cs_main);
            block.nTime = chainActive.Tip()->GetMedianTimePast() + 1;
        }
        for (const CTransactionRef& tx : vtx)
            block.vtx.push_back(tx);
        if (mutate || fDistinct) {
            CMutableTransaction cb(*block.vtx[0]);
            if (fDistinct)
                cb.vout.push_back(CTxOut(0, CScript() << OP_RETURN << ++nNextCoinbaseTag));
            if (mutate)
                mutate(cb);
            block.vtx[0] = MakeTransactionRef(std::move(cb));
        }
        block.hashMerkleRoot = BlockMerkleRoot(block);
        return std::make_shared<const CBlock>(block);
    }

    /** Re-seal a block whose header or coinbase a test edited. */
    static std::shared_ptr<const CBlock> Reseal(CBlock block)
    {
        block.hashMerkleRoot = BlockMerkleRoot(block);
        return std::make_shared<const CBlock>(block);
    }

    /** Feed a block to the node; returns ConnectBlock's verdict ("" = connected). */
    std::string Process(const std::shared_ptr<const CBlock>& pblock)
    {
        ProcessBlockWithoutMainchain(pblock);
        return checked.Reason(pblock->GetHash());
    }

    /** Feed a block that must connect. */
    void Connect(const std::shared_ptr<const CBlock>& pblock, const std::string& strLabel)
    {
        const std::string strReason = Process(pblock);
        BOOST_REQUIRE_MESSAGE(strReason.empty(), LayoutName(layout) << " " << strLabel << ": rejected: " << strReason);
        BOOST_REQUIRE_MESSAGE(TipForTest()->GetBlockHash() == pblock->GetHash(),
            LayoutName(layout) << " " << strLabel << ": did not become the tip");
    }

    /** Feed a block that must be rejected with strReason (and marked failed). */
    void Reject(const std::shared_ptr<const CBlock>& pblock, const std::string& strReason, const std::string& strLabel)
    {
        const CBlockIndex* const pindexTip = TipForTest();
        const std::string strGot = Process(pblock);
        BOOST_CHECK_MESSAGE(strGot == strReason, LayoutName(layout) << " " << strLabel << ": reason '" << strGot
            << "', expected '" << strReason << "'");
        BOOST_CHECK_MESSAGE(TipForTest() == pindexTip, LayoutName(layout) << " " << strLabel << ": tip moved");
        BOOST_CHECK_MESSAGE(BlockFailedForTest(pblock->GetHash()), LayoutName(layout) << " " << strLabel << ": not marked failed");
        // FR-1 BAN S2b: the relaying peer's score is the block rule's for the reason (ScoreRefusal at the block exits)
        BOOST_CHECK_MESSAGE(checked.DoS(pblock->GetHash()) == BlockRuleScoreForTest(strGot), LayoutName(layout) << " "
            << strLabel << ": '" << strGot << "' scored " << checked.DoS(pblock->GetHash()) << ", the block rule says "
            << BlockRuleScoreForTest(strGot));
    }

    COutPoint Coin(CAmount nValue) { return FundCoinForTest(0x5000 + nNextCoin++, nValue); }

    /** The L1 records event `status` ('U' submitted, 'F' failed, 'S' paid)
     *  for the bundle whose tx hash is hashBundle, in every window asked. */
    void L1BundleEvent(const uint256& hashBundle, char status)
    {
        SidechainWithdrawalBundle bundle;
        BOOST_REQUIRE(psidechaintree->GetWithdrawalBundle(hashBundle, bundle));
        L1WithdrawalEvent ev;
        ev.m6id = BundleM6id(bundle.tx);
        ev.status = status;
        oracle.eventsAnyWindow.vWithdrawal.push_back(ev);
        oracle.fAnyWindow = true;
    }

    /** A payable withdrawal (to the regtest L1 P2PKH), refundable to `strRefund`. */
    CTransactionRef Withdrawal(CAmount nPayout, const std::string& strRefund = "")
    {
        const CAmount nFee = 5000;
        const COutPoint in = Coin(COIN);
        if (strRefund.empty())
            return MakeWithdrawalTx(in, COIN, L1_P2PKH_REGTEST, nPayout, nFee);
        const CAmount nTxFee = 20000;
        CMutableTransaction mtx;
        mtx.vin.push_back(CTxIn(in));
        mtx.vout.push_back(CTxOut(COIN - nPayout - nFee - nTxFee, CScript() << OP_TRUE));
        mtx.vout.push_back(CTxOut(nPayout + nFee, CScript() << OP_RETURN));
        SidechainWithdrawal wt;
        wt.nSidechain = THIS_SIDECHAIN;
        wt.strDestination = L1_P2PKH_REGTEST;
        wt.strRefundDestination = strRefund;
        wt.amount = nPayout + nFee;
        wt.mainchainFee = nFee;
        wt.hashBlindTx = CTransaction(mtx).GetHash();
        mtx.vout.push_back(CTxOut(0, wt.GetScript()));
        return MakeTransactionRef(std::move(mtx));
    }
};

/** Put exactly this mark in a coinbase, replacing any the builder added. */
void AddMark(CMutableTransaction& cb, const uint256& hashBundle, bool fFailed)
{
    std::vector<CTxOut> vout;
    for (const CTxOut& out : cb.vout) {
        uint256 hash;
        if (!out.scriptPubKey.IsWithdrawalBundleFailCommit(hash) && !out.scriptPubKey.IsWithdrawalBundleSpentCommit(hash))
            vout.push_back(out);
    }
    cb.vout = vout;
    cb.vout.push_back(CTxOut(0, fFailed ? GenerateWithdrawalBundleFailCommit(hashBundle) : GenerateWithdrawalBundleSpentCommit(hashBundle)));
}

/** The withdrawal object a withdrawal tx carries. */
SidechainWithdrawal WithdrawalOf(const CTransactionRef& tx)
{
    for (const CTxOut& out : tx->vout) {
        std::vector<unsigned char> vch;
        if (!out.scriptPubKey.IsSidechainObj(vch))
            continue;
        std::unique_ptr<SidechainObj> obj(ParseSidechainObj(vch));
        if (obj && obj->sidechainop == DB_SIDECHAIN_WITHDRAWAL_OP)
            return *static_cast<const SidechainWithdrawal*>(obj.get());
    }
    BOOST_FAIL("no withdrawal object");
    return SidechainWithdrawal();
}

/** The bundle object in a block's coinbase, if any. */
bool BundleOf(const CBlock& block, SidechainWithdrawalBundle& bundle)
{
    for (const CTxOut& out : block.vtx[0]->vout) {
        std::vector<unsigned char> vch;
        if (!out.scriptPubKey.IsSidechainObj(vch))
            continue;
        std::unique_ptr<SidechainObj> obj(ParseSidechainObj(vch));
        if (obj && obj->sidechainop == DB_SIDECHAIN_WITHDRAWAL_BUNDLE_OP) {
            bundle = *static_cast<const SidechainWithdrawalBundle*>(obj.get());
            return true;
        }
    }
    return false;
}

uint256 LastBundleHash()
{
    uint256 hash;
    psidechaintree->GetLastWithdrawalBundleHash(hash);
    return hash;
}

char WithdrawalStatus(const SidechainWithdrawal& wt)
{
    SidechainWithdrawal row;
    BOOST_REQUIRE(psidechaintree->GetWithdrawal(wt.GetID(), row));
    return row.status;
}

/** Reads a whole leveldb key or value as raw bytes. */
struct RawBytes {
    std::vector<unsigned char> v;
    template <typename Stream>
    void Unserialize(Stream& s)
    {
        v.resize(s.size());
        if (!v.empty())
            s.read((char*)v.data(), v.size());
    }
};

/** Every key and value of the sidechain DB, in key order: two dumps are equal
 *  iff the DB is byte-identical. */
std::vector<std::pair<std::vector<unsigned char>, std::vector<unsigned char>>> DumpSidechainDB()
{
    std::vector<std::pair<std::vector<unsigned char>, std::vector<unsigned char>>> vDump;
    std::unique_ptr<CDBIterator> it(psidechaintree->NewIterator());
    for (it->SeekToFirst(); it->Valid(); it->Next()) {
        RawBytes key, value;
        BOOST_REQUIRE(it->GetKey(key));
        BOOST_REQUIRE(it->GetValue(value));
        vDump.emplace_back(key.v, value.v);
    }
    return vDump;
}

/** A refund request for `wt`, signed by its refund key, and the coinbase
 *  output that pays it. */
CTransactionRef RefundRequestTx(PegChain& chain, const SidechainWithdrawal& wt, const CKey& keyRefund, CTxOut& payout)
{
    std::vector<unsigned char> vchSig;
    BOOST_REQUIRE(keyRefund.SignCompact(GetWithdrawalRefundMessageHash(wt.GetID()), vchSig));
    CMutableTransaction mtx;
    mtx.vin.push_back(CTxIn(chain.Coin(COIN)));
    mtx.vout.push_back(CTxOut(COIN - 20000, CScript() << OP_TRUE));
    mtx.vout.push_back(CTxOut(0, GenerateWithdrawalRefundRequest(wt.GetID(), vchSig)));
    payout = CTxOut(wt.amount, GetScriptForDestination(DecodeDestination(wt.strRefundDestination)));
    return MakeTransactionRef(std::move(mtx));
}

/** The 3b VerifyDB chain (design 6.1): a withdrawal (h1), its bundle (h2 =
 *  X), a fail commit for it (h3, the L1 says failed) and a refund of the
 *  withdrawal (h4), then empty blocks up to X+7. Returns the refunded
 *  withdrawal. */
SidechainWithdrawal BuildBundleFailRefundChain(PegChain& chain)
{
    const TestKey refunder;
    const CTransactionRef txW = chain.Withdrawal(COIN / 10, refunder.strAddress);
    const SidechainWithdrawal wt = WithdrawalOf(txW);
    chain.Connect(chain.Block({txW}), "withdrawal");

    const auto pblockX = chain.Block();
    SidechainWithdrawalBundle bundle;
    BOOST_REQUIRE_MESSAGE(BundleOf(*pblockX, bundle), "the template carries no bundle");
    chain.Connect(pblockX, "bundle");
    const uint256 hashB = bundle.tx.GetHash();

    chain.L1BundleEvent(hashB, 'F');
    chain.Connect(chain.Block({}, [&](CMutableTransaction& cb) {
        AddMark(cb, hashB, true);
    }), "fail commit");
    BOOST_REQUIRE_EQUAL(WithdrawalStatus(wt), WITHDRAWAL_UNSPENT);

    CTxOut payout;
    const CTransactionRef txRefund = RefundRequestTx(chain, wt, refunder.key, payout);
    chain.Connect(chain.Block({txRefund}, [&](CMutableTransaction& cb) { cb.vout.push_back(payout); }), "refund");
    BOOST_REQUIRE_EQUAL(WithdrawalStatus(wt), WITHDRAWAL_SPENT);

    // Up to tip == X + 7 (X = 2, the bundle block): a node restarting there
    // with the default -checkblocks=6 verifies X+1..X+7
    while (TipForTest()->nHeight < 9)
        chain.Connect(chain.Block(), "empty");
    SidechainWithdrawalBundle row;
    BOOST_REQUIRE(psidechaintree->GetWithdrawalBundle(hashB, row));
    BOOST_REQUIRE_EQUAL(row.status, WITHDRAWAL_BUNDLE_FAILED);
    BOOST_REQUIRE(LastBundleHash() == hashB);
    return wt;
}

/** CVerifyDB as init runs it (-checklevel, -checkblocks) and as
 *  `verifychain` does. */
bool VerifyDBForTest(int nLevel, int nDepth)
{
    LOCK(cs_main);
    return CVerifyDB().VerifyDB(Params(), pcoinsTip.get(), nLevel, nDepth);
}

/** Disconnect the tip block by block down to (and including) pindex, the
 *  way `invalidateblock` does (DisconnectTip -> DisconnectBlock, fSideDB). */
void InvalidateForTest(const CBlockIndex* pindex)
{
    CValidationState state;
    LOCK(cs_main);
    BOOST_REQUIRE(InvalidateBlock(state, Params(), const_cast<CBlockIndex*>(pindex)));
    BOOST_REQUIRE(chainActive.Tip() == pindex->pprev);
}

/** Is there a bundle row under either of its keys (GetID, tx hash)? */
bool HaveBundleRow(const SidechainWithdrawalBundle& bundle, SidechainWithdrawalBundle* pRow = nullptr)
{
    SidechainWithdrawalBundle row;
    const bool fByID = psidechaintree->GetWithdrawalBundle(bundle.GetID(), row);
    const bool fByTx = psidechaintree->GetWithdrawalBundle(bundle.tx.GetHash(), row);
    BOOST_CHECK_EQUAL(fByID, fByTx);
    if (pRow)
        *pRow = row;
    return fByID || fByTx;
}

/** Connects the template on the tip, which must carry a bundle. */
SidechainWithdrawalBundle ConnectBundleBlock(PegChain& chain, const std::string& strLabel, bool fDistinct = false)
{
    const auto pblock = chain.Block({}, nullptr, fDistinct);
    SidechainWithdrawalBundle bundle;
    BOOST_REQUIRE_MESSAGE(BundleOf(*pblock, bundle), LayoutName(chain.layout) << " " << strLabel << ": the template carries no bundle");
    chain.Connect(pblock, strLabel);
    return bundle;
}

/** Two bundles: W1, B1 = {W1}, B1 fails, W2, empty blocks until the fail wait
 *  is over, then B2 = {W1, W2} (X2). Tip = X2. */
struct TwoBundles {
    SidechainWithdrawal wt1, wt2;
    SidechainWithdrawalBundle b1, b2;
};
TwoBundles BuildTwoBundles(PegChain& chain)
{
    TwoBundles r;
    const CTransactionRef txW1 = chain.Withdrawal(COIN / 10);
    r.wt1 = WithdrawalOf(txW1);
    chain.Connect(chain.Block({txW1}), "W1");
    r.b1 = ConnectBundleBlock(chain, "B1");
    chain.L1BundleEvent(r.b1.tx.GetHash(), 'F');
    chain.Connect(chain.Block({}, [&](CMutableTransaction& cb) {
        AddMark(cb, r.b1.tx.GetHash(), true);
    }), "B1 fail commit");
    const int nFailHeight = TipForTest()->nHeight;
    const CTransactionRef txW2 = chain.Withdrawal(COIN / 5);
    r.wt2 = WithdrawalOf(txW2);
    chain.Connect(chain.Block({txW2}), "W2");
    // The builder waits WITHDRAWAL_BUNDLE_FAIL_WAIT_PERIOD blocks after a failure
    while (TipForTest()->nHeight + 1 - nFailHeight < WITHDRAWAL_BUNDLE_FAIL_WAIT_PERIOD) {
        const auto pblock = chain.Block();
        SidechainWithdrawalBundle bundle;
        BOOST_REQUIRE(!BundleOf(*pblock, bundle));
        chain.Connect(pblock, "fail wait");
    }
    r.b2 = ConnectBundleBlock(chain, "B2");
    BOOST_REQUIRE(r.b2.tx.GetHash() != r.b1.tx.GetHash());
    BOOST_REQUIRE(LastBundleHash() == r.b2.tx.GetHash());
    return r;
}

/** The shortfall total so far (it must read). */
void ShortfallTotal(CAmount& nTotal, int64_t& nEvents)
{
    const Readout<std::pair<CAmount, int64_t>> r = psidechaintree->GetShortfallTotal();
    BOOST_REQUIRE(r.IsKnown());
    nTotal = r.Value().first;
    nEvents = r.Value().second;
}

/** FR-1 DAMAGED step 3: a sidechain DB record's raw key (relative to the view). */
template <typename K>
std::string SidechainRawKey(const K& key)
{
    CDataStream ss(SER_DISK, CLIENT_VERSION);
    ss << key;
    return std::string(ss.begin(), ss.end());
}

/** Writes a sidechain DB record's raw value, or erases it (null). */
void SetSidechainRecord(const std::string& strKey, const std::string* pstrValue)
{
    CDBBatch batch(*psidechaintree);
    if (pstrValue)
        batch.WriteSerialized(strKey, *pstrValue);
    else
        batch.EraseSerialized(strKey);
    BOOST_REQUIRE(SideDBTestAccess::WriteBatch(*psidechaintree, batch));
}

/** The node aborted on a damaged record: the block not connected and never marked failed, the shared side marker on the
 *  parent, the node's warning set. Clears the abort for what follows. */
void CheckDamageAbortOn(const std::shared_ptr<const CBlock>& pblock, const uint256& hashParent, const std::string& strCase)
{
    BOOST_CHECK_MESSAGE(TipForTest()->GetBlockHash() == hashParent, strCase + ": the block connected");
    BOOST_CHECK_MESSAGE(!BlockFailedForTest(pblock->GetHash()), strCase + ": the block was marked failed");
    uint256 hashMarker;
    BOOST_CHECK_MESSAGE(GetSharedSideDBMarker(*psidedbroot, hashMarker) && hashMarker == hashParent,
                        strCase + ": the side DBs' marker moved off the parent");
    BOOST_CHECK_MESSAGE(GetWarnings("statusbar").find("Damaged database record") != std::string::npos,
                        strCase + ": no damage abort");
    ClearTestShutdownRequest();
    SetMiscWarning("");
}
} // namespace

// Runs one scenario in each layout, as its own test case (own fixture chain).
#define PEGBIND_BOTH_LAYOUTS(name)                                   \
    static void name(Layout layout, const CScript& scriptCoinbase); \
    BOOST_AUTO_TEST_CASE(name##_legacy) { name(Layout::LEGACY, GetCoinbaseScript()); } \
    BOOST_AUTO_TEST_CASE(name##_cusf) { name(Layout::CUSF, GetCoinbaseScript()); } \
    static void name(Layout layout, const CScript& scriptCoinbase)

BOOST_FIXTURE_TEST_SUITE(pegbind_tests, TestChain100Setup)

// ---------------------------------------------------------------------------
// P3 step 1: the seams. An honest deposit block connects in both layouts: the
// first deposit (no baseline) and a second one chained to it, each paid to
// the address its L1 tx names.
// ---------------------------------------------------------------------------
PEGBIND_BOTH_LAYOUTS(honest_deposit_block)
{
    PegChain chain(layout, scriptCoinbase);
    BOOST_REQUIRE_EQUAL(TipForTest()->nHeight, 0);
    const TestKey alice, bob;
    const uint256 hashL1a = ArithToUint256(arith_uint256(0xa1));
    const uint256 hashL1b = ArithToUint256(arith_uint256(0xa2));
    const uint256 hashE1 = ArithToUint256(arith_uint256(0xe1)), hashE2 = ArithToUint256(arith_uint256(0xe2));
    MainCacheScope cache({ArithToUint256(arith_uint256(0xa0)), hashL1a, hashL1b, hashE1, hashE2});

    // The slot's first deposit: 5 COIN into an empty treasury
    uint32_t nBurn1 = 0;
    const CMutableTransaction dtx1 = MakeDepositTx(layout, {COutPoint(ArithToUint256(arith_uint256(0xd1)), 0)},
                                                   5 * COIN, alice.strAddress, nBurn1);
    const SidechainDeposit d1 = MakeDepositRecord(dtx1, nBurn1, alice.strAddress, 5 * COIN, hashL1a);
    L1ListsDeposit(chain.oracle, d1, 5 * COIN, 0);
    const auto pblock1 = OnL1(chain.Block({}, [&](CMutableTransaction& cb) { AddDepositToCoinbase(cb, d1); }), hashE1);
    chain.Connect(pblock1, "first deposit");
    BOOST_CHECK(pblock1->vtx[0]->vout.size() > 2);

    // The next deposit spends the CTIP and adds 2 COIN for bob
    uint32_t nBurn2 = 0;
    const CMutableTransaction dtx2 = MakeDepositTx(layout,
        {COutPoint(CTransaction(dtx1).GetHash(), nBurn1), COutPoint(ArithToUint256(arith_uint256(0xd2)), 0)},
        7 * COIN, bob.strAddress, nBurn2);
    const SidechainDeposit d2 = MakeDepositRecord(dtx2, nBurn2, bob.strAddress, 2 * COIN, hashL1b);
    L1ListsDeposit(chain.oracle, d2, 2 * COIN, 1);
    chain.Connect(OnL1(chain.Block({}, [&](CMutableTransaction& cb) { AddDepositToCoinbase(cb, d2); }), hashE2), "second deposit");

    // Both rows, and the baseline is the second
    SidechainDeposit ctip;
    BOOST_REQUIRE(psidechaintree->GetLastDeposit(ctip));
    BOOST_CHECK(ctip.GetID() == d2.GetID());
    BOOST_CHECK_EQUAL(psidechaintree->GetDeposits(THIS_SIDECHAIN).size(), 2U);
    BOOST_CHECK(TipForTest()->hashLastDeposit == d2.GetID());
    BOOST_CHECK_EQUAL(TipForTest()->nHeight, 2);
}

// Gram-notes release (scope 7h): a chain restarted on an L1 whose treasury has a history credits only the treasury
// changes from its deposit start height. A block carrying a record from an L1 block below it is refused
// (bad-deposit-l1); one at the start connects. (deposit_start_roundtrip covers the builder on a real stack.)
PEGBIND_BOTH_LAYOUTS(deposit_start_height_rule)
{
    PegChain chain(layout, scriptCoinbase);
    const TestKey alice;
    const uint256 hashL1a = ArithToUint256(arith_uint256(0xb1));   // L1 height 1
    const uint256 hashL1b = ArithToUint256(arith_uint256(0xb2));   // L1 height 2: the start
    const uint256 hashE1 = ArithToUint256(arith_uint256(0xe5)), hashE2 = ArithToUint256(arith_uint256(0xe6));
    MainCacheScope cache({ArithToUint256(arith_uint256(0xb0)), hashL1a, hashL1b, hashE1, hashE2});
    struct StartScope {
        StartScope() { UpdateDepositStartL1Height(2); }
        ~StartScope() { UpdateDepositStartL1Height(0); }
    } start;

    uint32_t nBurn1 = 0;
    const CMutableTransaction dtx1 = MakeDepositTx(layout, {COutPoint(ArithToUint256(arith_uint256(0xd5)), 0)},
                                                   5 * COIN, alice.strAddress, nBurn1);
    const SidechainDeposit dOld = MakeDepositRecord(dtx1, nBurn1, alice.strAddress, 5 * COIN, hashL1a);
    L1ListsDeposit(chain.oracle, dOld, 5 * COIN, 0);
    chain.Reject(OnL1(chain.Block({}, [&](CMutableTransaction& cb) { AddDepositToCoinbase(cb, dOld); }), hashE1),
                 "bad-deposit-l1", "a deposit one L1 block below the start");

    const SidechainDeposit dNew = MakeDepositRecord(dtx1, nBurn1, alice.strAddress, 5 * COIN, hashL1b);
    L1ListsDeposit(chain.oracle, dNew, 5 * COIN, 0);
    chain.Connect(OnL1(chain.Block({}, [&](CMutableTransaction& cb) { AddDepositToCoinbase(cb, dNew); }), hashE2),
                  "a deposit at the start");
}

// P3 step 1: an honest bundle block connects in both layouts, and the next
// block commits to it in its header and coinbase. The fail commit that ends
// it goes through the L1Oracle seam: UNKNOWN is a state.Error (not marked,
// retried), exactly as the transport's "no" was; YES connects it.
PEGBIND_BOTH_LAYOUTS(honest_bundle_block)
{
    PegChain chain(layout, scriptCoinbase);
    const CTransactionRef txW = chain.Withdrawal(COIN / 10);
    chain.Connect(chain.Block({txW}), "withdrawal");
    BOOST_CHECK_EQUAL(WithdrawalStatus(WithdrawalOf(txW)), WITHDRAWAL_UNSPENT);

    // The template bundles it
    const auto pblockX = chain.Block();
    SidechainWithdrawalBundle bundle;
    BOOST_REQUIRE_MESSAGE(BundleOf(*pblockX, bundle), "the template carries no bundle");
    BOOST_CHECK(pblockX->hashWithdrawalBundle.IsNull()); // DB_LAST before X is null
    CAmount nBundleFee = 0;
    BOOST_CHECK_EQUAL(DecodeWithdrawalFeesCUSF(bundle.tx.vout[0].scriptPubKey, nBundleFee), layout == Layout::CUSF);
    chain.Connect(pblockX, "bundle");
    BOOST_CHECK_EQUAL(TipForTest()->nHeight, 2);
    const uint256 hashB = bundle.tx.GetHash();
    BOOST_CHECK(LastBundleHash() == hashB);
    SidechainWithdrawalBundle row;
    BOOST_REQUIRE(psidechaintree->GetWithdrawalBundle(hashB, row));
    BOOST_CHECK_EQUAL(row.status, WITHDRAWAL_BUNDLE_CREATED);
    BOOST_CHECK_EQUAL(row.nHeight, TipForTest()->nHeight);
    BOOST_CHECK_EQUAL(WithdrawalStatus(WithdrawalOf(txW)), WITHDRAWAL_IN_BUNDLE);

    // X+1 names the bundle in its header and coinbase
    const auto pblockX1 = chain.Block();
    BOOST_CHECK(pblockX1->hashWithdrawalBundle == hashB);
    chain.Connect(pblockX1, "X+1");

    // A fail commit: the L1 says UNKNOWN, then YES
    const auto pblockFail = chain.Block({}, [&](CMutableTransaction& cb) {
        AddMark(cb, hashB, true);
    });
    const CBlockIndex* const pindexTip = TipForTest();
    BOOST_CHECK_MESSAGE(!chain.Process(pblockFail).empty(), "fail commit connected without an L1 answer");
    BOOST_CHECK(TipForTest() == pindexTip);
    BOOST_CHECK(!BlockFailedForTest(pblockFail->GetHash()));
    BOOST_CHECK_EQUAL(chain.checked.DoS(pblockFail->GetHash()), -1);   // FR-1 BAN S2b: state.Error, no score (R4)
    BOOST_CHECK(chain.oracle.nWindowCalls > 0);
    chain.L1BundleEvent(hashB, 'F');
    chain.Connect(pblockFail, "fail commit");
    BOOST_REQUIRE(psidechaintree->GetWithdrawalBundle(hashB, row));
    BOOST_CHECK_EQUAL(row.status, WITHDRAWAL_BUNDLE_FAILED);
    BOOST_CHECK_EQUAL(row.nFailHeight, TipForTest()->nHeight);
    BOOST_CHECK_EQUAL(WithdrawalStatus(WithdrawalOf(txW)), WITHDRAWAL_UNSPENT);
}

// ---------------------------------------------------------------------------
// P3 step 2, N2: VerifyDB never touches the sidechain DB. Its level 3
// disconnects the last blocks on a throwaway coins view, and below level 4
// (-checklevel=3, `verifychain 3`) never reconnects them; before N2 those
// disconnects still reverted the REAL sidechain DB (the bundle create, the
// fail commit, the refund and the DB_LAST pointer), and level 4's reconnect
// did not restore the pointer when the window starts after the bundle block.
// With a bundle, a fail commit and a refund in the window, the DB is
// byte-identical after VerifyDB at levels 3 and 4, and VerifyDB returns true.
// Level 4 reconnects the refund block without its UNSPENT requirement (the row
// stays SPENT). Windows: 6 = X+1..X+7 (a restart at tip X+7 with the default
// -checkblocks), 7 = X..X+7 (the bundle block too), 10 = the whole chain.
// ---------------------------------------------------------------------------
static void CheckVerifyDBLeavesSideDB(Layout layout, const CScript& scriptCoinbase, int nLevel, int nDepth)
{
    PegChain chain(layout, scriptCoinbase);
    const SidechainWithdrawal wt = BuildBundleFailRefundChain(chain);
    const auto vDumpBefore = DumpSidechainDB();
    const uint256 hashLast = LastBundleHash();
    for (int nRun = 1; nRun <= 2; nRun++) { // every restart runs it again
        BOOST_CHECK_MESSAGE(VerifyDBForTest(nLevel, nDepth),
            LayoutName(layout) << ": VerifyDB level " << nLevel << " depth " << nDepth << " failed (run " << nRun << ")");
        BOOST_CHECK_MESSAGE(DumpSidechainDB() == vDumpBefore,
            LayoutName(layout) << ": VerifyDB level " << nLevel << " depth " << nDepth << " changed the sidechain DB (run " << nRun << ")");
        BOOST_CHECK(LastBundleHash() == hashLast);
        BOOST_CHECK_EQUAL(WithdrawalStatus(wt), WITHDRAWAL_SPENT);
    }
    BOOST_CHECK_EQUAL(TipForTest()->nHeight, 9);
}

PEGBIND_BOTH_LAYOUTS(n2_verifydb_level3_depth6) { CheckVerifyDBLeavesSideDB(layout, scriptCoinbase, 3, 6); }
PEGBIND_BOTH_LAYOUTS(n2_verifydb_level3_depth10) { CheckVerifyDBLeavesSideDB(layout, scriptCoinbase, 3, 10); }
PEGBIND_BOTH_LAYOUTS(n2_verifydb_level4_depth6) { CheckVerifyDBLeavesSideDB(layout, scriptCoinbase, 4, 6); }
PEGBIND_BOTH_LAYOUTS(n2_verifydb_level4_depth7) { CheckVerifyDBLeavesSideDB(layout, scriptCoinbase, 4, 7); }
PEGBIND_BOTH_LAYOUTS(n2_verifydb_level4_depth10) { CheckVerifyDBLeavesSideDB(layout, scriptCoinbase, 4, 10); }


// ---------------------------------------------------------------------------
// v0.2.17 B8: while no bundle exists (the bundle pointer is null) a block's
// header bundle field must be empty. Before, the header was checked only while
// a bundle existed, so junk there connected, and B6's undo restores the
// pointer from that field. Honest: an empty field with no bundle; the field
// equal to the pointer once a bundle exists; anything else then is still
// CryptAxe's bad-header-withdrawal-bundle-commit.
// ---------------------------------------------------------------------------
PEGBIND_BOTH_LAYOUTS(b8_header_bundle_field_empty_while_no_bundle)
{
    PegChain chain(layout, scriptCoinbase);
    BOOST_REQUIRE(LastBundleHash().IsNull());
    const uint256 hashJunk = ArithToUint256(arith_uint256(0xbad));

    {
        CBlock block = *chain.Block();
        BOOST_REQUIRE(block.hashWithdrawalBundle.IsNull());
        block.hashWithdrawalBundle = hashJunk;
        chain.Reject(PegChain::Reseal(block), "bad-header-withdrawal-bundle-nonnull", "junk header, no bundle");
    }
    BOOST_CHECK(LastBundleHash().IsNull());

    const CTransactionRef txW = chain.Withdrawal(COIN / 10);
    chain.Connect(chain.Block({txW}, nullptr, true), "empty header");
    const SidechainWithdrawalBundle bundle = ConnectBundleBlock(chain, "bundle");
    const auto pblock = chain.Block();
    BOOST_CHECK(pblock->hashWithdrawalBundle == bundle.tx.GetHash());
    chain.Connect(pblock, "header == pointer");
    CBlock block = *chain.Block();
    block.hashWithdrawalBundle = hashJunk;
    chain.Reject(PegChain::Reseal(block), "bad-header-withdrawal-bundle-commit", "header != pointer");
}

// ---------------------------------------------------------------------------
// v0.2.17 B6: undo of a bundle on a reorg.
//  - Connect X (bundle B) and X+1, disconnect X+1: the pointer stays B (the
//    old code restored the parent's header field, one block off, so it went
//    null) and B's row is untouched.
//  - Disconnect X: B's row is gone under both keys (the old code wrote it
//    back as FAILED, a leftover row), the pointer is null, the withdrawal
//    UNSPENT.
//  - The builder re-bundles the same withdrawal on the new branch, with the
//    same bundle hash (the leftover row made it refuse: not unique).
// ---------------------------------------------------------------------------
PEGBIND_BOTH_LAYOUTS(b6_bundle_undo)
{
    PegChain chain(layout, scriptCoinbase);
    const CTransactionRef txW = chain.Withdrawal(COIN / 10);
    const SidechainWithdrawal wt = WithdrawalOf(txW);
    chain.Connect(chain.Block({txW}), "withdrawal");
    const SidechainWithdrawalBundle bundle = ConnectBundleBlock(chain, "X");
    const CBlockIndex* const pindexX = TipForTest();
    chain.Connect(chain.Block(), "X+1");
    const CBlockIndex* const pindexX1 = TipForTest();
    BOOST_REQUIRE(LastBundleHash() == bundle.tx.GetHash());

    InvalidateForTest(pindexX1);
    BOOST_CHECK_MESSAGE(LastBundleHash() == bundle.tx.GetHash(),
        LayoutName(layout) << ": disconnect X+1 moved the pointer to " << LastBundleHash().ToString());
    SidechainWithdrawalBundle row;
    BOOST_CHECK(HaveBundleRow(bundle, &row));
    BOOST_CHECK_EQUAL(row.status, WITHDRAWAL_BUNDLE_CREATED);
    BOOST_CHECK_EQUAL(WithdrawalStatus(wt), WITHDRAWAL_IN_BUNDLE);

    InvalidateForTest(pindexX);
    BOOST_CHECK_MESSAGE(!HaveBundleRow(bundle, &row),
        LayoutName(layout) << ": disconnect X left the bundle row (status " << row.status << ")");
    BOOST_CHECK(LastBundleHash().IsNull());
    BOOST_CHECK_EQUAL(WithdrawalStatus(wt), WITHDRAWAL_UNSPENT);

    const auto pblock = chain.Block({}, nullptr, true /* fDistinct: not the invalidated X */);
    SidechainWithdrawalBundle bundleAgain;
    BOOST_CHECK_MESSAGE(BundleOf(*pblock, bundleAgain), LayoutName(layout) << ": the builder did not re-bundle");
    if (bundleAgain.tx.vout.size()) {
        BOOST_CHECK(bundleAgain.tx.GetHash() == bundle.tx.GetHash());
        chain.Connect(pblock, "X' (same bundle)");
        BOOST_CHECK(LastBundleHash() == bundle.tx.GetHash());
        BOOST_CHECK(HaveBundleRow(bundle, &row));
        BOOST_CHECK_EQUAL(row.status, WITHDRAWAL_BUNDLE_CREATED);
    }
}

// B6 with a previous bundle: disconnecting X2+1 keeps the pointer at B2, and
// disconnecting X2 restores B1, erases B2's row and resets B2's withdrawals
// (W1, W2) to UNSPENT, leaving B1's FAILED row alone.
PEGBIND_BOTH_LAYOUTS(b6_bundle_undo_previous_bundle)
{
    PegChain chain(layout, scriptCoinbase);
    const TwoBundles r = BuildTwoBundles(chain);
    const CBlockIndex* const pindexX2 = TipForTest();
    chain.Connect(chain.Block(), "X2+1");

    InvalidateForTest(TipForTest());
    BOOST_CHECK_MESSAGE(LastBundleHash() == r.b2.tx.GetHash(),
        LayoutName(layout) << ": disconnect X2+1 moved the pointer to " << LastBundleHash().ToString());

    InvalidateForTest(pindexX2);
    BOOST_CHECK(LastBundleHash() == r.b1.tx.GetHash());
    BOOST_CHECK(!HaveBundleRow(r.b2));
    SidechainWithdrawalBundle row;
    BOOST_REQUIRE(HaveBundleRow(r.b1, &row));
    BOOST_CHECK_EQUAL(row.status, WITHDRAWAL_BUNDLE_FAILED);
    BOOST_CHECK_EQUAL(WithdrawalStatus(r.wt1), WITHDRAWAL_UNSPENT);
    BOOST_CHECK_EQUAL(WithdrawalStatus(r.wt2), WITHDRAWAL_UNSPENT);
}


// ---------------------------------------------------------------------------
// v0.2.17 B5: no database change until the whole block has passed. Before,
// a refund was written before the coinbase-amount and later checks, and a
// bundle "failed"/"paid" mark before the checks on the block's other objects,
// so a rejected block left them behind on the nodes that saw it: those nodes
// then rejected the honest refund or mark (a split).
// ---------------------------------------------------------------------------

/** A withdrawal whose L1 destination cannot be paid (bad-withdrawal-unpayable). */
CTransactionRef UnpayableWithdrawal(PegChain& chain)
{
    const CAmount nPayout = COIN / 10, nFee = 5000, nTxFee = 20000;
    CMutableTransaction mtx;
    mtx.vin.push_back(CTxIn(chain.Coin(COIN)));
    mtx.vout.push_back(CTxOut(COIN - nPayout - nFee - nTxFee, CScript() << OP_TRUE));
    mtx.vout.push_back(CTxOut(nPayout + nFee, CScript() << OP_RETURN));
    SidechainWithdrawal wt;
    wt.nSidechain = THIS_SIDECHAIN;
    wt.strDestination = "not-an-address";
    wt.amount = nPayout + nFee;
    wt.mainchainFee = nFee;
    wt.hashBlindTx = CTransaction(mtx).GetHash();
    mtx.vout.push_back(CTxOut(0, wt.GetScript()));
    return MakeTransactionRef(std::move(mtx));
}

PEGBIND_BOTH_LAYOUTS(b5_rejected_refund_leaves_no_change)
{
    PegChain chain(layout, scriptCoinbase);
    const TestKey refunder;
    const CTransactionRef txW = chain.Withdrawal(COIN / 10, refunder.strAddress);
    const SidechainWithdrawal wt = WithdrawalOf(txW);
    chain.Connect(chain.Block({txW}), "withdrawal");
    const SidechainWithdrawalBundle bundle = ConnectBundleBlock(chain, "bundle");
    chain.L1BundleEvent(bundle.tx.GetHash(), 'F');
    chain.Connect(chain.Block({}, [&](CMutableTransaction& cb) {
        AddMark(cb, bundle.tx.GetHash(), true);
    }), "fail commit");
    BOOST_REQUIRE_EQUAL(WithdrawalStatus(wt), WITHDRAWAL_UNSPENT);

    CTxOut payout;
    const CTransactionRef txRefund = RefundRequestTx(chain, wt, refunder.key, payout);
    // The refund, with a coinbase that pays a coin too much
    chain.Reject(chain.Block({txRefund}, [&](CMutableTransaction& cb) {
        cb.vout.push_back(payout);
        cb.vout.push_back(CTxOut(COIN, CScript() << OP_TRUE));
    }), "bad-cb-amount", "refund + coinbase pays too much");
    BOOST_CHECK_MESSAGE(WithdrawalStatus(wt) == WITHDRAWAL_UNSPENT,
        LayoutName(layout) << ": the rejected block left the refund written (status " << WithdrawalStatus(wt) << ")");

    // The honest refund still connects
    chain.Connect(chain.Block({txRefund}, [&](CMutableTransaction& cb) { cb.vout.push_back(payout); }, true),
                  "honest refund");
    BOOST_CHECK_EQUAL(WithdrawalStatus(wt), WITHDRAWAL_SPENT);
}

PEGBIND_BOTH_LAYOUTS(b5_rejected_mark_leaves_no_change)
{
    PegChain chain(layout, scriptCoinbase);
    const CTransactionRef txW = chain.Withdrawal(COIN / 10);
    const SidechainWithdrawal wt = WithdrawalOf(txW);
    chain.Connect(chain.Block({txW}), "withdrawal");
    const SidechainWithdrawalBundle bundle = ConnectBundleBlock(chain, "bundle");
    chain.L1BundleEvent(bundle.tx.GetHash(), 'F');

    // The fail mark, in a block that also carries an unpayable withdrawal
    chain.Reject(chain.Block({UnpayableWithdrawal(chain)}, [&](CMutableTransaction& cb) {
        AddMark(cb, bundle.tx.GetHash(), true);
    }), "bad-withdrawal-unpayable", "fail mark + unpayable withdrawal");
    SidechainWithdrawalBundle row;
    BOOST_REQUIRE(HaveBundleRow(bundle, &row));
    BOOST_CHECK_MESSAGE(row.status == WITHDRAWAL_BUNDLE_CREATED,
        LayoutName(layout) << ": the rejected block left the mark written (status " << row.status << ")");
    BOOST_CHECK_EQUAL(WithdrawalStatus(wt), WITHDRAWAL_IN_BUNDLE);

    // The honest mark still connects
    chain.Connect(chain.Block({}, [&](CMutableTransaction& cb) {
        AddMark(cb, bundle.tx.GetHash(), true);
    }, true), "honest fail mark");
    BOOST_REQUIRE(HaveBundleRow(bundle, &row));
    BOOST_CHECK_EQUAL(row.status, WITHDRAWAL_BUNDLE_FAILED);
    BOOST_CHECK_EQUAL(WithdrawalStatus(wt), WITHDRAWAL_UNSPENT);
}

// Decision 2 (2026-09-29): a block that creates a bundle carries no bundle
// mark and no refund (CryptAxe's builder already never does either).
PEGBIND_BOTH_LAYOUTS(b5_bundle_block_carries_no_mark)
{
    PegChain chain(layout, scriptCoinbase);
    const CTransactionRef txW1 = chain.Withdrawal(COIN / 10);
    chain.Connect(chain.Block({txW1}), "W1");
    const CTransactionRef txW2 = chain.Withdrawal(COIN / 5);
    const auto pblockX = chain.Block({txW2});
    SidechainWithdrawalBundle b1;
    BOOST_REQUIRE(BundleOf(*pblockX, b1));
    chain.Connect(pblockX, "X: B1 + W2");

    // X+1: B1 paid out on the L1, and B2 = {W2} in the same block
    CTransactionRef txB2, txB2Data;
    BOOST_REQUIRE(CreateWithdrawalBundleTx(TipForTest()->nHeight + 1, txB2, txB2Data,
                                           true /* fReplicationCheck */, false /* fCheckUnique */));
    chain.L1BundleEvent(b1.tx.GetHash(), 'S');
    chain.Reject(chain.Block({}, [&](CMutableTransaction& cb) {
        AddMark(cb, b1.tx.GetHash(), false);
        for (const CTxOut& out : txB2Data->vout)
            cb.vout.push_back(out);
    }), "bad-bundle-block-mark", "B1 paid mark + B2");
    BOOST_CHECK(LastBundleHash() == b1.tx.GetHash());
    SidechainWithdrawalBundle row;
    BOOST_REQUIRE(HaveBundleRow(b1, &row));
    BOOST_CHECK_EQUAL(row.status, WITHDRAWAL_BUNDLE_CREATED);
    BOOST_CHECK(!psidechaintree->GetWithdrawalBundle(txB2->GetHash(), row));

    // The honest mark alone connects
    chain.Connect(chain.Block({}, [&](CMutableTransaction& cb) {
        AddMark(cb, b1.tx.GetHash(), false);
    }, true), "honest paid mark");
    BOOST_REQUIRE(HaveBundleRow(b1, &row));
    BOOST_CHECK_EQUAL(row.status, WITHDRAWAL_BUNDLE_SPENT);
}

PEGBIND_BOTH_LAYOUTS(b5_bundle_block_carries_no_refund)
{
    PegChain chain(layout, scriptCoinbase);
    const TestKey refunder;
    const CTransactionRef txW1 = chain.Withdrawal(COIN / 10, refunder.strAddress);
    const SidechainWithdrawal wt1 = WithdrawalOf(txW1);
    chain.Connect(chain.Block({txW1}), "W1");
    const SidechainWithdrawalBundle b1 = ConnectBundleBlock(chain, "B1");
    chain.L1BundleEvent(b1.tx.GetHash(), 'F');
    chain.Connect(chain.Block({}, [&](CMutableTransaction& cb) {
        AddMark(cb, b1.tx.GetHash(), true);
    }), "B1 fail commit");
    const int nFailHeight = TipForTest()->nHeight;
    const CTransactionRef txW2 = chain.Withdrawal(COIN / 5);
    chain.Connect(chain.Block({txW2}), "W2");
    while (TipForTest()->nHeight + 1 - nFailHeight < WITHDRAWAL_BUNDLE_FAIL_WAIT_PERIOD)
        chain.Connect(chain.Block(), "fail wait");

    // The builder's bundle block, plus a refund of W1
    CTxOut payout;
    const CTransactionRef txRefund = RefundRequestTx(chain, wt1, refunder.key, payout);
    const auto pblock = chain.Block({txRefund}, [&](CMutableTransaction& cb) { cb.vout.push_back(payout); });
    SidechainWithdrawalBundle b2;
    BOOST_REQUIRE(BundleOf(*pblock, b2));
    chain.Reject(pblock, "bad-bundle-block-refund", "B2 + refund of W1");
    BOOST_CHECK_EQUAL(WithdrawalStatus(wt1), WITHDRAWAL_UNSPENT);
    BOOST_CHECK(LastBundleHash() == b1.tx.GetHash());

    // The honest bundle block connects
    ConnectBundleBlock(chain, "honest B2", true);
}


// ---------------------------------------------------------------------------
// v0.2.17 builder: a refund request with a child in the mempool. The builder
// skipped a refund only when it met the refund itself; the child's package
// pulled it in as an ancestor. In a block that creates a bundle the coinbase
// then had no refund payout, the template failed its own check, and no block
// could be built while the pair sat in the mempool.
// ---------------------------------------------------------------------------
static bool ToMempool(const CTransactionRef& tx, std::string& strReason)
{
    LOCK(cs_main);
    CValidationState state;
    const bool fOk = AcceptToMemoryPool(mempool, state, tx, nullptr /* pfMissingInputs */,
                                        nullptr /* plTxnReplaced */, true /* bypass_limits */, 0 /* nAbsurdFee */);
    strReason = state.GetRejectReason();
    return fOk;
}

PEGBIND_BOTH_LAYOUTS(builder_bundle_block_skips_refund_pulled_in_by_child)
{
    PegChain chain(layout, scriptCoinbase);
    const TestKey refunder;
    const CTransactionRef txW1 = chain.Withdrawal(COIN / 10, refunder.strAddress);
    const SidechainWithdrawal wt1 = WithdrawalOf(txW1);
    chain.Connect(chain.Block({txW1}), "W1");
    const SidechainWithdrawalBundle b1 = ConnectBundleBlock(chain, "B1");
    chain.L1BundleEvent(b1.tx.GetHash(), 'F');
    chain.Connect(chain.Block({}, [&](CMutableTransaction& cb) {
        AddMark(cb, b1.tx.GetHash(), true);
    }), "B1 fail commit");
    const int nFailHeight = TipForTest()->nHeight;
    chain.Connect(chain.Block({chain.Withdrawal(COIN / 5)}), "W2");
    while (TipForTest()->nHeight + 1 - nFailHeight < WITHDRAWAL_BUNDLE_FAIL_WAIT_PERIOD)
        chain.Connect(chain.Block(), "fail wait");

    // A refund of W1 and a child spending its change, both in the mempool
    CTxOut payout;
    const CTransactionRef txRefund = RefundRequestTx(chain, wt1, refunder.key, payout);
    CMutableTransaction mtxChild;
    mtxChild.vin.push_back(CTxIn(COutPoint(txRefund->GetHash(), 0)));
    mtxChild.vout.push_back(CTxOut(txRefund->vout[0].nValue - 100000, CScript() << OP_TRUE));
    const CTransactionRef txChild = MakeTransactionRef(std::move(mtxChild));
    // The node's standardness as regtest sets it (the fixture leaves it on);
    // restored, and the mempool emptied, however the case ends
    struct Scope {
        const bool fSaved = fRequireStandard;
        Scope() { fRequireStandard = Params().RequireStandard(); }
        ~Scope() { fRequireStandard = fSaved; LOCK(cs_main); mempool.clear(); }
    } scope;
    std::string strReason;
    BOOST_REQUIRE_MESSAGE(ToMempool(txRefund, strReason), "refund: " << strReason);
    BOOST_REQUIRE_MESSAGE(ToMempool(txChild, strReason), "child: " << strReason);

    // The next block creates B2: the builder must still build it, without the refund
    CBlock block;
    std::string strError;
    const bool fBuilt = BlockAssembler(Params()).GenerateBMMBlock(block, strError, nullptr,
        std::vector<CMutableTransaction>(), uint256(), scriptCoinbase);
    BOOST_CHECK_MESSAGE(fBuilt, LayoutName(layout) << ": no block template: " << strError);
    if (fBuilt) {
        SidechainWithdrawalBundle b2;
        BOOST_CHECK(BundleOf(block, b2));
        for (const CTransactionRef& tx : block.vtx)
            BOOST_CHECK_MESSAGE(tx->GetHash() != txRefund->GetHash() && tx->GetHash() != txChild->GetHash(),
                                LayoutName(layout) << ": the bundle block carries the refund or its child");
    }
}


// ---------------------------------------------------------------------------
// v0.2.17 B1: a "failed" or "paid" mark only for the bundle that is pending
// (the pointer's bundle, status CREATED), and one mark per block. Before, a
// mark could name any bundle we hold: an old failed bundle marked failed again
// reset its withdrawals to UNSPENT while they sat in the pending bundle, so
// they could be refunded or bundled again: paid twice.
// ---------------------------------------------------------------------------
PEGBIND_BOTH_LAYOUTS(b1_mark_only_for_pending_bundle)
{
    PegChain chain(layout, scriptCoinbase);
    const TwoBundles r = BuildTwoBundles(chain);   // B1 failed, B2 = {W1, W2} pending
    BOOST_REQUIRE_EQUAL(WithdrawalStatus(r.wt1), WITHDRAWAL_IN_BUNDLE);

    chain.Reject(chain.Block({}, [&](CMutableTransaction& cb) {
        AddMark(cb, r.b1.tx.GetHash(), true);
    }), "bad-bundle-mark-not-pending", "B1 marked failed again");
    BOOST_CHECK_MESSAGE(WithdrawalStatus(r.wt1) == WITHDRAWAL_IN_BUNDLE,
        LayoutName(layout) << ": W1 left the pending bundle (status " << WithdrawalStatus(r.wt1) << ")");
    chain.L1BundleEvent(r.b1.tx.GetHash(), 'S');
    chain.Reject(chain.Block({}, [&](CMutableTransaction& cb) {
        AddMark(cb, r.b1.tx.GetHash(), false);
    }, true), "bad-bundle-mark-not-pending", "B1 marked paid");
    SidechainWithdrawalBundle row;
    BOOST_REQUIRE(HaveBundleRow(r.b1, &row));
    BOOST_CHECK_EQUAL(row.status, WITHDRAWAL_BUNDLE_FAILED);

    // B2 paid; a second mark for it is not for a pending bundle either
    chain.L1BundleEvent(r.b2.tx.GetHash(), 'S');
    chain.Connect(chain.Block({}, [&](CMutableTransaction& cb) {
        AddMark(cb, r.b2.tx.GetHash(), false);
    }, true), "B2 paid");
    chain.Reject(chain.Block({}, [&](CMutableTransaction& cb) {
        AddMark(cb, r.b2.tx.GetHash(), true);
    }, true), "bad-bundle-mark-not-pending", "B2 marked failed after paid");
    BOOST_REQUIRE(HaveBundleRow(r.b2, &row));
    BOOST_CHECK_EQUAL(row.status, WITHDRAWAL_BUNDLE_SPENT);
    BOOST_CHECK_EQUAL(WithdrawalStatus(r.wt1), WITHDRAWAL_SPENT);
}

PEGBIND_BOTH_LAYOUTS(b1_one_mark_per_block)
{
    PegChain chain(layout, scriptCoinbase);
    chain.Connect(chain.Block({chain.Withdrawal(COIN / 10)}), "withdrawal");
    const SidechainWithdrawalBundle bundle = ConnectBundleBlock(chain, "bundle");
    chain.L1BundleEvent(bundle.tx.GetHash(), 'F');
    chain.L1BundleEvent(bundle.tx.GetHash(), 'S');
    chain.Reject(chain.Block({}, [&](CMutableTransaction& cb) {
        AddMark(cb, bundle.tx.GetHash(), true);
        cb.vout.push_back(CTxOut(0, GenerateWithdrawalBundleSpentCommit(bundle.tx.GetHash())));
    }), "bad-bundle-mark-duplicate", "failed and paid in one block");
    SidechainWithdrawalBundle row;
    BOOST_REQUIRE(HaveBundleRow(bundle, &row));
    BOOST_CHECK_EQUAL(row.status, WITHDRAWAL_BUNDLE_CREATED);
}

// ---------------------------------------------------------------------------
// v0.2.17 B2: a bundle must be new. Only the builder refused a bundle whose
// tx hash we already hold; the checking code accepted it and overwrote the
// old row (a failed or paid bundle) under both keys.
// ---------------------------------------------------------------------------
PEGBIND_BOTH_LAYOUTS(b2_bundle_must_be_new)
{
    PegChain chain(layout, scriptCoinbase);
    const CTransactionRef txW = chain.Withdrawal(COIN / 10);
    const SidechainWithdrawal wt = WithdrawalOf(txW);
    chain.Connect(chain.Block({txW}), "withdrawal");
    const SidechainWithdrawalBundle bundle = ConnectBundleBlock(chain, "X");
    chain.L1BundleEvent(bundle.tx.GetHash(), 'F');
    chain.Connect(chain.Block({}, [&](CMutableTransaction& cb) {
        AddMark(cb, bundle.tx.GetHash(), true);
    }), "X failed");
    const int nFailHeight = TipForTest()->nHeight;
    while (TipForTest()->nHeight + 1 - nFailHeight < WITHDRAWAL_BUNDLE_FAIL_WAIT_PERIOD) {
        const auto pblock = chain.Block();
        SidechainWithdrawalBundle none;
        BOOST_REQUIRE(!BundleOf(*pblock, none)); // the builder will not repeat X
        chain.Connect(pblock, "fail wait");
    }

    // X again, its own record carried by a block maker without the builder's check: still not new (B2)
    SidechainWithdrawalBundle again = bundle;
    again.status = WITHDRAWAL_BUNDLE_CREATED;
    chain.Reject(chain.Block({}, [&](CMutableTransaction& cb) {
        cb.vout.push_back(CTxOut(0, again.GetScript()));
    }), "bad-bundle-not-new", "X again");
    SidechainWithdrawalBundle row;
    BOOST_REQUIRE(HaveBundleRow(bundle, &row));
    BOOST_CHECK_EQUAL(row.status, WITHDRAWAL_BUNDLE_FAILED);
    BOOST_CHECK_EQUAL(WithdrawalStatus(wt), WITHDRAWAL_UNSPENT);

    // RQ-1: the same rows now rebuild a DIFFERENT bundle - its nLockTime follows the failed X - so the retry is new,
    // and the block that carries it connects (before RQ-1 it was byte-identical to X and refused for good)
    CTransactionRef txRetry, txRetryData;
    BOOST_REQUIRE(CreateWithdrawalBundleTx(TipForTest()->nHeight + 1, txRetry, txRetryData,
                                           true /* fReplicationCheck */, true /* fCheckUnique */));
    BOOST_CHECK(txRetry->GetHash() != bundle.tx.GetHash());
    BOOST_CHECK_EQUAL(txRetry->nLockTime, WithdrawalBundleLockTime(bundle.tx.GetHash()));
    BOOST_CHECK(txRetry->vout == bundle.tx.vout);   // same rows, same outputs: only the nLockTime differs
    // the same retry rebuilt at another height after the same previous bundle is the same bundle (a reorg rebuild
    // reproduces the m6id already on the L1)
    CTransactionRef txRetry2, txRetry2Data;
    BOOST_REQUIRE(CreateWithdrawalBundleTx(TipForTest()->nHeight + 7, txRetry2, txRetry2Data,
                                           true /* fReplicationCheck */, true /* fCheckUnique */));
    BOOST_CHECK(txRetry2->GetHash() == txRetry->GetHash());
    // ... and the builder now makes it by itself (before RQ-1 it refused it as not unique and waited for good)
    const auto pblockRetry = chain.Block();
    SidechainWithdrawalBundle retry;
    BOOST_REQUIRE(BundleOf(*pblockRetry, retry));
    BOOST_CHECK(retry.tx.GetHash() == txRetry->GetHash());
    chain.Connect(pblockRetry, "RQ-1 retry");
    BOOST_CHECK(LastBundleHash() == txRetry->GetHash());
    BOOST_CHECK_EQUAL(WithdrawalStatus(wt), WITHDRAWAL_IN_BUNDLE);
}

// RQ-1: the lock time is a function of the previous bundle only - 0 with none, below 500,000,000 (a height) always
BOOST_AUTO_TEST_CASE(rq1_bundle_lock_time)
{
    BOOST_CHECK_EQUAL(WithdrawalBundleLockTime(uint256()), 0U);
    for (int i = 0; i < 100; i++) {
        const uint256 h = GetRandHash();
        BOOST_CHECK(WithdrawalBundleLockTime(h) < 500000000U);
        BOOST_CHECK_EQUAL(WithdrawalBundleLockTime(h), WithdrawalBundleLockTime(h));
    }
    const uint256 a = uint256S("0000000000000000000000000000000000000000000000000000000000000001");
    BOOST_CHECK_EQUAL(WithdrawalBundleLockTime(a), 1U);
}

// ---------------------------------------------------------------------------
// v0.2.17 B3 + D1: a mark is checked with the L1 as of the block's own L1
// block, from the L1 block of the FreeBank block that created the bundle. The
// bundle's outcome is its LAST event there. Three answers: the events say so
// (accept), they say otherwise (reject for good, no penalty), no answer (wait:
// not accepted, not marked failed; the same block connects once the L1 can
// answer). Before, the node asked "has this ever failed / been paid" as of its
// own L1 tip, and "no answer" was retried like a bad block.
// ---------------------------------------------------------------------------
PEGBIND_BOTH_LAYOUTS(b3_mark_checked_as_of_block_l1)
{
    PegChain chain(layout, scriptCoinbase);
    chain.Connect(chain.Block({chain.Withdrawal(COIN / 10)}), "withdrawal");
    const SidechainWithdrawalBundle bundle = ConnectBundleBlock(chain, "bundle");
    const uint256 hashStart = TipForTest()->hashMainBlock; // the bundle block's L1 block
    L1WithdrawalEvent ev;
    ev.m6id = BundleM6id(bundle.tx);

    // A block whose own L1 block is hashE, carrying a mark
    auto Marked = [&](bool fFailed, int nE) {
        CBlock block = *chain.Block({}, [&](CMutableTransaction& cb) {
            cb.vout.push_back(CTxOut(0, fFailed ? GenerateWithdrawalBundleFailCommit(bundle.tx.GetHash())
                                                : GenerateWithdrawalBundleSpentCommit(bundle.tx.GetHash())));
        }, true);
        block.hashMainchainBlock = ArithToUint256(arith_uint256(0xe000 + nE));
        return PegChain::Reseal(block);
    };
    auto Window = [&](int nE, const std::string& strEvents) {
        L1PegEvents events;
        for (char c : strEvents) { ev.status = c; events.vWithdrawal.push_back(ev); }
        chain.oracle.mapWindowEvents[std::make_pair(hashStart, ArithToUint256(arith_uint256(0xe000 + nE)))] =
            std::make_pair(L1Answer::YES, events);
    };

    // Proposed only: neither mark
    Window(1, "U");
    chain.Reject(Marked(true, 1), "bad-bundle-mark-l1", "failed, L1 says proposed");
    Window(2, "U");
    chain.Reject(Marked(false, 2), "bad-bundle-mark-l1", "paid, L1 says proposed");
    // D1: failed, proposed again, paid: the last event decides
    Window(3, "UFUS");
    chain.Reject(Marked(true, 3), "bad-bundle-mark-l1", "failed, L1's last event is paid");
    // No answer yet: wait
    const auto pblockWait = Marked(true, 4);
    const CBlockIndex* const pindexTip = TipForTest();
    BOOST_CHECK(!chain.Process(pblockWait).empty());
    BOOST_CHECK(TipForTest() == pindexTip);
    BOOST_CHECK_MESSAGE(!BlockFailedForTest(pblockWait->GetHash()), LayoutName(layout) << ": no answer marked the block failed");
    SidechainWithdrawalBundle row;
    BOOST_REQUIRE(HaveBundleRow(bundle, &row));
    BOOST_CHECK_EQUAL(row.status, WITHDRAWAL_BUNDLE_CREATED);
    // The L1 answers "failed": the same block connects
    Window(4, "UF");
    chain.Connect(pblockWait, "failed, L1 says failed");
    BOOST_REQUIRE(HaveBundleRow(bundle, &row));
    BOOST_CHECK_EQUAL(row.status, WITHDRAWAL_BUNDLE_FAILED);
}

PEGBIND_BOTH_LAYOUTS(b3_paid_mark_last_event)
{
    PegChain chain(layout, scriptCoinbase);
    chain.Connect(chain.Block({chain.Withdrawal(COIN / 10)}), "withdrawal");
    const SidechainWithdrawalBundle bundle = ConnectBundleBlock(chain, "bundle");
    L1WithdrawalEvent ev;
    ev.m6id = BundleM6id(bundle.tx);
    L1PegEvents events;
    for (char c : std::string("UFUS")) { ev.status = c; events.vWithdrawal.push_back(ev); }
    CBlock block = *chain.Block({}, [&](CMutableTransaction& cb) {
        AddMark(cb, bundle.tx.GetHash(), false);
    });
    block.hashMainchainBlock = ArithToUint256(arith_uint256(0xe0e0));
    chain.oracle.mapWindowEvents[std::make_pair(TipForTest()->hashMainBlock, block.hashMainchainBlock)] =
        std::make_pair(L1Answer::YES, events);
    chain.Connect(PegChain::Reseal(block), "paid, L1's last event is paid");
    SidechainWithdrawalBundle row;
    BOOST_REQUIRE(HaveBundleRow(bundle, &row));
    BOOST_CHECK_EQUAL(row.status, WITHDRAWAL_BUNDLE_SPENT);
}

// ---------------------------------------------------------------------------
// v0.2.17 B4: blocks that are bad in the bundle section are rejected (marked
// failed), not retried forever as if the node had a database error.
// ---------------------------------------------------------------------------
PEGBIND_BOTH_LAYOUTS(b4_bad_bundle_blocks_rejected)
{
    PegChain chain(layout, scriptCoinbase);

    // A withdrawal with no burn behind it
    {
        CMutableTransaction mtx;
        mtx.vin.push_back(CTxIn(chain.Coin(COIN)));
        mtx.vout.push_back(CTxOut(COIN - 20000, CScript() << OP_TRUE));
        SidechainWithdrawal wt;
        wt.nSidechain = THIS_SIDECHAIN;
        wt.strDestination = L1_P2PKH_REGTEST;
        wt.amount = COIN / 10;
        wt.mainchainFee = 5000;
        wt.hashBlindTx = CTransaction(mtx).GetHash();
        mtx.vout.push_back(CTxOut(0, wt.GetScript()));
        chain.Reject(chain.Block({MakeTransactionRef(std::move(mtx))}), "bad-withdrawal-burn", "withdrawal without a burn");
    }

    // A second copy of the pending bundle while it is pending
    const CTransactionRef txW = chain.Withdrawal(COIN / 10);
    chain.Connect(chain.Block({txW}), "withdrawal");
    const auto pblockX = chain.Block();
    SidechainWithdrawalBundle bundle;
    BOOST_REQUIRE(BundleOf(*pblockX, bundle));
    chain.Connect(pblockX, "X");
    chain.Reject(chain.Block({}, [&](CMutableTransaction& cb) {
        for (size_t i = 0; i < pblockX->vtx[0]->vout.size(); i++) {
            std::vector<unsigned char> vch;
            if (pblockX->vtx[0]->vout[i].scriptPubKey.IsSidechainObj(vch))
                cb.vout.push_back(pblockX->vtx[0]->vout[i]);
        }
    }), "bad-bundle-still-pending", "a bundle while one is pending");
    BOOST_CHECK(LastBundleHash() == bundle.tx.GetHash());
}


// ---------------------------------------------------------------------------
// v0.2.17 C1: the BMM check has three answers. Yes: E carries the bid, E is on
// the L1's main chain (our list of L1 blocks) and the coinbase names E's
// parent. No: the L1 has processed E and it carries no bid or another one, or
// the coinbase names another parent: the block is invalid for good, with
// CryptAxe's scores. Can't tell: the enforcer has not processed E or does not
// answer, or E is not (yet) in our list: state.Error, so the block is neither
// stored nor marked and the peer is not penalised. Before, "can't tell" from
// the enforcer cost the peer a point each time, and E missing from our list
// marked an honest block invalid for good (bad-mc-prev, 25 points).
// ---------------------------------------------------------------------------

static std::string BmmVerdict(const CBlock& block)
{
    CValidationState state;
    if (CheckBlockBMM(block, state))
        return "yes";
    int nDoS = 0;
    if (state.IsInvalid(nDoS))
        return strprintf("no:%s:%d%s", state.GetRejectReason(), nDoS, state.CorruptionPossible() ? ":corruption" : "");
    return "cant-tell";
}

BOOST_AUTO_TEST_CASE(c1_bmm_three_answers)
{
    TestL1Oracle oracle;
    const uint256 hashG = ArithToUint256(arith_uint256(0xa0)), hashP = ArithToUint256(arith_uint256(0xa1)),
                  hashE = ArithToUint256(arith_uint256(0xa2)), hashE2 = ArithToUint256(arith_uint256(0xa3));
    MainCacheScope cache({hashG, hashP, hashE});
    oracle.mapTime[hashE] = 1790000000;
    oracle.mapTime[hashE2] = 1790000600;

    int nBlock = 0;
    auto Block = [&](const uint256& hashMain, const uint256& hashPrevMain) {
        CBlock block;
        block.hashPrevBlock = ArithToUint256(arith_uint256(0x5c));
        block.hashMainchainBlock = hashMain;
        block.nTime = oracle.mapTime.count(hashMain) ? oracle.mapTime[hashMain] : 0; // v0.2.19 (7c)
        block.hashMerkleRoot = ArithToUint256(arith_uint256(0xb000 + ++nBlock)); // h*, and a fresh block hash
        CMutableTransaction cb;
        cb.vin.resize(1);
        cb.vin[0].prevout.SetNull();
        cb.vout.push_back(CTxOut(0, GeneratePrevBlockCommit(hashPrevMain, block.hashPrevBlock)));
        block.vtx.push_back(MakeTransactionRef(std::move(cb)));
        return block;
    };

    // Yes
    CBlock block = Block(hashE, hashP);
    oracle.mapBmm[std::make_pair(hashE, BMMCommitment(block))] = L1Answer::YES;
    BOOST_CHECK_EQUAL(BmmVerdict(block), "yes");

    // No: E carries no bid or another one
    block = Block(hashE, hashP);
    oracle.mapBmm[std::make_pair(hashE, BMMCommitment(block))] = L1Answer::NO;
    BOOST_CHECK_EQUAL(BmmVerdict(block), "no:bad-bmm:10");

    // No: the coinbase names another parent of E
    block = Block(hashE, hashG);
    oracle.mapBmm[std::make_pair(hashE, BMMCommitment(block))] = L1Answer::YES;
    BOOST_CHECK_EQUAL(BmmVerdict(block), "no:bad-mc-prev:25");

    // Can't tell: the enforcer has not processed E, or does not answer
    block = Block(hashE, hashP);
    oracle.mapBmm[std::make_pair(hashE, BMMCommitment(block))] = L1Answer::UNKNOWN;
    BOOST_CHECK_EQUAL(BmmVerdict(block), "cant-tell");

    // Can't tell: E carries the bid but is not in our list yet
    block = Block(hashE2, hashE);
    oracle.mapBmm[std::make_pair(hashE2, BMMCommitment(block))] = L1Answer::YES;
    BOOST_CHECK_EQUAL(BmmVerdict(block), "cant-tell");
    // ... and passes once the list has it
    bmmCache.ReplaceMainBlockCache({hashG, hashP, hashE, hashE2});
    BOOST_CHECK_EQUAL(BmmVerdict(block), "yes");

    // No: the prevBlock commit is missing (wrong in itself)
    block = Block(hashE, hashP);
    oracle.mapBmm[std::make_pair(hashE, BMMCommitment(block))] = L1Answer::YES;
    {
        CMutableTransaction cb(*block.vtx[0]);
        cb.vout.clear();
        block.vtx[0] = MakeTransactionRef(std::move(cb));
    }
    BOOST_CHECK_EQUAL(BmmVerdict(block), "no:no-prev-commit:100");

    // During -reindex / -loadblock / replay an L1 block missing from the list
    // is refreshed for, and judged by its height (gram-notes release, inbox
    // note 2026-10-27; replay_l1_behind_or_side_branch below). With no L1 to
    // refresh from, it can't tell: nothing is marked.
    block = Block(ArithToUint256(arith_uint256(0xa9)), hashE);
    const bool fReindexSaved = fReindex;
    const int nTriesSaved = g_nImportL1WaitTries;
    fReindex = true;
    g_nImportL1WaitTries = 1;
    BOOST_CHECK_EQUAL(BmmVerdict(block), "cant-tell");
    g_nImportL1WaitTries = nTriesSaved;
    fReindex = fReindexSaved;
}

// ---------------------------------------------------------------------------
// v0.2.19 (7c, consensus): a block's time is the header time of the L1 block
// that carries its bid. The bid commits only the merkle root and the coinbase
// commits the parent, version and bundle, so nothing bound nTime: a copy of a
// block with another time was a second valid block on the same bid. Both
// producers already copy the L1 block's time. The check runs even for a hash
// on the verified-BMM list (kept on disk, so filled by older versions too),
// and asks the L1 once per L1 block.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(c7c_block_time_is_its_l1_blocks)
{
    TestL1Oracle oracle;
    const uint256 hashG = ArithToUint256(arith_uint256(0xc0)), hashP = ArithToUint256(arith_uint256(0xc1)),
                  hashE = ArithToUint256(arith_uint256(0xc2)), hashE2 = ArithToUint256(arith_uint256(0xc3));
    MainCacheScope cache({hashG, hashP, hashE, hashE2});
    const uint32_t nTimeE = 1790001000, nTimeE2 = 1790001600;
    oracle.mapTime[hashE] = nTimeE;

    int nBlock = 0;
    auto Block = [&](const uint256& hashMain, const uint256& hashPrevMain, uint32_t nTime) {
        CBlock block;
        block.hashPrevBlock = ArithToUint256(arith_uint256(0x7c));
        block.hashMainchainBlock = hashMain;
        block.hashMerkleRoot = ArithToUint256(arith_uint256(0xc000 + ++nBlock));
        block.nTime = nTime;
        CMutableTransaction cb;
        cb.vin.resize(1);
        cb.vin[0].prevout.SetNull();
        cb.vout.push_back(CTxOut(0, GeneratePrevBlockCommit(hashPrevMain, block.hashPrevBlock)));
        block.vtx.push_back(MakeTransactionRef(std::move(cb)));
        oracle.mapBmm[std::make_pair(hashMain, BMMCommitment(block))] = L1Answer::YES;
        return block;
    };

    // Yes: the block's time is E's
    const CBlock block = Block(hashE, hashP, nTimeE);
    BOOST_CHECK_EQUAL(BmmVerdict(block), "yes");

    // No: a copy of it with another time, on the same bid in the same E
    CBlock copy = block;
    copy.nTime = nTimeE + 1;
    BOOST_CHECK(copy.GetHash() != block.GetHash());
    BOOST_CHECK_EQUAL(BmmVerdict(copy), "no:bad-bmm-time:10");
    copy.nTime = nTimeE - 1;
    BOOST_CHECK_EQUAL(BmmVerdict(copy), "no:bad-bmm-time:10");

    // No, even with its hash on the verified-BMM list (a v0.2.18 node put it there)
    copy.nTime = nTimeE + 2;
    bmmCache.CacheVerifiedBMM(copy.GetHash());
    BOOST_CHECK_EQUAL(BmmVerdict(copy), "no:bad-bmm-time:10");

    // Can't tell: the L1 cannot give E2's time yet; then it can
    const CBlock block2 = Block(hashE2, hashE, nTimeE2);
    BOOST_CHECK_EQUAL(BmmVerdict(block2), "cant-tell");
    oracle.mapTime[hashE2] = nTimeE2;
    BOOST_CHECK_EQUAL(BmmVerdict(block2), "yes");

    // E's time is asked once: further checks on E come from the cache
    const int nCalls = oracle.nTimeCalls;
    BOOST_CHECK_EQUAL(BmmVerdict(Block(hashE, hashP, nTimeE)), "yes");
    BOOST_CHECK_EQUAL(BmmVerdict(Block(hashE, hashP, nTimeE + 5)), "no:bad-bmm-time:10");
    BOOST_CHECK_EQUAL(oracle.nTimeCalls, nCalls);

    // A copy with another parent: before S5X-2 the one header field 7c left free, its (E, h*) pair was known and only
    // the coinbase refused it. Now the parent is in the commitment (BMMCommitment), so the copy carries a commitment E
    // doesn't: the L1 is asked once, answers no (E carries only the honest bid), and the copy is refused as bad-bmm
    // before its time is asked.
    CBlock copyPrev = block;
    copyPrev.hashPrevBlock = ArithToUint256(arith_uint256(0x7d));
    BOOST_CHECK(BMMCommitment(copyPrev) != BMMCommitment(block));
    oracle.mapBmm[std::make_pair(hashE, BMMCommitment(copyPrev))] = L1Answer::NO;
    const int nBmm = oracle.nBmmCalls, nTime = oracle.nTimeCalls;
    BOOST_CHECK_EQUAL(BmmVerdict(copyPrev), "no:bad-bmm:10");
    BOOST_CHECK_EQUAL(oracle.nBmmCalls, nBmm + 1);
    BOOST_CHECK_EQUAL(oracle.nTimeCalls, nTime);
}


// ---------------------------------------------------------------------------
// v0.2.17, decisions 2026-09-29 after the area-2 review. A payment on the L1
// is final: submitted, paid, proposed again, failed still counts as paid (the
// "last event" rule counted it failed: its withdrawals spendable again after
// the L1 paid them). The builder decides marks exactly as the check does.
// ---------------------------------------------------------------------------
PEGBIND_BOTH_LAYOUTS(d1_paid_is_final_and_builder_agrees)
{
    PegChain chain(layout, scriptCoinbase);
    const CTransactionRef txW = chain.Withdrawal(COIN / 10);
    chain.Connect(chain.Block({txW}), "withdrawal");
    const SidechainWithdrawalBundle bundle = ConnectBundleBlock(chain, "bundle");
    const uint256 hashB = bundle.tx.GetHash();
    auto MarkIn = [](const CBlock& block, uint256& hash, bool& fFailed) {
        for (const CTxOut& out : block.vtx[0]->vout) {
            if (out.scriptPubKey.IsWithdrawalBundleFailCommit(hash)) { fFailed = true; return true; }
            if (out.scriptPubKey.IsWithdrawalBundleSpentCommit(hash)) { fFailed = false; return true; }
        }
        return false;
    };
    uint256 hash;
    bool fFailed = false;

    // Failed, then proposed again: neither mark from the builder
    chain.L1BundleEvent(hashB, 'U');
    chain.L1BundleEvent(hashB, 'F');
    chain.L1BundleEvent(hashB, 'U');
    BOOST_CHECK_MESSAGE(!MarkIn(*chain.Block(), hash, fFailed), LayoutName(layout) << ": the builder marked a bundle proposed again");
    chain.Reject(chain.Block({}, [&](CMutableTransaction& cb) { AddMark(cb, hashB, true); }),
                 "bad-bundle-mark-l1", "failed mark, last event proposed again");

    // Paid, then proposed again and failed: paid
    chain.L1BundleEvent(hashB, 'S');
    chain.L1BundleEvent(hashB, 'U');
    chain.L1BundleEvent(hashB, 'F');
    chain.Reject(chain.Block({}, [&](CMutableTransaction& cb) { AddMark(cb, hashB, true); }, true),
                 "bad-bundle-mark-l1", "failed mark after the L1 paid");
    const auto pblock = chain.Block({}, nullptr, true);
    BOOST_REQUIRE_MESSAGE(MarkIn(*pblock, hash, fFailed), LayoutName(layout) << ": the builder did not mark the paid bundle");
    BOOST_CHECK(hash == hashB && !fFailed);
    chain.Connect(pblock, "the builder's paid mark");
    SidechainWithdrawalBundle row;
    BOOST_REQUIRE(HaveBundleRow(bundle, &row));
    BOOST_CHECK_EQUAL(row.status, WITHDRAWAL_BUNDLE_SPENT);
    BOOST_CHECK_EQUAL(WithdrawalStatus(WithdrawalOf(txW)), WITHDRAWAL_SPENT);
}

// If the L1 block of the bundle's own block is not an ancestor of the mark's
// L1 block, the whole L1 history is asked instead of waiting for ever.
PEGBIND_BOTH_LAYOUTS(b3_window_falls_back_to_whole_history)
{
    PegChain chain(layout, scriptCoinbase);
    chain.Connect(chain.Block({chain.Withdrawal(COIN / 10)}), "withdrawal");
    // The bundle's block names L1 block S
    const uint256 hashS = ArithToUint256(arith_uint256(0xc0));
    CBlock blockX = *chain.Block();
    SidechainWithdrawalBundle bundle;
    BOOST_REQUIRE(BundleOf(blockX, bundle));
    blockX.hashMainchainBlock = hashS;
    chain.Connect(PegChain::Reseal(blockX), "bundle, L1 block S");

    CBlock block = *chain.Block({}, [&](CMutableTransaction& cb) { AddMark(cb, bundle.tx.GetHash(), true); });
    block.hashMainchainBlock = ArithToUint256(arith_uint256(0xe0f0));
    L1PegEvents events;
    L1WithdrawalEvent ev;
    ev.m6id = BundleM6id(bundle.tx);
    ev.status = 'F';
    events.vWithdrawal.push_back(ev);
    // S is not an ancestor of the mark's L1 block; the whole history says failed
    chain.oracle.mapWindowEvents[std::make_pair(hashS, block.hashMainchainBlock)] = std::make_pair(L1Answer::NO, L1PegEvents());
    chain.oracle.mapWindowEvents[std::make_pair(uint256(), block.hashMainchainBlock)] = std::make_pair(L1Answer::YES, events);
    // v0.2.18 L1-order rule: the mark's L1 block must sit above S in our list
    // of L1 main-chain blocks.
    MainCacheScope l1({hashS, block.hashMainchainBlock});
    chain.Connect(PegChain::Reseal(block), "failed mark via the whole history");
}

// ---------------------------------------------------------------------------
// v0.2.17, decision 2026-09-29: a new bundle's record must be the one the node
// builds itself. Only the tx was compared: a record listing W1 twice and
// leaving out W2 (equal L1 fees, so the encoded fee still adds up) connected;
// the L1 would pay W2 while W2 stayed spendable here. Junk in the record's last
// bytes (status, heights; producers before v0.2.15) is still accepted and the
// bundle stored as pending.
// ---------------------------------------------------------------------------
PEGBIND_BOTH_LAYOUTS(bundle_record_must_match_replica)
{
    PegChain chain(layout, scriptCoinbase);
    const CTransactionRef txW1 = chain.Withdrawal(COIN / 10), txW2 = chain.Withdrawal(COIN / 5);
    const SidechainWithdrawal wt1 = WithdrawalOf(txW1), wt2 = WithdrawalOf(txW2);
    BOOST_REQUIRE_EQUAL(wt1.mainchainFee, wt2.mainchainFee);
    chain.Connect(chain.Block({txW1, txW2}), "W1 + W2");
    const auto pblock = chain.Block();
    SidechainWithdrawalBundle bundle;
    BOOST_REQUIRE(BundleOf(*pblock, bundle));
    BOOST_REQUIRE_EQUAL(bundle.vWithdrawalID.size(), 2U);

    auto WithRecord = [&](const SidechainWithdrawalBundle& record, bool fDistinct) {
        CBlock block = *chain.Block({}, nullptr, fDistinct);
        CMutableTransaction cb(*block.vtx[0]);
        for (CTxOut& out : cb.vout) {
            std::vector<unsigned char> vch;
            if (out.scriptPubKey.IsSidechainObj(vch))
                out.scriptPubKey = record.GetScript();
        }
        block.vtx[0] = MakeTransactionRef(std::move(cb));
        return PegChain::Reseal(block);
    };

    SidechainWithdrawalBundle twice = bundle;
    const uint256 idKeep = twice.vWithdrawalID[0];
    twice.vWithdrawalID = {idKeep, idKeep};
    chain.Reject(WithRecord(twice, false), "bad-bundle-invalid", "a record listing one withdrawal twice");
    BOOST_CHECK(LastBundleHash().IsNull());

    SidechainWithdrawalBundle junk = bundle;
    junk.status = WITHDRAWAL_BUNDLE_FAILED;
    junk.nFailHeight = 12345;
    const auto pblockJunk = WithRecord(junk, true);
    chain.Connect(pblockJunk, "a record with junk in its last bytes");
    SidechainWithdrawalBundle row;
    BOOST_REQUIRE(HaveBundleRow(bundle, &row));
    BOOST_CHECK_EQUAL(row.status, WITHDRAWAL_BUNDLE_CREATED);
    BOOST_CHECK_EQUAL(row.nFailHeight, 0);
    BOOST_CHECK_EQUAL(WithdrawalStatus(wt1), WITHDRAWAL_IN_BUNDLE);
    BOOST_CHECK_EQUAL(WithdrawalStatus(wt2), WITHDRAWAL_IN_BUNDLE);
}


// ---------------------------------------------------------------------------
// v0.2.17 C3: the BMM scan records an L1 block as checked only after a
// definite answer for every bid. It recorded it after every scan, so a bid won
// while the enforcer did not answer was never connected: paid, no block.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(c3_scan_marks_checked_only_on_an_answer)
{
    TestL1Oracle oracle;
    const uint256 hashT = ArithToUint256(arith_uint256(0xc30)), hashU = ArithToUint256(arith_uint256(0xc31));
    // Our bid was made on L1 tip T; U, T's child and the new L1 tip, may carry it
    MainCacheScope cache({hashT, hashU});
    CBlock bid;
    bid.vtx.push_back(MakeTransactionRef(CMutableTransaction()));
    bid.hashMerkleRoot = ArithToUint256(arith_uint256(0xc3b));
    BOOST_REQUIRE(bmmCache.StoreBMMBlock(bid));
    bmmCache.StorePrevBlockBMMCreated(hashT);
    oracle.mapBmm[std::make_pair(hashT, BMMCommitment(bid))] = L1Answer::NO;

    auto Scan = [&]() {
        SidechainClient client;
        std::string strError;
        uint256 hashCreated, hashConnected, hashConnectedRoot, txid;
        int nTxn = 0;
        CAmount nFees = 0;
        client.RefreshBMM(0, strError, hashCreated, hashConnected, hashConnectedRoot, txid, nTxn, nFees,
                          false /* fCreateNew */, uint256());
    };

    // The L1 cannot answer about U: U is not recorded as checked, and the bid
    // block is kept for the next scan
    oracle.mapBmm[std::make_pair(hashU, BMMCommitment(bid))] = L1Answer::UNKNOWN;
    Scan();
    BOOST_CHECK(bmmCache.MainBlockChecked(hashT));
    BOOST_CHECK_MESSAGE(!bmmCache.MainBlockChecked(hashU), "an unanswered L1 block was recorded as checked");
    CBlock kept;
    BOOST_CHECK_MESSAGE(bmmCache.GetBMMBlock(BMMCommitment(bid), kept), "the bid block was dropped before the L1 answered");

    // The L1 answers no: U is checked, and the bids made on T go
    oracle.mapBmm[std::make_pair(hashU, BMMCommitment(bid))] = L1Answer::NO;
    Scan();
    BOOST_CHECK(bmmCache.MainBlockChecked(hashU));
    BOOST_CHECK(!bmmCache.GetBMMBlock(BMMCommitment(bid), kept));
    bmmCache.ClearBMMBlocks();
}


// ---------------------------------------------------------------------------
// v0.2.17 C2: an L1 that reports a lower tip on the same chain (a restored or
// resyncing enforcer) is behind, not reorged: the cache of L1 blocks is kept.
// It was handled as a reorg: the cached blocks above were popped and the
// FreeBank blocks anchored in them thrown away.
// ---------------------------------------------------------------------------
struct FakeL1Client : public L1Client {
    std::vector<uint256> vChain; // the L1 chain from genesis, as this client reports it
    FakeL1Client() { SetL1ClientForTest(this); }
    ~FakeL1Client() { SetL1ClientForTest(nullptr); }
    bool GetBlockCount(int& nBlocks) override { nBlocks = (int)vChain.size() - 1; return !vChain.empty(); }
    bool GetBlockHash(int nHeight, uint256& hashBlock) override
    {
        if (nHeight < 0 || nHeight >= (int)vChain.size()) return false;
        hashBlock = vChain[nHeight];
        return true;
    }
    // Headers the L1 knows beyond its chain (side branches), and header times (replay fix tests)
    std::map<uint256, int> mapHeight;
    std::map<uint256, uint32_t> mapHeaderTime;
    bool GetBlockHeight(const uint256& hashBlock, int& nHeight) override
    {
        for (size_t h = 0; h < vChain.size(); h++)
            if (vChain[h] == hashBlock) { nHeight = (int)h; return true; }
        auto it = mapHeight.find(hashBlock);
        if (it == mapHeight.end()) return false;
        nHeight = it->second;
        return true;
    }
    bool GetBlockTime(const uint256& hashBlock, uint32_t& nTime) override
    {
        auto it = mapHeaderTime.find(hashBlock);
        if (it == mapHeaderTime.end()) return false;
        nTime = it->second;
        return true;
    }
    bool GetAncestorHashes(const uint256& hashBlock, int nHeight, uint32_t nMax, std::vector<uint256>& vHash) override
    {
        vHash.clear();
        if (nHeight < 0 || nHeight >= (int)vChain.size() || vChain[nHeight] != hashBlock) return false;
        for (int h = nHeight; h >= 0 && vHash.size() < nMax; h--)
            vHash.push_back(vChain[h]);
        return true;
    }
    bool BroadcastWithdrawalBundle(const std::string&) override { return false; }
    std::vector<SidechainDeposit> UpdateDeposits(const uint256&, const uint32_t) override { return vDepositsToReport; }
    bool VerifyDeposit(const uint256&, const uint256&, const int) override { return false; }
    bool VerifyBMM(const uint256&, const uint256&, uint256&, uint32_t&) override { return false; }
    int nBids = 0;
    bool fBehind = false;
    // The next bids' outcome: a txid back (txidNext), a conflict at the L1 node (fConflictNext), a bid that may have
    // gone out (fMaybeSentNext), else a definite refusal
    uint256 txidNext;
    bool fConflictNext = false, fMaybeSentNext = false, fLastConflict = false;
    std::vector<std::pair<uint256, uint256>> vBids; // (h*, L1 tip) of each bid
    uint256 SendBMMRequest(const uint256& hashBMM, const uint256& hashMain, int, CAmount, bool& fNotSent) override
    {
        nBids++;
        vBids.emplace_back(hashBMM, hashMain);
        fLastConflict = false;
        fNotSent = false;
        if (!txidNext.IsNull()) return txidNext;
        if (fConflictNext) { fLastConflict = true; return uint256(); }
        if (fMaybeSentNext) return uint256();
        fNotSent = true;
        return uint256();
    }
    bool LastBMMRequestConflicted() const override { return fLastConflict; }
    std::vector<SidechainDeposit> vDepositsToReport;
    bool IsBehindItsNode(std::string& strWhy) override { if (fBehind) strWhy = "behind"; return fBehind; }
    bool GetCTIP(std::pair<uint256, uint32_t>&) override { return false; }
    bool GetAverageFees(int, int, CAmount&) override { return false; }
    bool GetWorkScore(const uint256&, int&) override { return false; }
    bool ListWithdrawalBundleStatus(std::vector<uint256>&) override { return false; }
    bool HaveSpentWithdrawalBundle(const uint256&) override { return false; }
    bool HaveFailedWithdrawalBundle(const uint256&) override { return false; }
};

// FB15-1 (security 12-02): every import wait for the L1 - the list, the bid answer, the L1 block time - honours
// g_nImportL1WaitTries, so FB-15's startup retries (one ask a try) never sleep in ConnectBlock under cs_main. Before,
// the bid and time waits asked 61 times, 5 s apart, whatever the setting: an enforcer that can't answer (down or
// syncing after a power cut, its L1 node at the tip) held cs_main 5 min a try.
BOOST_AUTO_TEST_CASE(fb15_1_import_waits_honour_tries)
{
    TestL1Oracle oracle;
    const uint256 hashG = ArithToUint256(arith_uint256(0xf1500)), hashP = ArithToUint256(arith_uint256(0xf1501)),
                  hashE = ArithToUint256(arith_uint256(0xf1502));
    MainCacheScope cache({hashG, hashP, hashE});   // E on the list: only the bid and the time are asked
    int nBlock = 0;
    auto Block = [&]() {
        CBlock block;
        block.hashPrevBlock = ArithToUint256(arith_uint256(0x5e));
        block.hashMainchainBlock = hashE;
        block.nTime = 1790003600;
        block.hashMerkleRoot = ArithToUint256(arith_uint256(0xf1600 + ++nBlock));
        CMutableTransaction cb;
        cb.vin.resize(1);
        cb.vin[0].prevout.SetNull();
        cb.vout.push_back(CTxOut(0, GeneratePrevBlockCommit(hashP, block.hashPrevBlock)));
        block.vtx.push_back(MakeTransactionRef(std::move(cb)));
        return block;
    };
    const bool fReindexSaved = fReindex;
    const int nTriesSaved = g_nImportL1WaitTries;
    fReindex = true;   // an import: the waits apply
    g_nImportL1WaitTries = 1;

    // The bid can't be answered: asked once, can't tell at once
    CBlock block = Block();
    int nBefore = oracle.nBmmCalls;
    int64_t nStart = GetTimeMillis();
    BOOST_CHECK_EQUAL(BmmVerdict(block), "cant-tell");
    BOOST_CHECK_EQUAL(oracle.nBmmCalls - nBefore, 1);
    BOOST_CHECK(GetTimeMillis() - nStart < 3000);

    // The bid is answered but E's time can't be: asked once, can't tell at once
    block = Block();
    oracle.mapBmm[std::make_pair(hashE, BMMCommitment(block))] = L1Answer::YES;
    nBefore = oracle.nTimeCalls;
    nStart = GetTimeMillis();
    BOOST_CHECK_EQUAL(BmmVerdict(block), "cant-tell");
    BOOST_CHECK_EQUAL(oracle.nTimeCalls - nBefore, 1);
    BOOST_CHECK(GetTimeMillis() - nStart < 3000);

    // Both answered: yes
    oracle.mapTime[hashE] = 1790003600;
    BOOST_CHECK_EQUAL(BmmVerdict(block), "yes");

    g_nImportL1WaitTries = nTriesSaved;
    fReindex = fReindexSaved;
}

// Gram-notes release (inbox note 2026-10-27): a block replay after an unclean stop marked a good block invalid when
// the L1 came back a block behind it. Now an L1 block missing from the list just refreshed from the L1 is a definite
// no only when its height (the coinbase's commit of its parent, on the list, plus one) is at or below the list's tip;
// above it the L1 hasn't got there yet: can't tell, nothing marked.
BOOST_AUTO_TEST_CASE(replay_l1_behind_or_side_branch)
{
    FakeL1Client l1;
    TestL1Oracle oracle;
    const uint256 hashG = ArithToUint256(arith_uint256(0xc3000)), hashP = ArithToUint256(arith_uint256(0xc3001)),
                  hashE = ArithToUint256(arith_uint256(0xc3002)), hashX = ArithToUint256(arith_uint256(0xc3012)),
                  hashF = ArithToUint256(arith_uint256(0xc3003));
    oracle.mapTime[hashE] = 1790001200;
    CBlock block;
    block.hashPrevBlock = ArithToUint256(arith_uint256(0x5d));
    block.hashMainchainBlock = hashE;
    block.nTime = 1790001200;
    block.hashMerkleRoot = ArithToUint256(arith_uint256(0xb900));
    {
        CMutableTransaction cb;
        cb.vin.resize(1);
        cb.vin[0].prevout.SetNull();
        cb.vout.push_back(CTxOut(0, GeneratePrevBlockCommit(hashP, block.hashPrevBlock)));
        block.vtx.push_back(MakeTransactionRef(std::move(cb)));
    }
    oracle.mapBmm[std::make_pair(hashE, BMMCommitment(block))] = L1Answer::YES;   // the enforcer keeps old answers
    const bool fReindexSaved = fReindex;
    const int nTriesSaved = g_nImportL1WaitTries;
    fReindex = true;
    g_nImportL1WaitTries = 1;

    // The L1 came back at P: E (P's child) is above its tip - wait, mark nothing
    l1.vChain = {hashG, hashP};
    {
        MainCacheScope cache({hashG, hashP});
        BOOST_CHECK_EQUAL(BmmVerdict(block), "cant-tell");
    }
    // The L1's main chain holds another block at E's height: E is on a side branch
    l1.vChain = {hashG, hashP, hashX, hashF};
    {
        MainCacheScope cache({hashG, hashP});
        BOOST_CHECK_EQUAL(BmmVerdict(block), "no:bad-mc-prev-orphaned:0");
    }
    // The L1 caught up: the refresh puts E on the list and the block passes
    l1.vChain = {hashG, hashP, hashE};
    {
        MainCacheScope cache({hashG, hashP});
        BOOST_CHECK_EQUAL(BmmVerdict(block), "yes");
    }
    // The parent the coinbase commits to isn't on the list either: the L1's header of E gives its height
    // (review 11-04: this fallback had no test). E's header at height 2, the L1's main chain at 3: a side branch.
    const uint256 hashQ = ArithToUint256(arith_uint256(0xc3021));   // the committed parent, unknown
    CBlock block2 = block;
    {
        CMutableTransaction cb(*block2.vtx[0]);
        cb.vout[0] = CTxOut(0, GeneratePrevBlockCommit(hashQ, block2.hashPrevBlock));
        block2.vtx[0] = MakeTransactionRef(std::move(cb));
        block2.hashMerkleRoot = ArithToUint256(arith_uint256(0xb901));
    }
    l1.vChain = {hashG, hashP, hashX, hashF};
    l1.mapHeight[hashE] = 2;
    {
        MainCacheScope cache({hashG, hashP});
        BOOST_CHECK_EQUAL(BmmVerdict(block2), "no:bad-mc-prev-orphaned:0");
    }
    // Neither E nor its parent known to the L1: can't tell, until the L1's tip is two hours past the block's time
    l1.mapHeight.clear();
    l1.mapHeaderTime[hashF] = block2.nTime + 3600;
    {
        MainCacheScope cache({hashG, hashP});
        BOOST_CHECK_EQUAL(BmmVerdict(block2), "cant-tell");
    }
    l1.mapHeaderTime[hashF] = block2.nTime + 3 * 3600;
    {
        MainCacheScope cache({hashG, hashP});
        BOOST_CHECK_EQUAL(BmmVerdict(block2), "no:bad-mc-prev-orphaned:0");
    }
    g_nImportL1WaitTries = nTriesSaved;
    fReindex = fReindexSaved;
}

BOOST_AUTO_TEST_CASE(c2_lower_l1_tip_on_same_chain_is_not_a_reorg)
{
    FakeL1Client l1;
    std::deque<uint256> deqChain;
    for (int h = 0; h <= 8; h++) {
        l1.vChain.push_back(ArithToUint256(arith_uint256(0xc2000 + h)));
        deqChain.push_back(l1.vChain.back());
    }
    MainCacheScope cache(deqChain);
    bool fReorg = false;
    std::vector<uint256> vDisconnected;
    BOOST_REQUIRE(UpdateMainBlockHashCache(fReorg, vDisconnected));
    BOOST_REQUIRE(!fReorg);

    // The L1 now reports height 5 of the same chain
    l1.vChain.resize(6);
    BOOST_CHECK(UpdateMainBlockHashCache(fReorg, vDisconnected));
    BOOST_CHECK_MESSAGE(!fReorg && vDisconnected.empty(), "a lower tip on the same chain was handled as a reorg");
    BOOST_CHECK_EQUAL(bmmCache.GetCachedBlockCount(), 9);
    BOOST_CHECK(bmmCache.GetLastMainBlockHash() == deqChain.back());

    // A real reorg (a different block at height 8) is still one
    l1.vChain = std::vector<uint256>(deqChain.begin(), deqChain.end());
    l1.vChain[8] = ArithToUint256(arith_uint256(0xc2f08));
    BOOST_CHECK(UpdateMainBlockHashCache(fReorg, vDisconnected));
    BOOST_CHECK(fReorg);
    BOOST_CHECK(bmmCache.GetLastMainBlockHash() == l1.vChain[8]);
}


// ---------------------------------------------------------------------------
// v0.2.17 C4: when an L1 block is orphaned, a stored FreeBank block anchored
// in it is marked failed even if it is not on the active chain. Only active
// blocks were: the stored one stayed a candidate the BMM check can never
// answer for, and the node kept retrying it instead of its siblings.
// ---------------------------------------------------------------------------
PEGBIND_BOTH_LAYOUTS(c4_orphaned_l1_block_fails_stored_side_blocks)
{
    PegChain chain(layout, scriptCoinbase);
    FakeL1Client l1;
    std::deque<uint256> deqChain;
    for (int h = 0; h <= 4; h++) {
        l1.vChain.push_back(ArithToUint256(arith_uint256(0xc4000 + h)));
        deqChain.push_back(l1.vChain.back());
    }
    MainCacheScope cache(deqChain);

    // The tip A, and a stored sibling S anchored in L1 block Eorph
    const auto pblockSibling = chain.Block({}, nullptr, true);
    chain.Connect(chain.Block(), "A");
    CBlock blockS = *pblockSibling;
    const uint256 hashOrphan = ArithToUint256(arith_uint256(0xc4f0));
    blockS.hashMainchainBlock = hashOrphan;
    const auto pS = PegChain::Reseal(blockS);
    chain.Process(pS);
    const CBlockIndex* pindexS = nullptr;
    {
        LOCK(cs_main);
        BOOST_REQUIRE(mapBlockIndex.count(pS->GetHash()));
        pindexS = mapBlockIndex[pS->GetHash()];
        BOOST_REQUIRE(!chainActive.Contains(pindexS));
        BOOST_REQUIRE(pindexS->nStatus & BLOCK_HAVE_DATA);
    }

    HandleMainchainReorg({hashOrphan});
    BOOST_CHECK_MESSAGE(BlockFailedForTest(pS->GetHash()),
        LayoutName(layout) << ": a stored block anchored in an orphaned L1 block was not marked failed");
    BOOST_CHECK(!BlockFailedForTest(TipForTest()->GetBlockHash()));

    // The L1 flips back: Eorph is on the main chain again, and the mark goes
    deqChain.push_back(hashOrphan);
    bmmCache.ReplaceMainBlockCache(deqChain);
    ReconsiderSideBlocksOfReturnedL1Blocks();
    BOOST_CHECK_MESSAGE(!BlockFailedForTest(pS->GetHash()),
        LayoutName(layout) << ": the mark stayed after the L1 block returned");
}


// ---------------------------------------------------------------------------
// easynet 2026-11-07, FreeBank block 416: a bid refused by the L1 node as a
// conflict with another bid from the same enforcer wallet (two sidechains
// bidding at once) claimed the tip as "may have gone out", so no bid went out
// until the next L1 block, 61 minutes later. Now the same block's bid (same
// h*) is resent on the next call, at most MAX_BID_RESENDS times per tip.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(bid_conflict_resends_same_block)
{
    FakeL1Client l1;
    for (int h = 0; h <= 3; h++)
        l1.vChain.push_back(ArithToUint256(arith_uint256(0xb416000 + h)));
    const uint256 hashTip = l1.vChain.back();
    MainCacheScope cache(std::deque<uint256>(l1.vChain.begin(), l1.vChain.end()));
    for (const uint256& u : l1.vChain)
        bmmCache.AddCheckedMainBlock(u);
    auto Refresh = [&](uint256& txid) {
        SidechainClient client;
        std::string strError;
        uint256 hashCreated, hashConnected, hashConnectedRoot;
        int nTxn = 0;
        CAmount nFees = 0;
        txid.SetNull();
        client.RefreshBMM(0, strError, hashCreated, hashConnected, hashConnectedRoot, txid, nTxn, nFees,
                          true /* fCreateNew */, uint256());
        return strError;
    };
    // The first bid on the tip, as RefreshBMM leaves it after the L1 node refused it as a conflict: the block cached,
    // the tip claimed, the resend marked
    CBlock bid;
    bid.vtx.push_back(MakeTransactionRef(CMutableTransaction()));
    bid.hashMerkleRoot = ArithToUint256(arith_uint256(0xb416b));
    BOOST_REQUIRE(bmmCache.StoreBMMBlock(bid));
    bmmCache.StorePrevBlockBMMCreated(hashTip);
    bmmCache.MarkBidResend(hashTip, BMMCommitment(bid));
    uint256 txid;

    // Refused again: resent with the same h* on the same tip, still due
    l1.fConflictNext = true;
    std::string strError = Refresh(txid);
    BOOST_REQUIRE_EQUAL(l1.nBids, 1);
    BOOST_CHECK(l1.vBids[0] == std::make_pair(BMMCommitment(bid), hashTip));
    BOOST_CHECK(txid.IsNull());
    BOOST_CHECK_MESSAGE(strError.find("resends it") != std::string::npos, strError);
    uint256 hashRoot;
    BOOST_CHECK(bmmCache.GetBidResend(hashTip, hashRoot) && hashRoot == BMMCommitment(bid));

    // Taken: the same h* again, the resend cleared, and no further bid on this tip
    l1.fConflictNext = false;
    l1.txidNext = ArithToUint256(arith_uint256(0xb416f));
    Refresh(txid);
    BOOST_REQUIRE_EQUAL(l1.nBids, 2);
    BOOST_CHECK(l1.vBids[1] == std::make_pair(BMMCommitment(bid), hashTip));
    BOOST_CHECK(txid == l1.txidNext);
    BOOST_CHECK(!bmmCache.GetBidResend(hashTip, hashRoot));
    strError = Refresh(txid);
    BOOST_CHECK_EQUAL(l1.nBids, 2);
    BOOST_CHECK_EQUAL(strError, "Can't create new BMM request - already created for mainchain tip!");

    // A conflict that never clears: MAX_BID_RESENDS resends after the first refusal, then the tip is left alone
    l1.txidNext.SetNull();
    l1.fConflictNext = true;
    bmmCache.MarkBidResend(hashTip, BMMCommitment(bid));
    for (int i = 0; i < BMMCache::MAX_BID_RESENDS + 4; i++)
        Refresh(txid);
    BOOST_CHECK_EQUAL(l1.nBids, 2 + BMMCache::MAX_BID_RESENDS);

    // A resend that may have gone out (not a conflict) is not resent again
    l1.nBids = 0;
    l1.fConflictNext = false;
    l1.fMaybeSentNext = true;
    bmmCache.ClearBidResend();
    bmmCache.MarkBidResend(hashTip, BMMCommitment(bid));
    Refresh(txid);
    Refresh(txid);
    BOOST_CHECK_EQUAL(l1.nBids, 1);

    // Behind its node: no resend
    l1.nBids = 0;
    l1.fBehind = true;
    bmmCache.MarkBidResend(hashTip, BMMCommitment(bid));
    BOOST_CHECK_EQUAL(Refresh(txid), "behind");
    BOOST_CHECK_EQUAL(l1.nBids, 0);
    l1.fBehind = false;

    // A new tip clears the bid blocks and the resend with them
    bmmCache.ClearBMMBlocks();
    BOOST_CHECK(!bmmCache.GetBidResend(hashTip, hashRoot));
}

// ---------------------------------------------------------------------------
// v0.2.17 D4: no new BMM bid while the L1 view (the enforcer) is behind its
// own node: the bid would name an L1 block that already has a child.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(d4_no_bid_while_l1_view_behind)
{
    FakeL1Client l1;
    TestL1Oracle oracle;
    for (int h = 0; h <= 3; h++)
        l1.vChain.push_back(ArithToUint256(arith_uint256(0xd4000 + h)));
    MainCacheScope cache(std::deque<uint256>(l1.vChain.begin(), l1.vChain.end()));
    auto Refresh = [&]() {
        SidechainClient client;
        std::string strError;
        uint256 hashCreated, hashConnected, hashConnectedRoot, txid;
        int nTxn = 0;
        CAmount nFees = 0;
        client.RefreshBMM(0, strError, hashCreated, hashConnected, hashConnectedRoot, txid, nTxn, nFees,
                          true /* fCreateNew */, uint256());
        return strError;
    };

    // Behind: refused before a bid block is even built
    l1.fBehind = true;
    BOOST_CHECK_EQUAL(Refresh(), "behind");
    BOOST_CHECK_MESSAGE(l1.nBids == 0, "a bid went out while the L1 view was behind");
    // Caught up: on to building the bid block (this fixture has no wallet to
    // build it with, so it stops there)
    l1.fBehind = false;
    BOOST_CHECK(Refresh() != "behind");
    bmmCache.ClearBMMBlocks();
}


// ---------------------------------------------------------------------------
// v0.2.17 A1 + A4: a deposit record must be on the enforcer's list of its L1
// block: the same outpoint and address; it credits the listed amount (v1.0.1
// R1), no more than its treasury output; its L1 block on the L1's main chain at
// or below the block's own. Before, only "the tx is in that L1 block" was
// checked (a cache of txids): any tx there could be credited (money from
// nothing), to any address (a deposit redirected). Since v1.0.1 (R5) the first
// record need not be the treasury's first change.
// ---------------------------------------------------------------------------
PEGBIND_BOTH_LAYOUTS(a1_deposit_must_be_on_the_l1_list)
{
    PegChain chain(layout, scriptCoinbase);
    const TestKey alice, mallory;
    const uint256 hashL1a = ArithToUint256(arith_uint256(0xa1)), hashE1 = ArithToUint256(arith_uint256(0xe1));
    const uint256 hashStale = ArithToUint256(arith_uint256(0x5a1e));
    MainCacheScope cache({ArithToUint256(arith_uint256(0xa0)), hashL1a, hashE1});
    uint32_t nBurn = 0;
    const CMutableTransaction dtx = MakeDepositTx(layout, {COutPoint(ArithToUint256(arith_uint256(0xd1)), 0)},
                                                  5 * COIN, alice.strAddress, nBurn);
    auto Try = [&](const SidechainDeposit& d, bool fDistinct) {
        return OnL1(chain.Block({}, [&](CMutableTransaction& cb) { AddDepositToCoinbase(cb, d); }, fDistinct), hashE1);
    };

    // An unrelated tx in that L1 block, recorded as a deposit: not on the list
    const SidechainDeposit dFake = MakeDepositRecord(dtx, nBurn, alice.strAddress, 5 * COIN, hashL1a);
    chain.oracle.mapWindowEvents[std::make_pair(hashL1a, hashL1a)] = std::make_pair(L1Answer::YES, L1PegEvents());
    chain.Reject(Try(dFake, false), "bad-deposit-l1", "money from nothing");

    // Listed for alice, recorded (and paid) to mallory
    L1ListsDeposit(chain.oracle, dFake, 5 * COIN, 0, alice.strAddress);
    const SidechainDeposit dRedirect = MakeDepositRecord(dtx, nBurn, mallory.strAddress, 5 * COIN, hashL1a);
    chain.Reject(Try(dRedirect, true), "bad-deposit-l1", "a deposit redirected");

    // v0.2.19 (7a): a wrong or hostile enforcer lists it for mallory, as the
    // record says, but the eCash transaction carries alice: refused, the
    // address is read from the transaction (the enforcer's layout only)
    if (layout == Layout::CUSF) {
        chain.oracle.mapWindowEvents.clear();
        L1ListsDeposit(chain.oracle, dFake, 5 * COIN, 0, mallory.strAddress);
        chain.Reject(Try(dRedirect, true), "bad-deposit-l1", "an enforcer redirects a deposit");
    }

    // The L1 recorded 4 COIN deposited, the record credits 5
    chain.oracle.mapWindowEvents.clear();
    L1ListsDeposit(chain.oracle, dFake, 4 * COIN, 0);
    chain.Reject(Try(dFake, true), "invalid-deposit-amount", "wrong amount");

    // R1's bound: an enforcer that lists 6 COIN added by a 5 COIN treasury output
    chain.oracle.mapWindowEvents.clear();
    L1ListsDeposit(chain.oracle, dFake, 6 * COIN, 0);
    const SidechainDeposit dOver = MakeDepositRecord(dtx, nBurn, alice.strAddress, 6 * COIN, hashL1a);
    chain.Reject(Try(dOver, true), "bad-deposit-l1", "more than its treasury output");
    // ... and one that lists nothing added
    chain.oracle.mapWindowEvents.clear();
    L1ListsDeposit(chain.oracle, dFake, 0, 0);
    const SidechainDeposit dZero = MakeDepositRecord(dtx, nBurn, alice.strAddress, 0, hashL1a);
    chain.Reject(Try(dZero, true), "bad-deposit-l1", "nothing added to the treasury");

    // A4: its L1 block is not on the L1's main chain (ours)
    const SidechainDeposit dStale = MakeDepositRecord(dtx, nBurn, alice.strAddress, 5 * COIN, hashStale);
    L1ListsDeposit(chain.oracle, dStale, 5 * COIN, 0);
    chain.Reject(Try(dStale, true), "bad-deposit-l1", "L1 block off the main chain");

    // No answer yet: wait; the same block connects once the L1 answers
    chain.oracle.mapWindowEvents.clear();
    const auto pblock = Try(dFake, true);
    const CBlockIndex* const pindexTip = TipForTest();
    BOOST_CHECK(!chain.Process(pblock).empty());
    BOOST_CHECK(TipForTest() == pindexTip);
    BOOST_CHECK(!BlockFailedForTest(pblock->GetHash()));
    // The treasury's change number 3 (its first changes recorded later, R5)
    L1ListsDeposit(chain.oracle, dFake, 5 * COIN, 3);
    chain.Connect(pblock, "the real first deposit, once the L1 answers");
    BOOST_CHECK_EQUAL(psidechaintree->GetDeposits(THIS_SIDECHAIN).size(), 1U);
}


// ---------------------------------------------------------------------------
// v0.2.17 A2: deposit and bundle records only in the coinbase. One in an
// ordinary transaction was written to the database unchecked.
// ---------------------------------------------------------------------------
PEGBIND_BOTH_LAYOUTS(a2_deposit_record_only_in_the_coinbase)
{
    PegChain chain(layout, scriptCoinbase);
    const TestKey alice;
    uint32_t nBurn = 0;
    const CMutableTransaction dtx = MakeDepositTx(layout, {COutPoint(ArithToUint256(arith_uint256(0xd7)), 0)},
                                                  5 * COIN, alice.strAddress, nBurn);
    const SidechainDeposit d = MakeDepositRecord(dtx, nBurn, alice.strAddress, 5 * COIN, ArithToUint256(arith_uint256(0xa1)));
    CMutableTransaction mtx;
    mtx.vin.push_back(CTxIn(chain.Coin(COIN)));
    mtx.vout.push_back(CTxOut(COIN - 20000, CScript() << OP_TRUE));
    mtx.vout.push_back(CTxOut(0, d.GetScript()));
    chain.Reject(chain.Block({MakeTransactionRef(std::move(mtx))}), "bad-sidechain-obj-not-coinbase",
                 "a deposit record in an ordinary transaction");
    BOOST_CHECK(psidechaintree->GetDeposits(THIS_SIDECHAIN).empty());
}

// ---------------------------------------------------------------------------
// v0.2.17 A3 + A8: what the coinbase may pay. A refund and a deposit payout
// can't be settled by one output (the maker kept the other), and a deposit
// owed nothing adds nothing to the limit (the maker took it into vout[0]).
// ---------------------------------------------------------------------------
PEGBIND_BOTH_LAYOUTS(a3_a8_coinbase_payouts)
{
    PegChain chain(layout, scriptCoinbase);
    const TestKey refunder;
    const uint256 hashL1a = ArithToUint256(arith_uint256(0xa1)), hashL1b = ArithToUint256(arith_uint256(0xa2));
    const uint256 hashE1 = ArithToUint256(arith_uint256(0xe1)), hashE2 = ArithToUint256(arith_uint256(0xe2));
    MainCacheScope cache({ArithToUint256(arith_uint256(0xa0)), hashL1a, hashL1b, hashE1, hashE2});

    // A refundable withdrawal: bundled, the bundle failed
    const CTransactionRef txW = chain.Withdrawal(COIN / 10, refunder.strAddress);
    const SidechainWithdrawal wt = WithdrawalOf(txW);
    chain.Connect(chain.Block({txW}), "withdrawal");
    const SidechainWithdrawalBundle bundle = ConnectBundleBlock(chain, "bundle");
    chain.L1BundleEvent(bundle.tx.GetHash(), 'F');
    chain.Connect(chain.Block({}, [&](CMutableTransaction& cb) { AddMark(cb, bundle.tx.GetHash(), true); }), "failed");

    // A8: a deposit to an address that does not decode is owed nothing; a
    // coinbase taking its amount into vout[0] pays too much
    uint32_t nBurn1 = 0;
    const CMutableTransaction dtx1 = MakeDepositTx(layout, {COutPoint(ArithToUint256(arith_uint256(0xd8)), 0)},
                                                   3 * COIN, "not-an-address", nBurn1);
    const SidechainDeposit dUnowed = MakeDepositRecord(dtx1, nBurn1, "not-an-address", 3 * COIN, hashL1a);
    L1ListsDeposit(chain.oracle, dUnowed, 3 * COIN, 0);
    CTxOut owed;
    BOOST_REQUIRE(!GetDepositPayoutOutput(dUnowed, owed));
    chain.Reject(OnL1(chain.Block({}, [&](CMutableTransaction& cb) {
        AddDepositToCoinbase(cb, dUnowed);
        cb.vout[0].nValue += 3 * COIN;
    }), hashE1), "bad-cb-amount", "an unowed deposit taken into vout[0]");
    chain.Connect(OnL1(chain.Block({}, [&](CMutableTransaction& cb) { AddDepositToCoinbase(cb, dUnowed); }, true), hashE1),
                  "the unowed deposit, recorded and paid to no one");

    // A3: a refund of the withdrawal and a deposit to the same address for the
    // same amount, settled by one output
    CTxOut refundPayout;
    const CTransactionRef txRefund = RefundRequestTx(chain, wt, refunder.key, refundPayout);
    const CAmount nAmt = refundPayout.nValue + SIDECHAIN_DEPOSIT_FEE;
    uint32_t nBurn2 = 0;
    const CMutableTransaction dtx2 = MakeDepositTx(layout,
        {COutPoint(CTransaction(dtx1).GetHash(), nBurn1), COutPoint(ArithToUint256(arith_uint256(0xd9)), 0)},
        3 * COIN + nAmt, refunder.strAddress, nBurn2);
    const SidechainDeposit dShared = MakeDepositRecord(dtx2, nBurn2, refunder.strAddress, nAmt, hashL1b);
    L1ListsDeposit(chain.oracle, dShared, nAmt, 1);
    BOOST_REQUIRE(GetDepositPayoutOutput(dShared, owed));
    BOOST_REQUIRE(owed == refundPayout);
    chain.Reject(OnL1(chain.Block({txRefund}, [&](CMutableTransaction& cb) {
        AddDepositToCoinbase(cb, dShared); // the one output both would claim
    }), hashE2), "verify-withdrawal-refund-missing-payout", "one output for a refund and a deposit");
    chain.Connect(OnL1(chain.Block({txRefund}, [&](CMutableTransaction& cb) {
        AddDepositToCoinbase(cb, dShared);
        cb.vout.push_back(refundPayout);
    }, true), hashE2), "a refund and a deposit, each paid");
    BOOST_CHECK_EQUAL(WithdrawalStatus(wt), WITHDRAWAL_SPENT);
}


// ---------------------------------------------------------------------------
// v0.2.17 A9: a problem with the new deposits leaves them out of the block; it
// no longer stops block making. v1.0.1 (R2): a deposit that does not spend the
// treasury output FreeBank recorded last is no problem any more (since L2L #664
// that is how the enforcer's wallet deposits); it goes in, credited what the L1
// client reports. One with a broken treasury output index, and one the L1 check
// refuses (not on the enforcer's list), are left out alone, without holding back
// the good one (the first used to take every new deposit out; the second went
// into every template and the node refused its own blocks). The block the
// builder makes connects.
// ---------------------------------------------------------------------------
PEGBIND_BOTH_LAYOUTS(a9_builder_builds_without_a_bad_deposit)
{
    PegChain chain(layout, scriptCoinbase);
    const TestKey alice, bob;
    const uint256 hashL1a = ArithToUint256(arith_uint256(0xa1)), hashE1 = ArithToUint256(arith_uint256(0xe1));
    const uint256 hashE2 = ArithToUint256(arith_uint256(0xe2));
    MainCacheScope cache({ArithToUint256(arith_uint256(0xa0)), hashL1a, hashE1, hashE2});
    uint32_t nBurn1 = 0;
    const CMutableTransaction dtx1 = MakeDepositTx(layout, {COutPoint(ArithToUint256(arith_uint256(0xd1)), 0)},
                                                   5 * COIN, alice.strAddress, nBurn1);
    const SidechainDeposit d1 = MakeDepositRecord(dtx1, nBurn1, alice.strAddress, 5 * COIN, hashL1a);
    L1ListsDeposit(chain.oracle, d1, 5 * COIN, 0);
    chain.Connect(OnL1(chain.Block({}, [&](CMutableTransaction& cb) { AddDepositToCoinbase(cb, d1); }), hashE1), "first deposit");

    // A new deposit that spends something else than d1's treasury output (a
    // #664 deposit: its own treasury output, 2 COIN)
    uint32_t nBurn2 = 0;
    const CMutableTransaction dtx2 = MakeDepositTx(layout, {COutPoint(ArithToUint256(arith_uint256(0xd2)), 0)},
                                                   2 * COIN, bob.strAddress, nBurn2);
    const SidechainDeposit d2 = MakeDepositRecord(dtx2, nBurn2, bob.strAddress, 2 * COIN, hashL1a);
    // ... and one whose treasury output index is out of range
    uint32_t nBurn3 = 0;
    const CMutableTransaction dtx3 = MakeDepositTx(layout, {COutPoint(ArithToUint256(arith_uint256(0xd3)), 0)},
                                                   3 * COIN, bob.strAddress, nBurn3);
    SidechainDeposit dBad = MakeDepositRecord(dtx3, nBurn3, bob.strAddress, 3 * COIN, hashL1a);
    dBad.nBurnIndex = 9;
    // ... and one the enforcer does not list (the L1 check says no)
    uint32_t nBurn4 = 0;
    const CMutableTransaction dtx4 = MakeDepositTx(layout, {COutPoint(ArithToUint256(arith_uint256(0xd4)), 0)},
                                                   4 * COIN, bob.strAddress, nBurn4);
    const SidechainDeposit dNo = MakeDepositRecord(dtx4, nBurn4, bob.strAddress, 4 * COIN, hashL1a);
    L1ListsDeposit(chain.oracle, d2, 2 * COIN, 1);
    FakeL1Client l1;
    l1.vDepositsToReport = {dBad, dNo, d2, d1};
    CBlock block;
    std::string strError;
    const bool fBuilt = BlockAssembler(Params()).GenerateBMMBlock(block, strError, nullptr,
        std::vector<CMutableTransaction>(), uint256(), scriptCoinbase);
    BOOST_REQUIRE_MESSAGE(fBuilt, LayoutName(layout) << ": no block template: " << strError);
    std::vector<uint256> vIn;
    for (const CTxOut& out : block.vtx[0]->vout) {
        std::vector<unsigned char> vch;
        if (!out.scriptPubKey.IsSidechainObj(vch))
            continue;
        std::unique_ptr<SidechainObj> obj(ParseSidechainObj(vch));
        BOOST_REQUIRE(obj && obj->sidechainop == DB_SIDECHAIN_DEPOSIT_OP);
        const SidechainDeposit& d = *static_cast<const SidechainDeposit*>(obj.get());
        BOOST_CHECK_EQUAL(d.amtUserPayout, 2 * COIN);
        vIn.push_back(d.GetID());
    }
    // d2 alone: not the bad ones, and not d1 again (its outpoint is recorded)
    BOOST_CHECK_MESSAGE(vIn.size() == 1 && vIn[0] == d2.GetID(), LayoutName(layout) << ": " << vIn.size() << " records went in");

    // ... and the builder's block connects
    {
        LOCK(cs_main);
        block.nTime = chainActive.Tip()->GetMedianTimePast() + 1;
    }
    chain.Connect(OnL1(std::make_shared<const CBlock>(block), hashE2), "the builder's block");
    BOOST_CHECK(psidechaintree->HaveDepositOutpoint(COutPoint(d2.dtx.GetHash(), d2.nBurnIndex)));
    BOOST_CHECK(!psidechaintree->HaveDepositOutpoint(COutPoint(dNo.dtx.GetHash(), dNo.nBurnIndex)));
}


// ---------------------------------------------------------------------------
// v0.2.17: crash replay. After an unclean stop the chainstate can be behind
// the sidechain DB (it is flushed now and then; the sidechain DB with every
// block): reconnecting such a block checked it against a DB it had already
// changed, and with the v0.2.17 rules rejected it for good (its bundle "not
// new"): the node forked itself off. The sidechain DB now carries a best-block
// marker written with each block's effects, and a block whose effects are
// already there is not checked or written again.
// Here: bundle block X connected; the chain goes back to X's parent while the
// sidechain DB keeps X's effects (the marker moved away for the disconnect, so
// its undo is skipped, then set back to X); X connects again.
// ---------------------------------------------------------------------------
PEGBIND_BOTH_LAYOUTS(crash_replay_keeps_sidechain_effects)
{
    PegChain chain(layout, scriptCoinbase);
    const CTransactionRef txW = chain.Withdrawal(COIN / 10);
    const SidechainWithdrawal wt = WithdrawalOf(txW);
    chain.Connect(chain.Block({txW}), "withdrawal");
    const SidechainWithdrawalBundle bundle = ConnectBundleBlock(chain, "X");
    const CBlockIndex* const pindexX = TipForTest();
    uint256 hashMarker;
    BOOST_REQUIRE(psidechaintree->GetBestBlock(hashMarker));
    BOOST_CHECK(hashMarker == pindexX->GetBlockHash());

    // The crash state: the chain at X's parent, the sidechain DB still at X
    // Refactor 2: the shared marker decides the side undo (every side DB keeps X's effects)
    BOOST_REQUIRE(WriteSharedSideDBMarker(*psidedbroot, ArithToUint256(arith_uint256(0xdead))));
    InvalidateForTest(pindexX);
    BOOST_REQUIRE(WriteSharedSideDBMarker(*psidedbroot, pindexX->GetBlockHash()));
    BOOST_REQUIRE(HaveBundleRow(bundle));
    BOOST_REQUIRE(LastBundleHash() == bundle.tx.GetHash());

    // X connects again, as the chain replays it
    {
        LOCK(cs_main);
        ResetBlockFailureFlags(const_cast<CBlockIndex*>(pindexX));
    }
    CBlock blockX;
    BOOST_REQUIRE(ReadBlockFromDisk(blockX, pindexX, Params().GetConsensus()));
    chain.Process(std::make_shared<const CBlock>(blockX));
    BOOST_CHECK_MESSAGE(TipForTest() == pindexX, LayoutName(layout) << ": the replayed block did not reconnect ("
                        << (BlockFailedForTest(pindexX->GetBlockHash()) ? "marked failed" : "not failed") << ")");
    SidechainWithdrawalBundle row;
    BOOST_REQUIRE(HaveBundleRow(bundle, &row));
    BOOST_CHECK_EQUAL(row.status, WITHDRAWAL_BUNDLE_CREATED);
    BOOST_CHECK(LastBundleHash() == bundle.tx.GetHash());
    BOOST_CHECK_EQUAL(WithdrawalStatus(wt), WITHDRAWAL_IN_BUNDLE);
    // ... and the chain goes on from it
    chain.Connect(chain.Block(), "X+1");
    BOOST_REQUIRE(psidechaintree->GetBestBlock(hashMarker));
    BOOST_CHECK(hashMarker == TipForTest()->GetBlockHash());
}


// ---------------------------------------------------------------------------
// v0.2.17, from the deposit review: a record can't be credited twice (v0.2.17:
// every record spent the previous one's treasury output; v1.0.1 R3: each L1
// outpoint once, in a block and across blocks, whatever else the record says);
// a deposit is what the enforcer lists as one, whatever its address says; a
// withdrawal return's treasury change is its output 0.
// ---------------------------------------------------------------------------
PEGBIND_BOTH_LAYOUTS(a1_every_record_once_and_d_is_a_deposit)
{
    PegChain chain(layout, scriptCoinbase);
    const TestKey alice, bob;
    const uint256 hashL1a = ArithToUint256(arith_uint256(0xa1)), hashL1b = ArithToUint256(arith_uint256(0xa2));
    const uint256 hashE1 = ArithToUint256(arith_uint256(0xe1)), hashE2 = ArithToUint256(arith_uint256(0xe2));
    const uint256 hashE3 = ArithToUint256(arith_uint256(0xe3));
    MainCacheScope cache({ArithToUint256(arith_uint256(0xa0)), hashL1a, hashL1b, hashE1, hashE2, hashE3});
    uint32_t nBurn1 = 0;
    const CMutableTransaction dtx1 = MakeDepositTx(layout, {COutPoint(ArithToUint256(arith_uint256(0xd1)), 0)},
                                                   5 * COIN, alice.strAddress, nBurn1);
    const SidechainDeposit d1 = MakeDepositRecord(dtx1, nBurn1, alice.strAddress, 5 * COIN, hashL1a);
    L1ListsDeposit(chain.oracle, d1, 5 * COIN, 0);
    chain.Connect(OnL1(chain.Block({}, [&](CMutableTransaction& cb) { AddDepositToCoinbase(cb, d1); }), hashE1), "first deposit");

    // A deposit to the address "D", listed as a deposit: recorded (owed nothing), not a failed return
    uint32_t nBurn2 = 0;
    const CMutableTransaction dtx2 = MakeDepositTx(layout,
        {COutPoint(CTransaction(dtx1).GetHash(), nBurn1), COutPoint(ArithToUint256(arith_uint256(0xd2)), 0)},
        7 * COIN, SIDECHAIN_WITHDRAWAL_BUNDLE_RETURN_DEST, nBurn2);
    const SidechainDeposit dD = MakeDepositRecord(dtx2, nBurn2, SIDECHAIN_WITHDRAWAL_BUNDLE_RETURN_DEST, 2 * COIN, hashL1b);
    L1ListsDeposit(chain.oracle, dD, 2 * COIN, 1);

    // The same record twice in one block
    SidechainDeposit dAgain = dD;
    dAgain.amtUserPayout = 0;
    chain.Reject(OnL1(chain.Block({}, [&](CMutableTransaction& cb) {
        AddDepositToCoinbase(cb, dD);
        AddDepositToCoinbase(cb, dAgain);
    }), hashE2), "bad-deposit-duplicate", "a record repeated in one block");

    chain.Connect(OnL1(chain.Block({}, [&](CMutableTransaction& cb) { AddDepositToCoinbase(cb, dD); }, true), hashE2),
                  "a deposit to the address D");
    BOOST_CHECK_EQUAL(psidechaintree->GetDeposits(THIS_SIDECHAIN).size(), 2U);

    // Once recorded, again in a later block: the same record, and one that
    // differs only where the L1 fixes nothing (nTx, so another record ID)
    chain.Reject(OnL1(chain.Block({}, [&](CMutableTransaction& cb) { AddDepositToCoinbase(cb, dD); }, true), hashE3),
                 "bad-deposit-duplicate", "a recorded deposit again");
    SidechainDeposit dOtherTx = dD;
    dOtherTx.nTx = 7;
    BOOST_REQUIRE(dOtherTx.GetID() != dD.GetID());
    chain.Reject(OnL1(chain.Block({}, [&](CMutableTransaction& cb) { AddDepositToCoinbase(cb, dOtherTx); }, true), hashE3),
                 "bad-deposit-duplicate", "a recorded deposit under another nTx");
}

// Withdrawal returns (the CUSF layout: an M6 has its treasury change at
// output 0). The treasury X (5 COIN) is paid down by bundle payout P (1 COIN
// out), then refilled by deposit D (1 COIN in). A block [P, D, P, D] credited D
// twice (P's m6id recomputes the same once D restores the treasury): v0.2.17
// made each record spend the previous one's treasury output; since v1.0.1 each
// L1 outpoint is recorded once (R3), and a return is matched by the M6 the
// "paid" event carries, not by an m6id recomputed from a previous value (R4).
BOOST_AUTO_TEST_CASE(a1_withdrawal_return_and_its_cycle)
{
    const Layout layout = Layout::CUSF;
    PegChain chain(layout, GetCoinbaseScript());
    const TestKey alice, bob;
    const uint256 hashL1a = ArithToUint256(arith_uint256(0xa1)), hashL1b = ArithToUint256(arith_uint256(0xa2));
    const uint256 hashE1 = ArithToUint256(arith_uint256(0xe1)), hashE2 = ArithToUint256(arith_uint256(0xe2));
    MainCacheScope cache({ArithToUint256(arith_uint256(0xa0)), hashL1a, hashL1b, hashE1, hashE2});
    uint32_t nBurn1 = 0;
    const CMutableTransaction dtx1 = MakeDepositTx(layout, {COutPoint(ArithToUint256(arith_uint256(0xd1)), 0)},
                                                   5 * COIN, alice.strAddress, nBurn1);
    const SidechainDeposit d1 = MakeDepositRecord(dtx1, nBurn1, alice.strAddress, 5 * COIN, hashL1a);
    L1ListsDeposit(chain.oracle, d1, 5 * COIN, 0);
    chain.Connect(OnL1(chain.Block({}, [&](CMutableTransaction& cb) { AddDepositToCoinbase(cb, d1); }), hashE1), "X");

    // P: the M6 paying 1 COIN out of X
    const CAmount nFee = 1000;
    CMutableTransaction m6;
    m6.nVersion = 2;
    m6.vin.push_back(CTxIn(COutPoint(CTransaction(dtx1).GetHash(), nBurn1)));
    m6.vout.push_back(CTxOut(4 * COIN - nFee, TreasuryScript(layout)));
    m6.vout.push_back(CTxOut(COIN, CScript() << OP_DUP << OP_HASH160 << std::vector<unsigned char>(20, 0x42) << OP_EQUALVERIFY << OP_CHECKSIG));
    uint256 m6id;
    BOOST_REQUIRE(ComputeM6id(m6, 5 * COIN, THIS_SIDECHAIN, m6id));
    SidechainDeposit ret;
    ret.nSidechain = THIS_SIDECHAIN;
    ret.strDest = SIDECHAIN_WITHDRAWAL_BUNDLE_RETURN_DEST;
    ret.dtx = m6;
    ret.nBurnIndex = 0;
    ret.amtUserPayout = 0;
    ret.hashMainchainBlock = hashL1b;
    {
        auto& entry = chain.oracle.mapWindowEvents[std::make_pair(hashL1b, hashL1b)];
        entry.first = L1Answer::YES;
        L1WithdrawalEvent ev;
        ev.m6id = m6id;
        ev.status = 'S';
        ev.hashMainBlock = hashL1b;
        ev.fHaveSequence = true;
        ev.nSequence = 1;
        CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
        ss << L1MutableTransaction(m6);
        ev.vchTx.assign(ss.begin(), ss.end());
        entry.second.vWithdrawal.push_back(ev);
    }
    // D: bob deposits exactly what P took out (1 COIN and the fee), spending
    // P's treasury output: the treasury is back at 5 COIN
    uint32_t nBurn3 = 0;
    const CMutableTransaction dtx3 = MakeDepositTx(layout,
        {COutPoint(CTransaction(m6).GetHash(), 0), COutPoint(ArithToUint256(arith_uint256(0xd3)), 0)},
        5 * COIN, bob.strAddress, nBurn3);
    const SidechainDeposit d3 = MakeDepositRecord(dtx3, nBurn3, bob.strAddress, COIN + nFee, hashL1b);
    L1ListsDeposit(chain.oracle, d3, COIN + nFee, 2);

    // The cycle: [P, D, P, D]
    chain.Reject(OnL1(chain.Block({}, [&](CMutableTransaction& cb) {
        AddDepositToCoinbase(cb, ret);
        AddDepositToCoinbase(cb, d3);
        AddDepositToCoinbase(cb, ret);
        AddDepositToCoinbase(cb, d3);
    }), hashE2), "bad-deposit-duplicate", "a payout and a deposit repeated");

    // A copy of P with another input sequence: the same m6id, another txid
    SidechainDeposit retCopy = ret;
    retCopy.dtx.vin[0].nSequence = 0xfffffffe;
    BOOST_REQUIRE(retCopy.dtx.GetHash() != ret.dtx.GetHash());
    uint256 m6idCopy;
    BOOST_REQUIRE(ComputeM6id(retCopy.dtx, 5 * COIN, THIS_SIDECHAIN, m6idCopy) && m6idCopy == m6id);
    chain.Reject(OnL1(chain.Block({}, [&](CMutableTransaction& cb) { AddDepositToCoinbase(cb, retCopy); }, true), hashE2),
                 "bad-deposit-l1", "a copy of the payout with another input");

    // A return that names output 1 as its treasury change
    SidechainDeposit retBad = ret;
    retBad.nBurnIndex = 1;
    chain.Reject(OnL1(chain.Block({}, [&](CMutableTransaction& cb) { AddDepositToCoinbase(cb, retBad); }, true), hashE2),
                 "bad-deposit-l1", "a return with its treasury change at output 1");

    // The honest block: [P, D]
    chain.Connect(OnL1(chain.Block({}, [&](CMutableTransaction& cb) {
        AddDepositToCoinbase(cb, ret);
        AddDepositToCoinbase(cb, d3);
    }, true), hashE2), "the payout, then the deposit");
    BOOST_CHECK_EQUAL(psidechaintree->GetDeposits(THIS_SIDECHAIN).size(), 3U);
}


// Crash replay of a deposit block: after the replay the DB's deposit pointer
// is the block's as-of value (checked when the last replayed block connects),
// and the next deposit chains on it.
PEGBIND_BOTH_LAYOUTS(crash_replay_of_a_deposit_block)
{
    PegChain chain(layout, scriptCoinbase);
    const TestKey alice, bob;
    const uint256 hashL1a = ArithToUint256(arith_uint256(0xa1)), hashL1b = ArithToUint256(arith_uint256(0xa2));
    const uint256 hashE1 = ArithToUint256(arith_uint256(0xe1)), hashE2 = ArithToUint256(arith_uint256(0xe2));
    MainCacheScope cache({ArithToUint256(arith_uint256(0xa0)), hashL1a, hashL1b, hashE1, hashE2});
    uint32_t nBurn1 = 0;
    const CMutableTransaction dtx1 = MakeDepositTx(layout, {COutPoint(ArithToUint256(arith_uint256(0xd1)), 0)},
                                                   5 * COIN, alice.strAddress, nBurn1);
    const SidechainDeposit d1 = MakeDepositRecord(dtx1, nBurn1, alice.strAddress, 5 * COIN, hashL1a);
    L1ListsDeposit(chain.oracle, d1, 5 * COIN, 0);
    const auto pblockX = OnL1(chain.Block({}, [&](CMutableTransaction& cb) { AddDepositToCoinbase(cb, d1); }), hashE1);
    chain.Connect(pblockX, "X: first deposit");
    const CBlockIndex* const pindexX = TipForTest();

    // The crash state, then X again
    // Refactor 2: the shared marker decides the side undo (every side DB keeps X's effects)
    BOOST_REQUIRE(WriteSharedSideDBMarker(*psidedbroot, ArithToUint256(arith_uint256(0xdead))));
    InvalidateForTest(pindexX);
    BOOST_REQUIRE(WriteSharedSideDBMarker(*psidedbroot, pindexX->GetBlockHash()));
    {
        LOCK(cs_main);
        ResetBlockFailureFlags(const_cast<CBlockIndex*>(pindexX));
    }
    chain.Process(pblockX);
    BOOST_REQUIRE_MESSAGE(TipForTest() == pindexX, LayoutName(layout) << ": the replayed deposit block did not reconnect");
    uint256 hashPtr;
    BOOST_REQUIRE(psidechaintree->GetLastDepositID(hashPtr));
    BOOST_CHECK(hashPtr == d1.GetID());
    BOOST_CHECK(pindexX->hashLastDeposit == d1.GetID());

    // The next deposit chains on it
    uint32_t nBurn2 = 0;
    const CMutableTransaction dtx2 = MakeDepositTx(layout,
        {COutPoint(CTransaction(dtx1).GetHash(), nBurn1), COutPoint(ArithToUint256(arith_uint256(0xd2)), 0)},
        7 * COIN, bob.strAddress, nBurn2);
    const SidechainDeposit d2 = MakeDepositRecord(dtx2, nBurn2, bob.strAddress, 2 * COIN, hashL1b);
    L1ListsDeposit(chain.oracle, d2, 2 * COIN, 1);
    chain.Connect(OnL1(chain.Block({}, [&](CMutableTransaction& cb) { AddDepositToCoinbase(cb, d2); }), hashE2), "the next deposit");
    BOOST_CHECK_EQUAL(psidechaintree->GetDeposits(THIS_SIDECHAIN).size(), 2U);
}


// ---------------------------------------------------------------------------
// v1.0.1 (DEPOSITS_664_SPEC): the treasury after L2L #664. A deposit through
// the enforcer's wallet is its own treasury output, and the last tx of its L1
// block merges every treasury output into one (no event, so no record). Here:
// d1 (5) in L1 block a; d2 (1) and d3 (2) in block b, each spending only
// wallet coins, then the merge M (8); in block c d5 (an older wallet's shape)
// spends M and adds 0.5, d4 is its own output (0.5), d6 spends d4's output
// still unmerged and adds 0.25, and payout P takes 1 out of d5's and d6's
// outputs together (9.25). FreeBank never sees M: each record credits what the
// L1 says it added (R1), none
// chains (R2), each outpoint once (R3), a return matches its M6 (R4), records
// go in any order (R5), and a disconnect gives the outpoint back.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(v101_aggregated_deposits)
{
    const Layout layout = Layout::CUSF;
    PegChain chain(layout, GetCoinbaseScript());
    const auto H = [](uint64_t n) { return ArithToUint256(arith_uint256(n)); };
    const TestKey alice, bob, carol;
    const uint256 hashL1a = H(0xa1), hashL1b = H(0xa2), hashL1c = H(0xa3);
    const uint256 hashE1 = H(0xe1), hashE2 = H(0xe2), hashE3 = H(0xe3), hashE4 = H(0xe4);
    MainCacheScope cache({H(0xa0), hashL1a, hashL1b, hashL1c, hashE1, hashE2, hashE3, hashE4});
    const auto Recorded = [](const SidechainDeposit& d) {
        return psidechaintree->HaveDepositOutpoint(COutPoint(d.dtx.GetHash(), d.nBurnIndex));
    };

    uint32_t nBurn1 = 0, nBurn2 = 0, nBurn3 = 0, nBurn4 = 0, nBurn5 = 0, nBurn6 = 0;
    const CMutableTransaction dtx1 = MakeDepositTx(layout, {COutPoint(H(0xd1), 0)}, 5 * COIN, alice.strAddress, nBurn1);
    const SidechainDeposit d1 = MakeDepositRecord(dtx1, nBurn1, alice.strAddress, 5 * COIN, hashL1a);
    L1ListsDeposit(chain.oracle, d1, 5 * COIN, 0);
    chain.Connect(OnL1(chain.Block({}, [&](CMutableTransaction& cb) { AddDepositToCoinbase(cb, d1); }), hashE1),
                  "d1, the first deposit");

    // Block b: two deposits that spend no treasury output, sharing a running number
    const CMutableTransaction dtx2 = MakeDepositTx(layout, {COutPoint(H(0xd2), 0)}, COIN, bob.strAddress, nBurn2);
    const CMutableTransaction dtx3 = MakeDepositTx(layout, {COutPoint(H(0xd3), 0)}, 2 * COIN, carol.strAddress, nBurn3);
    const SidechainDeposit d2 = MakeDepositRecord(dtx2, nBurn2, bob.strAddress, COIN, hashL1b);
    const SidechainDeposit d3 = MakeDepositRecord(dtx3, nBurn3, carol.strAddress, 2 * COIN, hashL1b, 2);
    L1ListsDeposit(chain.oracle, d2, COIN, 1);
    L1ListsDeposit(chain.oracle, d3, 2 * COIN, 1);
    chain.Connect(OnL1(chain.Block({}, [&](CMutableTransaction& cb) {
        AddDepositToCoinbase(cb, d2);
        AddDepositToCoinbase(cb, d3);
    }), hashE2), "d2 and d3, two deposits of one L1 block");
    BOOST_CHECK(Recorded(d1) && Recorded(d2) && Recorded(d3));

    // Block c: d5 spends the merge M (8 COIN, unknown to FreeBank) and adds 0.5
    const COutPoint outMerged(H(0x3e), 0);
    const CMutableTransaction dtx5 = MakeDepositTx(layout, {outMerged, COutPoint(H(0xd5), 0)}, 8 * COIN + COIN / 2,
                                                   alice.strAddress, nBurn5);
    const SidechainDeposit d5 = MakeDepositRecord(dtx5, nBurn5, alice.strAddress, COIN / 2, hashL1c);
    L1ListsDeposit(chain.oracle, d5, COIN / 2, 2);
    // d4: its own output; d6 spends it (unmerged) and a wallet coin, adding 0.25
    const CMutableTransaction dtx4 = MakeDepositTx(layout, {COutPoint(H(0xd4), 0)}, COIN / 2, bob.strAddress, nBurn4);
    const SidechainDeposit d4 = MakeDepositRecord(dtx4, nBurn4, bob.strAddress, COIN / 2, hashL1c, 2);
    L1ListsDeposit(chain.oracle, d4, COIN / 2, 2);
    const CMutableTransaction dtx6 = MakeDepositTx(layout,
        {COutPoint(CTransaction(dtx4).GetHash(), nBurn4), COutPoint(H(0xd6), 0)}, 3 * COIN / 4, carol.strAddress, nBurn6);
    const SidechainDeposit d6 = MakeDepositRecord(dtx6, nBurn6, carol.strAddress, COIN / 4, hashL1c, 3);
    L1ListsDeposit(chain.oracle, d6, COIN / 4, 2);
    // P: 1 COIN out of d5's 8.5 and d6's 0.75 together
    const CAmount nFee = 1000;
    const CAmount nTreasuryIn = 8 * COIN + COIN / 2 + 3 * COIN / 4;
    CMutableTransaction m6;
    m6.nVersion = 2;
    m6.vin.push_back(CTxIn(COutPoint(CTransaction(dtx5).GetHash(), nBurn5)));
    m6.vin.push_back(CTxIn(COutPoint(CTransaction(dtx6).GetHash(), nBurn6)));
    m6.vout.push_back(CTxOut(nTreasuryIn - COIN - nFee, TreasuryScript(layout)));
    m6.vout.push_back(CTxOut(COIN, CScript() << OP_DUP << OP_HASH160 << std::vector<unsigned char>(20, 0x42) << OP_EQUALVERIFY << OP_CHECKSIG));
    uint256 m6id;
    BOOST_REQUIRE(ComputeM6id(m6, nTreasuryIn, THIS_SIDECHAIN, m6id));
    SidechainDeposit ret;
    ret.nSidechain = THIS_SIDECHAIN;
    ret.strDest = SIDECHAIN_WITHDRAWAL_BUNDLE_RETURN_DEST;
    ret.dtx = m6;
    ret.nBurnIndex = 0;
    ret.amtUserPayout = 0;
    ret.hashMainchainBlock = hashL1c;
    {
        auto& entry = chain.oracle.mapWindowEvents[std::make_pair(hashL1c, hashL1c)];
        L1WithdrawalEvent ev;
        ev.m6id = m6id;
        ev.status = 'S';
        ev.hashMainBlock = hashL1c;
        ev.fHaveSequence = true;
        ev.nSequence = 3;
        CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
        ss << L1MutableTransaction(m6);
        ev.vchTx.assign(ss.begin(), ss.end());
        entry.second.vWithdrawal.push_back(ev);
    }

    // d5 credited its treasury output (8.5), not what it added (0.5)
    SidechainDeposit d5Whole = d5;
    d5Whole.amtUserPayout = 8 * COIN + COIN / 2;
    chain.Reject(OnL1(chain.Block({}, [&](CMutableTransaction& cb) { AddDepositToCoinbase(cb, d5Whole); }, true), hashE3),
                 "invalid-deposit-amount", "a deposit credited the treasury, not what it added");
    // A return that credits something
    SidechainDeposit retPaid = ret;
    retPaid.amtUserPayout = COIN;
    chain.Reject(OnL1(chain.Block({}, [&](CMutableTransaction& cb) { AddDepositToCoinbase(cb, retPaid); }, true), hashE3),
                 "invalid-deposit-amount", "a withdrawal return that credits");

    // Any order (R5): the payout first, then the deposits it spends
    chain.Connect(OnL1(chain.Block({}, [&](CMutableTransaction& cb) { AddDepositToCoinbase(cb, ret); }, true), hashE3),
                  "P before d5, d4, d6");
    const CBlockIndex* const pindexP = TipForTest();
    const auto Block456 = [&]() {
        return OnL1(chain.Block({}, [&](CMutableTransaction& cb) {
            AddDepositToCoinbase(cb, d5);
            AddDepositToCoinbase(cb, d4);
            AddDepositToCoinbase(cb, d6);
        }, true), hashE4);
    };
    chain.Connect(Block456(), "d5, d4 and d6 after P");
    BOOST_CHECK_EQUAL(psidechaintree->GetDeposits(THIS_SIDECHAIN).size(), 7U);

    // A disconnect gives the three outpoints back; they go in again on the new branch
    InvalidateForTest(TipForTest());
    BOOST_CHECK(TipForTest() == pindexP);
    BOOST_CHECK(!Recorded(d5) && !Recorded(d4) && !Recorded(d6));
    BOOST_CHECK(Recorded(ret));
    chain.Connect(Block456(), "d5, d4 and d6 again, on the new branch");
    BOOST_CHECK(Recorded(d5) && Recorded(d4) && Recorded(d6));
}

// One block's deposit records are checked against the L1 with one read per L1 block: five records of L1 block b and
// three of L1 block c ask the window (b, b) once and (c, c) once. The memo keeps every answer, UNKNOWN included,
// and answers as the oracle does.
BOOST_AUTO_TEST_CASE(l1_events_asked_once_per_l1_block)
{
    const Layout layout = Layout::CUSF;
    PegChain chain(layout, GetCoinbaseScript());
    const auto H = [](uint64_t n) { return ArithToUint256(arith_uint256(n)); };
    const uint256 hashL1b = H(0xb2), hashL1c = H(0xb3), hashE1 = H(0xe1);
    MainCacheScope cache({H(0xb0), hashL1b, hashL1c, hashE1});

    std::vector<SidechainDeposit> vDeposit;
    for (int i = 0; i < 8; i++) {
        const TestKey key;
        const bool fB = i < 5;
        uint32_t nBurn = 0;
        const CMutableTransaction dtx = MakeDepositTx(layout, {COutPoint(H(0xd00 + i), 0)}, (i + 1) * COIN, key.strAddress, nBurn);
        const SidechainDeposit d = MakeDepositRecord(dtx, nBurn, key.strAddress, (i + 1) * COIN, fB ? hashL1b : hashL1c, i + 1);
        L1ListsDeposit(chain.oracle, d, (i + 1) * COIN, fB ? 0 : 1);
        vDeposit.push_back(d);
    }
    // The builder: one call per L1 block for the eight, and all eight in its coinbase
    {
        FakeL1Client l1;
        l1.vDepositsToReport = vDeposit;
        chain.oracle.mapWindowCalls.clear();
        CBlock block;
        std::string strError;
        BOOST_REQUIRE_MESSAGE(BlockAssembler(Params()).GenerateBMMBlock(block, strError, nullptr,
            std::vector<CMutableTransaction>(), uint256(), GetCoinbaseScript()), "no block template: " << strError);
        size_t nRecords = 0;
        for (const CTxOut& out : block.vtx[0]->vout) {
            std::vector<unsigned char> vch;
            if (!out.scriptPubKey.IsSidechainObj(vch))
                continue;
            std::unique_ptr<SidechainObj> obj(ParseSidechainObj(vch));
            if (obj && obj->sidechainop == DB_SIDECHAIN_DEPOSIT_OP)
                nRecords++;
        }
        BOOST_CHECK_EQUAL(nRecords, 8U);
        BOOST_CHECK_EQUAL(chain.oracle.mapWindowCalls[std::make_pair(hashL1b, hashL1b)], 1);
        BOOST_CHECK_EQUAL(chain.oracle.mapWindowCalls[std::make_pair(hashL1c, hashL1c)], 1);
    }

    // ConnectBlock: the same
    const auto pblock = OnL1(chain.Block({}, [&](CMutableTransaction& cb) {
        for (const SidechainDeposit& d : vDeposit)
            AddDepositToCoinbase(cb, d);
    }), hashE1);
    chain.oracle.mapWindowCalls.clear();
    chain.Connect(pblock, "eight deposits of two L1 blocks");
    BOOST_CHECK_EQUAL(psidechaintree->GetDeposits(THIS_SIDECHAIN).size(), 8U);
    BOOST_CHECK_EQUAL(chain.oracle.mapWindowCalls[std::make_pair(hashL1b, hashL1b)], 1);
    BOOST_CHECK_EQUAL(chain.oracle.mapWindowCalls[std::make_pair(hashL1c, hashL1c)], 1);

    // The memo on its own: one call per L1 block, the oracle's answer and events, UNKNOWN kept
    L1BlockEventsMemo memo;
    chain.oracle.mapWindowCalls.clear();
    for (int i = 0; i < 3; i++) {
        const L1BlockEventsMemo::Answer& a = memo.Get(hashL1b);
        BOOST_CHECK(a.answer == L1Answer::YES);
        BOOST_CHECK_EQUAL(a.events.vDeposit.size(), 5U);
        BOOST_CHECK_EQUAL(a.mapDepositByOutpoint.size(), 5U);
    }
    for (const SidechainDeposit& d : vDeposit) {
        const L1BlockEventsMemo::Answer& a = memo.Get(d.hashMainchainBlock);
        const auto it = a.mapDepositByOutpoint.find(COutPoint(d.dtx.GetHash(), d.nBurnIndex));
        BOOST_REQUIRE(it != a.mapDepositByOutpoint.end());
        BOOST_CHECK(a.events.vDeposit[it->second].outpoint == COutPoint(d.dtx.GetHash(), d.nBurnIndex));
    }
    BOOST_CHECK(memo.Get(hashL1c).answer == L1Answer::YES);
    BOOST_CHECK_EQUAL(memo.Get(hashL1c).events.vDeposit.size(), 3U);
    const uint256 hashUnlisted = H(0xbf);
    BOOST_CHECK(memo.Get(hashUnlisted).answer == L1Answer::UNKNOWN);
    BOOST_CHECK(memo.Get(hashUnlisted).answer == L1Answer::UNKNOWN);
    BOOST_CHECK_EQUAL(memo.Size(), 3U);
    BOOST_CHECK_EQUAL(chain.oracle.mapWindowCalls[std::make_pair(hashL1b, hashL1b)], 1);
    BOOST_CHECK_EQUAL(chain.oracle.mapWindowCalls[std::make_pair(hashL1c, hashL1c)], 1);
    BOOST_CHECK_EQUAL(chain.oracle.mapWindowCalls[std::make_pair(hashUnlisted, hashUnlisted)], 1);
}

// v1.0.1: the outpoint index is rebuilt from the deposit rows at every
// startup: a DB written before it (rows, no index), and one an older build ran
// on since (a row written without its entry, a row erased leaving its entry)
BOOST_AUTO_TEST_CASE(v101_outpoint_index_rebuilt_from_the_rows)
{
    CSidechainTreeDB db(1 << 20, true /* fMemory */, true /* fWipe */);
    uint32_t nBurn = 0;
    const TestKey alice;
    const auto Row = [&](uint64_t nCoin, CAmount amt) {
        const CMutableTransaction dtx = MakeDepositTx(Layout::CUSF, {COutPoint(ArithToUint256(arith_uint256(nCoin)), 0)},
                                                      amt, alice.strAddress, nBurn);
        return MakeDepositRecord(dtx, nBurn, alice.strAddress, amt, ArithToUint256(arith_uint256(0xa1)));
    };
    const auto Out = [](const SidechainDeposit& d) { return COutPoint(d.dtx.GetHash(), d.nBurnIndex); };
    // As a v1.0.0 node wrote it: the row under its ID, and the pointer
    const SidechainDeposit d1 = Row(0xd1, 5 * COIN);
    BOOST_REQUIRE(SideDBTestAccess::Write(db, std::make_pair(DB_SIDECHAIN_DEPOSIT_OP, d1.GetID()), d1));
    BOOST_REQUIRE(SideDBTestAccess::Write(db, 'x', d1.GetID()));
    BOOST_CHECK(!db.HaveDepositOutpoint(Out(d1)));
    BOOST_REQUIRE(db.BuildDepositOutpointIndex());
    BOOST_CHECK(db.HaveDepositOutpoint(Out(d1)));
    BOOST_CHECK(!db.HaveDepositOutpoint(COutPoint(d1.dtx.GetHash(), d1.nBurnIndex + 1)));
    // An older build in between: it writes d2's row without an entry and
    // erases d1's row, leaving d1's entry. The next start puts both right.
    const SidechainDeposit d2 = Row(0xd2, COIN);
    BOOST_REQUIRE(SideDBTestAccess::Write(db, std::make_pair(DB_SIDECHAIN_DEPOSIT_OP, d2.GetID()), d2));
    BOOST_REQUIRE(SideDBTestAccess::Erase(db, std::make_pair(DB_SIDECHAIN_DEPOSIT_OP, d1.GetID())));
    BOOST_REQUIRE(db.BuildDepositOutpointIndex());
    BOOST_CHECK(db.HaveDepositOutpoint(Out(d2)));
    BOOST_CHECK(!db.HaveDepositOutpoint(Out(d1)));
}

// The rebuild in batches: cut short after any batch and run again at the next start, it leaves the index the rows give
// (every row's entry, the later ID's for two rows of one outpoint, no other), as one run does: missing and stale
// entries (a gone row's, another row's ID, a value no ID) put right; a run on a right index writes nothing.
BOOST_AUTO_TEST_CASE(outpoint_index_rebuilt_in_batches)
{
    static const char OUTPOINT_ENTRY = 'o';   // txdb.cpp's DB_SIDECHAIN_DEPOSIT_OUTPOINT
    const TestKey alice;
    const auto Out = [](const SidechainDeposit& d) { return COutPoint(d.dtx.GetHash(), d.nBurnIndex); };
    std::vector<SidechainDeposit> vRow;
    for (uint32_t i = 0; i < 60; i++) {
        uint32_t nBurn = 0;
        const CMutableTransaction dtx = MakeDepositTx(Layout::CUSF, {COutPoint(ArithToUint256(arith_uint256(0xe00 + i)),
                                                      0)}, (1 + i) * COIN, alice.strAddress, nBurn);
        vRow.push_back(MakeDepositRecord(dtx, nBurn, alice.strAddress, (1 + i) * COIN,
                                         ArithToUint256(arith_uint256(0xa1))));
    }
    // A second row of row 0's outpoint, another L1 block's
    vRow.push_back(MakeDepositRecord(vRow[0].dtx, vRow[0].nBurnIndex, alice.strAddress, COIN,
                                     ArithToUint256(arith_uint256(0xa2))));
    BOOST_REQUIRE(vRow.back().GetID() != vRow[0].GetID());
    std::vector<SidechainDeposit> vGone;   // rows gone, their entries left
    for (uint32_t i = 0; i < 12; i++)
        vGone.push_back(MakeDepositRecord(vRow[1].dtx, vRow[1].nBurnIndex + 1 + i, alice.strAddress, COIN,
                                          ArithToUint256(arith_uint256(0xa3))));
    // The index the rows give: rows in ID order, the later ID's entry for a shared outpoint
    std::map<COutPoint, uint256> mapWant;
    {
        std::map<uint256, COutPoint> mapByID;
        for (const SidechainDeposit& d : vRow)
            mapByID[d.GetID()] = Out(d);
        for (const auto& p : mapByID)
            mapWant[p.second] = p.first;
    }
    const auto fnSeed = [&](CSidechainTreeDB& db) {
        for (size_t i = 0; i < vRow.size(); i++)
            BOOST_REQUIRE(SideDBTestAccess::Write(db, std::make_pair(DB_SIDECHAIN_DEPOSIT_OP, vRow[i].GetID()), vRow[i]));
        // Half the entries present; a gone row's; an entry naming another row; a value no row ID
        for (size_t i = 0; i < vRow.size(); i += 2)
            BOOST_REQUIRE(SideDBTestAccess::Write(db, std::make_pair(OUTPOINT_ENTRY, Out(vRow[i])),
                                                  vRow[i].GetID()));
        for (const SidechainDeposit& gone : vGone)
            BOOST_REQUIRE(SideDBTestAccess::Write(db, std::make_pair(OUTPOINT_ENTRY, Out(gone)), gone.GetID()));
        BOOST_REQUIRE(SideDBTestAccess::Write(db, std::make_pair(OUTPOINT_ENTRY, Out(vRow[3])),
                                              vRow[4].GetID()));
        BOOST_REQUIRE(SideDBTestAccess::Write(db, std::make_pair(OUTPOINT_ENTRY, Out(vRow[5])),
                                              std::string("not an ID")));
    };
    const auto fnIndex = [](CSidechainTreeDB& db) {
        std::map<COutPoint, uint256> map;
        std::unique_ptr<CDBIterator> it(db.NewIterator());
        for (it->Seek(std::make_pair(OUTPOINT_ENTRY, COutPoint(uint256(), 0))); it->Valid(); it->Next()) {
            std::pair<char, COutPoint> key;
            uint256 id;
            if (!it->GetKey(key) || key.first != OUTPOINT_ENTRY)
                break;
            if (it->GetValueSize() != 32 || !it->GetValue(id))
                id.SetHex(std::string(64, 'e'));   // a value no ID (left by a run cut short)
            map[key.second] = id;
        }
        return map;
    };
    // One run, in one batch
    CSidechainTreeDB::DepositIndexRebuild one;
    {
        CSidechainTreeDB db(1 << 20, true /* fMemory */, true /* fWipe */);
        fnSeed(db);
        BOOST_REQUIRE(db.BuildDepositOutpointIndex(SIDEDB_STARTUP_BATCH_BYTES, 0, &one));
        BOOST_CHECK(fnIndex(db) == mapWant);
        BOOST_CHECK_EQUAL(one.nRows, vRow.size());
        BOOST_CHECK_EQUAL(one.nErased, vGone.size() + 2);   // the gone rows', the other row's ID, the value no ID
        BOOST_CHECK_EQUAL(one.nChunks, 2U);   // the erasures, then the writes
        CSidechainTreeDB::DepositIndexRebuild again;
        BOOST_REQUIRE(db.BuildDepositOutpointIndex(SIDEDB_STARTUP_BATCH_BYTES, 0, &again));
        BOOST_CHECK_EQUAL(again.nErased + again.nWritten + again.nChunks, 0U);
    }
    // In batches of about 256 bytes (a few entries each), cut short after each batch in turn
    size_t nChunks = 0;
    {
        CSidechainTreeDB db(1 << 20, true, true);
        fnSeed(db);
        CSidechainTreeDB::DepositIndexRebuild all;
        BOOST_REQUIRE(db.BuildDepositOutpointIndex(256, 0, &all));
        BOOST_CHECK(fnIndex(db) == mapWant);
        BOOST_CHECK_EQUAL(all.nWritten, one.nWritten);
        nChunks = all.nChunks;
        BOOST_CHECK(nChunks >= 6);
    }
    // Cut inside the erasures, between them and the writes, and inside the writes
    std::set<std::string> setWhere;
    for (size_t k = 1; k < nChunks; k++) {
        CSidechainTreeDB db(1 << 20, true, true);
        fnSeed(db);
        CSidechainTreeDB::DepositIndexRebuild cut, next;
        BOOST_REQUIRE(db.BuildDepositOutpointIndex(256, k, &cut));
        BOOST_CHECK_EQUAL(cut.nChunks, k);
        setWhere.insert(cut.nWritten > 0 ? "writes" : cut.nErased == one.nErased ? "between" : "erasures");
        BOOST_CHECK(fnIndex(db) != mapWant);
        BOOST_REQUIRE(db.BuildDepositOutpointIndex(256, 0, &next));
        BOOST_CHECK_MESSAGE(fnIndex(db) == mapWant, "cut short after batch " << k);
        BOOST_TEST_MESSAGE("cut short after batch " << k << " of " << nChunks << " (" << cut.nErased << " erased, "
                           << cut.nWritten << " written): then " << next.nErased << " erased and " << next.nWritten
                           << " written in " << next.nChunks << " batches of " << next.nBytes << " bytes, "
                           << next.nMicros << " us");
    }
    BOOST_CHECK(setWhere == std::set<std::string>({"erasures", "between", "writes"}));
}

// ---------------------------------------------------------------------------
// PG-1 (D-2026-11-13-3): the consensus shortfall. A mainchain payout from this slot that is not the pending bundle's is
// counted once, checked with the L1: an m6id FreeBank never made, or a bundle that failed here (its withdrawals went
// back to their owners). A commit for the pending bundle's m6id is refused (that is its paid mark); the undo takes it off.
// ---------------------------------------------------------------------------
PEGBIND_BOTH_LAYOUTS(pg1_shortfall_counted_once)
{
    const uint256 hashA = ArithToUint256(arith_uint256(0x5a1));
    const uint256 hashE1 = ArithToUint256(arith_uint256(0x5e1)), hashE2 = ArithToUint256(arith_uint256(0x5e2));
    MainCacheScope cache({ArithToUint256(arith_uint256(0x5a0)), hashA, hashE1, hashE2});
    PegChain chain(layout, scriptCoinbase);
    chain.Connect(chain.Block({chain.Withdrawal(COIN / 10)}), "W");
    const SidechainWithdrawalBundle bundle = ConnectBundleBlock(chain, "B (pending)");

    // A real M6's layout (security's R2): the treasury input, vout[0] the treasury's change (OP_DRIVECHAIN <slot>
    // OP_TRUE, much more than the payout), then the payout of 0.4
    CMutableTransaction m6;
    m6.vin.push_back(CTxIn(COutPoint(uint256S("0x7e"), 0)));
    m6.vout.push_back(CTxOut(250 * COIN, CScript() << OP_NOP5 << std::vector<unsigned char>{(unsigned char)THIS_SIDECHAIN} << OP_TRUE));
    m6.vout.push_back(CTxOut(4 * COIN / 10, CScript() << OP_TRUE));
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << L1MutableTransaction(m6);
    L1WithdrawalEvent ev;
    ev.m6id = uint256S("0xf0f0");
    ev.status = 'S';
    ev.hashMainBlock = hashA;
    ev.vchTx.assign(ss.begin(), ss.end());
    chain.oracle.eventsAnyWindow.vWithdrawal.push_back(ev);
    chain.oracle.fAnyWindow = true;
    const CAmount nAmt = UnexpectedPayoutAmount(ev);
    BOOST_CHECK_EQUAL(nAmt, 4 * COIN / 10);
    const std::set<uint256> setPending = PendingBundleM6ids();
    BOOST_REQUIRE_EQUAL(setPending.size(), 1U);
    BOOST_CHECK(setPending.count(BundleM6id(bundle.tx)));
    BOOST_CHECK(IsUnexpectedPayout(ev, setPending));
    L1WithdrawalEvent evOurs = ev;
    evOurs.m6id = BundleM6id(bundle.tx);
    BOOST_CHECK(!IsUnexpectedPayout(evOurs, setPending));

    auto WithCommit = [&](const uint256& m6id, CAmount amount, const uint256& hashE) {
        return OnL1(chain.Block({}, [&](CMutableTransaction& cb) {
            cb.vout.push_back(CTxOut(0, GenerateUnexpectedPayoutCommit(m6id, hashA, amount)));
        }, true), hashE);
    };
    chain.Reject(WithCommit(BundleM6id(bundle.tx), 0, hashE1), "bad-shortfall-expected", "a pending bundle's payout");

    // The builder finds the payout itself (its 144-block look-back, security's R5) and commits it
    const auto pblockCount = OnL1(chain.Block({}, nullptr, true), hashE1);
    bool fBuilderCommitted = false;
    for (const CTxOut& out : pblockCount->vtx[0]->vout) {
        uint256 m6, hashL1;
        CAmount amount = 0;
        if (ParseUnexpectedPayoutCommit(out.scriptPubKey, m6, hashL1, amount))
            fBuilderCommitted = m6 == ev.m6id && hashL1 == hashA && amount == nAmt;
    }
    BOOST_CHECK_MESSAGE(fBuilderCommitted, LayoutName(layout) << ": the builder did not commit the foreign payout");
    // FR-1 DAMAGED step 3 (CR2-28): a shortfall total that doesn't decode stops the node with the side marker on the
    // parent (before: the total restarted at 0, and this count was written as the first)
    {
        const uint256 hashParent = TipForTest()->GetBlockHash();
        const std::string strKey = SidechainRawKey('y'), strJunk("\x01", 1);
        SetSidechainRecord(strKey, &strJunk);
        chain.Process(pblockCount);
        CheckDamageAbortOn(pblockCount, hashParent, std::string(LayoutName(layout)) + ": a shortfall total that doesn't decode");
        SetSidechainRecord(strKey, nullptr);
    }
    chain.Connect(pblockCount, "the foreign payout, counted");
    CAmount nTotal = 0;
    int64_t nEvents = 0;
    ShortfallTotal(nTotal, nEvents);
    BOOST_CHECK_EQUAL(nTotal, nAmt);
    BOOST_CHECK_EQUAL(nEvents, 1);
    BOOST_CHECK(psidechaintree->HaveShortfall(ev.m6id, hashA));

    chain.Reject(WithCommit(ev.m6id, nAmt, hashE2), "bad-shortfall-duplicate", "counted twice");

    InvalidateForTest(TipForTest());
    ShortfallTotal(nTotal, nEvents);
    BOOST_CHECK_EQUAL(nTotal, 0);
    BOOST_CHECK_EQUAL(nEvents, 0);
    BOOST_CHECK(!psidechaintree->HaveShortfall(ev.m6id, hashA));
}

// PG-1 (D-2026-11-13-3): a bundle that failed here is never pending again, and a mainchain payout of it counts as a
// shortfall (its withdrawals went back to their owners).
PEGBIND_BOTH_LAYOUTS(pg1_failed_bundle_payout_is_shortfall)
{
    PegChain chain(layout, scriptCoinbase);
    chain.Connect(chain.Block({chain.Withdrawal(COIN / 10)}), "W");
    const SidechainWithdrawalBundle bundle = ConnectBundleBlock(chain, "B");
    const uint256 hashB = bundle.tx.GetHash();
    chain.L1BundleEvent(hashB, 'F');
    chain.Connect(chain.Block({}, [&](CMutableTransaction& cb) { AddMark(cb, hashB, true); }), "fail commit");
    SidechainWithdrawalBundle row;
    BOOST_REQUIRE(psidechaintree->GetWithdrawalBundle(hashB, row));
    BOOST_REQUIRE_EQUAL(row.status, WITHDRAWAL_BUNDLE_FAILED);
    const std::set<uint256> setPending = PendingBundleM6ids();
    BOOST_CHECK(setPending.empty());
    L1WithdrawalEvent ev;
    ev.m6id = BundleM6id(bundle.tx);
    ev.status = 'S';
    ev.hashMainBlock = ArithToUint256(arith_uint256(0x5a2));
    BOOST_CHECK(IsUnexpectedPayout(ev, setPending));
}

// S5X-2b (security 11-19, Medium; testing's headers_replay step 2b): an L1 block carries at most one slot-130
// commitment. Once E's is known (its h*, or none), every header naming E is answered locally - no connection check,
// no L1 call - and a header with another commitment is refused at DoS 10. Before, each copy that varied a covered field
// (S5X-2 put the parent in the commitment) cost ~3 enforcer calls under cs_main at +1 ban score.
BOOST_AUTO_TEST_CASE(s5x_2b_known_commitment_answers_locally)
{
    TestL1Oracle oracle;
    const uint256 hashL1 = GetRandHash(), hashL1None = GetRandHash();
    uint256 hashParent;
    uint32_t nTime = 0;
    {
        LOCK(cs_main);
        hashParent = chainActive.Genesis()->GetBlockHash();   // the fixture's chain may be genesis only
        nTime = (uint32_t)chainActive.Genesis()->GetBlockTime() + 600;
    }
    bmmCache.CacheMainBlockHash(hashL1);
    bmmCache.CacheMainBlockHash(hashL1None);
    bmmCache.CacheMainBlockTime(hashL1, nTime);
    bmmCache.CacheMainBlockTime(hashL1None, nTime);

    CBlockHeader header;
    header.nVersion = 0x20000000;
    header.hashPrevBlock = hashParent;
    header.hashMerkleRoot = GetRandHash();
    header.nTime = nTime;
    header.hashMainchainBlock = hashL1;
    bmmCache.CacheMainBlockCommitment(hashL1, true, BMMCommitment(header));   // what the first answer for E said
    bmmCache.CacheMainBlockCommitment(hashL1None, false, uint256());           // an E that carries no slot-130 bid
    bool fYes = false;
    BOOST_CHECK(bmmCache.GetMainBlockCommitmentAnswer(hashL1, BMMCommitment(header), fYes) && fYes);

    const int nCalls = oracle.nBmmCalls;
    CValidationState state0;
    BOOST_CHECK(ProcessNewBlockHeaders({header}, state0, Params()));          // E's own commitment: accepted
    for (int i = 0; i < 4; i++) {
        CBlockHeader h = header;
        if (i == 0) h.hashPrevBlock = header.GetHash();                       // reparented onto a known header (2b)
        if (i == 1) h.nVersion++;
        if (i == 2) h.hashWithdrawalBundle = GetRandHash();
        if (i == 3) h.hashMainchainBlock = hashL1None;                        // an E with no bid at all
        CValidationState state;
        BOOST_CHECK(!ProcessNewBlockHeaders({h}, state, Params()));
        int nDoS = 0;
        BOOST_CHECK(state.IsInvalid(nDoS));
        if (i == 0) {
            // anchored in the same E as its new parent: the L1-order rule refuses it first, also with no L1 call
            BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-mc-order");
        } else {
            BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-bmm");
            BOOST_CHECK_EQUAL(nDoS, 10);
        }
    }
    BOOST_CHECK_EQUAL(oracle.nBmmCalls, nCalls);                              // not one L1 call
}


// S5X-2: bmm.dat's verified-BMM hashes from a file written before the bid committed to the header (v1.2.1 and older:
// required 20500, or the legacy 160000) are dropped on load, so -reindex checks those blocks' bids again; its deposit
// entries are kept. A file this build writes keeps its BMM entries.
BOOST_AUTO_TEST_CASE(s5x_2_bmm_cache_from_before_s5x_2_dropped)
{
    const fs::path path = GetDataDir() / "bmm.dat";
    auto write = [&](int nRequired, const uint256& hashBMM, const uint256& txidDeposit) {
        CAutoFile fileout(fsbridge::fopen(path, "wb"), SER_DISK, CLIENT_VERSION);
        BOOST_REQUIRE(!fileout.IsNull());
        fileout << nRequired << CLIENT_VERSION;
        fileout << (int)0;                      // withdrawal bundles
        fileout << (int)1 << hashBMM;           // verified BMM
        fileout << (int)1 << txidDeposit;       // verified deposits
    };
    for (int nRequired : {FREEBANK_CACHE_MIN_VERSION, 160000}) {
        const uint256 hashOld = GetRandHash(), txidOld = GetRandHash();
        write(nRequired, hashOld, txidOld);
        LoadBMMCache();
        BOOST_CHECK_MESSAGE(!bmmCache.HaveVerifiedBMM(hashOld), "required " << nRequired << ": BMM entry kept");
        BOOST_CHECK_MESSAGE(bmmCache.HaveVerifiedDeposit(txidOld), "required " << nRequired << ": deposit entry lost");
    }
    const uint256 hashNew = GetRandHash(), txidNew = GetRandHash();
    write(BMM_CACHE_S5X2_MIN_VERSION, hashNew, txidNew);
    LoadBMMCache();
    BOOST_CHECK(bmmCache.HaveVerifiedBMM(hashNew));
    BOOST_CHECK(bmmCache.HaveVerifiedDeposit(txidNew));

    // this build's own file says it needs S5X-2 and reads back whole
    DumpBMMCache();
    {
        CAutoFile filein(fsbridge::fopen(path, "rb"), SER_DISK, CLIENT_VERSION);
        BOOST_REQUIRE(!filein.IsNull());
        int nRequired = 0, nWrote = 0;
        filein >> nRequired >> nWrote;
        BOOST_CHECK_EQUAL(nRequired, BMM_CACHE_S5X2_MIN_VERSION);
        BOOST_CHECK_EQUAL(nWrote, CLIENT_VERSION);
    }
    LoadBMMCache();
    BOOST_CHECK(bmmCache.HaveVerifiedBMM(hashNew));
    fs::remove(path);
}

// ---------------------------------------------------------------------------
// The shortfall commit is checked with the L1 (testing, mutation batch 3): it counts only a payout the L1 made, for that
// m6id and amount, in an L1 block at or below the block's own. Each refusal below is the only check that stops its
// input: with it removed the block connects. The builder's own commits are taken out so each block holds one.
// ---------------------------------------------------------------------------
PEGBIND_BOTH_LAYOUTS(pg1_shortfall_commit_is_checked_with_the_l1)
{
    const uint256 hashA = ArithToUint256(arith_uint256(0x5b1));
    const uint256 hashE1 = ArithToUint256(arith_uint256(0x5c1)), hashE2 = ArithToUint256(arith_uint256(0x5c2));
    MainCacheScope cache({ArithToUint256(arith_uint256(0x5b0)), hashA, hashE1, hashE2});
    PegChain chain(layout, scriptCoinbase);

    // A foreign M6 in L1 block A, laid out as pg1_shortfall_counted_once's: the treasury's change, then a payout of 0.4
    CMutableTransaction m6;
    m6.vin.push_back(CTxIn(COutPoint(uint256S("0x7f"), 0)));
    m6.vout.push_back(CTxOut(250 * COIN, CScript() << OP_NOP5 << std::vector<unsigned char>{(unsigned char)THIS_SIDECHAIN} << OP_TRUE));
    m6.vout.push_back(CTxOut(4 * COIN / 10, CScript() << OP_TRUE));
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << L1MutableTransaction(m6);
    L1WithdrawalEvent ev;
    ev.m6id = uint256S("0xf1f1");
    ev.status = 'S';
    ev.hashMainBlock = hashA;
    ev.vchTx.assign(ss.begin(), ss.end());
    chain.oracle.eventsAnyWindow.vWithdrawal.push_back(ev);
    chain.oracle.fAnyWindow = true;
    const CAmount nAmt = UnexpectedPayoutAmount(ev);
    BOOST_REQUIRE_EQUAL(nAmt, 4 * COIN / 10);
    BOOST_REQUIRE(PendingBundleM6ids().empty());

    auto WithCommit = [&](const uint256& m6id, const uint256& hashL1, CAmount amount, const uint256& hashE) {
        return OnL1(chain.Block({}, [&](CMutableTransaction& cb) {
            std::vector<CTxOut> vKeep;
            for (const CTxOut& out : cb.vout) {
                uint256 m6, hashOut;
                CAmount a = 0;
                if (!ParseUnexpectedPayoutCommit(out.scriptPubKey, m6, hashOut, a))
                    vKeep.push_back(out);
            }
            cb.vout = vKeep;
            cb.vout.push_back(CTxOut(0, GenerateUnexpectedPayoutCommit(m6id, hashL1, amount)));
        }, true), hashE);
    };

    chain.Reject(WithCommit(uint256S("0xdead"), hashA, nAmt, hashE1), "bad-shortfall-l1", "an m6id the L1 never paid");
    chain.Reject(WithCommit(ev.m6id, hashE1, nAmt + 1, hashE1), "bad-shortfall-l1", "the L1's m6id at another amount");
    chain.Reject(WithCommit(ev.m6id, hashE2, nAmt, hashE1), "bad-shortfall-l1-order", "an L1 block above the block's own");
    CAmount nTotal = 0;
    int64_t nEvents = 0;
    ShortfallTotal(nTotal, nEvents);
    BOOST_CHECK_EQUAL(nTotal, 0);
    BOOST_CHECK_EQUAL(nEvents, 0);

    chain.Connect(WithCommit(ev.m6id, hashA, nAmt, hashE1), "the payout as the L1 made it");
    ShortfallTotal(nTotal, nEvents);
    BOOST_CHECK_EQUAL(nTotal, nAmt);
    BOOST_CHECK_EQUAL(nEvents, 1);
}

// ---------------------------------------------------------------------------
// The coinbase's bundle-hash commit names the latest bundle (testing, mutation batch 3). The header field is checked on
// its own (b8_header_bundle_field_empty_while_no_bundle), so a wrong coinbase commit under a right header needs its own
// case. A block without the commit is refused too.
// ---------------------------------------------------------------------------
PEGBIND_BOTH_LAYOUTS(b8_coinbase_bundle_commit_names_the_latest_bundle)
{
    PegChain chain(layout, scriptCoinbase);
    const CTransactionRef txW = chain.Withdrawal(COIN / 10);
    chain.Connect(chain.Block({txW}, nullptr, true), "W");
    const SidechainWithdrawalBundle bundle = ConnectBundleBlock(chain, "bundle");
    const uint256 hashBundle = bundle.tx.GetHash();
    BOOST_REQUIRE(LastBundleHash() == hashBundle);
    const uint256 hashJunk = ArithToUint256(arith_uint256(0xbad));

    const auto pblock = chain.Block();
    int nCommits = 0;
    for (const CTxOut& out : pblock->vtx[0]->vout) {
        uint256 hashCommit;
        if (out.scriptPubKey.IsWithdrawalBundleHashCommit(hashCommit)) {
            ++nCommits;
            BOOST_CHECK(hashCommit == hashBundle);
        }
    }
    BOOST_REQUIRE_EQUAL(nCommits, 1);
    BOOST_REQUIRE(pblock->hashWithdrawalBundle == hashBundle);

    chain.Reject(chain.Block({}, [&](CMutableTransaction& cb) {
        for (CTxOut& out : cb.vout) {
            uint256 hashCommit;
            if (out.scriptPubKey.IsWithdrawalBundleHashCommit(hashCommit))
                out.scriptPubKey = GenerateWithdrawalBundleHashCommit(hashJunk);
        }
    }, true), "bad-withdrawal-bundle-commit", "coinbase commit names another bundle, header right");
    chain.Reject(chain.Block({}, [&](CMutableTransaction& cb) {
        std::vector<CTxOut> vKeep;
        for (const CTxOut& out : cb.vout) {
            uint256 hashCommit;
            if (!out.scriptPubKey.IsWithdrawalBundleHashCommit(hashCommit))
                vKeep.push_back(out);
        }
        cb.vout = vKeep;
    }, true), "no-withdrawal-bundle-commit", "no coinbase commit");
    chain.Connect(pblock, "the builder's block");
}

// ---------------------------------------------------------------------------
// A withdrawal must be new (testing, mutation batch 3; the v0.2.18 rule). Its id hashes the withdrawal object, and a tx
// can carry a copy of another tx's object, so the block rule is what stops a second row under one id: in the same block
// and in a later one (the DB). The mempool refuses the copy (withdrawal-not-new), so the blocks are built by hand.
// ---------------------------------------------------------------------------
PEGBIND_BOTH_LAYOUTS(withdrawal_id_must_be_new_in_a_block)
{
    PegChain chain(layout, scriptCoinbase);
    const CTransactionRef tx1 = chain.Withdrawal(COIN / 10);
    auto Copy = [&](const CTransactionRef& tx) {
        CMutableTransaction m(*tx);
        m.vin[0] = CTxIn(chain.Coin(COIN));
        return MakeTransactionRef(std::move(m));
    };
    const CTransactionRef tx2 = Copy(tx1), tx3 = Copy(tx1);
    const uint256 wid = WithdrawalOf(tx1).GetID();
    BOOST_REQUIRE(tx2->GetHash() != tx1->GetHash() && tx3->GetHash() != tx1->GetHash());
    BOOST_REQUIRE(WithdrawalOf(tx2).GetID() == wid && WithdrawalOf(tx3).GetID() == wid);

    chain.Reject(chain.Block({tx1, tx2}, nullptr, true), "bad-withdrawal-not-new", "one id twice in one block");
    chain.Connect(chain.Block({tx1}, nullptr, true), "the first");
    chain.Reject(chain.Block({tx3}, nullptr, true), "bad-withdrawal-not-new", "the id again in a later block");
    SidechainWithdrawal held;
    BOOST_REQUIRE(psidechaintree->GetWithdrawal(wid, held));
    BOOST_CHECK(held.GetID() == wid);   // the first row is still there
}

// ---------------------------------------------------------------------------
// The coinbase's prev-block commit names the block's own sidechain parent (testing, mutation batch 3). With the L1 half
// right and the BMM answered yes, a commit naming another sidechain parent is refused (c1_bmm_three_answers covers the
// L1 half).
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(c1_bmm_coinbase_names_the_sidechain_parent)
{
    TestL1Oracle oracle;
    const uint256 hashG = ArithToUint256(arith_uint256(0xa0)), hashP = ArithToUint256(arith_uint256(0xa1)),
                  hashE = ArithToUint256(arith_uint256(0xa2));
    MainCacheScope cache({hashG, hashP, hashE});
    oracle.mapTime[hashE] = 1790000000;
    const uint256 hashParent = ArithToUint256(arith_uint256(0x5c));

    int nBlock = 0;
    auto Block = [&](const uint256& hashPrevSide) {
        CBlock block;
        block.hashPrevBlock = hashParent;
        block.hashMainchainBlock = hashE;
        block.nTime = oracle.mapTime[hashE];
        block.hashMerkleRoot = ArithToUint256(arith_uint256(0xb100 + ++nBlock)); // h*, and a fresh block hash
        CMutableTransaction cb;
        cb.vin.resize(1);
        cb.vin[0].prevout.SetNull();
        cb.vout.push_back(CTxOut(0, GeneratePrevBlockCommit(hashP, hashPrevSide)));
        block.vtx.push_back(MakeTransactionRef(std::move(cb)));
        oracle.mapBmm[std::make_pair(hashE, BMMCommitment(block))] = L1Answer::YES;
        return block;
    };

    BOOST_CHECK_EQUAL(BmmVerdict(Block(hashParent)), "yes");
    BOOST_CHECK_EQUAL(BmmVerdict(Block(ArithToUint256(arith_uint256(0x5d)))), "no:bad-sc-prev:25");
}

// ---------------------------------------------------------------------------
// The L1-order rule refuses a block anchored BELOW its parent's L1 block, in each half alone (testing, mutation batch
// 3). The header half (AcceptBlockHeader) decides it with no L1 call when both anchors are in our list; the block half
// (ContextualCheckBlock) decides it for a block whose header came in before the list knew both. A same-anchor block is
// also refused (equal positions); s5x_2b covers that header case.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(mc_order_anchor_below_the_parent_is_refused_in_each_half)
{
    const uint256 hashA = ArithToUint256(arith_uint256(0x6a1));
    const uint256 hashE1 = ArithToUint256(arith_uint256(0x6e1)), hashE2 = ArithToUint256(arith_uint256(0x6e2));
    MainCacheScope cache({ArithToUint256(arith_uint256(0x6a0)), hashA, hashE1, hashE2});
    PegChain chain(Layout::CUSF, GetCoinbaseScript());
    chain.Connect(OnL1(chain.Block({}, nullptr, true), hashE1), "the parent, anchored in E1");

    auto BlockHalf = [&](const uint256& hashMain) {
        const auto pblock = OnL1(chain.Block({}, nullptr, true), hashMain);
        CValidationState state;
        LOCK(cs_main);
        const bool fOk = TestBlockValidity(state, Params(), *pblock, chainActive.Tip(), true, false);
        return fOk ? std::string("ok") : state.GetRejectReason();
    };
    BOOST_CHECK_EQUAL(BlockHalf(hashA), "bad-mc-order");    // below the parent's anchor
    BOOST_CHECK_EQUAL(BlockHalf(hashE1), "bad-mc-order");   // the parent's own anchor
    BOOST_CHECK_EQUAL(BlockHalf(hashE2), "ok");             // above it

    // The header's bid is the one A carries (as s5x_2b), so nothing but the order rule can refuse it, and no L1
    // refresh is needed
    const CBlockHeader header = OnL1(chain.Block({}, nullptr, true), hashA)->GetBlockHeader();
    bmmCache.CacheMainBlockCommitment(hashA, true, BMMCommitment(header));
    CValidationState state;
    BOOST_CHECK(!ProcessNewBlockHeaders({header}, state, Params()));
    int nDoS = 0;
    BOOST_CHECK(state.IsInvalid(nDoS));
    BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-mc-order");
    BOOST_CHECK_EQUAL(nDoS, 100);
}

// ---------------------------------------------------------------------------
// Chain max run 1, CR1-4 (security 12-03: raised to Medium). When the L1 can't
// tell yet partway through one activation, the blocks already connected in
// that step are never announced. ConnectTip's non-invalid failure returns
// false from ActivateBestChainStep (validation.cpp 7152 on ec535ee8), and
// ActivateBestChain returns (7252) before its BlockConnected loop, so the
// wallet, ZMQ and peers never see those blocks, and the next flush moves the
// wallet locator past them (only -rescan brings them back). FreeBank made such
// failures routine (state.Error "can't tell yet" for BMM, deposits, marks,
// shortfalls). The rule: every block on the active chain after an activation
// was announced with BlockConnected, and UpdatedBlockTip names the tip.
//
// Here: P1..P4 connect; the chain goes back below P1 and P1 is fed again, so
// one activation connects P1, P2 and P3 (their BMM known, as for blocks this
// node verified when they came) and stops at P4, whose bid the L1 can't tell
// yet.
// ---------------------------------------------------------------------------
namespace {
struct ConnectedRecorder : public CValidationInterface {
    std::map<uint256, int> mapConnected;
    uint256 hashLastTip;
    ConnectedRecorder() { RegisterValidationInterface(this); }
    ~ConnectedRecorder()
    {
        UnregisterValidationInterface(this);
        SyncWithValidationInterfaceQueue();
    }
protected:
    void BlockConnected(const std::map<uint256, BitAssetTransactionData>&, const std::shared_ptr<const CBlock>& block,
                        const CBlockIndex*, const std::vector<CTransactionRef>&) override
    {
        mapConnected[block->GetHash()]++;
    }
    void UpdatedBlockTip(const CBlockIndex* pindexNew, const CBlockIndex*, bool) override
    {
        hashLastTip = pindexNew->GetBlockHash();
    }
};
} // namespace

BOOST_AUTO_TEST_CASE(cr1_4_blocks_connected_before_an_l1_cant_tell_are_announced)
{
    PegChain chain(Layout::CUSF, GetCoinbaseScript());
    FakeL1Client l1;
    std::deque<uint256> deqChain;
    for (int h = 0; h <= 1; h++) {
        deqChain.push_back(ArithToUint256(arith_uint256(0xc44000 + h)));
        l1.vChain.push_back(deqChain.back());
    }
    MainCacheScope cache(deqChain);

    // The next block on the tip, its coinbase committing to the L1 tip, anchored in the next L1 block
    auto Next = [&]() {
        const auto pblock = chain.Block();
        const uint256 hashE = ArithToUint256(arith_uint256(0xc44000 + deqChain.size()));
        deqChain.push_back(hashE);
        l1.vChain.push_back(hashE);
        bmmCache.ReplaceMainBlockCache(deqChain);
        const auto pAnchored = OnL1(pblock, hashE);
        bmmCache.CacheMainBlockTime(hashE, pAnchored->nTime);
        return pAnchored;
    };
    const CBlockIndex* const pindexBase = TipForTest();
    ConnectedRecorder recorder;
    std::vector<std::shared_ptr<const CBlock>> vP;
    for (int i = 1; i <= 4; i++) {
        vP.push_back(Next());
        chain.Connect(vP.back(), strprintf("P%d", i));
    }
    // Control: the recorder sees ordinary connects, one activation each
    SyncWithValidationInterfaceQueue();
    for (int i = 0; i < 4; i++)
        BOOST_REQUIRE_MESSAGE(recorder.mapConnected[vP[i]->GetHash()] == 1, "control: P" << i + 1 << " connected unannounced");
    BOOST_REQUIRE(recorder.hashLastTip == vP[3]->GetHash());
    bmmCache.CacheVerifiedBMM(vP[1]->GetHash());
    bmmCache.CacheVerifiedBMM(vP[2]->GetHash());

    const CBlockIndex* pindexP1 = nullptr;
    {
        LOCK(cs_main);
        pindexP1 = mapBlockIndex[vP[0]->GetHash()];
    }
    InvalidateForTest(pindexP1);
    BOOST_REQUIRE(TipForTest() == pindexBase);
    {
        LOCK(cs_main);
        ResetBlockFailureFlags(const_cast<CBlockIndex*>(pindexP1));
    }
    bool fReorg = false;
    std::vector<uint256> vOrphan;
    BOOST_REQUIRE(UpdateMainBlockHashCache(fReorg, vOrphan));   // the L1 answered just now
    BOOST_REQUIRE(!fReorg);

    SyncWithValidationInterfaceQueue();
    recorder.mapConnected.clear();
    recorder.hashLastTip.SetNull();
    const int nBmmCallsBefore = chain.oracle.nBmmCalls;
    chain.Process(vP[0]);
    SyncWithValidationInterfaceQueue();
    BOOST_REQUIRE_MESSAGE(TipForTest()->GetBlockHash() == vP[2]->GetHash(), "the activation did not stop at P3 (tip height "
        << TipForTest()->nHeight << ", P1 at " << pindexP1->nHeight << ")");
    BOOST_REQUIRE_MESSAGE(chain.oracle.nBmmCalls > nBmmCallsBefore, "P4's bid was never asked of the L1");
    BOOST_REQUIRE(!BlockFailedForTest(vP[3]->GetHash()));
    for (int i = 0; i < 3; i++)
        BOOST_CHECK_MESSAGE(recorder.mapConnected.count(vP[i]->GetHash()), "P" << i + 1
            << " is on the active chain, but BlockConnected never fired for it (the wallet and ZMQ never see it)");
    BOOST_CHECK_MESSAGE(recorder.hashLastTip == vP[2]->GetHash(), "UpdatedBlockTip never named the new tip P3");
}

// CR1-4's mempool half (security 12-03). One step disconnects D (which carries tx T), connects C1 and stops at C2,
// whose bid the L1 can't tell yet. The non-invalid branch calls UpdateMempoolForReorg(disconnectpool, false): T is
// dropped, though D left the chain. The rule: T is back in the mempool. Control: the same reorg completing (C2's
// bid known) returns T, so T is a tx the mempool takes back.
static void CR1_4Mempool(bool fCompletes, const CScript& scriptCoinbase)
{
    PegChain chain(Layout::CUSF, scriptCoinbase);
    FakeL1Client l1;
    std::deque<uint256> deqChain;
    for (int h = 0; h <= 1; h++)
        deqChain.push_back(ArithToUint256(arith_uint256((fCompletes ? 0xc45000 : 0xc46000) + h)));
    l1.vChain.assign(deqChain.begin(), deqChain.end());
    MainCacheScope cache(deqChain);
    auto Next = [&](const std::vector<CTransactionRef>& vtx) {
        const auto pblock = chain.Block(vtx);
        const uint256 hashE = ArithToUint256(arith_uint256((fCompletes ? 0xc45000 : 0xc46000) + deqChain.size()));
        deqChain.push_back(hashE);
        l1.vChain.push_back(hashE);
        bmmCache.ReplaceMainBlockCache(deqChain);
        const auto pAnchored = OnL1(pblock, hashE);
        bmmCache.CacheMainBlockTime(hashE, pAnchored->nTime);
        return pAnchored;
    };
    auto Index = [](const uint256& hash) {
        LOCK(cs_main);
        return mapBlockIndex[hash];
    };

    // The branch C1, C2 first; then back to P
    const CBlockIndex* const pindexP = TipForTest();
    const auto pC1 = Next({});
    chain.Connect(pC1, "C1");
    const auto pC2 = Next({});
    chain.Connect(pC2, "C2");
    if (fCompletes)
        bmmCache.CacheVerifiedBMM(pC2->GetHash());
    InvalidateForTest(Index(pC1->GetHash()));
    BOOST_REQUIRE(TipForTest() == pindexP);

    // D on P carries T, a standard signed spend of a P2PKH coin (the mempool takes it back on a reorg)
    const TestKey key;
    CBasicKeyStore keystore;
    keystore.AddKey(key.key);
    const COutPoint outFund(ArithToUint256(arith_uint256(fCompletes ? 0xc45f0 : 0xc46f0)), 0);
    {
        LOCK(cs_main);
        pcoinsTip->AddCoin(outFund, Coin(CTxOut(COIN, key.script), 1, false, false, false, uint256()), false);
    }
    CMutableTransaction mtx;
    mtx.vin.push_back(CTxIn(outFund));
    mtx.vout.push_back(CTxOut(COIN - 20000, key.script));
    BOOST_REQUIRE(SignSignature(keystore, key.script, mtx, 0, COIN, SIGHASH_ALL));
    const CTransactionRef txT = MakeTransactionRef(std::move(mtx));
    const auto pD = Next({txT});
    chain.Connect(pD, "D");
    BOOST_REQUIRE(!mempool.exists(txT->GetHash()));

    // C1 again: one step disconnects D, connects C1, then C2
    {
        LOCK(cs_main);
        ResetBlockFailureFlags(Index(pC1->GetHash()));
    }
    bool fReorg = false;
    std::vector<uint256> vOrphan;
    BOOST_REQUIRE(UpdateMainBlockHashCache(fReorg, vOrphan));   // the L1 answered just now
    chain.Process(pC1);
    const uint256 hashWant = fCompletes ? pC2->GetHash() : pC1->GetHash();
    BOOST_REQUIRE_MESSAGE(TipForTest()->GetBlockHash() == hashWant, "the step ended at height " << TipForTest()->nHeight
        << ", not at " << (fCompletes ? "C2" : "C1"));
    BOOST_REQUIRE(!BlockFailedForTest(pC2->GetHash()));
    if (!mempool.exists(txT->GetHash())) {
        std::string strWhy;
        const bool fTakes = ToMempool(txT, strWhy);   // would the mempool take T now?
        BOOST_ERROR((fCompletes ? "control: " : "") << "D left the chain but its tx T is not in the mempool (the step "
            << (fCompletes ? "completed" : "stopped at C2's unknown bid") << "); the mempool "
            << (fTakes ? "takes T when offered" : "refuses T: " + strWhy));
    }
}

BOOST_AUTO_TEST_CASE(cr1_4_a_stopped_step_returns_the_disconnected_txs_to_the_mempool) { CR1_4Mempool(false, GetCoinbaseScript()); }
BOOST_AUTO_TEST_CASE(cr1_4_control_a_completed_reorg_returns_the_disconnected_txs) { CR1_4Mempool(true, GetCoinbaseScript()); }

// Chain max pass 2, CR2-13 (testing's proposal: Low). A step that has disconnected blocks and then stops on an L1 that
// can't tell yet (CR1-4's stop) leaves setBlockIndexCandidates without the new tip: DisconnectTip never puts it back, and
// PruneBlockIndexCandidates had dropped it when the old branch connected. The stop skips the step's CheckBlockIndex; the
// next block or header runs it and aborts at its candidates assert (validation.cpp 9733-9734 at M2), on regtest (on by
// default) or with -checkblockindex, as every unit test runs. Elsewhere the node waits at the fork until the next block,
// L1 reorg or RPC. The rule: after a stopped step the block index stays consistent; the next block is accepted.
// Enabled with the fix (12-04). On code with the hole it aborts the whole test process: run it alone there,
//   src/test/test_bitcoin --run_test='*/cr2_13_*'
BOOST_AUTO_TEST_CASE(cr2_13_a_step_stopped_after_disconnects_keeps_the_index_consistent)
{
    PegChain chain(Layout::CUSF, GetCoinbaseScript());
    FakeL1Client l1;
    std::deque<uint256> deqChain;
    for (int h = 0; h <= 1; h++)
        deqChain.push_back(ArithToUint256(arith_uint256(0xc2d000 + h)));
    l1.vChain.assign(deqChain.begin(), deqChain.end());
    MainCacheScope cache(deqChain);
    auto Next = [&]() {
        const auto pblock = chain.Block({}, nullptr, true);
        const uint256 hashE = ArithToUint256(arith_uint256(0xc2d000 + deqChain.size()));
        deqChain.push_back(hashE);
        l1.vChain.push_back(hashE);
        bmmCache.ReplaceMainBlockCache(deqChain);
        const auto pAnchored = OnL1(pblock, hashE);
        bmmCache.CacheMainBlockTime(hashE, pAnchored->nTime);
        return pAnchored;
    };
    auto Index = [](const uint256& hash) {
        LOCK(cs_main);
        return mapBlockIndex[hash];
    };

    // The new branch N1..N3 first (more work), then back to the fork P; the old branch O1, O2 on P becomes the tip
    const CBlockIndex* const pindexP = TipForTest();
    const auto pN1 = Next();
    chain.Connect(pN1, "N1");
    const auto pN2 = Next();
    chain.Connect(pN2, "N2");
    const auto pN3 = Next();
    chain.Connect(pN3, "N3");
    InvalidateForTest(Index(pN1->GetHash()));
    BOOST_REQUIRE(TipForTest() == pindexP);
    const auto pO1 = Next();
    chain.Connect(pO1, "O1");
    const auto pO2 = Next();
    chain.Connect(pO2, "O2");

    // N1 again: one step disconnects O2 and O1, then stops at N1, whose bid the L1 can't tell yet (never cached as
    // verified; the test oracle answers UNKNOWN)
    {
        LOCK(cs_main);
        ResetBlockFailureFlags(Index(pN1->GetHash()));
    }
    bool fReorg = false;
    std::vector<uint256> vOrphan;
    BOOST_REQUIRE(UpdateMainBlockHashCache(fReorg, vOrphan));
    chain.Process(pN3);   // ProcessBlockWithoutMainchain skips N3's own bid check, not N1's
    BOOST_REQUIRE_MESSAGE(TipForTest() == pindexP, "the step did not stop at the fork P (tip at height "
        << TipForTest()->nHeight << ", P at " << pindexP->nHeight << ")");
    BOOST_REQUIRE(!BlockFailedForTest(pN1->GetHash()));

    // The next block (Q on P). On code with the hole the process aborts already while Q's template is built (55c45d78:
    // "Assertion `setBlockIndexCandidates.count(pindex)' failed", validation.cpp 9734).
    const auto pQ = Next();
    chain.Process(pQ);
    BOOST_CHECK(Index(pQ->GetHash()) != nullptr);
}

// ---------------------------------------------------------------------------
// Chain max pass 2, #1 (testing 12-04; security: High). A coinbase shortfall commit
// naming an L1 block that is not on the node's L1 list gets "the L1 blocks are not known yet" (state.Error,
// validation.cpp 5964 at M2), never invalid. CR1-4's stop then marks nothing, so block X stays the first candidate at
// its height (height, then nSequenceId) and every node retries it for good: one producer who wins one bid halts the
// chain. A random L1 hash never joins the list.
// The rule (security 12-04): a block can't hold its height that way; an honest sibling at that height connects. And the
// fix must keep honest commits: a real payout in the L1 list's FIRST block, far below the block's own L1 block, still
// connects (security's condition 1: the list must have no gaps from its start).
// X and Y won their bids (their BMM is known), as on a real chain; the L1 refreshes from a fake client, as in CR1-4's.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(cr2_1_shortfall_naming_an_unlisted_l1_block_does_not_hold_the_height)
{
    PegChain chain(Layout::CUSF, GetCoinbaseScript());
    FakeL1Client l1;
    std::deque<uint256> deqChain;
    for (int h = 0; h < 30; h++) {
        deqChain.push_back(ArithToUint256(arith_uint256(0xc2a000 + h)));
        l1.vChain.push_back(deqChain.back());
    }
    MainCacheScope cache(deqChain);
    BOOST_REQUIRE(PendingBundleM6ids().empty());

    // A block on the tip (coinbase mutated by `mutate`, tagged so siblings differ), its coinbase naming the L1 tip,
    // anchored in the next L1 block
    auto Next = [&](const std::function<void(CMutableTransaction&)>& mutate) {
        const auto pblock = chain.Block({}, mutate, true);
        const uint256 hashE = ArithToUint256(arith_uint256(0xc2a000 + deqChain.size()));
        deqChain.push_back(hashE);
        l1.vChain.push_back(hashE);
        bmmCache.ReplaceMainBlockCache(deqChain);
        const auto pAnchored = OnL1(pblock, hashE);
        bmmCache.CacheMainBlockTime(hashE, pAnchored->nTime);
        return pAnchored;
    };
    // The coinbase with the builder's own shortfall commits taken out and one commit added
    auto Commit = [](const uint256& m6id, const uint256& hashL1, CAmount amount) {
        return [=](CMutableTransaction& cb) {
            std::vector<CTxOut> vKeep;
            for (const CTxOut& out : cb.vout) {
                uint256 m6, hashOut;
                CAmount a = 0;
                if (!ParseUnexpectedPayoutCommit(out.scriptPubKey, m6, hashOut, a))
                    vKeep.push_back(out);
            }
            cb.vout = vKeep;
            cb.vout.push_back(CTxOut(0, GenerateUnexpectedPayoutCommit(m6id, hashL1, amount)));
        };
    };

    // 1. The honest case the fix must keep: a foreign M6 paid 0.4 in the L1 list's first placed block, counted 29 L1
    //    blocks later (laid out as pg1_shortfall_commit_is_checked_with_the_l1's). Position 0 is the L1's genesis, which
    //    GetMainchainBlockHeight places at -1 on every list (positions are L1 heights, the lookup is off by one), so the
    //    first block a lookup places is position 1.
    CMutableTransaction m6;
    m6.vin.push_back(CTxIn(COutPoint(uint256S("0x7f2a"), 0)));
    m6.vout.push_back(CTxOut(250 * COIN, CScript() << OP_NOP5 << std::vector<unsigned char>{(unsigned char)THIS_SIDECHAIN} << OP_TRUE));
    m6.vout.push_back(CTxOut(4 * COIN / 10, CScript() << OP_TRUE));
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << L1MutableTransaction(m6);
    L1WithdrawalEvent ev;
    ev.m6id = uint256S("0xf2a1");
    ev.status = 'S';
    const uint256 hashFirst = deqChain[1];
    ev.hashMainBlock = hashFirst;
    ev.vchTx.assign(ss.begin(), ss.end());
    chain.oracle.eventsAnyWindow.vWithdrawal.push_back(ev);
    chain.oracle.fAnyWindow = true;
    BOOST_REQUIRE_EQUAL(UnexpectedPayoutAmount(ev), 4 * COIN / 10);
    chain.Connect(Next(Commit(ev.m6id, hashFirst, 4 * COIN / 10)), "an honest payout in the L1 list's first placed block");
    CAmount nTotal = 0;
    int64_t nEvents = 0;
    ShortfallTotal(nTotal, nEvents);
    BOOST_REQUIRE_EQUAL(nEvents, 1);

    // 2. X: a producer's commit of a random m6id in a random L1 block, at height h
    const CBlockIndex* const pindexBefore = TipForTest();
    const auto pX = Next(Commit(GetRandHash(), GetRandHash(), COIN));
    bmmCache.CacheVerifiedBMM(pX->GetHash());
    chain.Process(pX);
    BOOST_REQUIRE_MESSAGE(TipForTest() == pindexBefore, "X connected");

    // 3. Y: an honest sibling at height h, received after X. It must become the tip.
    const auto pY = Next(nullptr);
    bmmCache.CacheVerifiedBMM(pY->GetHash());
    {
        LOCK(cs_main);
        BOOST_REQUIRE(mapBlockIndex.count(pX->GetHash()));
        BOOST_REQUIRE_EQUAL(mapBlockIndex[pX->GetHash()]->nHeight, pindexBefore->nHeight + 1);
    }
    chain.Process(pY);
    BOOST_CHECK_MESSAGE(TipForTest()->GetBlockHash() == pY->GetHash(), "the honest sibling Y did not connect: X ("
        << (BlockFailedForTest(pX->GetHash()) ? "marked failed" : "not marked, still a candidate")
        << ") holds height " << pindexBefore->nHeight + 1 << "; tip height " << TipForTest()->nHeight);
}

// CR2-1's floor (freebankd's fix, security agreed 12-04; it rides CR2-1's fix and Michael's yes). The shortfall gets the
// deposit's floor (nDepositStartL1Height, as CheckDepositWithL1's bad-deposit-l1): a payout in an L1 block below this
// chain's start belongs to the earlier chain's treasury, so a commit naming one is a definite no, decided before any L1
// call. Without it the shortfall's other wait (EventsInWindow UNKNOWN, validation.cpp 5971-5974 at M2) runs for any listed
// event block; today's enforcer holds peg data from genesis, so it answers there, but an enforcer that could not (pruned,
// started late) would let X hold its height. The rule: X, naming the listed L1 block one below the floor, does not hold
// the height (honest sibling Y becomes the tip); an honest payout exactly AT the floor connects.
BOOST_AUTO_TEST_CASE(cr2_1_shortfall_below_the_floor_does_not_hold_the_height)
{
    PegChain chain(Layout::CUSF, GetCoinbaseScript());
    FakeL1Client l1;
    std::deque<uint256> deqChain;
    for (int h = 0; h < 30; h++) {
        deqChain.push_back(ArithToUint256(arith_uint256(0xc2b000 + h)));
        l1.vChain.push_back(deqChain.back());
    }
    MainCacheScope cache(deqChain);
    struct StartScope {
        StartScope() { UpdateDepositStartL1Height(10); }   // list position 10 = L1 height 10 is the floor
        ~StartScope() { UpdateDepositStartL1Height(0); }
    } start;
    BOOST_REQUIRE(PendingBundleM6ids().empty());

    auto Next = [&](const std::function<void(CMutableTransaction&)>& mutate) {
        const auto pblock = chain.Block({}, mutate, true);
        const uint256 hashE = ArithToUint256(arith_uint256(0xc2b000 + deqChain.size()));
        deqChain.push_back(hashE);
        l1.vChain.push_back(hashE);
        bmmCache.ReplaceMainBlockCache(deqChain);
        const auto pAnchored = OnL1(pblock, hashE);
        bmmCache.CacheMainBlockTime(hashE, pAnchored->nTime);
        return pAnchored;
    };
    auto Commit = [](const uint256& m6id, const uint256& hashL1, CAmount amount) {
        return [=](CMutableTransaction& cb) {
            std::vector<CTxOut> vKeep;
            for (const CTxOut& out : cb.vout) {
                uint256 m6, hashOut;
                CAmount a = 0;
                if (!ParseUnexpectedPayoutCommit(out.scriptPubKey, m6, hashOut, a))
                    vKeep.push_back(out);
            }
            cb.vout = vKeep;
            cb.vout.push_back(CTxOut(0, GenerateUnexpectedPayoutCommit(m6id, hashL1, amount)));
        };
    };

    // 1. Honest, at the floor: a foreign M6 paid 0.4 in L1 block 10
    const uint256 hashFloor = deqChain[10], hashBelow = deqChain[9];
    CMutableTransaction m6;
    m6.vin.push_back(CTxIn(COutPoint(uint256S("0x7f2b"), 0)));
    m6.vout.push_back(CTxOut(250 * COIN, CScript() << OP_NOP5 << std::vector<unsigned char>{(unsigned char)THIS_SIDECHAIN} << OP_TRUE));
    m6.vout.push_back(CTxOut(4 * COIN / 10, CScript() << OP_TRUE));
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << L1MutableTransaction(m6);
    L1WithdrawalEvent ev;
    ev.m6id = uint256S("0xf2b1");
    ev.status = 'S';
    ev.hashMainBlock = hashFloor;
    ev.vchTx.assign(ss.begin(), ss.end());
    chain.oracle.eventsAnyWindow.vWithdrawal.push_back(ev);
    chain.oracle.fAnyWindow = true;
    // Below the floor the L1 is made to answer "can't tell" (an enforcer without peg data there): the floor must decide
    // first
    chain.oracle.mapWindowEvents[std::make_pair(hashBelow, hashBelow)] = std::make_pair(L1Answer::UNKNOWN, L1PegEvents());
    chain.Connect(Next(Commit(ev.m6id, hashFloor, 4 * COIN / 10)), "an honest payout at the floor");

    // 2. X: a producer's commit naming the listed L1 block 9, one below the floor, at height h
    const CBlockIndex* const pindexBefore = TipForTest();
    const auto pX = Next(Commit(GetRandHash(), hashBelow, COIN));
    bmmCache.CacheVerifiedBMM(pX->GetHash());
    chain.Process(pX);
    BOOST_REQUIRE_MESSAGE(TipForTest() == pindexBefore, "X connected");

    // 3. Y: an honest sibling at height h, received after X, must become the tip
    const auto pY = Next(nullptr);
    bmmCache.CacheVerifiedBMM(pY->GetHash());
    chain.Process(pY);
    BOOST_CHECK_MESSAGE(TipForTest()->GetBlockHash() == pY->GetHash(), "the honest sibling Y did not connect: X ("
        << (BlockFailedForTest(pX->GetHash()) ? "marked failed" : "not marked, still a candidate")
        << ") holds height " << pindexBefore->nHeight + 1 << "; tip height " << TipForTest()->nHeight);
}

// CR2-1's floor, the builder's side (freebankd 12-04). miner.cpp's shortfall scan looks back a fixed 144 L1 blocks, so
// within 144 L1 blocks of the floor it would commit a payout below the floor, which the floor rule refuses: an honest
// template would not connect. The rule: a template built within 144 L1 blocks of the floor commits the payout exactly AT the
// floor and not the one in the L1 block just below it, and its block connects. The oracle answers like the enforcer (only
// events inside the window asked), so either builder shape passes: a scan clamped to the floor, or a floor check per event.
// CR2-14 bench (security 12-04; disabled: run with --run_test='*/cr2_14_*'). What one unsolicited fake block costs a node
// before its bad-bmm answer (DoS 1): (a) deserializing the `block` message (every txid is hashed in CTransaction's
// constructor), (b) CheckBlock up to the answer (merkle tree, duplicates, size walk, coinbase, the BMM answer), and
// (c) ProcessNewBlock (b plus its list refresh check and cs_main). The anchor is listed and the L1's NO comes from the test
// oracle at once (a warm cache). Core pays (a) for a fake with no valid PoW and stops at the header; it scores it 100.
// Shapes, each at CheckBlock's 1 MB base cap: T = tiny txs (the most tree hashes), L = one large tx.
BOOST_AUTO_TEST_CASE(cr2_14_fake_block_cost, *boost::unit_test::disabled())
{
    PegChain chain(Layout::CUSF, GetCoinbaseScript());
    FakeL1Client l1;
    std::deque<uint256> deqChain;
    for (int h = 0; h < 30; h++) {
        deqChain.push_back(ArithToUint256(arith_uint256(0xc2e000 + h)));
        l1.vChain.push_back(deqChain.back());
    }
    MainCacheScope cache(deqChain);
    const size_t nBaseCap = MAX_BLOCK_WEIGHT / WITNESS_SCALE_FACTOR - 2000;   // headroom for the header and coinbase
    auto Median = [](std::vector<int64_t> v) { std::sort(v.begin(), v.end()); return v[v.size() / 2]; };
    for (const char shape : {'T', 'L'}) {
        CBlock tmpl(*chain.Block());
        tmpl.hashMainchainBlock = deqChain[20];
        size_t nSize = ::GetSerializeSize(tmpl, SER_NETWORK, PROTOCOL_VERSION | SERIALIZE_TRANSACTION_NO_WITNESS);
        uint32_t nNext = 1;
        if (shape == 'T') {
            for (;;) {
                CMutableTransaction tx;
                tx.vin.push_back(CTxIn(COutPoint(ArithToUint256(arith_uint256(0xbe0000000ULL + nNext++)), 0)));
                tx.vout.push_back(CTxOut(0, CScript() << OP_TRUE));
                const size_t nTx = ::GetSerializeSize(tx, SER_NETWORK, PROTOCOL_VERSION | SERIALIZE_TRANSACTION_NO_WITNESS);
                if (nSize + nTx > nBaseCap)
                    break;
                nSize += nTx;
                tmpl.vtx.push_back(MakeTransactionRef(std::move(tx)));
            }
        } else {
            CMutableTransaction tx;
            tx.vin.push_back(CTxIn(COutPoint(ArithToUint256(arith_uint256(0xbe1)), 0)));
            tx.vout.push_back(CTxOut(0, CScript() << OP_RETURN << std::vector<unsigned char>(nBaseCap - nSize - 200, 0x5a)));
            nSize += ::GetSerializeSize(tx, SER_NETWORK, PROTOCOL_VERSION | SERIALIZE_TRANSACTION_NO_WITNESS);
            tmpl.vtx.push_back(MakeTransactionRef(std::move(tx)));
        }
        std::vector<int64_t> vA, vB, vC;
        for (int i = 0; i < 21; i++) {
            CBlock block = tmpl;
            block.nTime = tmpl.nTime + i + 1;   // a new fake each time (a new header, a new BMM commitment)
            block.hashMerkleRoot = BlockMerkleRoot(block);
            chain.oracle.mapBmm[std::make_pair(block.hashMainchainBlock, BMMCommitment(block))] = L1Answer::NO;
            CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
            ss << block;
            const std::vector<char> vBytes(ss.begin(), ss.end());
            const auto Deserialize = [&](std::shared_ptr<CBlock>& pblock, std::vector<int64_t>& vTime) {
                CDataStream ssIn(vBytes, SER_NETWORK, PROTOCOL_VERSION);
                pblock = std::make_shared<CBlock>();
                const int64_t nStart = GetTimeMicros();
                ssIn >> *pblock;
                vTime.push_back(GetTimeMicros() - nStart);
            };
            std::shared_ptr<CBlock> pblockB, pblockC;
            Deserialize(pblockB, vA);
            CValidationState state;
            int64_t nStart = GetTimeMicros();
            const bool fOk = CheckBlock(*pblockB, state, Params().GetConsensus());
            vB.push_back(GetTimeMicros() - nStart);
            BOOST_REQUIRE_MESSAGE(!fOk && state.GetRejectReason() == "bad-bmm", "shape " << shape << ": CheckBlock gave '"
                << state.GetRejectReason() << "', not bad-bmm");
            std::vector<int64_t> vUnused;
            Deserialize(pblockC, vUnused);
            bool fNew = false;
            nStart = GetTimeMicros();
            ProcessNewBlock(Params(), pblockC, true, &fNew, false);
            vC.push_back(GetTimeMicros() - nStart);
            BOOST_REQUIRE_MESSAGE(chain.checked.Reason(pblockC->GetHash()) == "bad-bmm", "shape " << shape
                << ": ProcessNewBlock gave '" << chain.checked.Reason(pblockC->GetHash()) << "'");
        }
        std::printf("CR2-14 shape %c: %u txs, %u bytes base, %u bytes on the wire; median of 21: (a) deserialize %lld us, "
                    "(b) CheckBlock %lld us, (c) ProcessNewBlock %lld us; (a)+(c) %lld us\n", shape,
                    (unsigned)tmpl.vtx.size(), (unsigned)nSize,
                    (unsigned)::GetSerializeSize(tmpl, SER_NETWORK, PROTOCOL_VERSION),
                    (long long)Median(vA), (long long)Median(vB), (long long)Median(vC),
                    (long long)(Median(vA) + Median(vC)));
    }
}

BOOST_AUTO_TEST_CASE(cr2_1_builder_skips_payouts_below_the_floor)
{
    PegChain chain(Layout::CUSF, GetCoinbaseScript());
    FakeL1Client l1;
    std::deque<uint256> deqChain;
    for (int h = 0; h < 30; h++) {
        deqChain.push_back(ArithToUint256(arith_uint256(0xc2c000 + h)));
        l1.vChain.push_back(deqChain.back());
    }
    MainCacheScope cache(deqChain);
    struct StartScope {
        StartScope() { UpdateDepositStartL1Height(10); }   // list position 10 = L1 height 10 is the floor
        ~StartScope() { UpdateDepositStartL1Height(0); }
    } start;
    BOOST_REQUIRE(PendingBundleM6ids().empty());

    CMutableTransaction m6;
    m6.vin.push_back(CTxIn(COutPoint(uint256S("0x7f2c"), 0)));
    m6.vout.push_back(CTxOut(250 * COIN, CScript() << OP_NOP5 << std::vector<unsigned char>{(unsigned char)THIS_SIDECHAIN} << OP_TRUE));
    m6.vout.push_back(CTxOut(4 * COIN / 10, CScript() << OP_TRUE));
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << L1MutableTransaction(m6);
    L1WithdrawalEvent evBelow, evAt;
    evBelow.status = evAt.status = 'S';
    evBelow.vchTx.assign(ss.begin(), ss.end());
    evAt.vchTx = evBelow.vchTx;
    evBelow.m6id = uint256S("0xf2c1");
    evBelow.hashMainBlock = deqChain[9];
    evAt.m6id = uint256S("0xf2c2");
    evAt.hashMainBlock = deqChain[10];
    chain.oracle.eventsAnyWindow.vWithdrawal = {evBelow, evAt};
    chain.oracle.fAnyWindow = true;
    chain.oracle.fWindowed = true;

    // The template, built on an L1 tip 20 blocks above the floor (well inside the 144-block look-back)
    const auto pblock = chain.Block({}, nullptr, true);
    const uint256 hashE = ArithToUint256(arith_uint256(0xc2c000 + deqChain.size()));
    deqChain.push_back(hashE);
    l1.vChain.push_back(hashE);
    bmmCache.ReplaceMainBlockCache(deqChain);
    const auto pAnchored = OnL1(pblock, hashE);
    bmmCache.CacheMainBlockTime(hashE, pAnchored->nTime);
    bool fAt = false, fBelow = false;
    for (const CTxOut& out : pAnchored->vtx[0]->vout) {
        uint256 m6id, hashL1;
        CAmount amount = 0;
        if (!ParseUnexpectedPayoutCommit(out.scriptPubKey, m6id, hashL1, amount))
            continue;
        fAt |= m6id == evAt.m6id && hashL1 == evAt.hashMainBlock;
        fBelow |= hashL1 == evBelow.hashMainBlock;
    }
    BOOST_CHECK_MESSAGE(fAt, "the builder did not commit the payout at the floor");
    BOOST_CHECK_MESSAGE(!fBelow, "the builder committed the payout one L1 block below the floor, which the floor rule refuses");
    chain.Connect(pAnchored, "the builder's block, within 144 L1 blocks of the floor");
    CAmount nTotal = 0;
    int64_t nEvents = 0;
    ShortfallTotal(nTotal, nEvents);
    BOOST_CHECK_EQUAL(nEvents, 1);
    BOOST_CHECK_EQUAL(nTotal, 4 * COIN / 10);
    BOOST_CHECK(psidechaintree->HaveShortfall(evAt.m6id, evAt.hashMainBlock));
    BOOST_CHECK(!psidechaintree->HaveShortfall(evBelow.m6id, evBelow.hashMainBlock));
}

// ---------------------------------------------------------------------------
// Chain max run 1, CR1-3 (security 12-03: Medium). Whether a block that creates
// a withdrawal bundle is valid depends on each node's relay settings:
// VerifyWithdrawalBundles runs CoreIsStandardTx on the bundle tx (validation.cpp
// 10998 on ec535ee8), which reads the policy globals fAcceptDatacarrier
// (-datacarrier) and nMaxDatacarrierBytes (-datacarriersize) for the bundle's
// OP_RETURN data outputs (policy/corepolicy.cpp 65-66), and ConnectBlock refuses
// a failure DoS(0) REJECT_INVALID "bad-bundle-invalid" and marks the block. The
// replication path builds the node's own bundle through the same check
// (CreateWithdrawalBundleTx, 10869). A node run with -datacarrier=0 forks off
// at the first bundle block every default node accepts. The rule: the same
// bundle block is valid whatever -datacarrier and -datacarriersize say.
// ---------------------------------------------------------------------------
namespace {
struct DatacarrierScope {
    const bool fSaved = fAcceptDatacarrier;
    const unsigned nSaved = nMaxDatacarrierBytes;
    ~DatacarrierScope()
    {
        fAcceptDatacarrier = fSaved;
        nMaxDatacarrierBytes = nSaved;
    }
};
} // namespace

PEGBIND_BOTH_LAYOUTS(cr1_3_bundle_validity_ignores_the_datacarrier_settings)
{
    PegChain chain(layout, scriptCoinbase);
    const CTransactionRef txW = chain.Withdrawal(COIN / 10);
    chain.Connect(chain.Block({txW}), "withdrawal");
    const auto pblockX = chain.Block();
    SidechainWithdrawalBundle bundle;
    BOOST_REQUIRE(BundleOf(*pblockX, bundle));
    const int nHeight = TipForTest()->nHeight + 1;
    auto Verify = [&](bool fReplicate, std::string& strFail) {
        std::vector<SidechainWithdrawal> vW;
        uint256 h, hID;
        strFail.clear();
        return VerifyWithdrawalBundles(strFail, nHeight, pblockX->vtx, vW, h, hID, fReplicate);
    };
    std::string strFail;
    DatacarrierScope datacarrier;

    // Control: the default settings
    BOOST_REQUIRE_MESSAGE(Verify(false, strFail) && Verify(true, strFail), "default settings: " << strFail);

    // -datacarrier=0
    fAcceptDatacarrier = false;
    BOOST_CHECK_MESSAGE(Verify(false, strFail), LayoutName(layout) << ": -datacarrier=0 refuses the bundle: " << strFail);
    BOOST_CHECK_MESSAGE(Verify(true, strFail), LayoutName(layout) << ": -datacarrier=0 refuses the replicated bundle: " << strFail);

    // -datacarriersize=1 (smaller than any data output)
    fAcceptDatacarrier = true;
    nMaxDatacarrierBytes = 1;
    BOOST_CHECK_MESSAGE(Verify(false, strFail), LayoutName(layout) << ": -datacarriersize=1 refuses the bundle: " << strFail);
    BOOST_CHECK_MESSAGE(Verify(true, strFail), LayoutName(layout) << ": -datacarriersize=1 refuses the replicated bundle: " << strFail);

    // The block itself on a node run with -datacarrier=0: it connects, as on every default node
    fAcceptDatacarrier = false;
    nMaxDatacarrierBytes = datacarrier.nSaved;
    const std::string strReason = chain.Process(pblockX);
    BOOST_CHECK_MESSAGE(strReason.empty(), LayoutName(layout) << ": a -datacarrier=0 node refused the bundle block: "
        << strReason << (BlockFailedForTest(pblockX->GetHash()) ? " (and marked it failed)" : ""));
    BOOST_CHECK(TipForTest()->GetBlockHash() == pblockX->GetHash());
}

// ---------------------------------------------------------------------------
// Chain max run 1, CR1-11 (security 12-03: Medium; fix at both bad-prevblk
// sites). FreeBank marks a block BLOCK_FAILED_VALID when its L1 anchor is
// orphaned (HandleMainchainReorg: InvalidateBlock on the active chain,
// MarkSideBlockFailed otherwise; mapFailedForOrphanedL1). That answer depends
// on this node's L1 view and is undone when the L1 flips back. AcceptBlockHeader
// still answers a header on such a parent, or on a FAILED_CHILD descendant,
// DoS(100) "bad-prevblk" (validation.cpp 8483 on ec535ee8), so an honest peer
// whose L1 has not moved yet is banned for 24 h. The rule: a header on a block
// failed only for an orphaned L1 anchor (or a descendant failed through it) is
// refused with no score. A header on a truly invalid parent still scores 100.
// The second site (8563-8572, the g_failed_blocks walk for an unmarked parent)
// needs a parent descending from the orphan-failed block whose own anchor
// survives the reorg: a real L1 cannot give that (the parent's anchor comes
// after the orphan on the same branch), so it is not tested here; the fix
// applies the same rule there.
// ---------------------------------------------------------------------------
namespace {
/** A header on pindexParent's block, as an honest peer relays it. */
CBlockHeader CR1_11Child(const CBlockHeader& parent, const uint256& hashMain)
{
    CBlockHeader y = parent;
    y.hashPrevBlock = parent.GetHash();
    y.nTime = parent.nTime + 1;
    y.hashMainchainBlock = hashMain;
    y.hashMerkleRoot = ArithToUint256(arith_uint256(0xc11ee));
    return y;
}
/** The score ProcessNewBlockHeaders gives a header (0 if not invalid), and its reason. */
int CR1_11Score(const CBlockHeader& header, std::string& strReason)
{
    CValidationState state;
    ProcessNewBlockHeaders({header}, state, Params(), nullptr);
    int nDoS = 0;
    state.IsInvalid(nDoS);
    strReason = state.GetRejectReason();
    // ProcessNewBlockHeaders returns before judging any header if its L1-list refresh fails (state left valid)
    BOOST_CHECK_MESSAGE(!strReason.empty(), "the header was never judged (the L1-list refresh failed?)");
    return nDoS;
}
CBlockHeader HeaderOf(const uint256& hash)
{
    LOCK(cs_main);
    BOOST_REQUIRE(mapBlockIndex.count(hash));
    return mapBlockIndex[hash]->GetBlockHeader();
}
} // namespace

BOOST_AUTO_TEST_CASE(cr1_11_header_on_a_stored_block_failed_for_an_orphaned_l1_anchor_scores_nothing)
{
    PegChain chain(Layout::CUSF, GetCoinbaseScript());
    FakeL1Client l1;
    std::deque<uint256> deqChain;
    for (int h = 0; h <= 4; h++) {
        l1.vChain.push_back(ArithToUint256(arith_uint256(0xc11000 + h)));
        deqChain.push_back(l1.vChain.back());
    }
    MainCacheScope cache(deqChain);

    // The tip A, and a stored sibling S anchored in L1 block Eorph (c4's shape); the L1 orphans Eorph
    const auto pblockSibling = chain.Block({}, nullptr, true);
    chain.Connect(chain.Block(), "A");
    const uint256 hashOrphan = ArithToUint256(arith_uint256(0xc11f0));
    const auto pS = OnL1(pblockSibling, hashOrphan);
    chain.Process(pS);
    HandleMainchainReorg({hashOrphan});
    BOOST_REQUIRE(BlockFailedForTest(pS->GetHash()));

    // An honest peer whose L1 still has Eorph relays S's child
    std::string strReason;
    const int nDoS = CR1_11Score(CR1_11Child(HeaderOf(pS->GetHash()), deqChain.back()), strReason);
    BOOST_CHECK_MESSAGE(nDoS == 0, "a header on a stored block failed only for its orphaned L1 anchor scored " << nDoS
        << " (" << strReason << ")");
}

BOOST_AUTO_TEST_CASE(cr1_11_header_on_an_active_block_failed_for_an_orphaned_l1_anchor_scores_nothing)
{
    PegChain chain(Layout::CUSF, GetCoinbaseScript());
    FakeL1Client l1;
    std::deque<uint256> deqChain;
    for (int h = 0; h <= 4; h++) {
        l1.vChain.push_back(ArithToUint256(arith_uint256(0xc11100 + h)));
        deqChain.push_back(l1.vChain.back());
    }
    MainCacheScope cache(deqChain);

    // A, then X anchored in Eorph, then X1 on X: the active chain. The L1 orphans Eorph
    chain.Connect(chain.Block(), "A");
    const uint256 hashA = TipForTest()->GetBlockHash();
    const uint256 hashOrphan = ArithToUint256(arith_uint256(0xc11f1));
    const auto pX = OnL1(chain.Block(), hashOrphan);
    chain.Connect(pX, "X");
    const auto pX1 = chain.Block();
    chain.Connect(pX1, "X1");
    HandleMainchainReorg({hashOrphan});
    BOOST_REQUIRE(BlockFailedForTest(pX->GetHash()));
    BOOST_REQUIRE(TipForTest()->GetBlockHash() == hashA);
    {
        LOCK(cs_main);
        BOOST_REQUIRE(mapBlockIndex[pX1->GetHash()]->nStatus & BLOCK_FAILED_CHILD);
    }

    std::string strReason;
    int nDoS = CR1_11Score(CR1_11Child(HeaderOf(pX->GetHash()), deqChain.back()), strReason);
    BOOST_CHECK_MESSAGE(nDoS == 0, "a header on an active block failed only for its orphaned L1 anchor scored " << nDoS
        << " (" << strReason << ")");
    nDoS = CR1_11Score(CR1_11Child(HeaderOf(pX1->GetHash()), deqChain.back()), strReason);
    BOOST_CHECK_MESSAGE(nDoS == 0, "a header on X1 (failed as a child of X) scored " << nDoS << " (" << strReason << ")");
}

// Site 2 (security 12-03, the path): HandleMainchainReorg marks K only after its VerifyMainBlockCache (an L1 call)
// and before that another thread's refresh (submitblock, the producer's loop) may already have dropped K's anchor u
// from our list. In that window a producer whose L1 moved builds K+1' on K, anchored in the new branch's v4: accepted
// (u is off the list, so the order check is skipped). The handler then invalidates K (g_failed_blocks) and leaves
// K+1' alone (its anchor isn't orphaned), so a header K+2' on K+1' meets the g_failed_blocks walk: DoS(100).
BOOST_AUTO_TEST_CASE(cr1_11_header_on_an_unmarked_child_of_an_orphan_failed_block_scores_nothing)
{
    PegChain chain(Layout::CUSF, GetCoinbaseScript());
    FakeL1Client l1;
    std::deque<uint256> deqChain;
    for (int h = 0; h <= 2; h++)
        deqChain.push_back(ArithToUint256(arith_uint256(0xc11300 + h)));
    l1.vChain.assign(deqChain.begin(), deqChain.end());
    MainCacheScope cache(deqChain);
    auto SetList = [&]() {
        l1.vChain.assign(deqChain.begin(), deqChain.end());
        bmmCache.ReplaceMainBlockCache(deqChain);
    };
    // A header the L1 confirmed (its bid pair and its L1 block's time known), anchored in hashMain
    auto Confirmed = [&](const CBlockHeader& parent, const uint256& hashMain) {
        const CBlockHeader h = CR1_11Child(parent, hashMain);
        bmmCache.CacheBmmPair(hashMain, BMMCommitment(h));
        bmmCache.CacheMainBlockTime(hashMain, h.nTime);
        return h;
    };

    // K: the tip, anchored in u, on our list
    const uint256 hashU = ArithToUint256(arith_uint256(0xc113f0));
    const auto pK0 = chain.Block();
    deqChain.push_back(hashU);
    SetList();
    const auto pK = OnL1(pK0, hashU);
    chain.Connect(pK, "K");

    // The L1 reorgs: another thread's refresh drops u (v3, v4 in its place); the handler has not run yet
    const uint256 hashV3 = ArithToUint256(arith_uint256(0xc113a3)), hashV4 = ArithToUint256(arith_uint256(0xc113a4));
    deqChain.back() = hashV3;
    deqChain.push_back(hashV4);
    SetList();
    const CBlockHeader h1 = Confirmed(HeaderOf(pK->GetHash()), hashV4);
    {
        CValidationState state;
        BOOST_REQUIRE_MESSAGE(ProcessNewBlockHeaders({h1}, state, Params(), nullptr) && state.IsValid(),
                              "K+1' was not accepted: " << FormatStateMessage(state));
    }

    // The handler: K invalidated; K+1' not marked
    HandleMainchainReorg({hashU});
    BOOST_REQUIRE(BlockFailedForTest(pK->GetHash()));
    BOOST_REQUIRE(!BlockFailedForTest(h1.GetHash()));

    // K+2' on K+1', anchored in v5
    const uint256 hashV5 = ArithToUint256(arith_uint256(0xc113a5));
    deqChain.push_back(hashV5);
    SetList();
    std::string strReason;
    const int nDoS = CR1_11Score(Confirmed(h1, hashV5), strReason);
    BOOST_CHECK_MESSAGE(nDoS == 0, "a header on K+1' (a child of K, which failed only for its orphaned L1 anchor) scored "
        << nDoS << " (" << strReason << ")");
}

BOOST_AUTO_TEST_CASE(cr1_11_control_header_on_a_truly_invalid_parent_scores_100)
{
    PegChain chain(Layout::CUSF, GetCoinbaseScript());
    FakeL1Client l1;
    std::deque<uint256> deqChain;
    for (int h = 0; h <= 4; h++) {
        l1.vChain.push_back(ArithToUint256(arith_uint256(0xc11200 + h)));
        deqChain.push_back(l1.vChain.back());
    }
    MainCacheScope cache(deqChain);
    const auto pU = chain.Block({UnpayableWithdrawal(chain)});
    chain.Reject(pU, "bad-withdrawal-unpayable", "U");
    std::string strReason;
    const int nDoS = CR1_11Score(CR1_11Child(HeaderOf(pU->GetHash()), deqChain.back()), strReason);
    BOOST_CHECK_EQUAL(nDoS, 100);
    BOOST_CHECK_EQUAL(strReason, "bad-prevblk");
}

// ---------------------------------------------------------------------------
// Chain max run 1, CR1-12 (security 12-03: Medium). A block anchored in an L1
// block that is not on our list of L1 main-chain blocks is "can't tell yet"
// whatever the enforcer says (CheckBlockBMM refuses it after the bid check,
// validation.cpp 7933 on ec535ee8). On ec535ee8 the bid is asked of the
// enforcer first (7915), so any peer's block with a random anchor costs an L1
// call on the message-handler thread, and the UNKNOWN answer sets
// g_nLastBmmUnknown, which turns off net_processing's unconnecting-headers
// penalty (1394) for every peer for an hour. AcceptBlockHeader already refuses
// an off-list anchor first, with no L1 call and no g_nLastBmmUnknown
// (8519-8524). The rule: so does CheckBlockBMM. (The L1-list refresh that
// ProcessNewBlock runs for such a block needs a counting seam to be tested;
// asked of freebankd.)
// ---------------------------------------------------------------------------
namespace {
std::shared_ptr<const CBlock> CR1_12Block(const uint256& hashMain)
{
    CBlock block;
    CMutableTransaction cb;
    cb.vin.resize(1);
    cb.vin[0].prevout.SetNull();
    cb.vin[0].scriptSig = CScript() << 1 << OP_0;
    cb.vout.push_back(CTxOut(0, CScript() << OP_TRUE));
    block.vtx.push_back(MakeTransactionRef(std::move(cb)));
    block.hashPrevBlock = Params().GetConsensus().hashGenesisBlock;
    block.hashMainchainBlock = hashMain;
    block.hashMerkleRoot = BlockMerkleRoot(block);
    return std::make_shared<const CBlock>(block);
}
struct LastBmmUnknownScope {
    const int64_t nSaved = g_nLastBmmUnknown.load();
    LastBmmUnknownScope() { g_nLastBmmUnknown = 0; }
    ~LastBmmUnknownScope() { g_nLastBmmUnknown = nSaved; }
};
} // namespace

BOOST_AUTO_TEST_CASE(cr1_12_off_list_anchor_costs_no_l1_call)
{
    TestL1Oracle oracle;
    MainCacheScope cache({ArithToUint256(arith_uint256(0xc0)), ArithToUint256(arith_uint256(0xc1))});
    LastBmmUnknownScope lastUnknown;
    const uint256 hashOffList = ArithToUint256(arith_uint256(0xdeadc12));
    BOOST_REQUIRE(!bmmCache.HaveMainBlock(hashOffList));
    const auto pblock = CR1_12Block(hashOffList);

    CValidationState state;
    BOOST_CHECK(!CheckBlockBMM(*pblock, state));
    BOOST_CHECK_MESSAGE(oracle.nBmmCalls == 0 && oracle.nTimeCalls == 0, "a block on an off-list L1 anchor asked the L1: "
        << oracle.nBmmCalls << " bid call(s), " << oracle.nTimeCalls << " time call(s)");
    BOOST_CHECK_MESSAGE(g_nLastBmmUnknown.load() == 0,
        "a block on an off-list L1 anchor set g_nLastBmmUnknown (the unconnecting-headers penalty is off for an hour)");
    int nDoS = 0;
    BOOST_CHECK(!state.IsInvalid(nDoS) || nDoS == 0);   // no score either way: our list may be behind
}

BOOST_AUTO_TEST_CASE(cr1_12_control_on_list_anchor_asks_the_l1)
{
    TestL1Oracle oracle;
    const uint256 hashOnList = ArithToUint256(arith_uint256(0xc1));
    MainCacheScope cache({ArithToUint256(arith_uint256(0xc0)), hashOnList});
    LastBmmUnknownScope lastUnknown;
    BOOST_REQUIRE(bmmCache.HaveMainBlock(hashOnList));
    const auto pblock = CR1_12Block(hashOnList);

    CValidationState state;
    BOOST_CHECK(!CheckBlockBMM(*pblock, state));   // the oracle answers UNKNOWN
    BOOST_CHECK(state.IsError());
    BOOST_CHECK_EQUAL(oracle.nBmmCalls, 1);
    BOOST_CHECK(g_nLastBmmUnknown.load() != 0);
}

// Chain max pass 2, CR2-14 (security 12-04: Medium; the bench cr2_14_fake_block_cost measured ~31 ms per fake on DEV).
// An unsolicited block on a listed L1 anchor whose BMM commitment the L1 doesn't carry is answered bad-bmm only after
// CheckBlock has built the merkle tree over every txid, checked duplicates and walked the size (13 ms at 16k txs), and
// it scores DoS(1): 100 fakes per address. The rule (security): BMM is checked before the merkle tree (the commitment
// covers the header, and the tree then binds the body to it), and bad-bmm scores like the header path (10), so a peer
// is banned after 10 fakes at most. Seen from outside: a fake whose body doesn't match its header is refused bad-bmm (the
// BMM check came first), and both fakes score at least 10.
BOOST_AUTO_TEST_CASE(cr2_14_fake_bmm_is_refused_before_the_tree_and_scores_10)
{
    PegChain chain(Layout::CUSF, GetCoinbaseScript());
    FakeL1Client l1;
    std::deque<uint256> deqChain;
    for (int h = 0; h < 4; h++) {
        deqChain.push_back(ArithToUint256(arith_uint256(0xc2f000 + h)));
        l1.vChain.push_back(deqChain.back());
    }
    MainCacheScope cache(deqChain);
    const uint256 hashOnList = deqChain[2];
    BOOST_REQUIRE(bmmCache.HaveMainBlock(hashOnList));

    // 1. A fake with a correct merkle root, on a listed anchor, whose commitment the L1 doesn't carry
    CBlock blockFake(*chain.Block());
    blockFake.hashMainchainBlock = hashOnList;
    blockFake.hashMerkleRoot = BlockMerkleRoot(blockFake);
    chain.oracle.mapBmm[std::make_pair(hashOnList, BMMCommitment(blockFake))] = L1Answer::NO;
    CValidationState state;
    int nDoS = 0;
    BOOST_CHECK(!CheckBlock(blockFake, state, Params().GetConsensus()));
    BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-bmm");
    const bool fInvalid = state.IsInvalid(nDoS);
    const int nFakes = nDoS > 0 ? (100 + nDoS - 1) / nDoS : -1;
    BOOST_CHECK_MESSAGE(fInvalid && nDoS >= 10, "a fake BMM block scores " << nDoS << ": a peer gets " << nFakes
        << " fakes before a ban (the header path scores 10)");

    // 2. The same header with a body that doesn't match it: the BMM answer must come first
    CBlock blockBad(blockFake);
    CMutableTransaction tx;
    tx.vin.push_back(CTxIn(COutPoint(ArithToUint256(arith_uint256(0xbe2)), 0)));
    tx.vout.push_back(CTxOut(0, CScript() << OP_TRUE));
    blockBad.vtx.push_back(MakeTransactionRef(std::move(tx)));   // hashMerkleRoot left as the header has it
    BOOST_REQUIRE(BMMCommitment(blockBad) == BMMCommitment(blockFake));
    CValidationState stateBad;
    nDoS = 0;
    BOOST_CHECK(!CheckBlock(blockBad, stateBad, Params().GetConsensus()));
    BOOST_CHECK_MESSAGE(stateBad.GetRejectReason() == "bad-bmm", "a fake whose body doesn't match its header was refused '"
        << stateBad.GetRejectReason() << "': CheckBlock built the merkle tree before asking about the BMM bid");
    BOOST_CHECK(stateBad.IsInvalid(nDoS) && nDoS >= 10);
}

// CR2-14's fix, guarded (testing 12-04; security: High on mb/cr2-lows 97ddf6c1, a landing blocker). Checking BMM before the
// merkle tree must not read the body before the tree ties it to the header: on 97ddf6c1 CheckBlockBMM's prev-commit check
// read block.vtx[0] first, so an honest header with an empty body (any header: a cached HaveVerifiedBMM skips the L1 call)
// was a null dereference ("memory access violation at address: 0x00000000"), and a coinbase swapped under it was refused
// no-prev-commit as a verdict. The rule (security 12-04): an honest, verified header with (1) an empty body or (2) a
// swapped coinbase is refused bad-txnmrklroot with CorruptionPossible, through CheckBlock and ProcessNewBlock, with no
// crash and nothing marked; the honest block then connects. (On code with the hole this test crashes the process.)
BOOST_AUTO_TEST_CASE(cr2_14_bodies_swapped_under_an_honest_header_are_corruption)
{
    PegChain chain(Layout::CUSF, GetCoinbaseScript());
    FakeL1Client l1;
    std::deque<uint256> deqChain;
    for (int h = 0; h < 4; h++) {
        deqChain.push_back(ArithToUint256(arith_uint256(0xc2f100 + h)));
        l1.vChain.push_back(deqChain.back());
    }
    MainCacheScope cache(deqChain);
    const auto pblock = chain.Block();
    const uint256 hashE = ArithToUint256(arith_uint256(0xc2f100 + deqChain.size()));
    deqChain.push_back(hashE);
    l1.vChain.push_back(hashE);
    bmmCache.ReplaceMainBlockCache(deqChain);
    const auto pHonest = OnL1(pblock, hashE);
    const uint256 hashH = pHonest->GetHash();
    bmmCache.CacheMainBlockTime(hashE, pHonest->nTime);
    chain.oracle.mapBmm[std::make_pair(hashE, BMMCommitment(*pHonest))] = L1Answer::YES;
    bmmCache.CacheVerifiedBMM(hashH);   // the header was seen and verified before (the cheapest attack)

    // (1) A coinbase swapped under the honest header (no prev-block commit)
    CBlock blockSwapped(*pHonest);
    {
        CMutableTransaction cb(*blockSwapped.vtx[0]);
        cb.vout.clear();
        cb.vout.push_back(CTxOut(0, CScript() << OP_TRUE));
        blockSwapped.vtx[0] = MakeTransactionRef(std::move(cb));
    }
    // (2) An empty body, deserialized from a block message (the header, then a transaction count of 0) as the BLOCK
    // handler does. Not built in place: vtx.clear() keeps the old storage, so a read past the end finds the old coinbase
    // and the crash stays hidden (it did on 97ddf6c1); a deserialized block's vector has no storage at all.
    CBlock blockEmpty;
    {
        CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
        ss << pHonest->GetBlockHeader() << std::vector<CTransactionRef>();
        ss >> blockEmpty;
    }
    BOOST_REQUIRE(blockEmpty.vtx.empty() && blockEmpty.vtx.capacity() == 0 && blockEmpty.GetHash() == hashH);

    const std::vector<std::pair<std::string, const CBlock*>> vBodies = {{"a swapped coinbase", &blockSwapped},
                                                                        {"an empty body", &blockEmpty}};
    for (const auto& body : vBodies) {
        BOOST_TEST_MESSAGE("CR2-14 body check: " << body.first << " (a crash here is the finding)");
        CValidationState state;
        BOOST_CHECK(!CheckBlock(*body.second, state, Params().GetConsensus()));
        BOOST_CHECK_MESSAGE(state.GetRejectReason() == "bad-txnmrklroot" && state.CorruptionPossible(), body.first
            << " under an honest header: CheckBlock refused '" << state.GetRejectReason() << "', corruption possible "
            << state.CorruptionPossible() << " (want bad-txnmrklroot, true)");
        bool fNew = false;
        ProcessNewBlock(Params(), std::make_shared<const CBlock>(*body.second), true, &fNew, false);
        BOOST_CHECK_MESSAGE(chain.checked.Reason(hashH) == "bad-txnmrklroot", body.first << ": ProcessNewBlock refused '"
            << chain.checked.Reason(hashH) << "'");
        BOOST_CHECK_MESSAGE(!BlockFailedForTest(hashH), body.first << ": the honest header was marked failed");
        BOOST_CHECK(TipForTest()->GetBlockHash() != hashH);
    }
    chain.Connect(pHonest, "the honest block after both bodies");
}

// Security's second fix note (12-03): the L1-list refresh that ProcessNewBlock
// runs for a block on an off-list anchor happens at most once per interval,
// node-wide. Five blocks on five random anchors, back to back: one refresh.
BOOST_AUTO_TEST_CASE(cr1_12_off_list_anchors_refresh_the_l1_list_once_per_interval)
{
    struct CountingL1Client : public FakeL1Client {
        int nCountCalls = 0;
        bool GetBlockCount(int& nBlocks) override { nCountCalls++; return FakeL1Client::GetBlockCount(nBlocks); }
    } l1;
    std::deque<uint256> deqChain;
    for (int h = 0; h <= 4; h++) {
        l1.vChain.push_back(ArithToUint256(arith_uint256(0xc12000 + h)));
        deqChain.push_back(l1.vChain.back());
    }
    MainCacheScope cache(deqChain);
    TestL1Oracle oracle;
    LastBmmUnknownScope lastUnknown;

    ProcessNewBlock(Params(), CR1_12Block(ArithToUint256(arith_uint256(0xc12f01))), true, nullptr, false);
    const int nOne = l1.nCountCalls;
    BOOST_REQUIRE_MESSAGE(nOne >= 1, "the first block on an off-list anchor did not refresh the L1 list");
    for (int i = 2; i <= 5; i++)
        ProcessNewBlock(Params(), CR1_12Block(ArithToUint256(arith_uint256(0xc12f00 + i))), true, nullptr, false);
    BOOST_CHECK_MESSAGE(l1.nCountCalls == nOne, "five blocks on random off-list anchors refreshed the L1 list "
        << l1.nCountCalls / nOne << " times (" << l1.nCountCalls << " tip calls)");
    BOOST_CHECK_EQUAL(oracle.nBmmCalls, 0);
    BOOST_CHECK(g_nLastBmmUnknown.load() == 0);
}

// CR1-12, the header path (security 12-03, freebankd): a peer's headers on a known parent with random anchors refresh
// the L1 list at most once per interval for that peer, and another peer's header (an honest new anchor) still
// refreshes it while the list is fresh.
BOOST_AUTO_TEST_CASE(cr1_12_header_path_refreshes_once_per_interval_per_peer)
{
    struct CountingL1Client : public FakeL1Client {
        int nCountCalls = 0;
        bool GetBlockCount(int& nBlocks) override { nCountCalls++; return FakeL1Client::GetBlockCount(nBlocks); }
    } l1;
    std::deque<uint256> deqChain;
    for (int h = 0; h <= 4; h++) {
        l1.vChain.push_back(ArithToUint256(arith_uint256(0xc12100 + h)));
        deqChain.push_back(l1.vChain.back());
    }
    MainCacheScope cache(deqChain);
    TestL1Oracle oracle;
    LastBmmUnknownScope lastUnknown;

    std::atomic<int64_t> nPeerA{0}, nPeerB{0};
    const auto Send = [](uint32_t n, std::atomic<int64_t>& nPeer) {
        CValidationState state;
        const CBlockHeader header = CR1_12Block(ArithToUint256(arith_uint256(n)))->GetBlockHeader();
        ProcessNewBlockHeaders({header}, state, Params(), nullptr, nullptr, &nPeer);
        BOOST_CHECK(!state.IsInvalid());   // can't tell yet: no score
    };
    Send(0xc12e00, nPeerA);
    const int nOne = l1.nCountCalls;
    BOOST_REQUIRE_MESSAGE(nOne >= 1, "a header on an off-list anchor did not refresh a stale L1 list");
    for (uint32_t i = 1; i <= 20; i++)
        Send(0xc12e00 + i, nPeerA);
    BOOST_CHECK_MESSAGE(l1.nCountCalls == nOne, "20 more headers from one peer on random off-list anchors refreshed the "
        "L1 list " << (l1.nCountCalls - nOne) / nOne << " more times");
    Send(0xc12e40, nPeerB);
    BOOST_CHECK_MESSAGE(l1.nCountCalls == 2 * nOne, "another peer's header on an off-list anchor did not refresh the "
        "fresh L1 list (" << l1.nCountCalls << " tip calls, " << nOne << " per refresh)");
    BOOST_CHECK_EQUAL(oracle.nBmmCalls, 0);
}

// Security's review of the fix batch (12-03): the HEADER path still refreshes the L1 list for every headers message
// with an anchor off our list (ProcessNewBlockHeaders, validation.cpp 8633-8644 on mb/fixes-1203 e6ad6d1e, with no
// freshness check). So one peer costs two L1 calls per message, and the header then gets bmm-unknown with no score.
// The rule (security): at most one such refresh per peer per interval. Here one peer sends 20 headers messages, each
// one header on our tip with a random anchor: at most one refresh. The messages go through net_processing, so a
// per-peer limit there and a node-wide one in validation both pass.
namespace {
void QueueHeadersForTest(CNode& node, const CBlockHeader& header)
{
    CDataStream payload(SER_NETWORK, PROTOCOL_VERSION);
    payload << std::vector<CBlock>{CBlock(header)};
    CMessageHeader hdr(Params().MessageStart(), NetMsgType::HEADERS, (unsigned int)payload.size());
    const unsigned char* pPayload = (const unsigned char*)payload.data();
    const uint256 hash = Hash(pPayload, pPayload + payload.size());
    memcpy(hdr.pchChecksum, hash.begin(), CMessageHeader::CHECKSUM_SIZE);
    CDataStream wire(SER_NETWORK, PROTOCOL_VERSION);
    wire << hdr;
    wire.write(payload.data(), payload.size());
    CNetMessage msg(Params().MessageStart(), SER_NETWORK, PROTOCOL_VERSION);
    const int nHdr = msg.readHeader(wire.data(), wire.size());
    BOOST_REQUIRE(nHdr > 0);
    BOOST_REQUIRE(msg.readData(wire.data() + nHdr, wire.size() - nHdr) > 0);
    BOOST_REQUIRE(msg.complete());
    msg.nTime = GetTimeMicros();
    LOCK(node.cs_vProcessMsg);
    node.nProcessQueueSize += msg.vRecv.size() + CMessageHeader::HEADER_SIZE;
    node.vProcessMsg.push_back(std::move(msg));
}
} // namespace
/** An inbound test peer for the CR1-12 header cases: connected, handshake done, its own address. */
struct CR1_12Peer {
    PeerLogicValidation& logic;
    CNode node;
    std::atomic<bool> interrupt{false};
    CR1_12Peer(PeerLogicValidation& logicIn, NodeId id, const std::string& strIP)
        : logic(logicIn), node(id, ServiceFlags(NODE_NETWORK | NODE_WITNESS), 0, INVALID_SOCKET,
               CAddress(LookupNumeric(strIP.c_str(), Params().GetDefaultPort()), NODE_NONE), 0, 0, CAddress(), "", /*fInboundIn=*/true)
    {
        node.SetSendVersion(PROTOCOL_VERSION);
        logic.InitializeNode(&node);
        node.nVersion = PROTOCOL_VERSION;
        node.fSuccessfullyConnected = true;
    }
    ~CR1_12Peer()
    {
        bool fUpdateConnectionTime = false;
        logic.FinalizeNode(node.GetId(), fUpdateConnectionTime);
    }
    /** One headers message: one header on our tip with a random L1 anchor (off our list); it must be processed and the
     *  peer stay connected. */
    void SendHeaderOnTipOffList(const std::string& strWhat)
    {
        const CBlockIndex* const pindexTip = TipForTest();
        CBlockHeader header = pindexTip->GetBlockHeader();
        header.hashPrevBlock = pindexTip->GetBlockHash();
        header.nTime = pindexTip->GetMedianTimePast() + 1;
        header.hashMerkleRoot = GetRandHash();
        header.hashMainchainBlock = GetRandHash();
        QueueHeadersForTest(node, header);
        logic.ProcessMessages(&node, interrupt);
        {
            LOCK(node.cs_vProcessMsg);
            BOOST_REQUIRE_MESSAGE(node.vProcessMsg.empty(), strWhat << " was not processed");
        }
        BOOST_REQUIRE_MESSAGE(!node.fDisconnect, "the peer was disconnected at " << strWhat << " (the case needs it to reach the node)");
    }
};
struct CR1_12CountingL1 : public FakeL1Client {
    int nCountCalls = 0;
    bool GetBlockCount(int& nBlocks) override { nCountCalls++; return FakeL1Client::GetBlockCount(nBlocks); }
    std::deque<uint256> Chain(uint32_t nBase)
    {
        std::deque<uint256> deq;
        for (int h = 0; h <= 4; h++) {
            vChain.push_back(ArithToUint256(arith_uint256(nBase + h)));
            deq.push_back(vChain.back());
        }
        return deq;
    }
};
BOOST_AUTO_TEST_CASE(cr1_12_one_peers_headers_on_off_list_anchors_refresh_the_l1_list_once)
{
    CR1_12CountingL1 l1;
    MainCacheScope cache(l1.Chain(0xc12100));
    TestL1Oracle oracle;
    LastBmmUnknownScope lastUnknown;
    CR1_12Peer peerA(*peerLogic, 7712, "192.0.2.12");
    int nOne = 0;
    for (int i = 1; i <= 20; i++) {
        peerA.SendHeaderOnTipOffList("headers message " + std::to_string(i));
        if (i == 1) {
            nOne = l1.nCountCalls;
            BOOST_REQUIRE_MESSAGE(nOne >= 1, "the first header on an off-list anchor did not refresh the L1 list (the case lost its point)");
        }
    }
    BOOST_CHECK_MESSAGE(l1.nCountCalls == nOne, "one peer's 20 headers on random off-list anchors refreshed the L1 list "
        << l1.nCountCalls / nOne << " times (" << l1.nCountCalls << " tip calls; at most 1 refresh)");
    BOOST_CHECK_EQUAL(oracle.nBmmCalls, 0);
}
// Security's addition (12-03, its suggestion): the limit is per peer. After peer A's 20, a second peer B's one header on
// a new off-list anchor still refreshes the list, so one peer's flood never delays another peer's (honest) header. A
// node-wide limit fails this; a per-peer one passes. Passes on master (every header refreshes); it pins the honest case
// for the fix.
BOOST_AUTO_TEST_CASE(cr1_12_another_peers_header_still_refreshes_the_l1_list)
{
    CR1_12CountingL1 l1;
    MainCacheScope cache(l1.Chain(0xc12200));
    TestL1Oracle oracle;
    LastBmmUnknownScope lastUnknown;
    CR1_12Peer peerA(*peerLogic, 7713, "192.0.2.13"), peerB(*peerLogic, 7714, "198.51.100.14");
    for (int i = 1; i <= 20; i++)
        peerA.SendHeaderOnTipOffList("peer A's headers message " + std::to_string(i));
    const int nBefore = l1.nCountCalls;
    BOOST_REQUIRE_MESSAGE(nBefore >= 1, "peer A's headers never refreshed the L1 list (the case lost its point)");
    peerB.SendHeaderOnTipOffList("peer B's headers message");
    BOOST_CHECK_MESSAGE(l1.nCountCalls > nBefore, "after peer A's 20 headers, peer B's header on a new off-list anchor did "
        "not refresh the L1 list (one peer's flood delays another's header)");
}

// testing 12-03 night (found by the landing suite and FB-6 on 92e9389e): the per-peer limit must not hold back an HONEST
// peer. On regtest (and on mainnet when two L1 blocks land within the interval) one peer's consecutive headers each sit on
// a new, real L1 block. A header whose anchor the L1 really has must refresh the list even within the interval of that
// same peer's last refresh: otherwise it is "can't tell yet", nothing asks for it again, and the node stays behind
// (miner1: B stood at 68 while A stood at 73 for 60 s). Passes on master (every header refreshes).
BOOST_AUTO_TEST_CASE(cr1_12_one_peers_honest_headers_on_new_l1_blocks_each_refresh_the_l1_list)
{
    CR1_12CountingL1 l1;
    MainCacheScope cache(l1.Chain(0xc12300));
    TestL1Oracle oracle;
    LastBmmUnknownScope lastUnknown;
    CR1_12Peer peerA(*peerLogic, 7715, "192.0.2.15");
    const CBlockIndex* const pindexTip = TipForTest();
    for (int i = 1; i <= 3; i++) {
        const uint256 hashNewL1 = ArithToUint256(arith_uint256(0xc12380 + i));
        l1.vChain.push_back(hashNewL1);   // the L1 mines a block our list doesn't have yet
        BOOST_REQUIRE(!bmmCache.HaveMainBlock(hashNewL1));
        CBlockHeader header = pindexTip->GetBlockHeader();
        header.hashPrevBlock = pindexTip->GetBlockHash();
        header.nTime = pindexTip->GetMedianTimePast() + i;
        header.hashMerkleRoot = GetRandHash();
        header.hashMainchainBlock = hashNewL1;
        QueueHeadersForTest(peerA.node, header);
        peerLogic->ProcessMessages(&peerA.node, peerA.interrupt);
        BOOST_REQUIRE_MESSAGE(!peerA.node.fDisconnect, "the honest peer was disconnected at header " << i);
        BOOST_CHECK_MESSAGE(bmmCache.HaveMainBlock(hashNewL1), "peer A's honest header " << i << " on a new real L1 block, "
            "within the interval of its last refresh, did not refresh the L1 list (its anchor is still off our list: the "
            "header is \"can't tell yet\" and nothing asks for it again)");
    }
}

// ---------------------------------------------------------------------------
// FR-1 DAMAGED step 3 (CR2-28, fr1-rulea 12-24; D2RV-2): a block carrying a valid fail mark for the pending bundle, over
// a damaged record the mark reads. The pending bundle's row or the last-bundle pointer damaged: before, the mark was
// refused (bad-bundle-mark-not-pending, bad-header-withdrawal-bundle-nonnull). A withdrawal row the bundle lists,
// unreadable or absent: before, the node stalled at the parent. Now each stops the node at check (1b) or before the
// commit, with the side marker on the parent and the block unmarked, and the mark connects once the record is back.
// ---------------------------------------------------------------------------
PEGBIND_BOTH_LAYOUTS(cr2_28_damaged_records_under_a_bundle_mark_abort)
{
    PegChain chain(layout, scriptCoinbase);
    const CTransactionRef txW = chain.Withdrawal(COIN / 10);
    chain.Connect(chain.Block({txW}), "W");
    const SidechainWithdrawalBundle bundle = ConnectBundleBlock(chain, "B (pending)");
    const uint256 hashB = bundle.tx.GetHash();
    chain.L1BundleEvent(hashB, 'F');
    const auto pblockMark = chain.Block({}, [&](CMutableTransaction& cb) { AddMark(cb, hashB, true); });
    const uint256 hashParent = TipForTest()->GetBlockHash();
    const std::string strJunk("\x01", 1);
    const std::string strRow = SidechainRawKey(std::make_pair(DB_SIDECHAIN_WITHDRAWAL_OP, WithdrawalOf(txW).GetID()));
    struct Case {
        const char* pszName;
        std::string strKey;
        bool fErase;
    };
    const std::vector<Case> vCase = {
        {"a withdrawal row the bundle lists, unreadable", strRow, false},
        {"a withdrawal row the bundle lists, absent", strRow, true},
        {"the pending bundle's row", SidechainRawKey(std::make_pair(DB_SIDECHAIN_WITHDRAWAL_BUNDLE_OP, hashB)), false},
        {"the last-bundle pointer", SidechainRawKey('w'), false},
    };
    for (const Case& c : vCase) {
        std::string strValue;
        BOOST_REQUIRE_MESSAGE(psidechaintree->ReadSerialized(c.strKey, strValue), c.pszName);
        SetSidechainRecord(c.strKey, c.fErase ? nullptr : &strJunk);
        chain.Process(pblockMark);
        CheckDamageAbortOn(pblockMark, hashParent, std::string(LayoutName(layout)) + ": " + c.pszName);
        SetSidechainRecord(c.strKey, &strValue);
    }
    chain.Connect(pblockMark, "the fail mark, every record back");
    BOOST_CHECK_EQUAL(WithdrawalStatus(WithdrawalOf(txW)), WITHDRAWAL_UNSPENT);
}

// ---------------------------------------------------------------------------
// FR-1 DAMAGED step 3, two AcceptBlock cases outside IBD (they latch IBD off: disabled here, each run in a process of
// its own by ibd_latching_cases_each_in_a_process_of_its_own below).
//
// D2RV-1: an honest bundle block over a withdrawal row that doesn't decode. Before, the replicant skipped the row, its
// bundle differed and the honest block was marked BLOCK_FAILED_VALID for good. Now AcceptBlock's scope stops the node
// before the mark: the block unmarked, its BlockChecked an error (no peer scored), and it connects once the row is back.
//
// FR1-D3-N1: CR1-6's crash state (the side DBs one block ahead on a branch the chain left, after an unclean stop) and a
// sibling that carries the same bundle. Before, AcceptBlock replicated the bundle against the side DBs on the other
// branch (its withdrawal already in a bundle there) and marked the sibling failed. Now the check runs only with the
// side DBs at the block's parent; ConnectTip rolls them back and connects the sibling. (A bad bundle with the side DBs
// at the parent is still refused bad-bundle-invalid in AcceptBlock: CR1-15 below.)
// ---------------------------------------------------------------------------
struct MockTimeScope {
    ~MockTimeScope() { SetMockTime(0); }
};

BOOST_AUTO_TEST_CASE(d2rv_1_damaged_row_under_an_honest_bundle_aborts_accept_block, *boost::unit_test::disabled())
{
    BOOST_REQUIRE_MESSAGE(IsInitialBlockDownload(), "D2RV-1 latches IBD off: run it in a process of its own");
    PegChain chain(Layout::CUSF, GetCoinbaseScript());
    const CTransactionRef txW = chain.Withdrawal(COIN / 10);
    chain.Connect(chain.Block({txW}), "W");
    const auto pblockHonest = chain.Block();
    SidechainWithdrawalBundle bundle;
    BOOST_REQUIRE(BundleOf(*pblockHonest, bundle));
    MockTimeScope mockTime;
    SetMockTime(TipForTest()->GetBlockTime() + 60);
    BOOST_REQUIRE(!IsInitialBlockDownload());
    const uint256 hashParent = TipForTest()->GetBlockHash();
    const std::string strRow = SidechainRawKey(std::make_pair(DB_SIDECHAIN_WITHDRAWAL_OP, WithdrawalOf(txW).GetID()));
    std::string strValue;
    BOOST_REQUIRE(psidechaintree->ReadSerialized(strRow, strValue));
    const std::string strJunk("\x01", 1);
    SetSidechainRecord(strRow, &strJunk);
    const std::string strGot = chain.Process(pblockHonest);
    BOOST_CHECK_MESSAGE(strGot.find("Damaged database record") != std::string::npos,
                        "the block's check said '" << strGot << "', not the damage error");
    CheckDamageAbortOn(pblockHonest, hashParent, "D2RV-1");
    SetSidechainRecord(strRow, &strValue);
    chain.Connect(pblockHonest, "the honest bundle, the row back");
    BOOST_CHECK_EQUAL(WithdrawalStatus(WithdrawalOf(txW)), WITHDRAWAL_IN_BUNDLE);
}

BOOST_AUTO_TEST_CASE(fr1_d3_n1_sibling_over_side_dbs_left_ahead_is_not_marked, *boost::unit_test::disabled())
{
    BOOST_REQUIRE_MESSAGE(IsInitialBlockDownload(), "FR1-D3-N1 latches IBD off: run it in a process of its own");
    PegChain chain(Layout::CUSF, GetCoinbaseScript());
    const CTransactionRef txW = chain.Withdrawal(COIN / 10);
    chain.Connect(chain.Block({txW}), "W");   // P
    const CBlockIndex* const pP = TipForTest();
    const auto pblockSibling = chain.Block({}, nullptr, true);   // P' on P: W's bundle
    SidechainWithdrawalBundle bundle;
    BOOST_REQUIRE(BundleOf(*pblockSibling, bundle));
    chain.Connect(chain.Block(), "b1, the same bundle");
    const CBlockIndex* const pB1 = TipForTest();
    chain.Connect(chain.Block(), "b2");
    const uint256 hashS = TipForTest()->GetBlockHash();
    // The crash state, made by hand as CR1-6 makes it: a dummy shared marker makes each DisconnectBlock skip the side
    // undo, so invalidateblock moves the coins alone; then the side DBs' marker back on S
    {
        uint256 hashSide;
        BOOST_REQUIRE(GetSharedSideDBMarker(*psidedbroot, hashSide) && hashSide == hashS);
        BOOST_REQUIRE(WriteSharedSideDBMarker(*psidedbroot, uint256S("0101010101010101010101010101010101010101010101010101010101010101")));
        CValidationState state;
        LOCK(cs_main);
        BOOST_REQUIRE(InvalidateBlock(state, Params(), const_cast<CBlockIndex*>(pB1)));
        BOOST_REQUIRE(WriteSharedSideDBMarker(*psidedbroot, hashS));
        BOOST_REQUIRE(chainActive.Tip() == pP);
    }
    MockTimeScope mockTime;
    SetMockTime(pP->GetBlockTime() + 60);
    BOOST_REQUIRE(!IsInitialBlockDownload());
    const std::string strGot = chain.Process(pblockSibling);
    BOOST_CHECK_MESSAGE(strGot.empty(), "the sibling was refused '" << strGot << "'");
    BOOST_CHECK_MESSAGE(!BlockFailedForTest(pblockSibling->GetHash()), "the sibling was marked failed");
    BOOST_CHECK_MESSAGE(TipForTest()->GetBlockHash() == pblockSibling->GetHash(), "the sibling did not connect");
    uint256 hashMarker;
    BOOST_CHECK(GetSharedSideDBMarker(*psidedbroot, hashMarker) && hashMarker == pblockSibling->GetHash());
    BOOST_CHECK_EQUAL(WithdrawalStatus(WithdrawalOf(txW)), WITHDRAWAL_IN_BUNDLE);
}

// ---------------------------------------------------------------------------
// Chain max run 1, CR1-15 (security 12-03: Medium). A block whose withdrawal
// bundle does not match the bundle this node replicates is the same answer in
// AcceptBlock (outside IBD, a new tip) and in ConnectBlock (inside IBD): a
// definite one, read from the DB alone, with no L1. ConnectBlock refuses it
// DoS(0) REJECT_INVALID "bad-bundle-invalid" and the entry is marked failed.
// AcceptBlock (validation.cpp 8718-8728 on ec535ee8) returns state.Error: no
// mark, no data, so the header stays a download candidate and every copy runs
// the replication scan again under cs_main. The rule: outside IBD the same
// block is refused "bad-bundle-invalid" and marked failed, as inside IBD.
//
// The bad bundle: B = {W1, W2} with its two payout outputs swapped (every
// listed withdrawal is in the DB and unspent, the counts and the fee output
// match, and the tx is standard; only the replicated tx differs).
//
// Leaving IBD latches IsInitialBlockDownload() to false for the rest of the
// process, which would change every later test (they run inside IBD). So these
// cases are disabled by default; run each in a process of its own:
//   test_bitcoin --run_test=pegbind_tests/cr1_15_bundle_replication_failure_marks_the_block_invalid_legacy
//   test_bitcoin --run_test=pegbind_tests/cr1_15_bundle_replication_failure_marks_the_block_invalid_cusf
// ---------------------------------------------------------------------------
static void CR1_15(Layout layout, const CScript& scriptCoinbase)
{
    BOOST_REQUIRE_MESSAGE(IsInitialBlockDownload(), "CR1-15 cases latch IBD off: run each in a process of its own");
    PegChain chain(layout, scriptCoinbase);
    const CTransactionRef txW1 = chain.Withdrawal(COIN / 10);
    const CTransactionRef txW2 = chain.Withdrawal(COIN / 5);
    chain.Connect(chain.Block({txW1, txW2}), "W1 + W2");

    // The template on this tip bundles {W1, W2}; the bad copies swap its last two outputs (the payouts)
    auto SwapPayouts = [&](CMutableTransaction& cb) {
        bool fFound = false;
        for (CTxOut& out : cb.vout) {
            std::vector<unsigned char> vch;
            if (!out.scriptPubKey.IsSidechainObj(vch))
                continue;
            std::unique_ptr<SidechainObj> obj(ParseSidechainObj(vch));
            if (!obj || obj->sidechainop != DB_SIDECHAIN_WITHDRAWAL_BUNDLE_OP)
                continue;
            SidechainWithdrawalBundle b = *static_cast<const SidechainWithdrawalBundle*>(obj.get());
            const size_t n = b.tx.vout.size();
            BOOST_REQUIRE_EQUAL(b.vWithdrawalID.size(), 2U);
            BOOST_REQUIRE(b.tx.vout[n - 1] != b.tx.vout[n - 2]);
            std::swap(b.tx.vout[n - 1], b.tx.vout[n - 2]);
            out.scriptPubKey = b.GetScript();
            fFound = true;
        }
        BOOST_REQUIRE_MESSAGE(fFound, "the template carries no bundle");
    };
    const auto pblockHonest = chain.Block();
    const auto pblockBadIBD = chain.Block({}, SwapPayouts);
    const auto pblockBad = chain.Block({}, SwapPayouts, true);
    SidechainWithdrawalBundle bHonest, bBad;
    BOOST_REQUIRE(BundleOf(*pblockHonest, bHonest));
    BOOST_REQUIRE(BundleOf(*pblockBad, bBad));
    BOOST_REQUIRE(bHonest.tx.GetHash() != bBad.tx.GetHash());
    std::string strFail;
    {
        std::vector<SidechainWithdrawal> vW;
        uint256 h, hID;
        BOOST_REQUIRE_MESSAGE(VerifyWithdrawalBundles(strFail, TipForTest()->nHeight + 1, pblockBad->vtx, vW, h, hID, false),
                              "the bad bundle fails a check before replication: " << strFail);
        vW.clear();
        BOOST_REQUIRE(!VerifyWithdrawalBundles(strFail, TipForTest()->nHeight + 1, pblockBad->vtx, vW, h, hID, true));
    }

    // Control, inside IBD: ConnectBlock refuses it as invalid and marks it
    chain.Reject(pblockBadIBD, "bad-bundle-invalid", "swapped bundle, inside IBD");

    // Outside IBD (a current tip), the same block on the same tip
    MockTimeScope mockTime;
    SetMockTime(TipForTest()->GetBlockTime() + 60);
    BOOST_REQUIRE(!IsInitialBlockDownload());
    const CBlockIndex* const pindexTip = TipForTest();
    const std::string strGot = chain.Process(pblockBad);
    BOOST_CHECK_MESSAGE(strGot == "bad-bundle-invalid", LayoutName(layout)
        << ": outside IBD the swapped bundle is refused '" << strGot << "', expected 'bad-bundle-invalid'");
    BOOST_CHECK(TipForTest() == pindexTip);
    BOOST_CHECK_MESSAGE(BlockFailedForTest(pblockBad->GetHash()), LayoutName(layout)
        << ": outside IBD the swapped bundle is not marked failed (it stays a download candidate)");
    BOOST_CHECK_EQUAL(WithdrawalStatus(WithdrawalOf(txW1)), WITHDRAWAL_UNSPENT);
    BOOST_CHECK_EQUAL(WithdrawalStatus(WithdrawalOf(txW2)), WITHDRAWAL_UNSPENT);

    // The honest bundle block still connects outside IBD (AcceptBlock's replication passes it)
    chain.Connect(pblockHonest, "honest bundle, outside IBD");
    BOOST_CHECK_EQUAL(WithdrawalStatus(WithdrawalOf(txW1)), WITHDRAWAL_IN_BUNDLE);
}

BOOST_AUTO_TEST_CASE(cr1_15_bundle_replication_failure_marks_the_block_invalid_legacy, *boost::unit_test::disabled())
{
    CR1_15(Layout::LEGACY, GetCoinbaseScript());
}

BOOST_AUTO_TEST_CASE(cr1_15_bundle_replication_failure_marks_the_block_invalid_cusf, *boost::unit_test::disabled())
{
    CR1_15(Layout::CUSF, GetCoinbaseScript());
}

// The two cases above, and D2RV-1 and FR1-D3-N1 further up, leave IBD, which latches for the whole process, so they are
// disabled in this process. This case runs each by name in a process of its own (this binary again), so the default
// suite still fails while any does (security 12-03). Its name does not start with cr1_15, so --run_test=pegbind_tests/cr1_15* never runs it alongside
// the cases themselves.
BOOST_AUTO_TEST_CASE(ibd_latching_cases_each_in_a_process_of_its_own)
{
    const std::string strSelf = boost::unit_test::framework::master_test_suite().argv[0];
    BOOST_REQUIRE(strSelf.find('\'') == std::string::npos);
    for (const char* pszCase : {"cr1_15_bundle_replication_failure_marks_the_block_invalid_legacy",
                                "cr1_15_bundle_replication_failure_marks_the_block_invalid_cusf",
                                "d2rv_1_damaged_row_under_an_honest_bundle_aborts_accept_block",
                                "fr1_d3_n1_sibling_over_side_dbs_left_ahead_is_not_marked"}) {
        const std::string strCmd = "'" + strSelf + "' --run_test=pegbind_tests/" + pszCase + " --report_level=short";
        const int rc = std::system(strCmd.c_str());
        BOOST_CHECK_MESSAGE(rc == 0, std::string(pszCase) + " failed in its own process (exit status " +
                                     std::to_string(rc) + "; its errors are printed above)");
    }
}

// ---------------------------------------------------------------------------
// Refactor 1's class test (testing 2026-12-03, freebankd's ask; Michael's go on the refactors is quoted in note
// 2026-12-03-from-freebankd-refactor-sizes). Every record the sidechain DB keeps goes through connect, invalidateblock
// and connect again: one kind per block, then all of them mixed in one block. After each disconnect the DB must be
// byte-identical to before the connect (DumpSidechainDB: every key and value), and after the reconnect byte-identical to
// after the first connect. The records: a deposit (and the treasury pointer), a withdrawal, a bundle (and DB_LAST), a
// FAIL mark, a refund request and its payout, a SPENT mark (paid), an unexpected-payout commit (the shortfall row and
// total); the mixed block holds a deposit, a FAIL mark, a refund, a withdrawal and a payout commit. CR1-1 (a mark in an
// ordinary tx) is cr1_1_* in order_permutation_tests; the restart between connect and disconnect is the gate
// sidechain_undo_restart_roundtrip.sh.
// FAILS on master ec535ee8 in both layouts at the unexpected-payout commit only: its undo writes the shortfall total
// ('y') back as (0, 0) instead of erasing the key, so the DB reads the same but is not the same bytes (getsidedbhashes
// differs between a node that undid the block and one that never saw it). testing 12-03; nit, refactor 1's before-image
// restores it.
// ---------------------------------------------------------------------------
namespace {
std::string DescribeDumpDiff(const std::vector<std::pair<std::vector<unsigned char>, std::vector<unsigned char>>>& vWant,
                             const std::vector<std::pair<std::vector<unsigned char>, std::vector<unsigned char>>>& vGot)
{
    std::map<std::vector<unsigned char>, std::vector<unsigned char>> mapWant(vWant.begin(), vWant.end()), mapGot(vGot.begin(), vGot.end());
    std::string str;
    int n = 0;
    auto Key = [](const std::vector<unsigned char>& k) { return "'" + std::string(1, k.empty() ? '?' : (char)k[0]) + "' " + HexStr(k).substr(0, 24); };
    for (const auto& kv : mapWant) {
        const auto it = mapGot.find(kv.first);
        if (it == mapGot.end()) { if (n++ < 6) str += " missing " + Key(kv.first) + ";"; }
        else if (it->second != kv.second) { if (n++ < 6) str += " changed " + Key(kv.first) + ";"; }
    }
    for (const auto& kv : mapGot)
        if (!mapWant.count(kv.first) && n++ < 6) str += " extra " + Key(kv.first) + ";";
    return std::to_string(n) + " key(s) differ:" + str;
}

/** pblock connects; then invalidateblock takes the DB back to its bytes before, and a reconnect to its bytes after. */
void SidechainRoundTrip(PegChain& chain, const std::shared_ptr<const CBlock>& pblock, const std::string& strLabel)
{
    const std::string strWhere = LayoutName(chain.layout) + std::string(" ") + strLabel;
    const auto vBefore = DumpSidechainDB();
    chain.Connect(pblock, strLabel);
    const auto vAfter = DumpSidechainDB();
    BOOST_CHECK_MESSAGE(vAfter != vBefore, strWhere << ": the block wrote nothing to the sidechain DB (the case lost its point)");
    const CBlockIndex* const pindex = TipForTest();
    InvalidateForTest(pindex);
    const auto vUndone = DumpSidechainDB();
    BOOST_CHECK_MESSAGE(vUndone == vBefore, strWhere << ": after invalidateblock the sidechain DB is not as before the connect: "
                        << DescribeDumpDiff(vBefore, vUndone));
    {
        LOCK(cs_main);
        ResetBlockFailureFlags(const_cast<CBlockIndex*>(pindex));
    }
    chain.Process(pblock);
    BOOST_REQUIRE_MESSAGE(TipForTest() == pindex, strWhere << ": did not reconnect after invalidateblock");
    const auto vRedone = DumpSidechainDB();
    BOOST_CHECK_MESSAGE(vRedone == vAfter, strWhere << ": after the reconnect the sidechain DB is not as after the first connect: "
                        << DescribeDumpDiff(vAfter, vRedone));
}

/** A foreign M6 paying out 0.4 from this slot's treasury (a real M6's layout, as pg1_shortfall_counted_once). */
L1WithdrawalEvent ForeignPayoutEvent(const uint256& m6id, const uint256& hashMain, uint32_t nPrev)
{
    CMutableTransaction m6;
    m6.vin.push_back(CTxIn(COutPoint(ArithToUint256(arith_uint256(nPrev)), 0)));
    m6.vout.push_back(CTxOut(250 * COIN, CScript() << OP_NOP5 << std::vector<unsigned char>{(unsigned char)THIS_SIDECHAIN} << OP_TRUE));
    m6.vout.push_back(CTxOut(4 * COIN / 10, CScript() << OP_TRUE));
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << L1MutableTransaction(m6);
    L1WithdrawalEvent ev;
    ev.m6id = m6id;
    ev.status = 'S';
    ev.hashMainBlock = hashMain;
    ev.vchTx.assign(ss.begin(), ss.end());
    return ev;
}
} // namespace

// The unexpected-payout check asks about each payout's L1 block once per block (L1BlockEventsMemo): three foreign
// payouts in one L1 block, one call for it
BOOST_AUTO_TEST_CASE(l1_events_asked_once_per_l1_block_payouts)
{
    std::deque<uint256> deqL1;
    for (int i = 0; i < 8; i++)
        deqL1.push_back(ArithToUint256(arith_uint256(0x7300 + i)));
    MainCacheScope cache(deqL1);
    PegChain chain(Layout::CUSF, GetCoinbaseScript());
    chain.Connect(OnL1(chain.Block(), deqL1[1]), "first block");
    const uint256 hashPay = deqL1[2];
    for (int i = 0; i < 3; i++)
        chain.oracle.eventsAnyWindow.vWithdrawal.push_back(
            ForeignPayoutEvent(ArithToUint256(arith_uint256(0x73f0 + i)), hashPay, 0x73e0 + i));
    chain.oracle.fAnyWindow = true;
    const auto pblock = OnL1(chain.Block({}, nullptr, true), deqL1[3]);
    chain.oracle.mapWindowCalls.clear();
    chain.Connect(pblock, "three foreign payouts in one L1 block");
    for (int i = 0; i < 3; i++)
        BOOST_CHECK_MESSAGE(psidechaintree->HaveShortfall(ArithToUint256(arith_uint256(0x73f0 + i)), hashPay),
                            "payout " << i << " not committed (the case lost its point)");
    BOOST_CHECK_EQUAL(chain.oracle.mapWindowCalls[std::make_pair(hashPay, hashPay)], 1);
}

PEGBIND_BOTH_LAYOUTS(r1_every_sidechain_record_undoes_to_the_same_bytes)
{
    // The L1 list: each block anchors one entry higher than its parent; deposits and foreign payouts sit in the
    // entry before the block that carries them
    std::deque<uint256> deqL1;
    for (int i = 0; i < 96; i++)
        deqL1.push_back(ArithToUint256(arith_uint256(0x7100 + i)));
    MainCacheScope cache(deqL1);
    size_t nL1 = 1;
    auto NextL1 = [&]() { BOOST_REQUIRE(nL1 < deqL1.size()); return deqL1[nL1++]; };
    PegChain chain(layout, scriptCoinbase);
    auto At = [&](const std::shared_ptr<const CBlock>& pblock) { return OnL1(pblock, NextL1()); };
    auto Plain = [&](const std::string& strLabel) { chain.Connect(At(chain.Block()), strLabel); };
    const TestKey alice, bob, refunder1, refunder4;
    // The side DB's best-block marker ('Z') is written with the first block; before it, it is absent, so the first
    // block's undo leaves the marker at genesis. A plain first block keeps that out of the cases below.
    Plain("first block");

    // 1. A deposit into an empty treasury
    uint32_t nBurn1 = 0;
    const CMutableTransaction dtx1 = MakeDepositTx(layout, {COutPoint(ArithToUint256(arith_uint256(0x71d1)), 0)},
                                                   5 * COIN, alice.strAddress, nBurn1);
    const SidechainDeposit d1 = MakeDepositRecord(dtx1, nBurn1, alice.strAddress, 5 * COIN, NextL1());
    L1ListsDeposit(chain.oracle, d1, 5 * COIN, 0);
    SidechainRoundTrip(chain, At(chain.Block({}, [&](CMutableTransaction& cb) { AddDepositToCoinbase(cb, d1); })), "deposit");

    // 2. A withdrawal (refundable), 3. its bundle, 4. the bundle's FAIL mark, 5. the refund
    const CTransactionRef txW1 = chain.Withdrawal(COIN / 10, refunder1.strAddress);
    const SidechainWithdrawal wt1 = WithdrawalOf(txW1);
    SidechainRoundTrip(chain, At(chain.Block({txW1})), "withdrawal");
    const auto pblockB1 = At(chain.Block());
    SidechainWithdrawalBundle b1;
    BOOST_REQUIRE_MESSAGE(BundleOf(*pblockB1, b1), "the template carries no bundle (B1)");
    SidechainRoundTrip(chain, pblockB1, "bundle");
    chain.L1BundleEvent(b1.tx.GetHash(), 'F');
    SidechainRoundTrip(chain, At(chain.Block({}, [&](CMutableTransaction& cb) { AddMark(cb, b1.tx.GetHash(), true); })), "FAIL mark");
    const int nFailHeight = TipForTest()->nHeight;
    BOOST_REQUIRE_EQUAL(WithdrawalStatus(wt1), WITHDRAWAL_UNSPENT);
    CTxOut payout1;
    const CTransactionRef txRefund1 = RefundRequestTx(chain, wt1, refunder1.key, payout1);
    SidechainRoundTrip(chain, At(chain.Block({txRefund1}, [&](CMutableTransaction& cb) { cb.vout.push_back(payout1); })), "refund");
    BOOST_REQUIRE_EQUAL(WithdrawalStatus(wt1), WITHDRAWAL_SPENT);

    // 6. A second bundle once the fail wait is over (DB_LAST moves from B1 to B2), 7. its SPENT mark
    const CTransactionRef txW2 = chain.Withdrawal(COIN / 5);
    chain.Connect(At(chain.Block({txW2})), "W2");
    while (TipForTest()->nHeight + 1 - nFailHeight < WITHDRAWAL_BUNDLE_FAIL_WAIT_PERIOD)
        Plain("fail wait");
    const auto pblockB2 = At(chain.Block());
    SidechainWithdrawalBundle b2;
    BOOST_REQUIRE_MESSAGE(BundleOf(*pblockB2, b2), "the template carries no bundle (B2)");
    SidechainRoundTrip(chain, pblockB2, "second bundle");
    BOOST_REQUIRE(LastBundleHash() == b2.tx.GetHash());
    chain.L1BundleEvent(b2.tx.GetHash(), 'S');
    SidechainRoundTrip(chain, At(chain.Block({}, [&](CMutableTransaction& cb) { AddMark(cb, b2.tx.GetHash(), false); })), "SPENT mark");
    SidechainWithdrawalBundle row;
    BOOST_REQUIRE(HaveBundleRow(b2, &row));
    BOOST_REQUIRE_EQUAL(row.status, WITHDRAWAL_BUNDLE_SPENT);

    // 8. A foreign payout: the builder commits it (the shortfall row and total)
    const uint256 m6Foreign1 = ArithToUint256(arith_uint256(0x71f1));
    const uint256 hashPay1 = NextL1();
    chain.oracle.eventsAnyWindow.vWithdrawal.push_back(ForeignPayoutEvent(m6Foreign1, hashPay1, 0x71e1));
    chain.oracle.fAnyWindow = true;
    SidechainRoundTrip(chain, At(chain.Block({}, nullptr, true)), "unexpected-payout commit");
    BOOST_CHECK_MESSAGE(psidechaintree->HaveShortfall(m6Foreign1, hashPay1),
                        LayoutName(layout) << ": the builder did not commit the foreign payout (the case lost its point)");

    // 9. All of it in one block: B3 = {W3} pending; W4 created after it (unspent, refundable); then one block with a
    // deposit spending the treasury, B3's FAIL mark, W4's refund, a new withdrawal W5 and a second foreign payout
    const CTransactionRef txW3 = chain.Withdrawal(COIN / 10);
    chain.Connect(At(chain.Block({txW3})), "W3");
    const auto pblockB3 = At(chain.Block());
    SidechainWithdrawalBundle b3;
    BOOST_REQUIRE_MESSAGE(BundleOf(*pblockB3, b3), "the template carries no bundle (B3)");
    chain.Connect(pblockB3, "B3");
    const CTransactionRef txW4 = chain.Withdrawal(COIN / 10, refunder4.strAddress);
    const SidechainWithdrawal wt4 = WithdrawalOf(txW4);
    chain.Connect(At(chain.Block({txW4})), "W4");
    BOOST_REQUIRE_EQUAL(WithdrawalStatus(wt4), WITHDRAWAL_UNSPENT);
    uint32_t nBurn2 = 0;
    const CMutableTransaction dtx2 = MakeDepositTx(layout,
        {COutPoint(CTransaction(dtx1).GetHash(), nBurn1), COutPoint(ArithToUint256(arith_uint256(0x71d2)), 0)},
        7 * COIN, bob.strAddress, nBurn2);
    const SidechainDeposit d2 = MakeDepositRecord(dtx2, nBurn2, bob.strAddress, 2 * COIN, NextL1());
    L1ListsDeposit(chain.oracle, d2, 2 * COIN, 1);
    chain.L1BundleEvent(b3.tx.GetHash(), 'F');
    const uint256 m6Foreign2 = ArithToUint256(arith_uint256(0x71f2));
    const uint256 hashPay2 = NextL1();
    chain.oracle.eventsAnyWindow.vWithdrawal.push_back(ForeignPayoutEvent(m6Foreign2, hashPay2, 0x71e2));
    CTxOut payout4;
    const CTransactionRef txRefund4 = RefundRequestTx(chain, wt4, refunder4.key, payout4);
    const CTransactionRef txW5 = chain.Withdrawal(COIN / 20);
    SidechainRoundTrip(chain, At(chain.Block({txRefund4, txW5}, [&](CMutableTransaction& cb) {
        AddDepositToCoinbase(cb, d2);
        AddMark(cb, b3.tx.GetHash(), true);
        cb.vout.push_back(payout4);
    })), "mixed block");
    BOOST_CHECK_MESSAGE(psidechaintree->HaveShortfall(m6Foreign2, hashPay2),
                        LayoutName(layout) << ": the mixed block holds no payout commit (the case lost a record)");
    BOOST_CHECK_EQUAL(WithdrawalStatus(wt4), WITHDRAWAL_SPENT);
    BOOST_CHECK_EQUAL(WithdrawalStatus(WithdrawalOf(txW5)), WITHDRAWAL_UNSPENT);
    SidechainDeposit ctip;
    BOOST_REQUIRE(psidechaintree->GetLastDeposit(ctip));
    BOOST_CHECK(ctip.GetID() == d2.GetID());
}

// ---------------------------------------------------------------------------
// Mempool batch, MP1-3 (security 12-07: High; testing 12-10, mempool max passes 1-4). AddToBlock books a pooled
// refund request's coinbase payout at nRefundOutputSize (34) weight units, but the P2PKH payout output weighs
// 4 x 34 = 136 (miner.cpp:936; TestPackage already multiplies by WITNESS_SCALE_FACTOR). With enough pooled refunds
// the template weighs more than the assembler counted: over -blockmaxweight here, and with a full pool over
// MAX_BLOCK_WEIGHT, where every template fails TestBlockValidity and is stripped of pool txs. The rule: a template
// never weighs more than -blockmaxweight, and the refunds it chose are all paid.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(mp1_3_refund_payouts_are_counted_at_their_weight)
{
    PegChain chain(Layout::CUSF, GetCoinbaseScript());
    const TestKey refunder;
    // A pending bundle, so the template makes no new one and pays refunds in its coinbase
    chain.Connect(chain.Block({chain.Withdrawal(COIN / 10)}), "W0");
    const auto pblockB = chain.Block();
    SidechainWithdrawalBundle bundle;
    BOOST_REQUIRE_MESSAGE(BundleOf(*pblockB, bundle), "the template carries no bundle");
    chain.Connect(pblockB, "bundle");

    // N withdrawals created after it: unspent, refundable to the refunder
    const int N = 100;
    std::vector<CTransactionRef> vW;
    for (int i = 0; i < N; i++)
        vW.push_back(chain.Withdrawal(COIN / 10, refunder.strAddress));
    chain.Connect(chain.Block(vW), "withdrawals");

    // Pool a refund request for each (20,000 sats, ~110 sat/vB), and plain filler at a lower rate that can fill any
    // budget (1-in 1-out, 1,000 sats)
    uint64_t nRefundTxWeight = 0, nFillerWeight = 0;
    std::vector<CTransactionRef> vPooled;
    {
        LOCK2(cs_main, mempool.cs);
        TestMemPoolEntryHelper entry;
        for (const CTransactionRef& txW : vW) {
            const SidechainWithdrawal wt = WithdrawalOf(txW);
            BOOST_REQUIRE_EQUAL(WithdrawalStatus(wt), WITHDRAWAL_UNSPENT);
            CTxOut payout;
            const CTransactionRef txRefund = RefundRequestTx(chain, wt, refunder.key, payout);
            entry.fWithdrawalRefund = true;
            entry.wtID = wt.GetID();
            mempool.addUnchecked(txRefund->GetHash(), entry.Fee(20000).FromTx(*txRefund));
            vPooled.push_back(txRefund);
            nRefundTxWeight = GetTransactionWeight(*txRefund);
        }
        entry.fWithdrawalRefund = false;
        entry.wtID.SetNull();
        for (int i = 0; i < 4 * N; i++) {
            CMutableTransaction mtx;
            mtx.vin.push_back(CTxIn(chain.Coin(COIN)));
            mtx.vout.push_back(CTxOut(COIN - 1000, CScript() << OP_TRUE));
            const CTransactionRef tx = MakeTransactionRef(std::move(mtx));
            mempool.addUnchecked(tx->GetHash(), entry.Fee(1000).FromTx(*tx));
            nFillerWeight = GetTransactionWeight(*tx);
            vPooled.push_back(tx);
        }
    }

    // Room for the coinbase reserve, every refund with its payout at its real weight, and about N filler txs
    const uint64_t nPayoutWeight = WITNESS_SCALE_FACTOR * ::GetSerializeSize(CTxOut(COIN / 10, refunder.script), SER_NETWORK, PROTOCOL_VERSION);
    const uint64_t nMax = COINBASE_RESERVED_WEIGHT + N * (nRefundTxWeight + nPayoutWeight) + N * nFillerWeight;
    gArgs.ForceSetArg("-blockmaxweight", std::to_string(nMax));
    std::shared_ptr<const CBlock> pblock;
    try {
        pblock = chain.Block();
    } catch (...) {
        gArgs.ForceSetArg("-blockmaxweight", std::to_string(DEFAULT_BLOCK_MAX_WEIGHT));   // (no way to unset an arg)
        throw;
    }
    gArgs.ForceSetArg("-blockmaxweight", std::to_string(DEFAULT_BLOCK_MAX_WEIGHT));

    int nPaid = 0, nRefundTxs = 0;
    for (const CTxOut& out : pblock->vtx[0]->vout)
        nPaid += out.scriptPubKey == refunder.script;
    for (const CTransactionRef& tx : pblock->vtx)
        for (const CTxOut& out : tx->vout) {
            uint256 id;
            std::vector<unsigned char> vchSig;
            nRefundTxs += out.scriptPubKey.IsWithdrawalRefundRequest(id, vchSig);
        }
    const uint64_t nWeight = GetBlockWeight(*pblock);
    BOOST_TEST_MESSAGE("MP1-3: block weight " << nWeight << ", -blockmaxweight " << nMax << ", " << nRefundTxs
                       << " refunds, " << nPaid << " payouts, " << pblock->vtx.size() - 1 << " txs");
    BOOST_CHECK_MESSAGE(nRefundTxs == N && nPaid == N, "the template should take every refund and pay each: "
                        << nRefundTxs << " refund txs, " << nPaid << " payouts (the case lost its point)");
    BOOST_CHECK_MESSAGE(pblock->vtx.size() - 1 > (size_t)N, "no filler made it in, so the budget never bound (the case lost its point)");
    BOOST_CHECK_MESSAGE(nWeight <= nMax, "the template weighs " << nWeight << ", over -blockmaxweight " << nMax
                        << " by " << nWeight - nMax << ": each refund's payout booked at 34 WU, not " << nPayoutWeight);
    LOCK(mempool.cs);
    for (const CTransactionRef& tx : vPooled)
        mempool.removeRecursive(*tx);   // removeRecursive, not clear(): _clear() keeps setWithdrawalRefund (MP3-21)
}

// ---------------------------------------------------------------------------
// Mempool batch, MP2-16 (security 12-08: Medium, a gap in S5X-1's fix; testing 12-10). The template's final deposit
// fit test (miner.cpp ~686-698) adds the coinbase's real sigops to nBlockSigOpsCost, which still holds the 400
// COINBASE_RESERVED_SIGOPS_COST, so the coinbase counts twice; and it pops deposits from the back even when the popped
// one carries no sigops. A pool that fills the block's sigops to within a few of 80,000 holds every new deposit out.
// Security's test: a pool filling sigops to slack 1, with one legacy deposit (a P2PKH payout, 4 sigop cost) and one
// P2SH-segwit deposit (0), both in the template. The filler's sigop cost is set on its pool entry (the builder counts
// what the entry says); its real script has none, so the block is valid either way.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(mp2_16_deposits_stay_when_the_pool_fills_sigops_to_slack_1)
{
    const Layout layout = Layout::CUSF;
    PegChain chain(layout, GetCoinbaseScript());
    const auto H = [](uint64_t n) { return ArithToUint256(arith_uint256(n)); };
    const TestKey alice, bob, carol;
    // hashE2 is the L1 tip the template commits to (GeneratePrevBlockCommit writes it after OP_RETURN as raw bytes): its
    // first bytes 0xae read as CHECKMULTISIG to a raw parse, 320 sigop cost that consensus never counts (an
    // unspendable output carries no sigops, GetLegacySigOpCount). A builder that books them holds the filler out.
    const uint256 hashL1a = H(0xa1), hashL1b = H(0xa2), hashE1 = H(0xe1), hashE2 = H(0xaeaeaeaeULL);
    MainCacheScope cache({H(0xa0), hashL1a, hashL1b, hashE1, hashE2});

    uint32_t nBurn1 = 0, nBurn2 = 0, nBurn3 = 0;
    const CMutableTransaction dtx1 = MakeDepositTx(layout, {COutPoint(H(0x16d1), 0)}, 5 * COIN, alice.strAddress, nBurn1);
    const SidechainDeposit d1 = MakeDepositRecord(dtx1, nBurn1, alice.strAddress, 5 * COIN, hashL1a);
    L1ListsDeposit(chain.oracle, d1, 5 * COIN, 0);
    chain.Connect(OnL1(chain.Block({}, [&](CMutableTransaction& cb) { AddDepositToCoinbase(cb, d1); }), hashE1), "d1, the first deposit");

    // Two new deposits of one L1 block: legacy (bob, P2PKH) first, P2SH-segwit (carol) last
    const std::string strP2SH = EncodeDestination(CScriptID(GetScriptForWitness(carol.script)));
    const CMutableTransaction dtx2 = MakeDepositTx(layout, {COutPoint(H(0x16d2), 0)}, COIN, bob.strAddress, nBurn2);
    const CMutableTransaction dtx3 = MakeDepositTx(layout, {COutPoint(H(0x16d3), 0)}, 2 * COIN, strP2SH, nBurn3);
    const SidechainDeposit dLegacy = MakeDepositRecord(dtx2, nBurn2, bob.strAddress, COIN, hashL1b);
    const SidechainDeposit dP2SH = MakeDepositRecord(dtx3, nBurn3, strP2SH, 2 * COIN, hashL1b, 2);
    L1ListsDeposit(chain.oracle, dLegacy, COIN, 1);
    L1ListsDeposit(chain.oracle, dP2SH, 2 * COIN, 1);
    uint64_t nW = 0;
    int64_t nSigLegacy = 0, nSigP2SH = 0;
    DepositOutputsCost(DepositCoinbaseOutputs(dLegacy), nW, nSigLegacy);
    DepositOutputsCost(DepositCoinbaseOutputs(dP2SH), nW, nSigP2SH);
    BOOST_REQUIRE_MESSAGE(nSigLegacy > 0 && nSigP2SH == 0, "MP2-16 setup: deposit sigop costs " << nSigLegacy << ", " << nSigP2SH);

    // One pooled tx whose entry carries the sigops to leave the block exactly 1 short of MAX_BLOCK_SIGOPS_COST
    // (deposits are reserved first, then the coinbase reserve; TestPackage takes a package while the total stays below)
    const int64_t nFill = MAX_BLOCK_SIGOPS_COST - 1 - COINBASE_RESERVED_SIGOPS_COST - nSigLegacy - nSigP2SH;
    CTransactionRef txFill;
    {
        LOCK2(cs_main, mempool.cs);
        // A guard (none were found in the 12-10 runs): the pool is process-wide, and a tx an earlier case left there,
        // selected before the filler with even one sigop, would leave the filler no room. Remove them; and the filler
        // pays ~0.99 BTX (its sigop-adjusted size is ~400 kvB), so it goes first in any case.
        std::vector<CTransactionRef> vLeft;
        for (const CTxMemPoolEntry& e : mempool.mapTx)
            vLeft.push_back(e.GetSharedTx());
        for (const CTransactionRef& tx : vLeft)
            if (mempool.exists(tx->GetHash()))
                mempool.removeRecursive(*tx);   // removeRecursive, not clear(): _clear() keeps setWithdrawalRefund (MP3-21)
        BOOST_TEST_MESSAGE("MP2-16: " << vLeft.size() << " txs left in the pool by earlier cases, removed");
        CMutableTransaction mtx;
        mtx.vin.push_back(CTxIn(chain.Coin(COIN)));
        mtx.vout.push_back(CTxOut(COIN / 100, CScript() << OP_TRUE));
        txFill = MakeTransactionRef(std::move(mtx));
        TestMemPoolEntryHelper entry;
        mempool.addUnchecked(txFill->GetHash(), entry.Fee(COIN - COIN / 100).SigOpsCost((unsigned int)nFill).FromTx(*txFill));
    }
    FakeL1Client l1;
    l1.vDepositsToReport = {d1, dLegacy, dP2SH};
    CBlock block;
    std::string strError;
    const bool fBuilt = BlockAssembler(Params()).GenerateBMMBlock(block, strError, nullptr,
        std::vector<CMutableTransaction>(), uint256(), GetCoinbaseScript());
    {
        LOCK(mempool.cs);
        mempool.removeRecursive(*txFill);
    }
    BOOST_REQUIRE_MESSAGE(fBuilt, "MP2-16: no block template: " << strError);
    bool fFill = false;
    for (const CTransactionRef& tx : block.vtx)
        fFill |= tx->GetHash() == txFill->GetHash();
    std::set<uint256> setIn;
    for (const CTxOut& out : block.vtx[0]->vout) {
        std::vector<unsigned char> vch;
        if (!out.scriptPubKey.IsSidechainObj(vch))
            continue;
        std::unique_ptr<SidechainObj> obj(ParseSidechainObj(vch));
        if (obj && obj->sidechainop == DB_SIDECHAIN_DEPOSIT_OP)
            setIn.insert(static_cast<const SidechainDeposit*>(obj.get())->GetID());
    }
    const int nCoinbaseSigOps = WITNESS_SCALE_FACTOR * (int)GetLegacySigOpCount(*block.vtx[0]);
    BOOST_TEST_MESSAGE("MP2-16: filler entry sigop cost " << nFill << " (in the template: " << fFill << "), coinbase real sigop cost "
                       << nCoinbaseSigOps << "; deposits in the template: legacy " << setIn.count(dLegacy.GetID())
                       << ", P2SH-segwit " << setIn.count(dP2SH.GetID()));
    BOOST_CHECK_MESSAGE(fFill, "MP2-16: the filler didn't make the template (slack 1 by consensus's count): the builder "
                        "booked sigops consensus doesn't count, e.g. the raw bytes of an OP_RETURN commitment");
    BOOST_CHECK_MESSAGE(nCoinbaseSigOps + nFill <= MAX_BLOCK_SIGOPS_COST, "MP2-16 setup: the block can't hold both deposits");
    BOOST_CHECK_MESSAGE(setIn.count(dLegacy.GetID()), "MP2-16: the legacy deposit was held out (the coinbase's sigops counted twice)");
    BOOST_CHECK_MESSAGE(setIn.count(dP2SH.GetID()), "MP2-16: the P2SH-segwit deposit was held out (it carries no sigops)");
}

// ---------------------------------------------------------------------------
// Mempool batch, MP1-1 (security 12-07: Medium; testing 12-10). The inclusion log (miner.cpp InclusionLogTemplate)
// writes one {txid, reason} object for every pooled tx a template leaves out, keeps the last 1,000 entries in RAM by
// count only, and appends each to <datadir>/inclusion.log with no cap: a backlog makes each entry megabytes, and a
// producer runs out of memory or disk within days (pass 4 measured ~438 B a left-out tx). Fix (security): log a count
// or digest, cap in bytes, rotate. The rule tested: what one template adds to the log, in RAM and on disk, doesn't grow
// with the backlog; the entries kept in RAM stay within a byte budget. Bounds are loose on purpose (64 kB an entry,
// 32 MB in all); master is ~100x over both. Not tested: rotation itself, and building the entry outside LOCK2.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(mp1_1_inclusion_log_is_bounded_in_bytes)
{
    const fs::path pathLog = GetDataDir() / "inclusion.log";
    auto FileSize = [&]() -> uint64_t { return fs::exists(pathLog) ? (uint64_t)fs::file_size(pathLog) : 0; };
    auto LeftOut = [](size_t n, uint64_t nSeed) {   // the fix's API: txids, one reason for the set
        std::vector<uint256> v;
        v.reserve(n);
        for (size_t i = 0; i < n; i++)
            v.push_back(ArithToUint256(arith_uint256(nSeed + i)));
        return v;
    };

    // One template that leaves a backlog of 100,000 pooled txs out
    {
        const uint64_t nBefore = FileSize();
        InclusionLogTemplate(1001, std::vector<uint256>(), LeftOut(100000, 0x110000000ULL), "not-selected");
        const uint64_t nAfter = FileSize();
        const uint64_t nFile = nAfter >= nBefore ? nAfter - nBefore : nAfter;   // a rotation may have started a new file
        const UniValue recent = InclusionLogRecent(1);
        const size_t nRam = recent.size() ? recent[recent.size() - 1].write().size() : 0;
        BOOST_TEST_MESSAGE("MP1-1: one template leaving 100,000 txs out adds " << nFile << " B to inclusion.log and keeps a "
                           << nRam << " B entry in RAM");
        BOOST_CHECK_MESSAGE(nFile <= 64 * 1024, "MP1-1: one template's entry wrote " << nFile << " B to inclusion.log (grows with the backlog)");
        BOOST_CHECK_MESSAGE(nRam <= 64 * 1024, "MP1-1: one template's entry holds " << nRam << " B in RAM (grows with the backlog)");
    }

    // 1,100 templates, each leaving 1,000 txs out: the RAM entries and the file stay within 32 MB
    {
        const uint64_t nBefore = FileSize();
        const std::vector<uint256> v = LeftOut(1000, 0x120000000ULL);
        for (int h = 0; h < 1100; h++)
            InclusionLogTemplate(2000 + h, std::vector<uint256>(), v, "not-selected");   // each height is a new template
        const uint64_t nAfter = FileSize();
        const uint64_t nFile = nAfter >= nBefore ? nAfter - nBefore : nAfter;
        const UniValue recent = InclusionLogRecent(1000000);
        uint64_t nRam = 0;
        for (size_t i = 0; i < recent.size(); i++)
            nRam += recent[i].write().size();
        BOOST_TEST_MESSAGE("MP1-1: 1,100 templates of 1,000 left out each: " << nFile << " B written, " << recent.size()
                           << " entries of " << nRam << " B kept in RAM");
        BOOST_CHECK_MESSAGE(nRam <= 32 * 1024 * 1024, "MP1-1: the kept entries hold " << nRam << " B in RAM (capped by count only)");
        BOOST_CHECK_MESSAGE(nFile <= 32 * 1024 * 1024, "MP1-1: inclusion.log grew " << nFile << " B");
    }
}

// ---------------------------------------------------------------------------
// FR-1 RULE-A S8, SEC-12-10-n4 (rulea_ban.md 3.1.7, A4/A5). The template builder reads a pooled refund's withdrawal id
// and tests the block's own limits (one payout per withdrawal, at most MAX_BLOCK_REFUNDS) before it verifies the
// request (a key recovery and a withdrawal DB read). Two pooled refunds of one withdrawal: the template pays one, and
// the builder verifies one request, not two.
// ---------------------------------------------------------------------------
PEGBIND_BOTH_LAYOUTS(rulea_s8_template_verifies_each_refund_id_once)
{
    PegChain chain(layout, scriptCoinbase);
    const TestKey refunder;
    const CTransactionRef txW1 = chain.Withdrawal(COIN / 10, refunder.strAddress);
    const SidechainWithdrawal wt1 = WithdrawalOf(txW1);
    chain.Connect(chain.Block({txW1}), "W1");
    const SidechainWithdrawalBundle b1 = ConnectBundleBlock(chain, "B1");
    chain.L1BundleEvent(b1.tx.GetHash(), 'F');
    chain.Connect(chain.Block({}, [&](CMutableTransaction& cb) {
        AddMark(cb, b1.tx.GetHash(), true);
    }), "B1 fail commit");
    BOOST_REQUIRE_EQUAL(WithdrawalStatus(wt1), WITHDRAWAL_UNSPENT);

    // Two refund requests of W1, each on its own coin, both pooled (the next block is inside the fail wait: no bundle)
    CTxOut payout;
    const CTransactionRef txRefundA = RefundRequestTx(chain, wt1, refunder.key, payout);
    const CTransactionRef txRefundB = RefundRequestTx(chain, wt1, refunder.key, payout);
    struct Scope {
        ~Scope() { LOCK(cs_main); mempool.clear(); }
    } scope;
    {
        LOCK2(cs_main, mempool.cs);
        TestMemPoolEntryHelper entry;
        entry.fWithdrawalRefund = true;
        entry.wtID = wt1.GetID();
        mempool.addUnchecked(txRefundA->GetHash(), entry.Fee(20000).FromTx(*txRefundA));
        mempool.addUnchecked(txRefundB->GetHash(), entry.Fee(20000).FromTx(*txRefundB));
    }
    const uint64_t n0 = RefundVerifiesForTest();
    CBlock block;
    std::string strError;
    const bool fBuilt = BlockAssembler(Params()).GenerateBMMBlock(block, strError, nullptr,
        std::vector<CMutableTransaction>(), uint256(), scriptCoinbase);
    const uint64_t nVerifies = RefundVerifiesForTest() - n0;
    BOOST_REQUIRE_MESSAGE(fBuilt, LayoutName(layout) << ": no block template: " << strError);
    int nRefunds = 0;
    for (const CTransactionRef& tx : block.vtx)
        nRefunds += (tx->GetHash() == txRefundA->GetHash() || tx->GetHash() == txRefundB->GetHash()) ? 1 : 0;
    int nPaid = 0;
    for (const CTxOut& o : block.vtx[0]->vout)
        nPaid += (o == payout) ? 1 : 0;
    BOOST_TEST_MESSAGE("SEC-12-10-n4 (" << LayoutName(layout) << "): two pooled refunds of one withdrawal: the template "
                       "carries " << nRefunds << ", pays " << nPaid << ", and verified " << nVerifies << " request(s)");
    BOOST_CHECK_EQUAL(nRefunds, 1);
    BOOST_CHECK_EQUAL(nPaid, 1);
    BOOST_CHECK_MESSAGE(nVerifies == 1, LayoutName(layout) << ": SEC-12-10-n4: the builder verified " << nVerifies
                        << " refund requests for one withdrawal id");
}

// ---------------------------------------------------------------------------
// FR-1 BAN S2b (rulea_ban.md 3.2.4; RAB-28, RAB-29, FR1-D3-N2): the SELF entries. A self-check that fires is our own
// bug, not the block's: the block is refused at 0 through RefuseSelfCheck (the FB-SELFCHECK-FAILED tag) and marked
// FAILED_VALID with BLOCK_FAILED_SELF (InvalidBlockFound, the bit's one writer). A header on it scores 0
// ("bad-prevblk-selfcheck"), by the parent's bits (8696) or by the g_failed_blocks walk (8801); an outbound peer
// re-announcing it stays connected; no unconnecting announcement counts while our best header sits on it; and
// reconsiderblock revives it once the check passes, after a restart too. The test-only hook (SetSelfCheckFaultForTest)
// makes the named check fire on a valid block.
// ---------------------------------------------------------------------------
namespace {
struct SelfCheckFaultScope {
    explicit SelfCheckFaultScope(const char* psz) { SetSelfCheckFaultForTest(psz); }
    ~SelfCheckFaultScope() { SetSelfCheckFaultForTest(nullptr); }
};

uint32_t StatusForTest(const uint256& hash)
{
    LOCK(cs_main);
    const auto it = mapBlockIndex.find(hash);
    BOOST_REQUIRE(it != mapBlockIndex.end());
    return it->second->nStatus;
}

bool KnownForTest(const uint256& hash)
{
    LOCK(cs_main);
    return mapBlockIndex.count(hash) != 0;
}

/** reconsiderblock or invalidateblock through the RPC table, as an operator calls them. */
void BlockRPCForTest(const std::string& strMethod, const uint256& hash)
{
    JSONRPCRequest request;
    request.strMethod = strMethod;
    request.params = UniValue(UniValue::VARR);
    request.params.push_back(hash.GetHex());
    request.fHelp = false;
    BOOST_REQUIRE(tableRPC[strMethod]);
    try {
        tableRPC[strMethod]->actor(request);
    } catch (const UniValue& e) {
        BOOST_ERROR(strMethod << " failed: " << find_value(e, "message").write());
    }
}

/** A node restart as far as the block index goes: flush, unload, then init's LoadBlockIndex and LoadChainTip. The coins
 *  and side DBs stay (they are the "disk"); g_failed_blocks isn't saved, so it comes back empty. No test peer may be
 *  alive (their states point into the index). */
void RestartBlockIndexForTest()
{
    SyncWithValidationInterfaceQueue();   // no queued callback may hold an index entry freed below
    FlushStateToDisk();
    UnloadBlockIndex();
    LOCK(cs_main);
    BOOST_REQUIRE(LoadBlockIndex(Params()));
    BOOST_REQUIRE(LoadChainTip(Params()));
}

/** A test peer (inbound or outbound, handshake done) whose sent messages are counted and dropped, so the send buffer
 *  never pauses its message processing. */
struct S2bPeer {
    PeerLogicValidation& logic;
    CNode node;
    std::atomic<bool> interrupt{false};
    std::map<std::string, int> mapSent;   // messages we sent it, by command
    S2bPeer(PeerLogicValidation& logicIn, NodeId id, const std::string& strIP, bool fInbound)
        : logic(logicIn), node(id, ServiceFlags(NODE_NETWORK | NODE_WITNESS), 0, INVALID_SOCKET,
               CAddress(LookupNumeric(strIP.c_str(), Params().GetDefaultPort()), NODE_NONE), 0, 0, CAddress(), "", fInbound)
    {
        node.SetSendVersion(PROTOCOL_VERSION);
        logic.InitializeNode(&node);   // an outbound peer gets our version message here
        node.nVersion = PROTOCOL_VERSION;
        node.fSuccessfullyConnected = true;
        Drain();
    }
    ~S2bPeer()
    {
        bool fUpdateConnectionTime = false;
        logic.FinalizeNode(node.GetId(), fUpdateConnectionTime);
    }
    void Send(const std::string& strCommand, const CDataStream& payload)
    {
        CMessageHeader hdr(Params().MessageStart(), strCommand.c_str(), (unsigned int)payload.size());
        const unsigned char* pPayload = (const unsigned char*)payload.data();
        const uint256 hash = Hash(pPayload, pPayload + payload.size());
        memcpy(hdr.pchChecksum, hash.begin(), CMessageHeader::CHECKSUM_SIZE);
        CDataStream wire(SER_NETWORK, PROTOCOL_VERSION);
        wire << hdr;
        wire.write(payload.data(), payload.size());
        CNetMessage msg(Params().MessageStart(), SER_NETWORK, PROTOCOL_VERSION);
        const int nHdr = msg.readHeader(wire.data(), wire.size());
        BOOST_REQUIRE(nHdr > 0);
        BOOST_REQUIRE(msg.readData(wire.data() + nHdr, wire.size() - nHdr) > 0);
        BOOST_REQUIRE(msg.complete());
        msg.nTime = GetTimeMicros();
        {
            LOCK(node.cs_vProcessMsg);
            node.nProcessQueueSize += msg.vRecv.size() + CMessageHeader::HEADER_SIZE;
            node.vProcessMsg.push_back(std::move(msg));
        }
        logic.ProcessMessages(&node, interrupt);
        {
            LOCK(node.cs_vProcessMsg);
            BOOST_REQUIRE_MESSAGE(node.vProcessMsg.empty(), strCommand << " was not processed");
        }
        Drain();
    }
    /** Counts the messages queued to the peer and drops them (a test peer's socket is none). */
    void Drain()
    {
        LOCK(node.cs_vSend);
        for (const std::vector<unsigned char>& v : node.vSendMsg) {
            // each message is queued as its header, then its payload (if any)
            if (v.size() == CMessageHeader::HEADER_SIZE &&
                    memcmp(v.data(), Params().MessageStart(), CMessageHeader::MESSAGE_START_SIZE) == 0) {
                const char* const pszCommand = (const char*)v.data() + CMessageHeader::MESSAGE_START_SIZE;
                mapSent[std::string(pszCommand, strnlen(pszCommand, CMessageHeader::COMMAND_SIZE))]++;
            }
        }
        node.vSendMsg.clear();
        node.nSendSize = 0;
        node.fPauseSend = false;
    }
    void Headers(const std::vector<CBlockHeader>& vHeader)
    {
        std::vector<CBlock> v;
        for (const CBlockHeader& h : vHeader)
            v.push_back(CBlock(h));
        CDataStream payload(SER_NETWORK, PROTOCOL_VERSION);
        payload << v;
        Send(NetMsgType::HEADERS, payload);
    }
    void CompactBlock(const CBlock& block)
    {
        CDataStream payload(SER_NETWORK, PROTOCOL_VERSION);
        payload << CBlockHeaderAndShortTxIDs(block, true);
        Send(NetMsgType::CMPCTBLOCK, payload);
    }
    CNodeStateStats Stats() const
    {
        CNodeStateStats stats;
        BOOST_REQUIRE(GetNodeStateStats(node.GetId(), stats));
        return stats;
    }
    int Sent(const std::string& strCommand) const
    {
        const auto it = mapSent.find(strCommand);
        return it == mapSent.end() ? 0 : it->second;
    }
};

/** nCount single-header announcements, each on the one before, the first on `prev` (a header we don't have): every one
 *  is unconnecting and gets a getheaders. */
void AnnounceUnconnecting(S2bPeer& peer, CBlockHeader prev, int nCount, const std::string& strWhat)
{
    for (int i = 1; i <= nCount; i++) {
        CBlockHeader g = prev;
        g.hashPrevBlock = prev.GetHash();
        g.nTime = prev.nTime + 1;
        g.hashMainchainBlock = GetRandHash();
        BOOST_REQUIRE(!KnownForTest(g.hashPrevBlock));
        const int nGetHeaders = peer.Sent(NetMsgType::GETHEADERS);
        peer.Headers({g});
        BOOST_CHECK_MESSAGE(peer.Sent(NetMsgType::GETHEADERS) > nGetHeaders, strWhat << ": announcement " << i
                            << " got no getheaders");
        BOOST_REQUIRE_MESSAGE(!peer.node.fDisconnect, strWhat << ": the peer was disconnected at announcement " << i);
        prev = g;
    }
}

/** A plain transaction's block (ConnectIssuedTx runs the op table's apply check on every non-coinbase transaction). */
std::shared_ptr<const CBlock> PlainTxBlock(PegChain& chain)
{
    CMutableTransaction mtx;
    mtx.nVersion = 2;
    mtx.vin.push_back(CTxIn(chain.Coin(COIN)));
    mtx.vout.push_back(CTxOut(COIN - 20000, CScript() << OP_TRUE));
    return chain.Block({MakeTransactionRef(std::move(mtx))});
}

/** A block that creates a withdrawal bundle (its withdrawal is connected first). */
std::shared_ptr<const CBlock> BundleBlock(PegChain& chain)
{
    chain.Connect(chain.Block({chain.Withdrawal(COIN / 10)}), "the withdrawal");
    const auto pblock = chain.Block();
    SidechainWithdrawalBundle bundle;
    BOOST_REQUIRE_MESSAGE(BundleOf(*pblock, bundle), "the template carries no bundle");
    return pblock;
}

/** P, the tip and a valid block, is taken back off (invalidateblock, then the marks cleared) and checked again with
 *  the fault hook on pszReason: refused with it at 0, marked FAILED_VALID with BLOCK_FAILED_SELF, the tag logged. */
void FailBySelfCheck(PegChain& chain, const std::shared_ptr<const CBlock>& pP, const char* pszReason)
{
    BOOST_REQUIRE(TipForTest()->GetBlockHash() == pP->GetHash());
    InvalidateForTest(TipForTest());
    {
        LOCK(cs_main);
        ResetBlockFailureFlags(mapBlockIndex[pP->GetHash()]);
    }
    const CBlockIndex* const pindexParent = TipForTest();
    const uint64_t nLines = SelfCheckLinesForTest();
    {
        SelfCheckFaultScope fault(pszReason);
        BOOST_CHECK_EQUAL(chain.Process(pP), pszReason);
    }
    BOOST_CHECK(TipForTest() == pindexParent);
    const uint32_t nStatus = StatusForTest(pP->GetHash());
    BOOST_CHECK_MESSAGE((nStatus & BLOCK_FAILED_VALID) && (nStatus & BLOCK_FAILED_SELF) && !(nStatus & BLOCK_FAILED_ORPHAN_L1),
                        pszReason << ": the block's status is " << nStatus << " (want FAILED_VALID with FAILED_SELF)");
    BOOST_CHECK_MESSAGE(chain.checked.DoS(pP->GetHash()) == 0, pszReason << ": the relaying peer's score is "
                        << chain.checked.DoS(pP->GetHash()));
    BOOST_CHECK_MESSAGE(SelfCheckLinesForTest() > nLines, pszReason << ": no " << SELF_CHECK_TAG << " line was logged");
}

/** The L1 for the S2b cases: blocks nBase .. nBase+5 on the fake L1 and in our list; Next() mines one more. */
struct S2bL1 {
    FakeL1Client& l1;
    std::deque<uint256> deq;
    uint32_t nNext;
    S2bL1(FakeL1Client& l1In, uint32_t nBase) : l1(l1In), nNext(nBase + 6)
    {
        for (int h = 0; h <= 5; h++) {
            l1.vChain.push_back(ArithToUint256(arith_uint256(nBase + h)));
            deq.push_back(l1.vChain.back());
        }
        bmmCache.ReplaceMainBlockCache(deq);
    }
    ~S2bL1() { bmmCache.ResetMainBlockCache(); }
    uint256 Next()
    {
        const uint256 hash = ArithToUint256(arith_uint256(nNext++));
        deq.push_back(hash);
        l1.vChain.push_back(hash);
        bmmCache.ReplaceMainBlockCache(deq);
        return hash;
    }
    /** pblock (made on the L1 tip) anchored in the next L1 block, with that block's time and its bid known, so it
     *  connects from disk too, as reconsiderblock reads it (cr1_4's Next). */
    std::shared_ptr<const CBlock> Anchor(const std::shared_ptr<const CBlock>& pblock)
    {
        const uint256 hashE = Next();
        const auto p = OnL1(pblock, hashE);
        bmmCache.CacheMainBlockTime(hashE, p->nTime);
        bmmCache.CacheVerifiedBMM(p->GetHash());
        return p;
    }
    /** The L1 answers just now (a block from disk is checked against a fresh list). */
    void Refresh()
    {
        bool fReorg = false;
        std::vector<uint256> vOrphan;
        BOOST_REQUIRE(UpdateMainBlockHashCache(fReorg, vOrphan));
        BOOST_REQUIRE(!fReorg);
    }
};

/** A header on `parent` the L1 confirmed (its bid pair and its L1 block's time known), anchored in hashMain. */
CBlockHeader ConfirmedChild(const CBlockHeader& parent, const uint256& hashMain)
{
    const CBlockHeader h = CR1_11Child(parent, hashMain);
    bmmCache.CacheBmmPair(hashMain, BMMCommitment(h));
    bmmCache.CacheMainBlockTime(hashMain, h.nTime);
    return h;
}

/** The recovery test (3.2.4) for one self-check, on P = fnBlock(chain): refused and marked SELF; its child refused at
 *  0 by a header, a headers message and cmpctblock, a header on a stored child of it refused at 0 by the walk, an
 *  outbound peer re-announcing it kept; reconsiderblock with the check passing brings P back and its child connects. */
void SelfCheckRecovery(const char* pszReason, const std::function<std::shared_ptr<const CBlock>(PegChain&)>& fnBlock,
                       uint32_t nBase, NodeId nPeer, const CScript& scriptCoinbase, PeerLogicValidation& logic)
{
    PegChain chain(Layout::CUSF, scriptCoinbase);
    FakeL1Client l1;
    S2bL1 l1s(l1, nBase);
    LastBmmUnknownScope lastUnknown;

    const auto pP = l1s.Anchor(fnBlock(chain));
    chain.Connect(pP, std::string(pszReason) + ": P");
    const auto pC = l1s.Anchor(chain.Block());   // P's child, made while P is the tip; first sent after P fails
    const CBlockHeader h1 = ConfirmedChild(HeaderOf(pP->GetHash()), l1s.Next());   // stored on P before P fails
    {
        CValidationState state;
        BOOST_REQUIRE_MESSAGE(ProcessNewBlockHeaders({h1}, state, Params(), nullptr) && state.IsValid(),
                              pszReason << ": the header on P was not accepted: " << FormatStateMessage(state));
    }
    FailBySelfCheck(chain, pP, pszReason);

    // The child, by a header: refused on the parent's bits (8696) at 0, and not stored
    std::string strReason;
    int nDoS = CR1_11Score(pC->GetBlockHeader(), strReason);
    BOOST_CHECK_MESSAGE(nDoS == 0 && strReason == "bad-prevblk-selfcheck", pszReason << ": the child's header got '"
                        << strReason << "' at " << nDoS);
    BOOST_CHECK(!KnownForTest(pC->GetHash()));
    {
        // ... by a headers message and by cmpctblock: both inbound peers kept at 0
        S2bPeer peerH(logic, nPeer, "192.0.2.61", true), peerK(logic, nPeer + 1, "192.0.2.62", true);
        peerH.Headers({pC->GetBlockHeader()});
        peerK.CompactBlock(*pC);
        for (S2bPeer* p : {&peerH, &peerK}) {
            BOOST_CHECK_MESSAGE(p->Stats().nMisbehavior == 0 && !p->node.fDisconnect, pszReason << ": peer "
                                << p->node.GetId() << " scored " << p->Stats().nMisbehavior << " for the child");
        }
        BOOST_CHECK(!KnownForTest(pC->GetHash()));
        // An outbound peer re-announcing P itself: refused (known invalid) without the disconnect
        S2bPeer peerO(logic, nPeer + 2, "198.51.100.63", false);
        peerO.Headers({pP->GetBlockHeader()});
        BOOST_CHECK_MESSAGE(!peerO.node.fDisconnect, pszReason << ": an outbound peer re-announcing P was disconnected");
        BOOST_CHECK_EQUAL(peerO.Stats().nMisbehavior, 0);
    }

    // A header on h1 (stored on P before P failed, unmarked): the g_failed_blocks walk reaches P (8801): 0
    nDoS = CR1_11Score(ConfirmedChild(h1, l1s.Next()), strReason);
    BOOST_CHECK_MESSAGE(nDoS == 0 && strReason == "bad-prevblk-selfcheck", pszReason << ": the header on h1 got '"
                        << strReason << "' at " << nDoS);
    BOOST_CHECK(StatusForTest(h1.GetHash()) & BLOCK_FAILED_CHILD);

    // The check passes again: reconsiderblock clears both bits and P becomes the tip; the child, sent again, connects
    l1s.Refresh();
    BlockRPCForTest("reconsiderblock", pP->GetHash());
    BOOST_CHECK_MESSAGE(!(StatusForTest(pP->GetHash()) & (BLOCK_FAILED_MASK | BLOCK_FAILED_SELF)), pszReason
                        << ": P still carries a failure bit after reconsiderblock");
    BOOST_CHECK(!(StatusForTest(h1.GetHash()) & BLOCK_FAILED_MASK));
    BOOST_REQUIRE_MESSAGE(TipForTest()->GetBlockHash() == pP->GetHash(), pszReason << ": P did not come back as the tip");
    chain.Connect(pC, std::string(pszReason) + ": the child, sent again");
}
} // namespace

BOOST_AUTO_TEST_CASE(rulea_s2b_self_check_op_table_apply_recovers)
{
    SelfCheckRecovery("bad-op-table-apply", PlainTxBlock, 0x52b100, 7740, GetCoinbaseScript(), *peerLogic);
}

BOOST_AUTO_TEST_CASE(rulea_s2b_self_check_bundle_hash_null_recovers)
{
    SelfCheckRecovery("bad-bundle-hash-null", BundleBlock, 0x52b200, 7750, GetCoinbaseScript(), *peerLogic);
}

// 3.2.4 (testing's term): the bit is on disk. With P SELF-failed and its child refused at 0, restart: P still carries
// FAILED_VALID and BLOCK_FAILED_SELF, and the child's header still scores 0 by the 8696 path (the parent's own status;
// g_failed_blocks isn't saved). Then reconsiderblock brings P back, and the child connects on it.
BOOST_AUTO_TEST_CASE(rulea_s2b_self_mark_survives_a_restart)
{
    PegChain chain(Layout::CUSF, GetCoinbaseScript());
    FakeL1Client l1;
    S2bL1 l1s(l1, 0x52b300);
    LastBmmUnknownScope lastUnknown;
    const auto pP = l1s.Anchor(PlainTxBlock(chain));
    chain.Connect(pP, "P");
    const auto pC = l1s.Anchor(chain.Block());
    FailBySelfCheck(chain, pP, "bad-op-table-apply");
    std::string strReason;
    BOOST_CHECK_EQUAL(CR1_11Score(pC->GetBlockHeader(), strReason), 0);
    BOOST_CHECK_EQUAL(strReason, "bad-prevblk-selfcheck");
    const uint256 hashParent = TipForTest()->GetBlockHash();

    RestartBlockIndexForTest();
    BOOST_CHECK(TipForTest()->GetBlockHash() == hashParent);
    const uint32_t nStatus = StatusForTest(pP->GetHash());
    BOOST_CHECK_MESSAGE((nStatus & BLOCK_FAILED_VALID) && (nStatus & BLOCK_FAILED_SELF), "after the restart P's status is "
                        << nStatus << " (want FAILED_VALID with FAILED_SELF)");
    BOOST_CHECK_EQUAL(CR1_11Score(pC->GetBlockHeader(), strReason), 0);
    BOOST_CHECK_EQUAL(strReason, "bad-prevblk-selfcheck");
    BOOST_CHECK(!KnownForTest(pC->GetHash()));

    l1s.Refresh();
    BlockRPCForTest("reconsiderblock", pP->GetHash());
    BOOST_REQUIRE(TipForTest()->GetBlockHash() == pP->GetHash());
    chain.Connect(pC, "the child, after the restart and the recovery");
}

// 3.2.4: a real refusal clears the bit. invalidateblock on a SELF-marked block makes a header on it score 100.
BOOST_AUTO_TEST_CASE(rulea_s2b_invalidateblock_clears_the_self_bit)
{
    PegChain chain(Layout::CUSF, GetCoinbaseScript());
    FakeL1Client l1;
    S2bL1 l1s(l1, 0x52b400);
    const auto pP = PlainTxBlock(chain);
    chain.Connect(pP, "P");
    FailBySelfCheck(chain, pP, "bad-op-table-apply");
    BlockRPCForTest("invalidateblock", pP->GetHash());
    const uint32_t nStatus = StatusForTest(pP->GetHash());
    BOOST_CHECK((nStatus & BLOCK_FAILED_VALID) && !(nStatus & BLOCK_FAILED_SELF));
    std::string strReason;
    BOOST_CHECK_EQUAL(CR1_11Score(CR1_11Child(HeaderOf(pP->GetHash()), l1s.deq.back()), strReason), 100);
    BOOST_CHECK_EQUAL(strReason, "bad-prevblk");
}

// FR1-D3-N2: P's child C is refused before it is stored, so a sendheaders peer's every later announcement doesn't
// connect. None counts while our best header (P) is SELF-failed: 12 announcements past C, each answered by getheaders,
// leave the peer connected at 0 with nUnconnectingHeaders 0. The getheaders reply starts at C: refused at 0 again.
BOOST_AUTO_TEST_CASE(rulea_s2b_announcements_past_a_self_failed_block_count_nothing)
{
    PegChain chain(Layout::CUSF, GetCoinbaseScript());
    FakeL1Client l1;
    S2bL1 l1s(l1, 0x52b500);
    LastBmmUnknownScope lastUnknown;
    const auto pP = PlainTxBlock(chain);
    chain.Connect(pP, "P");
    const auto pC = chain.Block();
    FailBySelfCheck(chain, pP, "bad-op-table-apply");
    {
        LOCK(cs_main);
        BOOST_REQUIRE(pindexBestHeader && pindexBestHeader->GetBlockHash() == pP->GetHash());
    }
    S2bPeer peer(*peerLogic, 7760, "192.0.2.70", true);
    AnnounceUnconnecting(peer, pC->GetBlockHeader(), 12, "past a self-failed block");
    BOOST_CHECK_EQUAL(peer.Stats().nUnconnectingHeaders, 0);
    BOOST_CHECK_EQUAL(peer.Stats().nMisbehavior, 0);
    peer.Headers({pC->GetBlockHeader()});
    BOOST_CHECK_EQUAL(peer.Stats().nMisbehavior, 0);
    BOOST_CHECK(!peer.node.fDisconnect);
    BOOST_CHECK(!KnownForTest(pC->GetHash()));
}

// FR1-D3-N2, the ORPHAN_L1 half: the same past a block failed only for its orphaned L1 anchor (its child's header:
// "bad-prevblk-l1-orphaned" at 0).
BOOST_AUTO_TEST_CASE(rulea_s2b_announcements_past_an_orphan_failed_block_count_nothing)
{
    PegChain chain(Layout::CUSF, GetCoinbaseScript());
    FakeL1Client l1;
    S2bL1 l1s(l1, 0x52b600);
    LastBmmUnknownScope lastUnknown;
    chain.Connect(chain.Block(), "A");
    const uint256 hashOrphan = ArithToUint256(arith_uint256(0x52b6f0));
    const auto pX = OnL1(chain.Block(), hashOrphan);
    chain.Connect(pX, "X");
    const auto pX1 = chain.Block();
    HandleMainchainReorg({hashOrphan});
    BOOST_REQUIRE(StatusForTest(pX->GetHash()) & BLOCK_FAILED_ORPHAN_L1);
    std::string strReason;
    BOOST_CHECK_EQUAL(CR1_11Score(pX1->GetBlockHeader(), strReason), 0);
    BOOST_CHECK_EQUAL(strReason, "bad-prevblk-l1-orphaned");
    BOOST_REQUIRE(!KnownForTest(pX1->GetHash()));
    S2bPeer peer(*peerLogic, 7761, "192.0.2.71", true);
    AnnounceUnconnecting(peer, pX1->GetBlockHeader(), 12, "past an orphan-failed block");
    BOOST_CHECK_EQUAL(peer.Stats().nUnconnectingHeaders, 0);
    BOOST_CHECK_EQUAL(peer.Stats().nMisbehavior, 0);
}

// FR1-D3-N2's control (Core's rule, kept): with no such failure, 10 unconnecting announcements give Misbehaving(20).
BOOST_AUTO_TEST_CASE(rulea_s2b_control_unconnecting_announcements_still_count)
{
    PegChain chain(Layout::CUSF, GetCoinbaseScript());
    FakeL1Client l1;
    S2bL1 l1s(l1, 0x52b700);
    LastBmmUnknownScope lastUnknown;
    chain.Connect(chain.Block(), "A");
    CBlockHeader unknown = HeaderOf(TipForTest()->GetBlockHash());
    unknown.hashMerkleRoot = GetRandHash();   // a header we never saw
    S2bPeer peer(*peerLogic, 7762, "192.0.2.72", true);
    AnnounceUnconnecting(peer, unknown, 9, "control");
    BOOST_CHECK_EQUAL(peer.Stats().nUnconnectingHeaders, 9);
    BOOST_CHECK_EQUAL(peer.Stats().nMisbehavior, 0);
    AnnounceUnconnecting(peer, unknown, 1, "control, the 10th");
    BOOST_CHECK_EQUAL(peer.Stats().nUnconnectingHeaders, 10);
    BOOST_CHECK_EQUAL(peer.Stats().nMisbehavior, 20);
}

// S2B-1 (security's S2b review): our first getheaders to a new outbound peer starts at our best header's parent, so with P
// SELF-failed an honest reply begins [P, C, ...]. P is refused "duplicate" at 0 (C is never reached) and the peer stays,
// its redial not backed off. Control: once invalidateblock makes P a real refusal, the same reply disconnects the peer
// (Core's rule for a peer on an incompatible chain).
BOOST_AUTO_TEST_CASE(rulea_s2b_outbound_reply_starting_at_a_self_failed_block_keeps_the_peer)
{
    PegChain chain(Layout::CUSF, GetCoinbaseScript());
    FakeL1Client l1;
    S2bL1 l1s(l1, 0x52b900);
    LastBmmUnknownScope lastUnknown;
    const auto pP = PlainTxBlock(chain);
    chain.Connect(pP, "P");
    const auto pC = chain.Block();
    FailBySelfCheck(chain, pP, "bad-op-table-apply");
    {
        S2bPeer peer(*peerLogic, 7770, "198.51.100.70", false);
        peer.Headers({pP->GetBlockHeader(), pC->GetBlockHeader()});
        BOOST_CHECK_MESSAGE(!peer.node.fDisconnect, "an outbound peer's [P, C] on a self-failed P disconnected it");
        BOOST_CHECK_EQUAL(peer.Stats().nMisbehavior, 0);
        BOOST_CHECK(!KnownForTest(pC->GetHash()));
    }
    BlockRPCForTest("invalidateblock", pP->GetHash());
    {
        S2bPeer peer(*peerLogic, 7771, "198.51.100.71", false);
        peer.Headers({pP->GetBlockHeader(), pC->GetBlockHeader()});
        BOOST_CHECK_MESSAGE(peer.node.fDisconnect, "control: an outbound peer's [P, C] on an invalidated P was kept");
    }
}

// S2B-1, the ORPHAN_L1 half (it predates S2b): the same reply on a block failed only for its orphaned L1 anchor.
BOOST_AUTO_TEST_CASE(rulea_s2b_outbound_reply_starting_at_an_orphan_failed_block_keeps_the_peer)
{
    PegChain chain(Layout::CUSF, GetCoinbaseScript());
    FakeL1Client l1;
    S2bL1 l1s(l1, 0x52ba00);
    LastBmmUnknownScope lastUnknown;
    chain.Connect(chain.Block(), "A");
    const uint256 hashOrphan = ArithToUint256(arith_uint256(0x52baf0));
    const auto pX = OnL1(chain.Block(), hashOrphan);
    chain.Connect(pX, "X");
    const auto pX1 = chain.Block();
    HandleMainchainReorg({hashOrphan});
    BOOST_REQUIRE(StatusForTest(pX->GetHash()) & BLOCK_FAILED_ORPHAN_L1);
    S2bPeer peer(*peerLogic, 7772, "198.51.100.72", false);
    peer.Headers({pX->GetBlockHeader(), pX1->GetBlockHeader()});
    BOOST_CHECK_MESSAGE(!peer.node.fDisconnect, "an outbound peer's [X, X1] on an orphan-failed X disconnected it");
    BOOST_CHECK_EQUAL(peer.Stats().nMisbehavior, 0);
}

// S2B-2 (security's S2b review): after a restart our best header is P's parent (LoadBlockIndex never picks a failed
// header), so the best-header exemption lapses. The peer's own flag carries it instead: the reply to our getheaders,
// [P, C], stops on P (SELF) and sets it, and the announcements past C then count nothing. A headers message that
// connects clears it: after one, ten announcements past C count again (Misbehaving 20, as the control's).
BOOST_AUTO_TEST_CASE(rulea_s2b_announcements_past_a_self_failed_block_count_nothing_after_a_restart)
{
    PegChain chain(Layout::CUSF, GetCoinbaseScript());
    FakeL1Client l1;
    S2bL1 l1s(l1, 0x52bb00);
    LastBmmUnknownScope lastUnknown;
    const auto pP = PlainTxBlock(chain);
    chain.Connect(pP, "P");
    const auto pC = chain.Block();
    FailBySelfCheck(chain, pP, "bad-op-table-apply");
    RestartBlockIndexForTest();
    {
        LOCK(cs_main);
        BOOST_REQUIRE_MESSAGE(pindexBestHeader && pindexBestHeader->GetBlockHash() == pP->hashPrevBlock,
                              "after the restart the best header is not P's parent");
    }
    S2bPeer peer(*peerLogic, 7773, "192.0.2.73", true);
    // The first announcement counts (nothing tells us yet) and gets our getheaders; the reply starts at P.
    AnnounceUnconnecting(peer, pC->GetBlockHeader(), 1, "after the restart, the first");
    BOOST_CHECK_EQUAL(peer.Stats().nUnconnectingHeaders, 1);
    peer.Headers({pP->GetBlockHeader(), pC->GetBlockHeader()});
    BOOST_CHECK(!peer.node.fDisconnect);
    AnnounceUnconnecting(peer, pC->GetBlockHeader(), 12, "after the restart");
    BOOST_CHECK_EQUAL(peer.Stats().nUnconnectingHeaders, 1);
    BOOST_CHECK_EQUAL(peer.Stats().nMisbehavior, 0);
    // A headers message that connects (a block on our tip) clears the flag and the count.
    const auto pD = l1s.Anchor(chain.Block());
    peer.Headers({pD->GetBlockHeader()});
    BOOST_REQUIRE(KnownForTest(pD->GetHash()));
    BOOST_CHECK_EQUAL(peer.Stats().nUnconnectingHeaders, 0);
    AnnounceUnconnecting(peer, pC->GetBlockHeader(), 10, "after a connecting message");
    BOOST_CHECK_EQUAL(peer.Stats().nUnconnectingHeaders, 10);
    BOOST_CHECK_EQUAL(peer.Stats().nMisbehavior, 20);
}

// CORE10 (3.2.4): a header on a parent we don't have scores 10, as Core's.
BOOST_AUTO_TEST_CASE(rulea_s2b_core10_prev_block_not_found_scores_10)
{
    PegChain chain(Layout::CUSF, GetCoinbaseScript());
    FakeL1Client l1;
    S2bL1 l1s(l1, 0x52b800);
    CBlockHeader unknown = HeaderOf(TipForTest()->GetBlockHash());
    unknown.hashMerkleRoot = GetRandHash();
    std::string strReason;
    BOOST_CHECK_EQUAL(CR1_11Score(CR1_11Child(unknown, l1s.deq.back()), strReason), 10);
    BOOST_CHECK_EQUAL(strReason, "prev-blk-not-found");
}

// UpdateDeposits across a call that finds the FreeBank tip moved while it asked the L1: that call gives no deposits and
// leaves the window as it found it, so the next call reads the window again, not every deposit row. Counted by
// UpdateDepositsHistoryRowsRead: every row once on the first call (no window yet), then none.
BOOST_AUTO_TEST_CASE(update_deposits_window_kept_when_the_tip_moved)
{
    PegChain chain(Layout::CUSF, GetCoinbaseScript());
    FakeL1Client fake;   // the builder's L1 calls; the enforcer client below is called directly
    std::vector<uint256> vMain;
    for (int i = 0; i < 20; i++)
        vMain.push_back(uint256S(strprintf("%064x", 0xb100 + i)));
    MainCacheScope cache(std::deque<uint256>(vMain.begin(), vMain.end()));

    // A fake grpcurl: the L1 tip is the list's last block, and the L1 has no peg events
    const fs::path dir = fs::temp_directory_path() / fs::unique_path("fb_fake_grpcurl_%%%%%%%%");
    BOOST_REQUIRE(fs::create_directories(dir));
    const fs::path script = dir / "grpcurl";
    {
        fs::ofstream f(script);
        f << "#!/bin/sh\n"
             "for last; do :; done\n"
             "case \"$last\" in\n"
             "  */GetChainTip) echo '{\"blockHeaderInfo\": {\"blockHash\": {\"hex\": \"" << vMain.back().GetHex()
          << "\"}, \"height\": 19}}' ;;\n"
             "  */GetTwoWayPegData) [ -f \"" << (dir / "fail").string() << "\" ] && exit 1; echo '{\"blocks\": []}' ;;\n"
             "  *) exit 1 ;;\n"
             "esac\n";
    }
    BOOST_REQUIRE_EQUAL(chmod(script.string().c_str(), 0700), 0);
    gArgs.ForceSetArg("-grpcurlbin", script.string());
    gArgs.ForceSetArg("-enforcertransport", "grpcurl");

    // The chain stands at a block, so the side DB has a marker as a node's does once it has a block: the highest
    // recorded deposit's marks are kept by FreeBank block
    chain.Connect(chain.Block(), "a first block");

    // 40 recorded deposits; the 4 in the highest L1 block (vMain[14]) kept apart
    const TestKey alice;
    std::vector<uint256> vTop;
    for (uint32_t i = 0; i < 40; i++) {
        uint32_t nBurn = 0;
        const CMutableTransaction dtx = MakeDepositTx(Layout::CUSF, {COutPoint(ArithToUint256(arith_uint256(0xf00 + i)),
                                                      0)}, (1 + i) * COIN, alice.strAddress, nBurn);
        const SidechainDeposit d = MakeDepositRecord(dtx, nBurn, alice.strAddress, (1 + i) * COIN, vMain[5 + i % 10]);
        BOOST_REQUIRE(SideDBTestAccess::Write(*psidechaintree, std::make_pair(DB_SIDECHAIN_DEPOSIT_OP, d.GetID()), d));
        if (i % 10 == 9)
            vTop.push_back(d.GetID());
    }

    L1Client& client = GetEnforcerL1Client();
    // The rows one call reads, with fnDuring run as it asks the L1 for the peg events
    const auto rows = [&](const std::string& strCall, const std::function<void()>& fnDuring) {
        const uint64_t nBefore = UpdateDepositsHistoryRowsRead();
        g_fnEnforcerCallSpyForTest = [&](const std::string& strMethod, int) {
            if (strMethod == "GetTwoWayPegData" && fnDuring)
                fnDuring();
        };
        const std::vector<SidechainDeposit> vNew = client.UpdateDeposits(uint256(), 0);
        g_fnEnforcerCallSpyForTest = nullptr;
        BOOST_CHECK_MESSAGE(vNew.empty(), strCall << ": " << vNew.size() << " new deposits");
        return UpdateDepositsHistoryRowsRead() - nBefore;
    };
    BOOST_CHECK_EQUAL(rows("the first call", nullptr), 40U);
    BOOST_CHECK_EQUAL(rows("a call in the window", nullptr), 0U);
    BOOST_CHECK_EQUAL(rows("a call that finds the tip moved", [&] { chain.Connect(chain.Block(), "the tip moves"); }), 0U);
    BOOST_CHECK_EQUAL(rows("the call after it", nullptr), 0U);
    BOOST_CHECK_EQUAL(rows("the next", nullptr), 0U);

    // A call the L1 doesn't answer drops the window: the next reads the whole history, from the highest recorded
    // deposit's mark (the first call's, kept by the block since), no rows. With the highest L1 block's rows gone, the
    // rows once, then none.
    const auto fnFailOnce = [&](const std::string& strCall) {
        fs::ofstream(dir / "fail") << "1";
        BOOST_CHECK_EQUAL(rows(strCall + ", unanswered", nullptr), 0U);
        fs::remove(dir / "fail");
    };
    fnFailOnce("a call");
    BOOST_CHECK_EQUAL(rows("the whole history, the mark holding", nullptr), 0U);
    for (const uint256& id : vTop)
        BOOST_REQUIRE(SideDBTestAccess::Erase(*psidechaintree, std::make_pair(DB_SIDECHAIN_DEPOSIT_OP, id)));
    fnFailOnce("a call after the rows went");
    BOOST_CHECK_EQUAL(rows("the whole history, the highest rows gone", nullptr), 36U);
    fnFailOnce("a call after that");
    BOOST_CHECK_EQUAL(rows("the whole history, the mark made again", nullptr), 0U);

    gArgs.ForceSetArg("-grpcurlbin", "grpcurl");
    gArgs.ForceSetArg("-enforcertransport", DEFAULT_ENFORCER_TRANSPORT);
    fs::remove_all(dir);
}

/** An L1 deposit FreeBank doesn't credit (its destination isn't an address) of nAmount in L1 block hashL1, refundable
 *  to its one other output scriptChange, listed by the L1 as treasury change nSeq. Records don't chain, so each spends
 *  its own outpoint n. */
SidechainDeposit UncreditedDeposit(PegChain& chain, uint32_t n, CAmount nAmount, const CScript& scriptChange,
                                   const uint256& hashL1, uint64_t nSeq)
{
    uint32_t nBurn = 0;
    CMutableTransaction dtx = MakeDepositTx(Layout::CUSF, {COutPoint(ArithToUint256(arith_uint256(0x7e0000 + n)), 0)},
                                            nAmount, "not an address", nBurn);
    dtx.vout.push_back(CTxOut(1000, scriptChange));
    const SidechainDeposit d = MakeDepositRecord(dtx, nBurn, "not an address", nAmount, hashL1);
    L1ListsDeposit(chain.oracle, d, nAmount, nSeq);
    return d;
}

CScript RefundTestScript(unsigned char c)
{
    return GetScriptForDestination(CKeyID(uint160(std::vector<unsigned char>(20, c))));
}

/** The smallest amount a deposit refund row is made for on an empty queue. */
CAmount SmallestRefundable(const CScript& scriptChange)
{
    for (CAmount n = DEPOSIT_REFUND_MAINCHAIN_FEE + 1; n < DEPOSIT_REFUND_MAINCHAIN_FEE + 100000; n++) {
        CMutableTransaction dtx;
        dtx.vout.push_back(CTxOut(n, TreasuryScript(Layout::CUSF)));
        dtx.vout.push_back(CTxOut(0, AddressScript("not an address")));
        dtx.vout.push_back(CTxOut(1000, scriptChange));
        SidechainWithdrawal refund;
        if (MakeDepositRefund(MakeDepositRecord(dtx, 0, "not an address", n, uint256()), 1, 0, 0, refund))
            return n;
    }
    BOOST_FAIL("no refundable amount");
    return 0;
}

/** The refund rows waiting, in the order a bundle takes them. */
std::vector<SidechainWithdrawal> WaitingRefunds()
{
    std::vector<SidechainWithdrawal> v;
    for (const SidechainWithdrawal& w : psidechaintree->GetUnspentWithdrawals())
        if (IsDepositRefund(w))
            v.push_back(w);
    std::sort(v.begin(), v.end(), [](const SidechainWithdrawal& a, const SidechainWithdrawal& b) {
        return a.strRefundDestination < b.strRefundDestination;
    });
    return v;
}

// 200 deposits of the smallest refundable amount, then in the same block a deposit of a coin refundable to its own
// output: the coin's refund is in the next bundle. Rows made of the smallest deposits must not keep a refund waiting
// bundle after bundle.
BOOST_AUTO_TEST_CASE(refund_of_a_coin_in_the_next_bundle_after_200_smallest_refundable_deposits)
{
    PegChain chain(Layout::CUSF, GetCoinbaseScript());
    const uint256 hashL1a = ArithToUint256(arith_uint256(0x7ea1)), hashE1 = ArithToUint256(arith_uint256(0x7ee1));
    MainCacheScope cache({ArithToUint256(arith_uint256(0x7ea0)), hashL1a, hashE1});
    const CScript scriptSmall = RefundTestScript(0x5e), scriptCoin = RefundTestScript(0xc0);
    const CAmount nSmall = SmallestRefundable(scriptSmall);

    std::vector<SidechainDeposit> vDeposit;
    for (uint32_t i = 0; i < 200; i++)
        vDeposit.push_back(UncreditedDeposit(chain, i, nSmall, scriptSmall, hashL1a, i));
    vDeposit.push_back(UncreditedDeposit(chain, 1000, COIN, scriptCoin, hashL1a, 200));
    chain.Connect(OnL1(chain.Block({}, [&](CMutableTransaction& cb) {
        for (const SidechainDeposit& d : vDeposit)
            AddDepositToCoinbase(cb, d);
    }), hashE1), "200 smallest refundable deposits and a coin");
    const std::vector<SidechainWithdrawal> vRows = WaitingRefunds();
    BOOST_REQUIRE(!vRows.empty() && WithdrawalPayoutScript(vRows.back()) == scriptCoin);   // the coin's row, last
    const size_t nSmallRows = vRows.size() - 1;

    const auto pblock = chain.Block();
    SidechainWithdrawalBundle bundle;
    BOOST_REQUIRE_MESSAGE(BundleOf(*pblock, bundle), "the template carries no bundle");
    chain.Connect(pblock, "the next bundle");
    size_t nSmallPaid = 0;
    bool fCoin = false;
    for (const CTxOut& out : bundle.tx.vout) {
        if (out.scriptPubKey == scriptCoin)
            fCoin = true;
        else if (out.scriptPubKey == scriptSmall)
            nSmallPaid++;
    }
    BOOST_TEST_MESSAGE("smallest refundable " << nSmall << " sats: " << nSmallRows << " rows of 200 deposits, "
                       << nSmallPaid << " in the bundle; the coin's refund " << (fCoin ? "in" : "left out"));
    BOOST_CHECK_MESSAGE(fCoin, "the coin's refund waits behind " << nSmallRows << " rows of the smallest deposits");
}

// 80 deposits of 0.01 coin in one block, each refundable to its own output: the row made with Q rows waiting before
// it pays DEPOSIT_REFUND_MAINCHAIN_FEE << min(Q / 5, 8) (D-2026-12-30-1), a deposit that can't pay its fee and leave a
// payable amount gets no row (here the 36th on), and the next bundle pays every row, first in, first out.
BOOST_AUTO_TEST_CASE(refund_burst_rows_fee_bounded_and_paid_in_order)
{
    PegChain chain(Layout::CUSF, GetCoinbaseScript());
    const uint256 hashL1a = ArithToUint256(arith_uint256(0x7eb1)), hashE1 = ArithToUint256(arith_uint256(0x7ef1));
    MainCacheScope cache({ArithToUint256(arith_uint256(0x7eb0)), hashL1a, hashE1});
    const CAmount nCap = DEPOSIT_REFUND_MAINCHAIN_FEE << 8;
    const CAmount nDust = 546;

    std::vector<SidechainDeposit> vBurst;
    for (uint32_t i = 0; i < 80; i++)
        vBurst.push_back(UncreditedDeposit(chain, 2000 + i, COIN / 100, RefundTestScript((unsigned char)(0x10 + i)),
                                           hashL1a, i));
    chain.Connect(OnL1(chain.Block({}, [&](CMutableTransaction& cb) {
        for (const SidechainDeposit& d : vBurst)
            AddDepositToCoinbase(cb, d);
    }), hashE1), "80 deposits of 0.01 coin");

    const std::vector<SidechainWithdrawal> vRows = WaitingRefunds();
    auto fnFee = [](size_t nQ) { return DEPOSIT_REFUND_MAINCHAIN_FEE << std::min<size_t>(nQ / 5, 8); };
    size_t nWantRows = 0;
    while (nWantRows < vBurst.size() && COIN / 100 - fnFee(nWantRows) >= nDust)
        nWantRows++;
    BOOST_CHECK_EQUAL(vRows.size(), nWantRows);
    std::set<CScript> setRowScripts;
    for (size_t i = 0; i < vRows.size(); i++) {
        const SidechainWithdrawal& w = vRows[i];
        BOOST_CHECK_MESSAGE(w.mainchainFee > 0 && w.mainchainFee <= nCap, "a row's fee " << w.mainchainFee);
        BOOST_CHECK_MESSAGE(w.mainchainFee == fnFee(i), "row " << i << "'s fee " << w.mainchainFee << ", not "
                            << fnFee(i));
        setRowScripts.insert(WithdrawalPayoutScript(w));
    }
    size_t nForfeit = 0;
    for (const SidechainDeposit& d : vBurst) {
        if (!setRowScripts.count(d.dtx.vout.back().scriptPubKey)) {
            nForfeit++;
            BOOST_CHECK(d.amtUserPayout < nCap + nDust);
        }
    }
    BOOST_REQUIRE_EQUAL(vRows.size() + nForfeit, vBurst.size());

    // The fees follow the refunds waiting at the parent and the block's earlier rows, so the block disconnected and
    // connected again, and replayed after a stop with the side DBs at it and the coins at its parent (the replay
    // writes nothing and asks no count), gives the same rows and the same side DBs, byte for byte.
    const CBlockIndex* pindexBurst = TipForTest();
    const auto fnHashes = [] {
        std::vector<uint256> v;
        for (const SideDBHash& h : HashSideDBs(0))
            v.push_back(h.hash);
        return v;
    };
    const std::vector<uint256> vHashBurst = fnHashes();
    CBlock blockBurst;
    BOOST_REQUIRE(ReadBlockFromDisk(blockBurst, pindexBurst, Params().GetConsensus()));
    const auto fnReconnect = [&](const std::string& strWhat) {
        {
            LOCK(cs_main);
            ResetBlockFailureFlags(const_cast<CBlockIndex*>(pindexBurst));
        }
        chain.Process(std::make_shared<const CBlock>(blockBurst));
        BOOST_REQUIRE_MESSAGE(TipForTest() == pindexBurst, strWhat << ": the burst block did not connect again");
        const std::vector<SidechainWithdrawal> vAgain = WaitingRefunds();
        BOOST_REQUIRE_EQUAL(vAgain.size(), vRows.size());
        for (size_t i = 0; i < vRows.size(); i++)
            BOOST_CHECK_MESSAGE(vAgain[i].GetID() == vRows[i].GetID() && vAgain[i].mainchainFee == vRows[i].mainchainFee,
                                strWhat << ": row " << i << " differs");
        BOOST_CHECK_MESSAGE(fnHashes() == vHashBurst, strWhat << ": the side DBs differ");
    };
    InvalidateForTest(pindexBurst);
    BOOST_CHECK(WaitingRefunds().empty());
    fnReconnect("disconnected and connected again");
    BOOST_REQUIRE(WriteSharedSideDBMarker(*psidedbroot, ArithToUint256(arith_uint256(0xdead))));
    InvalidateForTest(pindexBurst);   // the coins alone move back: the side DBs keep the block
    BOOST_REQUIRE(WriteSharedSideDBMarker(*psidedbroot, pindexBurst->GetBlockHash()));
    BOOST_REQUIRE_EQUAL(WaitingRefunds().size(), vRows.size());
    fnReconnect("replayed");

    const auto pblock = chain.Block();
    SidechainWithdrawalBundle bundle;
    BOOST_REQUIRE_MESSAGE(BundleOf(*pblock, bundle), "the template carries no bundle");
    BOOST_REQUIRE(!bundle.vWithdrawalID.empty() && bundle.vWithdrawalID.size() <= vRows.size());
    BOOST_CHECK_EQUAL(bundle.vWithdrawalID.size(), vRows.size());
    for (size_t i = 0; i < bundle.vWithdrawalID.size(); i++)
        BOOST_CHECK_MESSAGE(bundle.vWithdrawalID[i] == vRows[i].GetID(), "bundle place " << i << " isn't row " << i);
    BOOST_TEST_MESSAGE("burst: " << vRows.size() << " rows, " << nForfeit << " forfeit, " << bundle.vWithdrawalID.size()
                       << " in the bundle");
    chain.Connect(pblock, "the bundle");
}

BOOST_AUTO_TEST_SUITE_END()
