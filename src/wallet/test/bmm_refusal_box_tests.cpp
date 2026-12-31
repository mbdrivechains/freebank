// Copyright (c) 2026 The FreeBank developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// rpc max pass 2, #14 and #13 (security 12-23: both Medium; family BEHIND-REFUSAL). get_block_template refuses while
// this node looks behind (BMMRefuseWhileBehind, rpc/misc.cpp). Layer-B BMM M2's fix (007b8886) time-boxed the PEER
// refusal so that no peer can stop bidding for good. Two gaps are left:
//  #14: the header box is cleared by any peer evidence and the PEER box by any verdict other than PEER. A better
//       header that never connects, plus a peer claim that comes and goes (a peer reconnecting with a high starting
//       height), cycles PEER -> HEADER -> PEER and refuses forever.
//  #13: in initial block download, one peer's starting-height claim above our tip refuses with no time box at all,
//       whatever the connection's age.
// The rule asserted (layer-B M2's intent and its fix, which security and freebankd treat as the spec): once our tip
// has stood still for BMM_PEER_STALL_SECONDS, get_block_template stops refusing on peer evidence or a lone better
// header, however that evidence alternates. The test allows BMM_REFUSAL_SECONDS of slack on top, so it doesn't pin the
// fix's exact shape. Each case also checks that it does refuse at first (the control), and "stops refusing" is shown
// positively: the call gets past the refusal to the next step, the eCash cache refresh, which the fake L1 client here
// fails ("failed to update the eCash block cache"). IBD with no peers at all stays refused (by design, freebankd 12-23):
// #13 ends with that as a second control.
//
// The calls go through get_block_template itself (tableRPC): BMMRefuseWhileBehind is file-static. Peer evidence comes
// from test CNodes in g_connman (CConnmanTest), the better header from hand-built block indices, and time from
// SetMockTime. A CNode's connect time is read from the system clock while GetPeerTipEvidence compares it with the
// mockable clock (RP1-13); each case sets the mock clock relative to the system clock so a peer's connection is new
// (#14: mock clock behind the system clock) or old (#13: ahead of it). Each peer claim in #14 lasts under
// BMM_PEER_START_SECONDS, so it counts as new under either clock.
//
// #14 leaves IBD, which latches for the whole process, and both cases need fresh time boxes (file-static in misc.cpp)
// and the enforcer transport (GetL1Transport latches on its first call). So the two cases are disabled by default and
// run each in a process of its own:
//   test_bitcoin --run_test=bmm_refusal_box_tests/rp2_13_ibd_peer_claim_is_time_boxed
//   test_bitcoin --run_test=bmm_refusal_box_tests/rp2_14_header_and_peer_boxes_never_reset_each_other_forever
// (Naming the suite, --run_test=bmm_refusal_box_tests, runs the disabled cases too, in one process: #13 is declared
// first because it stays in IBD, and each case uses its own tip, so that order works as well.)
// The enabled case behind_refusal_cases_each_in_a_process_of_its_own runs both that way, so the default suite fails
// while either does.
// FAIL on master 3f5cf387, each on its rule only; the controls hold (testing 12-23). All pass, alone and in one
// process, on a local, uncommitted sketch of the fix's shape (one box per tip; after BMM_PEER_STALL_SECONDS, PEER,
// HEADER and IBD with peers refuse nothing).

#include <chain.h>
#include <chainparams.h>
#include <l1client.h>
#include <net.h>
#include <net_processing.h>
#include <netaddress.h>
#include <rpc/protocol.h>
#include <rpc/server.h>
#include <test/test_bitcoin.h>
#include <tinyformat.h>
#include <utiltime.h>
#include <validation.h>
#include <wallet/test/wallet_test_fixture.h>
#include <wallet/wallet.h>

#include <algorithm>
#include <cstdlib>
#include <memory>
#include <string>
#include <vector>

#include <boost/test/unit_test.hpp>
#include <univalue.h>

namespace {

// rpc/misc.cpp's values (file-static there)
const int64_t BMM_PEER_STALL_SECONDS = 300;
const int64_t BMM_REFUSAL_SECONDS = 60;
// From then on nothing may refuse
const int64_t PASS_FROM = BMM_PEER_STALL_SECONDS + BMM_REFUSAL_SECONDS;
const int64_t RUN_SECONDS = 900;
const int64_t STEP_SECONDS = 10;

// Every L1 call says no: get_block_template stops at its eCash cache refresh, the step after the refusal.
struct NoL1Client : public L1Client {
    NoL1Client() { SetL1ClientForTest(this); }
    ~NoL1Client() { SetL1ClientForTest(nullptr); }
    bool GetBlockCount(int&) override { return false; }
    bool GetBlockHash(int, uint256&) override { return false; }
    bool GetAncestorHashes(const uint256&, int, uint32_t, std::vector<uint256>&) override { return false; }
    bool BroadcastWithdrawalBundle(const std::string&) override { return false; }
    std::vector<SidechainDeposit> UpdateDeposits(const uint256&, const uint32_t) override { return {}; }
    bool VerifyDeposit(const uint256&, const uint256&, const int) override { return false; }
    bool VerifyBMM(const uint256&, const uint256&, uint256&, uint32_t&) override { return false; }
    uint256 SendBMMRequest(const uint256&, const uint256&, int, CAmount, bool& fNotSent) override { fNotSent = true; return uint256(); }
    bool IsBehindItsNode(std::string&) override { return false; }
    bool GetCTIP(std::pair<uint256, uint32_t>&) override { return false; }
    bool GetAverageFees(int, int, CAmount&) override { return false; }
    bool GetWorkScore(const uint256&, int&) override { return false; }
    bool ListWithdrawalBundleStatus(std::vector<uint256>&) override { return false; }
    bool HaveSpentWithdrawalBundle(const uint256&) override { return false; }
    bool HaveFailedWithdrawalBundle(const uint256&) override { return false; }
};

// The fixture's wallet in the wallet list (get_block_template wants one), removed again at the end
struct WalletListed {
    CWallet* const w;
    explicit WalletListed(CWallet* wIn) : w(wIn) { LOCK(cs_wallets); vpwallets.push_back(w); }
    ~WalletListed() { LOCK(cs_wallets); vpwallets.erase(std::remove(vpwallets.begin(), vpwallets.end(), w), vpwallets.end()); }
};

// Hand-built block indices (headers with no data); the tip and best header are put back before they are freed.
struct HandChain {
    std::vector<std::unique_ptr<uint256>> vHash;
    std::vector<std::unique_ptr<CBlockIndex>> vIndex;
    CBlockIndex* const pGenesis;
    CBlockIndex* const pSavedBest;
    HandChain() : pGenesis(chainActive.Genesis()), pSavedBest(pindexBestHeader) {}
    ~HandChain()
    {
        LOCK(cs_main);
        chainActive.SetTip(pGenesis);
        pindexBestHeader = pSavedBest;
    }
    CBlockIndex* Add(CBlockIndex* pprev, uint32_t nTime, uint32_t nTag)
    {
        vHash.emplace_back(new uint256(uint256S(strprintf("%08x%056x", nTag, vIndex.size() + 1))));
        vIndex.emplace_back(new CBlockIndex());
        CBlockIndex* p = vIndex.back().get();
        p->phashBlock = vHash.back().get();
        p->pprev = pprev;
        p->nHeight = pprev->nHeight + 1;
        p->nTime = nTime;
        p->nStatus = BLOCK_VALID_TREE;
        p->BuildSkip();
        return p;
    }
};

// Test peers in g_connman. Disconnect marks a peer as ForEachNode skips it; every peer is finalized and freed at the end.
struct TestPeers {
    PeerLogicValidation& logic;
    std::vector<CNode*> vNode;
    explicit TestPeers(PeerLogicValidation& logicIn) : logic(logicIn) {}
    CNode* Connect(int nStartingHeight)
    {
        static NodeId id = 914000;
        static uint32_t nIP = 0x0a0e0001;
        struct in_addr s;
        s.s_addr = nIP++;
        CAddress addr(CService(CNetAddr(s), Params().GetDefaultPort()), NODE_NONE);
        CNode* p = new CNode(id++, ServiceFlags(NODE_NETWORK | NODE_WITNESS), 0, INVALID_SOCKET, addr, 0, 0, CAddress(),
                             "", /*fInboundIn=*/ true);
        p->SetSendVersion(PROTOCOL_VERSION);
        logic.InitializeNode(p);
        p->nVersion = PROTOCOL_VERSION;
        p->nStartingHeight = nStartingHeight;
        p->fSuccessfullyConnected = true;
        CConnmanTest::AddNode(*p);
        vNode.push_back(p);
        return p;
    }
    static void Disconnect(CNode* p) { p->fDisconnect = true; }
    ~TestPeers()
    {
        bool fDummy;
        for (const CNode* p : vNode)
            logic.FinalizeNode(p->GetId(), fDummy);
        CConnmanTest::ClearNodes();
    }
};

struct Answer {
    bool fRefused = false;
    int nCode = 0;
    std::string strMessage;
};

// One get_block_template call. Refused: -10 or -40 before the eCash cache step. Past the refusal: the eCash cache
// refresh's answer (or a template). Anything else is a setup fault.
Answer CallGetBlockTemplate()
{
    JSONRPCRequest request;
    request.strMethod = "get_block_template";
    request.params = UniValue(UniValue::VARR);
    request.fHelp = false;
    const CRPCCommand* pcmd = tableRPC["get_block_template"];
    BOOST_REQUIRE(pcmd);
    Answer a;
    try {
        (*pcmd->actor)(request);
        a.strMessage = "(a template)";
        return a;
    } catch (const UniValue& e) {
        a.nCode = find_value(e, "code").get_int();
        a.strMessage = find_value(e, "message").get_str();
    }
    if (a.strMessage.find("eCash block cache") != std::string::npos)
        return a;   // past the refusal
    BOOST_REQUIRE_MESSAGE(a.nCode == RPC_CLIENT_IN_INITIAL_DOWNLOAD || a.nCode == RPC_BMM_RETRY,
                          "setup fault: get_block_template answered " + std::to_string(a.nCode) + " " + a.strMessage);
    a.fRefused = true;
    return a;
}

// The record of a run: which calls at or after PASS_FROM were still refused
struct LateRefusals {
    int nCalls = 0;
    int nRefused = 0;
    int64_t nFirst = -1;
    int64_t nLast = -1;
    std::string strFirst;
    void Note(int64_t t, const Answer& a)
    {
        if (t < PASS_FROM)
            return;
        nCalls++;
        if (!a.fRefused)
            return;
        nRefused++;
        if (nFirst < 0) {
            nFirst = t;
            strFirst = strprintf("%d %s", a.nCode, a.strMessage);
        }
        nLast = t;
    }
    std::string Describe() const
    {
        return strprintf("%d of %d calls from t=%ds to t=%ds still refused (first at t=%ds: %s; last at t=%ds)",
                         nRefused, nCalls, PASS_FROM, RUN_SECONDS, nFirst, strFirst, nLast);
    }
};

void RequireRunnable()
{
    BOOST_REQUIRE_MESSAGE(IsInitialBlockDownload(), "a case that left IBD ran earlier in this process: run each "
                          "bmm_refusal_box_tests case in a process of its own");
    BOOST_REQUIRE(!Params().GetConsensus().fChainDormant);
    BOOST_REQUIRE_MESSAGE(GetL1Transport() == L1Transport::ENFORCER, "the L1 transport latched to JSON-RPC earlier in "
                          "this process: run each bmm_refusal_box_tests case in a process of its own");
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(bmm_refusal_box_tests, WalletTestingSetup)

// #13. In IBD (an old tip): one peer, connected long ago (its connection is older than BMM_PEER_START_SECONDS from the
// start), claims tip + 10 and never backs it up; no better header. Our tip never moves. Rule: refused (-10) at t=0;
// nothing refused from t=360 s to t=900 s. Then the second control: with that peer gone, no peers at all, IBD stays
// refused (by design).
BOOST_AUTO_TEST_CASE(rp2_13_ibd_peer_claim_is_time_boxed, *boost::unit_test::disabled())
{
    RequireRunnable();
    NoL1Client l1;
    WalletListed listed(pwalletMain.get());
    TestPeers peers(*peerLogic);
    HandChain chain;

    const int64_t nSystem = GetSystemTimeInSeconds();
    const int64_t nStart = nSystem + 1000;   // mock clock ahead of the system clock: the peer's connection is old
    CBlockIndex* pTip = chain.Add(chain.pGenesis, nSystem - 40 * 24 * 60 * 60, 0xb13);   // an old tip: IBD
    {
        LOCK(cs_main);
        chainActive.SetTip(pTip);
        pindexBestHeader = pTip;
    }
    SetMockTime(nStart);
    CNode* pClaimer = peers.Connect(pTip->nHeight + 10);

    LateRefusals late;
    for (int64_t t = 0; t <= RUN_SECONDS; t += STEP_SECONDS) {
        SetMockTime(nStart + t);
        BOOST_REQUIRE(IsInitialBlockDownload());
        const Answer a = CallGetBlockTemplate();
        if (t == 0)
            BOOST_REQUIRE_MESSAGE(a.fRefused && a.nCode == RPC_CLIENT_IN_INITIAL_DOWNLOAD, "control: in IBD with a peer "
                                  "claiming tip + 10, get_block_template must refuse (-10) at first; it answered " +
                                  std::to_string(a.nCode) + " " + a.strMessage);
        late.Note(t, a);
    }
    {
        LOCK(cs_main);
        BOOST_REQUIRE(chainActive.Tip() == pTip);
    }
    BOOST_CHECK_MESSAGE(late.nRefused == 0, "rpc2 #13: in IBD our tip stood still for " + std::to_string(RUN_SECONDS) +
                        " s while one old peer claimed tip + 10; once the tip has stood still BMM_PEER_STALL_SECONDS "
                        "(+ BMM_REFUSAL_SECONDS slack) a peer's claim may not refuse, but " + late.Describe());
    BOOST_CHECK(late.nCalls > 0);

    // Second control: no peers at all in IBD stays refused
    TestPeers::Disconnect(pClaimer);
    SetMockTime(nStart + RUN_SECONDS + STEP_SECONDS);
    const Answer a = CallGetBlockTemplate();
    BOOST_CHECK_MESSAGE(a.fRefused && a.nCode == RPC_CLIENT_IN_INITIAL_DOWNLOAD, "control: in IBD with no peers at all "
                        "get_block_template must still refuse (-10); it answered " + std::to_string(a.nCode) + " " +
                        a.strMessage);
    SetMockTime(0);
}

// #14. Outside IBD: a better header (tip + 5) that never connects and is never marked failed, an honest peer at our
// height throughout, and an attacker that reconnects every 130 s claiming tip + 10, connected for 100 s each time (so
// its claim is new, under BMM_PEER_START_SECONDS, while it lasts). Off for 30 s (under BMM_REFUSAL_SECONDS): on master
// the header's box restarts each time the claim goes, and the PEER box each time the verdict is HEADER, so neither
// ever runs out. Our tip never moves. Rule: refused at t=0; nothing refused from t=360 s to t=900 s.
BOOST_AUTO_TEST_CASE(rp2_14_header_and_peer_boxes_never_reset_each_other_forever, *boost::unit_test::disabled())
{
    RequireRunnable();
    NoL1Client l1;
    WalletListed listed(pwalletMain.get());
    TestPeers peers(*peerLogic);
    HandChain chain;

    const int64_t nSystem = GetSystemTimeInSeconds();
    const int64_t nStart = nSystem - 2000;   // mock clock behind the system clock: every test peer's connection is new
    CBlockIndex* pTip = chain.Add(chain.pGenesis, nSystem - 3000, 0xb14);   // a fresh tip: not IBD
    CBlockIndex* pHeader = pTip;
    for (int i = 0; i < 5; i++)
        pHeader = chain.Add(pHeader, nSystem - 2990 + i, 0xb14);
    {
        LOCK(cs_main);
        chainActive.SetTip(pTip);
        pindexBestHeader = pHeader;
    }
    SetMockTime(nStart);
    BOOST_REQUIRE_MESSAGE(!IsInitialBlockDownload(), "setup: the hand-built tip did not end IBD");

    peers.Connect(pTip->nHeight);   // honest, at our height: no claim
    CNode* pAttacker = nullptr;
    LateRefusals late;
    for (int64_t t = 0; t <= RUN_SECONDS; t += STEP_SECONDS) {
        const bool fClaim = t % 130 < 100;
        if (fClaim && !pAttacker)
            pAttacker = peers.Connect(pTip->nHeight + 10);
        if (!fClaim && pAttacker) {
            TestPeers::Disconnect(pAttacker);
            pAttacker = nullptr;
        }
        SetMockTime(nStart + t);
        const Answer a = CallGetBlockTemplate();
        if (t == 0)
            BOOST_REQUIRE_MESSAGE(a.fRefused && a.nCode == RPC_BMM_RETRY, "control: with a peer claiming tip + 10 and "
                                  "a better header, get_block_template must refuse (-40) at first; it answered " +
                                  std::to_string(a.nCode) + " " + a.strMessage);
        late.Note(t, a);
    }
    {
        LOCK(cs_main);
        BOOST_REQUIRE(chainActive.Tip() == pTip);   // the tip stood still throughout
    }
    BOOST_CHECK_MESSAGE(late.nRefused == 0, "rpc2 #14: our tip stood still for " + std::to_string(RUN_SECONDS) +
                        " s while a header that never connects and a peer claim that comes and goes alternated; once "
                        "the tip has stood still BMM_PEER_STALL_SECONDS (+ BMM_REFUSAL_SECONDS slack) nothing may "
                        "refuse, but " + late.Describe());
    BOOST_CHECK(late.nCalls > 0);
    SetMockTime(0);
}

// The two cases above are disabled in this process (#14 leaves IBD, which latches; both need fresh time boxes and the
// enforcer transport latch). This case runs each by name in a process of its own (this binary again), so the default
// suite fails while either does. Its name does not start with rp2_, so --run_test=bmm_refusal_box_tests/rp2_* never
// runs it alongside the cases themselves.
BOOST_AUTO_TEST_CASE(behind_refusal_cases_each_in_a_process_of_its_own)
{
    const std::string strSelf = boost::unit_test::framework::master_test_suite().argv[0];
    BOOST_REQUIRE(strSelf.find('\'') == std::string::npos);
    for (const char* pszCase : {"rp2_13_ibd_peer_claim_is_time_boxed",
                                "rp2_14_header_and_peer_boxes_never_reset_each_other_forever"}) {
        const std::string strCmd = "'" + strSelf + "' --run_test=bmm_refusal_box_tests/" + pszCase + " --report_level=short";
        const int rc = std::system(strCmd.c_str());
        BOOST_CHECK_MESSAGE(rc == 0, std::string(pszCase) + " failed in its own process (exit status " +
                                     std::to_string(rc) + "; its errors are printed above)");
    }
}

BOOST_AUTO_TEST_SUITE_END()
