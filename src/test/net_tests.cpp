// Copyright (c) 2012-2017 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
#include <addrman.h>
#include <test/test_bitcoin.h>
#include <string>
#include <boost/test/unit_test.hpp>
#include <hash.h>
#include <serialize.h>
#include <streams.h>
#include <net.h>
#include <net_processing.h>
#include <netbase.h>
#include <chainparams.h>
#include <util.h>

#include <cstring>

class CAddrManSerializationMock : public CAddrMan
{
public:
    virtual void Serialize(CDataStream& s) const = 0;

    //! Ensure that bucket placement is always the same for testing purposes.
    void MakeDeterministic()
    {
        nKey.SetNull();
        insecure_rand = FastRandomContext(true);
    }
};

class CAddrManUncorrupted : public CAddrManSerializationMock
{
public:
    void Serialize(CDataStream& s) const override
    {
        CAddrMan::Serialize(s);
    }
};

class CAddrManCorrupted : public CAddrManSerializationMock
{
public:
    void Serialize(CDataStream& s) const override
    {
        // Produces corrupt output that claims addrman has 20 addrs when it only has one addr.
        unsigned char nVersion = 1;
        s << nVersion;
        s << ((unsigned char)32);
        s << nKey;
        s << 10; // nNew
        s << 10; // nTried

        int nUBuckets = ADDRMAN_NEW_BUCKET_COUNT ^ (1 << 30);
        s << nUBuckets;

        CService serv;
        Lookup("252.1.1.1", serv, 7777, false);
        CAddress addr = CAddress(serv, NODE_NONE);
        CNetAddr resolved;
        LookupHost("252.2.2.2", resolved, false);
        CAddrInfo info = CAddrInfo(addr, resolved);
        s << info;
    }
};

CDataStream AddrmanToStream(CAddrManSerializationMock& _addrman)
{
    CDataStream ssPeersIn(SER_DISK, CLIENT_VERSION);
    ssPeersIn << FLATDATA(Params().MessageStart());
    ssPeersIn << _addrman;
    std::string str = ssPeersIn.str();
    std::vector<unsigned char> vchData(str.begin(), str.end());
    return CDataStream(vchData, SER_DISK, CLIENT_VERSION);
}

// rpc/misc.cpp: get_block_template's "behind" verdict after its time boxes (not static, for these tests); file scope,
// outside the suite namespace.
BMMBehind BMMBehindVerdict(const std::string& strMethod, bool fIBD, const PeerTipEvidence& evidence,
                           const uint256& hashTip, const uint256& hashBetterHeader, int nTipHeight, int nBestHeaderHeight);

BOOST_FIXTURE_TEST_SUITE(net_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(cnode_listen_port)
{
    // test default
    unsigned short port = GetListenPort();
    BOOST_CHECK(port == Params().GetDefaultPort());
    // test set port
    unsigned short altPort = 12345;
    gArgs.SoftSetArg("-port", std::to_string(altPort));
    port = GetListenPort();
    BOOST_CHECK(port == altPort);
}

BOOST_AUTO_TEST_CASE(caddrdb_read)
{
    CAddrManUncorrupted addrmanUncorrupted;
    addrmanUncorrupted.MakeDeterministic();

    CService addr1, addr2, addr3;
    Lookup("250.7.1.1", addr1, 8333, false);
    Lookup("250.7.2.2", addr2, 9999, false);
    Lookup("250.7.3.3", addr3, 9999, false);

    // Add three addresses to new table.
    CService source;
    Lookup("252.5.1.1", source, 8333, false);
    addrmanUncorrupted.Add(CAddress(addr1, NODE_NONE), source);
    addrmanUncorrupted.Add(CAddress(addr2, NODE_NONE), source);
    addrmanUncorrupted.Add(CAddress(addr3, NODE_NONE), source);

    // Test that the de-serialization does not throw an exception.
    CDataStream ssPeers1 = AddrmanToStream(addrmanUncorrupted);
    bool exceptionThrown = false;
    CAddrMan addrman1;

    BOOST_CHECK(addrman1.size() == 0);
    try {
        unsigned char pchMsgTmp[4];
        ssPeers1 >> FLATDATA(pchMsgTmp);
        ssPeers1 >> addrman1;
    } catch (const std::exception& e) {
        exceptionThrown = true;
    }

    BOOST_CHECK(addrman1.size() == 3);
    BOOST_CHECK(exceptionThrown == false);

    // Test that CAddrDB::Read creates an addrman with the correct number of addrs.
    CDataStream ssPeers2 = AddrmanToStream(addrmanUncorrupted);

    CAddrMan addrman2;
    CAddrDB adb;
    BOOST_CHECK(addrman2.size() == 0);
    adb.Read(addrman2, ssPeers2);
    BOOST_CHECK(addrman2.size() == 3);
}


BOOST_AUTO_TEST_CASE(caddrdb_read_corrupted)
{
    CAddrManCorrupted addrmanCorrupted;
    addrmanCorrupted.MakeDeterministic();

    // Test that the de-serialization of corrupted addrman throws an exception.
    CDataStream ssPeers1 = AddrmanToStream(addrmanCorrupted);
    bool exceptionThrown = false;
    CAddrMan addrman1;
    BOOST_CHECK(addrman1.size() == 0);
    try {
        unsigned char pchMsgTmp[4];
        ssPeers1 >> FLATDATA(pchMsgTmp);
        ssPeers1 >> addrman1;
    } catch (const std::exception& e) {
        exceptionThrown = true;
    }
    // Even through de-serialization failed addrman is not left in a clean state.
    BOOST_CHECK(addrman1.size() == 1);
    BOOST_CHECK(exceptionThrown);

    // Test that CAddrDB::Read leaves addrman in a clean state if de-serialization fails.
    CDataStream ssPeers2 = AddrmanToStream(addrmanCorrupted);

    CAddrMan addrman2;
    CAddrDB adb;
    BOOST_CHECK(addrman2.size() == 0);
    adb.Read(addrman2, ssPeers2);
    BOOST_CHECK(addrman2.size() == 0);
}

BOOST_AUTO_TEST_CASE(cnode_simple_test)
{
    SOCKET hSocket = INVALID_SOCKET;
    NodeId id = 0;
    int height = 0;

    in_addr ipv4Addr;
    ipv4Addr.s_addr = 0xa0b0c001;
    
    CAddress addr = CAddress(CService(ipv4Addr, 7777), NODE_NETWORK);
    std::string pszDest = "";
    bool fInboundIn = false;

    // Test that fFeeler is false by default.
    std::unique_ptr<CNode> pnode1(new CNode(id++, NODE_NETWORK, height, hSocket, addr, 0, 0, CAddress(), pszDest, fInboundIn));
    BOOST_CHECK(pnode1->fInbound == false);
    BOOST_CHECK(pnode1->fFeeler == false);

    fInboundIn = true;
    std::unique_ptr<CNode> pnode2(new CNode(id++, NODE_NETWORK, height, hSocket, addr, 1, 1, CAddress(), pszDest, fInboundIn));
    BOOST_CHECK(pnode2->fInbound == true);
    BOOST_CHECK(pnode2->fFeeler == false);
}

// The main network ships exactly one hardcoded fixed seed: the live FreeBank seed
// seed.ecxfreebank.com (163.47.9.132:8455, the seed droplet's reserved IP). Guards against
// pnSeed6_main being cleared again, against a wrong IPv4-mapped byte or port, and against a
// silent revert to the v0.2.12 primary IP (68.183.235.153) or to upstream Bitcoin seeds
// (contrib/seeds/generate-seeds.py).
BOOST_AUTO_TEST_CASE(mainnet_fixed_seed_is_the_live_seed)
{
    const auto params = CreateChainParams("main");
    const std::vector<SeedSpec6>& seeds = params->FixedSeeds();
    BOOST_REQUIRE_EQUAL(seeds.size(), 1U);
    // 163.47.9.132:8455 as an IPv4-mapped IPv6 address
    const uint8_t expected[16] = {0,0,0,0,0,0,0,0,0,0,0xff,0xff,0xa3,0x2f,0x09,0x84};
    for (int i = 0; i < 16; ++i) {
        BOOST_CHECK_EQUAL(seeds.at(0).addr[i], expected[i]);
    }
    BOOST_CHECK_EQUAL(seeds.at(0).port, 8455);
    BOOST_CHECK_EQUAL(seeds.at(0).port, params->GetDefaultPort());
    // Round-trip through the same conversion net.cpp's convertSeed6 uses.
    struct in6_addr ip;
    memcpy(&ip, seeds.at(0).addr, sizeof(ip));
    const CService svc(ip, seeds.at(0).port);
    BOOST_CHECK(svc.IsIPv4());
    BOOST_CHECK(svc.IsRoutable());
    BOOST_CHECK_EQUAL(svc.ToStringIPPort(), "163.47.9.132:8455");
}

BOOST_AUTO_TEST_CASE(regtest_has_no_fixed_seeds)
{
    BOOST_CHECK(CreateChainParams("regtest")->FixedSeeds().empty());
}

// v0.2.17: get_block_template never answers while the node is behind.
BOOST_AUTO_TEST_CASE(bmm_behind_judgement)
{
    PeerTipEvidence none;
    none.nPeers = 2;

    // At the tip: nothing ahead.
    BOOST_CHECK(JudgeBMMBehind(false, none, false) == BMMBehind::NO);

    // A peer announced a better block: refused however long it takes to connect.
    PeerTipEvidence known = none;
    known.nBestKnownHeight = 318;
    BOOST_CHECK(JudgeBMMBehind(false, known, false) == BMMBehind::PEER);

    // A new peer's starting height alone refuses; an old one's (never backed by
    // headers) does not, so a peer lying about its height cannot stop bidding.
    PeerTipEvidence start = none;
    start.nStartingHeight = 318;
    start.nRecentStartingHeight = 318;
    BOOST_CHECK(JudgeBMMBehind(false, start, false) == BMMBehind::PEER);
    start.nRecentStartingHeight = -1;
    BOOST_CHECK(JudgeBMMBehind(false, start, false) == BMMBehind::NO);

    // A better header no peer vouches for: refused only while its box is open.
    BOOST_CHECK(JudgeBMMBehind(false, none, true) == BMMBehind::HEADER);

    // IBD: refused with anything ahead, any starting height, or no peers at all.
    BOOST_CHECK(JudgeBMMBehind(true, known, false) == BMMBehind::IBD);
    BOOST_CHECK(JudgeBMMBehind(true, start, false) == BMMBehind::IBD);
    BOOST_CHECK(JudgeBMMBehind(true, none, true) == BMMBehind::IBD);
    PeerTipEvidence alone;
    BOOST_CHECK(JudgeBMMBehind(true, alone, false) == BMMBehind::IBD);

    // IBD only because the whole network stalled for longer than -maxtipage:
    // peers, none ahead. Refusing would stop every restarted engine node.
    BOOST_CHECK(JudgeBMMBehind(true, none, false) == BMMBehind::NO);

    // SW-4 (security 11-11): the switch-on start. A public network's first block comes from a seed peered with a second
    // node of ours, both at genesis (IBD: the tip is old). Peer heights count only above our tip, so that peer reports
    // -1s and the seed is not behind. The lone-node shortcut (no peers at all) is regtest-only.
    PeerTipEvidence seed;
    seed.nPeers = 1;
    BOOST_CHECK(JudgeBMMBehind(true, seed, false) == BMMBehind::NO);
}

// rpc run 2 #14 and #13 (security: both Medium, 12-23): one refusal budget per tip. Every refusal that rests on peer
// claims or a lone better header (PEER, HEADER, IBD with peers) counts against one box keyed on the tip, started at
// the first call that sees the tip, refusing or not; only a new tip resets it. IBD with no peers stays refused. These
// drive BMMBehindVerdict (rpc/misc.cpp) under mocktime. Each run uses fresh random tip and header hashes, so the boxes
// (static there, keyed on those hashes) start clean.
static const int64_t BMM_TEST_BUDGET = 300;     // BMM_PEER_STALL_SECONDS
static const int64_t BMM_TEST_T0 = 1800000000;

static BMMBehind BMMVerdictAt(int64_t nSecs, bool fIBD, const PeerTipEvidence& evidence, const uint256& hashTip,
                              const uint256& hashHeader = uint256())
{
    SetMockTime(BMM_TEST_T0 + nSecs);
    return BMMBehindVerdict("get_block_template", fIBD, evidence, hashTip, hashHeader, 100, hashHeader.IsNull() ? -1 : 101);
}

struct BMMRun {
    int64_t nLastRefusal = -1;   //!< the last second refused
    int64_t nFirstBid = -1;      //!< the first second not refused
    int nWrong = 0;              //!< refusals whose verdict was not the one expected for that second's evidence
};

/** One call a second for nSpan seconds at one new tip (tip height 100). Within each nCycle seconds the evidence is a
 *  for the first nSwitch seconds, then b; with fHeader, a better header at 101 (never connected) is known throughout. */
static BMMRun BMMAlternate(bool fIBD, bool fHeader, const PeerTipEvidence& a, BMMBehind va,
                           const PeerTipEvidence& b, BMMBehind vb, int64_t nCycle, int64_t nSwitch, int64_t nSpan)
{
    const uint256 tip = InsecureRand256();
    const uint256 header = fHeader ? InsecureRand256() : uint256();
    BMMRun run;
    for (int64_t t = 0; t < nSpan; t++) {
        const bool fA = t % nCycle < nSwitch;
        const BMMBehind v = BMMVerdictAt(t, fIBD, fA ? a : b, tip, header);
        if (v == BMMBehind::NO) {
            if (run.nFirstBid < 0) run.nFirstBid = t;
        } else {
            run.nLastRefusal = t;
            if (v != (fA ? va : vb)) run.nWrong++;
        }
    }
    SetMockTime(0);
    return run;
}

// The first call (t = 0) sees the tip and starts its budget, so the figures are exact: refused through second 299, a
// template from second 300 on and never refused after (testing's own tests allow BMM_REFUSAL_SECONDS of slack).
static void BMMCheckBudgetRun(const BMMRun& run)
{
    BOOST_CHECK_EQUAL(run.nWrong, 0);
    BOOST_CHECK_EQUAL(run.nLastRefusal, BMM_TEST_BUDGET - 1);
    BOOST_CHECK_EQUAL(run.nFirstBid, BMM_TEST_BUDGET);
}

// #14: a withheld won bid's header H at tip + 1 (never connected, never marked failed), and a peer that claims more
// for 200 s, drops for 50 s (H stands alone: its 60 s box opens) and reconnects. The PEER and header boxes used to reset
// each other, so every call refused, indefinitely. Now refusals stop once the tip has stood still 300 s, for good.
BOOST_AUTO_TEST_CASE(bmm_tip_budget_peer_and_header_alternating)
{
    PeerTipEvidence gone;   // the peer dropped; an honest peer at our tip stays
    gone.nPeers = 1;

    // The reconnecting peer claims tip + 1 in its version message.
    PeerTipEvidence claim = gone;
    claim.nPeers = 2;
    claim.nStartingHeight = claim.nRecentStartingHeight = 101;
    BMMCheckBudgetRun(BMMAlternate(false, true, claim, BMMBehind::PEER, gone, BMMBehind::HEADER, 250, 200, 1500));

    // The reconnecting peer re-announces H: an announced block, not just a claim. The same budget.
    PeerTipEvidence known = gone;
    known.nPeers = 2;
    known.nBestKnownHeight = 101;
    BMMCheckBudgetRun(BMMAlternate(false, true, known, BMMBehind::PEER, gone, BMMBehind::HEADER, 250, 200, 1500));

    // A lone header alone, no peer evidence at all: its own 60 s box still ends it first.
    const BMMRun run = BMMAlternate(false, true, gone, BMMBehind::HEADER, gone, BMMBehind::HEADER, 1, 1, 400);
    BOOST_CHECK_EQUAL(run.nWrong, 0);
    BOOST_CHECK_EQUAL(run.nLastRefusal, 59);
    BOOST_CHECK_EQUAL(run.nFirstBid, 60);
}

// #13: in IBD, one connected peer whose starting height (of any age) is above our tip, and nothing ever announced up to
// it (a junk won bid: no header at all), refused for as long as the node stayed in IBD, with no box. Now IBD with
// peers counts against the tip's budget too, whatever its grounds: starting heights, an announced block, the header box.
BOOST_AUTO_TEST_CASE(bmm_tip_budget_ibd_with_peers)
{
    PeerTipEvidence claim;   // an old connection: nRecentStartingHeight stays -1
    claim.nPeers = 1;
    claim.nStartingHeight = 101;
    BMMCheckBudgetRun(BMMAlternate(true, false, claim, BMMBehind::IBD, claim, BMMBehind::IBD, 1, 1, 1000));

    // A withheld header H with the peer claiming or re-announcing it, dropping and reconnecting.
    PeerTipEvidence gone;
    gone.nPeers = 1;
    BMMCheckBudgetRun(BMMAlternate(true, true, claim, BMMBehind::IBD, gone, BMMBehind::IBD, 250, 200, 1500));
    PeerTipEvidence known = gone;
    known.nBestKnownHeight = 101;
    BMMCheckBudgetRun(BMMAlternate(true, true, known, BMMBehind::IBD, gone, BMMBehind::IBD, 250, 200, 1500));
}

// The budget runs from the first call that sees the tip, refusing or not; a change of verdict or evidence at that tip
// never restarts it; a new tip does.
BOOST_AUTO_TEST_CASE(bmm_tip_budget_new_tip_resets)
{
    const uint256 tipA = InsecureRand256();
    const uint256 tipB = InsecureRand256();
    PeerTipEvidence quiet;
    quiet.nPeers = 2;
    PeerTipEvidence known = quiet;
    known.nBestKnownHeight = 101;

    // Tip A arrives with nothing ahead: no refusal, but its budget starts.
    BOOST_CHECK(BMMVerdictAt(0, false, quiet, tipA) == BMMBehind::NO);
    BOOST_CHECK(BMMVerdictAt(250, false, known, tipA) == BMMBehind::PEER);
    BOOST_CHECK(BMMVerdictAt(299, false, known, tipA) == BMMBehind::PEER);
    BOOST_CHECK(BMMVerdictAt(300, false, known, tipA) == BMMBehind::NO);   // 300 s since A arrived, 50 s of refusals
    // A new lone header at A (its own 60 s box open) gets no fresh budget, nor does IBD with peers.
    BOOST_CHECK(BMMVerdictAt(310, false, quiet, tipA, InsecureRand256()) == BMMBehind::NO);
    BOOST_CHECK(BMMVerdictAt(320, true, known, tipA) == BMMBehind::NO);

    // Tip B: a fresh budget from its first call.
    BOOST_CHECK(BMMVerdictAt(400, false, known, tipB) == BMMBehind::PEER);
    BOOST_CHECK(BMMVerdictAt(699, false, known, tipB) == BMMBehind::PEER);
    BOOST_CHECK(BMMVerdictAt(700, false, known, tipB) == BMMBehind::NO);
    SetMockTime(0);
}

// IBD with no peers at all rests on no peer's claim: refused however long the tip stands still, with or without a
// better header. The regtest lone-node exception is unchanged.
BOOST_AUTO_TEST_CASE(bmm_tip_budget_ibd_no_peers_stays_refused)
{
    const uint256 tip = InsecureRand256();
    const uint256 header = InsecureRand256();
    PeerTipEvidence alone;
    PeerTipEvidence claim;
    claim.nPeers = 1;
    claim.nStartingHeight = 101;

    BOOST_CHECK(BMMVerdictAt(0, true, alone, tip) == BMMBehind::IBD);
    BOOST_CHECK(BMMVerdictAt(299, true, alone, tip) == BMMBehind::IBD);
    BOOST_CHECK(BMMVerdictAt(300, true, alone, tip) == BMMBehind::IBD);
    BOOST_CHECK(BMMVerdictAt(10000, true, alone, tip) == BMMBehind::IBD);
    BOOST_CHECK(BMMVerdictAt(10001, true, alone, tip, header) == BMMBehind::IBD);
    // A peer's claim at the same tip falls under the budget, long spent...
    BOOST_CHECK(BMMVerdictAt(10002, true, claim, tip) == BMMBehind::NO);
    // ...and with the peer gone, refused again.
    BOOST_CHECK(BMMVerdictAt(10003, true, alone, tip) == BMMBehind::IBD);

    // Regtest: a lone node with no better header is not behind, even in IBD; a better header with no peers still is.
    SelectParams(CBaseChainParams::REGTEST);
    BOOST_CHECK(BMMVerdictAt(10004, true, alone, tip) == BMMBehind::NO);
    BOOST_CHECK(BMMVerdictAt(10005, true, alone, tip, header) == BMMBehind::IBD);
    SelectParams(CBaseChainParams::BETA);
    SetMockTime(0);
}

BOOST_AUTO_TEST_CASE(invalid_header_backoff_schedule)
{
    // Gram-notes release: a peer dropped for a block we hold as invalid is not redialled for 60 s, doubling per
    // repeat to an hour; a quiet spell (twice the back-off) starts again at 60 s.
    std::pair<int64_t, int64_t> e{0, 0};
    e = CConnman::NextInvalidHeaderBackoff(e, 1000);
    BOOST_CHECK_EQUAL(e.first, 1060); BOOST_CHECK_EQUAL(e.second, 60);
    e = CConnman::NextInvalidHeaderBackoff(e, 1061);
    BOOST_CHECK_EQUAL(e.first, 1181); BOOST_CHECK_EQUAL(e.second, 120);
    for (int i = 0; i < 10; i++)
        e = CConnman::NextInvalidHeaderBackoff(e, e.first + 1);
    BOOST_CHECK_EQUAL(e.second, 3600);
    e = CConnman::NextInvalidHeaderBackoff(e, e.first + 2 * e.second + 1);
    BOOST_CHECK_EQUAL(e.second, 60);
}

BOOST_AUTO_TEST_SUITE_END()
