// Copyright (c) 2016 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <l1client.h>

#include <bmmcache.h>
#include <chainparams.h>
#include <chainparamsbase.h>
#include <core_io.h>
#include <enforcerconnect.h>
#include <sidechain.h>
#include <uint256.h>
#include <univalue.h>
#include <utilmoneystr.h>
#include <utilstrencodings.h>
#include <hash.h>
#include <netbase.h>
#include <primitives/block.h>
#include <streams.h>
#include <txdb.h>
#include <util.h>
#include <validation.h>
#include <consensus/consensus.h>
#include <miner.h>

#include <algorithm>
#include <atomic>
#include <cctype>
#include <climits>
#include <limits>
#include <cstdio>
#include <cstdlib>
#include <map>
#include <mutex>
#include <set>
#include <sstream>
#include <string>

#include <sys/stat.h>
#include <poll.h>
#include <sys/socket.h>
#include <cerrno>
#include <sys/wait.h>
#include <unistd.h>

#ifdef __APPLE__
#include <mach-o/dyld.h>
#endif

#include <boost/array.hpp>
#include <boost/asio.hpp>
#include <boost/foreach.hpp>
#include <boost/property_tree/json_parser.hpp>

using boost::asio::ip::tcp;

//
// JsonRpcL1Client - the legacy drivechain JSON-RPC transport, behind
// SidechainClient (a facade over L1Client).
//

class JsonRpcL1Client final : public L1Client
{
public:
    bool BroadcastWithdrawalBundle(const std::string& hex) override;
    std::vector<SidechainDeposit> UpdateDeposits(const uint256& hashLastDeposit, const uint32_t nLastBurnIndex) override;
    bool VerifyDeposit(const uint256& hashMainBlock, const uint256& txid, const int nTx) override;
    bool VerifyBMM(const uint256& hashMainBlock, const uint256& hashBMM, uint256& txid, uint32_t& nTime) override;
    L1Answer VerifyBMMAnswer(const uint256& hashMainBlock, const uint256& hashBMM) override;
    uint256 SendBMMRequest(const uint256& hashBMM, const uint256& hashBlockMain, int nHeight, CAmount amount, bool& fNotSent) override;
    bool GetCTIP(std::pair<uint256, uint32_t>& ctip) override;
    bool GetAverageFees(int nBlocks, int nStartHeight, CAmount& nAverageFees) override;
    bool GetBlockCount(int& nBlocks) override;
    bool GetWorkScore(const uint256& hash, int& nWorkScore) override;
    bool ListWithdrawalBundleStatus(std::vector<uint256>& vHashWithdrawalBundle) override;
    bool GetBlockHash(int nHeight, uint256& hashBlock) override;
    bool GetBlockHeight(const uint256& hashBlock, int& nHeight) override;
    bool GetBlockTime(const uint256& hashBlock, uint32_t& nTime) override;
    bool GetAncestorHashes(const uint256& hashBlock, int nHeight, uint32_t nMax, std::vector<uint256>& vHash) override;
    bool HaveSpentWithdrawalBundle(const uint256& hash) override;
    bool HaveFailedWithdrawalBundle(const uint256& hash) override;
    /** The deposits of the window [hashStart, hashEnd] from BitcoinX's own RPCs (BuildJsonRpcDepositEvents); no
     *  withdrawal events (this transport doesn't support BitcoinX payouts). */
    L1Answer GetPegEvents(const uint256& hashStart, const uint256& hashEnd, L1PegEvents& events) override;

private:
    /*
     * Send json request to local node
     */
    bool SendRequestToMainchain(const std::string& json, boost::property_tree::ptree& ptree, std::string* pstrRpcError = nullptr,
                                std::string* pstrBody = nullptr);
    /** One call, its "result" as UniValue (the ptree drops JSON types). */
    bool CallMainchain(const std::string& strMethod, const UniValue& params, UniValue& result);
};

//
// EnforcerL1Client - the CUSF bip300301_enforcer transport, over the Connect
// protocol (HTTP/1.1 + JSON, enforcerconnect.h; the default) or by
// shelling out to grpcurl (-enforcertransport=grpcurl): mainchain state and
// withdrawal-bundle events from ValidatorService,
// BMM requests from WalletService (SendBMMRequest needs the enforcer wallet),
// withdrawal bundles to BlockProducerService/ProposeWithdrawalBundle (with a
// fallback to WalletService/BroadcastWithdrawalBundle for enforcers older than
// 7958cef), and deposit txs from the mainchain node's REST interface
// (-mainchainrest).
//

class EnforcerL1Client final : public L1Client
{
public:
    bool BroadcastWithdrawalBundle(const std::string& hex) override;
    std::vector<SidechainDeposit> UpdateDeposits(const uint256& hashLastDeposit, const uint32_t nLastBurnIndex) override;
    bool VerifyDeposit(const uint256& hashMainBlock, const uint256& txid, const int nTx) override;
    bool VerifyBMM(const uint256& hashMainBlock, const uint256& hashBMM, uint256& txid, uint32_t& nTime) override;
    uint256 SendBMMRequest(const uint256& hashBMM, const uint256& hashBlockMain, int nHeight, CAmount amount, bool& fNotSent) override;
    bool LastBMMRequestConflicted() const override { return m_fLastBidConflict; }
    bool GetCTIP(std::pair<uint256, uint32_t>& ctip) override;
    bool GetAverageFees(int nBlocks, int nStartHeight, CAmount& nAverageFees) override;
    bool GetBlockCount(int& nBlocks) override;
    bool GetWorkScore(const uint256& hash, int& nWorkScore) override;
    bool ListWithdrawalBundleStatus(std::vector<uint256>& vHashWithdrawalBundle) override;
    bool GetBlockHash(int nHeight, uint256& hashBlock) override;
    bool GetBlockHeight(const uint256& hashBlock, int& nHeight) override;
    bool GetBlockTime(const uint256& hashBlock, uint32_t& nTime) override;
    bool GetAncestorHashes(const uint256& hashBlock, int nHeight, uint32_t nMax, std::vector<uint256>& vHash) override;
    bool HaveSpentWithdrawalBundle(const uint256& hash) override;
    bool HaveFailedWithdrawalBundle(const uint256& hash) override;
    Commitment ReadBmmCommitment(const uint256& hashMainBlock, uint256& hashCommitment) override;
    L1Answer GetPegEvents(const uint256& hashStart, const uint256& hashEnd, L1PegEvents& events) override;
    bool IsBehindItsNode(std::string& strWhy) override;

    /* The init-time REST reachability probe borrows the private RestGet. */
    friend bool ::ProbeMainchainRest(std::string& strError, bool* pfIdentityMismatch);
    friend bool ::ProbeMainchainEnforcerOnly(std::string& strError, bool* pfIdentityMismatch);
    friend EnforcerIdentity (::ProbeEnforcerIdentity)(std::string& strError, bool* pfStale);
    friend EnforcerSettingsCheck (::CheckEnforcerSettings)(std::string& strError);

private:
    std::atomic<bool> m_fLastBidConflict{false}; // set by SendBMMRequest (LastBMMRequestConflicted)
    // UpdateDeposits reads the treasury's changes in a window (start, L1 tip], not the whole L1 history on
    // every template. The start sits just below the oldest change not yet recorded (or a few blocks under the tip when
    // none is pending), so a deposit the builder skipped is read again until it is recorded. Valid only while the
    // FreeBank tip it was computed for is still on the active chain (a disconnect can unrecord deposits) and the start
    // is on our list of L1 main-chain blocks; else, and after any windowed call that doesn't answer, the whole history.
    std::mutex m_csPegWindow;
    uint256 m_hashPegWindowStart;        // null: the whole history next time
    uint256 m_hashPegWindowSideTip;      // the FreeBank tip the window was computed for
    int m_nPegWindowRecordedPos = -1;    // the newest recorded change's L1 position as of that tip
    /*
     * Invoke a ValidatorService method and parse the JSON reply. The enforcer
     * is only ever invoked at runtime by service name - nothing of it is
     * vendored or linked.
     */
    bool CallValidator(const std::string& strMethod, const std::string& strRequest, UniValue& result);

    /* Invoke a WalletService method (write-path). */
    bool CallWallet(const std::string& strMethod, const std::string& strRequest, UniValue& result);

    /* Shared call for any enforcer service. */
    bool CallEnforcer(const std::string& strService, const std::string& strMethod, const std::string& strRequest, UniValue& result);

    /* The same call when the reply is not needed. Returns the call's status in
     * grpcurl's exit convention (-1 if it could not be run) and its error text
     * in strError, so the caller can tell a method the enforcer lacks from a
     * transient failure (ClassifyGrpcurlFailure). */
    int CallEnforcerStatus(const std::string& strService, const std::string& strMethod, const std::string& strRequest, std::string& strError);

    /* Run one enforcer call on the transport -enforcertransport
     * selects. The reply (or, if fStderr, the error text too) goes to
     * strOutput. Returns the status in grpcurl's exit convention (0 ok, 64 +
     * gRPC code for an enforcer error, 1 client side, -1 could not run), which
     * the Connect client reports as well (enforcerconnect.h). fRetrySafe=false
     * for a call with a side effect a repeat could double (the BMM bid).
     * nTimeoutSecs bounds the call (default 15 s, at most 60 s). */
    int RunEnforcerCall(const std::string& strService, const std::string& strMethod, const std::string& strRequest, bool fStderr, std::string& strOutput,
                        bool fRetrySafe = true, int nTimeoutSecs = enforcerconnect::DEFAULT_CALL_TIMEOUT);

    /* Run one grpcurl call; stdout (with stderr merged in if fStderr) goes to
     * strOutput. Returns the exit status, or -1 if it could not be run. */
    int RunGrpcurl(const std::string& strService, const std::string& strMethod, const std::string& strRequest, bool fStderr, std::string& strOutput,
                   int nTimeoutSecs = enforcerconnect::DEFAULT_CALL_TIMEOUT);

    /* The persistent Connect-protocol client (-enforcertransport=connect) */
    enforcerconnect::Client connectClient;

    /* One enforcer method that takes a withdrawal bundle */
    struct BundleMethod {
        const char* pszService;
        const char* pszMethod;
    };

    /* Log a failed withdrawal-bundle call once per method and exit status */
    void LogBundleFailure(const BundleMethod& method, int nExit, const std::string& strError, const std::string& strHint);

    /* GetChainTip convenience wrapper */
    bool GetChainTip(L1BlockHeader& header);

    /* BMM answers for a run of L1 blocks from hashMainBlock up, in
     * two calls, kept by L1 hash (see FetchBmmAhead) */
    bool FetchBmmAhead(const uint256& hashMainBlock);

    /* GetBlockHeaderInfo for hashBlock plus up to nMaxAncestors ancestors */
    bool GetHeaderInfos(const uint256& hashBlock, uint32_t nMaxAncestors, std::vector<L1BlockHeader>& vHeader);

    /* Mainchain REST helpers (-mainchainrest=<host:port>) for the deposit path:
     * the enforcer's Deposit event lacks the raw tx (needed for CTIP-chain
     * ordering + cumulative CTIP amount) and the tx-index-in-block (nTx), so we
     * fetch them from the mainchain node's REST interface. */
    bool RestGet(const std::string& strPath, std::string& strBody);
    bool RestGetBlockTxids(const uint256& hashBlock, std::vector<uint256>& vTxid);
    /* L1 block hashBlock, raw (/rest/block/<hash>.hex), to read a
     * tx and its index from (FindL1TxInBlock). No -txindex needed: on a node
     * started from an assumeutxo snapshot the tx index covers only the
     * background chainstate, and /rest/tx answers 404 for weeks. */
    bool RestGetBlock(const uint256& hashBlock, std::vector<unsigned char>& vchBlock);

    /* Fetch withdrawal-bundle events for THIS_SIDECHAIN via GetTwoWayPegData: the whole history, or with fRecent
     * only the last g_nPegBundleWindow L1 blocks, enough to see every bundle the L1 still tracks. */
    bool FetchWithdrawalEvents(std::vector<L1WithdrawalEvent>& vEvents, bool fRecent = false);

    /* Log a message once per key */
    void LogOnce(const std::string& strKey, const std::string& strMessage);

    /* Log an unimplemented-method warning once per method */
    void LogUnimplemented(const std::string& strMethod, const std::string& strReason);

    std::mutex mutexLogged;
    std::set<std::string> setLogged;

    /* True once WalletService/BroadcastWithdrawalBundle has taken a bundle
     * after ProposeWithdrawalBundle answered Unimplemented (an enforcer older
     * than 7958cef). Changed only by a successful call on the other method,
     * never by a transient failure. */
    std::atomic<bool> fBundleViaWallet{false};

};

//
// Enforcer wire helpers
//

uint256 Uint256FromConsensusHex(const std::string& strHex)
{
    if (strHex.size() != 64 || !IsHex(strHex))
        return uint256();

    // ConsensusHex is internal byte order; uint256's string form is the
    // reverse (display order)
    std::vector<unsigned char> vch = ParseHex(strHex);
    uint256 ret;
    std::copy(vch.begin(), vch.end(), ret.begin());
    return ret;
}

std::string ConsensusHexFromUint256(const uint256& hash)
{
    return HexStr(hash.begin(), hash.end());
}

/** Read a {"hex": "..."} wrapper (ReverseHex / ConsensusHex / Hex). */
// Read a JSON number as int32 / int64 without throwing. UniValue's get_int / get_int64
// throw on a value outside the type, a fraction or an exponent. proto3 JSON never sends those for these fields, but a
// broken or hostile answer can, and a throw skips the caller's "can't read" handling (on the import thread behind
// CheckBlockBMM, or the scheduler's L1 cycles, it ends the node). Anything not a plain integer of the type reads false.
static bool JsonInt32(const UniValue& v, int& n)
{
    int32_t x;
    if (!v.isNum() || !ParseInt32(v.getValStr(), &x))
        return false;
    n = x;
    return true;
}

static bool JsonInt64(const UniValue& v, int64_t& n)
{
    int64_t x;
    if (!v.isNum() || !ParseInt64(v.getValStr(), &x))
        return false;
    n = x;
    return true;
}

static bool GetHexField(const UniValue& obj, std::string& strHex)
{
    if (!obj.isObject())
        return false;

    const UniValue& hex = find_value(obj, "hex");
    if (!hex.isStr())
        return false;

    strHex = hex.get_str();
    return IsHex(strHex);
}

/** Parse one BlockHeaderInfo object. proto3 JSON omits zero-value fields. */
static bool ParseHeaderObject(const UniValue& obj, L1BlockHeader& header)
{
    if (!obj.isObject())
        return false;

    std::string strHash;
    if (!GetHexField(find_value(obj, "blockHash"), strHash))
        return false;
    header.hashBlock = uint256S(strHash);

    std::string strPrevHash;
    if (GetHexField(find_value(obj, "prevBlockHash"), strPrevHash))
        header.hashPrevBlock = uint256S(strPrevHash);
    else
        header.hashPrevBlock.SetNull();

    // Absent height / timestamp = proto3 zero default (genesis / unset)
    const UniValue& height = find_value(obj, "height");
    if (height.isNull()) {
        header.nHeight = 0;
    } else {
        int nHeight;
        if (!JsonInt32(height, nHeight) || nHeight < 0)
            return false;
        header.nHeight = nHeight;
    }

    const UniValue& timestamp = find_value(obj, "timestamp");
    if (timestamp.isNull())
        header.nTime = 0;
    else
        header.nTime = (uint32_t)atoi64(timestamp.getValStr());

    return true;
}

bool ParseEnforcerChainTip(const UniValue& response, L1BlockHeader& header)
{
    if (!response.isObject())
        return false;

    return ParseHeaderObject(find_value(response, "blockHeaderInfo"), header);
}

bool ParseEnforcerHeaderInfos(const UniValue& response, std::vector<L1BlockHeader>& vHeader)
{
    vHeader.clear();

    if (!response.isObject())
        return false;

    const UniValue& infos = find_value(response, "headerInfos");
    if (!infos.isArray())
        return false;

    for (size_t i = 0; i < infos.size(); i++) {
        L1BlockHeader header;
        if (!ParseHeaderObject(infos[i], header))
            return false;

        vHeader.push_back(header);
    }

    return !vHeader.empty();
}

// One commitment field (the single-block and batched reads share it, so they can't drift apart on one L1
// block): absent is "none" (proto3 JSON omits the field); present but unreadable is "can't tell" (false), never "no"
// (a "no" marks the side block invalid for good). BlockInfo.bmm_commitment is ConsensusHex
// (internal byte order).
static bool ReadCommitmentField(const UniValue& field, bool& fHave, uint256& hash)
{
    fHave = false;
    hash.SetNull();
    if (field.isNull())
        return true;
    std::string strHex;
    if (!GetHexField(field, strHex) || strHex.size() != 64)
        return false;
    hash = Uint256FromConsensusHex(strHex);
    fHave = !hash.IsNull();
    return true;
}

bool ParseEnforcerBmmCommitment(const UniValue& response, bool& fBlockFound, bool& fHaveCommitment, uint256& hashCommitment)
{
    fBlockFound = false;
    fHaveCommitment = false;
    hashCommitment.SetNull();

    if (!response.isObject())
        return false;

    if (find_value(response, "blockNotFound").isObject())
        return true;

    const UniValue& commitment = find_value(response, "commitment");
    if (!commitment.isObject())
        return false;

    fBlockFound = true;
    // Block known; no h* committed for this sidechain is "none" (the batched read's own field reader).
    return ReadCommitmentField(find_value(commitment, "commitment"), fHaveCommitment, hashCommitment);
}

bool ParseEnforcerBmmCommitments(const UniValue& response, std::vector<std::pair<bool, uint256>>& vCommitment)
{
    vCommitment.clear();
    if (!response.isObject())
        return false;
    const UniValue& commitment = find_value(response, "commitment");
    if (!commitment.isObject())
        return false;
    bool fHave = false;
    uint256 hash;
    if (!ReadCommitmentField(find_value(commitment, "commitment"), fHave, hash))
        return false;
    vCommitment.emplace_back(fHave, hash);
    const UniValue& ancestors = find_value(commitment, "ancestorCommitments");
    if (ancestors.isNull())
        return true;
    if (!ancestors.isArray())
        return false;
    for (size_t i = 0; i < ancestors.size(); i++) {
        if (!ancestors[i].isObject() || !ReadCommitmentField(find_value(ancestors[i], "commitment"), fHave, hash))
            break;
        vCommitment.emplace_back(fHave, hash);
    }
    return true;
}

bool ParseEnforcerBlockDepositTxids(const UniValue& response, std::vector<uint256>& vTxid)
{
    vTxid.clear();

    if (!response.isObject())
        return false;

    const UniValue& infos = find_value(response, "infos");
    if (!infos.isArray() || infos.empty())
        return false;

    // Ancestors are newest-first; [0] is the requested block
    const UniValue& blockInfo = find_value(infos[0], "blockInfo");
    if (!blockInfo.isObject())
        return true;

    const UniValue& events = find_value(blockInfo, "events");
    if (!events.isArray())
        return true;

    for (size_t i = 0; i < events.size(); i++) {
        const UniValue& deposit = find_value(events[i], "deposit");
        if (!deposit.isObject())
            continue;

        std::string strTxid;
        if (!GetHexField(find_value(find_value(deposit, "outpoint"), "txid"), strTxid))
            continue;

        vTxid.push_back(uint256S(strTxid));
    }

    return true;
}

bool ParseEnforcerCtip(const UniValue& response, uint256& txid, uint32_t& n)
{
    if (!response.isObject())
        return false;

    const UniValue& ctip = find_value(response, "ctip");
    if (!ctip.isObject())
        return false;

    std::string strTxid;
    if (!GetHexField(find_value(ctip, "txid"), strTxid))
        return false;

    txid = uint256S(strTxid);

    // Absent vout = proto3 zero default
    const UniValue& vout = find_value(ctip, "vout");
    if (vout.isNull()) {
        n = 0;
    } else {
        int64_t nVout;
        if (!JsonInt64(vout, nVout) || nVout < 0 || nVout > std::numeric_limits<uint32_t>::max())
            return false;
        n = (uint32_t)nVout;
    }

    return true;
}

bool ParseEnforcerWithdrawalEvents(const UniValue& response, std::vector<L1WithdrawalEvent>& vEvents)
{
    vEvents.clear();

    if (!response.isObject())
        return false;

    const UniValue& blocks = find_value(response, "blocks");
    if (!blocks.isArray())
        return true; // no peg data is a valid empty result

    for (size_t b = 0; b < blocks.size(); b++) {
        // Block hash (ReverseHex == display order) - null if absent
        uint256 hashBlock;
        std::string strBlockHash;
        if (GetHexField(find_value(find_value(blocks[b], "blockHeaderInfo"), "blockHash"), strBlockHash))
            hashBlock = uint256S(strBlockHash);

        const UniValue& events = find_value(find_value(blocks[b], "blockInfo"), "events");
        if (!events.isArray())
            continue;

        for (size_t e = 0; e < events.size(); e++) {
            const UniValue& wb = find_value(events[e], "withdrawalBundle");
            if (!wb.isObject())
                continue;

            L1WithdrawalEvent ev;
            ev.hashMainBlock = hashBlock;
            std::string strM6;
            // m6id is ConsensusHex (internal byte order), like bmm_commitment
            if (!GetHexField(find_value(wb, "m6id"), strM6))
                continue;
            ev.m6id = Uint256FromConsensusHex(strM6);
            if (ev.m6id.IsNull())
                continue;

            const UniValue& event = find_value(wb, "event");
            if (find_value(event, "succeeded").isObject())
                ev.status = 'S';
            else if (find_value(event, "failed").isObject())
                ev.status = 'F';
            else if (find_value(event, "submitted").isObject())
                ev.status = 'U';
            else
                continue;

            vEvents.push_back(ev);
        }
    }
    return true;
}

/** A proto3 JSON uint64 (a decimal string) or uint32 (a number). */
static bool GetUInt64Field(const UniValue& v, uint64_t& n)
{
    if (v.isNum()) {
        const std::string str = v.getValStr();
        return !str.empty() && str.find_first_not_of("0123456789") == std::string::npos && ParseUInt64(str, &n);
    }
    if (v.isStr()) {
        const std::string& str = v.get_str();
        return !str.empty() && str.find_first_not_of("0123456789") == std::string::npos && ParseUInt64(str, &n);
    }
    return false;
}

/** A 32-byte hash field ({"hex": <64 hex chars>}). */
static bool GetHash32Field(const UniValue& obj, std::string& strHex)
{
    return GetHexField(obj, strHex) && strHex.size() == 64;
}

static bool ParsePegEventsInner(const UniValue& response, L1PegEvents& events)
{
    if (!response.isObject())
        return false;

    const UniValue& blocks = find_value(response, "blocks");
    if (blocks.isNull())
        return true;
    if (!blocks.isArray())
        return false;

    for (size_t b = 0; b < blocks.size(); b++) {
        std::string strBlockHash;
        if (!GetHash32Field(find_value(find_value(blocks[b], "blockHeaderInfo"), "blockHash"), strBlockHash))
            return false;
        const uint256 hashBlock = uint256S(strBlockHash);

        const UniValue& info = find_value(blocks[b], "blockInfo");
        if (!info.isObject())
            return false;
        const UniValue& vEvent = find_value(info, "events");
        if (vEvent.isNull())
            continue; // a block listed for its BMM commitment only
        if (!vEvent.isArray())
            return false;

        for (size_t e = 0; e < vEvent.size(); e++) {
            if (!vEvent[e].isObject())
                return false;
            const UniValue& dep = find_value(vEvent[e], "deposit");
            const UniValue& wb = find_value(vEvent[e], "withdrawalBundle");
            if (dep.isObject() == wb.isObject())
                return false; // neither (an event kind we do not know) or both

            if (dep.isObject()) {
                L1DepositEvent d;
                d.hashMainBlock = hashBlock;
                if (!GetUInt64Field(find_value(dep, "sequenceNumber"), d.nSequence))
                    return false;
                const UniValue& outpoint = find_value(dep, "outpoint");
                std::string strTxid;
                uint64_t nVout;
                if (!GetHash32Field(find_value(outpoint, "txid"), strTxid) ||
                        !GetUInt64Field(find_value(outpoint, "vout"), nVout) || nVout > std::numeric_limits<uint32_t>::max())
                    return false;
                d.outpoint = COutPoint(uint256S(strTxid), (uint32_t)nVout);
                const UniValue& output = find_value(dep, "output");
                if (!output.isObject())
                    return false;
                uint64_t nValue;
                if (!GetUInt64Field(find_value(output, "valueSats"), nValue) || !MoneyRange((CAmount)nValue))
                    return false;
                d.nValue = (CAmount)nValue;
                // The address may be empty: absent, {} or {"hex": ""}
                const UniValue& address = find_value(output, "address");
                if (!address.isNull()) {
                    if (!address.isObject())
                        return false;
                    const UniValue& hex = find_value(address, "hex");
                    if (!hex.isNull()) {
                        if (!hex.isStr() || (!hex.get_str().empty() && !IsHex(hex.get_str())))
                            return false;
                        d.vchAddress = ParseHex(hex.get_str());
                    }
                }
                events.vDeposit.push_back(d);
            } else {
                L1WithdrawalEvent ev;
                ev.hashMainBlock = hashBlock;
                std::string strM6;
                if (!GetHash32Field(find_value(wb, "m6id"), strM6))
                    return false;
                ev.m6id = Uint256FromConsensusHex(strM6);
                const UniValue& event = find_value(wb, "event");
                const bool fSucceeded = find_value(event, "succeeded").isObject();
                const bool fFailed = find_value(event, "failed").isObject();
                const bool fSubmitted = find_value(event, "submitted").isObject();
                if (fSucceeded + fFailed + fSubmitted != 1)
                    return false;
                ev.status = fSucceeded ? 'S' : fFailed ? 'F' : 'U';
                if (fSucceeded) {
                    // The running number and the M6, when sent
                    const UniValue& succeeded = find_value(event, "succeeded");
                    const UniValue& seq = find_value(succeeded, "sequenceNumber");
                    if (!seq.isNull()) {
                        if (!GetUInt64Field(seq, ev.nSequence))
                            return false;
                        ev.fHaveSequence = true;
                    }
                    const UniValue& tx = find_value(succeeded, "transaction");
                    if (!tx.isNull()) {
                        std::string strTx;
                        if (!GetHexField(tx, strTx))
                            return false;
                        ev.vchTx = ParseHex(strTx);
                    }
                }
                events.vWithdrawal.push_back(ev);
            }
        }
    }
    return true;
}

bool ParsePegEvents(const UniValue& response, L1PegEvents& events)
{
    events = L1PegEvents();
    if (ParsePegEventsInner(response, events))
        return true;
    events = L1PegEvents(); // never half a reply
    return false;
}

L1Answer ClassifyPegEventsError(const std::string& strError)
{
    if (strError.find("is not an ancestor of end block") != std::string::npos)
        return L1Answer::NO;
    return L1Answer::UNKNOWN;
}

L1Answer L1Client::GetPegEvents(const uint256&, const uint256&, L1PegEvents& events)
{
    events = L1PegEvents();
    return L1Answer::UNKNOWN;
}

std::vector<uint256> PendingM6idsFromEvents(const std::vector<L1WithdrawalEvent>& vEvents)
{
    std::vector<uint256> vPending;
    for (const L1WithdrawalEvent& e : vEvents) {
        std::vector<uint256>::iterator it = std::find(vPending.begin(), vPending.end(), e.m6id);
        if (e.status == 'U') {
            if (it == vPending.end())
                vPending.push_back(e.m6id);
        } else if (e.status == 'S' || e.status == 'F') {
            if (it != vPending.end())
                vPending.erase(it);
        }
    }
    return vPending;
}

bool L1StillTracksWithdrawalBundle(const std::vector<L1WithdrawalEvent>& vEvents, std::vector<uint256>& vHashWithdrawalBundle)
{
    const std::vector<uint256> vPending = PendingM6idsFromEvents(vEvents);
    vHashWithdrawalBundle.insert(vHashWithdrawalBundle.end(), vPending.begin(), vPending.end());
    return !vPending.empty();
}

unsigned char TreasuryScriptOpcode(const CScript& script, unsigned int nSidechain)
{
    if (nSidechain > 0xff || script.size() != 4)
        return 0;
    const unsigned char op = script[0];
    const bool fUpgradableNop = op == OP_NOP1 || (op >= OP_NOP4 && op <= OP_NOP10);
    if (!fUpgradableNop)
        return 0;
    if (script[1] != 0x01 || script[2] != (unsigned char)nSidechain || script[3] != OP_TRUE)
        return 0;
    return op;
}

bool ComputeM6id(const CMutableTransaction& mtx, CAmount nPrevTreasury, unsigned int nSidechain, uint256& m6id)
{
    if (mtx.vin.empty() || mtx.vout.empty() || !IsTreasuryScript(mtx.vout[0].scriptPubKey, nSidechain))
        return false;
    if (!MoneyRange(nPrevTreasury))
        return false;
    const CAmount nTreasuryNew = mtx.vout[0].nValue;
    if (!MoneyRange(nTreasuryNew))
        return false;
    CAmount nPayout = 0;
    for (size_t i = 1; i < mtx.vout.size(); i++) {
        if (!MoneyRange(mtx.vout[i].nValue))
            return false;
        nPayout += mtx.vout[i].nValue;
        if (!MoneyRange(nPayout))
            return false;
    }
    const CAmount nFee = nPrevTreasury - nTreasuryNew - nPayout;
    if (nFee < 0 || !MoneyRange(nFee))
        return false;

    CMutableTransaction mtxBlind(mtx);
    mtxBlind.vin.clear();
    mtxBlind.vout[0] = CTxOut(0, EncodeWithdrawalFeesCUSF(nFee));
    m6id = L1MutableTransaction(mtxBlind).GetHash(); // the L1 layout, as the enforcer hashes it
    return true;
}


L1TxFetch FindL1TxInBlock(const std::vector<unsigned char>& vchBlock, const uint256& txid, CMutableTransaction& tx, int& nTx)
{
    nTx = -1;
    try {
        CDataStream ss(vchBlock, SER_NETWORK, PROTOCOL_VERSION | SERIALIZE_TRANSACTION_L1);
        ss.ignore(80); // the L1 block header
        const uint64_t nTxs = ReadCompactSize(ss);
        for (uint64_t i = 0; i < nTxs; i++) {
            L1MutableTransaction txL1;
            ss >> txL1;
            if (txL1.GetHash() == txid) {
                tx = txL1;
                nTx = (int)i;
                return L1TxFetch::OK;
            }
        }
    } catch (const std::exception&) {
        return L1TxFetch::UNDECODABLE;
    }
    return L1TxFetch::FAILED; // not in that block
}

L1BlockTxIndex::L1BlockTxIndex(const std::vector<unsigned char>& vchBlock)
{
    try {
        CDataStream ss(vchBlock, SER_NETWORK, PROTOCOL_VERSION | SERIALIZE_TRANSACTION_L1);
        ss.ignore(80); // the L1 block header
        const uint64_t nTxs = ReadCompactSize(ss);
        for (uint64_t i = 0; i < nTxs; i++) {
            L1MutableTransaction txL1;
            ss >> txL1;
            m_tx.emplace(txL1.GetHash(), std::make_pair((int)i, CMutableTransaction(txL1)));
        }
    } catch (const std::exception&) {
        m_fUndecodable = true;
    }
}

L1TxFetch L1BlockTxIndex::Find(const uint256& txid, CMutableTransaction& tx, int& nTx) const
{
    nTx = -1;
    const auto it = m_tx.find(txid);
    if (it == m_tx.end())
        return m_fUndecodable ? L1TxFetch::UNDECODABLE : L1TxFetch::FAILED;
    tx = it->second.second;
    nTx = it->second.first;
    return L1TxFetch::OK;
}

L1TxFetch ClassifyRawTxBody(std::string body, CMutableTransaction& tx)
{
    while (!body.empty() && (body.back() == '\n' || body.back() == '\r' || body.back() == ' '))
        body.pop_back();

    // A non-hex body is a misbehaving REST server, not an unreadable tx.
    if (body.empty() || !IsHex(body))
        return L1TxFetch::FAILED;

    // An L1 tx, read in the plain Bitcoin layout (with witness
    // if it has one, as DecodeHexTx tries), never FreeBank's own layouts
    const std::vector<unsigned char> vch = ParseHex(body);
    for (const int nVersionFlags : {PROTOCOL_VERSION, PROTOCOL_VERSION | SERIALIZE_TRANSACTION_NO_WITNESS}) {
        CDataStream ss(vch, SER_NETWORK, nVersionFlags | SERIALIZE_TRANSACTION_L1);
        try {
            L1MutableTransaction txL1;
            ss >> txL1;
            if (ss.empty()) {
                tx = txL1;
                return L1TxFetch::OK;
            }
        } catch (const std::exception&) {
        }
    }
    return L1TxFetch::UNDECODABLE;
}


//
// EnforcerL1Client
//

std::function<void(const std::string&, int)> g_fnEnforcerCallSpyForTest;

int EnforcerL1Client::RunEnforcerCall(const std::string& strService, const std::string& strMethod, const std::string& strRequest, bool fStderr, std::string& strOutput,
                                      bool fRetrySafe, int nTimeoutSecs)
{
    if (g_fnEnforcerCallSpyForTest)
        g_fnEnforcerCallSpyForTest(strMethod, nTimeoutSecs);
    if (GetEnforcerTransport() == EnforcerTransport::GRPCURL)
        return RunGrpcurl(strService, strMethod, strRequest, fStderr, strOutput, nTimeoutSecs);

    const std::string strAddr = gArgs.GetArg("-enforceraddr", "127.0.0.1:50051");
    std::string strReply;
    int nStatus = connectClient.Call(strAddr, strService, strMethod, strRequest, nTimeoutSecs, fRetrySafe, strReply);
    // grpcurl sent its error text to stderr: into the output only if fStderr
    if (nStatus == 0 || fStderr)
        strOutput += strReply;
    return nStatus;
}

int EnforcerL1Client::RunGrpcurl(const std::string& strService, const std::string& strMethod, const std::string& strRequest, bool fStderr, std::string& strOutput,
                                 int nTimeoutSecs)
{
    // Requests are built internally from hex strings and integers only; the
    // binary and address come from the node operator's own configuration.
    // (base64 in the withdrawal-bundle payload has no single quote, so the
    // single-quoted -d '...' stays safe.)
    if (strRequest.find('\'') != std::string::npos)
        return -1;

    std::string strBin = GetGrpcurlLocation().strPath;
    std::string strAddr = gArgs.GetArg("-enforceraddr", "127.0.0.1:50051");

    std::string strCommand = BuildGrpcurlCommand(strBin, strRequest, strAddr, strService, strMethod, fStderr, nTimeoutSecs);
    if (strCommand.empty()) {
        LogOnce("grpcurl-badpath", "ERROR Enforcer client: -grpcurlbin path '" + strBin +
            "' contains a double quote and cannot be run; set -grpcurlbin to a plain path\n");
        return -1;
    }

    FILE* pipe = popen(strCommand.c_str(), "r");
    if (!pipe) {
        LogPrintf("ERROR Enforcer client failed to run grpcurl (%s)\n", strMethod);
        return -1;
    }

    // The reply is capped like the Connect
    // transport's (64 MiB); grpcurl's -max-time bounds the time.
    static const size_t MAX_GRPCURL_REPLY = 64 * 1024 * 1024;
    char buffer[4096];
    size_t nRead;
    bool fTooBig = false;
    while ((nRead = fread(buffer, 1, sizeof(buffer), pipe)) > 0) {
        if (strOutput.size() + nRead > MAX_GRPCURL_REPLY) {
            fTooBig = true;
            continue;   // drain, so grpcurl is not killed by SIGPIPE mid-write
        }
        strOutput.append(buffer, nRead);
    }

    int status = pclose(pipe);
    if (fTooBig) {
        LogPrintf("ERROR Enforcer client: grpcurl reply to %s over %u MiB; ignored\n", strMethod, (unsigned)(MAX_GRPCURL_REPLY >> 20));
        return -1;
    }
    if (status == -1 || !WIFEXITED(status))
        return -1;

    // 127 = the shell couldn't find the grpcurl binary at all - that is
    // misconfiguration, not a routine failure, so say so once
    if (WEXITSTATUS(status) == 127)
        LogOnce("grpcurl-missing", "ERROR Enforcer client: grpcurl binary '" + strBin +
            "' not found - the enforcer transport cannot work; install grpcurl, set -grpcurlbin, or drop "
            "-enforcertransport=grpcurl (getmainchaininfo shows where it was looked for)\n");

    return WEXITSTATUS(status);
}

int EnforcerL1Client::CallEnforcerStatus(const std::string& strService, const std::string& strMethod, const std::string& strRequest, std::string& strError)
{
    // stderr is merged into the output: on success the reply is not needed, and
    // on failure grpcurl prints nothing to stdout, so the output is its stderr
    std::string strOutput;
    int nExit = RunEnforcerCall(strService, strMethod, strRequest, true, strOutput);
    if (nExit != 0)
        strError = strOutput;
    return nExit;
}

bool EnforcerL1Client::CallEnforcer(const std::string& strService, const std::string& strMethod, const std::string& strRequest, UniValue& result)
{
    std::string strOutput;
    if (RunEnforcerCall(strService, strMethod, strRequest, false, strOutput) != 0) {
        // Can be enabled for debug -- too noisy (includes routine "block not
        // found" gRPC errors)
        // LogPrintf("ERROR Enforcer client %s failed\n", strMethod);
        return false;
    }

    if (!result.read(strOutput)) {
        LogPrintf("ERROR Enforcer client %s returned unparseable JSON\n", strMethod);
        return false;
    }

    return true;
}

bool EnforcerL1Client::CallValidator(const std::string& strMethod, const std::string& strRequest, UniValue& result)
{
    return CallEnforcer("cusf.mainchain.v1.ValidatorService", strMethod, strRequest, result);
}

bool EnforcerL1Client::CallWallet(const std::string& strMethod, const std::string& strRequest, UniValue& result)
{
    return CallEnforcer("cusf.mainchain.v1.WalletService", strMethod, strRequest, result);
}

bool EnforcerL1Client::GetChainTip(L1BlockHeader& header)
{
    UniValue result(UniValue::VOBJ);
    if (!CallValidator("GetChainTip", "{}", result))
        return false;

    return ParseEnforcerChainTip(result, header);
}

bool EnforcerL1Client::GetBlockHeight(const uint256& hashBlock, int& nHeight)
{
    std::vector<L1BlockHeader> vHeader;
    if (!GetHeaderInfos(hashBlock, 0, vHeader) || vHeader.empty() || vHeader.front().hashBlock != hashBlock)
        return false;
    nHeight = vHeader.front().nHeight;
    return nHeight >= 0;
}

bool EnforcerL1Client::GetBlockTime(const uint256& hashBlock, uint32_t& nTime)
{
    std::vector<L1BlockHeader> vHeader;
    if (!GetHeaderInfos(hashBlock, 0, vHeader) || vHeader.empty() || vHeader.front().hashBlock != hashBlock ||
            vHeader.front().nTime == 0)
        return false;
    nTime = vHeader.front().nTime;
    return true;
}

bool EnforcerL1Client::GetHeaderInfos(const uint256& hashBlock, uint32_t nMaxAncestors, std::vector<L1BlockHeader>& vHeader)
{
    std::string strRequest = "{\"block_hash\": {\"hex\": \"" + hashBlock.ToString() + "\"}";
    if (nMaxAncestors > 0)
        strRequest += ", \"max_ancestors\": " + std::to_string(nMaxAncestors);
    strRequest += "}";

    UniValue result(UniValue::VOBJ);
    if (!CallValidator("GetBlockHeaderInfo", strRequest, result))
        return false;

    return ParseEnforcerHeaderInfos(result, vHeader);
}

void EnforcerL1Client::LogOnce(const std::string& strKey, const std::string& strMessage)
{
    std::lock_guard<std::mutex> lock(mutexLogged);
    if (setLogged.count(strKey))
        return;

    setLogged.insert(strKey);
    LogPrintf("%s", strMessage);
}

void EnforcerL1Client::LogUnimplemented(const std::string& strMethod, const std::string& strReason)
{
    LogOnce(strMethod, "Enforcer client: " + strMethod +
        " is not available on the enforcer transport yet (" + strReason + ")\n");
}

void EnforcerL1Client::LogBundleFailure(const BundleMethod& method, int nExit, const std::string& strError, const std::string& strHint)
{
    // The auto-send in ConnectBlock retries on every block until a call
    // succeeds, so one line per method and exit status is enough
    std::string strDetail = strError.substr(0, 300);
    std::replace(strDetail.begin(), strDetail.end(), '\n', ' ');
    std::string strMethod = std::string(method.pszService) + "/" + method.pszMethod;
    LogOnce("bundle-fail:" + strMethod + ":" + std::to_string(nExit),
        "ERROR Enforcer client: withdrawal bundle not accepted by " + strMethod +
        " (" + EnforcerStatusLabel() + " " + std::to_string(nExit) + ": " + strDetail + ")" + strHint +
        "; retried on every block, logged once per method and exit status\n");
}

bool EnforcerL1Client::BroadcastWithdrawalBundle(const std::string& hex)
{
    // The enforcer expects a BLINDED M6: a ZERO-input tx (the input spending the
    // sidechain CTIP is implied), serialized in LEGACY (non-witness) form. Our
    // chassis bundle carries a null-prevout placeholder input and would be
    // rejected ("Blinded M6 error: Inputs must be empty"), so we strip the inputs
    // and re-serialize without the witness marker (a 0-input tx in the segwit
    // encoding would be misread as a witness marker).
    if (!IsHex(hex))
        return false;

    CMutableTransaction mtx;
    if (!DecodeHexTx(mtx, hex))
        return false;

    mtx.vin.clear();

    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION | SERIALIZE_TRANSACTION_NO_WITNESS);
    ss << CTransaction(mtx);
    std::vector<unsigned char> vch(ss.begin(), ss.end());
    std::string strB64 = EncodeBase64(vch.data(), vch.size());

    std::string strRequest = "{\"sidechain_id\": " + std::to_string(THIS_SIDECHAIN) +
        ", \"transaction\": \"" + strB64 + "\"}";

    // The bundle goes to BlockProducerService/
    // ProposeWithdrawalBundle (enforcer 7958cef and later). The enforcer
    // registers that service with --enable-wallet or with
    // --enable-block-template-server, so it also reaches BitWindow's enforcer,
    // which runs no wallet and so has no WalletService. Enforcers older than
    // 7958cef only have WalletService/BroadcastWithdrawalBundle. Both take the
    // same request and do the same thing: store the bundle in the enforcer's DB
    // (INSERT OR IGNORE), so calling both is harmless. Try the method that last
    // worked; only when the enforcer says it lacks it (Unimplemented) try the
    // other once, and remember that one if it works. A transient failure
    // changes nothing: the next call tries the same method again.
    static const BundleMethod PROPOSE = {"cusf.mainchain.v1.BlockProducerService", "ProposeWithdrawalBundle"};
    static const BundleMethod BROADCAST = {"cusf.mainchain.v1.WalletService", "BroadcastWithdrawalBundle"};

    const bool fViaWallet = fBundleViaWallet.load();
    const BundleMethod& first = fViaWallet ? BROADCAST : PROPOSE;
    const BundleMethod& second = fViaWallet ? PROPOSE : BROADCAST;

    std::string strError;
    int nExit = CallEnforcerStatus(first.pszService, first.pszMethod, strRequest, strError);
    if (nExit != 0) {
        if (ClassifyGrpcurlFailure(nExit, strError) != GrpcurlFailure::UNIMPLEMENTED) {
            LogBundleFailure(first, nExit, strError, "");
            return false;
        }

        std::string strError2;
        int nExit2 = CallEnforcerStatus(second.pszService, second.pszMethod, strRequest, strError2);
        if (nExit2 != 0) {
            std::string strHint;
            if (ClassifyGrpcurlFailure(nExit2, strError2) == GrpcurlFailure::UNIMPLEMENTED)
                strHint = "; the enforcer serves neither ProposeWithdrawalBundle nor BroadcastWithdrawalBundle: "
                    "it needs --enable-wallet or --enable-block-template-server";
            LogBundleFailure(first, nExit, strError, "");
            LogBundleFailure(second, nExit2, strError2, strHint);
            return false;
        }

        fBundleViaWallet = !fViaWallet;
        LogPrintf("Enforcer client: this enforcer does not have %s/%s; withdrawal bundles now go to %s/%s\n",
            first.pszService, first.pszMethod, second.pszService, second.pszMethod);
    }

    // A successful call registers the (blinded) bundle with the enforcer; its
    // block producer then proposes it (M3) and acks it (M4) via generate_blocks
    // / getblocktemplate, driving it to the M6 payout once workscore is reached.
    return true;
}

//
// Mainchain REST client + deposit parsing (enforcer transport deposit path)
//

// RestGet's limits. A block's hex is at most ~8 MB (4 MWU); 64 MB
// leaves room for anything the L1 REST interface serves us.
static const int64_t L1_REST_TIMEOUT_MS = 60 * 1000;
static const size_t L1_REST_MAX_REPLY = 64 * 1024 * 1024;

bool EnforcerL1Client::RestGet(const std::string& strPath, std::string& strBody)
{
    std::string strHostPort = gArgs.GetArg("-mainchainrest", DEFAULT_MAINCHAIN_REST);
    if (strHostPort.empty())
        return false;

    // The same split as enforcerconnect::SplitHostPort, which -mainchainrest's checks already
    // accept: "[v6addr]:port" (brackets stripped for the resolver), "host:port", or a bare host.
    std::string strHost = strHostPort;
    std::string strPort = "8332";
    if (!strHostPort.empty() && strHostPort[0] == '[') {
        const size_t close = strHostPort.find(']');
        if (close == std::string::npos)
            return false;
        strHost = strHostPort.substr(1, close - 1);
        if (close + 1 < strHostPort.size()) {
            if (strHostPort[close + 1] != ':')
                return false;
            strPort = strHostPort.substr(close + 2);
        }
    } else {
        size_t colon = strHostPort.rfind(':');
        if (colon != std::string::npos) {
            strHost = strHostPort.substr(0, colon);
            strPort = strHostPort.substr(colon + 1);
        }
    }

    try {
        boost::asio::io_service io_service;
        tcp::resolver resolver(io_service);
        tcp::resolver::query query(strHost, strPort);
        tcp::resolver::iterator endpoint_iterator = resolver.resolve(query);
        tcp::resolver::iterator end;

        // One deadline for the whole call, connect included: a black-holed
        // path otherwise blocks ~2 min per connect in SYN retries (under
        // cs_main when CreateNewBlock reads a deposit's block).
        const int64_t nDeadline = GetTimeMillis() + L1_REST_TIMEOUT_MS;
        tcp::socket socket(io_service);
        boost::system::error_code error = boost::asio::error::host_not_found;
        while (error && endpoint_iterator != end) {
            socket.close();
            const tcp::endpoint ep = *endpoint_iterator++;
            socket.open(ep.protocol(), error);
            if (error)
                continue;
            socket.non_blocking(true, error);
            if (error)
                continue;
            // The system call, not socket.connect(): boost 1.64's sync connect
            // ignores the non-blocking flag and waits in poll(-1) itself.
            if (::connect(socket.native_handle(), ep.data(), ep.size()) == 0) {
                error = boost::system::error_code();
                break;
            }
            if (errno != EINPROGRESS && errno != EINTR) {
                error = boost::system::error_code(errno, boost::system::system_category());
                continue;
            }
            for (;;) {
                const int64_t nLeft = nDeadline - GetTimeMillis();
                if (nLeft <= 0) {
                    error = boost::asio::error::timed_out;
                    break;
                }
                struct pollfd pfd;
                pfd.fd = socket.native_handle();
                pfd.events = POLLOUT;
                pfd.revents = 0;
                const int r = ::poll(&pfd, 1, (int)std::min<int64_t>(nLeft, 1000));
                if (r < 0) {
                    if (errno == EINTR)
                        continue;
                    error = boost::system::error_code(errno, boost::system::system_category());
                    break;
                }
                if (r == 0)
                    continue;
                int nSoError = 0;
                socklen_t nLen = sizeof(nSoError);
                if (::getsockopt(socket.native_handle(), SOL_SOCKET, SO_ERROR, &nSoError, &nLen) < 0)
                    nSoError = errno;
                error = nSoError ? boost::system::error_code(nSoError, boost::system::system_category())
                                 : boost::system::error_code();
                break;
            }
        }
        if (error) {
            if (error == boost::asio::error::timed_out)
                LogPrintf("L1 REST %s: no connection within %ds; treating the L1 as unreachable\n",
                          strPath, L1_REST_TIMEOUT_MS / 1000);
            throw boost::system::system_error(error);
        }
        // The request is tiny: write it blocking, then read non-blocking.
        socket.non_blocking(false);

        // HTTP/1.0 + Connection: close -> a simple close-delimited body (no
        // chunked-encoding parsing needed)
        boost::asio::streambuf output;
        std::ostream os(&output);
        os << "GET " << strPath << " HTTP/1.0\r\n";
        os << "Host: " << (strHost.find(':') != std::string::npos ? "[" + strHost + "]" : strHost) << "\r\n";   // a v6 literal keeps its brackets here
        os << "Connection: close\r\n\r\n";
        boost::asio::write(socket, output);

        // A deadline and a size cap. CreateNewBlock reads deposits' blocks
        // here under cs_main (block checks never call REST), so an L1 that
        // accepts the connection and then stops answering - a tailnet path
        // dropping packets - would otherwise hold the lock for hours.
        // Non-blocking reads with our own poll(): boost's blocking read_some
        // waits forever in its own poll() whatever SO_RCVTIMEO says.
        socket.non_blocking(true);
        std::string data;
        for (;;) {
            boost::array<char, 8192> buf;
            boost::system::error_code e;
            size_t sz = socket.read_some(boost::asio::buffer(buf), e);
            if (e == boost::asio::error::would_block || e == boost::asio::error::try_again) {
                const int64_t nLeft = nDeadline - GetTimeMillis();
                if (nLeft <= 0) {
                    LogPrintf("L1 REST %s: no complete reply within %ds; treating the L1 as unreachable\n",
                              strPath, L1_REST_TIMEOUT_MS / 1000);
                    return false;
                }
                struct pollfd pfd;
                pfd.fd = socket.native_handle();
                pfd.events = POLLIN;
                pfd.revents = 0;
                if (::poll(&pfd, 1, (int)std::min<int64_t>(nLeft, 1000)) < 0 && errno != EINTR)
                    throw boost::system::system_error(boost::system::error_code(errno, boost::system::system_category()));
                continue;
            }
            data.insert(data.size(), buf.data(), sz);
            if (data.size() > L1_REST_MAX_REPLY) {
                LogPrintf("L1 REST %s: reply over %u bytes; refused\n", strPath, (unsigned)L1_REST_MAX_REPLY);
                return false;
            }
            if (e == boost::asio::error::eof)
                break;
            else if (e)
                throw boost::system::system_error(e);
        }

        size_t sp = data.find(' ');
        if (sp == std::string::npos)
            return false;
        int code = atoi(data.substr(sp + 1, 4).c_str());
        if (code != 200)
            return false;

        size_t bodyStart = data.find("\r\n\r\n");
        if (bodyStart == std::string::npos)
            return false;
        strBody = data.substr(bodyStart + 4);
        return true;
    } catch (std::exception& e) {
        LogPrintf("ERROR Enforcer REST GET %s: %s\n", strPath, e.what());
        return false;
    }
}

/** Hex compares case-insensitively; a pin must not fail on 00AB vs 00ab. */
static bool HexEqualNoCase(const std::string& a, const std::string& b)
{
    if (a.size() != b.size())
        return false;
    for (size_t i = 0; i < a.size(); ++i) {
        if (std::tolower(static_cast<unsigned char>(a[i])) !=
                std::tolower(static_cast<unsigned char>(b[i])))
            return false;
    }
    return true;
}

bool ProbeMainchainRest(std::string& strError, bool* pfIdentityMismatch)
{
    if (pfIdentityMismatch) *pfIdentityMismatch = false;
    EnforcerL1Client client;
    std::string strBody;
    if (!client.RestGet("/rest/chaininfo.json", strBody) || strBody.empty()) {
        strError = strprintf("mainchain REST endpoint %s did not answer /rest/chaininfo.json",
                             gArgs.GetArg("-mainchainrest", DEFAULT_MAINCHAIN_REST));
        return false;
    }

    // L1 IDENTITY PIN. Reachability alone is not identity: a REST endpoint that
    // answers is not necessarily the L1 this node's history was built against.
    // A second freebankd on the DEFAULT -mainchainrest would silently BMM
    // against whatever mainchain answers there, and everything would look
    // healthy: a probe satisfied by any mainchain reply proves nothing.
    //
    // NOTE the pinned fields. `chain` alone catches signet-vs-mainnet but NOT
    // signet-vs-signet, and the
    // genesis hash catches neither: Core's signet genesis is HARDCODED and does
    // not derive from the challenge, so two custom signets share it byte for
    // byte (verified on these two chains). The `signetchallenge` IS the network
    // identity for signet, and it is already in this same response.
    UniValue info;
    if (!info.read(strBody) || !info.isObject()) {
        strError = "mainchain REST /rest/chaininfo.json was unparseable";
        return false;
    }

    // Record the L1 family for mainchain-address decoding. Read from the
    // L1 itself, never from configuration, so every node following this L1
    // derives the same withdrawal-destination prefix (bundle build/validate).
    {
        const UniValue& chainName = find_value(info, "chain");
        g_fMainchainMainFamily = chainName.isStr() && chainName.get_str() == "main";
        g_fMainchainFamilyKnown = true;
    }

    const std::string strWantChain = gArgs.GetArg("-mainchainchain", "");
    if (!strWantChain.empty()) {
        const UniValue& chain = find_value(info, "chain");
        if (!chain.isStr() || chain.get_str() != strWantChain) {
            strError = strprintf("mainchain identity mismatch: -mainchainchain=%s but %s reports "
                                 "chain=%s. Refusing to start against the wrong L1.",
                                 strWantChain, gArgs.GetArg("-mainchainrest", DEFAULT_MAINCHAIN_REST),
                                 chain.isStr() ? chain.get_str() : "(absent)");
            if (pfIdentityMismatch) *pfIdentityMismatch = true;
            return false;
        }
    }

    const std::string strWantChallenge = gArgs.GetArg("-mainchainchallenge", "");
    if (!strWantChallenge.empty()) {
        const UniValue& chal = find_value(info, "signet_challenge");
        if (!chal.isStr() || !HexEqualNoCase(chal.get_str(), strWantChallenge)) {
            strError = strprintf("mainchain identity mismatch: -mainchainchallenge=%s but %s "
                                 "reports signet_challenge=%s. This is a DIFFERENT signet - "
                                 "refusing to start against the wrong L1.",
                                 strWantChallenge,
                                 gArgs.GetArg("-mainchainrest", DEFAULT_MAINCHAIN_REST),
                                 chal.isStr() ? chal.get_str() : "(absent)");
            if (pfIdentityMismatch) *pfIdentityMismatch = true;
            return false;
        }
    }

    // FORKNET / MAINNET-FAMILY PIN. A chain=main L1 (eCash alphanet, beta,
    // mainnet, or real Bitcoin) carries no signet_challenge, so the challenge
    // pin cannot exist there - and `chain` alone cannot tell alphanet from
    // Bitcoin mainnet or from next month's beta forknet: they are byte-identical
    // below the fork height. The block hash AT a height on the active chain is
    // the discriminator (for alphanet, the fork block itself). A node still
    // syncing below the pinned height is NOT a mismatch - report not-ready and
    // let init's retry window run.
    const std::string strWantPin = MainchainBlockPinArg();
    if (!strWantPin.empty()) {
        int nPinHeight = 0;
        uint256 hashPin;
        if (!ParseMainchainBlockPin(strWantPin, nPinHeight, hashPin)) {
            strError = strprintf("-mainchainblockpin=%s is malformed (expected <height>:<64-hex blockhash>)",
                                 strWantPin);
            if (pfIdentityMismatch) *pfIdentityMismatch = true;
            return false;
        }
        const UniValue& blocks = find_value(info, "blocks");
        int nBlocks = 0;
        if (blocks.isNum() && !JsonInt32(blocks, nBlocks)) {
            strError = strprintf("mainchain %s reports an unreadable block height (%s)",
                                 gArgs.GetArg("-mainchainrest", DEFAULT_MAINCHAIN_REST), blocks.getValStr());
            return false;
        }
        if (blocks.isNum() && nBlocks < nPinHeight) {
            strError = strprintf("mainchain %s is at height %d, below the pinned height %d - still syncing",
                                 gArgs.GetArg("-mainchainrest", DEFAULT_MAINCHAIN_REST),
                                 nBlocks, nPinHeight);
            return false;
        }
        std::string strHashBody;
        if (!client.RestGet("/rest/blockhashbyheight/" + std::to_string(nPinHeight) + ".json", strHashBody)
                || strHashBody.empty()) {
            strError = strprintf("mainchain REST endpoint %s did not answer /rest/blockhashbyheight/%d.json",
                                 gArgs.GetArg("-mainchainrest", DEFAULT_MAINCHAIN_REST), nPinHeight);
            return false;
        }
        UniValue hashInfo;
        const UniValue& got = (hashInfo.read(strHashBody) && hashInfo.isObject())
                                  ? find_value(hashInfo, "blockhash") : NullUniValue;
        if (!got.isStr() || uint256S(got.get_str()) != hashPin) {
            strError = strprintf("mainchain identity mismatch: -mainchainblockpin pins block %s at height %d "
                                 "but %s reports %s. This is a DIFFERENT chain (wrong forknet, or real "
                                 "mainnet) - refusing to start against the wrong L1.",
                                 hashPin.ToString(), nPinHeight,
                                 gArgs.GetArg("-mainchainrest", DEFAULT_MAINCHAIN_REST),
                                 got.isStr() ? got.get_str() : "(absent)");
            if (pfIdentityMismatch) *pfIdentityMismatch = true;
            return false;
        }
    }
    return true;
}

std::string ChainNameFromEnforcerChainInfo(const UniValue& response)
{
    if (!response.isObject())
        return "";
    const UniValue& network = find_value(response, "network");
    std::string strName;
    int nNetwork = 0;
    if (network.isStr()) {
        strName = network.get_str();
    } else if (JsonInt32(network, nNetwork)) {
        // proto enum Network (cusf/mainchain/v1/validator.proto)
        switch (nNetwork) {
        case 2: strName = "NETWORK_MAINNET"; break;
        case 3: strName = "NETWORK_REGTEST"; break;
        case 4: strName = "NETWORK_SIGNET"; break;
        case 5: strName = "NETWORK_TESTNET"; break;
        }
    }
    if (strName == "NETWORK_MAINNET") return "main";
    if (strName == "NETWORK_TESTNET") return "test";
    if (strName == "NETWORK_SIGNET") return "signet";
    if (strName == "NETWORK_REGTEST") return "regtest";
    return "";
}

bool ProbeMainchainEnforcerOnly(std::string& strError, bool* pfIdentityMismatch)
{
    if (pfIdentityMismatch) *pfIdentityMismatch = false;
    const std::string strAddr = gArgs.GetArg("-enforceraddr", "127.0.0.1:50051");
    EnforcerL1Client client;

    UniValue info(UniValue::VOBJ);
    if (!client.CallValidator("GetChainInfo", "{}", info)) {
        strError = strprintf("the enforcer at %s did not answer GetChainInfo", strAddr);
        return false;
    }
    const std::string strChain = ChainNameFromEnforcerChainInfo(info);
    if (strChain.empty()) {
        strError = strprintf("the enforcer at %s did not say which network it follows", strAddr);
        return false;
    }

    const std::string strWantChain = gArgs.GetArg("-mainchainchain", "");
    if (!strWantChain.empty() && strChain != strWantChain) {
        strError = strprintf("mainchain identity mismatch: -mainchainchain=%s but the enforcer at %s follows %s. "
                             "Refusing to start against the wrong L1.", strWantChain, strAddr, strChain);
        if (pfIdentityMismatch) *pfIdentityMismatch = true;
        return false;
    }

    // A signet is told apart by its challenge, which only the eCash node's
    // REST reports
    if (!gArgs.GetArg("-mainchainchallenge", "").empty()) {
        strError = "-mainchainchallenge needs -mainchainrest=<host:port> (the enforcer does not report a signet's challenge)";
        if (pfIdentityMismatch) *pfIdentityMismatch = true;
        return false;
    }

    const std::string strWantPin = MainchainBlockPinArg();
    if (!strWantPin.empty()) {
        int nPinHeight = 0;
        uint256 hashPin;
        if (!ParseMainchainBlockPin(strWantPin, nPinHeight, hashPin)) {
            strError = strprintf("-mainchainblockpin=%s is malformed (expected <height>:<64-hex blockhash>)", strWantPin);
            if (pfIdentityMismatch) *pfIdentityMismatch = true;
            return false;
        }
        L1BlockHeader tip;
        if (!client.GetChainTip(tip)) {
            strError = strprintf("the enforcer at %s did not answer GetChainTip", strAddr);
            return false;
        }
        if (tip.nHeight < nPinHeight) {
            strError = strprintf("the enforcer at %s is at height %d, below the pinned height %d - still syncing",
                                 strAddr, tip.nHeight, nPinHeight);
            return false;
        }
        // The enforcer answers an unknown hash with an empty reply: past the
        // pinned height that is a different chain, not "not ready"
        UniValue hdr(UniValue::VOBJ);
        if (!client.CallValidator("GetBlockHeaderInfo", "{\"block_hash\": {\"hex\": \"" + hashPin.ToString() + "\"}}", hdr)) {
            strError = strprintf("the enforcer at %s did not answer GetBlockHeaderInfo", strAddr);
            return false;
        }
        std::vector<L1BlockHeader> vHeader;
        ParseEnforcerHeaderInfos(hdr, vHeader);
        if (vHeader.empty() || vHeader.front().hashBlock != hashPin || vHeader.front().nHeight != nPinHeight) {
            strError = strprintf("mainchain identity mismatch: -mainchainblockpin pins block %s at height %d, which "
                                 "the enforcer at %s %s. This is a DIFFERENT chain - refusing to start against the "
                                 "wrong L1.", hashPin.ToString(), nPinHeight, strAddr,
                                 vHeader.empty() ? std::string("does not have")
                                                 : strprintf("has at height %d", vHeader.front().nHeight));
            if (pfIdentityMismatch) *pfIdentityMismatch = true;
            return false;
        }
        // That the pin is on the enforcer's main chain is checked by the main
        // block cache walk, every time it passes the pin height
    }

    // The L1 family from the L1's own answer, as ProbeMainchainRest does,
    // once every check above passed. It decides how withdrawal addresses
    // decode, so it is set once (the first pass, at init) and never changes
    // while the node runs: a later answer that would change it is another L1.
    static std::atomic<int> nFamilySet{-1};
    const int nFamily = strChain == "main" ? 1 : 0;
    int nExpected = -1;
    if (nFamilySet.compare_exchange_strong(nExpected, nFamily)) {
        g_fMainchainMainFamily = nFamily == 1;
        g_fMainchainFamilyKnown = true;
    } else if (nExpected != nFamily) {
        strError = strprintf("mainchain identity mismatch: the enforcer at %s now follows %s, a different L1 family "
                             "than at startup", strAddr, strChain);
        if (pfIdentityMismatch) *pfIdentityMismatch = true;
        return false;
    }
    return true;
}

bool ParseEnforcerChainInfo(const UniValue& response, EnforcerSettings& settings)
{
    settings = EnforcerSettings();
    if (!response.isObject())
        return false;
    const UniValue& c = find_value(response, "bip300Constants");
    if (!c.isObject())
        return false;
    const std::pair<const char*, uint32_t*> fields[] = {
        {"withdrawalBundleMaxAge", &settings.nBundleMaxAge},
        {"withdrawalBundleInclusionThreshold", &settings.nBundleThreshold},
        {"usedSidechainSlotProposalMaxAge", &settings.nUsedSlotMaxAge},
        {"usedSidechainSlotActivationThreshold", &settings.nUsedSlotThreshold},
        {"unusedSidechainSlotProposalMaxAge", &settings.nUnusedSlotMaxAge},
        {"unusedSidechainSlotActivationThreshold", &settings.nUnusedSlotThreshold},
        {"activationHeight", &settings.nActivationHeight},
    };
    for (const auto& f : fields) {
        const UniValue& v = find_value(c, f.first);
        if (v.isNull())
            continue; // proto3: zero
        int64_t nValue;
        if (!JsonInt64(v, nValue) || nValue < 0 || nValue > std::numeric_limits<uint32_t>::max())
            return false;
        *f.second = (uint32_t)nValue;
    }
    return true;
}

std::string CompareEnforcerSettings(int nForkHeight, const EnforcerSettings& got)
{
    // An enforcer with no preset for this network reports 0 (the eCash mainnet
    // preset is not published yet): nothing to compare then.
    if (got.nActivationHeight != 0 && (int64_t)got.nActivationHeight != nForkHeight)
        return strprintf("its BIP300/301 activation height is %u, not the pinned fork height %d", got.nActivationHeight, nForkHeight);
    if (got.nActivationHeight == 0 && (nForkHeight == 967680 || nForkHeight == 963648))
        return strprintf("it reports no BIP300/301 activation height; this network's is %d (--network-preset)", nForkHeight);

    // The enforcer's presets (lib/types.rs Thresholds, 73d239a)
    EnforcerSettings want;
    const auto Want = [&](uint32_t nMaxAge, uint32_t nThreshold, uint32_t nUnusedMaxAge, uint32_t nUnusedThreshold) {
        want.nBundleMaxAge = want.nUsedSlotMaxAge = nMaxAge;
        want.nBundleThreshold = want.nUsedSlotThreshold = nThreshold;
        want.nUnusedSlotMaxAge = nUnusedMaxAge;
        want.nUnusedSlotThreshold = nUnusedThreshold;
    };
    if (nForkHeight == 967680)      // betanet: mainnet's, unused slots at 51%
        Want(26300, 13150, 2016, 1008);
    else if (nForkHeight == 963648) // alphanet: hours-scale
        Want(144, 72, 36, 30);
    else
        return "";
    if (got.nBundleMaxAge != want.nBundleMaxAge || got.nBundleThreshold != want.nBundleThreshold ||
            got.nUsedSlotMaxAge != want.nUsedSlotMaxAge || got.nUsedSlotThreshold != want.nUsedSlotThreshold ||
            got.nUnusedSlotMaxAge != want.nUnusedSlotMaxAge || got.nUnusedSlotThreshold != want.nUnusedSlotThreshold)
        return strprintf("its BIP300 thresholds (bundle %u of %u, used slot %u of %u, unused slot %u of %u) are not "
                         "this network's (bundle %u of %u, used slot %u of %u, unused slot %u of %u)",
                         got.nBundleThreshold, got.nBundleMaxAge, got.nUsedSlotThreshold, got.nUsedSlotMaxAge,
                         got.nUnusedSlotThreshold, got.nUnusedSlotMaxAge, want.nBundleThreshold, want.nBundleMaxAge,
                         want.nUsedSlotThreshold, want.nUsedSlotMaxAge, want.nUnusedSlotThreshold, want.nUnusedSlotMaxAge);
    return "";
}

bool IsLocalOrPrivateL1Address(const std::string& strHostPort)
{
    std::string strHost = strHostPort;
    const size_t nColon = strHost.rfind(':');
    if (nColon != std::string::npos && strHost.find(']') == std::string::npos && strHost.find(':') == nColon)
        strHost = strHost.substr(0, nColon);          // v4:port
    else if (!strHost.empty() && strHost[0] == '[' && strHost.find(']') != std::string::npos)
        strHost = strHost.substr(1, strHost.find(']') - 1); // [v6]:port
    if (strHost == "localhost")
        return true;
    CNetAddr addr;
    if (!LookupHost(strHost.c_str(), addr, false /* fAllowLookup */))
        return false;
    return addr.IsLocal() || addr.IsRFC1918() || addr.IsRFC6598() || addr.IsRFC4193();
}

bool ParseMainchainBlockPin(const std::string& strPin, int& nHeight, uint256& hashBlock)
{
    const size_t nColon = strPin.find(':');
    if (nColon == std::string::npos || nColon == 0 || nColon + 1 >= strPin.size())
        return false;
    const std::string strHeight = strPin.substr(0, nColon);
    const std::string strHash = strPin.substr(nColon + 1);
    for (char c : strHeight)
        if (!std::isdigit(static_cast<unsigned char>(c)))
            return false;
    if (strHeight.size() > 9)
        return false;                              // > 999,999,999 is not a real height
    if (strHash.size() != 64 || !IsHex(strHash))
        return false;
    nHeight = std::atoi(strHeight.c_str());
    hashBlock = uint256S(strHash);
    return true;
}

EnforcerIdentity ClassifyEnforcerIdentity(bool fEnfTipOK, int nEnfTipHeight,
                                          bool fRestOK, int nRestTipHeight,
                                          bool fMemberQueryOK, bool fEnfTipOnRestChain,
                                          int nStaleWarnDepth, bool* pfStale,
                                          std::string& strDetail)
{
    if (pfStale) *pfStale = false;

    // Any read we could not obtain = NOT-READY, never a mismatch. Keeping
    // "couldn't check" strictly separate from "wrong chain" is the whole point:
    // a mismatch refuses startup, so it must be a POSITIVE disagreement, never
    // the absence of an answer.
    if (!fEnfTipOK) {
        strDetail = "enforcer GetChainTip unavailable (down, unreachable at -enforceraddr, grpcurl missing, or unsynced)";
        return ENFORCER_IDENTITY_NOTREADY;
    }
    if (nEnfTipHeight < 1) {
        strDetail = "enforcer at genesis only (still syncing headers)";
        return ENFORCER_IDENTITY_NOTREADY;
    }
    if (!fRestOK) {
        strDetail = "mainchain REST tip height unavailable";
        return ENFORCER_IDENTITY_NOTREADY;
    }

    // Staleness is a WARN, not a refuse: a frozen-but-correct enforcer's tip is
    // still a block on the REST active chain (MATCH below). Surface it; do not
    // brick on it. (Computed before the membership verdict so a stale MATCH
    // still carries the flag.)
    if (pfStale && nStaleWarnDepth > 0 && nEnfTipHeight < nRestTipHeight - nStaleWarnDepth)
        *pfStale = true;

    if (!fMemberQueryOK) {
        strDetail = "mainchain REST membership query failed";
        return ENFORCER_IDENTITY_NOTREADY;
    }

    if (fEnfTipOnRestChain) {
        strDetail = strprintf("enforcer tip @%d is on the challenge-pinned REST node's active chain",
                              nEnfTipHeight);
        return ENFORCER_IDENTITY_MATCH;
    }

    strDetail = strprintf("enforcer tip @%d is NOT on the challenge-pinned REST node's active chain "
                          "(a different L1, or an abandoned fork)", nEnfTipHeight);
    return ENFORCER_IDENTITY_MISMATCH;
}

EnforcerIdentity ProbeEnforcerIdentity(std::string& strError, bool* pfStale)
{
    EnforcerL1Client client;

    // 1. Enforcer chain tip (gRPC ValidatorService/GetChainTip).
    L1BlockHeader enfTip;
    bool fEnfTipOK = client.GetChainTip(enfTip);
    int nEnfTip = fEnfTipOK ? enfTip.nHeight : -1;

    // 2. REST tip height, from the SAME node the REST identity pin validated.
    bool fRestOK = false;
    int nRestTip = -1;
    std::string strBody;
    if (client.RestGet("/rest/chaininfo.json", strBody) && !strBody.empty()) {
        UniValue info;
        if (info.read(strBody) && info.isObject()) {
            const UniValue& blocks = find_value(info, "blocks");
            if (JsonInt32(blocks, nRestTip))
                fRestOK = true;
        }
    }

    // 3. Membership: is the enforcer's tip a block on the REST node's ACTIVE
    //    chain? /rest/headers/1/<hash> returns that one header iff it is on the
    //    active chain (chainActive.Contains), else an EMPTY but HTTP-200 body -
    //    so RestGet succeeds either way and the empty-vs-present distinction is
    //    an unambiguous "not on my chain" rather than a transport error.
    bool fMemberOK = false, fMember = false;
    if (fEnfTipOK) {
        std::string strHdr;
        if (client.RestGet("/rest/headers/1/" + enfTip.hashBlock.ToString() + ".hex", strHdr)) {
            fMemberOK = true;
            while (!strHdr.empty() && (strHdr.back() == '\n' || strHdr.back() == '\r' || strHdr.back() == ' '))
                strHdr.pop_back();
            if (strHdr.empty()) {
                fMember = false; // present-but-empty == not on the active chain
            } else if (IsHex(strHdr)) {
                // Belt-and-braces: confirm the returned header really IS the
                // enforcer tip (guards a misbehaving REST from a false MATCH).
                // This is a MAINCHAIN header: 80 bytes (version, prev, merkle,
                // time, bits, nonce), hash = SHA256d over the 80 bytes. It must
                // NOT be deserialized as the sidechain's CBlockHeader (which has
                // a different layout and no nBits/nNonce): read that way, this
                // probe would report NOT-READY on every network, so the gRPC pin
                // would never verify and its refuse path would be unreachable.
                const std::vector<unsigned char> raw = ParseHex(strHdr);
                if (raw.size() == 80) {
                    fMember = (Hash(raw.begin(), raw.end()) == enfTip.hashBlock);
                } else {
                    fMemberOK = false; // not an 80-byte header == couldn't check, not a mismatch
                }
            } else {
                fMemberOK = false; // unexpected non-hex body == couldn't check
            }
        }
    }

    std::string strDetail;
    EnforcerIdentity r = ClassifyEnforcerIdentity(fEnfTipOK, nEnfTip, fRestOK, nRestTip,
                                                  fMemberOK, fMember, 20, pfStale, strDetail);
    strError = strDetail;
    return r;
}

bool EnforcerL1Client::RestGetBlock(const uint256& hashBlock, std::vector<unsigned char>& vchBlock)
{
    vchBlock.clear();
    std::string body;
    if (!RestGet("/rest/block/" + hashBlock.ToString() + ".hex", body))
        return false;
    while (!body.empty() && (body.back() == '\n' || body.back() == '\r' || body.back() == ' '))
        body.pop_back();
    if (body.empty() || !IsHex(body))
        return false;
    vchBlock = ParseHex(body);
    return true;
}

bool EnforcerL1Client::RestGetBlockTxids(const uint256& hashBlock, std::vector<uint256>& vTxid)
{
    vTxid.clear();

    std::string body;
    if (!RestGet("/rest/block/notxdetails/" + hashBlock.ToString() + ".json", body))
        return false;

    UniValue obj;
    if (!obj.read(body) || !obj.isObject())
        return false;

    const UniValue& tx = find_value(obj, "tx");
    if (!tx.isArray())
        return false;

    for (size_t i = 0; i < tx.size(); i++) {
        if (!tx[i].isStr())
            return false;
        vTxid.push_back(uint256S(tx[i].get_str()));
    }
    return true;
}

// One enforcer Deposit event, flattened. output.address is a Hex of the ASCII
// bytes of the sidechain address string (== the jsonrpc strdest, verified
// live), so we decode it back to the string. value_sats is what the deposit
// added to the treasury, and it is what the record credits (DEPOSITS_664_SPEC
// R1): with L2L #664 the treasury outputs a deposit spends can be merges, which
// no record holds, so the delta cannot be computed here. hashLastDeposit /
// nLastBurnIndex are not used: records do not form a chain (DEPOSITS_664_SPEC
// R2), so "everything after the last record" is not "everything new".
TreasuryScan ScanTreasuryChanges(const L1PegEvents& events, int nLastRecordedPos,
                                 const std::function<int(const uint256&)>& fnMainchainPos,
                                 const std::function<bool(const uint256&)>& fnBelowDepositStart,
                                 std::vector<TreasuryChange>& vOut)
{
    // Every change to the treasury in running-number order, deposits and bundle payouts together
    // (they share the counter; with #664 the deposits of one L1 block share a number, so the sort is stable:
    // deposits before payouts, each in the enforcer's order). A payout's M6 is the tx the enforcer sends with its
    // "paid" event. A deposit with an empty address is kept (recorded and paid to no one).
    // A paid event below the deposit start (the chain before's) is skipped. One that can't be used - no running
    // number, no M6, or an M6 that won't decode - is skipped if it is at or before the newest recorded change (history
    // already processed); only a NEW one fails the whole batch closed, so one old payout can't stop every new deposit.
    vOut.clear();
    const auto Processed = [&](const uint256& hashBlock) {
        const int nPos = fnMainchainPos(hashBlock);
        return nPos >= 0 && nLastRecordedPos >= 0 && nPos <= nLastRecordedPos;
    };
    for (const L1DepositEvent& ev : events.vDeposit) {
        TreasuryChange c;
        c.nSequence = ev.nSequence;
        c.pDeposit = &ev;
        c.txid = ev.outpoint.hash;
        vOut.push_back(c);
    }
    for (const L1WithdrawalEvent& ev : events.vWithdrawal) {
        if (ev.status != 'S')
            continue;
        if (fnBelowDepositStart(ev.hashMainBlock))
            continue;
        if (!ev.fHaveSequence || ev.vchTx.empty()) {
            if (Processed(ev.hashMainBlock)) {
                LogPrintf("Enforcer client: a \"paid\" event for m6id %s without its running number or M6, in an L1 "
                          "block at or before the newest recorded treasury change: already processed, skipped\n",
                          ev.m6id.ToString());
                continue;
            }
            LogPrintf("ERROR Enforcer client: a \"paid\" event for m6id %s without its running number or M6 (batch failed closed)\n",
                      ev.m6id.ToString());
            vOut.clear();
            return TreasuryScan::FAIL_CLOSED;
        }
        L1MutableTransaction mtxM6;
        try {
            CDataStream ss(ev.vchTx, SER_NETWORK, PROTOCOL_VERSION);
            ss >> mtxM6;
        } catch (const std::exception&) {
            if (Processed(ev.hashMainBlock)) {
                LogPrintf("Enforcer client: the M6 of m6id %s does not decode, in an L1 block at or before the newest "
                          "recorded treasury change: already processed, skipped\n", ev.m6id.ToString());
                continue;
            }
            LogPrintf("ERROR Enforcer client: the M6 of m6id %s does not decode (batch failed closed)\n", ev.m6id.ToString());
            vOut.clear();
            return TreasuryScan::FAIL_CLOSED;
        }
        TreasuryChange c;
        c.nSequence = ev.nSequence;
        c.pPaid = &ev;
        c.txid = mtxM6.GetHash();
        vOut.push_back(c);
    }
    std::stable_sort(vOut.begin(), vOut.end(), [](const TreasuryChange& a, const TreasuryChange& b) { return a.nSequence < b.nSequence; });
    return TreasuryScan::OK;
}

static std::atomic<uint64_t> g_nUpdateDepositsHistoryRows{0};

uint64_t UpdateDepositsHistoryRowsRead()
{
    return g_nUpdateDepositsHistoryRows.load();
}

std::vector<SidechainDeposit> EnforcerL1Client::UpdateDeposits(const uint256& hashLastDeposit, const uint32_t nLastBurnIndex)
{
    std::vector<SidechainDeposit> incoming;

    if (gArgs.GetArg("-mainchainrest", DEFAULT_MAINCHAIN_REST).empty()) {
        LogUnimplemented("UpdateDeposits", "set -mainchainrest=<host:port> to enable enforcer deposit crediting");
        return incoming;
    }

    // The treasury's changes in the window (m_hashPegWindowStart), else over the whole L1 history; the ones
    // already recorded are dropped below by their outpoint, before their L1 block is read.
    L1BlockHeader tip;
    if (!GetChainTip(tip))
        return incoming;
    // MP1-6: cs_main only around the sidechain's tip and DB reads, never across an L1 read (GetPegEvents, RestGetBlock).
    // The builder calls this before its LOCK2 and holds no lock; the window mutex comes first and serialises callers.
    std::lock_guard<std::mutex> lockWindow(m_csPegWindow);
    uint256 hashSideTip;
    uint256 hashStart;
    {
        LOCK(cs_main);   // chainActive, mapBlockIndex
        hashSideTip = chainActive.Tip() ? chainActive.Tip()->GetBlockHash() : uint256();
        hashStart = m_hashPegWindowStart;
        if (!hashStart.IsNull()) {
            const BlockMap::const_iterator mi = mapBlockIndex.find(m_hashPegWindowSideTip);
            const CBlockIndex* pindexWindow = mi != mapBlockIndex.end() ? mi->second : nullptr;
            if (!pindexWindow || !chainActive.Contains(pindexWindow) || bmmCache.GetMainchainBlockHeight(hashStart) < 0)
                hashStart.SetNull();   // a FreeBank or L1 reorg since: read everything again
        }
    }
    const uint256 hashWindowFound = m_hashPegWindowStart;
    m_hashPegWindowStart.SetNull();   // set again only by a call that completes
    L1PegEvents events;
    if (GetPegEvents(hashStart, tip.hashBlock, events) != L1Answer::YES) {
        LogPrintf("Enforcer client: UpdateDeposits: no answer for the peg events in (%s, %s]; no new deposits this time\n",
                  hashStart.IsNull() ? "the start" : hashStart.ToString(), tip.hashBlock.ToString());
        return incoming;
    }

    // Every change to the treasury in running-number order,
    // deposits and bundle payouts together (they share the counter; with
    // #664 the deposits of one L1 block share a number, so the sort is stable:
    // deposits before payouts, each in the enforcer's order). A payout's
    // M6 is the tx the enforcer sends with its "paid" event. A deposit with an
    // empty address is kept; it is recorded and paid to no one.
    // The decision (which changes, which skipped, when to fail closed) is ScanTreasuryChanges, a pure function.
    // The newest recorded change is the HIGHEST L1 position of any recorded deposit, not the last one written: a
    // deposit recorded out of L1 order (an older one included after newer ones) would move the point back, and old
    // malformed paid events would then fail the batch closed and stall deposits.
    // In a window, the newest recorded change is the larger of the last call's (the recorded set only grew
    // since: the FreeBank tip it was taken at is still on the active chain) and any recorded change the window shows
    // (everything recorded since was a change in the window). Only the whole-history read can scan the DB, when the
    // highest recorded deposit's mark doesn't hold (LastRecordedDepositPos).
    int nLastRecordedPos = -1;
    std::vector<TreasuryChange> vChange;
    std::vector<SidechainDeposit> vRecord;
    std::vector<uint256> vTxid;
    std::vector<bool> vRecorded;
    {
        // The recorded set read here is the one at hashSideTip, which the window's bookkeeping assumes: a block
        // connected or disconnected since the window was read gives no new deposits this time (the next call
        // reads the whole history). cs_main is released before the L1 blocks are read.
        LOCK(cs_main);
        if ((chainActive.Tip() ? chainActive.Tip()->GetBlockHash() : uint256()) != hashSideTip) {
            // The window as this call found it, as if the call had not run: the next call checks it against its own
            // tip (a FreeBank or L1 reorg since drops it there)
            m_hashPegWindowStart = hashWindowFound;
            LogPrintf("Enforcer client: UpdateDeposits: the FreeBank tip moved while the L1 was asked; no new deposits this time\n");
            return incoming;
        }
        if (!psidechaintree) {
        } else if (hashStart.IsNull()) {
            // From the highest recorded deposit's mark when it holds, else from every row (counted)
            uint64_t nRows = 0;
            nLastRecordedPos = psidechaintree->LastRecordedDepositPos(hashSideTip, &nRows);
            g_nUpdateDepositsHistoryRows += nRows;
        } else {
            nLastRecordedPos = m_nPegWindowRecordedPos;
            for (const L1DepositEvent& ev : events.vDeposit)
                if (psidechaintree->HaveDepositOutpoint(ev.outpoint))
                    nLastRecordedPos = std::max(nLastRecordedPos, bmmCache.GetMainchainBlockHeight(ev.hashMainBlock));
            for (const L1WithdrawalEvent& ev : events.vWithdrawal) {
                if (ev.status != 'S' || ev.vchTx.empty())
                    continue;
                L1MutableTransaction mtxM6;
                try {
                    CDataStream ss(ev.vchTx, SER_NETWORK, PROTOCOL_VERSION);
                    ss >> mtxM6;
                } catch (const std::exception&) {
                    continue;
                }
                if (psidechaintree->HaveDepositOutpoint(COutPoint(mtxM6.GetHash(), 0)))
                    nLastRecordedPos = std::max(nLastRecordedPos, bmmCache.GetMainchainBlockHeight(ev.hashMainBlock));
            }
        }
        if (ScanTreasuryChanges(events, nLastRecordedPos,
                                [](const uint256& h) { return bmmCache.GetMainchainBlockHeight(h); },
                                [](const uint256& h) { return L1BlockBelowDepositStart(h); }, vChange) != TreasuryScan::OK)
            return incoming;

        // Each change as a record (without its tx yet)
        for (const TreasuryChange& c : vChange) {
            SidechainDeposit deposit;
            deposit.nSidechain = THIS_SIDECHAIN;
            if (c.pDeposit) {
                deposit.strDest = std::string(c.pDeposit->vchAddress.begin(), c.pDeposit->vchAddress.end());
                deposit.nBurnIndex = c.pDeposit->outpoint.n;
                deposit.hashMainchainBlock = c.pDeposit->hashMainBlock;
            } else {
                deposit.strDest = SIDECHAIN_WITHDRAWAL_BUNDLE_RETURN_DEST;
                deposit.nBurnIndex = 0; // into_m6 puts the treasury change at vout[0]
                deposit.hashMainchainBlock = c.pPaid->hashMainBlock;
            }
            vTxid.push_back(c.txid);
            vRecord.push_back(deposit);
        }
        // The recorded test, before the reads; one recorded by a block connected during them is left out by
        // the builder's own test under its lock (here it only widens the next window)
        vRecorded.resize(vRecord.size());
        for (size_t i = 0; i < vRecord.size(); i++)
            vRecorded[i] = psidechaintree && psidechaintree->HaveDepositOutpoint(COutPoint(vTxid[i], vRecord[i].nBurnIndex));
    }

    // The new ones (outpoint not recorded yet, DEPOSITS_664_SPEC R3), each tx read from its own
    // L1 block (which also shows it is there). All or nothing: one failure
    // gives no new deposits this time, and the builder builds without them.
    // The last block read is kept: the changes come in L1 order, and since
    // #664 one L1 block often holds several deposits (one block, not all of
    // them: a mainnet backlog's blocks would not fit in memory).
    uint256 hashBlockHeld;
    std::unique_ptr<L1BlockTxIndex> pBlockHeld;   // its txs, read once
    // The oldest change still pending (not recorded, not below the deposit start, able to fit a block), for the
    // next window's start; one whose L1 position isn't known leaves no window (the whole history next time)
    int nPendingPos = INT_MAX;
    bool fWindowKnown = true;
    for (size_t i = 0; i < vRecord.size(); i++) {
        SidechainDeposit& deposit = vRecord[i];
        if (vRecorded[i])
            continue;
        // A treasury change below the chain's deposit start belongs to
        // the chain that ran before; it is never recorded here, so skip it before reading its L1 block (else every
        // template reads them all again, and one unreadable old block would stop every new deposit).
        if (L1BlockBelowDepositStart(deposit.hashMainchainBlock)) {
            static std::atomic<bool> fLogged{false};
            if (!fLogged.exchange(true))
                LogPrintf("Enforcer client: treasury changes below L1 height %d (the first: %s) belong to the chain that ran "
                          "before this one's deposit start: skipped\n", Params().GetConsensus().nDepositStartL1Height,
                          vTxid[i].ToString());
            continue;
        }
        int nTx = -1;
        if (hashBlockHeld != deposit.hashMainchainBlock) {
            std::vector<unsigned char> vchBlock;
            hashBlockHeld = RestGetBlock(deposit.hashMainchainBlock, vchBlock) ? deposit.hashMainchainBlock : uint256();
            pBlockHeld.reset(new L1BlockTxIndex(vchBlock));
        }
        if (hashBlockHeld != deposit.hashMainchainBlock || !pBlockHeld ||
                pBlockHeld->Find(vTxid[i], deposit.dtx, nTx) != L1TxFetch::OK) {
            LogPrintf("ERROR Enforcer client: treasury change %s (number %u): could not read it from its L1 block %s (batch failed closed)\n",
                      vTxid[i].ToString(), vChange[i].nSequence, deposit.hashMainchainBlock.ToString());
            return std::vector<SidechainDeposit>();
        }
        deposit.nTx = nTx;
        // The record needs the tx's id and outputs, not its witness (the txid
        // does not cover it): a depositor could pad the witness until the
        // record no longer fits a block, stopping every later deposit.
        for (CTxIn& in : deposit.dtx.vin)
            in.scriptWitness.SetNull();
        if (deposit.nBurnIndex >= deposit.dtx.vout.size()) {
            LogPrintf("ERROR Enforcer client: treasury change %s: output %u out of range (batch failed closed)\n",
                      vTxid[i].ToString(), deposit.nBurnIndex);
            return std::vector<SidechainDeposit>();
        }
        // What it credits (DEPOSITS_664_SPEC R1, R4): the enforcer's increment for a deposit,
        // nothing for a withdrawal return
        deposit.amtUserPayout = vChange[i].pDeposit ? vChange[i].pDeposit->nValue : CAmount(0);
        incoming.push_back(deposit);
        // Pending unless this node's templates can never hold it (DepositNeverFitsTemplate, the builder's own
        // test: a MAX_BLOCK_WEIGHT test here would let one ~90 kB standard deposit pin the window for good)
        if (!DepositNeverFitsTemplate(deposit)) {
            const int nPos = bmmCache.GetMainchainBlockHeight(deposit.hashMainchainBlock);
            if (nPos < 0)
                fWindowKnown = false;
            else
                nPendingPos = std::min(nPendingPos, nPos);
        }
    }

    // The next window. Its start (exclusive) is the parent of the oldest pending change's L1 block, or, with
    // none pending, the block PEG_WINDOW_TIP_MARGIN under the tip (a shallow L1 reorg stays inside the window).
    // GetMainchainBlockHeight(h) is the list position of h's parent, so GetMainBlockHashesFrom(pos, 1) is the parent.
    static const int PEG_WINDOW_TIP_MARGIN = 6;
    const int nTipPos = bmmCache.GetMainchainBlockHeight(tip.hashBlock);
    std::vector<uint256> vStart;
    if (fWindowKnown && nTipPos >= 0) {
        const int nStartPos = nPendingPos != INT_MAX ? nPendingPos : std::max(0, nTipPos + 1 - PEG_WINDOW_TIP_MARGIN);
        if (bmmCache.GetMainBlockHashesFrom(nStartPos, 1, vStart) && !vStart[0].IsNull()) {
            m_hashPegWindowStart = vStart[0];
            m_hashPegWindowSideTip = hashSideTip;
            m_nPegWindowRecordedPos = nLastRecordedPos;
        }
    }
    return incoming;
}

bool EnforcerL1Client::VerifyDeposit(const uint256& hashMainBlock, const uint256& txid, const int nTx)
{
    // Byte-identical to the jsonrpc verifydeposit: confirm the deposit tx sits
    // at index nTx of the named mainchain block (block.vtx[nTx].GetHash()==txid).
    // Fail closed if REST is unavailable or the index is out of range.
    if (gArgs.GetArg("-mainchainrest", DEFAULT_MAINCHAIN_REST).empty()) {
        LogUnimplemented("VerifyDeposit", "set -mainchainrest=<host:port>");
        return false;
    }

    std::vector<uint256> vTxid;
    if (!RestGetBlockTxids(hashMainBlock, vTxid))
        return false;

    if (nTx < 0 || (size_t)nTx >= vTxid.size())
        return false;

    return vTxid[nTx] == txid;
}

// BMM answers fetched ahead, during a sync. A block check asks the
// enforcer whether L1 block E carries the bid, then for E's header time: two
// calls, one after another, for every block (three with the tip check), which
// over a slow link is most of a fresh sync. Both calls take max_ancestors, so one pair of
// calls answers for up to BMM_AHEAD_BATCH L1 blocks: from E up our list of L1
// main-chain blocks. Same answers: what an L1 block commits and its header
// time never change for its hash, and only blocks the enforcer has (a
// commitment record, a header that is our list's block at that height) are
// kept. A block near our list's tip (a node in step with eCash) is asked one
// at a time.
namespace {
struct BmmAhead {
    bool fCommitment;
    uint256 hashCommitment;
    uint32_t nTime;
};
std::mutex g_csBmmAhead;
std::map<uint256, BmmAhead> g_mapBmmAhead;
std::atomic<int64_t> g_nBmmAheadFailed{0};
static const size_t BMM_AHEAD_BATCH = 1000;
static const size_t MAX_BMM_AHEAD = 20000;

bool LookupBmmAhead(const uint256& hashMainBlock, BmmAhead& answer)
{
    std::lock_guard<std::mutex> lock(g_csBmmAhead);
    auto it = g_mapBmmAhead.find(hashMainBlock);
    if (it == g_mapBmmAhead.end())
        return false;
    answer = it->second;
    return true;
}
} // namespace

bool EnforcerL1Client::FetchBmmAhead(const uint256& hashMainBlock)
{
    // A batch that failed is not tried again for a minute: each block would
    // pay for the failed batch and then its own calls
    if (GetTime() - g_nBmmAheadFailed.load() < 60)
        return false;

    size_t nPos = 0, nPosAgain = 0;
    if (!bmmCache.GetMainBlockPositions(hashMainBlock, hashMainBlock, nPos, nPosAgain))
        return false;
    const int nCached = bmmCache.GetCachedBlockCount();
    if (nCached <= 0 || nPos + 2 > (size_t)(nCached - 1))
        return false;
    const size_t nEnd = std::min<size_t>(nCached - 1, nPos + BMM_AHEAD_BATCH - 1);
    std::vector<uint256> vList; // oldest first, [0] == hashMainBlock
    if (!bmmCache.GetMainBlockHashesFrom(nPos, nEnd - nPos + 1, vList) || vList.empty() || vList.front() != hashMainBlock)
        return false;
    const uint256 hashEnd = vList.back();
    const uint32_t nAncestors = nEnd - nPos;

    const std::string strRequest = "{\"block_hash\": {\"hex\": \"" + hashEnd.ToString() + "\"}, \"sidechain_id\": " +
        std::to_string(THIS_SIDECHAIN) + ", \"max_ancestors\": " + std::to_string(nAncestors) + "}";
    UniValue result(UniValue::VOBJ);
    std::vector<std::pair<bool, uint256>> vCommitment;
    std::vector<L1BlockHeader> vHeader;
    if (!CallValidator("GetBmmHStarCommitment", strRequest, result) || !ParseEnforcerBmmCommitments(result, vCommitment) ||
            !GetHeaderInfos(hashEnd, nAncestors, vHeader)) {
        g_nBmmAheadFailed = GetTime();
        LogPrintf("Enforcer client: BMM answers for L1 blocks %s..%s in one batch failed; one at a time for a minute\n",
                  hashMainBlock.ToString(), hashEnd.ToString());
        return false;
    }

    // Newest first, both from the enforcer's walk down from hashEnd; each
    // header must be our list's block at that height
    const size_t n = std::min({vCommitment.size(), vHeader.size(), vList.size()});
    std::vector<std::pair<uint256, BmmAhead>> vNew;
    for (size_t i = 0; i < n; i++) {
        const uint256& hashOurs = vList[vList.size() - 1 - i];
        if (vHeader[i].hashBlock != hashOurs || vHeader[i].nTime == 0)
            break;
        vNew.push_back({hashOurs, {vCommitment[i].first, vCommitment[i].second, vHeader[i].nTime}});
    }
    if (vNew.empty())
        return false;
    // The enforcer's walk can stop short of hashMainBlock (blocks it has no
    // record for): keep what came, and ask one at a time for a minute rather
    // than pay for a batch per block
    const bool fReached = vNew.back().first == hashMainBlock;
    if (!fReached)
        g_nBmmAheadFailed = GetTime();

    std::lock_guard<std::mutex> lock(g_csBmmAhead);
    if (g_mapBmmAhead.size() + vNew.size() > MAX_BMM_AHEAD)
        g_mapBmmAhead.clear();
    for (const auto& entry : vNew)
        g_mapBmmAhead[entry.first] = entry.second;
    LogPrint(BCLog::NET, "Enforcer client: BMM answers for %u L1 blocks from %s, in one batch%s\n", vNew.size(),
             hashMainBlock.ToString(), fReached ? "" : " (short of it)");
    return fReached;
}

bool EnforcerL1Client::VerifyBMM(const uint256& hashMainBlock, const uint256& hashBMM, uint256& txid, uint32_t& nTime)
{
    BmmAhead ahead;
    if (LookupBmmAhead(hashMainBlock, ahead) || (FetchBmmAhead(hashMainBlock) && LookupBmmAhead(hashMainBlock, ahead))) {
        if (!ahead.fCommitment || ahead.hashCommitment != hashBMM)
            return false;
        nTime = ahead.nTime;
        txid.SetNull();
        LogPrintf("Enforcer client found BMM for h*: %s\n", hashBMM.ToString());
        return true;
    }

    std::string strRequest = "{\"block_hash\": {\"hex\": \"" + hashMainBlock.ToString() +
        "\"}, \"sidechain_id\": " + std::to_string(THIS_SIDECHAIN) + "}";

    UniValue result(UniValue::VOBJ);
    if (!CallValidator("GetBmmHStarCommitment", strRequest, result))
        return false;

    bool fBlockFound = false;
    bool fHaveCommitment = false;
    uint256 hashCommitment;
    if (!ParseEnforcerBmmCommitment(result, fBlockFound, fHaveCommitment, hashCommitment))
        return false;

    if (!fBlockFound || !fHaveCommitment || hashCommitment != hashBMM)
        return false;

    // The sidechain block header copies the mainchain block time
    std::vector<L1BlockHeader> vHeader;
    if (!GetHeaderInfos(hashMainBlock, 0, vHeader) || vHeader.empty() || vHeader.front().hashBlock != hashMainBlock)
        return false;

    nTime = vHeader.front().nTime;

    // The enforcer exposes the commitment itself, not the mainchain txid
    // carrying it; callers only log the txid.
    txid.SetNull();

    LogPrintf("Enforcer client found BMM for h*: %s\n", hashBMM.ToString());
    return true;
}

L1Client::Commitment EnforcerL1Client::ReadBmmCommitment(const uint256& hashMainBlock, uint256& hashCommitment)
{
    hashCommitment.SetNull();

    BmmAhead ahead;
    if (LookupBmmAhead(hashMainBlock, ahead) || (FetchBmmAhead(hashMainBlock) && LookupBmmAhead(hashMainBlock, ahead))) {
        if (!ahead.fCommitment)
            return Commitment::NONE;
        hashCommitment = ahead.hashCommitment;
        return Commitment::COMMITTED;
    }

    std::string strRequest = "{\"block_hash\": {\"hex\": \"" + hashMainBlock.ToString() +
        "\"}, \"sidechain_id\": " + std::to_string(THIS_SIDECHAIN) + "}";

    UniValue result(UniValue::VOBJ);
    if (!CallValidator("GetBmmHStarCommitment", strRequest, result))
        return Commitment::UNKNOWN;

    bool fBlockFound = false;
    bool fHaveCommitment = false;
    if (!ParseEnforcerBmmCommitment(result, fBlockFound, fHaveCommitment, hashCommitment))
        return Commitment::UNKNOWN;

    if (!fBlockFound)
        return Commitment::NOT_FOUND;

    return fHaveCommitment ? Commitment::COMMITTED : Commitment::NONE;
}

uint256 EnforcerL1Client::SendBMMRequest(const uint256& hashBMM, const uint256& hashBlockMain, int nHeight, CAmount amount, bool& fNotSent)
{
    fNotSent = false;
    m_fLastBidConflict = false;
    // WalletService/CreateBmmCriticalDataTransaction. Builds, funds (from the
    // enforcer wallet), signs and broadcasts the BMM request in one call.
    if (amount == CAmount(0))
        amount = DEFAULT_CRITICAL_DATA_AMOUNT;

    // Divergences from the JSON-RPC twin:
    //  - value_sats is an integer of SATS, not a ValueFromAmount decimal string.
    //  - critical_hash is ConsensusHex (internal byte order) - h* is a merkle
    //    root, so encode with ConsensusHexFromUint256, NOT ToString().
    //  - prev_bytes is the FULL mainchain tip hash (display order / ReverseHex);
    //    the enforcer hard-rejects anything but the current tip, so we do NOT
    //    truncate to the last 4 bytes the way the drivechain RPC does.
    std::string strRequest =
        "{\"sidechain_id\": " + std::to_string(THIS_SIDECHAIN) +
        ", \"value_sats\": " + std::to_string(amount) +
        ", \"height\": " + std::to_string(nHeight) +
        ", \"critical_hash\": {\"hex\": \"" + ConsensusHexFromUint256(hashBMM) + "\"}" +
        ", \"prev_bytes\": {\"hex\": \"" + hashBlockMain.ToString() + "\"}}";

    // Fails (non-zero status) on: stale prev_bytes (not the tip),
    // inactive sidechain, or a wallet / broadcast error (e.g. unfunded).
    // The enforcer has no AlreadyExists for a second bid on the same tip:
    // one bid per tip is freebankd's own rule (RefreshBMM's
    // StorePrevBlockBMMCreated). A txid back does not prove the L1 mempool
    // took the bid either - the enforcer only pushes it to its P2P peers.
    // It broadcasts before it replies, so a failure without a definite
    // refusal (a timeout, a broadcast error) may still have sent the bid:
    // fNotSent is set only for a refusal (GrpcurlBMMRequestNotSent).
    // stderr is merged into the output, for that classification.
    std::string strOutput;
    // Not retry-safe: a resent request could place a second bid
    int nExit = RunEnforcerCall("cusf.mainchain.v1.WalletService", "CreateBmmCriticalDataTransaction", strRequest, true, strOutput,
                                /*fRetrySafe=*/false);
    if (nExit != 0) {
        fNotSent = GrpcurlBMMRequestNotSent(nExit, strOutput);
        m_fLastBidConflict = !fNotSent && GrpcurlBMMRequestOwnNodeConflict(nExit, strOutput);
        std::string strDetail = strOutput.substr(0, 300);
        std::replace(strDetail.begin(), strDetail.end(), '\n', ' ');
        LogPrintf("ERROR Enforcer client: BMM request failed (%s %d: %s); %s\n", EnforcerStatusLabel(), nExit, strDetail,
            fNotSent ? "no bid was sent" :
            m_fLastBidConflict ? "the L1 node refused it as a conflict with another bid from this wallet; the next refresh resends it" :
                                 "the bid may have gone out");
        return uint256();
    }

    UniValue result(UniValue::VOBJ);
    std::string strTxid;
    if (!result.read(strOutput) || !GetHexField(find_value(result, "txid"), strTxid)) {
        LogPrintf("ERROR Enforcer client: BMM request answered without a readable txid; the bid may have gone out\n");
        return uint256();
    }

    uint256 txid = uint256S(strTxid);
    if (!txid.IsNull())
        LogPrintf("Enforcer client created BMM request. TXID: %s\n", txid.ToString());

    return txid;
}

bool EnforcerL1Client::GetCTIP(std::pair<uint256, uint32_t>& ctip)
{
    std::string strRequest = "{\"sidechain_number\": " + std::to_string(THIS_SIDECHAIN) + "}";

    UniValue result(UniValue::VOBJ);
    if (!CallValidator("GetCtip", strRequest, result))
        return false;

    uint256 txid;
    uint32_t n = 0;
    if (!ParseEnforcerCtip(result, txid, n))
        return false;

    ctip = std::make_pair(txid, n);
    return true;
}

bool EnforcerL1Client::GetAverageFees(int nBlocks, int nStartHeight, CAmount& nAverageFees)
{
    LogUnimplemented("GetAverageFees", "no enforcer equivalent; informational only");
    return false;
}

bool EnforcerL1Client::GetBlockCount(int& nBlocks)
{
    L1BlockHeader header;
    if (!GetChainTip(header))
        return false;

    nBlocks = header.nHeight;
    return true;
}

bool EnforcerL1Client::GetWorkScore(const uint256& hash, int& nWorkScore)
{
    // No enforcer equivalent: the enforcer surfaces discrete WithdrawalBundleEvents
    // (Submitted/Succeeded/Failed), not a running ACK workscore. GetWorkScore is
    // GUI-display only (qt/sidechainpage.cpp) - consensus/the miner do not use it -
    // so leaving it unavailable is harmless on a headless node.
    LogUnimplemented("GetWorkScore", "no enforcer workscore concept; GUI-only, not consensus");
    return false;
}

bool EnforcerL1Client::ListWithdrawalBundleStatus(std::vector<uint256>& vHashWithdrawalBundle)
{
    // Double-propose guard for CreateWithdrawalBundleTx (block-template path
    // only; replication never calls it): true iff L1 is STILL tracking
    // (proposed, not yet paid or expired) a bundle on this slot - the legacy
    // listwithdrawalstatus semantics. Counting every Submitted event ever
    // seen instead would answer true forever once the first bundle was
    // proposed, and no second bundle could be created. Any pending bundle
    // blocks, ours or foreign: an m6id cannot tell a foreign bundle from one of
    // ours broadcast from an orphaned branch carrying the same withdrawals.
    // NB the returned hashes are enforcer m6ids (blinded txids), not chassis
    // bundle hashes; do not match them against chassis hashes.
    // Only the recent events (FetchWithdrawalEvents fRecent): the builder asks on every template once a bundle
    // has ever been made, and a bundle the L1 still tracks was proposed within its max age.
    std::vector<L1WithdrawalEvent> vEvents;
    if (!FetchWithdrawalEvents(vEvents, true /* fRecent */)) {
        // Fail CLOSED: an unreachable or timed-out enforcer must not read as
        // "nothing pending". It only delays a proposal to
        // a later block; with the events unreadable HaveSpent/HaveFailed fail
        // too, so the chassis would keep the previous bundle CREATED anyway.
        LogOnce("bundle-guard-fetch", "Enforcer client: could not fetch L1 withdrawal events; "
            "not proposing a withdrawal bundle until L1 state is readable\n");
        return true;
    }

    return L1StillTracksWithdrawalBundle(vEvents, vHashWithdrawalBundle);
}

bool EnforcerL1Client::GetBlockHash(int nHeight, uint256& hashBlock)
{
    // The enforcer indexes by block hash, not height: walk back from the tip
    // in batched ancestor chunks until the requested height. Steady-state
    // callers ask for heights at or near the tip; deep walks only happen on
    // a cold header-cache sync.
    L1BlockHeader tip;
    if (!GetChainTip(tip))
        return false;

    if (nHeight < 0 || nHeight > tip.nHeight)
        return false;

    if (nHeight == tip.nHeight) {
        hashBlock = tip.hashBlock;
        return true;
    }

    uint256 hashCursor = tip.hashBlock;
    int nCursor = tip.nHeight;
    while (nCursor > nHeight) {
        uint32_t nWant = std::min(nCursor - nHeight, 1000);

        std::vector<L1BlockHeader> vHeader;
        if (!GetHeaderInfos(hashCursor, nWant, vHeader))
            return false;

        // Newest-first: [0] is the cursor block itself
        for (const L1BlockHeader& header : vHeader) {
            if (header.nHeight == nHeight) {
                hashBlock = header.hashBlock;
                return true;
            }
        }

        // Continue from the oldest returned header; require progress
        const L1BlockHeader& oldest = vHeader.back();
        if (oldest.nHeight >= nCursor)
            return false;

        hashCursor = oldest.hashBlock;
        nCursor = oldest.nHeight;
    }

    return false;
}

bool EnforcerL1Client::GetAncestorHashes(const uint256& hashBlock, int nHeight, uint32_t nMax, std::vector<uint256>& vHash)
{
    // The enforcer indexes by hash, so a batch of ancestors is a single call:
    // ask for the cursor block plus its (nMax - 1) ancestors.
    vHash.clear();
    if (nMax == 0)
        return true;

    std::vector<L1BlockHeader> vHeader;
    if (!GetHeaderInfos(hashBlock, nMax - 1, vHeader))
        return false;

    // Newest-first, [0] == hashBlock. Stop at genesis rather than trusting the
    // caller's count.
    for (const L1BlockHeader& header : vHeader) {
        vHash.push_back(header.hashBlock);
        if (header.nHeight == 0)
            break;
    }

    return !vHash.empty();
}

namespace {
/** A windowed GetTwoWayPegData whose end is at most this many L1 blocks above its start keeps the 15 s default; a longer
 *  window gets ENFORCER_WHOLE_HISTORY_TIMEOUT. A bundle's outcome window starts at the L1 block of the FreeBank block
 *  that created the bundle, so it grows with however long the bundle waits to be proposed, plus its vote: no preset
 *  bounds it. */
const int ENFORCER_SHORT_WINDOW_BLOCKS = 144;

/** The timeout, in seconds, of a GetTwoWayPegData call whose ends sit at nStartHeight and nEndHeight in the node's L1
 *  list (-1: not in the list; a null start, the whole history, is never in it). An end not in the list, or a start
 *  above the end, gets the long timeout. It sets only how long the caller waits, never an answer. */
int PegEventsCallTimeout(int nStartHeight, int nEndHeight)
{
    if (nStartHeight < 0 || nEndHeight < nStartHeight || nEndHeight - nStartHeight > ENFORCER_SHORT_WINDOW_BLOCKS)
        return ENFORCER_WHOLE_HISTORY_TIMEOUT;
    return enforcerconnect::DEFAULT_CALL_TIMEOUT;
}
} // namespace

L1Answer EnforcerL1Client::GetPegEvents(const uint256& hashStart, const uint256& hashEnd, L1PegEvents& events)
{
    events = L1PegEvents();
    const std::string strRequest = "{\"sidechain_id\": " + std::to_string(THIS_SIDECHAIN) +
        ", \"start_block_hash\": {\"hex\": \"" + hashStart.ToString() + "\"}" +
        ", \"end_block_hash\": {\"hex\": \"" + hashEnd.ToString() + "\"}}";

    std::string strOutput;
    // The wait grows with the window: a bundle's outcome window (GetBundleOutcomeOnL1, asked by ConnectBlock's mark check
    // and the builder) runs from the bundle's creating L1 block, and a timeout there is UNKNOWN, retried at every block,
    // so a fixed 15 s would stall the node at the marked block once its enforcer needs longer. Both heights come from one
    // snapshot of the list, read before the call (the cache lock is not held across it). The cost: on a long window a
    // hung enforcer holds the caller, often under cs_main, up to ENFORCER_WHOLE_HISTORY_TIMEOUT per call instead of 15 s,
    // the trade the whole-history read already makes.
    int nStartHeight = -1, nEndHeight = -1;
    if (!hashStart.IsNull())   // null: the whole history
        bmmCache.GetMainchainBlockHeights(hashStart, hashEnd, nStartHeight, nEndHeight);
    const int nTimeout = PegEventsCallTimeout(nStartHeight, nEndHeight);
    if (RunEnforcerCall("cusf.mainchain.v1.ValidatorService", "GetTwoWayPegData", strRequest, true, strOutput,
                        true /* fRetrySafe */, nTimeout) != 0) {
        const L1Answer answer = ClassifyPegEventsError(strOutput);
        LogPrint(BCLog::NET, "Enforcer client: GetTwoWayPegData (%s, %s] %s: %s\n", hashStart.ToString(), hashEnd.ToString(),
                 answer == L1Answer::NO ? "no" : "can't tell", strOutput);
        return answer;
    }

    UniValue result(UniValue::VOBJ);
    if (!result.read(strOutput) || !ParsePegEvents(result, events)) {
        events = L1PegEvents();
        LogPrintf("Enforcer client: GetTwoWayPegData (%s, %s]: a reply we cannot fully read (can't tell)\n",
                  hashStart.ToString(), hashEnd.ToString());
        return L1Answer::UNKNOWN;
    }
    return L1Answer::YES;
}

EnforcerSettingsCheck CheckEnforcerSettings(std::string& strError)
{
    int nForkHeight = 0;
    uint256 hashPin;
    // The pin in force, built-in included (an explicit -mainchainblockpin wins)
    if (!ParseMainchainBlockPin(MainchainBlockPinArg(), nForkHeight, hashPin))
        return EnforcerSettingsCheck::OK;
    EnforcerL1Client client;
    UniValue result(UniValue::VOBJ);
    EnforcerSettings settings;
    if (!client.CallValidator("GetChainInfo", "{}", result) || !ParseEnforcerChainInfo(result, settings)) {
        strError = "the enforcer did not answer GetChainInfo";
        return EnforcerSettingsCheck::NOTREADY;
    }
    strError = CompareEnforcerSettings(nForkHeight, settings);
    return strError.empty() ? EnforcerSettingsCheck::OK : EnforcerSettingsCheck::MISMATCH;
}

bool EnforcerL1Client::IsBehindItsNode(std::string& strWhy)
{
    if (gArgs.GetArg("-mainchainrest", DEFAULT_MAINCHAIN_REST).empty())
        return false;
    L1BlockHeader tip;
    if (!GetChainTip(tip))
        return false;
    std::string strBody;
    UniValue info;
    if (!RestGet("/rest/chaininfo.json", strBody) || !info.read(strBody) || !info.isObject())
        return false;
    const UniValue& blocks = find_value(info, "blocks");
    int nBlocks;
    if (!JsonInt32(blocks, nBlocks) || nBlocks <= (int)tip.nHeight)
        return false;
    strWhy = strprintf("the enforcer's eCash tip (%d) is behind its eCash node's (%d); no bid until it catches up",
                       tip.nHeight, nBlocks);
    return true;
}

std::atomic<int> g_nPegBundleWindow{PEG_BUNDLE_WINDOW_DEFAULT};

bool EnforcerL1Client::FetchWithdrawalEvents(std::vector<L1WithdrawalEvent>& vEvents, bool fRecent)
{
    L1BlockHeader tip;
    if (!GetChainTip(tip))
        return false;

    // With fRecent, start PEG_BUNDLE_WINDOW L1 blocks under the tip. A bundle the L1 still tracks was proposed
    // within its max age (the enforcer's presets: at most 26,300), so its "proposed" event is in the window; a "paid"
    // or "failed" event whose proposal fell outside it is ignored (PendingM6idsFromEvents only erases what it saw
    // proposed). If our list of L1 blocks doesn't reach that far, the whole history.
    uint256 hashStart;
    if (fRecent) {
        const int nWindow = g_nPegBundleWindow.load();
        const int nTipPos = bmmCache.GetMainchainBlockHeight(tip.hashBlock);
        std::vector<uint256> vStart;
        if (nTipPos + 1 - nWindow > 0 &&
                bmmCache.GetMainBlockHashesFrom(nTipPos + 1 - nWindow, 1, vStart) && !vStart[0].IsNull())
            hashStart = vStart[0];
    }
    std::string strRequest = "{\"sidechain_id\": " + std::to_string(THIS_SIDECHAIN) +
        (hashStart.IsNull() ? std::string() : ", \"start_block_hash\": {\"hex\": \"" + hashStart.ToString() + "\"}") +
        ", \"end_block_hash\": {\"hex\": \"" + tip.hashBlock.ToString() + "\"}}";

    // The same GetTwoWayPegData call as UpdateDeposits' (GetPegEvents), which can span the whole L1 history, so it
    // gets the same 60 s timeout: at the 15 s default a long L1 history times out, and bundles would never be proposed
    // (or stay CREATED once paid or failed). The withdrawal-status parser is the lenient one on purpose: it must not
    // drop a whole reply over a deposit field the status track doesn't use.
    std::string strOutput;
    if (RunEnforcerCall("cusf.mainchain.v1.ValidatorService", "GetTwoWayPegData", strRequest, false, strOutput,
                        true /* fRetrySafe */, ENFORCER_WHOLE_HISTORY_TIMEOUT) != 0)
        return false;
    UniValue result(UniValue::VOBJ);
    if (!result.read(strOutput)) {
        LogPrintf("ERROR Enforcer client GetTwoWayPegData returned unparseable JSON\n");
        return false;
    }
    return ParseEnforcerWithdrawalEvents(result, vEvents);
}

// Map a chassis bundle hash (the bundle txid, dummy input included - the
// value committed in sidechain blocks and passed to the status queries) to
// the enforcer's m6id: the txid of the SAME bundle with its inputs stripped.
// The enforcer's compute_m6id is compute_txid() of the zero-input BlindedM6
// (bip300301_enforcer lib/types.rs), and a txid is the hash of the
// no-witness serialization on both sides, so stripping vin is the whole map.
char BundleOutcome(const std::vector<L1WithdrawalEvent>& vEvents, const uint256& m6id)
{
    char cLast = 0;
    for (const L1WithdrawalEvent& ev : vEvents) {
        if (ev.m6id != m6id)
            continue;
        if (ev.status == 'S')
            return 'S';
        cLast = ev.status;
    }
    return cLast;
}

uint256 BundleM6id(const CTransaction& txBundle)
{
    CMutableTransaction mtx(txBundle);
    mtx.vin.clear();
    return L1MutableTransaction(mtx).GetHash(); // the L1 layout, as the enforcer hashes it
}

static bool BlindedM6IdForBundle(const uint256& hashBundle, uint256& m6id)
{
    if (!psidechaintree)
        return false;

    SidechainWithdrawalBundle bundle;
    if (!psidechaintree->GetWithdrawalBundle(hashBundle, bundle))
        return false;

    m6id = BundleM6id(bundle.tx);
    return true;
}

bool EnforcerL1Client::HaveSpentWithdrawalBundle(const uint256& hash)
{
    // "Spent" == the bundle's M6 payout succeeded on the mainchain. Translate
    // the chassis bundle hash to the enforcer m6id before matching events; an
    // unknown bundle fails closed.
    uint256 m6id;
    if (!BlindedM6IdForBundle(hash, m6id))
        return false;

    std::vector<L1WithdrawalEvent> vEvents;
    if (!FetchWithdrawalEvents(vEvents))
        return false;

    for (const L1WithdrawalEvent& e : vEvents) {
        if (e.status == 'S' && e.m6id == m6id)
            return true;
    }
    return false;
}

bool EnforcerL1Client::HaveFailedWithdrawalBundle(const uint256& hash)
{
    // Same chassis-hash -> m6id translation as HaveSpentWithdrawalBundle.
    uint256 m6id;
    if (!BlindedM6IdForBundle(hash, m6id))
        return false;

    std::vector<L1WithdrawalEvent> vEvents;
    if (!FetchWithdrawalEvents(vEvents))
        return false;

    for (const L1WithdrawalEvent& e : vEvents) {
        if (e.status == 'F' && e.m6id == m6id)
            return true;
    }
    return false;
}

//
// Transport selection
//

bool IsValidL1Transport(const std::string& strTransport)
{
    return strTransport == "jsonrpc" || strTransport == "enforcer";
}

bool IsValidEnforcerTransport(const std::string& strTransport)
{
    return strTransport == "connect" || strTransport == "grpcurl";
}

EnforcerTransport GetEnforcerTransport()
{
    // Read per call (a string compare next to a network round trip), so the
    // unit tests can switch transports with ForceSetArg
    return gArgs.GetArg("-enforcertransport", DEFAULT_ENFORCER_TRANSPORT) == "grpcurl" ?
        EnforcerTransport::GRPCURL : EnforcerTransport::CONNECT;
}

std::string EnforcerStatusLabel()
{
    return GetEnforcerTransport() == EnforcerTransport::GRPCURL ? "grpcurl exit" : "connect status";
}

std::string BuildGrpcurlCommand(const std::string& strBin, const std::string& strRequest, const std::string& strAddr, const std::string& strService, const std::string& strMethod, bool fStderr, int nMaxTime)
{
    if (strBin.find('"') != std::string::npos)
        return "";
    return "\"" + strBin + "\" -plaintext -max-time " + std::to_string(nMaxTime) + " -d '" + strRequest + "' " +
        strAddr + " " + strService + "/" + strMethod + (fStderr ? " 2>&1" : " 2>/dev/null");
}

static const char* const GRPCURL_EXTRA_DIRS[] = {"/opt/homebrew/bin", "/usr/local/bin"};

/** PATH's entries in order. An empty entry means the current directory to the shell; it is
 *  dropped here, as a daemon's working directory means nothing. */
static std::vector<std::string> SplitPathEnv(const std::string& strPathEnv)
{
    std::vector<std::string> vDir;
    size_t nStart = 0;
    while (nStart <= strPathEnv.size()) {
        size_t nEnd = strPathEnv.find(':', nStart);
        if (nEnd == std::string::npos)
            nEnd = strPathEnv.size();
        if (nEnd > nStart)
            vDir.push_back(strPathEnv.substr(nStart, nEnd - nStart));
        nStart = nEnd + 1;
    }
    return vDir;
}

static std::string JoinPath(const std::string& strDir, const std::string& strName)
{
    return strDir + (strDir.back() == '/' ? "" : "/") + strName;
}

GrpcurlLocation FindGrpcurl(const std::string& strPathEnv, const std::string& strExeDir,
                            const std::function<bool(const std::string&)>& fnIsExecutable)
{
    GrpcurlLocation loc;
    loc.strPath = "grpcurl";

    auto tryDir = [&](const std::string& strDir, const std::string& strSource) {
        if (loc.fFound || strDir.empty())
            return;
        const std::string strCandidate = JoinPath(strDir, "grpcurl");
        if (fnIsExecutable(strCandidate)) {
            loc.strPath = strCandidate;
            loc.strSource = strSource;
            loc.fFound = true;
        }
    };

    for (const std::string& strDir : SplitPathEnv(strPathEnv))
        tryDir(strDir, "PATH");
    // Next to freebankd (a bundle can ship it there), then where Homebrew puts
    // it: a macOS GUI launch has PATH=/usr/bin:/bin:/usr/sbin:/sbin only.
    tryDir(strExeDir, "next to freebankd");
    for (const char* pszDir : GRPCURL_EXTRA_DIRS)
        tryDir(pszDir, pszDir);

    return loc;
}

static bool IsExecutableFile(const std::string& strPath)
{
    struct stat st;
    return stat(strPath.c_str(), &st) == 0 && S_ISREG(st.st_mode) && access(strPath.c_str(), X_OK) == 0;
}

/** The directory holding the running executable, or "" if unknown. */
static std::string ExecutableDir()
{
    std::string strExe;
#ifdef __APPLE__
    char buf[PATH_MAX];
    uint32_t nSize = sizeof(buf);
    if (_NSGetExecutablePath(buf, &nSize) == 0) {
        char bufReal[PATH_MAX];
        strExe = realpath(buf, bufReal) ? bufReal : buf;
    }
#else
    char buf[PATH_MAX];
    ssize_t n = readlink("/proc/self/exe", buf, sizeof(buf) - 1);
    if (n > 0)
        strExe = std::string(buf, n);
#endif
    size_t nSlash = strExe.rfind('/');
    return nSlash == std::string::npos ? "" : strExe.substr(0, nSlash);
}

// How long a failed lookup is kept before the next call looks again, so a
// grpcurl installed after startup is picked up without a restart.
static const int64_t GRPCURL_MISS_RETRY_SECONDS = 30;

GrpcurlLocation GetGrpcurlLocation()
{
    static std::mutex mutexCache;
    static GrpcurlLocation cache;
    static int64_t nCacheTime = 0;
    static std::string strLogged;

    std::lock_guard<std::mutex> lock(mutexCache);

    GrpcurlLocation loc;
    if (gArgs.IsArgSet("-grpcurlbin")) {
        // The operator's choice is used as given; only "found" is judged here.
        loc.strPath = gArgs.GetArg("-grpcurlbin", "grpcurl");
        loc.strSource = "-grpcurlbin";
        if (loc.strPath.find('/') != std::string::npos) {
            loc.fFound = IsExecutableFile(loc.strPath);
        } else {
            // A bare name: the shell looks it up in PATH
            const char* pszPath = getenv("PATH");
            for (const std::string& strDir : SplitPathEnv(pszPath ? pszPath : ""))
                loc.fFound = loc.fFound || IsExecutableFile(JoinPath(strDir, loc.strPath));
        }
    } else {
        const int64_t nNow = GetTime();
        if (nCacheTime != 0 && (cache.fFound || nNow - nCacheTime < GRPCURL_MISS_RETRY_SECONDS))
            return cache;
        const char* pszPath = getenv("PATH");
        loc = FindGrpcurl(pszPath ? pszPath : "", ExecutableDir(), IsExecutableFile);
        cache = loc;
        nCacheTime = nNow;
    }

    const std::string strKey = loc.strPath + "|" + loc.strSource + "|" + (loc.fFound ? "1" : "0");
    if (strKey != strLogged) {
        strLogged = strKey;
        if (loc.fFound)
            LogPrintf("Enforcer client: using grpcurl %s (%s)\n", loc.strPath, loc.strSource);
        else
            LogPrintf("ERROR Enforcer client: grpcurl not found (%s); the enforcer transport cannot work. "
                      "Install grpcurl or set -grpcurlbin=<path>\n",
                      loc.strSource == "-grpcurlbin" ? "-grpcurlbin=" + loc.strPath
                                                     : std::string("looked in PATH, next to freebankd, /opt/homebrew/bin, /usr/local/bin"));
    }
    return loc;
}

GrpcurlFailure ClassifyGrpcurlFailure(int nExit, const std::string& strError)
{
    if (nExit == 0)
        return GrpcurlFailure::NONE;
    // The server answered Unimplemented (64 + gRPC code 12)
    if (nExit == 76)
        return GrpcurlFailure::UNIMPLEMENTED;
    // grpcurl resolves the method through the server's reflection before it
    // calls; a method the enforcer does not know never reaches the server
    if (nExit == 1 && (strError.find("does not include a method named") != std::string::npos ||
            strError.find("does not expose service") != std::string::npos))
        return GrpcurlFailure::UNIMPLEMENTED;
    return GrpcurlFailure::OTHER;
}

bool GrpcurlBMMRequestNotSent(int nExit, const std::string& strError)
{
    if (nExit == 0 || nExit == -1)
        return false;
    // The shell could not find grpcurl, or the enforcer lacks the method
    if (nExit == 127 || ClassifyGrpcurlFailure(nExit, strError) == GrpcurlFailure::UNIMPLEMENTED)
        return true;
    // InvalidArgument / FailedPrecondition: refused before the tx was built
    if (nExit == 67 || nExit == 73)
        return true;
    // Unknown from create_bmm_request's build or sign step, before the broadcast
    if (nExit == 66 && (strError.find("failed to build BMM tx") != std::string::npos ||
            strError.find("failed to sign BMM tx") != std::string::npos))
        return true;
    // grpcurl never reached the enforcer
    if (nExit == 1 && strError.find("Failed to dial target host") != std::string::npos)
        return true;
    return false;
}

std::string MainchainBlockPinArg()
{
    const std::string strPin = gArgs.GetArg("-mainchainblockpin", "");
    if (!strPin.empty())
        return strPin;
    if (!gArgs.GetArg("-mainchainchallenge", "").empty())
        return std::string();
    return Params().DefaultMainchainBlockPin();
}

bool GrpcurlBMMRequestOwnNodeConflict(int nExit, const std::string& strError)
{
    if (nExit != 66 || strError.find("failed to broadcast BMM request tx via RPC") == std::string::npos)
        return false;
    return strError.find("rejecting replacement") != std::string::npos ||
           strError.find("txn-mempool-conflict") != std::string::npos;
}

const std::string& DefaultMainchainTransport()
{
    static const std::string jsonrpc = "jsonrpc";
    static const std::string enforcer = "enforcer";
    return Params().NetworkIDString() == CBaseChainParams::REGTEST ? jsonrpc : enforcer;
}

L1Transport GetL1Transport()
{
    static const L1Transport transport =
        gArgs.GetArg("-mainchaintransport", DefaultMainchainTransport()) == "enforcer" ?
            L1Transport::ENFORCER : L1Transport::JSONRPC;
    return transport;
}

L1Client& GetEnforcerL1Client()
{
    static EnforcerL1Client clientEnforcer;
    return clientEnforcer;
}

static std::atomic<L1Client*> g_pL1ClientForTest{nullptr};

void SetL1ClientForTest(L1Client* pClient)
{
    g_pL1ClientForTest.store(pClient);
}

L1Client& GetL1Client()
{
    static JsonRpcL1Client clientJsonRpc;

    if (L1Client* pClient = g_pL1ClientForTest.load())
        return *pClient;

    if (GetL1Transport() == L1Transport::ENFORCER)
        return GetEnforcerL1Client();

    return clientJsonRpc;
}

namespace {
/** The production oracle: asks the selected transport (the JSON-RPC mainchain
 *  cannot answer the range question: UNKNOWN). */
std::atomic<bool> g_fL1AnswersHeld{false};

class TransportL1Oracle : public L1Oracle
{
public:
    L1Answer EventsInWindow(const uint256& hashStart, const uint256& hashEnd, L1PegEvents& events) override
    {
        if (g_fL1AnswersHeld)
            return L1Answer::UNKNOWN;
        return GetL1Client().GetPegEvents(hashStart, hashEnd, events);
    }
    L1Answer BmmCommitment(const uint256& hashMainBlock, const uint256& hashBMM) override
    {
        if (g_fL1AnswersHeld)
            return L1Answer::UNKNOWN;
        bool fYes = false;
        if (bmmCache.GetMainBlockCommitmentAnswer(hashMainBlock, hashBMM, fYes))   // E's one commitment, known
            return fYes ? L1Answer::YES : L1Answer::NO;
        uint256 hashCommitment;
        switch (GetL1Client().ReadBmmCommitment(hashMainBlock, hashCommitment)) {
        case L1Client::Commitment::COMMITTED:
            bmmCache.CacheMainBlockCommitment(hashMainBlock, true, hashCommitment);
            return hashCommitment == hashBMM ? L1Answer::YES : L1Answer::NO;
        case L1Client::Commitment::NONE:
            bmmCache.CacheMainBlockCommitment(hashMainBlock, false, uint256());
            return L1Answer::NO;
        case L1Client::Commitment::NOT_FOUND: return L1Answer::UNKNOWN;
        case L1Client::Commitment::UNKNOWN: break;
        }
        // The JSON-RPC mainchain has no reader: its verifybmm, three-way (a definite miss is NO)
        return GetL1Client().VerifyBMMAnswer(hashMainBlock, hashBMM);
    }
    L1Answer BmmBlockTime(const uint256& hashMainBlock, const uint256& hashBMM, uint32_t& nTime) override
    {
        nTime = 0;
        if (g_fL1AnswersHeld)
            return L1Answer::UNKNOWN;
        uint256 txid;
        return GetL1Client().VerifyBMM(hashMainBlock, hashBMM, txid, nTime) && nTime != 0 ? L1Answer::YES : L1Answer::UNKNOWN;
    }
};

std::atomic<L1Oracle*> g_pL1OracleForTest{nullptr};
} // namespace

L1Oracle& GetL1Oracle()
{
    static TransportL1Oracle oracleTransport;
    L1Oracle* pOracle = g_pL1OracleForTest.load();
    return pOracle ? *pOracle : oracleTransport;
}

const L1BlockEventsMemo::Answer& L1BlockEventsMemo::Get(const uint256& hashMainBlock)
{
    auto it = m_answers.find(hashMainBlock);
    if (it == m_answers.end()) {
        Answer a;
        a.answer = GetL1Oracle().EventsInWindow(hashMainBlock, hashMainBlock, a.events);
        for (size_t i = 0; i < a.events.vDeposit.size(); i++)
            a.mapDepositByOutpoint.emplace(a.events.vDeposit[i].outpoint, i);   // the first of each outpoint
        it = m_answers.emplace(hashMainBlock, std::move(a)).first;
    }
    return it->second;
}

void SetL1AnswersHeld(bool fHeld)
{
    if (g_fL1AnswersHeld.exchange(fHeld) != fHeld)
        LogPrintf("mainchain enforcer answers %s\n", fHeld ? "HELD: the enforcer is not verified (BMM and peg checks answer \"can't tell\")"
                                                            : "released: the enforcer is verified");
}

bool L1AnswersHeld()
{
    return g_fL1AnswersHeld;
}

void SetL1OracleForTest(L1Oracle* pOracle)
{
    g_pL1OracleForTest.store(pOracle);
}

//
// JsonRpcL1Client (bodies moved verbatim from SidechainClient)
//

bool JsonRpcL1Client::BroadcastWithdrawalBundle(const std::string& hex)
{
    // JSON for sending the WithdrawalBundle to mainchain via HTTP-RPC
    std::string json;
    json.append("{\"jsonrpc\": \"1.0\", \"id\":\"SidechainClient\", ");
    json.append("\"method\": \"receivewithdrawalbundle\", \"params\": ");
    json.append("[");
    json.append(UniValue((int)THIS_SIDECHAIN).write());
    json.append(",\"");
    json.append(hex);
    json.append("\"] }");

    // TODO Read result
    // the mainchain will return the txid if WithdrawalBundle has been received
    boost::property_tree::ptree ptree;
    return SendRequestToMainchain(json, ptree);
}

// TODO return bool & state / fail string
std::vector<SidechainDeposit> JsonRpcL1Client::UpdateDeposits(const uint256& hashLastDeposit, uint32_t nLastBurnIndex)
{
    // List of deposits in sidechain format for DB
    std::vector<SidechainDeposit> incoming;

    // JSON for requesting sidechain deposits via mainchain HTTP-RPC
    std::string json;
    json.append("{\"jsonrpc\": \"1.0\", \"id\":\"SidechainClient\", ");
    json.append("\"method\": \"listsidechaindeposits\", \"params\": ");
    json.append("[");
    json.append(UniValue((int)THIS_SIDECHAIN).write());
    if (hashLastDeposit.IsNull()) {
        json.append("] }");
    } else {
        json.append(",");
        json.append("\"");
        json.append(hashLastDeposit.ToString());
        json.append("\",");
        json.append(UniValue(uint64_t(nLastBurnIndex)).write());
        json.append("] }");
    }

    // Try to request deposits from mainchain
    boost::property_tree::ptree ptree;
    if (!SendRequestToMainchain(json, ptree)) {
        LogPrintf("ERROR Sidechain client failed to request new deposits\n");
        return incoming;
    }

    // Process deposits
    BOOST_FOREACH(boost::property_tree::ptree::value_type &value, ptree.get_child("result")) {
        // Looping through list of deposits
        SidechainDeposit deposit;
        BOOST_FOREACH(boost::property_tree::ptree::value_type &v, value.second.get_child("")) {
            // Looping through this deposit's members
            if (v.first == "nsidechain") {
                // Read sidechain number
                std::string data = v.second.data();
                if (!data.length())
                    continue;
                uint8_t nSidechain = std::stoi(data);
                if (nSidechain != THIS_SIDECHAIN)
                    continue;

                deposit.nSidechain = nSidechain;
            }
            else
            if (v.first == "strdest") {
                // Read destination string
                std::string strDest = v.second.data();
                if (strDest.empty())
                    continue;

                deposit.strDest = strDest;
            }
            else
            if (v.first == "txhex") {
                // Read deposit transaction hex
                std::string data = v.second.data();
                if (!data.length())
                    continue;
                if (!IsHex(data))
                    continue;
                if (!DecodeHexTx(deposit.dtx, data))
                    continue;
            }
            else
            if (v.first == "nburnindex") {
                // Read deposit output index
                std::string data = v.second.data();
                if (!data.length())
                    continue;

                deposit.nBurnIndex = std::stoi(data);
            }
            else
            if (v.first == "ntx") {
                // Read mainchain block hash
                std::string data = v.second.data();
                if (!data.length())
                    continue;

                deposit.nTx = std::stoi(data);
            }
            else
            if (v.first == "hashblock") {
                // Read mainchain block hash
                std::string data = v.second.data();
                if (!data.length())
                    continue;

                deposit.hashMainchainBlock = uint256S(data);
            }
        }

        if (deposit.nBurnIndex >= deposit.dtx.vout.size()) {
            LogPrintf("%s: Error invalid deposit output index!\n", __func__);
            continue;
        }

        // The treasury output's total; the pass below turns it into what this
        // deposit added (records carry what they credit, DEPOSITS_664_SPEC R1).
        deposit.amtUserPayout = deposit.dtx.vout[deposit.nBurnIndex].nValue;

        // Add this deposit to the list
        incoming.push_back(deposit);
    }
    // LogPrintf("Sidechain client received %d deposits\n", incoming.size());

    // The deposits are sent in reverse order. Putting the deposits back in
    // order should make sorting faster.
    std::reverse(incoming.begin(), incoming.end());

    // Each record credits what its deposit added to the treasury, counted as the L1 check counts it
    // (BuildJsonRpcDepositEvents): the treasury output less the previous deposit's, when it spends that one; the first
    // deposit credits its whole output. One that doesn't spend the previous treasury keeps its total, and the L1 check
    // (can't tell) leaves it out of the block. The list is the whole chain of deposits: the only caller asks with no
    // last deposit (CreateNewBlock).
    bool fHaveTreasury = false;
    COutPoint outTreasury;
    CAmount nTreasury = 0;
    for (SidechainDeposit& d : incoming) {
        const CAmount nOut = d.dtx.vout[d.nBurnIndex].nValue;
        if (fHaveTreasury) {
            bool fSpends = false;
            for (const CTxIn& in : d.dtx.vin)
                fSpends = fSpends || in.prevout == outTreasury;
            if (fSpends && nOut > nTreasury)
                d.amtUserPayout = nOut - nTreasury;
        }
        outTreasury = COutPoint(d.dtx.GetHash(), d.nBurnIndex);
        nTreasury = nOut;
        fHaveTreasury = true;
    }

    // return valid (in terms of format) deposits in sidechain format
    return incoming;
}

bool JsonRpcL1Client::VerifyDeposit(const uint256& hashMainBlock, const uint256& txid, const int nTx)
{
    // JSON for requesting deposit verification via mainchain HTTP-RPC
    std::string json;
    json.append("{\"jsonrpc\": \"1.0\", \"id\":\"SidechainClient\", ");
    json.append("\"method\": \"verifydeposit\", \"params\": ");
    json.append("[\"");
    json.append(hashMainBlock.ToString());
    json.append("\",\"");
    json.append(txid.ToString());
    json.append("\",");
    json.append(UniValue(nTx).write());
    json.append("] }");

    // Ask mainchain node to verify deposit
    boost::property_tree::ptree ptree;
    if (!SendRequestToMainchain(json, ptree)) {
        // Can be enabled for debug -- too noisy
        // LogPrintf("ERROR Sidechain client failed to verify deposit!\n");
        return false;
    }

    // Process result
    uint256 txidRet = uint256S(ptree.get("result", ""));
    return (txid == txidRet);
}

L1Answer L1Client::VerifyBMMAnswer(const uint256& hashMainBlock, const uint256& hashBMM)
{
    uint256 txid;
    uint32_t nTime = 0;
    return VerifyBMM(hashMainBlock, hashBMM, txid, nTime) ? L1Answer::YES : L1Answer::UNKNOWN;
}

bool JsonRpcL1Client::CallMainchain(const std::string& strMethod, const UniValue& params, UniValue& result)
{
    const std::string json = "{\"jsonrpc\": \"1.0\", \"id\":\"SidechainClient\", \"method\": \"" + strMethod +
                             "\", \"params\": " + params.write() + " }";
    boost::property_tree::ptree ptree;
    std::string strBody, strError;
    if (!SendRequestToMainchain(json, ptree, &strError, &strBody)) {
        if (!strError.empty())
            LogPrint(BCLog::NET, "L1 JSON-RPC %s: %s\n", strMethod, strError);
        return false;
    }
    UniValue reply;
    if (!reply.read(strBody) || !reply.isObject())
        return false;
    result = find_value(reply, "result");
    return !result.isNull();
}

bool BuildJsonRpcDepositEvents(const UniValue& deposits, const std::function<bool(const uint256&, int&)>& fnHeight,
                               int nStartHeight, std::vector<L1DepositEvent>& vOut)
{
    vOut.clear();
    if (!deposits.isArray())
        return false;
    std::vector<L1DepositEvent> v;   // handed over only when every entry reads: never a partial answer
    bool fHaveTreasury = false;
    COutPoint outTreasury;
    CAmount nTreasury = 0;
    for (size_t i = 0; i < deposits.size(); i++) {
        const UniValue& d = deposits[i];
        if (!d.isObject())
            return false;
        const UniValue& side = find_value(d, "nsidechain");
        const UniValue& hex = find_value(d, "txhex");
        const UniValue& burn = find_value(d, "nburnindex");
        const UniValue& ntx = find_value(d, "ntx");
        const UniValue& block = find_value(d, "hashblock");
        const UniValue& dest = find_value(d, "strdest");
        int nSide, nBurn, nTx;
        if (!JsonInt32(side, nSide) || nSide != (int)THIS_SIDECHAIN || !hex.isStr() || !JsonInt32(burn, nBurn) ||
                !JsonInt32(ntx, nTx) || !block.isStr() || !dest.isStr())
            return false;
        L1MutableTransaction tx;
        try {
            CDataStream ss(ParseHex(hex.get_str()), SER_NETWORK, PROTOCOL_VERSION);
            ss >> tx;
        } catch (const std::exception&) {
            return false;
        }
        if (nBurn < 0 || (size_t)nBurn >= tx.vout.size() || nTx < 0 || nTx >= (1 << 20) || !IsHex(block.get_str()))
            return false;
        const uint256 hashBlock = uint256S(block.get_str());
        int nHeight = -1;
        if (!fnHeight(hashBlock, nHeight) || nHeight < 0)
            return false;
        const CAmount nOut = tx.vout[nBurn].nValue;
        // The treasury output must be a valid amount, as ParsePegEvents requires of the enforcer's valueSats.
        // Unchecked, a negative or over-MAX_MONEY first output would become a deposit of that value (and a negative
        // one would let the next delta overflow).
        if (!MoneyRange(nOut))
            return false;
        CAmount nAdded = nOut;
        if (fHaveTreasury) {
            bool fSpends = false;
            for (const CTxIn& in : tx.vin)
                fSpends = fSpends || in.prevout == outTreasury;
            if (!fSpends || nOut <= nTreasury)
                return false;   // a payout in between, or not a deposit at all: can't tell
            nAdded = nOut - nTreasury;
        }
        outTreasury = COutPoint(tx.GetHash(), (uint32_t)nBurn);
        nTreasury = nOut;
        fHaveTreasury = true;
        if (nStartHeight >= 0 && nHeight < nStartHeight)
            continue;
        L1DepositEvent ev;
        ev.hashMainBlock = hashBlock;
        ev.outpoint = outTreasury;
        ev.nSequence = ((uint64_t)nHeight << 20) | (uint64_t)nTx;
        ev.nValue = nAdded;
        const std::string& strDest = dest.get_str();
        ev.vchAddress.assign(strDest.begin(), strDest.end());
        v.push_back(ev);
    }
    vOut.swap(v);
    return true;
}

L1Answer JsonRpcL1Client::GetPegEvents(const uint256& hashStart, const uint256& hashEnd, L1PegEvents& events)
{
    events = L1PegEvents();
    // BitcoinX lists its active chain only: the end block must be on it.
    int nEnd = -1;
    uint256 hashAt;
    if (!GetBlockHeight(hashEnd, nEnd) || !GetBlockHash(nEnd, hashAt) || hashAt != hashEnd)
        return L1Answer::UNKNOWN;
    // The start block, inclusive (the deposit check asks [d, d]); not on the end block's chain is a definite NO, as the
    // enforcer answers it.
    int nStart = -1;
    if (!hashStart.IsNull()) {
        if (!GetBlockHeight(hashStart, nStart))
            return L1Answer::UNKNOWN;
        if (nStart > nEnd)
            return L1Answer::NO;
        if (!GetBlockHash(nStart, hashAt))
            return L1Answer::UNKNOWN;
        if (hashAt != hashStart)
            return L1Answer::NO;
    }
    UniValue params(UniValue::VARR);
    params.push_back((int)THIS_SIDECHAIN);
    params.push_back(hashEnd.GetHex());
    UniValue deposits;
    if (!CallMainchain("listsidechaindepositsbyblock", params, deposits) || !deposits.isArray())
        return L1Answer::UNKNOWN;
    std::map<uint256, int> mapHeight;
    const auto fnHeight = [this, &mapHeight](const uint256& hash, int& n) {
        const auto it = mapHeight.find(hash);
        if (it != mapHeight.end()) { n = it->second; return true; }
        if (!GetBlockHeight(hash, n))
            return false;
        mapHeight[hash] = n;
        return true;
    };
    if (!BuildJsonRpcDepositEvents(deposits, fnHeight, nStart, events.vDeposit)) {
        events = L1PegEvents();
        LogPrintf("L1 JSON-RPC: the deposits up to %s can't be read as a treasury chain (can't tell)\n", hashEnd.ToString());
        return L1Answer::UNKNOWN;
    }
    return L1Answer::YES;
}

/** The JSON-RPC transport's way to say NO: without it, RefreshBMM's check that the last bid missed would return early
 *  forever and the sidechain would bid once and stop (this is regtest's default transport).
 *  BitcoinX's verifybmm answers a block it knows with either the commitment or "h* not found in block": that is a
 *  definite NO. Anything else (no reply, block unknown, sidechain inactive, a read error) stays UNKNOWN. */
L1Answer JsonRpcL1Client::VerifyBMMAnswer(const uint256& hashMainBlock, const uint256& hashBMM)
{
    std::string json;
    json.append("{\"jsonrpc\": \"1.0\", \"id\":\"SidechainClient\", ");
    json.append("\"method\": \"verifybmm\", \"params\": ");
    json.append("[\"");
    json.append(hashMainBlock.ToString());
    json.append("\",\"");
    json.append(hashBMM.ToString());
    json.append("\",");
    json.append(UniValue((int)THIS_SIDECHAIN).write());
    json.append("] }");

    boost::property_tree::ptree ptree;
    std::string strRpcError;
    if (SendRequestToMainchain(json, ptree, &strRpcError)) {
        // verifybmm's result nests the proof one level down ({"<key>": {"txid": ..., "time": ...}}), as VerifyBMM reads it
        for (const auto& value : ptree.get_child("result")) {
            if (value.second.get_child_optional("txid") && !value.second.get<std::string>("txid", "").empty())
                return L1Answer::YES;
        }
        return L1Answer::UNKNOWN;
    }
    return strRpcError == "h* not found in block" ? L1Answer::NO : L1Answer::UNKNOWN;
}

bool JsonRpcL1Client::VerifyBMM(const uint256& hashMainBlock, const uint256& hashBMM, uint256& txid, uint32_t& nTime)
{
    // JSON for requesting BMM proof via mainchain HTTP-RPC
    std::string json;
    json.append("{\"jsonrpc\": \"1.0\", \"id\":\"SidechainClient\", ");
    json.append("\"method\": \"verifybmm\", \"params\": ");
    json.append("[\"");
    json.append(hashMainBlock.ToString());
    json.append("\",\"");
    json.append(hashBMM.ToString());
    json.append("\",");
    json.append(UniValue((int)THIS_SIDECHAIN).write());
    json.append("] }");

    // Try to request BMM proof from mainchain
    boost::property_tree::ptree ptree;
    if (!SendRequestToMainchain(json, ptree)) {
        // Can be enabled for debug -- too noisy
        // LogPrintf("ERROR Sidechain client failed to request BMM proof\n");
        return false;
    }

    // Process result
    bool fFoundTx = false;
    bool fFoundTime = false;
    BOOST_FOREACH(boost::property_tree::ptree::value_type &value, ptree.get_child("result")) {
        BOOST_FOREACH(boost::property_tree::ptree::value_type &v, value.second.get_child("")) {
            if (v.first == "txid") {
                // Read BMM txid
                std::string data = v.second.data();
                if (!data.length())
                    continue;

                txid = uint256S(data);
                fFoundTx = true;
            }
            else
            if (v.first == "time") {
                // Read mainchain block time
                std::string data = v.second.data();
                if (!data.length())
                    continue;

                nTime = std::stoi(data);
                fFoundTime = true;
            }
        }
    }

    if (fFoundTx && fFoundTime) {
        LogPrintf("Sidechain client found BMM for h*: %s\n", hashBMM.ToString());
        return true;
    } else {
        // Can be enabled for debug -- too noisy
        // LogPrintf("Sidechain client found no BMM.\n");
        return false;
    }
}

uint256 JsonRpcL1Client::SendBMMRequest(const uint256& hashCritical, const uint256& hashBlockMain, int nHeight, CAmount amount, bool& fNotSent)
{
    // A failed call here cannot tell a refusal from a lost reply: never
    // report "not sent", so the tip stays claimed.
    fNotSent = false;
    uint256 txid = uint256();
    std::string strPrevHash = hashBlockMain.ToString();

    if (amount == CAmount(0))
        amount = DEFAULT_CRITICAL_DATA_AMOUNT;

    // JSON for sending critical data request to mainchain via mainchain HTTP-RPC
    std::string json;
    json.append("{\"jsonrpc\": \"1.0\", \"id\":\"SidechainClient\", ");
    json.append("\"method\": \"createbmmcriticaldatatx\", \"params\": ");
    json.append("[\"");
    json.append(ValueFromAmount(amount).write());
    json.append("\",");
    json.append(UniValue(nHeight).write());
    json.append(",\"");
    json.append(hashCritical.ToString());
    json.append("\",");
    json.append(UniValue((int)THIS_SIDECHAIN).write());
    json.append(",\"");
    json.append(strPrevHash.substr(strPrevHash.size() - 8, strPrevHash.size() - 1));
    json.append("\"");
    json.append("] }");

    // Try to send critical data request to mainchain
    boost::property_tree::ptree ptree;
    if (!SendRequestToMainchain(json, ptree)) {
        LogPrintf("ERROR Sidechain client failed to create BMM request on mainchain!\n");
        return txid; // TODO
    }

    // Process result
    BOOST_FOREACH(boost::property_tree::ptree::value_type &value, ptree.get_child("result")) {
        BOOST_FOREACH(boost::property_tree::ptree::value_type &v, value.second.get_child("")) {
            // Looping through members
            if (v.first == "txid") {
                // Read txid
                std::string data = v.second.data();
                if (!data.length())
                    continue;

                txid = uint256S(data);
            }
        }
    }
    if (!txid.IsNull())
        LogPrintf("Sidechain client created critical data request. TXID: %s\n", txid.ToString());

    return txid;
}

bool JsonRpcL1Client::GetCTIP(std::pair<uint256, uint32_t>& ctip)
{
    // JSON for requesting sidechain CTIP via mainchain HTTP-RPC
    std::string json;
    json.append("{\"jsonrpc\": \"1.0\", \"id\":\"SidechainClient\", ");
    json.append("\"method\": \"listsidechainctip\", \"params\": ");
    json.append("[");
    json.append(UniValue((int)THIS_SIDECHAIN).write());
    json.append("] }");

    // Try to request CTIP from mainchain
    boost::property_tree::ptree ptree;
    if (!SendRequestToMainchain(json, ptree)) {
        // TODO LogPrintf("ERROR Sidechain client failed to request CTIP\n");
        return false;
    }

    // Process CTIP
    uint256 txid;
    uint32_t n = 0;
    BOOST_FOREACH(boost::property_tree::ptree::value_type &value, ptree.get_child("result")) {
        if (value.first == "n") {
            // Read n
            std::string data = value.second.data();
            if (!data.length())
                continue;
            n = std::stoi(data);
        }
        else
        if (value.first == "txid") {
            // Read TXID
            std::string data = value.second.data();
            if (!data.length())
                continue;

            txid = uint256S(data);
        }
    }
    // TODO LogPrintf("Sidechain client received CTIP\n");

    ctip = std::make_pair(txid, n);

    return true;
}

bool JsonRpcL1Client::GetAverageFees(int nBlocks, int nStartHeight, CAmount& nAverageFee)
{
    // JSON for 'getaveragefees' mainchain HTTP-RPC
    std::string json;
    json.append("{\"jsonrpc\": \"1.0\", \"id\":\"SidechainClient\", ");
    json.append("\"method\": \"getaveragefee\", \"params\": ");
    json.append("[");
    json.append(UniValue(nBlocks).write());
    json.append(",");
    json.append(UniValue(nStartHeight).write());
    json.append("]");
    json.append("}");

    // Try to request average fees from mainchain
    boost::property_tree::ptree ptree;
    if (!SendRequestToMainchain(json, ptree)) {
        LogPrintf("ERROR Sidechain client failed to request average fees\n");
        return false;
    }

    // Process result
    BOOST_FOREACH(boost::property_tree::ptree::value_type &value, ptree.get_child("result")) {
        // Looping through members
        if (value.first == "feeaverage") {
            // Read
            std::string data = value.second.data();
            if (!data.length()) {
                LogPrintf("ERROR Sidechain client received invalid data\n");
                return false;
            }

            if (ParseMoney(data, nAverageFee)) {
                LogPrintf("Sidechain client received average mainchain fee: %d.\n", nAverageFee);
                return true;
            }
        }
    }
    return false;
}

bool JsonRpcL1Client::GetBlockCount(int& nBlocks)
{
    // JSON for 'getblockcount' mainchain HTTP-RPC
    std::string json;
    json.append("{\"jsonrpc\": \"1.0\", \"id\":\"SidechainClient\", ");
    json.append("\"method\": \"getblockcount\", \"params\": ");
    json.append("[] }");

    // Try to request mainchain block count
    boost::property_tree::ptree ptree;
    if (!SendRequestToMainchain(json, ptree)) {
        LogPrintf("ERROR Sidechain client failed to request block count\n");
        return false;
    }

    // Process result
    nBlocks = ptree.get("result", 0);

    return nBlocks >= 0;
}

bool JsonRpcL1Client::GetWorkScore(const uint256& hash, int& nWorkScore)
{
    // JSON for 'getworkscore' mainchain HTTP-RPC
    std::string json;
    json.append("{\"jsonrpc\": \"1.0\", \"id\":\"SidechainClient\", ");
    json.append("\"method\": \"getworkscore\", \"params\": ");
    json.append("[");
    json.append(UniValue((int)THIS_SIDECHAIN).write());
    json.append(",");
    json.append("\"");
    json.append(hash.ToString());
    json.append("\"");
    json.append("] }");

    boost::property_tree::ptree ptree;
    if (!SendRequestToMainchain(json, ptree)) {
        LogPrintf("ERROR Sidechain client failed to request workscore\n");
        return false;
    }

    // Process result, note that starting workscore on mainchain is 1
    nWorkScore = ptree.get("result", -1);

    return nWorkScore >= 0;
}

bool JsonRpcL1Client::ListWithdrawalBundleStatus(std::vector<uint256>& vHashWithdrawalBundle)
{
    // TODO for now this function is only being used to see if there are any
    // WithdrawalBundle(s) for nSidechain. The rest of the results could be useful for the
    // GUI though.

    // JSON for 'listwithdrawalstatus' mainchain HTTP-RPC
    std::string json;
    json.append("{\"jsonrpc\": \"1.0\", \"id\":\"SidechainClient\", ");
    json.append("\"method\": \"listwithdrawalstatus\", \"params\": ");
    json.append("[");
    json.append(UniValue((int)THIS_SIDECHAIN).write());
    json.append("] }");

    boost::property_tree::ptree ptree;
    if (!SendRequestToMainchain(json, ptree)) {
        LogPrintf("ERROR Sidechain client failed to request WithdrawalBundle status\n");
        return false;
    }

    // Process result
    BOOST_FOREACH(boost::property_tree::ptree::value_type &value, ptree.get_child("result")) {
        BOOST_FOREACH(boost::property_tree::ptree::value_type &v, value.second.get_child("")) {
            // Looping through members
            if (v.first == "hash") {
                // Read txid
                std::string data = v.second.data();
                if (!data.length())
                    continue;

                uint256 hash = uint256S(data);
                if (!hash.IsNull())
                    vHashWithdrawalBundle.push_back(hash);
            }
        }
    }

    return vHashWithdrawalBundle.size() > 0;
}

bool JsonRpcL1Client::GetBlockHash(int nHeight, uint256& hashBlock)
{
    // JSON for 'getblockhash' mainchain HTTP-RPC
    std::string json;
    json.append("{\"jsonrpc\": \"1.0\", \"id\":\"SidechainClient\", ");
    json.append("\"method\": \"getblockhash\", \"params\": ");
    json.append("[");
    json.append(UniValue(nHeight).write());
    json.append("] }");

    // Try to request mainchain block hash
    boost::property_tree::ptree ptree;
    if (!SendRequestToMainchain(json, ptree)) {
        LogPrintf("ERROR Sidechain client failed to request block hash!\n");
        return false;
    }

    std::string strHash = ptree.get("result", "");
    hashBlock = uint256S(strHash);

    return (!hashBlock.IsNull());
}

bool JsonRpcL1Client::GetBlockHeight(const uint256& hashBlock, int& nHeight)
{
    // 'getblockheader' answers with the height for a block on a side branch too
    std::string json;
    json.append("{\"jsonrpc\": \"1.0\", \"id\":\"SidechainClient\", ");
    json.append("\"method\": \"getblockheader\", \"params\": [\"" + hashBlock.ToString() + "\"] }");
    boost::property_tree::ptree ptree;
    if (!SendRequestToMainchain(json, ptree))
        return false;
    nHeight = ptree.get("result.height", -1);
    return nHeight >= 0;
}

bool JsonRpcL1Client::GetBlockTime(const uint256& hashBlock, uint32_t& nTime)
{
    std::string json;
    json.append("{\"jsonrpc\": \"1.0\", \"id\":\"SidechainClient\", ");
    json.append("\"method\": \"getblockheader\", \"params\": [\"" + hashBlock.ToString() + "\"] }");
    boost::property_tree::ptree ptree;
    if (!SendRequestToMainchain(json, ptree))
        return false;
    const int64_t n = ptree.get("result.time", (int64_t)0);
    if (n <= 0 || n > std::numeric_limits<uint32_t>::max())
        return false;
    nTime = (uint32_t)n;
    return true;
}

bool JsonRpcL1Client::GetAncestorHashes(const uint256& hashBlock, int nHeight, uint32_t nMax, std::vector<uint256>& vHash)
{
    // The JSON-RPC mainchain indexes by height, so each hash is a direct
    // lookup: walk heights down from the cursor. Unchanged from the historical
    // per-block behaviour (getblockhash is O(1) on this transport).
    vHash.clear();
    if (nMax == 0)
        return true;

    // The cursor block's own hash is already known - do not re-request it.
    vHash.push_back(hashBlock);

    for (uint32_t i = 1; i < nMax; i++) {
        const int nWant = nHeight - (int)i;
        if (nWant < 0)
            break;

        uint256 hash;
        if (!GetBlockHash(nWant, hash))
            return false;

        vHash.push_back(hash);
    }

    return true;
}

bool JsonRpcL1Client::HaveSpentWithdrawalBundle(const uint256& hash)
{
    // JSON for 'havespentwithdrawalbundle' mainchain HTTP-RPC
    std::string json;
    json.append("{\"jsonrpc\": \"1.0\", \"id\":\"SidechainClient\", ");
    json.append("\"method\": \"havespentwithdrawal\", \"params\": ");
    json.append("[");
    json.append("\"");
    json.append(hash.ToString());
    json.append("\"");
    json.append(",");
    json.append(UniValue((int)THIS_SIDECHAIN).write());
    json.append("] }");

    // Try to request mainchain block hash
    boost::property_tree::ptree ptree;
    if (!SendRequestToMainchain(json, ptree)) {
        LogPrintf("ERROR Sidechain client failed to request spent WithdrawalBundle!\n");
        return false;
    }

    bool fSpent = ptree.get("result", false);

    return fSpent;
}

bool JsonRpcL1Client::HaveFailedWithdrawalBundle(const uint256& hash)
{
    // JSON for 'havefailedwithdrawalbundle' mainchain HTTP-RPC
    std::string json;
    json.append("{\"jsonrpc\": \"1.0\", \"id\":\"SidechainClient\", ");
    json.append("\"method\": \"havefailedwithdrawal\", \"params\": ");
    json.append("[");
    json.append("\"");
    json.append(hash.ToString());
    json.append("\"");
    json.append(",");
    json.append(UniValue((int)THIS_SIDECHAIN).write());
    json.append("] }");

    // Try to request mainchain block hash
    boost::property_tree::ptree ptree;
    if (!SendRequestToMainchain(json, ptree)) {
        LogPrintf("ERROR Sidechain client failed to request failed WithdrawalBundle!\n");
        return false;
    }

    bool fFailed = ptree.get("result", false);

    return fFailed;
}

/** The JSON-RPC transport gets RestGet's bounds: one deadline for connect and read together, and a reply size cap.
 *  Its calls run under cs_main too, so a wedged local L1 that accepted the connection and stopped answering would
 *  otherwise hold the lock for hours. */
static const int64_t L1_JSONRPC_TIMEOUT_MS = 60 * 1000;
static const size_t L1_JSONRPC_MAX_REPLY = 64 * 1024 * 1024;

/** Connect to the first endpoint that answers before nDeadline (GetTimeMillis). The system call, not socket.connect():
 *  boost 1.64's sync connect ignores the non-blocking flag and waits in poll(-1) itself. Leaves the socket non-blocking. */
static boost::system::error_code ConnectByDeadline(tcp::socket& socket, tcp::resolver::iterator it, int64_t nDeadline)
{
    const tcp::resolver::iterator end;
    boost::system::error_code error = boost::asio::error::host_not_found;
    while (error && it != end) {
        socket.close();
        const tcp::endpoint ep = *it++;
        socket.open(ep.protocol(), error);
        if (error)
            continue;
        socket.non_blocking(true, error);
        if (error)
            continue;
        if (::connect(socket.native_handle(), ep.data(), ep.size()) == 0)
            return boost::system::error_code();
        if (errno != EINPROGRESS && errno != EINTR) {
            error = boost::system::error_code(errno, boost::system::system_category());
            continue;
        }
        for (;;) {
            const int64_t nLeft = nDeadline - GetTimeMillis();
            if (nLeft <= 0)
                return boost::asio::error::timed_out;
            struct pollfd pfd;
            pfd.fd = socket.native_handle();
            pfd.events = POLLOUT;
            pfd.revents = 0;
            const int r = ::poll(&pfd, 1, (int)std::min<int64_t>(nLeft, 1000));
            if (r < 0) {
                if (errno == EINTR)
                    continue;
                error = boost::system::error_code(errno, boost::system::system_category());
                break;
            }
            if (r == 0)
                continue;
            int nSoError = 0;
            socklen_t nLen = sizeof(nSoError);
            if (::getsockopt(socket.native_handle(), SOL_SOCKET, SO_ERROR, &nSoError, &nLen) < 0)
                nSoError = errno;
            error = nSoError ? boost::system::error_code(nSoError, boost::system::system_category())
                             : boost::system::error_code();
            break;
        }
    }
    return error;
}

/** Read a non-blocking socket to EOF, by nDeadline, at most nMax bytes, with our own poll() (boost's blocking read_some
 *  waits forever whatever SO_RCVTIMEO says). 1: EOF reached. 0: the deadline passed. -1: over nMax. Throws on a socket
 *  error. */
static int ReadAllByDeadline(tcp::socket& socket, int64_t nDeadline, size_t nMax, std::string& data)
{
    for (;;) {
        boost::array<char, 8192> buf;
        boost::system::error_code e;
        size_t sz = socket.read_some(boost::asio::buffer(buf), e);
        if (e == boost::asio::error::would_block || e == boost::asio::error::try_again) {
            const int64_t nLeft = nDeadline - GetTimeMillis();
            if (nLeft <= 0)
                return 0;
            struct pollfd pfd;
            pfd.fd = socket.native_handle();
            pfd.events = POLLIN;
            pfd.revents = 0;
            if (::poll(&pfd, 1, (int)std::min<int64_t>(nLeft, 1000)) < 0 && errno != EINTR)
                throw boost::system::system_error(boost::system::error_code(errno, boost::system::system_category()));
            continue;
        }
        data.insert(data.size(), buf.data(), sz);
        if (data.size() > nMax)
            return -1;
        if (e == boost::asio::error::eof)
            return 1;
        if (e)
            throw boost::system::system_error(e);
    }
}

bool JsonRpcL1Client::SendRequestToMainchain(const std::string& json, boost::property_tree::ptree &ptree, std::string* pstrRpcError,
                                             std::string* pstrBody)
{
    if (pstrRpcError)
        pstrRpcError->clear();
    // Format user:pass for authentication
    std::string auth = gArgs.GetArg("-rpcuser", "") + ":" + gArgs.GetArg("-rpcpassword", "");
    if (auth == ":")
        return false;

    // Mainnet RPC = 8332
    // Testnet RPC = 18332
    // Regtest RPC = 18443
    //
    bool fRegtest = gArgs.GetBoolArg("-regtest", false);
    int port = fRegtest ? 18443 : 8332;

    try {
        // Setup BOOST ASIO for a synchronus call to the mainchain
        boost::asio::io_service io_service;
        tcp::resolver resolver(io_service);
        tcp::resolver::query query("127.0.0.1", std::to_string(port));
        tcp::resolver::iterator endpoint_iterator = resolver.resolve(query);

        // Connect and read share one deadline.
        const int64_t nDeadline = GetTimeMillis() + L1_JSONRPC_TIMEOUT_MS;
        tcp::socket socket(io_service);
        boost::system::error_code error = ConnectByDeadline(socket, endpoint_iterator, nDeadline);
        if (error) {
            if (error == boost::asio::error::timed_out)
                LogPrintf("L1 JSON-RPC: no connection within %ds; treating the L1 as unreachable\n",
                          L1_JSONRPC_TIMEOUT_MS / 1000);
            throw boost::system::system_error(error);
        }
        // The request is small: write it blocking, then read non-blocking by the deadline.
        socket.non_blocking(false);

        // HTTP request (package the json for sending). HTTP/1.0 + Connection:
        // close, same rationale as RestGet: a 1.0 client must not be sent a
        // chunked reply (RFC 7230 3.3.1), so the body is Content-Length-framed
        // or close-delimited. CRLF endings per the RFC: bare-LF endings
        // work only by evhttp leniency.
        boost::asio::streambuf output;
        std::ostream os(&output);
        os << "POST / HTTP/1.0\r\n";
        os << "Host: 127.0.0.1\r\n";
        os << "Content-Type: application/json\r\n";
        os << "Authorization: Basic " << EncodeBase64(auth) << "\r\n";
        os << "Connection: close\r\n";
        os << "Content-Length: " << json.size() << "\r\n\r\n";
        os << json;

        // Send the request
        boost::asio::write(socket, output);

        // Read the response: to EOF, by the deadline, under the cap
        socket.non_blocking(true);
        std::string data;
        const int nRead = ReadAllByDeadline(socket, nDeadline, L1_JSONRPC_MAX_REPLY, data);
        if (nRead == 0) {
            LogPrintf("L1 JSON-RPC: no complete reply within %ds; treating the L1 as unreachable\n",
                      L1_JSONRPC_TIMEOUT_MS / 1000);
            return false;
        }
        if (nRead < 0) {
            LogPrintf("L1 JSON-RPC: reply over %u bytes; refused\n", (unsigned)L1_JSONRPC_MAX_REPLY);
            return false;
        }

        // Structural response parse: the framing is parsed explicitly. A
        // positional parse (skip N CRs, then a whitespace-delimited `>>` token
        // read) would depend on 0.16-evhttp's exact header emission (6 CRs
        // before the body) and truncate any body containing a space.

        // Split headers from body at the first blank line.
        size_t headerEnd = data.find("\r\n\r\n");
        size_t bodyStart;
        if (headerEnd != std::string::npos) {
            bodyStart = headerEnd + 4;
        } else {
            headerEnd = data.find("\n\n"); // LF-only server tolerance
            if (headerEnd == std::string::npos)
                return false;
            bodyStart = headerEnd + 2;
        }
        const std::string headers = data.substr(0, headerEnd);

        // Status code: second token of the status line.
        size_t sp = headers.find(' ');
        if (sp == std::string::npos)
            return false;
        int code = atoi(headers.substr(sp + 1, 4).c_str());
        // A non-200 reply still carries the RPC error as JSON (BitcoinX answers an RPC error
        // with HTTP 500): parse it below, so a caller can tell a definite answer ("h* not found in block") from none.
        const bool fHttpOk = code == 200;
        if (!fHttpOk && (code < 400 || code > 599))
            return false;

        // Case-insensitive scan for the framing headers.
        std::string lower;
        lower.reserve(headers.size());
        for (char c : headers)
            lower.push_back(std::tolower(static_cast<unsigned char>(c)));

        bool fChunked = false;
        size_t te = lower.find("transfer-encoding:");
        if (te != std::string::npos) {
            size_t eol = lower.find('\n', te);
            fChunked = lower.substr(te, eol - te).find("chunked") != std::string::npos;
        }

        // Extract the body: de-chunk / Content-Length prefix / close-delimited.
        // Chunked should never happen against an HTTP/1.0 request, but a
        // noncompliant server or interposed proxy must not feed the JSON
        // parser chunk-size lines (a bare hex size even parses as valid
        // JSON - silent garbage, not an error).
        std::string body;
        const std::string raw = data.substr(bodyStart);
        if (fChunked) {
            size_t pos = 0;
            for (;;) {
                size_t eol = raw.find("\r\n", pos);
                if (eol == std::string::npos)
                    return false;
                unsigned long sz = strtoul(raw.substr(pos, eol - pos).c_str(), nullptr, 16);
                if (sz == 0)
                    break;
                pos = eol + 2;
                if (pos + sz > raw.size())
                    return false;
                body.append(raw, pos, sz);
                pos += sz;
                if (raw.compare(pos, 2, "\r\n") == 0)
                    pos += 2;
            }
        } else {
            size_t cl = lower.find("content-length:");
            if (cl != std::string::npos) {
                unsigned long n = strtoul(lower.c_str() + cl + 15, nullptr, 10);
                if (raw.size() < n)
                    return false; // short read
                body = raw.substr(0, n);
            } else {
                body = raw; // close-delimited (Connection: close is requested)
            }
        }

        if (pstrBody)
            *pstrBody = body;
        std::stringstream jss;
        jss << body;
        boost::property_tree::json_parser::read_json(jss, ptree);

        // JSON-RPC-level errors. This L1 can answer HTTP 200 with
        // {"error":{...},"id":...} and NO "result" node, and every caller
        // does a bare get_child("result") - so returning true here would
        // throw "No such node" out through the caller's RPC handler. Handle it
        // explicitly, so the actual error message reaches the caller or the
        // log.
        if (!fHttpOk || !ptree.get_child_optional("result")) {
            boost::optional<boost::property_tree::ptree&> err = ptree.get_child_optional("error");
            const std::string strMessage = err ? err->get<std::string>("message", "(no message)") : "(no result node)";
            if (pstrRpcError)
                *pstrRpcError = strMessage;
            else
                LogPrintf("ERROR Sidechain client (sendRequestToMainchain): mainchain RPC error: %s\n", strMessage);
            return false;
        }
    } catch (std::exception &exception) {
        LogPrintf("ERROR Sidechain client (sendRequestToMainchain): %s\n", exception.what());
        return false;
    }
    return true;
}
