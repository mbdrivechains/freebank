// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2017 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#if defined(HAVE_CONFIG_H)
#include <config/bitcoin-config.h>
#endif

#include <init.h>

#include <l1sync.h>
#include <notices.h>

#include <addrman.h>
#include <amount.h>
#include <bmmcache.h>
#include <chain.h>
#include <chainparams.h>
#include <checkpoints.h>
#include <compat/sanity.h>
#include <consensus/validation.h>
#include <consensus_ops.h>
#include <damage.h>
#include <fs.h>
#include <house.h>
#include <httpserver.h>
#include <httprpc.h>
#include <key.h>
#include <l1client.h>
#include <sidechain.h>
#include <validation.h>
#include <miner.h>
#include <netbase.h>
#include <net.h>
#include <net_processing.h>
#include <policy/feerate.h>
#include <policy/fees.h>
#include <policy/policy.h>
#include <rpc/server.h>
#include <rpc/register.h>
#include <rpc/safemode.h>
#include <rpc/blockchain.h>
#include <script/standard.h>
#include <script/sigcache.h>
#include <scheduler.h>
#include <timedata.h>
#include <sidedb_records.h>
#include <txdb.h>
#include <units.h>
#include <txmempool.h>
#include <torcontrol.h>
#include <ui_interface.h>
#include <util.h>
#include <utilmoneystr.h>
#include <utilstrencodings.h>
#include <validationinterface.h>
#ifdef ENABLE_WALLET
#include <wallet/init.h>
#endif
#include <warnings.h>
#include <stdint.h>
#include <stdio.h>
#include <memory>

#ifndef WIN32
#include <signal.h>
#endif

#include <boost/algorithm/string/classification.hpp>
#include <boost/algorithm/string/replace.hpp>
#include <boost/algorithm/string/split.hpp>
#include <boost/bind.hpp>
#include <boost/interprocess/sync/file_lock.hpp>
#include <boost/thread.hpp>
#include <openssl/crypto.h>

#if ENABLE_ZMQ
#include <zmq/zmqnotificationinterface.h>
#endif

bool fFeeEstimatesInitialized = false;
bool fMainchainIdentityMismatch = false;

/** The enforcer was not verified at startup (unreachable or still
 *  syncing). MaybeVerifyEnforcer checks it on first contact. */
static std::atomic<bool> g_fEnforcerUnverified{false};
/** The enforcer's identity is pinned (enforcer transport, checked at
 *  startup), so MaybeVerifyEnforcer re-checks it while running. */
static std::atomic<bool> g_fEnforcerPinned{false};

static void RefuseEnforcer(const std::string& strWhy)
{
    const std::string strMessage = strprintf(_("mainchain ENFORCER check failed: %s. Shutting down: "
                                               "a wrong enforcer makes this node split off."), strWhy);
    LogPrintf("ERROR: %s\n", strMessage);
    uiInterface.ThreadSafeMessageBox(strMessage, "", CClientUIInterface::MSG_ERROR);
    StartShutdown();
}

/** The identity check MaybeVerifyEnforcer repeats. With no REST
 *  endpoint the enforcer is checked against the pin by itself
 *  (ProbeMainchainEnforcerOnly); with one, against the REST node
 *  (ProbeEnforcerIdentity). */
static EnforcerIdentity CheckEnforcerIdentity(std::string& strDetail)
{
    if (gArgs.GetArg("-mainchainrest", DEFAULT_MAINCHAIN_REST).empty()) {
        bool fWrongL1 = false;
        if (ProbeMainchainEnforcerOnly(strDetail, &fWrongL1))
            return ENFORCER_IDENTITY_MATCH;
        return fWrongL1 ? ENFORCER_IDENTITY_MISMATCH : ENFORCER_IDENTITY_NOTREADY;
    }
    return ProbeEnforcerIdentity(strDetail);
}

/** Every 30 s: verify an enforcer that could not be verified at startup, as
 *  startup would have: its identity (a mismatch must persist, as over
 *  startup's 60 s window), then its BIP300 settings, so a node started while
 *  its enforcer was down still checks it. */
static void MaybeVerifyEnforcer()
{
    static int nMismatch = 0;
    static int nTick = 0;
    if (!g_fEnforcerUnverified) {
        if (!g_fEnforcerPinned)
            return;
        // A verified enforcer
        // is checked again every 10 minutes (20 ticks), so a later swap to an
        // enforcer on another L1 is caught. While it disagrees: every tick, its
        // answers held (SetL1AnswersHeld), and 12 in a row (6 min) shut the node
        // down, as startup would refuse it. "Not ready" breaks a run.
        // Regtest only: -enforcerrecheckticks=<n> (gate enforcer_recheck).
        static const int nEvery = Params().NetworkIDString() == CBaseChainParams::REGTEST
                                ? std::max<int64_t>(1, gArgs.GetArg("-enforcerrecheckticks", 20)) : 20;
        if (nMismatch == 0 && ++nTick % nEvery != 0)
            return;
        std::string strDetail;
        const EnforcerIdentity r = CheckEnforcerIdentity(strDetail);
        if (r == ENFORCER_IDENTITY_MISMATCH) {
            SetL1AnswersHeld(true);
            LogPrintf("mainchain enforcer re-check: it indexes a different L1 than the pinned one (%d in a row): %s\n",
                      nMismatch + 1, strDetail);
            if (++nMismatch >= 12)
                RefuseEnforcer(strprintf("it indexes a different L1 than the pinned one (%s)", strDetail));
            return;
        }
        nMismatch = 0;
        SetL1AnswersHeld(false);
        return;
    }
    SetL1AnswersHeld(true);
    std::string strDetail;
    const EnforcerIdentity r = CheckEnforcerIdentity(strDetail);
    if (r == ENFORCER_IDENTITY_NOTREADY) {
        nMismatch = 0; // "in a row": an unanswered check breaks the run
        return;
    }
    if (r == ENFORCER_IDENTITY_MISMATCH) {
        if (++nMismatch >= 12)
            RefuseEnforcer(strprintf("it indexes a different L1 than the pinned one (%s)", strDetail));
        return;
    }
    nMismatch = 0;
    const EnforcerSettingsCheck settings = CheckEnforcerSettings(strDetail);
    if (settings == EnforcerSettingsCheck::NOTREADY)
        return;
    g_fEnforcerUnverified = false;
    if (settings == EnforcerSettingsCheck::MISMATCH) {
        RefuseEnforcer(strDetail);
        return;
    }
    SetL1AnswersHeld(false);
    LogPrintf("mainchain enforcer verified on first contact (identity and settings)\n");
}
static const bool DEFAULT_PROXYRANDOMIZE = true;
static const bool DEFAULT_REST_ENABLE = false;
static const bool DEFAULT_STOPAFTERBLOCKIMPORT = false;

std::unique_ptr<CConnman> g_connman;
std::unique_ptr<PeerLogicValidation> peerLogic;

#if ENABLE_ZMQ
static CZMQNotificationInterface* pzmqNotificationInterface = nullptr;
#endif

#ifdef WIN32
// Win32 LevelDB doesn't use filedescriptors, and the ones used for
// accessing block files don't count towards the fd_set size limit
// anyway.
#define MIN_CORE_FILEDESCRIPTORS 0
#else
#define MIN_CORE_FILEDESCRIPTORS 150
#endif

static const char* FEE_ESTIMATES_FILENAME="fee_estimates.dat";

//////////////////////////////////////////////////////////////////////////////
//
// Shutdown
//

//
// Thread management and startup/shutdown:
//
// The network-processing threads are all part of a thread group
// created by AppInit() or the Qt main() function.
//
// A clean exit happens when StartShutdown() or the SIGTERM
// signal handler sets fRequestShutdown, which makes main thread's
// WaitForShutdown() interrupts the thread group.
// And then, WaitForShutdown() makes all other on-going threads
// in the thread group join the main thread.
// Shutdown() is then called to clean up database connections, and stop other
// threads that should only be stopped after the main network-processing
// threads have exited.
//
// Shutdown for Qt is very similar, only it uses a QTimer to detect
// fRequestShutdown getting set, and then does the normal Qt
// shutdown thing.
//

std::atomic<bool> fRequestShutdown(false);
std::atomic<bool> fDumpMempoolLater(false);

void StartShutdown()
{
    fRequestShutdown = true;
}
bool ShutdownRequested()
{
    return fRequestShutdown;
}

/**
 * This is a minimally invasive approach to shutdown on LevelDB read errors from the
 * chainstate, while keeping user interface out of the common library, which is shared
 * between freebankd, and bitcoin-qt and non-server tools.
*/
class CCoinsViewErrorCatcher final : public CCoinsViewBacked
{
public:
    explicit CCoinsViewErrorCatcher(CCoinsView* view) : CCoinsViewBacked(view) {}
    bool GetCoin(const COutPoint &outpoint, Coin &coin) const override {
        try {
            return CCoinsViewBacked::GetCoin(outpoint, coin);
        } catch(const std::runtime_error& e) {
            uiInterface.ThreadSafeMessageBox(_("Error reading from database, shutting down."), "", CClientUIInterface::MSG_ERROR);
            LogPrintf("Error reading from database: %s\n", e.what());
            // Starting the shutdown sequence and returning false to the caller would be
            // interpreted as 'entry not found' (as opposed to unable to read data), and
            // could lead to invalid interpretation. Just exit immediately, as we can't
            // continue anyway, and all writes should be atomic.
            abort();
        }
    }
    // Writes do not need similar protection, as failure to write is handled by the caller.
};

static std::unique_ptr<CCoinsViewErrorCatcher> pcoinscatcher;
static std::unique_ptr<ECCVerifyHandle> globalVerifyHandle;

static boost::thread_group threadGroup;
static CScheduler scheduler;

void Interrupt()
{
    InterruptHTTPServer();
    InterruptHTTPRPC();
    InterruptRPC();
    InterruptREST();
    InterruptTorControl();
    InterruptMapPort();
    if (g_connman)
        g_connman->Interrupt();
}

void Shutdown()
{
    LogPrintf("%s: In progress...\n", __func__);
    static CCriticalSection cs_Shutdown;
    TRY_LOCK(cs_Shutdown, lockShutdown);
    if (!lockShutdown)
        return;

    /// Note: Shutdown() must be able to handle cases in which initialization failed part of the way,
    /// for example if the data directory was found to be locked.
    /// Be sure that anything that writes files or flushes caches only does this if the respective
    /// module was initialized.
    RenameThread("bitcoin-shutoff");
    mempool.AddTransactionsUpdated(1);

    StopHTTPRPC();
    StopREST();
    StopRPC();
    StopHTTPServer();
    ReleaseMiningKey();   // while the wallets (and the chainstate it reads) still exist
#ifdef ENABLE_WALLET
    FlushWallets();
#endif
    StopMapPort();

    // Because these depend on each-other, we make sure that neither can be
    // using the other before destroying them.
    if (peerLogic) UnregisterValidationInterface(peerLogic.get());
    if (g_connman) g_connman->Stop();
    peerLogic.reset();
    g_connman.reset();

    StopTorControl();

    // After everything has been shut down, but before things get flushed, stop the
    // CScheduler/checkqueue threadGroup
    threadGroup.interrupt_all();
    threadGroup.join_all();
    StopSideDBIdleThread();   // after the scheduler, which hands it switches; before the side DB closes

    if (fDumpMempoolLater && gArgs.GetArg("-persistmempool", DEFAULT_PERSIST_MEMPOOL)) {
        DumpMempool();
    }

    // Write the BMM cache to disk
    DumpBMMCache();
    DumpBMMBids();

    // Write the users WithdrawalID cache to disk
    DumpWithdrawalIDCache();

    // Write the mainchain block hash cache to disk
    DumpMainBlockCache();

    if (fFeeEstimatesInitialized)
    {
        ::feeEstimator.FlushUnconfirmed();
        fs::path est_path = GetDataDir() / FEE_ESTIMATES_FILENAME;
        CAutoFile est_fileout(fsbridge::fopen(est_path, "wb"), SER_DISK, CLIENT_VERSION);
        if (!est_fileout.IsNull())
            ::feeEstimator.Write(est_fileout);
        else
            LogPrintf("%s: Failed to write fee estimates to %s\n", __func__, est_path.string());
        fFeeEstimatesInitialized = false;
    }

    // FlushStateToDisk generates a SetBestChain callback, which we should avoid missing
    if (pcoinsTip != nullptr) {
        FlushStateToDisk();
    }

    // After there are no more peers/RPC left to give us new data which may generate
    // CValidationInterface callbacks, flush them...
    GetMainSignals().FlushBackgroundCallbacks();

    // Any future callbacks will be dropped. This should absolutely be safe - if
    // missing a callback results in an unrecoverable situation, unclean shutdown
    // would too. The only reason to do the above flushes is to let the wallet catch
    // up with our current chain to avoid any strange pruning edge cases and make
    // next startup faster by avoiding rescan.

    {
        LOCK(cs_main);
        if (pcoinsTip != nullptr) {
            FlushStateToDisk();
        }
        pcoinsTip.reset();
        pcoinscatcher.reset();
        pcoinsdbview.reset();
        pblocktree.reset();
        psidechaintree.reset();
        passettree.reset();
        pbilltree.reset();
        phousetree.reset();
        ppooltree.reset();
        punitsdb.reset();
        psidedbroot.reset();   // after its views
    }
#ifdef ENABLE_WALLET
    StopWallets();
#endif

#if ENABLE_ZMQ
    if (pzmqNotificationInterface) {
        UnregisterValidationInterface(pzmqNotificationInterface);
        delete pzmqNotificationInterface;
        pzmqNotificationInterface = nullptr;
    }
#endif

#ifndef WIN32
    try {
        fs::remove(GetPidFile());
    } catch (const fs::filesystem_error& e) {
        LogPrintf("%s: Unable to remove pidfile: %s\n", __func__, e.what());
    }
#endif
    UnregisterAllValidationInterfaces();
    GetMainSignals().UnregisterBackgroundSignalScheduler();
    GetMainSignals().UnregisterWithMempoolSignals(mempool);
#ifdef ENABLE_WALLET
    CloseWallets();
#endif
    globalVerifyHandle.reset();
    ECC_Stop();
    LogPrintf("%s: done\n", __func__);
}

/**
 * Signal handlers are very limited in what they are allowed to do.
 * The execution context the handler is invoked in is not guaranteed,
 * so we restrict handler operations to just touching variables:
 */
static void HandleSIGTERM(int)
{
    fRequestShutdown = true;
}

static void HandleSIGHUP(int)
{
    fReopenDebugLog = true;
}

#ifndef WIN32
static void registerSignalHandler(int signal, void(*handler)(int))
{
    struct sigaction sa;
    sa.sa_handler = handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;
    sigaction(signal, &sa, nullptr);
}
#endif

void OnRPCStarted()
{
    uiInterface.NotifyBlockTip.connect(&RPCNotifyBlockChange);
}

void OnRPCStopped()
{
    uiInterface.NotifyBlockTip.disconnect(&RPCNotifyBlockChange);
    RPCNotifyBlockChange(false, nullptr);
    cvBlockChange.notify_all();
    LogPrint(BCLog::RPC, "RPC stopped.\n");
}

std::string HelpMessage(HelpMessageMode mode)
{
    const auto defaultBaseParams = CreateBaseChainParams(PublicNetworkOfThisBuild());
    const auto defaultChainParams = CreateChainParams(PublicNetworkOfThisBuild());
    const bool showDebug = gArgs.GetBoolArg("-help-debug", false);

    // When adding new options to the categories, please keep and ensure alphabetical ordering.
    // Do not translate _(...) -help-debug options, Many technical terms, and only a very small audience, so is unnecessary stress to translators.
    std::string strUsage = HelpMessageGroup(_("Options:"));
    strUsage += HelpMessageOpt("-?", _("Print this help message and exit"));
    strUsage += HelpMessageOpt("-version", _("Print version and exit"));
    strUsage += HelpMessageOpt("-alertnotify=<cmd>", _("Execute command when a relevant alert is received or we see a really long fork (%s in cmd is replaced by message)"));
    strUsage +=HelpMessageOpt("-assumevalid=<hex>", strprintf(_("If this block is in the chain assume that it and its ancestors are valid and potentially skip their script verification (0 to verify all, default: %s)"), defaultChainParams->GetConsensus().defaultAssumeValid.GetHex()));
    strUsage += HelpMessageOpt("-blocknotify=<cmd>", _("Execute command when the best block changes (%s in cmd is replaced by block hash)"));
    strUsage += HelpMessageOpt("-blockreconstructionextratxn=<n>", strprintf(_("Extra transactions to keep in memory for compact block reconstructions (default: %u)"), DEFAULT_BLOCK_RECONSTRUCTION_EXTRA_TXN));
    if (showDebug)
        strUsage += HelpMessageOpt("-blocksonly", strprintf(_("Whether to operate in a blocks only mode (default: %u)"), DEFAULT_BLOCKSONLY));
    strUsage += HelpMessageOpt("-conf=<file>", strprintf(_("Specify configuration file. Relative paths will be prefixed by datadir location. (default: %s)"), BITCOIN_CONF_FILENAME));
    if (mode == HMM_BITCOIND)
    {
#if HAVE_DECL_DAEMON
        strUsage += HelpMessageOpt("-daemon", _("Run in the background as a daemon and accept commands"));
#endif
    }
    strUsage += HelpMessageOpt("-datadir=<dir>", _("Specify data directory"));
    if (showDebug) {
        strUsage += HelpMessageOpt("-dbbatchsize", strprintf("Maximum database write batch size in bytes (default: %u)", nDefaultDbBatchSize));
    }
    strUsage += HelpMessageOpt("-sidedbundodepth=<n>", strprintf("Keep the house, bill and pool undo records of the last <n> blocks; a reorg deeper than that is refused (-reindex recovers). 0 keeps all (default: %u)", DEFAULT_SIDEDB_UNDO_DEPTH));
    strUsage += HelpMessageOpt("-dbcache=<n>", strprintf(_("Set database cache size in megabytes (%d to %d, default: %d)"), nMinDbCache, nMaxDbCache, nDefaultDbCache));
    strUsage += HelpMessageOpt("-debuglogfile=<file>", strprintf(_("Specify location of debug log file. Relative paths will be prefixed by a net-specific datadir location. (default: %s)"), DEFAULT_DEBUGLOGFILE));
    if (showDebug)
        strUsage += HelpMessageOpt("-feefilter", strprintf("Tell other nodes to filter invs to us by our mempool min fee (default: %u)", DEFAULT_FEEFILTER));
    strUsage += HelpMessageOpt("-loadblock=<file>", _("Imports blocks from external blk000??.dat file on startup"));
    strUsage += HelpMessageOpt("-maxmempool=<n>", strprintf(_("Keep the transaction memory pool below <n> megabytes (default: %u)"), DEFAULT_MAX_MEMPOOL_SIZE));
    strUsage += HelpMessageOpt("-maxorphantx=<n>", strprintf(_("Keep at most <n> unconnectable transactions in memory (default: %u)"), DEFAULT_MAX_ORPHAN_TRANSACTIONS));
    strUsage += HelpMessageOpt("-mempoolexpiry=<n>", strprintf(_("Do not keep transactions in the mempool longer than <n> hours (default: %u)"), DEFAULT_MEMPOOL_EXPIRY));
    strUsage += HelpMessageOpt("-par=<n>", strprintf(_("Set the number of script verification threads (%u to %d, 0 = auto, <0 = leave that many cores free, default: %d)"),
        -GetNumCores(), MAX_SCRIPTCHECK_THREADS, DEFAULT_SCRIPTCHECK_THREADS));
    strUsage += HelpMessageOpt("-persistmempool", strprintf(_("Whether to save the mempool on shutdown and load on restart (default: %u)"), DEFAULT_PERSIST_MEMPOOL));
#ifndef WIN32
    strUsage += HelpMessageOpt("-pid=<file>", strprintf(_("Specify pid file. Relative paths will be prefixed by a net-specific datadir location. (default: %s)"), BITCOIN_PID_FILENAME));
#endif
    strUsage += HelpMessageOpt("-prune=<n>", strprintf(_("Reduce storage requirements by enabling pruning (deleting) of old blocks. This allows the pruneblockchain RPC to be called to delete specific blocks, and enables automatic pruning of old blocks if a target size in MiB is provided. This mode is incompatible with -txindex and -rescan. "
            "Warning: Reverting this setting requires re-downloading the entire blockchain. "
            "(default: 0 = disable pruning blocks, 1 = allow manual pruning via RPC, >%u = automatically prune block files to stay under the specified target size in MiB)"), MIN_DISK_SPACE_FOR_BLOCK_FILES / 1024 / 1024));
    strUsage += HelpMessageOpt("-reindex", _("Rebuild chain state and block index from the blk*.dat files on disk"));
    strUsage += HelpMessageOpt("-reindex-chainstate", _("Rebuild chain state from the currently indexed blocks"));
#ifndef WIN32
    strUsage += HelpMessageOpt("-sysperms", _("Create new files with system default permissions, instead of umask 077 (only effective with disabled wallet functionality)"));
#endif
    strUsage += HelpMessageOpt("-txindex", strprintf(_("Maintain a full transaction index, used by the getrawtransaction rpc call (default: %u)"), DEFAULT_TXINDEX));

    strUsage += HelpMessageGroup(_("Connection options:"));
    strUsage += HelpMessageOpt("-addnode=<ip>", _("Add a node to connect to and attempt to keep the connection open (see the `addnode` RPC command help for more info)"));
    strUsage += HelpMessageOpt("-banscore=<n>", strprintf(_("Threshold for disconnecting misbehaving peers (default: %u)"), DEFAULT_BANSCORE_THRESHOLD));
    strUsage += HelpMessageOpt("-bantime=<n>", strprintf(_("Number of seconds to keep misbehaving peers from reconnecting (default: %u)"), DEFAULT_MISBEHAVING_BANTIME));
    strUsage += HelpMessageOpt("-bind=<addr>", _("Bind to given address and always listen on it. Use [host]:port notation for IPv6"));
    strUsage += HelpMessageOpt("-connect=<ip>", _("Connect only to the specified node(s); -connect=0 disables automatic connections (the rules for this peer are the same as for -addnode)"));
    strUsage += HelpMessageOpt("-discover", _("Discover own IP addresses (default: 1 when listening and no -externalip or -proxy)"));
    strUsage += HelpMessageOpt("-dns", _("Allow DNS lookups for -addnode, -seednode and -connect") + " " + strprintf(_("(default: %u)"), DEFAULT_NAME_LOOKUP));
    strUsage += HelpMessageOpt("-dnsseed", _("Query for peer addresses via DNS lookup, if low on addresses (default: 1 unless -connect used)"));
    strUsage += HelpMessageOpt("-externalip=<ip>", _("Specify your own public address"));
    strUsage += HelpMessageOpt("-forcednsseed", strprintf(_("Always query for peer addresses via DNS lookup (default: %u)"), DEFAULT_FORCEDNSSEED));
    strUsage += HelpMessageOpt("-listen", _("Accept connections from outside (default: 1 if no -proxy or -connect)"));
    strUsage += HelpMessageOpt("-listenonion", strprintf(_("Automatically create Tor hidden service (default: %d)"), DEFAULT_LISTEN_ONION));
    strUsage += HelpMessageOpt("-maxconnections=<n>", strprintf(_("Maintain at most <n> connections to peers (default: %u)"), DEFAULT_MAX_PEER_CONNECTIONS));
    strUsage += HelpMessageOpt("-maxreceivebuffer=<n>", strprintf(_("Maximum per-connection receive buffer, <n>*1000 bytes (default: %u)"), DEFAULT_MAXRECEIVEBUFFER));
    strUsage += HelpMessageOpt("-maxsendbuffer=<n>", strprintf(_("Maximum per-connection send buffer, <n>*1000 bytes (default: %u)"), DEFAULT_MAXSENDBUFFER));
    strUsage += HelpMessageOpt("-maxtimeadjustment", strprintf(_("Maximum allowed median peer time offset adjustment. Local perspective of time may be influenced by peers forward or backward by this amount. (default: %u seconds)"), DEFAULT_MAX_TIME_ADJUSTMENT));
    strUsage += HelpMessageOpt("-maxuploadtarget=<n>", strprintf(_("Tries to keep outbound traffic under the given target (in MiB per 24h), 0 = no limit (default: %d)"), DEFAULT_MAX_UPLOAD_TARGET));
    strUsage += HelpMessageOpt("-onion=<ip:port>", strprintf(_("Use separate SOCKS5 proxy to reach peers via Tor hidden services (default: %s)"), "-proxy"));
    strUsage += HelpMessageOpt("-onlynet=<net>", _("Only connect to nodes in network <net> (ipv4, ipv6 or onion)"));
    strUsage += HelpMessageOpt("-peerbloomfilters", strprintf(_("Support filtering of blocks and transaction with bloom filters (default: %u)"), DEFAULT_PEERBLOOMFILTERS));
    strUsage += HelpMessageOpt("-permitbaremultisig", strprintf(_("Relay non-P2SH multisig (default: %u)"), DEFAULT_PERMIT_BAREMULTISIG));
    strUsage += HelpMessageOpt("-port=<port>", strprintf(_("Listen for connections on <port> (default: %u)"), defaultChainParams->GetDefaultPort()));
    strUsage += HelpMessageOpt("-proxy=<ip:port>", _("Connect through SOCKS5 proxy"));
    strUsage += HelpMessageOpt("-proxyrandomize", strprintf(_("Randomize credentials for every proxy connection. This enables Tor stream isolation (default: %u)"), DEFAULT_PROXYRANDOMIZE));
    strUsage += HelpMessageOpt("-seednode=<ip>", _("Connect to a node to retrieve peer addresses, and disconnect"));
    strUsage += HelpMessageOpt("-timeout=<n>", strprintf(_("Specify connection timeout in milliseconds (minimum: 1, default: %d)"), DEFAULT_CONNECT_TIMEOUT));
    strUsage += HelpMessageOpt("-torcontrol=<ip>:<port>", strprintf(_("Tor control port to use if onion listening enabled (default: %s)"), DEFAULT_TOR_CONTROL));
    strUsage += HelpMessageOpt("-torpassword=<pass>", _("Tor control port password (default: empty)"));
#ifdef USE_UPNP
#if USE_UPNP
    strUsage += HelpMessageOpt("-upnp", _("Use UPnP to map the listening port (default: 1 when listening and no -proxy)"));
#else
    strUsage += HelpMessageOpt("-upnp", strprintf(_("Use UPnP to map the listening port (default: %u)"), 0));
#endif
#endif
    strUsage += HelpMessageOpt("-whitebind=<addr>", _("Bind to given address and whitelist peers connecting to it. Use [host]:port notation for IPv6"));
    strUsage += HelpMessageOpt("-whitelist=<IP address or network>", _("Whitelist peers connecting from the given IP address (e.g. 1.2.3.4) or CIDR notated network (e.g. 1.2.3.0/24). Can be specified multiple times.") +
        " " + _("Whitelisted peers cannot be DoS banned and their transactions are always relayed, even if they are already in the mempool, useful e.g. for a gateway"));

#ifdef ENABLE_WALLET
    strUsage += GetWalletHelpString(showDebug);
#endif

#if ENABLE_ZMQ
    strUsage += HelpMessageGroup(_("ZeroMQ notification options:"));
    strUsage += HelpMessageOpt("-zmqpubhashblock=<address>", _("Enable publish hash block in <address>"));
    strUsage += HelpMessageOpt("-zmqpubhashtx=<address>", _("Enable publish hash transaction in <address>"));
    strUsage += HelpMessageOpt("-zmqpubrawblock=<address>", _("Enable publish raw block in <address>"));
    strUsage += HelpMessageOpt("-zmqpubrawtx=<address>", _("Enable publish raw transaction in <address>"));
#endif

    strUsage += HelpMessageGroup(_("Debugging/Testing options:"));
    if (showDebug)
    {
        strUsage += HelpMessageOpt("-checkblocks=<n>", strprintf(_("How many blocks to check at startup (default: %u, 0 = all)"), DEFAULT_CHECKBLOCKS));
        strUsage += HelpMessageOpt("-checklevel=<n>", strprintf(_("How thorough the block verification of -checkblocks is (0-4, default: %u)"), DEFAULT_CHECKLEVEL));
        strUsage += HelpMessageOpt("-checkblockindex", strprintf("Do a full consistency check for mapBlockIndex, setBlockIndexCandidates, chainActive and mapBlocksUnlinked occasionally. Also sets -checkmempool (default: %u)", defaultChainParams->DefaultConsistencyChecks()));
        strUsage += HelpMessageOpt("-checkmempool=<n>", strprintf("Run checks every <n> transactions (default: %u)", defaultChainParams->DefaultConsistencyChecks()));
        strUsage += HelpMessageOpt("-checkstages=<0|1|record>", strprintf("Check the stage order of each FreeBank op check: 1 aborts on a read its stage doesn't allow, 0 logs each kind once (tagged FB-STAGE-ORDER), record logs every one and every index or scan read before an op's authorizer; 1 and record on regtest only (default: %u)", defaultChainParams->DefaultConsistencyChecks()));
        strUsage += HelpMessageOpt("-checkclockindex", strprintf("Read each clock record the clock index serves from the units database too, and abort on a difference (regtest only; default: %u)", defaultChainParams->DefaultConsistencyChecks()));
        strUsage += HelpMessageOpt("-checkpoints", strprintf("Disable expensive verification for known chain history (default: %u)", DEFAULT_CHECKPOINTS_ENABLED));
        strUsage += HelpMessageOpt("-disablesafemode", strprintf("Disable safemode, override a real safe mode event (default: %u)", DEFAULT_DISABLE_SAFEMODE));
        strUsage += HelpMessageOpt("-deprecatedrpc=<method>", "Allows deprecated RPC method(s) to be used");
        strUsage += HelpMessageOpt("-testsafemode", strprintf("Force safe mode (default: %u)", DEFAULT_TESTSAFEMODE));
        strUsage += HelpMessageOpt("-dropmessagestest=<n>", "Randomly drop 1 of every <n> network messages");
        strUsage += HelpMessageOpt("-fuzzmessagestest=<n>", "Randomly fuzz 1 of every <n> network messages");
        strUsage += HelpMessageOpt("-stopafterblockimport", strprintf("Stop running after importing blocks from disk (default: %u)", DEFAULT_STOPAFTERBLOCKIMPORT));
        strUsage += HelpMessageOpt("-stopatheight", strprintf("Stop running after reaching the given height in the main chain (default: %u)", DEFAULT_STOPATHEIGHT));

        strUsage += HelpMessageOpt("-limitancestorcount=<n>", strprintf("Do not accept transactions if number of in-mempool ancestors is <n> or more (default: %u)", DEFAULT_ANCESTOR_LIMIT));
        strUsage += HelpMessageOpt("-limitancestorsize=<n>", strprintf("Do not accept transactions whose size with all in-mempool ancestors exceeds <n> kilobytes (default: %u)", DEFAULT_ANCESTOR_SIZE_LIMIT));
        strUsage += HelpMessageOpt("-limitdescendantcount=<n>", strprintf("Do not accept transactions if any ancestor would have <n> or more in-mempool descendants (default: %u)", DEFAULT_DESCENDANT_LIMIT));
        strUsage += HelpMessageOpt("-limitdescendantsize=<n>", strprintf("Do not accept transactions if any ancestor would have more than <n> kilobytes of in-mempool descendants (default: %u).", DEFAULT_DESCENDANT_SIZE_LIMIT));
        strUsage += HelpMessageOpt("-vbparams=deployment:start:end", "Use given start/end times for specified version bits deployment (regtest-only)");
        strUsage += HelpMessageOpt("-depositstartheight=<n>", "Credit only slot-130 treasury changes in L1 blocks at or above this L1 height, as a chain restarted on an L1 with a treasury history does (regtest-only; default: 0, all)");
        strUsage += HelpMessageOpt("-housepooltime=<t>", "Median time from which house note pools are open (regtest-only; 0 = from genesis; default: never)");
        strUsage += HelpMessageOpt("-dollarpooltime=<t>", "Median time from which dollar-token pools are open (regtest-only; 0 = from genesis; default: never)");
        strUsage += HelpMessageOpt("-nativetokenheight=<n>", "Height from which the gold and USD rules apply, while they are being built (regtest-only; 0 = from genesis; default: never)");
        strUsage += HelpMessageOpt("-familyruleheight=<n>", "Height from which the family refactor's rule changes apply, while it is being built (regtest-only; 0 = from genesis; default: never)");
        strUsage += HelpMessageOpt("-realclock", "Count Gold B's windows (swap deadlines, cures, 30/90-day highs, ramps) on the real chain clock - 600 s of active time per clock block, from block median times - as public networks do, instead of in blocks (regtest-only test hook; move time with setmocktime)");
        strUsage += HelpMessageOpt("-maxmempoolbytes=<n>", "Keep the transaction memory pool below <n> bytes, overriding -maxmempool (regtest-only test hook)");
        strUsage += HelpMessageOpt("-checkdamagescope", "Assert that every units read has a damage scope open and that every scope's owner consults it (regtest-only check; the strict suite sets it)");
        strUsage += HelpMessageOpt("-testdamagepoint=<name>[@<height>]", "Record a damaged read at the named point, as a damaged record read there would: connect-pertx, connect-writephase, mempool, sweep, miner, startup, replay, disconnect, wallet-before-commit or wallet-after-commit. With @<height>, only at that block height (the next block's for mempool, sweep and miner), else at every hit (regtest-only test hook)");
        strUsage += HelpMessageOpt("-testcrashpoint=<name>[@<height>]", "Exit at once, without flushing, at the named side-DB point: connect-before-sidedb (the block's side-DB batch staged, not committed), connect-after-sidedb or disconnect-after-sidedb (right after the one side-DB commit or restore). The per-DB names from before refactor 2, connect-after-<db> (<db> one of sidechain, bill, redo, house, units, pool) and disconnect-after-<db> (sidechain, units, pool, house, bill), are aliases of the point after the one commit or restore. connect-sidedb-throw and disconnect-sidedb-throw do not exit: the one side-DB commit or restore throws, as a disk error does (CR1-7). With @<height>, only at the block of that height, else at the first hit (regtest-only test hook)");
        strUsage += HelpMessageOpt("-replaylog", "Write FBREJ (each op's verdict), FBDBH (side-DB hashes after each block connect, disconnect and replay), FBEVICT (tip-change evictions) and FBTPL (each template's txids) lines to replay.log in the data directory, for the record/replay harness (regtest-only test hook)");
        strUsage += HelpMessageOpt("-replaylogbymeaning=<n>", "With -replaylog, the form of FBDBH's hashes and counts, as getsidedbhashes <n> gives them: 1 (or the bare switch) leaves out the bill and house last-id record while it holds 0; 2 also leaves out the bookkeeping records refactor step 3 changes (house N and u, bill u and r, pool u); 4 (RF-6) as 2, with each house record as master's v15 bytes and house O and P left out; 0 byte for byte (regtest-only test hook)");
        strUsage += HelpMessageOpt("-pegbundlewindow=<n>", strprintf("The withdrawal-bundle guard reads the L1 withdrawal events of only the last <n> L1 blocks (regtest-only test hook; default: %d)", PEG_BUNDLE_WINDOW_DEFAULT));
        strUsage += HelpMessageOpt("-dormant=<0|1>", "Run the chain dormant (no block after genesis), as FreeBank mainnet ships (regtest-only)");
        strUsage += HelpMessageOpt("-memberopguard=0", "Let a second member op for a house into the mempool, to test the block rule (regtest-only)");
        strUsage += HelpMessageOpt("-mintpendingguard=0", "Let MINTs of one token into the mempool past its room together, to test the block template's skip (regtest-only)");
        strUsage += HelpMessageOpt("-rateopguard=0", "Let a second rate op for a house into the mempool and the block template, to test the block rule (regtest-only)");
        strUsage += HelpMessageOpt("-tokenslotguard=0", "Let a second op in one token slot (an issuer's MINT / FREEZE / UNFREEZE of a token, a POST's issued or spent mark, a keyset) into the mempool, to test the block template's skip (regtest-only)");
    }
    strUsage += HelpMessageOpt("-debug=<category>", strprintf(_("Output debugging information (default: %u, supplying <category> is optional)"), 0) + ". " +
        _("If <category> is not supplied or if <category> = 1, output all debugging information.") + " " + _("<category> can be:") + " " + ListLogCategories() + ".");
    strUsage += HelpMessageOpt("-debugexclude=<category>", strprintf(_("Exclude debugging information for a category. Can be used in conjunction with -debug=1 to output debug logs for all categories except one or more specified categories.")));
    strUsage += HelpMessageOpt("-help-debug", _("Show all debugging options (usage: --help -help-debug)"));
    strUsage += HelpMessageOpt("-logips", strprintf(_("Include IP addresses in debug output (default: %u)"), DEFAULT_LOGIPS));
    strUsage += HelpMessageOpt("-logtimestamps", strprintf(_("Prepend debug output with timestamp (default: %u)"), DEFAULT_LOGTIMESTAMPS));
    if (showDebug)
    {
        strUsage += HelpMessageOpt("-logtimemicros", strprintf("Add microsecond precision to debug timestamps (default: %u)", DEFAULT_LOGTIMEMICROS));
        strUsage += HelpMessageOpt("-mocktime=<n>", "Replace actual time with <n> seconds since epoch (default: 0)");
        strUsage += HelpMessageOpt("-maxsigcachesize=<n>", strprintf("Limit sum of signature cache and script execution cache sizes to <n> MiB (default: %u)", DEFAULT_MAX_SIG_CACHE_SIZE));
        strUsage += HelpMessageOpt("-maxtipage=<n>", strprintf("Maximum tip age in seconds to consider node in initial block download (default: %u, regtest: %u)", DEFAULT_MAX_TIP_AGE_FREEBANK, DEFAULT_MAX_TIP_AGE));
    }
    strUsage += HelpMessageOpt("-maxtxfee=<amt>", strprintf(_("Maximum total fees (in %s) to use in a single wallet transaction or raw transaction; setting this too low may abort large transactions (default: %s)"),
        CURRENCY_UNIT, FormatMoney(DEFAULT_TRANSACTION_MAXFEE)));
    if (showDebug)
    {
        strUsage += HelpMessageOpt("-printpriority", strprintf("Log transaction fee per kB when mining blocks (default: %u)", DEFAULT_PRINTPRIORITY));
    }
    strUsage += HelpMessageOpt("-printtoconsole", _("Send trace/debug info to console instead of debug.log file"));
    strUsage += HelpMessageOpt("-shrinkdebugfile", _("Shrink debug.log file on client startup (default: 1 when no -debug)"));
    strUsage += HelpMessageOpt("-uacomment=<cmt>", _("Append comment to the user agent string"));

    AppendParamsHelpMessages(strUsage, showDebug);

    strUsage += HelpMessageGroup(_("Node relay options:"));
    if (showDebug) {
        strUsage += HelpMessageOpt("-acceptnonstdtxn", strprintf("Relay and mine \"non-standard\" transactions (regtest only)"));
        strUsage += HelpMessageOpt("-incrementalrelayfee=<amt>", strprintf("Fee rate (in %s/kB) used to define cost of relay, used for mempool limiting and BIP 125 replacement. (default: %s)", CURRENCY_UNIT, FormatMoney(DEFAULT_INCREMENTAL_RELAY_FEE)));
        strUsage += HelpMessageOpt("-dustrelayfee=<amt>", strprintf("Fee rate (in %s/kB) used to defined dust, the value of an output such that it will cost more than its value in fees at this fee rate to spend it. (default: %s)", CURRENCY_UNIT, FormatMoney(DUST_RELAY_TX_FEE)));
    }
    strUsage += HelpMessageOpt("-bytespersigop", strprintf(_("Equivalent bytes per sigop in transactions for relay and mining (default: %u)"), DEFAULT_BYTES_PER_SIGOP));
    strUsage += HelpMessageOpt("-datacarrier", strprintf(_("Relay and mine data carrier transactions (default: %u)"), DEFAULT_ACCEPT_DATACARRIER));
    strUsage += HelpMessageOpt("-datacarriersize", strprintf(_("Maximum size of data in data carrier transactions we relay and mine (default: %u)"), MAX_OP_RETURN_RELAY));
    strUsage += HelpMessageOpt("-mempoolreplacement", strprintf(_("Enable transaction replacement in the memory pool (default: %u)"), DEFAULT_ENABLE_REPLACEMENT));
    strUsage += HelpMessageOpt("-minrelaytxfee=<amt>", strprintf(_("Fees (in %s/kB) smaller than this are considered zero fee for relaying, mining and transaction creation (default: %s)"),
        CURRENCY_UNIT, FormatMoney(DEFAULT_MIN_RELAY_TX_FEE)));
    strUsage += HelpMessageOpt("-whitelistforcerelay", strprintf(_("Force relay of transactions from whitelisted peers even if they violate local relay policy (default: %d)"), DEFAULT_WHITELISTFORCERELAY));
    strUsage += HelpMessageOpt("-whitelistrelay", strprintf(_("Accept relayed transactions received from whitelisted peers even when not relaying transactions (default: %d)"), DEFAULT_WHITELISTRELAY));

    strUsage += HelpMessageGroup(_("Block creation options:"));
    if (showDebug)
        strUsage += HelpMessageOpt("-blockmaxsize=<n>", "Set maximum BIP141 block weight to this * 4. Deprecated, use blockmaxweight");
    strUsage += HelpMessageOpt("-blockmaxweight=<n>", strprintf(_("Set maximum BIP141 block weight (default: %d)"), DEFAULT_BLOCK_MAX_WEIGHT));
    strUsage += HelpMessageOpt("-blockmintxfee=<amt>", strprintf(_("Set lowest fee rate (in %s/kB) for transactions to be included in block creation. (default: %s)"), CURRENCY_UNIT, FormatMoney(DEFAULT_BLOCK_MIN_TX_FEE)));
    if (showDebug)
        strUsage += HelpMessageOpt("-blockversion=<n>", "Override block version to test forking scenarios");
    strUsage += HelpMessageOpt("-bmmblockmaxweight=<n>", strprintf(_("Cap the weight of the transactions in a get_block_template block at <n> (the BMM engine stores every template it bids on). Deposits are added after them and are not capped. Never above -blockmaxweight (default: %u)"), DEFAULT_BMM_BLOCK_MAX_WEIGHT));
    strUsage += HelpMessageOpt("-bmmbidder=<who>", _("Who bids for this node's blocks. \"engine\": an outside BMM engine (BitWindow) bids through get_block_template, so refreshbmm only connects won blocks and never bids, and get_block_template refuses on an eCash tip refreshbmm already bid on. Unset: no guard; do not let two bidders drive one node (default: unset)"));
    strUsage += HelpMessageOpt("-coinbasetag=<name>", strprintf(_("Write this name into the coinbase of every block this node produces, after the height and the extra nonce, so block explorers can credit the block to you. 1 to %u printable ASCII characters. Not a consensus setting: nodes without it accept tagged blocks (default: none)"), MAX_COINBASE_TAG_BYTES));

    strUsage += HelpMessageGroup(_("RPC server options:"));
    strUsage += HelpMessageOpt("-rest", strprintf(_("Accept public REST requests (default: %u)"), DEFAULT_REST_ENABLE));
    strUsage += HelpMessageOpt("-rpcallowip=<ip>", _("Allow JSON-RPC connections from specified source. Valid for <ip> are a single IP (e.g. 1.2.3.4), a network/netmask (e.g. 1.2.3.4/255.255.255.0) or a network/CIDR (e.g. 1.2.3.4/24). This option can be specified multiple times"));
    strUsage += HelpMessageOpt("-rpcauth=<userpw>", _("Username and hashed password for JSON-RPC connections. The field <userpw> comes in the format: <USERNAME>:<SALT>$<HASH>. A canonical python script is included in share/rpcuser. The client then connects normally using the rpcuser=<USERNAME>/rpcpassword=<PASSWORD> pair of arguments. This option can be specified multiple times"));
    strUsage += HelpMessageOpt("-rpcbind=<addr>[:port]", _("Bind to given address to listen for JSON-RPC connections. This option is ignored unless -rpcallowip is also passed. Port is optional and overrides -rpcport. Use [host]:port notation for IPv6. This option can be specified multiple times (default: 127.0.0.1 and ::1 i.e., localhost). -rpcallowip without -rpcbind would bind 0.0.0.0 and :: (all addresses), so the node refuses to start with that combination except on regtest"));
    strUsage += HelpMessageOpt("-rpccookiefile=<loc>", _("Location of the auth cookie. Relative paths will be prefixed by a net-specific datadir location. (default: data dir)"));
    strUsage += HelpMessageOpt("-rpcpassword=<pw>", _("Password for JSON-RPC connections"));
    strUsage += HelpMessageOpt("-rpcport=<port>", strprintf(_("Listen for JSON-RPC connections on <port> (default: %u)"), defaultBaseParams->RPCPort()));
    strUsage += HelpMessageOpt("-rpcserialversion", strprintf(_("Sets the serialization of raw transaction or block hex returned in non-verbose mode, non-segwit(0) or segwit(1) (default: %d)"), DEFAULT_RPC_SERIALIZE_VERSION));
    if (showDebug)
        strUsage += HelpMessageOpt("-rpcservertimeout=<n>", strprintf("Timeout during HTTP requests (default: %d)", DEFAULT_HTTP_SERVER_TIMEOUT));
    strUsage += HelpMessageOpt("-rpcthreads=<n>", strprintf(_("Set the number of threads to service RPC calls (default: %d)"), DEFAULT_HTTP_THREADS));
    strUsage += HelpMessageOpt("-rpcuser=<user>", _("Username for JSON-RPC connections"));
    if (showDebug)
        strUsage += HelpMessageOpt("-rpcworkqueue=<n>", strprintf("Set the depth of the work queue to service RPC calls (default: %d)", DEFAULT_HTTP_WORKQUEUE));
    strUsage += HelpMessageOpt("-server", _("Accept command line and JSON-RPC commands"));

    strUsage += HelpMessageGroup(_("Sidechain options:"));
    strUsage += HelpMessageOpt("-mainchaintransport=<mode>", _("How to reach the mainchain: enforcer (CUSF bip300301_enforcer; default) or jsonrpc (drivechain-patched node HTTP-RPC; default on regtest)"));
    strUsage += HelpMessageOpt("-enforceraddr=<addr:port>", _("CUSF enforcer address (its gRPC/Connect port) for -mainchaintransport=enforcer (default: 127.0.0.1:50051)"));
    strUsage += HelpMessageOpt("-enforcertransport=<mode>", strprintf(_("How -mainchaintransport=enforcer talks to the enforcer: connect (the Connect protocol, JSON over a persistent HTTP/1.1 connection; needs no other program) or grpcurl (one grpcurl process per call, see -grpcurlbin) (default: %s)"), DEFAULT_ENFORCER_TRANSPORT));
    strUsage += HelpMessageOpt("-grpcurlbin=<path>", _("grpcurl binary used by -enforcertransport=grpcurl (default: the first grpcurl in PATH, next to freebankd, /opt/homebrew/bin or /usr/local/bin; getmainchaininfo shows which)"));
    strUsage += HelpMessageOpt("-mainchainrest=<addr:port>", _("Mainchain node REST endpoint (needs bitcoind -rest -txindex) for enforcer-transport deposit crediting; probed at startup (default: 127.0.0.1:38332)"));
    strUsage += HelpMessageOpt("-mainchainchain=<name>", _("L1 IDENTITY PIN: refuse to start unless the mainchain reports this chain name (main/test/signet/regtest). Reachability is not identity - a second node taking the default -mainchainrest will happily follow SOMEONE ELSE'S mainchain."));
    strUsage += HelpMessageOpt("-mainchainchallenge=<hex>", _("L1 IDENTITY PIN for signet: refuse to start unless the mainchain reports this signet_challenge. Required to tell two custom signets apart - they share a chain name AND a genesis hash (Core's signet genesis is hardcoded, not derived from the challenge)."));
    strUsage += HelpMessageOpt("-mainchainblockpin=<height>:<blockhash>", _("L1 IDENTITY PIN for a mainnet-family L1 (a forknet such as eCash alphanet, or mainnet): refuse to start unless the mainchain's active chain carries this block hash at this height. A forknet has no signet_challenge and is byte-identical to Bitcoin below its fork height, so pin the fork block. Outside regtest the enforcer transport requires -mainchainchallenge OR a block pin; mainnet and easynet have their own built in (mainnet 973728, easynet the L1 genesis), and an explicit pin wins."));
    strUsage += HelpMessageOpt("-replaycachewait=<n>", strprintf(_("Before a block replay (-reindex, -reindex-chainstate, -loadblock, bootstrap.dat) the mainchain block cache is filled from the mainchain first. Give up and refuse to start after <n> seconds without progress; a pending -reindex resumes on the next start (0 = wait until shutdown, default: %d)"), DEFAULT_REPLAY_CACHE_WAIT));
    strUsage += HelpMessageOpt("-cusfbundleformat", _("Regtest only: build withdrawal bundles in the CUSF enforcer BlindedM6 layout (bench testing; on public networks the layout is fixed by network consensus)"));
    strUsage += HelpMessageOpt("-minwithdrawal=<n>", strprintf(_("Minimum number of pending withdrawals before this node forms a withdrawal bundle (policy, not consensus; default: %u). Set 1 to bundle a lone withdrawal."), DEFAULT_MIN_WITHDRAWAL_CREATE_BUNDLE));
    strUsage += HelpMessageOpt("-attestcadence=<n>", _("Regtest only: override the house reserve-attestation cadence in blocks (default: 144; integration-gate knob)"));
    strUsage += HelpMessageOpt("-housefailfast", _("Regtest only when disabled: set 0 to bypass the wallet's one-op-per-house fail-fast so ops reach ATMP (integration-gate knob; changes WHICH LAYER refuses, never whether it is refused - consensus is untouched; default: 1)"));
    strUsage += HelpMessageOpt("-rampperiod=<n>", _("Regtest only: override the escrow ramp period in clock blocks (default: 1 on regtest; integration-gate knob for a TOPUP merging into a young tranche)"));
    strUsage += HelpMessageOpt("-stressedwindow=<n>", _("Regtest only: override the Stressed->Insolvent window in blocks (default: 1008; integration-gate knob)"));
    strUsage += HelpMessageOpt("-diskformatversion=<n>", _("Regtest only: write and demand this on-disk undo/coins record format version (default: compiled-in; exists so the format gate itself can be tested)"));
    strUsage += HelpMessageOpt("-disklayoutstamp=<hex>", _("Regtest only: write and demand this on-disk layout stamp, 16 hex digits (default: compiled-in; exists so the stamp gate itself can be tested)"));

    return strUsage;
}

std::string LicenseInfo()
{
    const std::string URL_SOURCE_CODE = "<https://github.com/mbdrivechains/freebank>";
    const std::string URL_WEBSITE = "<https://github.com/mbdrivechains/freebank>";

    return CopyrightHolders(strprintf(_("Copyright (C) %i-%i"), 2009, COPYRIGHT_YEAR) + " ") + "\n" +
           "\n" +
           strprintf(_("Please contribute if you find %s useful. "
                       "Visit %s for further information about the software."),
               PACKAGE_NAME, URL_WEBSITE) +
           "\n" +
           strprintf(_("The source code is available from %s."),
               URL_SOURCE_CODE) +
           "\n" +
           "\n" +
           FREEBANK_NOTICE_SHORT +
           strprintf(_("Distributed under the MIT software license, see the accompanying file %s or %s"), "COPYING", "<https://opensource.org/licenses/MIT>") + "\n" +
           "\n" +
           strprintf(_("This product includes software developed by the OpenSSL Project for use in the OpenSSL Toolkit %s and cryptographic software written by Eric Young and UPnP software written by Thomas Bernard."), "<https://www.openssl.org>") +
           "\n";
}

static void BlockNotifyCallback(bool initialSync, const CBlockIndex *pBlockIndex)
{
    if (initialSync || !pBlockIndex)
        return;

    std::string strCmd = gArgs.GetArg("-blocknotify", "");
    if (!strCmd.empty()) {
        boost::replace_all(strCmd, "%s", pBlockIndex->GetBlockHash().GetHex());
        std::thread t(runCommand, strCmd);
        t.detach(); // thread runs free
    }
}

static bool fHaveGenesis = false;
static CWaitableCriticalSection cs_GenesisWait;
static CConditionVariable condvar_GenesisWait;

static void BlockNotifyGenesisWait(bool, const CBlockIndex *pBlockIndex)
{
    if (pBlockIndex != nullptr) {
        {
            WaitableLock lock_GenesisWait(cs_GenesisWait);
            fHaveGenesis = true;
        }
        condvar_GenesisWait.notify_all();
    }
}

struct CImportingNow
{
    CImportingNow() {
        assert(fImporting == false);
        fImporting = true;
    }

    ~CImportingNow() {
        assert(fImporting == true);
        fImporting = false;
    }
};


// If we're using -prune with -reindex, then delete block files that will be ignored by the
// reindex.  Since reindexing works by starting at block file 0 and looping until a blockfile
// is missing, do the same here to delete any later block files after a gap.  Also delete all
// rev files since they'll be rewritten by the reindex anyway.  This ensures that vinfoBlockFile
// is in sync with what's actually on disk by the time we start downloading, so that pruning
// works correctly.
void CleanupBlockRevFiles()
{
    std::map<std::string, fs::path> mapBlockFiles;

    // Glob all blk?????.dat and rev?????.dat files from the blocks directory.
    // Remove the rev files immediately and insert the blk file paths into an
    // ordered map keyed by block file index.
    LogPrintf("Removing unusable blk?????.dat and rev?????.dat files for -reindex with -prune\n");
    fs::path blocksdir = GetDataDir() / "blocks";
    for (fs::directory_iterator it(blocksdir); it != fs::directory_iterator(); it++) {
        if (fs::is_regular_file(*it) &&
            it->path().filename().string().length() == 12 &&
            it->path().filename().string().substr(8,4) == ".dat")
        {
            if (it->path().filename().string().substr(0,3) == "blk")
                mapBlockFiles[it->path().filename().string().substr(3,5)] = it->path();
            else if (it->path().filename().string().substr(0,3) == "rev")
                remove(it->path());
        }
    }

    // Remove all block files that aren't part of a contiguous set starting at
    // zero by walking the ordered map (keys are block file indices) by
    // keeping a separate counter.  Once we hit a gap (or if 0 doesn't exist)
    // start removing block files.
    int nContigCounter = 0;
    for (const std::pair<std::string, fs::path>& item : mapBlockFiles) {
        if (atoi(item.first) == nContigCounter) {
            nContigCounter++;
            continue;
        }
        remove(item.second);
    }
}

void ThreadImport(std::vector<fs::path> vImportFiles)
{
    const CChainParams& chainparams = Params();
    RenameThread("bitcoin-loadblk");

    {
    CImportingNow imp;

    // -reindex
    if (fReindex) {
        int nFile = 0;
        while (true) {
            CDiskBlockPos pos(nFile, 0);
            if (!fs::exists(GetBlockPosFilename(pos, "blk")))
                break; // No block files left to reindex
            FILE *file = OpenBlockFile(pos, true);
            if (!file)
                break; // This error is logged in OpenBlockFile
            LogPrintf("Reindexing block file blk%05u.dat...\n", (unsigned int)nFile);
            LoadExternalBlockFile(chainparams, file, &pos);
            // CR1-10: an import the L1 stopped (its AbortNode) or a user stop leaves the reindex flag set, so the next
            // start continues it (skipping the blocks it has). Clearing it here ended the import "finished" with the
            // chain cut short and the rest of the blk files never indexed. Upstream 0.17's shape.
            if (ShutdownRequested()) {
                LogPrintf("Reindexing stopped before the end (at blk%05u.dat): a shutdown was requested. The next start "
                          "continues it.\n", (unsigned int)nFile);
                return;
            }
            nFile++;
        }
        pblocktree->WriteReindexing(false);
        fReindex = false;
        LogPrintf("Reindexing finished\n");
        // To avoid ending up in a situation without genesis block, re-try initializing (no-op if reindexing worked):
        LoadGenesisBlock(chainparams);
    }

    // hardcoded $DATADIR/bootstrap.dat
    fs::path pathBootstrap = GetDataDir() / "bootstrap.dat";
    if (fs::exists(pathBootstrap)) {
        FILE *file = fsbridge::fopen(pathBootstrap, "rb");
        if (file) {
            fs::path pathBootstrapOld = GetDataDir() / "bootstrap.dat.old";
            LogPrintf("Importing bootstrap.dat...\n");
            LoadExternalBlockFile(chainparams, file);
            // CR1-10 (security 12-04 nit): an import the L1 or a user stopped keeps bootstrap.dat, so the next start
            // imports it again (the blocks it has are skipped)
            if (ShutdownRequested()) {
                LogPrintf("Importing bootstrap.dat stopped before the end: a shutdown was requested. The next start "
                          "imports it again.\n");
                return;
            }
            RenameOver(pathBootstrap, pathBootstrapOld);
        } else {
            LogPrintf("Warning: Could not open bootstrap file %s\n", pathBootstrap.string());
        }
    }

    // -loadblock=
    for (const fs::path& path : vImportFiles) {
        FILE *file = fsbridge::fopen(path, "rb");
        if (file) {
            LogPrintf("Importing blocks file %s...\n", path.string());
            LoadExternalBlockFile(chainparams, file);
            // CR1-10 (security 12-04 nit): stop between files on a shutdown request, as the reindex does
            if (ShutdownRequested()) {
                LogPrintf("Importing blocks file %s stopped before the end: a shutdown was requested. Start again "
                          "with the same -loadblock to finish it.\n", path.string());
                return;
            }
        } else {
            LogPrintf("Warning: Could not open blocks file %s\n", path.string());
        }
    }

    // scan for better chains in the block chain database, that are not yet connected in the active best chain
    CValidationState state;
    // After an unclean stop the best block's BMM can sit in an L1
    // block the L1 has not reached yet (its node lost its last blocks, or has no peers), or the L1 can't answer yet
    // about a peg event a block carries (l1-unknown, CR2-9: a deposit, bundle mark or shortfall). That is a wait, not a fault:
    // the node stays up, says so (log and getnetworkinfo/getblockchaininfo "warnings"), and retries, backing off to
    // 10 s; each try asks the L1 again (the BMM check refreshes the cache). Any other error stops the node:
    // ConnectBlock also returns a bare state.Error for DB-write failures that do not call AbortNode.
    // The BMM check's own import wait (g_nImportL1WaitTries x 5 s) runs inside ConnectBlock, under cs_main, so RPC
    // would hang through it (5 min, then the node stops): here each try asks the L1 once and the waiting happens out
    // here, outside the lock. Restored on every way out (-reindex and -loadblock above keep their wait).
    struct ImportL1WaitOnce {
        const int nSaved;
        ImportL1WaitOnce() : nSaved(g_nImportL1WaitTries.exchange(1)) {}
        ~ImportL1WaitOnce() { g_nImportL1WaitTries = nSaved; }
    } importL1WaitOnce;
    int64_t nBackoff = 1;
    bool fWaiting = false;
    std::string strWaitWarning;
    while (!ActivateBestChain(state, chainparams)) {
        if (ShutdownRequested())
            return;
        if (!IsL1WaitReason(state.GetRejectReason())) {   // bmm-unknown, or l1-unknown for a peg event (CR2-9)
            LogPrintf("Failed to connect best block (%s)\n", FormatStateMessage(state));
            StartShutdown();
            return;
        }
        if (!fWaiting) {
            fWaiting = true;
            LogPrintf("Waiting for the L1: %s. The node stays up and retries.\n", state.GetRejectReason());
            strWaitWarning = strprintf(_("Waiting for the L1 (mainchain) to catch up: %s"), state.GetRejectReason());
            SetMiscWarning(strWaitWarning);
        }
        const int64_t nRetry = GetTime() + nBackoff;
        while (GetTime() < nRetry && !ShutdownRequested())
            MilliSleep(200);
        if (ShutdownRequested())
            return;
        nBackoff = std::min<int64_t>(nBackoff * 2, 10);
        state = CValidationState();
    }
    if (fWaiting) {
        LogPrintf("The L1 caught up: the best block is connected\n");
        ClearMiscWarningIf(strWaitWarning);
    }

    if (gArgs.GetBoolArg("-stopafterblockimport", DEFAULT_STOPAFTERBLOCKIMPORT)) {
        LogPrintf("Stopping after block import\n");
        StartShutdown();
        return;
    }
    } // End scope of CImportingNow
    // Mainchain orphans found during the import were held until now
    // (HandleMainchainReorg): the blocks anchored in them are indexed now.
    HandleQueuedMainchainReorgs();
    if (gArgs.GetArg("-persistmempool", DEFAULT_PERSIST_MEMPOOL)) {
        LoadMempool();
        fDumpMempoolLater = !fRequestShutdown;
    }
}

/** Sanity checks
 *  Ensure that Bitcoin is running in a usable environment with all
 *  necessary library support.
 */
bool InitSanityCheck(void)
{
    if(!ECC_InitSanityCheck()) {
        InitError("Elliptic curve cryptography sanity check failure. Aborting.");
        return false;
    }

    if (!glibc_sanity_test() || !glibcxx_sanity_test())
        return false;

    if (!Random_SanityCheck()) {
        InitError("OS cryptographic RNG sanity check failure. Aborting.");
        return false;
    }

    return true;
}

bool AppInitServers()
{
    RPCServer::OnStarted(&OnRPCStarted);
    RPCServer::OnStopped(&OnRPCStopped);
    if (!InitHTTPServer())
        return false;
    if (!StartRPC())
        return false;
    if (!StartHTTPRPC())
        return false;
    if (gArgs.GetBoolArg("-rest", DEFAULT_REST_ENABLE) && !StartREST())
        return false;
    if (!StartHTTPServer())
        return false;
    return true;
}

// Parameter interaction based on rules
void InitParameterInteraction()
{
    // when specifying an explicit binding address, you want to listen on it
    // even when -connect or -proxy is specified
    if (gArgs.IsArgSet("-bind")) {
        if (gArgs.SoftSetBoolArg("-listen", true))
            LogPrintf("%s: parameter interaction: -bind set -> setting -listen=1\n", __func__);
    }
    if (gArgs.IsArgSet("-whitebind")) {
        if (gArgs.SoftSetBoolArg("-listen", true))
            LogPrintf("%s: parameter interaction: -whitebind set -> setting -listen=1\n", __func__);
    }

    if (gArgs.IsArgSet("-connect")) {
        // when only connecting to trusted nodes, do not seed via DNS, or listen by default
        if (gArgs.SoftSetBoolArg("-dnsseed", false))
            LogPrintf("%s: parameter interaction: -connect set -> setting -dnsseed=0\n", __func__);
        if (gArgs.SoftSetBoolArg("-listen", false))
            LogPrintf("%s: parameter interaction: -connect set -> setting -listen=0\n", __func__);
    }

    if (gArgs.IsArgSet("-proxy")) {
        // to protect privacy, do not listen by default if a default proxy server is specified
        if (gArgs.SoftSetBoolArg("-listen", false))
            LogPrintf("%s: parameter interaction: -proxy set -> setting -listen=0\n", __func__);
        // to protect privacy, do not use UPNP when a proxy is set. The user may still specify -listen=1
        // to listen locally, so don't rely on this happening through -listen below.
        if (gArgs.SoftSetBoolArg("-upnp", false))
            LogPrintf("%s: parameter interaction: -proxy set -> setting -upnp=0\n", __func__);
        // to protect privacy, do not discover addresses by default
        if (gArgs.SoftSetBoolArg("-discover", false))
            LogPrintf("%s: parameter interaction: -proxy set -> setting -discover=0\n", __func__);
    }

    if (!gArgs.GetBoolArg("-listen", DEFAULT_LISTEN)) {
        // do not map ports or try to retrieve public IP when not listening (pointless)
        if (gArgs.SoftSetBoolArg("-upnp", false))
            LogPrintf("%s: parameter interaction: -listen=0 -> setting -upnp=0\n", __func__);
        if (gArgs.SoftSetBoolArg("-discover", false))
            LogPrintf("%s: parameter interaction: -listen=0 -> setting -discover=0\n", __func__);
        if (gArgs.SoftSetBoolArg("-listenonion", false))
            LogPrintf("%s: parameter interaction: -listen=0 -> setting -listenonion=0\n", __func__);
    }

    if (gArgs.IsArgSet("-externalip")) {
        // if an explicit public IP is specified, do not try to find others
        if (gArgs.SoftSetBoolArg("-discover", false))
            LogPrintf("%s: parameter interaction: -externalip set -> setting -discover=0\n", __func__);
    }

    // disable whitelistrelay in blocksonly mode
    if (gArgs.GetBoolArg("-blocksonly", DEFAULT_BLOCKSONLY)) {
        if (gArgs.SoftSetBoolArg("-whitelistrelay", false))
            LogPrintf("%s: parameter interaction: -blocksonly=1 -> setting -whitelistrelay=0\n", __func__);
    }

    // Forcing relay from whitelisted hosts implies we will accept relays from them in the first place.
    if (gArgs.GetBoolArg("-whitelistforcerelay", DEFAULT_WHITELISTFORCERELAY)) {
        if (gArgs.SoftSetBoolArg("-whitelistrelay", true))
            LogPrintf("%s: parameter interaction: -whitelistforcerelay=1 -> setting -whitelistrelay=1\n", __func__);
    }

    if (gArgs.IsArgSet("-blockmaxsize")) {
        unsigned int max_size = gArgs.GetArg("-blockmaxsize", 0);
        if (gArgs.SoftSetArg("blockmaxweight", strprintf("%d", max_size * WITNESS_SCALE_FACTOR))) {
            LogPrintf("%s: parameter interaction: -blockmaxsize=%d -> setting -blockmaxweight=%d (-blockmaxsize is deprecated!)\n", __func__, max_size, max_size * WITNESS_SCALE_FACTOR);
        } else {
            LogPrintf("%s: Ignoring blockmaxsize setting which is overridden by blockmaxweight", __func__);
        }
    }
}

static std::string ResolveErrMsg(const char * const optname, const std::string& strBind)
{
    return strprintf(_("Cannot resolve -%s address: '%s'"), optname, strBind);
}

void InitLogging()
{
    fPrintToConsole = gArgs.GetBoolArg("-printtoconsole", false);
    fLogTimestamps = gArgs.GetBoolArg("-logtimestamps", DEFAULT_LOGTIMESTAMPS);
    fLogTimeMicros = gArgs.GetBoolArg("-logtimemicros", DEFAULT_LOGTIMEMICROS);
    fLogIPs = gArgs.GetBoolArg("-logips", DEFAULT_LOGIPS);

    LogPrintf("\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n");
    std::string version_string = FormatFullVersion();
#ifdef DEBUG
    version_string += " (debug build)";
#else
    version_string += " (release build)";
#endif
    LogPrintf(PACKAGE_NAME " version %s\n", version_string);
}

namespace { // Variables internal to initialization process only

int nMaxConnections;
int nUserMaxConnections;
int nFD;
ServiceFlags nLocalServices = ServiceFlags(NODE_NETWORK | NODE_NETWORK_LIMITED);

} // namespace

[[noreturn]] static void new_handler_terminate()
{
    // Rather than throwing std::bad-alloc if allocation fails, terminate
    // immediately to (try to) avoid chain corruption.
    // Since LogPrintf may itself allocate memory, set the handler directly
    // to terminate first.
    std::set_new_handler(std::terminate);
    LogPrintf("Error: Out of memory. Terminating.\n");

    // The log was successful, terminate now.
    std::terminate();
};

bool AppInitBasicSetup()
{
    // ********************************************************* Step 1: setup
#ifdef _MSC_VER
    // Turn off Microsoft heap dump noise
    _CrtSetReportMode(_CRT_WARN, _CRTDBG_MODE_FILE);
    _CrtSetReportFile(_CRT_WARN, CreateFileA("NUL", GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, 0, 0));
    // Disable confusing "helpful" text message on abort, Ctrl-C
    _set_abort_behavior(0, _WRITE_ABORT_MSG | _CALL_REPORTFAULT);
#endif
#ifdef WIN32
    // Enable Data Execution Prevention (DEP)
    // Minimum supported OS versions: WinXP SP3, WinVista >= SP1, Win Server 2008
    // A failure is non-critical and needs no further attention!
#ifndef PROCESS_DEP_ENABLE
    // We define this here, because GCCs winbase.h limits this to _WIN32_WINNT >= 0x0601 (Windows 7),
    // which is not correct. Can be removed, when GCCs winbase.h is fixed!
#define PROCESS_DEP_ENABLE 0x00000001
#endif
    typedef BOOL (WINAPI *PSETPROCDEPPOL)(DWORD);
    PSETPROCDEPPOL setProcDEPPol = (PSETPROCDEPPOL)GetProcAddress(GetModuleHandleA("Kernel32.dll"), "SetProcessDEPPolicy");
    if (setProcDEPPol != nullptr) setProcDEPPol(PROCESS_DEP_ENABLE);
#endif

    if (!SetupNetworking())
        return InitError("Initializing networking failed");

#ifndef WIN32
    if (!gArgs.GetBoolArg("-sysperms", false)) {
        umask(077);
    }

    // Clean shutdown on SIGTERM
    registerSignalHandler(SIGTERM, HandleSIGTERM);
    registerSignalHandler(SIGINT, HandleSIGTERM);

    // Reopen debug.log on SIGHUP
    registerSignalHandler(SIGHUP, HandleSIGHUP);

    // Ignore SIGPIPE, otherwise it will bring the daemon down if the client closes unexpectedly
    signal(SIGPIPE, SIG_IGN);
#endif

    std::set_new_handler(new_handler_terminate);

    return true;
}

bool AppInitParameterInteraction()
{
    const CChainParams& chainparams = Params();
    // ********************************************************* Step 2: parameter interactions

    // also see: InitParameterInteraction()

    // if using block pruning, then disallow txindex
    if (gArgs.GetArg("-prune", 0)) {
        if (gArgs.GetBoolArg("-txindex", DEFAULT_TXINDEX))
            return InitError(_("Prune mode is incompatible with -txindex."));
    }

    // -bind and -whitebind can't be set when not listening
    size_t nUserBind = gArgs.GetArgs("-bind").size() + gArgs.GetArgs("-whitebind").size();
    if (nUserBind != 0 && !gArgs.GetBoolArg("-listen", DEFAULT_LISTEN)) {
        return InitError("Cannot set -bind or -whitebind together with -listen=0");
    }

    // Make sure enough file descriptors are available
    int nBind = std::max(nUserBind, size_t(1));
    nUserMaxConnections = gArgs.GetArg("-maxconnections", DEFAULT_MAX_PEER_CONNECTIONS);
    nMaxConnections = std::max(nUserMaxConnections, 0);

    // Trim requested connection counts, to fit into system limitations
    nMaxConnections = std::max(std::min(nMaxConnections, (int)(FD_SETSIZE - nBind - MIN_CORE_FILEDESCRIPTORS - MAX_ADDNODE_CONNECTIONS)), 0);
    nFD = RaiseFileDescriptorLimit(nMaxConnections + MIN_CORE_FILEDESCRIPTORS + MAX_ADDNODE_CONNECTIONS);
    if (nFD < MIN_CORE_FILEDESCRIPTORS)
        return InitError(_("Not enough file descriptors available."));
    nMaxConnections = std::min(nFD - MIN_CORE_FILEDESCRIPTORS - MAX_ADDNODE_CONNECTIONS, nMaxConnections);

    if (nMaxConnections < nUserMaxConnections)
        InitWarning(strprintf(_("Reducing -maxconnections from %d to %d, because of system limitations."), nUserMaxConnections, nMaxConnections));

    // The block producer's name, pushed after the height and the extra nonce in
    // the coinbase of every block this node produces (IncrementExtraNonce). Not
    // consensus: validation reads only the BIP34 height prefix and the 2..100-byte
    // length of a coinbase scriptSig. Unset = no tag, the coinbase is unchanged.
    // Checked before the mainchain probe below, so a bad tag fails at once.
    if (gArgs.IsArgSet("-coinbasetag"))
    {
        std::string strTag;
        CScript scriptTag;
        std::string strTagError;
        if (!ParseCoinbaseTag(gArgs.GetArg("-coinbasetag", ""), strTag, scriptTag, strTagError))
            return InitError(strTagError);
        COINBASE_FLAGS = scriptTag;
        LogPrintf("Coinbase tag: \"%s\" (written into the coinbase of every block this node produces)\n", strTag);
    }

    // Sidechain: validate the mainchain transport selection
    const std::string strMainchainTransport = gArgs.GetArg("-mainchaintransport", DefaultMainchainTransport());
    if (!IsValidL1Transport(strMainchainTransport))
        return InitError(strprintf(_("Unknown -mainchaintransport value '%s' (expected: jsonrpc or enforcer)"), strMainchainTransport));
    // The JSON-RPC transport (BitcoinX's RPCs) is kept, for
    // regtest only. On a public network it would be a second, separately built reader of consensus L1 data (deposits,
    // payouts, BMM) beside the enforcer's, and two readers can credit differently and split the chain.
    if (strMainchainTransport == "jsonrpc" && chainparams.NetworkIDString() != CBaseChainParams::REGTEST)
        return InitError(_("-mainchaintransport=jsonrpc may only be set on regtest (public networks read the L1 through the enforcer)."));
    const std::string strEnforcerTransport = gArgs.GetArg("-enforcertransport", DEFAULT_ENFORCER_TRANSPORT);
    if (!IsValidEnforcerTransport(strEnforcerTransport))
        return InitError(strprintf(_("Unknown -enforcertransport value '%s' (expected: connect or grpcurl)"), strEnforcerTransport));
    // A mainchain REST endpoint, when set, must answer at startup: it is the
    // L1 identity pin's source (the enforcer's pin is checked against it), and
    // the builder reads each deposit's tx from its L1 block over it. Fail loud
    // at startup instead of running against an unknown L1. Probe with retries —
    // orchestrated installs (BitWindow) start the mainchain node moments before
    // this one, so tolerate its RPC/REST warm-up.
    //
    // -mainchainrest= (empty) runs with the enforcer alone, no eCash node (the
    // app's demo light mode). Block checks need no REST: deposits are checked
    // against the enforcer's peg events (CheckDepositWithL1). The identity
    // checks then ask the enforcer (ProbeMainchainEnforcerOnly), and this node
    // builds no deposits.
    if (strMainchainTransport == "enforcer") {
        const std::string strMainchainRest = gArgs.GetArg("-mainchainrest", DEFAULT_MAINCHAIN_REST);
        const bool fNoRest = strMainchainRest.empty();
        if (fNoRest)
            LogPrintf("No mainchain REST endpoint (-mainchainrest is empty): eCash facts come from the enforcer alone; "
                      "this node adds no deposits to the blocks it builds\n");
        std::string strProbeError;
        bool fRestUp = false, fWrongL1 = false;
        // One 60 s budget for all the retries, so the "after 60s of retries" below is true. Each probe can itself
        // wait up to 60 s on a black-holed endpoint, so twelve fixed retries could block ~13 min.
        const int64_t nProbeDeadline = GetTimeMillis() + 60 * 1000;
        for (int i = 0; !fRestUp && !fWrongL1 && (i == 0 || GetTimeMillis() + 5000 < nProbeDeadline); i++) {
            if (i > 0) MilliSleep(5000);
            fRestUp = fNoRest ? ProbeMainchainEnforcerOnly(strProbeError, &fWrongL1)
                              : ProbeMainchainRest(strProbeError, &fWrongL1);
        }
        if (fNoRest && !fWrongL1 && !fRestUp)
            return InitError(strprintf(_("%s (after 60s of retries). With -mainchainrest empty, the enforcer at "
                                         "-enforceraddr is this node's only source of eCash facts."), strProbeError));
        // A wrong-L1 answer is deterministic, so stop immediately and say only
        // that. Appending the "-rest -txindex" advice would be actively
        // misleading: the node IS serving REST, it is simply the wrong node.
        if (fWrongL1)
            return InitError(strProbeError);
        if (!fRestUp)
            return InitError(strprintf(_("%s (after 60s of retries). The mainchain node must run with "
                                         "-rest -txindex, reachable at -mainchainrest=<host:port>: it is where this node "
                                         "checks which L1 it reads and reads the deposits for the blocks it builds. "
                                         "To run with the enforcer alone, set -mainchainrest= (empty)."), strProbeError));

        // Outside regtest an L1 identity pin is MANDATORY, and the gRPC
        // enforcer identity pin below is TRANSITIVE on it. Without one, both
        // pins degrade to reachability-only: any L1 that answers passes. Two
        // pins exist because two L1 families exist: a signet is identified by
        // its signet_challenge (two custom signets share chain name AND genesis);
        // a mainnet-family L1 (eCash alphanet/beta/mainnet, real Bitcoin) has no
        // challenge and is byte-identical to Bitcoin below its fork height, so it
        // is identified by a pinned block hash at a height (the fork block).
        // (Regtest runs the local bench and is exempt.)
        if (chainparams.NetworkIDString() != CBaseChainParams::REGTEST &&
                gArgs.GetArg("-mainchainchallenge", "").empty() &&
                MainchainBlockPinArg().empty())
            return InitError(_("-mainchaintransport=enforcer requires an L1 identity pin outside regtest: "
                               "-mainchainchallenge=<hex> for a signet L1 (its signet_challenge), or "
                               "-mainchainblockpin=<height>:<blockhash> for a mainnet-family L1 such as a "
                               "forknet (pin the fork block). Without a pin this node cannot tell two L1s "
                               "apart - the 2026-07-28 wrong-L1 failure. The gRPC enforcer identity check "
                               "is transitive on this pin."));

        // gRPC ENFORCER identity pin. The REST pin above proves the REST
        // node's identity; this proves the ENFORCER (a separate channel carrying
        // BMM + peg data) indexes the SAME L1, by asserting its chain tip is a
        // block on that REST node's active chain. Debounced across the same
        // warm-up window: a genuinely wrong enforcer stays off-chain the whole
        // ~60s and refuses; a transient skew (e.g. an unscripted restart during
        // a chain reset) self-heals to a pass. Never bricks on an UNREACHABLE
        // enforcer - that failure is loud at runtime (BMM simply cannot proceed).
        // With no REST endpoint the enforcer is the only L1 source, and the
        // probe above already checked it against the pin.
        {
            g_fEnforcerPinned = true;
            bool fVerified = fNoRest, fRefuse = false;
            std::string strIdErr;
            int nNotReady = 0, nMismatch = 0;
            for (int i = 0; i < 12 && !fVerified && !fRefuse; i++) {
                if (i > 0) MilliSleep(5000);
                bool fStale = false;
                std::string strDetail;
                EnforcerIdentity r = ProbeEnforcerIdentity(strDetail, &fStale);
                if (r == ENFORCER_IDENTITY_MATCH) {
                    if (fStale)
                        InitWarning(strprintf(_("mainchain enforcer L1 identity OK but the enforcer "
                                                "looks stale (%s)."), strDetail));
                    fVerified = true;
                } else if (r == ENFORCER_IDENTITY_MISMATCH) {
                    strIdErr = strDetail;
                    nMismatch++;
                    if (i == 11) fRefuse = true;   // persisted the whole window
                } else {                            // NOT-READY
                    // If we have never seen a disagreement and the enforcer is
                    // simply not answering, stop waiting early and warn - do not
                    // burn the full 60s on an absent enforcer (regtest, or a
                    // node brought up before its enforcer).
                    if (nMismatch == 0 && ++nNotReady >= 2)
                        break;
                }
            }
            if (fRefuse) {
                fMainchainIdentityMismatch = true;
                return InitError(strprintf(_("mainchain ENFORCER identity mismatch: %s. The enforcer "
                                             "gRPC channel (-enforceraddr) indexes a different L1 than "
                                             "the challenge-pinned REST node. Refusing to start - this "
                                             "is the gRPC half of the 2026-07-28 wrong-L1 failure."),
                                           strIdErr));
            }
            if (!fVerified)
                InitWarning(_("mainchain enforcer L1 identity UNVERIFIED at startup (enforcer "
                              "unreachable or still syncing); continuing. It is checked again when "
                              "it first answers, and this node shuts down then if it is wrong."));

            // The enforcer's BIP300 settings come from its command
            // line; a wrong preset gives other "paid"/"failed" events than
            // everyone else's, and this node would split off.
            std::string strSettings;
            const EnforcerSettingsCheck settings = fVerified ? CheckEnforcerSettings(strSettings)
                                                             : EnforcerSettingsCheck::NOTREADY;
            if (settings == EnforcerSettingsCheck::MISMATCH) {
                fMainchainIdentityMismatch = true;
                return InitError(strprintf(_("mainchain ENFORCER settings do not suit this L1: %s. Start the "
                                             "enforcer with this network's --network-preset. Refusing to start."),
                                           strSettings));
            }
            // Not checked now, checked on first contact; its BMM and peg
            // answers held until then
            g_fEnforcerUnverified = settings != EnforcerSettingsCheck::OK;
            SetL1AnswersHeld(g_fEnforcerUnverified);
        }
    }
    LogPrintf("Using mainchain transport: %s\n", strMainchainTransport);
    if (strMainchainTransport == "enforcer") {
        LogPrintf("Using enforcer transport: %s (-enforceraddr %s)\n", strEnforcerTransport, gArgs.GetArg("-enforceraddr", "127.0.0.1:50051"));

        // The enforcer and eCash node links have no password and
        // no encryption: whoever answers there decides what this node believes
        // about eCash. BitAssets allowed its mainchain node on this machine only.
        for (const char* pszArg : {"-enforceraddr", "-mainchainrest"}) {
            const std::string strAddr = gArgs.GetArg(pszArg, pszArg == std::string("-enforceraddr") ? "127.0.0.1:50051"
                                                                                                    : DEFAULT_MAINCHAIN_REST);
            if (!strAddr.empty() && !IsLocalOrPrivateL1Address(strAddr))
                InitWarning(strprintf(_("%s=%s is neither on this machine nor on a private network. The link has no "
                                        "password and no encryption: whoever answers there decides what this node "
                                        "believes about eCash. Use a local address or a private link (a tailnet)."),
                                      pszArg, strAddr));
        }
    }

    // The withdrawal-bundle wire format is per-network consensus; the override
    // flag is a bench/test knob and must never appear on a public network.
    if (gArgs.GetBoolArg("-cusfbundleformat", false) &&
            chainparams.NetworkIDString() != CBaseChainParams::REGTEST)
        return InitError(_("-cusfbundleformat is a regtest-only test override; the bundle "
                           "format on other networks is fixed by network consensus."));

    // The attestation cadence and stress window are consensus parameters; the
    // overrides exist so integration gates need not mine a week of blocks.
    if (!gArgs.GetBoolArg("-housefailfast", true) &&
            chainparams.NetworkIDString() != CBaseChainParams::REGTEST)
        return InitError(_("-housefailfast=0 is a regtest-only integration-gate knob."));
    // There is no deferral window (a suspension has no end date), so
    // -deferwindow is refused loudly rather than silently ignored: a gate
    // that passes it would be testing a rule that does not exist.
    if (gArgs.IsArgSet("-deferwindow"))
        return InitError(_("-deferwindow is retired (v0.2.18: a suspension can't be extended; a suspended house becomes "
                           "insolvent by silence (nDeferSilenceWindow) or after nSuspensionCap, 12 months)."));
    if ((gArgs.IsArgSet("-attestcadence") || gArgs.IsArgSet("-stressedwindow")) &&
            chainparams.NetworkIDString() != CBaseChainParams::REGTEST)
        return InitError(_("-attestcadence / -stressedwindow are regtest-only test "
                           "overrides; on other networks these are fixed by network consensus."));
    if (chainparams.NetworkIDString() == CBaseChainParams::REGTEST) {
        const int64_t nCadence = gArgs.GetArg("-attestcadence", (int64_t)HOUSE_ATTEST_CADENCE);
        const int64_t nWindow = gArgs.GetArg("-stressedwindow", (int64_t)HOUSE_STRESSED_WINDOW);
        if (nCadence < 1 || nCadence > 100000 || nWindow < 1 || nWindow > 1000000)
            return InitError(_("-attestcadence / -stressedwindow out of range."));
        HOUSE_ATTEST_CADENCE = (uint32_t)nCadence;
        HOUSE_STRESSED_WINDOW = (uint32_t)nWindow;
        if (gArgs.IsArgSet("-attestcadence") || gArgs.IsArgSet("-stressedwindow"))
            LogPrintf("REGTEST override: attest cadence %u, stressed window %u\n",
                      HOUSE_ATTEST_CADENCE, HOUSE_STRESSED_WINDOW);
    }
    if (gArgs.IsArgSet("-rampperiod")) {   // D-2026-11-29-1: a gate's way to a TOPUP merge
        if (chainparams.NetworkIDString() != CBaseChainParams::REGTEST)
            return InitError(_("-rampperiod is a regtest-only test override; on other networks it is fixed by network consensus."));
        const int64_t nRamp = gArgs.GetArg("-rampperiod", (int64_t)1);
        if (nRamp < 1 || nRamp > 1000000)
            return InitError(_("-rampperiod out of range."));
        UpdateRampPeriodForTest((uint32_t)nRamp);
        LogPrintf("REGTEST override: ramp period %d clock blocks\n", nRamp);
    }

    // Regtest-only: lets the disk-format gate itself be exercised (bring a chain
    // up under one version, restart demanding another, watch it refuse). NOT a
    // compatibility knob - it changes the marker, never the record layout, and
    // on a real network the only readable format is the compiled-in one.
    if (gArgs.IsArgSet("-diskformatversion") &&
            chainparams.NetworkIDString() != CBaseChainParams::REGTEST)
        return InitError(_("-diskformatversion is a regtest-only test override; on other "
                           "networks the on-disk record format is fixed by the binary."));
    if (chainparams.NetworkIDString() == CBaseChainParams::REGTEST &&
            gArgs.IsArgSet("-diskformatversion")) {
        const int64_t nFmt = gArgs.GetArg("-diskformatversion", FREEBANK_DISK_FORMAT_VERSION);
        if (nFmt < 1 || nFmt > 1000000)
            return InitError(_("-diskformatversion out of range."));
        nDiskFormatVersion = (int)nFmt;
        LogPrintf("REGTEST override: on-disk record format version %d\n", nDiskFormatVersion);
    }
    // The layout stamp's twin of -diskformatversion: it changes the stamp written and demanded, never a layout.
    if (gArgs.IsArgSet("-disklayoutstamp") && chainparams.NetworkIDString() != CBaseChainParams::REGTEST)
        return InitError(_("-disklayoutstamp is a regtest-only test override; on other networks the on-disk layout "
                           "stamp is fixed by the binary."));
    if (chainparams.NetworkIDString() == CBaseChainParams::REGTEST && gArgs.IsArgSet("-disklayoutstamp")) {
        const std::string strStamp = gArgs.GetArg("-disklayoutstamp", "");
        if (strStamp.size() != 16 || !IsHex(strStamp))
            return InitError(_("-disklayoutstamp must be 16 hex digits."));
        nDiskLayoutStamp = std::stoull(strStamp, nullptr, 16);
        LogPrintf("REGTEST override: on-disk layout stamp %016x\n", nDiskLayoutStamp);
    }

    // Port guard: -rpcallowip without -rpcbind binds RPC on 0.0.0.0/::
    // (httpserver.cpp HTTPBindAddresses). Refuse outside regtest.
    if (gArgs.GetBoolArg("-server", false)) {
        const std::string strExposure = RPCBindExposureError(gArgs.IsArgSet("-rpcallowip"),
                gArgs.IsArgSet("-rpcbind"), chainparams.NetworkIDString());
        if (!strExposure.empty())
            return InitError(strExposure);
    }

    // ********************************************************* Step 3: parameter-to-internal-flags
    if (gArgs.IsArgSet("-debug")) {
        // Special-case: if -debug=0/-nodebug is set, turn off debugging messages
        const std::vector<std::string> categories = gArgs.GetArgs("-debug");

        if (std::none_of(categories.begin(), categories.end(),
            [](std::string cat){return cat == "0" || cat == "none";})) {
            for (const auto& cat : categories) {
                uint32_t flag = 0;
                if (!GetLogCategory(&flag, &cat)) {
                    InitWarning(strprintf(_("Unsupported logging category %s=%s."), "-debug", cat));
                    continue;
                }
                logCategories |= flag;
            }
        }
    }

    // Now remove the logging categories which were explicitly excluded
    for (const std::string& cat : gArgs.GetArgs("-debugexclude")) {
        uint32_t flag = 0;
        if (!GetLogCategory(&flag, &cat)) {
            InitWarning(strprintf(_("Unsupported logging category %s=%s."), "-debugexclude", cat));
            continue;
        }
        logCategories &= ~flag;
    }

    // Check for -debugnet
    if (gArgs.GetBoolArg("-debugnet", false))
        InitWarning(_("Unsupported argument -debugnet ignored, use -debug=net."));
    // Check for -socks - as this is a privacy risk to continue, exit here
    if (gArgs.IsArgSet("-socks"))
        return InitError(_("Unsupported argument -socks found. Setting SOCKS version isn't possible anymore, only SOCKS5 proxies are supported."));
    // Check for -tor - as this is a privacy risk to continue, exit here
    if (gArgs.GetBoolArg("-tor", false))
        return InitError(_("Unsupported argument -tor found, use -onion."));

    if (gArgs.GetBoolArg("-benchmark", false))
        InitWarning(_("Unsupported argument -benchmark ignored, use -debug=bench."));

    if (gArgs.GetBoolArg("-whitelistalwaysrelay", false))
        InitWarning(_("Unsupported argument -whitelistalwaysrelay ignored, use -whitelistrelay and/or -whitelistforcerelay."));

    if (gArgs.IsArgSet("-blockminsize"))
        InitWarning("Unsupported argument -blockminsize ignored.");

    // Checkmempool and checkblockindex default to true in regtest mode
    int ratio = std::min<int>(std::max<int>(gArgs.GetArg("-checkmempool", chainparams.DefaultConsistencyChecks() ? 1 : 0), 0), 1000000);
    if (ratio != 0) {
        mempool.setSanityCheck(1.0 / ratio);
    }
    fCheckBlockIndex = gArgs.GetBoolArg("-checkblockindex", chainparams.DefaultConsistencyChecks());
    // RULE-A's stage gate (consensus_ops.h) asserts where the consistency checks run (regtest); it never changes a verdict
    {
        const bool fRecord = gArgs.GetArg("-checkstages", "") == "record";
        const bool fCheck = !fRecord && gArgs.GetBoolArg("-checkstages", chainparams.DefaultConsistencyChecks());
        if (!CheckStagesAllowed(chainparams.NetworkIDString(), fCheck, fRecord))
            return InitError(strprintf(_("-checkstages=%s is for regtest only: on %s a stage-order bug would stop "
                                         "the node, or fill its log"),
                                       fRecord ? "record" : "1", chainparams.NetworkIDString()));
        g_fRecordStages = fRecord;
        g_fCheckStages = fCheck;
        g_fCheckHouseHeaderReads = fCheck;   // each header read against the whole record's (txdb.h)
        // and each side DB write is checked against the record kinds' table (sidedb_records.h)
        g_fnSideDBBatchCheck = fCheck ? &CheckSideDBWritesOnTable : nullptr;
    }
    // The clock index's cross-read (units.h), regtest only as -checkstages
    g_fCheckClockIndex = gArgs.GetBoolArg("-checkclockindex", chainparams.DefaultConsistencyChecks());
    if (!CheckStagesAllowed(chainparams.NetworkIDString(), g_fCheckClockIndex, false))
        return InitError(strprintf(_("-checkclockindex is for regtest only: on %s a difference would stop the node"),
                                   chainparams.NetworkIDString()));
    fCheckpointsEnabled = gArgs.GetBoolArg("-checkpoints", DEFAULT_CHECKPOINTS_ENABLED);

    hashAssumeValid = uint256S(gArgs.GetArg("-assumevalid", chainparams.GetConsensus().defaultAssumeValid.GetHex()));
    if (!hashAssumeValid.IsNull())
        LogPrintf("Assuming ancestors of block %s have valid signatures.\n", hashAssumeValid.GetHex());
    else
        LogPrintf("Validating signatures for all blocks.\n");

    // mempool limits
    int64_t nMempoolSizeMax = gArgs.GetArg("-maxmempool", DEFAULT_MAX_MEMPOOL_SIZE) * 1000000;
    int64_t nMempoolSizeMin = gArgs.GetArg("-limitdescendantsize", DEFAULT_DESCENDANT_SIZE_LIMIT) * 1000 * 40;
    if (!gArgs.IsArgSet("-maxmempoolbytes") && (nMempoolSizeMax < 0 || nMempoolSizeMax < nMempoolSizeMin))
        return InitError(strprintf(_("-maxmempool must be at least %d MB"), std::ceil(nMempoolSizeMin / 1000000.0)));
    // incremental relay fee sets the minimum feerate increase necessary for BIP 125 replacement in the mempool
    // and the amount the mempool min fee increases above the feerate of txs evicted due to mempool limiting.
    if (gArgs.IsArgSet("-incrementalrelayfee"))
    {
        CAmount n = 0;
        if (!ParseMoney(gArgs.GetArg("-incrementalrelayfee", ""), n))
            return InitError(AmountErrMsg("incrementalrelayfee", gArgs.GetArg("-incrementalrelayfee", "")));
        incrementalRelayFee = CFeeRate(n);
    }

    // -par=0 means autodetect, but nScriptCheckThreads==0 means no concurrency
    nScriptCheckThreads = gArgs.GetArg("-par", DEFAULT_SCRIPTCHECK_THREADS);
    if (nScriptCheckThreads <= 0)
        nScriptCheckThreads += GetNumCores();
    if (nScriptCheckThreads <= 1)
        nScriptCheckThreads = 0;
    else if (nScriptCheckThreads > MAX_SCRIPTCHECK_THREADS)
        nScriptCheckThreads = MAX_SCRIPTCHECK_THREADS;

    // block pruning; get the amount of disk space (in MiB) to allot for block & undo files
    int64_t nPruneArg = gArgs.GetArg("-prune", 0);
    if (nPruneArg < 0) {
        return InitError(_("Prune cannot be configured with a negative value."));
    }
    // Refactor 2 (security's change 3): the start-up roll-back of the coins to the side DBs' block reads block and undo
    // files up to -sidedbundodepth blocks back, and a -reindex reads every block: no pruning.
    if (nPruneArg != 0)
        return InitError(_("-prune is not supported: the side DBs need every block (their start-up roll-back reads the "
                           "last -sidedbundodepth blocks' data, and -reindex reads them all)."));
    nPruneTarget = (uint64_t) nPruneArg * 1024 * 1024;
    if (nPruneArg == 1) {  // manual pruning: -prune=1
        LogPrintf("Block pruning enabled.  Use RPC call pruneblockchain(height) to manually prune block and undo files.\n");
        nPruneTarget = std::numeric_limits<uint64_t>::max();
        fPruneMode = true;
    } else if (nPruneTarget) {
        if (nPruneTarget < MIN_DISK_SPACE_FOR_BLOCK_FILES) {
            return InitError(strprintf(_("Prune configured below the minimum of %d MiB.  Please use a higher number."), MIN_DISK_SPACE_FOR_BLOCK_FILES / 1024 / 1024));
        }
        LogPrintf("Prune configured to target %uMiB on disk for block and undo files.\n", nPruneTarget / 1024 / 1024);
        fPruneMode = true;
    }

    nConnectTimeout = gArgs.GetArg("-timeout", DEFAULT_CONNECT_TIMEOUT);
    if (nConnectTimeout <= 0)
        nConnectTimeout = DEFAULT_CONNECT_TIMEOUT;

    if (gArgs.IsArgSet("-minrelaytxfee")) {
        CAmount n = 0;
        if (!ParseMoney(gArgs.GetArg("-minrelaytxfee", ""), n)) {
            return InitError(AmountErrMsg("minrelaytxfee", gArgs.GetArg("-minrelaytxfee", "")));
        }
        // High fee check is done afterward in WalletParameterInteraction()
        ::minRelayTxFee = CFeeRate(n);
    } else if (incrementalRelayFee > ::minRelayTxFee) {
        // Allow only setting incrementalRelayFee to control both
        ::minRelayTxFee = incrementalRelayFee;
        LogPrintf("Increasing minrelaytxfee to %s to match incrementalrelayfee\n",::minRelayTxFee.ToString());
    }

    // Sanity check argument for min fee for including tx in block
    // TODO: Harmonize which arguments need sanity checking and where that happens
    if (gArgs.IsArgSet("-blockmintxfee"))
    {
        CAmount n = 0;
        if (!ParseMoney(gArgs.GetArg("-blockmintxfee", ""), n))
            return InitError(AmountErrMsg("blockmintxfee", gArgs.GetArg("-blockmintxfee", "")));
    }

    // Feerate used to define dust.  Shouldn't be changed lightly as old
    // implementations may inadvertently create non-standard transactions
    if (gArgs.IsArgSet("-dustrelayfee"))
    {
        CAmount n = 0;
        if (!ParseMoney(gArgs.GetArg("-dustrelayfee", ""), n) || 0 == n)
            return InitError(AmountErrMsg("dustrelayfee", gArgs.GetArg("-dustrelayfee", "")));
        dustRelayFee = CFeeRate(n);
    }

    fRequireStandard = !gArgs.GetBoolArg("-acceptnonstdtxn", !chainparams.RequireStandard());
    if (chainparams.RequireStandard() && !fRequireStandard)
        return InitError(strprintf("acceptnonstdtxn is not currently supported for %s chain", chainparams.NetworkIDString()));
    nBytesPerSigOp = gArgs.GetArg("-bytespersigop", nBytesPerSigOp);

#ifdef ENABLE_WALLET
    if (!WalletParameterInteraction())
        return false;
#endif

    fIsBareMultisigStd = gArgs.GetBoolArg("-permitbaremultisig", DEFAULT_PERMIT_BAREMULTISIG);
    fAcceptDatacarrier = gArgs.GetBoolArg("-datacarrier", DEFAULT_ACCEPT_DATACARRIER);
    nMaxDatacarrierBytes = gArgs.GetArg("-datacarriersize", nMaxDatacarrierBytes);

    // Option to startup with mocktime set (used for regression testing):
    SetMockTime(gArgs.GetArg("-mocktime", 0)); // SetMockTime(0) is a no-op

    if (gArgs.GetBoolArg("-peerbloomfilters", DEFAULT_PEERBLOOMFILTERS))
        nLocalServices = ServiceFlags(nLocalServices | NODE_BLOOM);

    if (gArgs.GetArg("-rpcserialversion", DEFAULT_RPC_SERIALIZE_VERSION) < 0)
        return InitError("rpcserialversion must be non-negative.");

    if (gArgs.GetArg("-rpcserialversion", DEFAULT_RPC_SERIALIZE_VERSION) > 1)
        return InitError("unknown rpcserialversion requested.");

    nMaxTipAge = gArgs.GetArg("-maxtipage", GetDefaultMaxTipAge(chainparams.NetworkIDString()));
    // CR1-14: the IBD exit is the chain-work sync test from here on (l1sync.cpp), set before any block loads
    L1SyncStartTracking();
    if (gArgs.IsArgSet("-maxtipage"))
        LogPrintf("-maxtipage is set but no longer decides when initial block download ends (the chain-work sync test "
                  "against the L1 does); it is ignored\n");

    fEnableReplacement = gArgs.GetBoolArg("-mempoolreplacement", DEFAULT_ENABLE_REPLACEMENT);
    if ((!fEnableReplacement) && gArgs.IsArgSet("-mempoolreplacement")) {
        // Minimal effort at forwards compatibility
        std::string strReplacementModeList = gArgs.GetArg("-mempoolreplacement", "");  // default is impossible
        std::vector<std::string> vstrReplacementModes;
        boost::split(vstrReplacementModes, strReplacementModeList, boost::is_any_of(","));
        fEnableReplacement = (std::find(vstrReplacementModes.begin(), vstrReplacementModes.end(), "fee") != vstrReplacementModes.end());
    }

    // -memberopguard=0 lets a second member op for a house into the
    // mempool, so a gate can show the block rule (one per house per block)
    // refuse it. Regtest only.
    if (gArgs.IsArgSet("-memberopguard") && chainparams.NetworkIDString() != CBaseChainParams::REGTEST)
        return InitError(_("-memberopguard is a regtest-only test override."));
    // D-2026-11-11-3: -rateopguard=0 lets a second rate op for a house into the mempool and the template, so a gate can
    // show the block rule (bad-house-rate-multiple-ops) refuse it.
    if (gArgs.IsArgSet("-rateopguard") && chainparams.NetworkIDString() != CBaseChainParams::REGTEST)
        return InitError(_("-rateopguard may only be set on regtest."));
    // -tokenslotguard=0 lets a second op in one token slot into the mempool, so a gate can show the
    // template skip it (and a block holding both refused, bad-blk-token-slot).
    if (gArgs.IsArgSet("-tokenslotguard") && chainparams.NetworkIDString() != CBaseChainParams::REGTEST)
        return InitError(_("-tokenslotguard may only be set on regtest."));
    // -mintpendingguard=0 lets MINTs past a token's room pool together, so a gate can show the template skip alone.
    if (gArgs.IsArgSet("-mintpendingguard") && chainparams.NetworkIDString() != CBaseChainParams::REGTEST)
        return InitError(_("-mintpendingguard may only be set on regtest."));

    // -dormant=0|1 is a regtest-only gate knob. On
    // mainnet the dormancy is consensus, cleared only by a later release.
    if (gArgs.IsArgSet("-dormant")) {
        if (chainparams.NetworkIDString() != CBaseChainParams::REGTEST)
            return InitError(_("-dormant is a regtest-only test override; on other networks it is fixed by network consensus."));
        UpdateChainDormantForTest(gArgs.GetBoolArg("-dormant", false));
        LogPrintf("REGTEST override: chain dormant = %d\n", Params().GetConsensus().fChainDormant);
    }
    if (Params().GetConsensus().fChainDormant)
        LogPrintf("This network is DORMANT: no block after genesis is valid and none is produced until a release "
                  "switches it on. Deposits to slot %u made meanwhile are credited, in order, once it is.\n", THIS_SIDECHAIN);

    if (gArgs.IsArgSet("-depositstartheight")) {
        // A gate's way to a chain restarted on an L1 whose treasury has a history.
        if (chainparams.NetworkIDString() != CBaseChainParams::REGTEST)   // by network
            return InitError("-depositstartheight may only be set on regtest.");
        const int64_t n = gArgs.GetArg("-depositstartheight", (int64_t)0);
        if (n < 0 || n > std::numeric_limits<int>::max())
            return InitError("-depositstartheight out of range");
        UpdateDepositStartL1Height((int)n);
        LogPrintf("Deposits count from L1 height %d (regtest)\n", (int)n);
    }

    // Regtest-only test hooks (inert on every public network, refused there).
    if (gArgs.IsArgSet("-realclock")) {   // run the real active-time code in gates
        if (chainparams.NetworkIDString() != CBaseChainParams::REGTEST)
            return InitError("-realclock may only be set on regtest.");
        if (gArgs.GetBoolArg("-realclock", false)) {
            UpdateClockIsHeight(false);
            LogPrintf("Gold B windows count the real chain clock (regtest -realclock)\n");
        }
    }
    if (gArgs.IsArgSet("-pegbundlewindow")) {
        if (chainparams.NetworkIDString() != CBaseChainParams::REGTEST)
            return InitError("-pegbundlewindow may only be set on regtest.");
        const int64_t n = gArgs.GetArg("-pegbundlewindow", (int64_t)PEG_BUNDLE_WINDOW_DEFAULT);
        if (n <= 0 || n > PEG_BUNDLE_WINDOW_DEFAULT)
            return InitError(strprintf("-pegbundlewindow must be between 1 and %d", PEG_BUNDLE_WINDOW_DEFAULT));
        g_nPegBundleWindow = (int)n;
        LogPrintf("Withdrawal-bundle guard reads the last %d L1 blocks (regtest -pegbundlewindow)\n", (int)n);
    }
    if (gArgs.IsArgSet("-maxmempoolbytes")) {
        if (chainparams.NetworkIDString() != CBaseChainParams::REGTEST)
            return InitError("-maxmempoolbytes may only be set on regtest.");
        const int64_t n = gArgs.GetArg("-maxmempoolbytes", (int64_t)0);
        if (n <= 0)
            return InitError("-maxmempoolbytes must be positive");
        g_nMaxMempoolBytesOverride = n;
        LogPrintf("Mempool limit %d bytes (regtest -maxmempoolbytes)\n", n);
    }
    if (gArgs.GetBoolArg("-checkdamagescope", false)) {
        if (chainparams.NetworkIDString() != CBaseChainParams::REGTEST)
            return InitError("-checkdamagescope may only be set on regtest.");
        g_fCheckDamageScope = true;
        LogPrintf("Damage scopes checked: an unscoped units read or an unconsulted scope asserts (regtest)\n");
    }
    if (gArgs.IsArgSet("-testdamagepoint")) {
        if (chainparams.NetworkIDString() != CBaseChainParams::REGTEST)
            return InitError("-testdamagepoint may only be set on regtest.");
        const std::string strArg = gArgs.GetArg("-testdamagepoint", "");
        const size_t nAt = strArg.find('@');
        const std::string strPoint = strArg.substr(0, nAt);
        if (!IsKnownTestDamagePoint(strPoint))
            return InitError(strprintf("Unknown -testdamagepoint '%s'", strPoint));
        int32_t nDamageHeight = -1;
        if (nAt != std::string::npos && (!ParseInt32(strArg.substr(nAt + 1), &nDamageHeight) || nDamageHeight < 0))
            return InitError(strprintf("-testdamagepoint height '%s' is not a block height", strArg.substr(nAt + 1)));
        g_strTestDamagePoint = strPoint;
        g_nTestDamageHeight = nDamageHeight;
        LogPrintf("Test damage point armed: %s%s (regtest)\n", strPoint,
                  nDamageHeight >= 0 ? strprintf(" at height %d", nDamageHeight) : std::string());
    }
    if (gArgs.IsArgSet("-testcrashpoint")) {
        if (chainparams.NetworkIDString() != CBaseChainParams::REGTEST)
            return InitError("-testcrashpoint may only be set on regtest.");
        const std::string strArg = gArgs.GetArg("-testcrashpoint", "");
        const size_t nAt = strArg.find('@');
        const std::string strPoint = strArg.substr(0, nAt);
        if (!IsKnownTestCrashPoint(strPoint))
            return InitError(strprintf("Unknown -testcrashpoint '%s'", strPoint));
        int nCrashHeight = -1;
        if (nAt != std::string::npos) {
            const std::string strHeight = strArg.substr(nAt + 1);
            int32_t n = 0;
            if (!ParseInt32(strHeight, &n) || n < 0)
                return InitError(strprintf("-testcrashpoint height '%s' is not a block height", strHeight));
            nCrashHeight = n;
        }
        g_strTestCrashPoint = strPoint;
        g_nTestCrashHeight = nCrashHeight;
        if (nCrashHeight >= 0)
            LogPrintf("Test crash point armed: %s at height %d (regtest)\n", strPoint, nCrashHeight);
        else
            LogPrintf("Test crash point armed: %s (regtest)\n", strPoint);
    }
    if (gArgs.IsArgSet("-replaylog")) {
        if (chainparams.NetworkIDString() != CBaseChainParams::REGTEST)
            return InitError("-replaylog may only be set on regtest.");
        g_fReplayLog = gArgs.GetBoolArg("-replaylog", false);
        if (g_fReplayLog) {
            if (!ReplayLogOpen())
                return InitError("-replaylog: cannot open replay.log in the data directory");
            LogPrintf("Replay log on: FBREJ, FBDBH, FBEVICT, FBTPL lines in replay.log (regtest)\n");
        }
    }
    if (gArgs.IsArgSet("-replaylogbymeaning")) {
        if (chainparams.NetworkIDString() != CBaseChainParams::REGTEST)
            return InitError("-replaylogbymeaning may only be set on regtest.");
        // A bare switch is 1; -noreplaylogbymeaning is 0.
        const std::string strForm = gArgs.GetArg("-replaylogbymeaning", "");
        if (strForm.empty() || strForm == "1")
            g_nReplayLogByMeaning = 1;
        else if (strForm == "0" || strForm == "2" || strForm == "4")
            g_nReplayLogByMeaning = strForm[0] - '0';
        else
            return InitError("-replaylogbymeaning must be 0, 1, 2 or 4.");
        if (g_nReplayLogByMeaning)
            LogPrintf("Replay log FBDBH lines: by meaning, form %d (regtest)\n", g_nReplayLogByMeaning);
    }

    // How many blocks' side-DB undo records to keep. A node setting: 0 keeps all (seeds, explorers); below the
    // default only on regtest (the gates' boundary tests).
    {
        const int64_t nDepth = gArgs.GetArg("-sidedbundodepth", (int64_t)DEFAULT_SIDEDB_UNDO_DEPTH);
        if (nDepth < 0 || nDepth > std::numeric_limits<int32_t>::max())
            return InitError("-sidedbundodepth must be 0 (keep all) or a number of blocks.");
        if (nDepth != 0 && nDepth < DEFAULT_SIDEDB_UNDO_DEPTH && chainparams.NetworkIDString() != CBaseChainParams::REGTEST)
            return InitError(strprintf("-sidedbundodepth below %u may only be set on regtest (0 keeps all).",
                                       DEFAULT_SIDEDB_UNDO_DEPTH));
        g_nSideDBUndoDepth = (uint32_t)nDepth;
        if (g_nSideDBUndoDepth != DEFAULT_SIDEDB_UNDO_DEPTH)
            LogPrintf("Side-DB undo records kept: %s\n", g_nSideDBUndoDepth ? strprintf("%u blocks", g_nSideDBUndoDepth) : "all");
    }

    if (gArgs.IsArgSet("-housepoolheight"))
        return InitError("-housepoolheight is replaced by -housepooltime (no forks: the later rules switch on by time).");
    if (gArgs.IsArgSet("-oracleunbonddelay") || gArgs.IsArgSet("-fullforfeittime"))
        return InitError("-oracleunbonddelay and -fullforfeittime are gone with the gold oracle (Gold B).");
    if (gArgs.IsArgSet("-housepooltime") || gArgs.IsArgSet("-dollarpooltime") || gArgs.IsArgSet("-nativetokenheight") ||
            gArgs.IsArgSet("-familyruleheight")) {
        // No forks (D-2026-11-05-3): every public network switches the later rules on at one time. Regtest may set
        // each alone so the gates exercise the code before and after.
        if (chainparams.NetworkIDString() != CBaseChainParams::REGTEST)   // by network
            return InitError("-housepooltime, -dollarpooltime, -familyruleheight and -nativetokenheight may only be set on regtest.");
        if (gArgs.IsArgSet("-nativetokenheight")) {
            // Strict: a gate's -nonativetokenheight, empty value or typo would otherwise read as 0 (on from genesis).
            int64_t nNative = 0;
            if (gArgs.IsArgNegated("-nativetokenheight") ||
                    !ParseInt64(gArgs.GetArg("-nativetokenheight", ""), &nNative) ||
                    nNative < 0 || nNative > Consensus::NATIVE_TOKEN_HEIGHT_NEVER)
                return InitError("-nativetokenheight must be a height, 0 to 2147483647 (0 = from genesis)");
            LogPrintf("-nativetokenheight=%d (regtest)\n", nNative);
            UpdateNativeTokenHeight((int)nNative);
        }
        if (gArgs.IsArgSet("-familyruleheight")) {
            // Strict, as -nativetokenheight: a negation, empty value or typo would otherwise read as 0 (on from genesis).
            int64_t nFamily = 0;
            if (gArgs.IsArgNegated("-familyruleheight") ||
                    !ParseInt64(gArgs.GetArg("-familyruleheight", ""), &nFamily) ||
                    nFamily < 0 || nFamily > Consensus::FAMILY_RULE_HEIGHT_NEVER)
                return InitError("-familyruleheight must be a height, 0 to 2147483647 (0 = from genesis)");
            LogPrintf("-familyruleheight=%d (regtest)\n", nFamily);
            UpdateFamilyRuleHeight((int)nFamily);
        }
        const Consensus::Params& cp = chainparams.GetConsensus();
        int64_t v[2] = {cp.nNotePoolTime, cp.nDollarPoolTime};
        const char* names[2] = {"-housepooltime", "-dollarpooltime"};
        for (int i = 0; i < 2; i++) {
            if (!gArgs.IsArgSet(names[i])) continue;
            v[i] = gArgs.GetArg(names[i], Consensus::LATER_RULE_NEVER);
            if (v[i] < 0)
                return InitError(strprintf("%s out of range", names[i]));
            LogPrintf("%s=%d (regtest)\n", names[i], v[i]);
        }
        UpdateLaterRuleTimes(v[0], v[1]);
    }

    if (gArgs.IsArgSet("-vbparams")) {
        // Allow overriding version bits parameters for testing
        if (chainparams.NetworkIDString() != CBaseChainParams::REGTEST) {   // by network
            return InitError("Version bits parameters may only be overridden on regtest.");
        }
        for (const std::string& strDeployment : gArgs.GetArgs("-vbparams")) {
            std::vector<std::string> vDeploymentParams;
            boost::split(vDeploymentParams, strDeployment, boost::is_any_of(":"));
            if (vDeploymentParams.size() != 3) {
                return InitError("Version bits parameters malformed, expecting deployment:start:end");
            }
            int64_t nStartTime, nTimeout;
            if (!ParseInt64(vDeploymentParams[1], &nStartTime)) {
                return InitError(strprintf("Invalid nStartTime (%s)", vDeploymentParams[1]));
            }
            if (!ParseInt64(vDeploymentParams[2], &nTimeout)) {
                return InitError(strprintf("Invalid nTimeout (%s)", vDeploymentParams[2]));
            }
            bool found = false;
            for (int j=0; j<(int)Consensus::MAX_VERSION_BITS_DEPLOYMENTS; ++j)
            {
                if (vDeploymentParams[0].compare(VersionBitsDeploymentInfo[j].name) == 0) {
                    UpdateVersionBitsParameters(Consensus::DeploymentPos(j), nStartTime, nTimeout);
                    found = true;
                    LogPrintf("Setting version bits activation parameters for %s to start=%ld, timeout=%ld\n", vDeploymentParams[0], nStartTime, nTimeout);
                    break;
                }
            }
            if (!found) {
                return InitError(strprintf("Invalid deployment (%s)", vDeploymentParams[0]));
            }
        }
    }
    return true;
}

static bool LockDataDirectory(bool probeOnly)
{
    // Make sure only a single Bitcoin process is using the data directory.
    fs::path datadir = GetDataDir();
    if (!LockDirectory(datadir, ".lock", probeOnly)) {
        return InitError(strprintf(_("Cannot obtain a lock on data directory %s. %s is probably already running."), datadir.string(), _(PACKAGE_NAME)));
    }
    return true;
}

bool AppInitSanityChecks()
{
    // ********************************************************* Step 4: sanity checks

    // Initialize elliptic curve code
    std::string sha256_algo = SHA256AutoDetect();
    LogPrintf("Using the '%s' SHA256 implementation\n", sha256_algo);
    RandomInit();
    ECC_Start();
    globalVerifyHandle.reset(new ECCVerifyHandle());

    // Sanity check
    if (!InitSanityCheck())
        return InitError(strprintf(_("Initialization sanity check failed. %s is shutting down."), _(PACKAGE_NAME)));

    // Probe the data directory lock to give an early error message, if possible
    // We cannot hold the data directory lock here, as the forking for daemon() hasn't yet happened,
    // and a fork will cause weird behavior to it.
    return LockDataDirectory(true);
}

bool AppInitLockDataDirectory()
{
    // After daemonization get the data directory lock again and hold on to it until exit
    // This creates a slight window for a race condition to happen, however this condition is harmless: it
    // will at most make us exit without printing a message to console.
    if (!LockDataDirectory(false)) {
        // Detailed error printed inside LockDataDirectory
        return false;
    }
    return true;
}

bool AppInitMain()
{
    const CChainParams& chainparams = Params();
    assert(!g_pProofsHeaders && !g_pProofsL1);   // only src/fbrules sets the rules program's hooks
    // ********************************************************* Step 4a: application initialization
#ifndef WIN32
    CreatePidFile(GetPidFile(), getpid());
#endif
    if (gArgs.GetBoolArg("-shrinkdebugfile", logCategories == BCLog::NONE)) {
        // Do this first since it both loads a bunch of debug.log into memory,
        // and because this needs to happen before any other debug.log printing
        ShrinkDebugFile();
    }

    if (fPrintToDebugLog) {
        if (!OpenDebugLog()) {
            return InitError(strprintf("Could not open debug log file %s", GetDebugLogPath().string()));
        }
    }

    if (!fLogTimestamps)
        LogPrintf("Startup time: %s\n", DateTimeStrFormat("%Y-%m-%d %H:%M:%S", GetTime()));
    LogPrintf("Default data directory %s\n", GetDefaultDataDir().string());
    LogPrintf("Using data directory %s\n", GetDataDir().string());
    // The user notice, once per data directory (freebankd.cpp prints it to the terminal before -daemon forks).
    // NOTICE.txt marks it shown and keeps a copy beside the data.
    {
        const fs::path pathNotice = GetDataDir() / "NOTICE.txt";
        if (!fs::exists(pathNotice)) {
            LogPrintf("%s", FREEBANK_NOTICE_STANDARD);
            FILE* file = fsbridge::fopen(pathNotice, "w");
            if (file) {
                fputs(FREEBANK_NOTICE_STANDARD, file);
                fclose(file);
            }
        }
    }
    LogPrintf("Using config file %s\n", GetConfigFile(gArgs.GetArg("-conf", BITCOIN_CONF_FILENAME)).string());
    LogPrintf("Using at most %i automatic connections (%i file descriptors available)\n", nMaxConnections, nFD);

    // Warn about relative -datadir path.
    if (gArgs.IsArgSet("-datadir") && !fs::path(gArgs.GetArg("-datadir", "")).is_absolute()) {
        LogPrintf("Warning: relative datadir option '%s' specified, which will be interpreted relative to the "
                  "current working directory '%s'. This is fragile, because if bitcoin is started in the future "
                  "from a different location, it will be unable to locate the current data files. There could "
                  "also be data loss if bitcoin is started while in a temporary directory.\n",
            gArgs.GetArg("-datadir", ""), fs::current_path().string());
    }

    InitSignatureCache();
    InitScriptExecutionCache();

    LogPrintf("Using %u threads for script verification\n", nScriptCheckThreads);
    if (nScriptCheckThreads) {
        for (int i=0; i<nScriptCheckThreads-1; i++)
            threadGroup.create_thread(&ThreadScriptCheck);
    }

    // Start the lightweight task scheduler thread
    CScheduler::Function serviceLoop = boost::bind(&CScheduler::serviceQueue, &scheduler);
    threadGroup.create_thread(boost::bind(&TraceThread<CScheduler::Function>, "scheduler", serviceLoop));

    GetMainSignals().RegisterBackgroundSignalScheduler(scheduler);
    GetMainSignals().RegisterWithMempoolSignals(mempool);

    /* Register RPC commands regardless of -server setting so they will be
     * available in the GUI RPC console even if external calls are disabled.
     */
    RegisterAllCoreRPCCommands(tableRPC);
#ifdef ENABLE_WALLET
    RegisterWalletRPC(tableRPC);
#endif

    /* Start the RPC server already.  It will be started in "warmup" mode
     * and not really process calls already (but it will signify connections
     * that the server is there and will be ready later).  Warmup mode will
     * be disabled when initialisation is finished.
     */
    if (gArgs.GetBoolArg("-server", false))
    {
        uiInterface.InitMessage.connect(SetRPCWarmupStatus);
        if (!AppInitServers())
            return InitError(_("Unable to start HTTP server. See debug log for details."));
    }

    int64_t nStart;

    // ********************************************************* Step 5: verify wallet database integrity
#ifdef ENABLE_WALLET
    if (!VerifyWallets())
        return false;
#endif
    // ********************************************************* Step 6: network initialization
    // Note that we absolutely cannot open any actual connections
    // until the very end ("start node") as the UTXO/block state
    // is not yet setup and may end up being set up twice if we
    // need to reindex later.

    assert(!g_connman);
    g_connman = std::unique_ptr<CConnman>(new CConnman(GetRand(std::numeric_limits<uint64_t>::max()), GetRand(std::numeric_limits<uint64_t>::max())));
    CConnman& connman = *g_connman;

    peerLogic.reset(new PeerLogicValidation(&connman, scheduler));
    RegisterValidationInterface(peerLogic.get());

    // sanitize comments per BIP-0014, format user agent and check total size
    std::vector<std::string> uacomments;
    for (const std::string& cmt : gArgs.GetArgs("-uacomment")) {
        if (cmt != SanitizeString(cmt, SAFE_CHARS_UA_COMMENT))
            return InitError(strprintf(_("User Agent comment (%s) contains unsafe characters."), cmt));
        uacomments.push_back(cmt);
    }
    strSubVersion = FormatSubVersion(CLIENT_NAME, CLIENT_VERSION, uacomments);
    if (strSubVersion.size() > MAX_SUBVERSION_LENGTH) {
        return InitError(strprintf(_("Total length of network version string (%i) exceeds maximum length (%i). Reduce the number or size of uacomments."),
            strSubVersion.size(), MAX_SUBVERSION_LENGTH));
    }

    if (gArgs.IsArgSet("-onlynet")) {
        std::set<enum Network> nets;
        for (const std::string& snet : gArgs.GetArgs("-onlynet")) {
            enum Network net = ParseNetwork(snet);
            if (net == NET_UNROUTABLE)
                return InitError(strprintf(_("Unknown network specified in -onlynet: '%s'"), snet));
            nets.insert(net);
        }
        for (int n = 0; n < NET_MAX; n++) {
            enum Network net = (enum Network)n;
            if (!nets.count(net))
                SetLimited(net);
        }
    }

    // Check for host lookup allowed before parsing any network related parameters
    fNameLookup = gArgs.GetBoolArg("-dns", DEFAULT_NAME_LOOKUP);

    bool proxyRandomize = gArgs.GetBoolArg("-proxyrandomize", DEFAULT_PROXYRANDOMIZE);
    // -proxy sets a proxy for all outgoing network traffic
    // -noproxy (or -proxy=0) as well as the empty string can be used to not set a proxy, this is the default
    std::string proxyArg = gArgs.GetArg("-proxy", "");
    SetLimited(NET_TOR);
    if (proxyArg != "" && proxyArg != "0") {
        CService proxyAddr;
        if (!Lookup(proxyArg.c_str(), proxyAddr, 9050, fNameLookup)) {
            return InitError(strprintf(_("Invalid -proxy address or hostname: '%s'"), proxyArg));
        }

        proxyType addrProxy = proxyType(proxyAddr, proxyRandomize);
        if (!addrProxy.IsValid())
            return InitError(strprintf(_("Invalid -proxy address or hostname: '%s'"), proxyArg));

        SetProxy(NET_IPV4, addrProxy);
        SetProxy(NET_IPV6, addrProxy);
        SetProxy(NET_TOR, addrProxy);
        SetNameProxy(addrProxy);
        SetLimited(NET_TOR, false); // by default, -proxy sets onion as reachable, unless -noonion later
    }

    // -onion can be used to set only a proxy for .onion, or override normal proxy for .onion addresses
    // -noonion (or -onion=0) disables connecting to .onion entirely
    // An empty string is used to not override the onion proxy (in which case it defaults to -proxy set above, or none)
    std::string onionArg = gArgs.GetArg("-onion", "");
    if (onionArg != "") {
        if (onionArg == "0") { // Handle -noonion/-onion=0
            SetLimited(NET_TOR); // set onions as unreachable
        } else {
            CService onionProxy;
            if (!Lookup(onionArg.c_str(), onionProxy, 9050, fNameLookup)) {
                return InitError(strprintf(_("Invalid -onion address or hostname: '%s'"), onionArg));
            }
            proxyType addrOnion = proxyType(onionProxy, proxyRandomize);
            if (!addrOnion.IsValid())
                return InitError(strprintf(_("Invalid -onion address or hostname: '%s'"), onionArg));
            SetProxy(NET_TOR, addrOnion);
            SetLimited(NET_TOR, false);
        }
    }

    // see Step 2: parameter interactions for more information about these
    fListen = gArgs.GetBoolArg("-listen", DEFAULT_LISTEN);
    fDiscover = gArgs.GetBoolArg("-discover", true);
    fRelayTxes = !gArgs.GetBoolArg("-blocksonly", DEFAULT_BLOCKSONLY);

    for (const std::string& strAddr : gArgs.GetArgs("-externalip")) {
        CService addrLocal;
        if (Lookup(strAddr.c_str(), addrLocal, GetListenPort(), fNameLookup) && addrLocal.IsValid())
            AddLocal(addrLocal, LOCAL_MANUAL);
        else
            return InitError(ResolveErrMsg("externalip", strAddr));
    }

#if ENABLE_ZMQ
    pzmqNotificationInterface = CZMQNotificationInterface::Create();

    if (pzmqNotificationInterface) {
        RegisterValidationInterface(pzmqNotificationInterface);
    }
#endif
    uint64_t nMaxOutboundLimit = 0; //unlimited unless -maxuploadtarget is set
    uint64_t nMaxOutboundTimeframe = MAX_UPLOAD_TIMEFRAME;

    if (gArgs.IsArgSet("-maxuploadtarget")) {
        nMaxOutboundLimit = gArgs.GetArg("-maxuploadtarget", DEFAULT_MAX_UPLOAD_TARGET)*1024*1024;
    }

    // ********************************************************* Step 7: load block chain

    // Load the BMM cache from disk
    LoadBMMCache();
    LoadBMMBids();

    // Load the users WithdrawalID cache
    LoadWithdrawalIDCache();

    fReindex = gArgs.GetBoolArg("-reindex", false);
    bool fReindexChainState = gArgs.GetBoolArg("-reindex-chainstate", false);

    // TODO update cache sizes

    // cache size calculations
    int64_t nTotalCache = (gArgs.GetArg("-dbcache", nDefaultDbCache) << 20);
    nTotalCache = std::max(nTotalCache, nMinDbCache << 20); // total cache cannot be less than nMinDbCache
    nTotalCache = std::min(nTotalCache, nMaxDbCache << 20); // total cache cannot be greater than nMaxDbcache
    int64_t nBlockTreeDBCache = nTotalCache / 8;
    nBlockTreeDBCache = std::min(nBlockTreeDBCache, (gArgs.GetBoolArg("-txindex", DEFAULT_TXINDEX) ? nMaxBlockDBAndTxIndexCache : nMaxBlockDBCache) << 20);
    nTotalCache -= nBlockTreeDBCache;
    int64_t nSidechainTreeDBCache = nTotalCache / 8;
    if (nSidechainTreeDBCache > (1 << 21))
        nSidechainTreeDBCache = (1 << 21);
    nTotalCache -= nSidechainTreeDBCache;
    int64_t nBitAssetDBCache = nTotalCache / 8;
    if (nBitAssetDBCache > (1 << 21))
        nBitAssetDBCache = (1 << 21);
    nTotalCache -= nBitAssetDBCache;
    int64_t nBillDBCache = nTotalCache / 8;
    if (nBillDBCache > (1 << 21))
        nBillDBCache = (1 << 21);
    nTotalCache -= nBillDBCache;
    int64_t nCoinDBCache = std::min(nTotalCache / 2, (nTotalCache / 4) + (1 << 23)); // use 25%-50% of the remainder for disk cache
    nCoinDBCache = std::min(nCoinDBCache, nMaxCoinsDBCache << 20); // cap total coins db cache
    nTotalCache -= nCoinDBCache;
    nCoinCacheUsage = nTotalCache; // the rest goes to in-memory cache
    int64_t nMempoolSizeMax = MaxMempoolBytes();
    // Refactor 2: one LevelDB for the six side DBs, with their shares summed (bill, house, pool and units each had
    // nBillDBCache).
    const int64_t nSideDBCache = nSidechainTreeDBCache + nBitAssetDBCache + 4 * nBillDBCache;
    // A datadir with a chainstate but no shared side DB holds side state somewhere else (the old layout, one LevelDB
    // each) or none: refused below unless -reindex. A new datadir has neither.
    const bool fHadChainstate = fs::exists(GetDataDir() / "chainstate");
    const bool fHadSideDB = fs::exists(GetDataDir() / "blocks" / "sidedb");
    LogPrintf("Cache configuration:\n");
    LogPrintf("* Using %.1fMiB for block index database\n", nBlockTreeDBCache * (1.0 / 1024 / 1024));
    LogPrintf("* Using %.1fMiB for chain state database\n", nCoinDBCache * (1.0 / 1024 / 1024));
    LogPrintf("* Using %.1fMiB for in-memory UTXO set (plus up to %.1fMiB of unused mempool space)\n", nCoinCacheUsage * (1.0 / 1024 / 1024), nMempoolSizeMax * (1.0 / 1024 / 1024));
    LogPrintf("* Using %.1fMiB for the side DB's cache, and a write buffer of %.1fMiB (up to two held at once)\n",
              nSideDBCache * (1.0 / 1024 / 1024), SIDEDB_WRITE_BUFFER_SIZE * (1.0 / 1024 / 1024));

    bool fLoaded = false;
    while (!fLoaded && !fRequestShutdown) {
        bool fReset = fReindex;
        std::string strLoadError;

        uiInterface.InitMessage(_("Loading block index..."));

        nStart = GetTimeMillis();
        // This pass's reads (damage.h): a damaged record refuses the start with -reindex advice. -reindex-chainstate keeps
        // the side DBs (blocks/sidedb is wiped only under fReset), so it can't recover them.
        bool fSideDBDamaged = false;
        DamageScope scopeStartup(DamagePath::Startup);
        do {
            try {
                UnloadBlockIndex();
                pcoinsTip.reset();
                pcoinsdbview.reset();
                pcoinscatcher.reset();
                // new CBlockTreeDB tries to delete the existing file, which
                // fails if it's still open from the previous loop. Close it first:
                pblocktree.reset();
                pblocktree.reset(new CBlockTreeDB(nBlockTreeDBCache, false, fReset));
                // Disk-format gate, EARLY half: the block-index entry
                // format itself can change between format versions (v2 grew
                // hashLastDeposit), so a stamped-mismatched datadir must be
                // refused BEFORE LoadBlockIndex tries to deserialize entries
                // it cannot parse, and before any side DB start-up step
                // writes (the chunk conversion, the two index checks): a
                // refused datadir is left as it was, so the build that
                // wrote it still reads it - that failure would surface as a generic
                // "Error loading block database" instead of naming the remedy.
                // Unstamped = fresh datadir (nothing to misread) or
                // pre-versioning (LoadBlockIndex fails with the generic
                // error); the main gate at the undo/chainstate checks
                // below still covers everything this one cannot see yet.
                if (!fReset) {
                    int nOnDisk = 0;
                    const bool fFormatStamped = pblocktree->ReadDiskFormatVersion(nOnDisk);
                    if (fFormatStamped && nOnDisk != nDiskFormatVersion) {
                        strLoadError = strprintf(_("This datadir's on-disk records (block index, blocks/rev*.dat, chainstate) are record format %d, but this build reads and writes format %d. Restart with -reindex to regenerate them (-reindex-chainstate is NOT sufficient)."),
                                                 nOnDisk, nDiskFormatVersion);
                        break;
                    }
                    // The layout stamp (coins.h FREEBANK_DISK_LAYOUT_STAMP), checked with the format: a datadir
                    // written by a build whose records have other bytes is refused before any is read. An
                    // unstamped one is refused below, once the block index shows it holds blocks.
                    uint64_t nStampOnDisk = 0;
                    const bool fLayoutStamped = pblocktree->ReadDiskLayoutStamp(nStampOnDisk);
                    if (fLayoutStamped && nStampOnDisk != nDiskLayoutStamp) {
                        strLoadError = strprintf(_("This datadir's on-disk records (block index, blocks/rev*.dat, chainstate, side databases) have layout stamp %016x, but this build reads and writes layout %016x. Restart with -reindex to regenerate them (-reindex-chainstate is NOT sufficient)."),
                                                 nStampOnDisk, nDiskLayoutStamp);
                        break;
                    }
                    // The stamp is written before the format marker (LoadBlockIndexDB's end), so a marker with no
                    // stamp was written by a build from before the stamp
                    if (fFormatStamped && !fLayoutStamped) {
                        strLoadError = strprintf(_("This datadir's on-disk records (block index, blocks/rev*.dat, chainstate, side databases) have layout stamp %s, but this build reads and writes layout %016x. Restart with -reindex to regenerate them (-reindex-chainstate is NOT sufficient)."),
                                                 std::string("none (written by a build before the stamp)"), nDiskLayoutStamp);
                        break;
                    }
                }


                // Refactor 2: the six side DBs are views on blocks/sidedb, so a block's side writes can commit in
                // one batch. -reindex removes the old layout's six directories (their wipe, as before).
                psidechaintree.reset();
                passettree.reset();
                pbilltree.reset();
                phousetree.reset();
                ppooltree.reset();
                punitsdb.reset();
                psidedbroot.reset();
                {
                    static const char* const OLD_SIDE_DIRS[] = {"sidechain", "BitAssets", "Bills", "Houses", "Pools", "Units"};
                    bool fOldLayout = false;
                    for (const char* dir : OLD_SIDE_DIRS) {
                        const fs::path p = GetDataDir() / "blocks" / dir;
                        if (!fs::exists(p))
                            continue;
                        if (fReset)
                            fs::remove_all(p);
                        else
                            fOldLayout = true;
                    }
                    if (fOldLayout || (!fReset && fHadChainstate && !fHadSideDB)) {
                        strLoadError = fOldLayout
                            ? _("The side DBs are in the old layout (one LevelDB each). Restart with -reindex.")
                            : _("There is a chainstate but no side DB (blocks/sidedb). Restart with -reindex.");
                        break;
                    }
                }
                psidedbroot.reset(new CDBWrapper(GetDataDir() / "blocks" / "sidedb", nSideDBCache, false, fReset, false,
                                                 SIDEDB_WRITE_BUFFER_SIZE));
                psidedbroot->MarkSideDB();   // its own keys (the shared marker, the undo records) are side records too
                {
                    // Block undo records and house partner records stored whole (a datadir from before chunks)
                    // rewritten in chunks, before any other read of them; once per datadir (the format record).
                    size_t nUndo = 0, nPartners = 0;
                    std::string strChunkError;
                    if (!ConvertSideDBToChunks(*psidedbroot, nUndo, nPartners, strChunkError)) {
                        strLoadError = strChunkError;
                        break;
                    }
                    if (nUndo || nPartners)
                        LogPrintf("Side DB: %u block undo records and %u house partner records rewritten in chunks\n",
                                  nUndo, nPartners);
                }
                psidechaintree.reset(new CSidechainTreeDB(*psidedbroot));
                // The deposit outpoint index (DEPOSITS_664_SPEC R3), rebuilt from the deposit rows every start
                if (!psidechaintree->BuildDepositOutpointIndex()) {
                    strLoadError = _("Error building the deposit outpoint index");
                    break;
                }
                // GS-C3 part 2: the unspent-withdrawal index against the rows (built on an older datadir; rebuilt,
                // loudly, on any difference). On the DB as opened: after a -reindex wipe, the wiped one.
                if (!psidechaintree->CheckUnspentWithdrawalIndex()) {
                    strLoadError = _("Error checking the unspent-withdrawal index");
                    break;
                }
                passettree.reset(new BitAssetDB(*psidedbroot));
                pbilltree.reset(new BillDB(*psidedbroot));
                phousetree.reset(new HouseDB(*psidedbroot));
                // Regtest checks every skipped house partner record against LevelDB.
                g_fCheckHousePartnersSkip = Params().NetworkIDString() == CBaseChainParams::REGTEST;
                ppooltree.reset(new PoolDB(*psidedbroot));
                punitsdb.reset(new CUnitsDB(*psidedbroot));
                {
                    std::string strUnitsError;
                    if (!punitsdb->CheckOrWriteVersion(strUnitsError)) {
                        strLoadError = strUnitsError;
                        break;
                    }
                }

                if (fReset) {
                    pblocktree->WriteReindexing(true);
                    //If we're reindexing in prune mode, wipe away unusable block files and all undo data files
                    if (fPruneMode)
                        CleanupBlockRevFiles();
                }

                if (fRequestShutdown) break;

                // LoadBlockIndex will load fTxIndex from the db, or set it if
                // we're reindexing. It will also load fHavePruned if we've
                // ever removed a block file from disk.
                // Note that it also sets fReindex based on the disk flag!
                // From here on out fReindex and fReset mean something different!
                if (!LoadBlockIndex(chainparams)) {
                    strLoadError = _("Error loading block database");
                    break;
                }

                // If the loaded chain has a wrong genesis, bail out immediately
                if (!mapBlockIndex.empty() && mapBlockIndex.count(chainparams.GetConsensus().hashGenesisBlock) == 0) {
                    if (scopeStartup.Damaged())
                        LogPrintf("A side database record was unreadable too: %s\n", scopeStartup.What());
                    return InitError(_("Incorrect or no genesis block found. Wrong datadir for network?"));
                }

                // Check for changed -txindex state
                if (fTxIndex != gArgs.GetBoolArg("-txindex", DEFAULT_TXINDEX)) {
                    strLoadError = _("You need to rebuild the database using -reindex to change -txindex");
                    break;
                }

                // rev*.dat records carry no version and no length, so a build
                // that appended a Coin field misreads every record an older
                // build wrote - and the field-shifted case can PARSE, restoring
                // coins with the WRONG custody tags rather than erroring.
                // Refuse to start instead. Only a full -reindex repairs it:
                // WriteUndoDataForBlock skips any block whose undo position is
                // already set, so -reindex-chainstate preserves the stale bytes.
                // mapBlockIndex.size() > 1 = "something past genesis exists";
                // genesis alone has no undo data to misread.
                if (!fReindex && mapBlockIndex.size() > 1) {
                    int nOnDisk = 0;
                    const bool fStamped = pblocktree->ReadDiskFormatVersion(nOnDisk);
                    if (!fStamped || nOnDisk != nDiskFormatVersion) {
                        strLoadError = strprintf(_("This datadir's undo data (blocks/rev*.dat) is record format %s, but this build reads and writes format %d. Restart with -reindex to regenerate it (-reindex-chainstate is NOT sufficient)."),
                                                 fStamped ? std::to_string(nOnDisk) : std::string("unstamped (pre-versioning)"),
                                                 nDiskFormatVersion);
                        break;
                    }
                    // A datadir with blocks and no layout stamp was written by a build before the stamp, whose
                    // records may have other bytes under the same format number: refused the same way.
                    uint64_t nStampOnDisk = 0;
                    const bool fLayoutStamped = pblocktree->ReadDiskLayoutStamp(nStampOnDisk);
                    if (!fLayoutStamped || nStampOnDisk != nDiskLayoutStamp) {
                        strLoadError = strprintf(_("This datadir's on-disk records (block index, blocks/rev*.dat, chainstate, side databases) have layout stamp %s, but this build reads and writes layout %016x. Restart with -reindex to regenerate them (-reindex-chainstate is NOT sufficient)."),
                                                 fLayoutStamped ? strprintf("%016x", nStampOnDisk) : std::string("none (written by a build before the stamp)"),
                                                 nDiskLayoutStamp);
                        break;
                    }
                }

                // Check for changed -prune state.  What we are concerned about is a user who has pruned blocks
                // in the past, but is now trying to run unpruned.
                if (fHavePruned && !fPruneMode) {
                    strLoadError = _("You need to rebuild the database using -reindex to go back to unpruned mode.  This will redownload the entire blockchain");
                    break;
                }

                // At this point blocktree args are consistent with what's on disk.
                // If we're not mid-reindex (based on disk + args), add a genesis block on disk
                // (otherwise we use the one already on disk).
                // This is called again in ThreadImport after the reindex completes.
                if (!fReindex && !LoadGenesisBlock(chainparams)) {
                    strLoadError = _("Error initializing block database - failed to load genesis block");
                    break;
                }

                // At this point we're either in reindex or we've loaded a useful
                // block tree into mapBlockIndex!

                pcoinsdbview.reset(new CCoinsViewDB(nCoinDBCache, false, fReset || fReindexChainState));
                pcoinscatcher.reset(new CCoinsViewErrorCatcher(pcoinsdbview.get()));

                // If necessary, upgrade from older database format.
                // This is a no-op if we cleared the coinsviewdb with -reindex or -reindex-chainstate
                if (!pcoinsdbview->Upgrade()) {
                    strLoadError = _("Error upgrading chainstate database");
                    break;
                }

                // Same positional-record hazard on the chainstate side, where
                // the DOWNGRADE direction is the silent one: an older build
                // reads fewer fields, ignores the trailing bytes and reports
                // nothing at all, having quietly dropped fCustody and the
                // rest. Skipped only when the chainstate holds nothing yet
                // (fresh, or just wiped by -reindex / -reindex-chainstate). A
                // half-flushed chainstate still has head blocks, and
                // ReplayBlocks below reads exactly those records - hence the
                // GetHeadBlocks arm rather than a bare best-block test.
                if (!pcoinsdbview->GetBestBlock().IsNull() || !pcoinsdbview->GetHeadBlocks().empty()) {
                    int nOnDisk = 0;
                    const bool fStamped = pcoinsdbview->ReadDiskFormatVersion(nOnDisk);
                    if (!fStamped || nOnDisk != nDiskFormatVersion) {
                        strLoadError = strprintf(_("This datadir's chainstate is record format %s, but this build reads and writes format %d. Restart with -reindex-chainstate (or -reindex) to rebuild it."),
                                                 fStamped ? std::to_string(nOnDisk) : std::string("unstamped (pre-versioning)"),
                                                 nDiskFormatVersion);
                        break;
                    }
                }

                // ReplayBlocks is a no-op if we cleared the coinsviewdb with -reindex or -reindex-chainstate
                bool fReplayDamaged = false;
                if (!ReplayBlocks(chainparams, pcoinsdbview.get(), &fReplayDamaged)) {
                    if (fReplayDamaged) {   // the replay's own scope saw it (it answers for itself)
                        fSideDBDamaged = true;
                        strLoadError = _("A side database record is unreadable (damaged). Restart with -reindex");
                    } else {
                        strLoadError = _("Unable to replay blocks. You will need to rebuild the database using -reindex-chainstate.");
                    }
                    break;
                }

                // The on-disk coinsdb is now in a good state, create the cache
                pcoinsTip.reset(new CCoinsViewCache(pcoinscatcher.get()));

                // Refactor 2 (security 12-04): every view's marker must equal the shared one, since one batch writes
                // them all; a split means a write to one view outside the batch. Checked whatever the coins hold (an
                // empty coins view too: a crash before the first coins flush must not skip it); a wiped
                // side DB (-reindex) has no markers and passes.
                {
                    std::string strMarkerError;
                    const std::vector<std::string> vMarkers =
                        SideDBViewMarkerKeys(std::vector<const CDBWrapper*>{fSidechainIndex ? psidechaintree.get() : nullptr,
                                             pbilltree.get(), phousetree.get(), ppooltree.get()}, punitsdb.get());
                    if (!CheckSideDBViewMarkers(*psidedbroot, vMarkers, strMarkerError)) {
                        LogPrintf("Side DB check: %s\n", strMarkerError);
                        strLoadError = strprintf(_("The side DBs disagree on their block (%s). Restart with -reindex "
                                                   "to rebuild the block database."), strMarkerError);
                        break;
                    }
                }

                bool is_coinsview_empty = fReset || fReindexChainState || pcoinsTip->GetBestBlock().IsNull();
                if (!is_coinsview_empty) {
                    // LoadChainTip sets chainActive based on pcoinsTip's best block
                    if (!LoadChainTip(chainparams)) {
                        strLoadError = _("Error initializing block database - failed to load chain tip");
                        break;
                    }
                    assert(chainActive.Tip() != nullptr);

                    // Refactor 2: no connect leaves the side DBs apart (one batch writes them all), so nothing rolls a
                    // connect forward; the only seam left is the side DB against the coins, finished below.

                    // No startup check that the marker block has an undo record: after a disconnect exactly
                    // -sidedbundodepth deep that record is pruned legitimately, and such a check would refuse a sound
                    // datadir. The disk-format gate (above) refuses a datadir of any other format, and a reorg deeper
                    // than the kept records is refused up front by SideDBUndoReachable with -sidedbundodepth and
                    // -reindex in its message.

                    // A disconnect a crash interrupted after some side DBs committed (they sit at the tip's
                    // parent) is finished here, so the marker check below sees every DB at the new tip.
                    if (!FinishInterruptedSideDBDisconnect(chainparams)) {
                        strLoadError = _("Unable to finish an interrupted block disconnect. Restart with -reindex to rebuild the block database.");
                        break;
                    }

                    // Side-DB lifecycle: the House/Bill DBs carry
                    // a best-block marker written atomically with each block's
                    // effects. At the tip (normal) or ahead of it on the same
                    // chain (chainstate flush lagged; reconnects will skip) is
                    // healthy. Behind, or on another branch, means house/bill
                    // state silently diverged (crash) - unhealable without a
                    // replay, so demand -reindex instead of forking off.
                    const auto CheckSideDBMarker = [](const uint256& hashSideBest) {
                        if (hashSideBest.IsNull())
                            return true;   // bootstrap: marker starts with the first flush
                        BlockMap::iterator it = mapBlockIndex.find(hashSideBest);
                        if (it == mapBlockIndex.end()) {
                            // A block this node connected whose index
                            // entry was not flushed either (a hard kill after
                            // new blocks): not an error yet. ConnectBlock skips
                            // it on the same chain (the marker is known by then)
                            // and stops with -reindex on any other. Refusing
                            // here would force a full -reindex after every hard
                            // stop that followed new blocks.
                            LogPrintf("House/Bill/Pool database is at block %s, not in the block index yet (an unclean "
                                      "stop); it is checked as blocks reconnect\n", hashSideBest.ToString());
                            return true;
                        }
                        const CBlockIndex* pMarker = it->second;
                        const CBlockIndex* pTip = chainActive.Tip();
                        if (pMarker == pTip)
                            return true;
                        return pMarker->nHeight > pTip->nHeight &&
                               pMarker->GetAncestor(pTip->nHeight) == pTip;
                    };
                    uint256 hashHouseBest;
                    phousetree->GetBestBlock(hashHouseBest);
                    uint256 hashBillBest;
                    pbilltree->GetBestBlock(hashBillBest);
                    uint256 hashPoolBest;
                    ppooltree->GetBestBlock(hashPoolBest);
                    if (!CheckSideDBMarker(hashHouseBest) || !CheckSideDBMarker(hashBillBest) || !CheckSideDBMarker(hashPoolBest)) {
                        strLoadError = _("House/Bill/Pool database is out of sync with the chain state. Restart with -reindex to rebuild it.");
                        break;
                    }

                    // The same health question for the deposit DB, which
                    // has no marker - its baseline pointer is the marker, and
                    // the tip's cached hashLastDeposit is what it must equal.
                    // Unlike the sibling check above, ahead-of-tip is NOT
                    // tolerated, because for this DB it is not benign: both
                    // directions are unhealable without a replay.
                    //   BEHIND: a disconnect reverts the deposit DB
                    //   synchronously while the chainstate rewind is still in
                    //   memory, so a SIGKILL before the next flush restarts
                    //   with the chain at the old tip and the DB a block behind; the
                    //   next template re-pays an already-paid deposit, which
                    //   every fresh sync rejects (bad-deposit-duplicate).
                    //   AHEAD: ConnectBlock advances the pointer
                    //   before the chainstate flush, so the same crash leaves
                    //   the baseline ahead - and re-connecting that block then
                    //   fails bad-deposit-duplicate forever (its deposits are
                    //   already recorded). Such a node is stuck either way; this
                    //   turns a silent rejection loop into a named remedy.
                    const CBlockIndex* pTipD = chainActive.Tip();
                    // With the sidechain DB's own marker ahead of the
                    // tip (at a descendant, or at a block not in the index yet:
                    // an unclean stop after new blocks), the pointer is ahead
                    // too, and ConnectBlock replays those blocks without
                    // re-applying them; check it only when the marker is at the
                    // tip (or absent: a DB with no marker).
                    uint256 hashSidechainBest;
                    const bool fSidechainMarker = psidechaintree->GetBestBlock(hashSidechainBest) && !hashSidechainBest.IsNull();
                    bool fSidechainAhead = false;
                    if (fSidechainMarker && pTipD && hashSidechainBest != pTipD->GetBlockHash()) {
                        BlockMap::iterator itS = mapBlockIndex.find(hashSidechainBest);
                        fSidechainAhead = itS == mapBlockIndex.end() ||
                            (itS->second->nHeight > pTipD->nHeight && itS->second->GetAncestor(pTipD->nHeight) == pTipD);
                        if (fSidechainAhead)
                            LogPrintf("Sidechain database is at block %s, ahead of the chain tip (an unclean stop); "
                                      "those blocks replay\n", hashSidechainBest.ToString());
                    }
                    if (pTipD && !fSidechainAhead) {
                        uint256 hashDepositPtr;
                        const bool fPtr = psidechaintree->GetLastDepositID(hashDepositPtr);
                        const uint256 hashWant = pTipD->hashLastDeposit;
                        const bool fAgree = fPtr ? (hashDepositPtr == hashWant) : hashWant.IsNull();
                        if (!fAgree) {
                            strLoadError = _("Deposit database is out of sync with the chain state "
                                             "(the deposit CTIP baseline does not match the tip). "
                                             "Restart with -reindex to rebuild it.");
                            break;
                        }
                    }
                }

                if (!fReset) {
                    // Note that RewindBlockIndex MUST run even if we're about to -reindex-chainstate.
                    // It both disconnects blocks based on chainActive, and drops block data in
                    // mapBlockIndex based on lack of available witness data.
                    uiInterface.InitMessage(_("Rewinding blocks..."));
                    if (!RewindBlockIndex(chainparams)) {
                        strLoadError = _("Unable to rewind the database to a pre-fork state. You will need to redownload the blockchain");
                        break;
                    }
                }

                if (!is_coinsview_empty) {
                    uiInterface.InitMessage(_("Verifying blocks..."));
                    if (fHavePruned && gArgs.GetArg("-checkblocks", DEFAULT_CHECKBLOCKS) > MIN_BLOCKS_TO_KEEP) {
                        LogPrintf("Prune: pruned datadir may not have more than %d blocks; only checking available blocks\n",
                            MIN_BLOCKS_TO_KEEP);
                    }

                    {
                        LOCK(cs_main);
                        CBlockIndex* tip = chainActive.Tip();
                        RPCNotifyBlockChange(true, tip);
                        if (tip && tip->nTime > GetAdjustedTime() + 2 * 60 * 60) {
                            strLoadError = _("The block database contains a block which appears to be from the future. "
                                    "This may be due to your computer's date and time being set incorrectly. "
                                    "Only rebuild the block database if you are sure that your computer's date and time are correct");
                            break;
                        }
                    }

                    if (!CVerifyDB().VerifyDB(chainparams, pcoinsdbview.get(), gArgs.GetArg("-checklevel", DEFAULT_CHECKLEVEL),
                                  gArgs.GetArg("-checkblocks", DEFAULT_CHECKBLOCKS))) {
                        strLoadError = _("Corrupted block database detected.");
                        break;
                    }
                }
            } catch (const std::exception& e) {
                LogPrintf("%s\n", e.what());
                strLoadError = _("Error opening block database");
                break;
            }

            {
                LOCK(cs_main);
                TestDamagePoint("startup", chainActive.Height());
            }
            NoteSideDBsAheadOfCoins();   // HR2-4: the pledge cache stays off while the side DBs are ahead of the coins
            fLoaded = true;
        } while(false);
        if (scopeStartup.Damaged()) {   // every break in the pass reaches here
            fLoaded = false;
            fSideDBDamaged = true;
            strLoadError = _("A side database record is unreadable (damaged). Restart with -reindex");
        }

        if (!fLoaded && !fRequestShutdown) {
            // first suggest a reindex
            if (!fReset) {
                bool fRet = uiInterface.ThreadSafeQuestion(
                    strLoadError + ".\n\n" + _("Do you want to rebuild the block database now?"),
                    strLoadError + (fSideDBDamaged ? ".\nPlease restart with -reindex to recover (-reindex-chainstate keeps the side databases)."
                                                   : ".\nPlease restart with -reindex or -reindex-chainstate to recover."),
                    "", CClientUIInterface::MSG_ERROR | CClientUIInterface::BTN_ABORT);
                if (fRet) {
                    fReindex = true;
                    fRequestShutdown = false;
                } else {
                    LogPrintf("Aborted block database rebuild. Exiting.\n");
                    return false;
                }
            } else {
                return InitError(strLoadError);
            }
        }
    }

    // As LoadBlockIndex can take several minutes, it's possible the user
    // requested to kill the GUI during the last operation. If so, exit.
    // As the program has not fully started yet, Shutdown() is possibly overkill.
    if (fRequestShutdown)
    {
        LogPrintf("Shutdown requested. Exiting.\n");
        return false;
    }
    if (fLoaded) {
        LogPrintf(" block index %15dms\n", GetTimeMillis() - nStart);
        // The clock index (units.h): loaded once the side DBs have passed every start-up check, before any block connects
        LOCK(cs_main);
        ClockIndexAttach(*punitsdb);
    }

    fs::path est_path = GetDataDir() / FEE_ESTIMATES_FILENAME;
    CAutoFile est_filein(fsbridge::fopen(est_path, "rb"), SER_DISK, CLIENT_VERSION);
    // Allowed to fail as this file IS missing on first startup.
    if (!est_filein.IsNull())
        ::feeEstimator.Read(est_filein);
    fFeeEstimatesInitialized = true;

    // Load the mainchain block hash cache from disk
    LoadMainBlockCache();

    // ********************************************************* Step 8: load wallet
#ifdef ENABLE_WALLET
    if (!OpenWallets())
        return false;
#else
    LogPrintf("No wallet support compiled in!\n");
#endif

    // ********************************************************* Step 9: data directory maintenance

    // if pruning, unset the service bit and perform the initial blockstore prune
    // after any wallet rescanning has taken place.
    if (fPruneMode) {
        LogPrintf("Unsetting NODE_NETWORK on prune mode\n");
        nLocalServices = ServiceFlags(nLocalServices & ~NODE_NETWORK);
        if (!fReindex) {
            uiInterface.InitMessage(_("Pruning blockstore..."));
            PruneAndFlush();
        }
    }

    if (chainparams.GetConsensus().vDeployments[Consensus::DEPLOYMENT_SEGWIT].nTimeout != 0) {
        // Only advertise witness capabilities if they have a reasonable start time.
        // This allows us to have the code merged without a defined softfork, by setting its
        // end time to 0.
        // Note that setting NODE_WITNESS is never required: the only downside from not
        // doing so is that after activation, no upgraded nodes will fetch from you.
        nLocalServices = ServiceFlags(nLocalServices | NODE_WITNESS);
    }

    // ********************************************************* Step 10: import blocks

    if (!CheckDiskSpace())
        return false;

    // Either install a handler to notify us when genesis activates, or set fHaveGenesis directly.
    // No locking, as this happens before any background thread is started.
    boost::signals2::connection genesisWaitConnection;
    if (chainActive.Tip() == nullptr) {
        genesisWaitConnection = uiInterface.NotifyBlockTip.connect(BlockNotifyGenesisWait);
    } else {
        fHaveGenesis = true;
    }

    if (gArgs.IsArgSet("-blocknotify"))
        uiInterface.NotifyBlockTip.connect(BlockNotifyCallback);

    std::vector<fs::path> vImportFiles;
    for (const std::string& strFile : gArgs.GetArgs("-loadblock")) {
        vImportFiles.push_back(strFile);
    }

    // Fill the mainchain block cache BEFORE a block replay. Every replayed
    // block's mainchain-prev commitment is checked against this cache
    // (bad-mc-prev), and a miss fails the block. The refill below runs only
    // after ThreadImport has started, with nothing ordering the two: on a
    // production-sized L1 (~970 serial batch calls) the replay would win, and
    // a -reindex without a loadable mainblockhash.dat would reset the chain to
    // height 0. The replay cases: -reindex (including one resumed from the
    // on-disk flag), -reindex-chainstate or an empty chainstate over an indexed
    // chain (an interrupted one), -loadblock, bootstrap.dat, and blocks saved
    // past the chainstate by an unclean stop.
    // -updatemainblockcache=0 skips this as it skips the refill below.
    bool fUpdateCache = gArgs.GetBoolArg("-updatemainblockcache", true);
    std::string strReplay;
    {
        LOCK(cs_main);
        if (fReindex)
            strReplay = "-reindex";
        else if (fReindexChainState || (chainActive.Tip() == nullptr && mapBlockIndex.size() > 1))
            strReplay = "-reindex-chainstate";
        else if (!vImportFiles.empty())
            strReplay = "-loadblock";
        else if (fs::exists(GetDataDir() / "bootstrap.dat"))
            strReplay = "bootstrap.dat";
        else if (chainActive.Tip() != nullptr) {
            // Blocks saved past the chainstate (an unclean stop after
            // the block index was written, but not the chainstate). ThreadImport
            // reconnects them from disk as an import, where an L1 block missing
            // from the cache is a definite bad-mc-prev; without this fill they
            // would meet the cache of the last clean stop and be marked invalid
            // for good (gate crash_flushed_roundtrip).
            for (const auto& entry : mapBlockIndex) {
                const CBlockIndex* pindex = entry.second;
                if ((pindex->nStatus & BLOCK_HAVE_DATA) && pindex->nChainTx && !(pindex->nStatus & BLOCK_FAILED_MASK)
                        && pindex->nHeight > chainActive.Tip()->nHeight) {
                    strReplay = "blocks saved past the chainstate (an unclean stop)";
                    break;
                }
            }
        }
    }
    bool fReplayCacheFilled = false;
    if (fUpdateCache && !strReplay.empty()) {
        // After an unclean stop the L1 node and the enforcer are often still coming back too (one
        // power cut stops them all): wait for them until shutdown, unless -replaycachewait says otherwise.
        const bool fUnclean = strReplay.find("unclean stop") != std::string::npos;
        const int64_t nWait = gArgs.GetArg("-replaycachewait", fUnclean ? 0 : DEFAULT_REPLAY_CACHE_WAIT);
        uiInterface.InitMessage(_("Filling the mainchain block cache before the block replay..."));
        LogPrintf("%s: block replay pending (%s): filling the mainchain block cache first (-replaycachewait=%d)\n",
                  __func__, strReplay, nWait);
        std::string strError;
        if (!FillMainBlockCacheForReplay(nWait, strError)) {
            // Nothing has been replayed: ThreadImport does not exist yet, and
            // WriteReindexing(true) above keeps a -reindex pending.
            genesisWaitConnection.disconnect();
            if (ShutdownRequested())
                return false;
            return InitError(strprintf(_("Could not fill the mainchain block cache before the block replay (%s): %s. "
                                         "Nothing was replayed. A pending -reindex or -reindex-chainstate, and blocks saved before an unclean stop, "
                                         "resume on the next start; "
                                         "-loadblock needs the option again. Check that the enforcer (-enforceraddr) and the mainchain "
                                         "node are up and synced, or raise -replaycachewait (0 = wait until shutdown). If the mainchain "
                                         "was rolled back or restored from an older copy for good, delete mainblockhash.dat in the data "
                                         "directory first."),
                                       strReplay, strError));
        }
        fReplayCacheFilled = true;
    }

    threadGroup.create_thread(boost::bind(&ThreadImport, vImportFiles));

    // Wait for genesis block to be processed
    {
        WaitableLock lock(cs_GenesisWait);
        // We previously could hang here if StartShutdown() is called prior to
        // ThreadImport getting started, so instead we just wait on a timer to
        // check ShutdownRequested() regularly.
        while (!fHaveGenesis && !ShutdownRequested()) {
            condvar_GenesisWait.wait_for(lock, std::chrono::milliseconds(500));
        }
        genesisWaitConnection.disconnect();
    }

    if (ShutdownRequested()) {
        return false;
    }

    // Try to sync mainchain block cache - may not work if RPC connection hasn't
    // been setup yet. Don't exit if the update fails. Skipped when the replay
    // fill above has just brought the cache to the L1 tip.
    if (fUpdateCache && !fReplayCacheFilled) {
        uiInterface.InitMessage(_("Updating mainchain block cache..."));
        bool fReorg = false;
        std::vector<uint256> vOrphan;
        if (UpdateMainBlockHashCache(fReorg, vOrphan))
        {
            LogPrintf("%s: Updated mainchain block hash cache.\n", __func__);
            if (fReorg)
                LogPrintf("%s: Mainchain reorg detected. Orphans: %u\n", __func__, vOrphan.size());
            HandleL1ListRefresh(fReorg, vOrphan);   // the reorg, then the flip-back clear (NX-46)
        } else {
            LogPrintf("%s: Failed to update mainchain block hash cache!\n", __func__);
        }
    }

    // The chain-work sync test's thread (l1sync.cpp): its own thread, never the scheduler's (it can reach
    // ActivateBestChain, which waits on the validation-interface queue the scheduler's thread runs)
    threadGroup.create_thread(boost::bind(&TraceThread<void (*)()>, "l1sync", &ThreadL1Sync));

    // ********************************************************* Step 11: start node

    int chain_active_height;

    //// debug print
    {
        LOCK(cs_main);
        LogPrintf("mapBlockIndex.size() = %u\n", mapBlockIndex.size());
        chain_active_height = chainActive.Height();
    }
    LogPrintf("nBestHeight = %d\n", chain_active_height);

    if (gArgs.GetBoolArg("-listenonion", DEFAULT_LISTEN_ONION))
        StartTorControl();

    Discover();

    // Map ports with UPnP
    if (gArgs.GetBoolArg("-upnp", DEFAULT_UPNP)) {
        StartMapPort();
    }

    CConnman::Options connOptions;
    connOptions.nLocalServices = nLocalServices;
    connOptions.nMaxConnections = nMaxConnections;
    connOptions.nMaxOutbound = std::min(MAX_OUTBOUND_CONNECTIONS, connOptions.nMaxConnections);
    connOptions.nMaxAddnode = MAX_ADDNODE_CONNECTIONS;
    connOptions.nMaxFeeler = 1;
    connOptions.nBestHeight = chain_active_height;
    connOptions.uiInterface = &uiInterface;
    connOptions.m_msgproc = peerLogic.get();
    connOptions.nSendBufferMaxSize = 1000*gArgs.GetArg("-maxsendbuffer", DEFAULT_MAXSENDBUFFER);
    connOptions.nReceiveFloodSize = 1000*gArgs.GetArg("-maxreceivebuffer", DEFAULT_MAXRECEIVEBUFFER);
    connOptions.m_added_nodes = gArgs.GetArgs("-addnode");

    connOptions.nMaxOutboundTimeframe = nMaxOutboundTimeframe;
    connOptions.nMaxOutboundLimit = nMaxOutboundLimit;

    for (const std::string& strBind : gArgs.GetArgs("-bind")) {
        CService addrBind;
        if (!Lookup(strBind.c_str(), addrBind, GetListenPort(), false)) {
            return InitError(ResolveErrMsg("bind", strBind));
        }
        connOptions.vBinds.push_back(addrBind);
    }
    for (const std::string& strBind : gArgs.GetArgs("-whitebind")) {
        CService addrBind;
        if (!Lookup(strBind.c_str(), addrBind, 0, false)) {
            return InitError(ResolveErrMsg("whitebind", strBind));
        }
        if (addrBind.GetPort() == 0) {
            return InitError(strprintf(_("Need to specify a port with -whitebind: '%s'"), strBind));
        }
        connOptions.vWhiteBinds.push_back(addrBind);
    }

    for (const auto& net : gArgs.GetArgs("-whitelist")) {
        CSubNet subnet;
        LookupSubNet(net.c_str(), subnet);
        if (!subnet.IsValid())
            return InitError(strprintf(_("Invalid netmask specified in -whitelist: '%s'"), net));
        connOptions.vWhitelistedRange.push_back(subnet);
    }

    connOptions.vSeedNodes = gArgs.GetArgs("-seednode");

    // Initiate outbound connections unless connect=0
    connOptions.m_use_addrman_outgoing = !gArgs.IsArgSet("-connect");
    if (!connOptions.m_use_addrman_outgoing) {
        const auto connect = gArgs.GetArgs("-connect");
        if (connect.size() != 1 || connect[0] != "0") {
            connOptions.m_specified_outgoing = connect;
        }
    }
    if (!connman.Start(scheduler, connOptions)) {
        return false;
    }

    // ********************************************************* Step 12: finished

    SetRPCWarmupFinished();
    // A failed mainchain check turns network activity off; look every 30 s for the
    // mainchain to answer again and turn it back on.
    scheduler.scheduleEvery(&MaybeRestoreMainchainConnection, 30 * 1000);
    // When no block has committed for a while, the side DB's memtable is written out and its level 0 compacted, on the
    // idle switch's own thread, so that work falls between blocks
    StartSideDBIdleThread();
    scheduler.scheduleEvery([] { SideDBIdleSwitch(); }, 1000);
    scheduler.scheduleEvery(&MaybeVerifyEnforcer, 30 * 1000);
    // A pending withdrawal bundle eCash has not seen is sent again (STUCK_BUNDLE_DESIGN part A)
    scheduler.scheduleEvery(&MaybeReproposeWithdrawalBundle, 60 * 1000);

    uiInterface.InitMessage(_("Done loading"));

#ifdef ENABLE_WALLET
    StartWallets(scheduler);
#endif

    return true;
}
