// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2017 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_CHAINPARAMS_H
#define BITCOIN_CHAINPARAMS_H

#include <chainparamsbase.h>
#include <consensus/params.h>
#include <primitives/block.h>
#include <protocol.h>

#include <memory>
#include <vector>

struct SeedSpec6 {
    uint8_t addr[16];
    uint16_t port;
};

typedef std::map<int, uint256> MapCheckpoints;

struct CCheckpointData {
    MapCheckpoints mapCheckpoints;
};

struct ChainTxData {
    int64_t nTime;
    int64_t nTxCount;
    double dTxRate;
};

/**
 * CChainParams defines various tweakable parameters of a given instance of the
 * Bitcoin system. There are three: the main network on which people trade goods
 * and services, the public test network which gets reset from time to time and
 * a regression test mode which is intended for private networks only. It has
 * minimal difficulty to ensure that blocks can be found instantly.
 */
class CChainParams
{
public:
    enum Base58Type {
        PUBKEY_ADDRESS,
        MAINCHAIN_PUBKEY_ADDRESS,
        MAINCHAIN_REGTEST_PUBKEY_ADDRESS,
        SCRIPT_ADDRESS,
        SECRET_KEY,
        EXT_PUBLIC_KEY,
        EXT_SECRET_KEY,

        MAX_BASE58_TYPES
    };

    const Consensus::Params& GetConsensus() const { return consensus; }
    const CMessageHeader::MessageStartChars& MessageStart() const { return pchMessageStart; }
    int GetDefaultPort() const { return nDefaultPort; }

    const CBlock& GenesisBlock() const { return genesis; }
    /** Default value for -checkmempool and -checkblockindex argument */
    bool DefaultConsistencyChecks() const { return fDefaultConsistencyChecks; }
    /** Policy: Filter transactions that do not match well-defined patterns */
    bool RequireStandard() const { return fRequireStandard; }
    uint64_t PruneAfterHeight() const { return nPruneAfterHeight; }
    /** Make miner stop after a block is found. In RPC, don't return until nGenProcLimit blocks are generated */
    bool MineBlocksOnDemand() const { return fMineBlocksOnDemand; }
    /** D-2026-11-13-3 (PG-1): a node hands a withdrawal bundle to its enforcer only once the bundle's block is this
     *  many FreeBank blocks deep, so a side reorg can't leave two bundles holding the same withdrawals on the L1.
     *  Node policy, not a consensus rule. */
    int WithdrawalBundleSendDepth() const { return nWithdrawalBundleSendDepth; }
    /** Withdrawal-bundle wire format: CUSF enforcer BlindedM6 layout (fee at
     * vout[0], big-endian, no return-dest marker) instead of the legacy
     * drivechain layout. Per network - never per node - because the bundle is
     * sidechain consensus (VerifyWithdrawalBundles replication check). */
    bool CUSFBundleFormat() const { return fCUSFBundleFormat; }
    /** Return the BIP70 network string (main, test or regtest) */
    std::string NetworkIDString() const { return strNetworkID; }
    /** FB-14: this network's own L1 identity pin, "<height>:<blockhash>", used when neither -mainchainblockpin nor
     *  -mainchainchallenge is given (an explicit pin always wins). Empty: none built in, so a pin must be passed. */
    const std::string& DefaultMainchainBlockPin() const { return strDefaultMainchainBlockPin; }
    /** Return the list of hostnames to look up for DNS seeds */
    const std::vector<std::string>& DNSSeeds() const { return vSeeds; }
    const std::vector<unsigned char>& Base58Prefix(Base58Type type) const { return base58Prefixes[type]; }
    const std::string& Bech32HRP() const { return bech32_hrp; }
    const std::vector<SeedSpec6>& FixedSeeds() const { return vFixedSeeds; }
    const CCheckpointData& Checkpoints() const { return checkpointData; }
    const ChainTxData& TxData() const { return chainTxData; }
    void UpdateVersionBitsParameters(Consensus::DeploymentPos d, int64_t nStartTime, int64_t nTimeout);
    /** Regtest (-housepooltime, -dollarpooltime, -fullforfeittime) and unit tests only: when each later rule switches
     *  on (D-2026-11-05-3; Consensus::LATER_RULE_NEVER = never, 0 = from genesis). */
    void UpdateLaterRuleTimes(int64_t nNotePoolTime, int64_t nDollarPoolTime);
    /** SA-H4 (regtest -realclock): Gold B's windows count the real chain clock (600 s of active time per clock block)
     *  instead of blocks, as on every public network. */
    void UpdateClockIsHeight(bool fClockIsHeight) { consensus.fClockIsHeight = fClockIsHeight; }
    /** Unit tests only: the creation burn (D-2026-11-04-1, 3b) on every gram step. */
    void UpdateCreateFeeForTest(int64_t nCreateFeeSats);
    void UpdateRampPeriodForTest(uint32_t nRampPeriodBlocks);
    /** Regtest (-oracleunbonddelay) only: a reporter's withdraw delay on every gram step. */
    /** Regtest (-depositstartheight) only: the L1 height deposits count from. */
    void UpdateDepositStartL1Height(int nHeight);
    void UpdateChainDormant(bool fDormant);
protected:
    CChainParams() {}

    Consensus::Params consensus;
    CMessageHeader::MessageStartChars pchMessageStart;
    int nDefaultPort;
    uint64_t nPruneAfterHeight;
    std::vector<std::string> vSeeds;
    std::vector<unsigned char> base58Prefixes[MAX_BASE58_TYPES];
    std::string bech32_hrp;
    std::string strNetworkID;
    std::string strDefaultMainchainBlockPin;
    CBlock genesis;
    std::vector<SeedSpec6> vFixedSeeds;
    bool fDefaultConsistencyChecks;
    bool fRequireStandard;
    bool fMineBlocksOnDemand;
    int nWithdrawalBundleSendDepth = 144;
    // Legacy layout everywhere today; flips to true in the eCash-signet /
    // enforcer network params when those are locked (M1 package, S-5).
    bool fCUSFBundleFormat = false;
    CCheckpointData checkpointData;
    ChainTxData chainTxData;
};

/**
 * Creates and returns a std::unique_ptr<CChainParams> of the chosen chain.
 * @returns a CChainParams* of the chosen chain.
 * @throws a std::runtime_error if the chain is not supported.
 */
std::unique_ptr<CChainParams> CreateChainParams(const std::string& chain);

/**
 * Return the currently selected parameters. This won't change after app
 * startup, except for unit tests.
 */
const CChainParams &Params();

/**
 * Sets the params returned by Params() to those for the given BIP70 chain name.
 * @throws std::runtime_error when the chain is not supported.
 */
void SelectParams(const std::string& chain);

/**
 * Allows modifying the Version Bits regtest parameters.
 */
void UpdateVersionBitsParameters(Consensus::DeploymentPos d, int64_t nStartTime, int64_t nTimeout);

/** v0.2.19: regtest only (-dormant), so gates can show a dormant chain and its switch-on. */
void UpdateChainDormantForTest(bool fDormant);

/** No forks (D-2026-11-05-3): regtest and unit tests only, when each later rule switches on. */
void UpdateLaterRuleTimes(int64_t nNotePoolTime, int64_t nDollarPoolTime);

/** SA-H4: regtest only (-realclock), the real chain clock instead of block counts. */
void UpdateClockIsHeight(bool fClockIsHeight);

/** Unit tests only: the creation burn (D-2026-11-04-1, 3b) on every gram step. */
void UpdateCreateFeeForTest(int64_t nCreateFeeSats);
/** Regtest (-rampperiod) only: the escrow ramp period on every gram step (S1X-65: lets a gate reach a TOPUP merge). */
void UpdateRampPeriodForTest(uint32_t nRampPeriodBlocks);
/** Regtest (-oracleunbonddelay) only. */

/** Regtest (-depositstartheight) only: the L1 height deposits count from. */
void UpdateDepositStartL1Height(int nHeight);

#endif // BITCOIN_CHAINPARAMS_H
