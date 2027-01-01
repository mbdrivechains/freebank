// Copyright (c) 2010 Satoshi Nakamoto
// Copyright (c) 2009-2017 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <chainparams.h>

#include <assert.h>
#include <chainparamsseeds.h>
#include <consensus/merkle.h>
#include <consensus/params.h>
#include <tinyformat.h>
#include <util.h>
#include <utilstrencodings.h>


static CBlock CreateGenesisBlock(const char* pszTimestamp, const CScript& genesisOutputScript, uint32_t nTime, int32_t nVersion, const CAmount& genesisReward)
{
    CMutableTransaction txNew;
    txNew.nVersion = 1;
    txNew.vin.resize(1);
    txNew.vout.resize(1);
    txNew.vin[0].scriptSig = CScript() << 486604799 << CScriptNum(4) << std::vector<unsigned char>((const unsigned char*)pszTimestamp, (const unsigned char*)pszTimestamp + strlen(pszTimestamp));
    txNew.vout[0].nValue = genesisReward;
    txNew.vout[0].scriptPubKey = genesisOutputScript;

    CBlock genesis;
    genesis.nTime    = nTime;
    genesis.hashWithdrawalBundle.SetNull(); // This could be some useful hash
    genesis.nVersion = nVersion;
    genesis.vtx.push_back(MakeTransactionRef(std::move(txNew)));
    genesis.hashPrevBlock.SetNull();
    genesis.hashMerkleRoot = BlockMerkleRoot(genesis);
    return genesis;
}

/**
 * Build the genesis block. Note that the output of its generation
 * transaction cannot be spent since it did not originally exist in the
 * database.
 *
 */
static CBlock CreateGenesisBlock(uint32_t nTime, int32_t nVersion, const CAmount& genesisReward)
{
    // Note: For sidechains the timestamp should be:
    // "mainchainBlockHeight:mainchainBlockHash"
    const char* pszTimestamp = "nnnnnn:0xnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnn";
    const CScript genesisOutputScript = CScript() << ParseHex("04678afdb0fe5548271967f1a67130b7105cd6a828e03909a67962e0ea1f61deb649f6bc3f4cef38c4f35504e51ec112de5c384df7ba0b8d578a4c702b6bf11d5f") << OP_CHECKSIG;
    return CreateGenesisBlock(pszTimestamp, genesisOutputScript, nTime, nVersion, genesisReward);
}

void CChainParams::UpdateChainDormant(bool fDormant)
{
    consensus.fChainDormant = fDormant;
}

void CChainParams::UpdateVersionBitsParameters(Consensus::DeploymentPos d, int64_t nStartTime, int64_t nTimeout)
{
    consensus.vDeployments[d].nStartTime = nStartTime;
    consensus.vDeployments[d].nTimeout = nTimeout;
}

void CChainParams::UpdateLaterRuleTimes(int64_t nNotePoolTime, int64_t nDollarPoolTime)
{
    consensus.nNotePoolTime = nNotePoolTime;
    consensus.nDollarPoolTime = nDollarPoolTime;
}

void CChainParams::UpdateNativeTokenHeight(int nNativeTokenHeight)
{
    consensus.nNativeTokenHeight = nNativeTokenHeight;
}

void CChainParams::UpdateFamilyRuleHeight(int nFamilyRuleHeight)
{
    consensus.nFamilyRuleHeight = nFamilyRuleHeight;
}

void CChainParams::UpdateDepositStartL1Height(int nHeight)
{
    consensus.nDepositStartL1Height = nHeight;
}

void CChainParams::UpdateCreateFeeForTest(int64_t nCreateFeeSats)
{
    for (Consensus::GramStep& step : consensus.vGramSchedule)
        step.p.nCreateFeeSats = nCreateFeeSats;
    assert(GramScheduleIsValid(consensus.vGramSchedule));
}

void CChainParams::UpdateRampPeriodForTest(uint32_t nRampPeriodBlocks)
{
    for (Consensus::GramStep& step : consensus.vGramSchedule)
        step.p.nRampPeriodBlocks = nRampPeriodBlocks;
    assert(GramScheduleIsValid(consensus.vGramSchedule));
}

/**
 * Main network
 */
/**
 * What makes a good checkpoint block?
 * + Is surrounded by blocks with reasonable timestamps
 *   (no blocks before with a timestamp after, none after with
 *    timestamp before)
 * + Contains no strange transactions
 */

// The interest schedule must start at 0 and be strictly increasing -
// NoteDeferralInterest sums its segments, so an unsorted or overlapping entry
// would double-count interest. Its steps are clock blocks, not heights
// (Consensus::DeferInterestStep).
static bool DeferScheduleIsValid(const std::vector<Consensus::DeferInterestStep>& v)
{
    if (v.empty() || v[0].nHeight != 0)
        return false;
    for (size_t i = 1; i < v.size(); i++)
        if (v[i].nHeight <= v[i - 1].nHeight)
            return false;
    return true;
}

bool GramScheduleIsValid(const std::vector<Consensus::GramStep>& v)
{
    if (v.empty() || v[0].nHeight != 0)
        return false;
    for (size_t i = 0; i < v.size(); i++) {
        if (i > 0 && v[i].nHeight <= v[i - 1].nHeight)
            return false;
        if (v[i].p.nTillMinBps == 0)
            return false;
    }
    return true;
}

/**
 * FreeBank beta: slot 130 on the eCash betanet. Beta is dead (D-2026-10-26-3):
 * no flag selects it, but mainnet and easynet derive from it and take its rules.
 * Its identity: magic, genesis, ports and the root data directory.
 */
class CBetaParams : public CChainParams {
public:
    CBetaParams() {
        strNetworkID = "beta";
        consensus.nSubsidyHalvingInterval = 210000;
        consensus.BIP16Height = 0;
        consensus.BIP34Height = 1;
        consensus.BIP34Hash = uint256S("0x0000000000000000000000000000000000000000000000000000000000000000");
        consensus.BIP65Height = 0;
        consensus.BIP66Height = 0;

        consensus.powLimit = uint256S("7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
        consensus.nPowTargetTimespan = 14 * 24 * 60 * 60; // two weeks
        consensus.nPowTargetSpacing = 10 * 60;
        consensus.fPowAllowMinDifficultyBlocks = true;
        consensus.fPowNoRetargeting = true;
        consensus.nRuleChangeActivationThreshold = 1916; // 95% of 2016
        consensus.nMinerConfirmationWindow = 2016; // nPowTargetTimespan / nPowTargetSpacing
        consensus.nSettleCadence = 144; // ~1 day of settlement exclusivity per house pair
        consensus.nDemandWindow = 1008;  // pre-authorised demands: ~1 week at 10-min, over honest downtime
        // Suspension interest: 10%/yr from block 0 on queued and lapsed pre-authorised
        // demands, to discourage suspension. A step may only be APPENDED at a
        // future height; a past one is never edited.
        consensus.vDeferInterestSchedule = {{0, 1000}};
        assert(DeferScheduleIsValid(consensus.vDeferInterestSchedule));
        // One entry from genesis.
        consensus.vGramSchedule = {{0, Consensus::GramParams()}};
        assert(GramScheduleIsValid(consensus.vGramSchedule));
        // No forks (D-2026-11-05-3): one time for both, the end of the sole producer's bidding; mainnet inherits
        // it, easynet sets its own.
        consensus.nDollarPoolTime = Consensus::LATER_RULES_TIME_MAIN;
        consensus.nNotePoolTime = Consensus::LATER_RULES_TIME_MAIN;
        consensus.nNativeTokenHeight = Consensus::NATIVE_TOKEN_HEIGHT_NEVER;   // gold and USD: never here; main's launch release sets its height (D-2027-01-01-1)
        consensus.nFamilyRuleHeight = Consensus::FAMILY_RULE_HEIGHT_NEVER;     // family rules: inert until the refactor is complete
        consensus.nDepositStartL1Height = 0;
        consensus.nDeferSilenceWindow = 4032;  // ~4 weeks after 2 missed cadences
        consensus.nTokenClaimWindow = 4032;    // the token claim window: ~4 weeks from insolvency
        consensus.nSuspensionCap = 52560;          // 12 months suspended, then insolvent
        consensus.nCollectWindow = 26280;          // the discount tenor cap (maturity + grace), 6 months
        consensus.nCollectBackstop = 13140;        // payouts wait for an empty book, <= 3 months more (D-2026-11-27-1)
        consensus.nInsolventClaimWindow = 105120;  // claims close 2 years after insolvency; CLOSE then
        assert(consensus.nCollectBackstop > 0);
        assert(consensus.nInsolventClaimWindow > consensus.nCollectWindow + consensus.nCollectBackstop);
        // No token claim shares a block with CLOSE (D-2026-12-24-4): the token window ends first.
        assert(consensus.nTokenClaimWindow < consensus.nInsolventClaimWindow);
        // Withdrawal poison-row guard from genesis (H = 0). Mainnet and easynet inherit it:
        // they have the rule from their first block, so they never need a flag day.
        consensus.nWithdrawalGuardHeight = 0;
        // Credit binding from genesis. Mainnet inherits it: no credit transaction can exist on its dormant chain.
        // Beta is dead (D-2026-10-26-3): its old credit history does not verify under it, and nothing needs it to.
        // Easynet sets its own.
        consensus.nCreditBindingHeight = 0;
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].bit = 28;
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].nStartTime = 1199145601; // January 1, 2008
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].nTimeout = 1230767999; // December 31, 2008

        // Deployment of BIP68, BIP112, and BIP113.
        consensus.vDeployments[Consensus::DEPLOYMENT_CSV].bit = 0;
        consensus.vDeployments[Consensus::DEPLOYMENT_CSV].nStartTime = Consensus::BIP9Deployment::ALWAYS_ACTIVE;
        consensus.vDeployments[Consensus::DEPLOYMENT_CSV].nTimeout = Consensus::BIP9Deployment::NO_TIMEOUT;

        // Deployment of SegWit (BIP141, BIP143, and BIP147)
        consensus.vDeployments[Consensus::DEPLOYMENT_SEGWIT].bit = 1;
        consensus.vDeployments[Consensus::DEPLOYMENT_SEGWIT].nStartTime = Consensus::BIP9Deployment::ALWAYS_ACTIVE;
        consensus.vDeployments[Consensus::DEPLOYMENT_SEGWIT].nTimeout = Consensus::BIP9Deployment::NO_TIMEOUT;

        // By default assume that the signatures in ancestors of this block are valid.
        // Beta block 2000: the seed and an -assumevalid=0 run checked every
        // signature up to it, and the seed and the explorer agree on its hash.
        // Mainnet and easynet set their own (their genesis).
        consensus.defaultAssumeValid = uint256S("0x75ea13a1f0a1d7b5a33c498991e7f67655ea5ce004c07ac4feacda36baa231f6");

        /**
         * The message start string is designed to be unlikely to occur in normal data.
         * The characters are rarely used upper ASCII, not valid as UTF-8, and produce
         * a large 32-bit integer with any alignment.
         */
        // LOCKED (the network's identity)
        pchMessageStart[0] = 0xfb;
        pchMessageStart[1] = 0x4b;
        pchMessageStart[2] = 0x18;
        pchMessageStart[3] = 0x45;
        nDefaultPort = 8455;
        nPruneAfterHeight = 100000;

        // The network pairs with a CUSF-enforcer mainchain: withdrawal bundles
        // use the enforcer's BlindedM6 layout (mainnet and easynet inherit it).
        // LOCKED
        fCUSFBundleFormat = true;

        genesis = CreateGenesisBlock(1668667160, 1, 0);
        consensus.hashGenesisBlock = genesis.GetHash();

        assert(consensus.hashGenesisBlock == uint256S("0x359d17fc7cc60653fb72bbec271efab88af16ba9f15a55b060fe632c7de5e978"));
        assert(genesis.hashMerkleRoot == uint256S("0x8eb1364f43885edf1322b2d32095e57abb03c32a61a80ac25c8db3de58e16b8a"));

        vSeeds.clear();
        // Public DNS seed: a dedicated subdomain (seed.ecxfreebank.com)
        // resolving to the seed node, so the seed IP is repointable via DNS without a recompile.
        // Fresh nodes discover peers here on nDefaultPort (8455) with zero config.
        vSeeds.emplace_back("seed.ecxfreebank.com");

        // LOCKED. Sidechain addresses: PUBKEY 75 / SCRIPT 125 (X... addresses).
        // MAINCHAIN_PUBKEY_ADDRESS 111 is the signet/testnet-family prefix of an
        // L1's P2PKH withdrawal destinations; when the L1 reports chain=main
        // (eCash mainnet or a forknet), DecodeDestination uses prefix 0 instead
        // (g_fMainchainMainFamily, base58.cpp).
        base58Prefixes[PUBKEY_ADDRESS] = std::vector<unsigned char>(1,75);
        base58Prefixes[MAINCHAIN_PUBKEY_ADDRESS] = std::vector<unsigned char>(1,111);
        base58Prefixes[MAINCHAIN_REGTEST_PUBKEY_ADDRESS] = std::vector<unsigned char>(1,111);
        // CONSENSUS-FROZEN: SCRIPT_ADDRESS and bech32_hrp are part of the L1 withdrawal
        // carrier encoding (mainchainaddress.h); changing them splits the chain.
        base58Prefixes[SCRIPT_ADDRESS] = std::vector<unsigned char>(1,125);
        base58Prefixes[SECRET_KEY] =     std::vector<unsigned char>(1,128);
        base58Prefixes[EXT_PUBLIC_KEY] = {0x04, 0x88, 0xB2, 0x1E};
        base58Prefixes[EXT_SECRET_KEY] = {0x04, 0x88, 0xAD, 0xE4};

        // LOCKED
        bech32_hrp = "fbk";

        // The live seed as a hardcoded fixed-seed fallback beside the DNS seed above
        // (pnSeed6_main = seed.ecxfreebank.com, 163.47.9.132:8455, the seed droplet's
        // reserved IP); mainnet inherits it.
        vFixedSeeds = std::vector<SeedSpec6>(pnSeed6_main, pnSeed6_main + ARRAYLEN(pnSeed6_main));

        fDefaultConsistencyChecks = false;
        fRequireStandard = false;
        fMineBlocksOnDemand = true;

        checkpointData = {
            {
                { 0, uint256S("0x359d17fc7cc60653fb72bbec271efab88af16ba9f15a55b060fe632c7de5e978")},
            }
        };

        // TODO update these once your sidechain has been active for a while
        chainTxData = ChainTxData{
            // Data as of block 000000000000000000d97e53664d17967bd4ee50b23abb92e54a34eb222d15ae (height 478913).
            0, // * UNIX timestamp of last known number of transactions
            0, // * total number of transactions between genesis and that timestamp
               //   (the tx=... number in the SetBestChain debug.log lines)
            0  // * estimated number of transactions per second after that timestamp
        };
    }
};

/**
 * FreeBank mainnet, slot 130 on eCash mainnet. Beta's rules from block 0, its
 * own identity: magic, genesis and data directory ("mainnet"), the same ports
 * and seed name (the two never run side by side). Ships DORMANT: no block
 * follows the genesis until a release switches the chain on. A release build
 * runs it with no flag, as its one public network.
 */
class CMainParams : public CBetaParams {
public:
    CMainParams() {
        strNetworkID = "main";
        // eCash mainnet's fork block: the built-in L1 identity pin (as -mainchainblockpin); the mainnet seed runs it.
        strDefaultMainchainBlockPin = "973728:0000000000000001441a6a4ae49d679d4a30581db3e3eaeeb2fba5da6dc146ed";

        // Dormant (no block after genesis) until a release switches it on
        consensus.fChainDormant = true;

        // Its own network: a mainnet node never talks to a beta node
        pchMessageStart[0] = 0xfb;
        pchMessageStart[1] = 0x4b;
        pchMessageStart[2] = 0xec;
        pchMessageStart[3] = 0x58;

        genesis = CreateGenesisBlock("FreeBank mainnet genesis: eCash slot 130, 2026-10-04",
                                     CScript() << ParseHex("04678afdb0fe5548271967f1a67130b7105cd6a828e03909a67962e0ea1f61deb649f6bc3f4cef38c4f35504e51ec112de5c384df7ba0b8d578a4c702b6bf11d5f") << OP_CHECKSIG,
                                     1791072000, 1, 0);
        consensus.hashGenesisBlock = genesis.GetHash();
        // LOCKED (the mainnet M1 names the release that carries this genesis)
        assert(consensus.hashGenesisBlock == uint256S("0x6e5a41bcc2793325e79d952de3766989f70181294e32f19b10d4968b74d919fc"));
        assert(genesis.hashMerkleRoot == uint256S("0xd0a6ddf613dfbf632067bed8386ee4f2afbb0d142a32ad413b283b53f5e3011e"));
        consensus.defaultAssumeValid = consensus.hashGenesisBlock;
        checkpointData = {
            {
                { 0, consensus.hashGenesisBlock },
            }
        };
        chainTxData = ChainTxData{0, 0, 0};
        // FreeBank-aware standardness on (policy/policy.cpp: tag-keyed family outputs, the data cap, at most
        // MAX_STANDARD_FREEBANK_OUTPUTS per FreeBank tx). Relay and mining policy only: no fork.
        // Regtest keeps it off; FB_STD=1 runs the gates with it on.
        fRequireStandard = true;
    }
};

/**
 * FreeBank on easynet (mbdrivechains' CPU-mined eCash-rules test network,
 * github.com/mbdrivechains/bitcoin branch easynet; slot 130 there). Beta's rules,
 * its own identity: magic, genesis, ports and data directory ("easynet"), so it
 * never mixes with beta or mainnet and can run beside a beta node. Fixed seed
 * 163.47.9.132:28455, no DNS seed. An easynet build (configure --with-easynet) runs
 * it with no flag. Easynet runs the latest master and restarts as a fresh chain when a
 * change needs it (D-2026-11-19-3); each fresh chain takes the next magic last byte,
 * whatever the L1's reset number.
 */
/** No forks (D-2026-11-05-3): easynet's switch time for the later rules. Set at the release that carries them (rel.sh
 *  release-draft refuses LATER_RULE_NEVER here). */
static constexpr int64_t EASYNET_LATER_RULES_TIME = 1794787200;   // 2026-11-16 00:00 UTC

class CEasynetParams : public CBetaParams {
public:
    CEasynetParams() {
        strNetworkID = "easynet";
        nWithdrawalBundleSendDepth = 6;   // main and beta: 144 (the default)
        // The easynet L1's genesis (easynet-4): the built-in L1 identity pin; FreeBank-easynet's seed and the app pass
        // it too.
        strDefaultMainchainBlockPin = "0:000000018a449eb24e2c55744a19ad02db5928fa89296f87cbb2059784b2b211";

        // Its own network. Each fresh chain takes the next last byte, so the old chain's blocks and peers stay
        // apart (-reindex finds blocks by this magic, and the old chain is moved aside, not carried on): a mixed
        // network would split. The L1 pin keeps nodes on different L1 resets apart.
        pchMessageStart[0] = 0xfb;
        pchMessageStart[1] = 0x4b;
        pchMessageStart[2] = 0xea;
        pchMessageStart[3] = 0x14;   // the chain of easynet genesis 17 (D-2026-11-23-1)
        nDefaultPort = 28455;

        // The text keeps the coinbase's scriptSig within CheckBlock's 2-100 bytes (9 bytes go before the text).
        genesis = CreateGenesisBlock("FreeBank easynet genesis 17: v1.2.14 gold and USD, easynet slot 130, 2027-01-01",
                                     CScript() << OP_RETURN,
                                     1798783200, 1, 0);   // 2027-01-01 06:00Z: before every L1 block it will use
        consensus.hashGenesisBlock = genesis.GetHash();
        assert(consensus.hashGenesisBlock == uint256S("0x2b7d795d39274cb5e2d412eb7712d289f6f9f4913eb985f8a7728928ac89291a"));
        // The fresh chain binds credit signatures from genesis.
        consensus.nCreditBindingHeight = 0;
        // ...and credits only treasury changes from L1 block 9,263 (the L1 tip + 1 when this chain was cut): what the
        // treasury held at L1 9,262 stays the old chains'. Each later deposit credits what it added (DEPOSITS_664_SPEC).
        consensus.nDepositStartL1Height = 9263;
        consensus.defaultAssumeValid = consensus.hashGenesisBlock;
        // No forks (D-2026-11-05-3): easynet switches the later rules on days after the release that carries them, so
        // they can be seen working before mainnet's date. EASYNET_LATER_RULES_TIME: set at that release.
        consensus.nDollarPoolTime = EASYNET_LATER_RULES_TIME;
        consensus.nNotePoolTime = EASYNET_LATER_RULES_TIME;
        consensus.nNativeTokenHeight = 1;   // gold and USD from block 1 of this fresh chain, as mainnet will run them (D-2027-01-01-2)
        consensus.nFamilyRuleHeight = 1;   // the family rules from block 1 of this fresh chain (the refactor is complete; main
                                           // stays never until its switch-on release)

        vSeeds.clear();
        // The easynet seed on freebanktest (no DNS seed): see pnSeed6_easynet.
        vFixedSeeds = std::vector<SeedSpec6>(pnSeed6_easynet, pnSeed6_easynet + ARRAYLEN(pnSeed6_easynet));
        checkpointData = {
            {
                { 0, consensus.hashGenesisBlock },
            }
        };
        chainTxData = ChainTxData{0, 0, 0};
        // FreeBank-aware standardness on (policy/policy.cpp: tag-keyed family outputs, the data cap, at most
        // MAX_STANDARD_FREEBANK_OUTPUTS per FreeBank tx). Relay and mining policy only: no fork.
        // Regtest keeps it off; FB_STD=1 runs the gates with it on.
        fRequireStandard = true;
    }
};

/**
 * Regression test
 */
class CRegTestParams : public CChainParams {
public:
    CRegTestParams() {
        strNetworkID = "regtest";
        nWithdrawalBundleSendDepth = 2;
        consensus.nSubsidyHalvingInterval = 150;
        consensus.BIP16Height = 0; // always enforce P2SH BIP16 on regtest
        consensus.BIP34Height = 100000000; // BIP34 has not activated on regtest (far in the future so block v1 are not rejected in tests)
        consensus.BIP34Hash = uint256();
        consensus.BIP65Height = 1351; // BIP65 activated on regtest (Used in rpc activation tests)
        consensus.BIP66Height = 1251; // BIP66 activated on regtest (Used in rpc activation tests)
        consensus.powLimit = uint256S("7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
        consensus.nPowTargetTimespan = 14 * 24 * 60 * 60; // two weeks
        consensus.nPowTargetSpacing = 10 * 60;
        consensus.fPowAllowMinDifficultyBlocks = true;
        consensus.fPowNoRetargeting = true;
        consensus.nRuleChangeActivationThreshold = 108; // 75% for bitassetss
        consensus.nMinerConfirmationWindow = 144; // Faster than normal for regtest (144 instead of 2016)
        consensus.nSettleCadence = 12; // fast settle windows for tests + demo-rhythm chains
        consensus.nDemandWindow = 12;  // short, so gates reach a lapsed demand
        consensus.vDeferInterestSchedule = {{0, 1000}};  // same as main (10%/yr from block 0)
        assert(DeferScheduleIsValid(consensus.vDeferInterestSchedule));
        {
            // Same as main, but the ramp's period is one block: gates can't age escrow 180 days, and a house's escrow
            // then counts at the full 10x four blocks after it arrives (the ramp itself is unit-tested on main values).
            Consensus::GramParams gp;
            gp.nRampPeriodBlocks = 1;
            gp.nSwapDeadlineSecs = 120;     // a swap's deadline and pay window in minutes, so a gate can wait them out
            gp.nSwapPayWindowSecs = 60;
            gp.nSwapBidWindowSecs = 30;     // the day before T_f, shortened so a gate can cut a bid before it
            consensus.vGramSchedule = {{0, gp}};
            assert(GramScheduleIsValid(consensus.vGramSchedule));
        }
        consensus.nDollarPoolTime = Consensus::LATER_RULE_NEVER;    // regtest: -dollarpooltime
        consensus.nNotePoolTime = Consensus::LATER_RULE_NEVER;      // regtest: -housepooltime
        consensus.nNativeTokenHeight = Consensus::NATIVE_TOKEN_HEIGHT_NEVER;   // regtest: -nativetokenheight
        consensus.nFamilyRuleHeight = Consensus::FAMILY_RULE_HEIGHT_NEVER;     // regtest: -familyruleheight
        consensus.fClockIsHeight = true;                            // regtest windows count blocks (gates mine N blocks)
        consensus.nDepositStartL1Height = 0;
        consensus.nDeferSilenceWindow = 40;    // gate-testable silence clock (main: 4032)
        consensus.nTokenClaimWindow = 20;      // gate-testable claim window (main: 4032)
        consensus.nSuspensionCap = 400;        // gate-testable (main: 52560); above the silence clock (2x144+1+40)
        consensus.nCollectWindow = 600;        // gate-testable (main: 26280); above the discount gates' 400-500-block bills
        consensus.nCollectBackstop = 50;       // gate-testable (main: 13140); inside the claim window, as on main
        consensus.nInsolventClaimWindow = 700; // gate-testable (main: 105120); after the collect window, as on main
        assert(consensus.nCollectBackstop > 0);
        assert(consensus.nInsolventClaimWindow > consensus.nCollectWindow + consensus.nCollectBackstop);
        // No token claim shares a block with CLOSE (D-2026-12-24-4): the token window ends first.
        assert(consensus.nTokenClaimWindow < consensus.nInsolventClaimWindow);
        consensus.nWithdrawalGuardHeight = 0;     // poison-row guard active from genesis on regtest
        consensus.nCreditBindingHeight = 0;       // credit binding from genesis on regtest
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].bit = 28;
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].nStartTime = 0;
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].nTimeout = Consensus::BIP9Deployment::NO_TIMEOUT;
        consensus.vDeployments[Consensus::DEPLOYMENT_CSV].bit = 0;
        consensus.vDeployments[Consensus::DEPLOYMENT_CSV].nStartTime = 0;
        consensus.vDeployments[Consensus::DEPLOYMENT_CSV].nTimeout = Consensus::BIP9Deployment::NO_TIMEOUT;
        consensus.vDeployments[Consensus::DEPLOYMENT_SEGWIT].bit = 1;
        consensus.vDeployments[Consensus::DEPLOYMENT_SEGWIT].nStartTime = Consensus::BIP9Deployment::ALWAYS_ACTIVE;
        consensus.vDeployments[Consensus::DEPLOYMENT_SEGWIT].nTimeout = Consensus::BIP9Deployment::NO_TIMEOUT;

        // None on regtest: every script checked (a gate sets -assumevalid)
        consensus.defaultAssumeValid = uint256();

        // LOCKED (the network's identity)
        pchMessageStart[0] = 0xfb;
        pchMessageStart[1] = 0x4b;
        pchMessageStart[2] = 0x18;
        pchMessageStart[3] = 0x47;
        nDefaultPort = 18456;
        nPruneAfterHeight = 1000;

        genesis = CreateGenesisBlock(1691102346, 1, 0);
        consensus.hashGenesisBlock = genesis.GetHash();

        assert(consensus.hashGenesisBlock == uint256S("0x7e666f858e27e4d079ac93ac2cbee743a6cd96ec021bcafe0eb63768734a67b3"));
        assert(genesis.hashMerkleRoot == uint256S("0x8eb1364f43885edf1322b2d32095e57abb03c32a61a80ac25c8db3de58e16b8a"));

        vFixedSeeds.clear(); //!< Regtest mode doesn't have any fixed seeds.
        vSeeds.clear();      //!< Regtest mode doesn't have any DNS seeds.

        fDefaultConsistencyChecks = true;
        fRequireStandard = false;
        fMineBlocksOnDemand = true;

        checkpointData = {
            {
            }
        };

        // Doesn't need to be updated
        chainTxData = ChainTxData{
            0,
            0,
            0
        };

        // LOCKED. PUBKEY_ADDRESS 75 / SCRIPT_ADDRESS 125, as on beta (they match
        // the BTX mainchain's).
        base58Prefixes[MAINCHAIN_PUBKEY_ADDRESS] = std::vector<unsigned char>(1,0);
        base58Prefixes[MAINCHAIN_REGTEST_PUBKEY_ADDRESS] = std::vector<unsigned char>(1,111);
        base58Prefixes[PUBKEY_ADDRESS] = std::vector<unsigned char>(1,75);
        // CONSENSUS-FROZEN (carrier encoding, mainchainaddress.h)
        base58Prefixes[SCRIPT_ADDRESS] = std::vector<unsigned char>(1,125);
        base58Prefixes[SECRET_KEY] =     std::vector<unsigned char>(1,239);
        base58Prefixes[EXT_PUBLIC_KEY] = {0x04, 0x35, 0x87, 0xCF};
        base58Prefixes[EXT_SECRET_KEY] = {0x04, 0x35, 0x83, 0x94};

        // LOCKED
        bech32_hrp = "fbkrt";
    }
};

static std::unique_ptr<CChainParams> globalChainParams;

const CChainParams &Params() {
    assert(globalChainParams);
    return *globalChainParams;
}

std::unique_ptr<CChainParams> CreateChainParams(const std::string& chain)
{
    if (chain == CBaseChainParams::MAIN)
        return std::unique_ptr<CChainParams>(new CMainParams());
    else if (chain == CBaseChainParams::BETA)
        return std::unique_ptr<CChainParams>(new CBetaParams());
    else if (chain == CBaseChainParams::REGTEST)
        return std::unique_ptr<CChainParams>(new CRegTestParams());
    else if (chain == CBaseChainParams::EASYNET)
        return std::unique_ptr<CChainParams>(new CEasynetParams());
    throw std::runtime_error(strprintf("%s: Unknown chain %s.", __func__, chain));
}

void SelectParams(const std::string& network)
{
    SelectBaseParams(network);
    globalChainParams = CreateChainParams(network);
}

void UpdateVersionBitsParameters(Consensus::DeploymentPos d, int64_t nStartTime, int64_t nTimeout)
{
    globalChainParams->UpdateVersionBitsParameters(d, nStartTime, nTimeout);
}

void UpdateNativeTokenHeight(int nNativeTokenHeight)
{
    globalChainParams->UpdateNativeTokenHeight(nNativeTokenHeight);
}

void UpdateFamilyRuleHeight(int nFamilyRuleHeight)
{
    globalChainParams->UpdateFamilyRuleHeight(nFamilyRuleHeight);
}

void UpdateLaterRuleTimes(int64_t nNotePoolTime, int64_t nDollarPoolTime)
{
    globalChainParams->UpdateLaterRuleTimes(nNotePoolTime, nDollarPoolTime);
}

void UpdateDepositStartL1Height(int nHeight)
{
    globalChainParams->UpdateDepositStartL1Height(nHeight);
}

void UpdateClockIsHeight(bool fClockIsHeight)
{
    globalChainParams->UpdateClockIsHeight(fClockIsHeight);
}

void UpdateCreateFeeForTest(int64_t nCreateFeeSats)
{
    globalChainParams->UpdateCreateFeeForTest(nCreateFeeSats);
}

void UpdateRampPeriodForTest(uint32_t nRampPeriodBlocks)
{
    globalChainParams->UpdateRampPeriodForTest(nRampPeriodBlocks);
}

void UpdateChainDormantForTest(bool fDormant)
{
    globalChainParams->UpdateChainDormant(fDormant);
}
