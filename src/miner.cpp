// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2017 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <miner.h>

#include <token.h>

#include <amount.h>
#include <base58.h>
#include <bmmcache.h>
#include <chain.h>
#include <chainparams.h>
#include <coins.h>
#include <consensus/consensus.h>
#include <consensus_ops.h>
#include <consensus/tx_verify.h>
#include <creditbind.h>
#include <consensus/merkle.h>
#include <consensus/validation.h>
#include <deposit.h>
#include <hash.h>
#include <house.h>
#include <issued.h>
#include <l1client.h>
#include <validation.h>
#include <net.h>
#include <note.h>
#include <policy/feerate.h>
#include <policy/policy.h>
#include <policy/withdrawalbundle.h>
#include <primitives/transaction.h>
#include <script/standard.h>
#include <sidechain.h>
#include <sidechainclient.h>
#include <timedata.h>
#include <txdb.h>
#include <units.h>
#include <util.h>
#include <utilmoneystr.h>
#include <validation.h>
#include <validationinterface.h>
#include <wallet/coincontrol.h>
#include <wallet/fees.h>

#include <algorithm>
#include <deque>
#include <mutex>
#include <queue>
#include <set>
#include <utility>

#ifdef ENABLE_WALLET
#include <wallet/wallet.h>
#endif
#include <univalue.h>   // used below with or without the wallet (a --disable-wallet build needs it too)

//////////////////////////////////////////////////////////////////////////////
//
// BitcoinMiner
//

//
// Unconfirmed transactions in the memory pool often depend on other
// transactions in the memory pool. When we select transactions from the
// pool, we select by highest fee rate of a transaction combined with all
// its ancestors.

uint64_t nLastBlockTx = 0;
uint64_t nLastBlockWeight = 0;

static const uint64_t nRefundOutputSize = 34;

int64_t UpdateTime(CBlockHeader* pblock, const Consensus::Params& consensusParams, const CBlockIndex* pindexPrev)
{
    int64_t nOldTime = pblock->nTime;
    int64_t nNewTime = std::max(pindexPrev->GetMedianTimePast()+1, GetAdjustedTime());

    if (nOldTime < nNewTime)
        pblock->nTime = nNewTime;

    return nNewTime - nOldTime;
}

BlockAssembler::Options::Options() {
    blockMinFeeRate = CFeeRate(DEFAULT_BLOCK_MIN_TX_FEE);
    nBlockMaxWeight = DEFAULT_BLOCK_MAX_WEIGHT;
}

BlockAssembler::BlockAssembler(const CChainParams& params, const Options& options) : chainparams(params)
{
    blockMinFeeRate = options.blockMinFeeRate;
    // Limit weight to between 4K and MAX_BLOCK_WEIGHT-4K for sanity:
    nBlockMaxWeight = std::max<size_t>(4000, std::min<size_t>(MAX_BLOCK_WEIGHT - 4000, options.nBlockMaxWeight));
}

static BlockAssembler::Options DefaultOptions(const CChainParams& params)
{
    // Block resource limits
    // If neither -blockmaxsize or -blockmaxweight is given, limit to DEFAULT_BLOCK_MAX_*
    // If only one is given, only restrict the specified resource.
    // If both are given, restrict both.
    BlockAssembler::Options options;
    options.nBlockMaxWeight = gArgs.GetArg("-blockmaxweight", DEFAULT_BLOCK_MAX_WEIGHT);
    if (gArgs.IsArgSet("-blockmintxfee")) {
        CAmount n = 0;
        ParseMoney(gArgs.GetArg("-blockmintxfee", ""), n);
        options.blockMinFeeRate = CFeeRate(n);
    } else {
        options.blockMinFeeRate = CFeeRate(DEFAULT_BLOCK_MIN_TX_FEE);
    }
    return options;
}

BlockAssembler::BlockAssembler(const CChainParams& params) : BlockAssembler(params, DefaultOptions(params)) {}

BlockAssembler::Options BMMTemplateAssemblerOptions()
{
    BlockAssembler::Options options = DefaultOptions(Params());
    const int64_t nCap = gArgs.GetArg("-bmmblockmaxweight", (int64_t)DEFAULT_BMM_BLOCK_MAX_WEIGHT);
    if (nCap > 0 && (size_t)nCap < options.nBlockMaxWeight)
        options.nBlockMaxWeight = nCap;
    return options;
}

std::vector<CTxOut> DepositCoinbaseOutputs(const SidechainDeposit& deposit)
{
    // The payout, if one is owed: WHETHER and of what shape belongs to GetDepositPayoutOutput and to nothing else -
    // the validator asks the same function (two independent copies of this rule could disagree). Never for a
    // withdrawal-bundle change return ("D"): GetDepositPayoutOutput refuses it, so only its record goes in, and it is
    // still added to the database. Then the record itself.
    std::vector<CTxOut> vOut;
    CTxOut depositOut;
    if (GetDepositPayoutOutput(deposit, depositOut))
        vOut.push_back(depositOut);
    vOut.push_back(CTxOut(0, deposit.GetScript()));
    return vOut;
}

void DepositOutputsCost(const std::vector<CTxOut>& vOut, uint64_t& nWeight, int64_t& nSigOpsCost)
{
    nWeight = 0;
    nSigOpsCost = 0;
    for (const CTxOut& o : vOut) {
        nWeight += ::GetSerializeSize(o, SER_NETWORK, PROTOCOL_VERSION) * WITNESS_SCALE_FACTOR;
        if (!o.scriptPubKey.IsUnspendable())
            nSigOpsCost += (int64_t)o.scriptPubKey.GetSigOpCount(false) * WITNESS_SCALE_FACTOR;
    }
}

uint64_t DepositMaxWeight()
{
    // The same sanity clamp the BlockAssembler constructor applies to -blockmaxweight
    return std::max<size_t>(4000, std::min<size_t>(MAX_BLOCK_WEIGHT - 4000, DefaultOptions(Params()).nBlockMaxWeight));
}

uint64_t DepositCapWeight()
{
    return (DepositMaxWeight() - COINBASE_RESERVED_WEIGHT) / 2;   // DepositMaxWeight() >= 4000 (its clamp)
}

int64_t DepositCapSigOpsCost()
{
    return (MAX_BLOCK_SIGOPS_COST - COINBASE_RESERVED_SIGOPS_COST) / 2;
}

bool DepositNeverFitsTemplate(const SidechainDeposit& deposit)
{
    uint64_t nWeight;
    int64_t nSigOpsCost;
    DepositOutputsCost(DepositCoinbaseOutputs(deposit), nWeight, nSigOpsCost);
    return nWeight > DepositCapWeight() || nSigOpsCost > DepositCapSigOpsCost();
}

void BlockAssembler::resetBlock()
{
    inBlock.clear();
    setBlockWithdrawalIDs.clear();
    setBlockRateHouses.clear();
    setBlockTokenSlots.clear();
    fDeferRateOps = false;
    nRateReservedWeight = 0;
    nIssuedFailed = 0;

    // Reserve space for coinbase tx
    nBlockWeight = COINBASE_RESERVED_WEIGHT;
    nDepositReservedWeight = 0;
    nPackageWeightLimit = nBlockMaxWeight;   // set again once deposits are reserved (CreateNewBlockOnce)
    nBlockSigOpsCost = COINBASE_RESERVED_SIGOPS_COST;
    fIncludeWitness = false;

    // These counters do not include coinbase tx
    nBlockTx = 0;
    nFees = 0;
}

// The first transaction of a failed template that the block cannot hold: the shortest prefix of the
// block's transactions that fails TestBlockValidity ends with it. The template adds packages ancestors first, so
// every prefix is a valid order. Each prefix keeps the refund requests and their in-block ancestors (the coinbase pays
// their refunds) and gets a coinbase that claims exactly its fees, with the witness commitment made again. nullptr if
// the block fails with only those kept transactions, so the fault is not one mempool transaction.
static CTransactionRef FindFirstInvalidTx(const CBlock& block, const std::vector<CAmount>& vTxFees, CBlockIndex* pindexPrev,
                                          bool fCheckBMM, bool fReorg, const CChainParams& chainparams, CValidationState& stateOut)
{
    const size_t n = block.vtx.size() - 1;
    if (n == 0 || vTxFees.size() != block.vtx.size())
        return nullptr;

    std::vector<bool> vKeep(n + 1, false);
    std::map<uint256, size_t> mapPos;
    for (size_t i = 1; i <= n; i++) {
        mapPos[block.vtx[i]->GetHash()] = i;
        for (const CTxOut& o : block.vtx[i]->vout) {
            uint256 id;
            std::vector<unsigned char> vchSig;
            if (o.scriptPubKey.IsWithdrawalRefundRequest(id, vchSig)) {
                vKeep[i] = true;
                break;
            }
        }
    }
    for (size_t i = n; i >= 1; i--) {   // parents come first, so one backward pass marks every ancestor
        if (!vKeep[i]) continue;
        for (const CTxIn& in : block.vtx[i]->vin) {
            auto it = mapPos.find(in.prevout.hash);
            if (it != mapPos.end()) vKeep[it->second] = true;
        }
    }

    CMutableTransaction cb(*block.vtx[0]);
    const int nCommitPos = GetWitnessCommitmentIndex(block);
    if (nCommitPos != -1)
        cb.vout.erase(cb.vout.begin() + nCommitPos);
    CAmount nTxFees = 0;
    for (size_t i = 1; i <= n; i++) nTxFees += vTxFees[i];
    const CAmount nOtherFees = cb.vout[0].nValue - nTxFees;   // deposit fees: not from block transactions

    auto fails = [&](size_t k, CValidationState& state) {
        CBlock b = block;
        b.fChecked = false;
        b.vtx.resize(1);
        CAmount nFees = nOtherFees;
        for (size_t i = 1; i <= n; i++) {
            if (i <= k || vKeep[i]) {
                b.vtx.push_back(block.vtx[i]);
                nFees += vTxFees[i];
            }
        }
        CMutableTransaction c(cb);
        c.vout[0].nValue = nFees;
        b.vtx[0] = MakeTransactionRef(std::move(c));
        GenerateCoinbaseCommitment(b, pindexPrev, chainparams.GetConsensus());
        return !TestBlockValidity(state, chainparams, b, pindexPrev, false, fCheckBMM, fReorg);
    };

    CValidationState state0;
    if (fails(0, state0))
        return nullptr;
    size_t lo = 0, hi = n;   // prefix lo passes, prefix hi fails (the whole template)
    while (hi - lo > 1) {
        const size_t mid = lo + (hi - lo) / 2;
        CValidationState state;
        if (fails(mid, state)) {
            hi = mid;
            stateOut = state;
        } else {
            lo = mid;
        }
    }
    if (hi == n)
        fails(n, stateOut);
    return block.vtx[hi];
}

std::unique_ptr<CBlockTemplate> BlockAssembler::CreateNewBlock(const CScript& scriptPubKeyIn, bool fMineWitnessTx, bool fCheckBMM, const uint256& hashPrevBlock, CAmount* nFeesOut, const uint256& hashMainTip)
{
    // TODO
    // Usually this is called via RefreshBMM of the SidechainPage. SidechainPage
    // will call UpdateMainBlockHashCache right before calling this, but maybe
    // we should update it here instead / also as we will use the mainchain tip
    // when generating the prevBlock commit.

    if (fCheckBMM && !CheckMainchainConnection()) {
        LogPrintf("%s: Error: Cannot generate new BMM block without mainchain connection!\n", __func__);
        return nullptr;
    }

    // A pooled transaction the block cannot hold does not stop block
    // production (a failed template would otherwise throw on every attempt
    // until the transaction left the mempool, up to 14 days). The transaction
    // at fault is found, dropped from the mempool with its descendants, and
    // the template is built again; after MAX_TEMPLATE_EVICTIONS drops, this
    // block is built from no mempool transactions, and the next template
    // carries on dropping.
    LOCK2(cs_main, mempool.cs);
    for (int nTry = 0; ; nTry++) {
        const bool fNoMempoolTxs = nTry >= MAX_TEMPLATE_EVICTIONS;
        bool fInvalid = false;
        CValidationState state;
        std::unique_ptr<CBlockTemplate> t = CreateNewBlockOnce(scriptPubKeyIn, hashPrevBlock, nFeesOut, hashMainTip,
                                                               fCheckBMM, fNoMempoolTxs, fInvalid, state);
        if (!fInvalid) {
            // The inclusion log: what this template carries, and what it leaves in the pool.
            if (t) {
                std::vector<uint256> vIn;
                std::set<uint256> setIn;
                for (size_t i = 1; i < t->block.vtx.size(); i++) {
                    vIn.push_back(t->block.vtx[i]->GetHash());
                    setIn.insert(vIn.back());
                }
                std::vector<std::pair<uint256, std::string>> vOut;
                for (CTxMemPool::txiter mi = mempool.mapTx.begin(); mi != mempool.mapTx.end(); mi++)
                    if (!setIn.count(mi->GetTx().GetHash()))
                        vOut.push_back(std::make_pair(mi->GetTx().GetHash(), fNoMempoolTxs ? "template-from-no-pool-txs" : "not-selected"));
                CBlockIndex* pindexPrevLog = hashPrevBlock.IsNull() ? chainActive.Tip() : mapBlockIndex[hashPrevBlock];
                InclusionLogTemplate(pindexPrevLog ? pindexPrevLog->nHeight + 1 : 0, vIn, vOut);
                if (g_fReplayLog) {   // -replaylog (validation.h): every template's txids in block order
                    std::string strTxids;
                    for (const uint256& h : vIn)
                        strTxids += (strTxids.empty() ? "" : ",") + h.GetHex();
                    ReplayLogLine(strprintf("FBTPL h=%d txids=%s", pindexPrevLog ? pindexPrevLog->nHeight + 1 : 0,
                                            strTxids.empty() ? std::string("-") : strTxids));
                }
            }
            return t;
        }
        if (fNoMempoolTxs)
            throw std::runtime_error(strprintf("%s: TestBlockValidity failed: %s", __func__, FormatStateMessage(state)));

        CBlockIndex* pindexPrev = hashPrevBlock.IsNull() ? chainActive.Tip() : mapBlockIndex[hashPrevBlock];
        CValidationState stateTx;
        CTransactionRef ptxBad = FindFirstInvalidTx(t->block, t->vTxFees, pindexPrev, fCheckBMM, !hashPrevBlock.IsNull(),
                                                    chainparams, stateTx);
        if (!ptxBad) {
            LogPrintf("%s: template failed (%s) and no single mempool transaction is at fault; building this block from no mempool transactions\n",
                      __func__, FormatStateMessage(state));
            nTry = MAX_TEMPLATE_EVICTIONS - 1;
            continue;
        }
        LogPrintf("%s: template failed: dropping tx %s (%s) and its descendants from the mempool\n", __func__,
                  ptxBad->GetHash().ToString(), FormatStateMessage(stateTx));
        InclusionLogDrop(ptxBad->GetHash(), FormatStateMessage(stateTx));
        mempool.removeRecursive(*ptxBad, MemPoolRemovalReason::UNKNOWN);
    }
}

std::unique_ptr<CBlockTemplate> BlockAssembler::CreateNewBlockOnce(const CScript& scriptPubKeyIn, const uint256& hashPrevBlock, CAmount* nFeesOut, const uint256& hashMainTip, bool fCheckBMM, bool fNoMempoolTxs, bool& fInvalid, CValidationState& state)
{
    int64_t nTimeStart = GetTimeMicros();

    resetBlock();

    pblocktemplate.reset(new CBlockTemplate());

    if(!pblocktemplate.get())
        return nullptr;
    pblock = &pblocktemplate->block; // pointer for convenience

    // Add dummy coinbase tx as first transaction
    pblock->vtx.emplace_back();
    pblocktemplate->vTxFees.push_back(-1); // updated at end
    pblocktemplate->vTxSigOpsCost.push_back(-1); // updated at end

    LOCK2(cs_main, mempool.cs);

    CBlockIndex* pindexPrev;
    if (hashPrevBlock.IsNull()) {
        pindexPrev = chainActive.Tip();
    } else {
        if (mapBlockIndex.count(hashPrevBlock) == 0) {
            LogPrintf("%s: Specified prevblock: %s does not exist!\n", __func__, hashPrevBlock.ToString());
            return nullptr;
        }
        pindexPrev = mapBlockIndex[hashPrevBlock];
    }

    assert(pindexPrev != nullptr);
    nHeight = pindexPrev->nHeight + 1;

    pblock->nVersion = ComputeBlockVersion(pindexPrev, chainparams.GetConsensus());
    // -regtest only: allow overriding block.nVersion with
    // -blockversion=N to test forking scenarios
    if (chainparams.NetworkIDString() == CBaseChainParams::REGTEST)   // by network, not MineBlocksOnDemand
        pblock->nVersion = gArgs.GetArg("-blockversion", pblock->nVersion);

    pblock->nTime = GetAdjustedTime();
    const int64_t nMedianTimePast = pindexPrev->GetMedianTimePast();

    nLockTimeCutoff = (STANDARD_LOCKTIME_VERIFY_FLAGS & LOCKTIME_MEDIAN_TIME_PAST)
                       ? nMedianTimePast
                       : pblock->GetBlockTime();

    // Decide whether to include witness transactions
    // This is only needed in case the witness softfork activation is reverted
    // (which would require a very deep reorganization) or when
    // -promiscuousmempoolflags is used.
    // TODO: replace this with a call to main to assess validity of a mempool
    // transaction (which in most cases can be a no-op).
    fIncludeWitness = true;

    // Try to create a Withdrawal Bundle for this block. We want to know if a Withdrawal Bundle is going to
    // be generated because we will skip adding refund transactions to the
    // same block as a Withdrawal Bundle. We will add the Withdrawal Bundle to the block later if created.
    CTransactionRef withdrawalBundleTx;
    CTransactionRef withdrawalBundleDataTx;
    bool fCreatedWithdrawalBundle = false;
    if (CreateWithdrawalBundleTx(nHeight, withdrawalBundleTx, withdrawalBundleDataTx, false /* fReplicationCheck */,
                true /* fCheckUnique */)) {
        fCreatedWithdrawalBundle = true;
    }

    // Get list of deposits from the mainchain: every change to the treasury the
    // L1 has, oldest first, each with what it credits (DEPOSITS_664_SPEC: what
    // a deposit added to the treasury, as the enforcer measured it; 0 for a
    // withdrawal return).
    SidechainClient clientDeposits;
    std::vector<SidechainDeposit> vDeposit = clientDeposits.UpdateDeposits(uint256(), 0);

    // The new ones: an L1 treasury outpoint not recorded yet (DEPOSITS_664_SPEC
    // R3). With L2L #664 the treasury is a set of outputs merged at the end of
    // each L1 block, so records do not chain (R2): each stands alone, and one
    // with a problem is left out without holding back the rest.
    // Each is asked what the validator asks (CheckDepositWithL1, for an L1
    // block at or before the one this block will be BMM'd in): one it would
    // refuse, or that the L1 cannot answer for yet, waits outside this block,
    // so the node never builds a block it would refuse itself.
    const uint256 hashMainForDeposits = hashMainTip.IsNull() ? bmmCache.GetLastMainBlockHash() : hashMainTip;
    std::vector<SidechainDeposit> vDepositSorted;
    std::set<COutPoint> setNewDepositOutpoints;
    for (const SidechainDeposit& d : vDeposit) {
        if (d.nBurnIndex >= d.dtx.vout.size()) {
            LogPrintf("%s: Error: new deposit has invalid burn index, left out:\n%s\n", __func__, d.ToString());
            continue;
        }
        const COutPoint outpoint(d.dtx.GetHash(), d.nBurnIndex);
        if (!setNewDepositOutpoints.insert(outpoint).second || psidechaintree->HaveDepositOutpoint(outpoint))
            continue;
        CAmount nCredit = 0;
        std::string strWhy;
        const L1Answer answer = CheckDepositWithL1(d, hashMainForDeposits, nCredit, strWhy);
        if (answer != L1Answer::YES || nCredit != d.amtUserPayout) {
            LogPrintf("%s: deposit %s:%u left out of this block: %s\n", __func__, outpoint.hash.ToString(), outpoint.n,
                      answer != L1Answer::YES ? strWhy : strprintf("it credits %s, the L1 says %s",
                                                                   FormatMoney(d.amtUserPayout), FormatMoney(nCredit)));
            continue;
        }
        vDepositSorted.push_back(d);
    }

    // The sidechain's first deposit: logged per template that carries it (a
    // rebuild before it connects logs again), never on a build without new
    // deposits
    uint256 hashLastDepositID;
    if (!vDepositSorted.empty() && !psidechaintree->GetLastDepositID(hashLastDepositID))
        LogPrintf("%s: first deposit for this sidechain: %s (mainchain txid)\n", __func__, vDepositSorted.front().dtx.GetHash().ToString());


    // Create deposit payout output(s)
    //
    // Make sure we don't add too many deposit outputs
    //
    CAmount nFeesAdded = CAmount(0);
    // A vector of vectors of CTxOut - each vector of CTxOut contains all of the
    // outputs for one deposit. When adding / removing deposits of the coinbase
    // transaction we have to add or remove all of the outputs for a deposit.
    std::vector<std::vector<CTxOut>> vOutPackages;

    // Create the deposit outputs.
    // We will loop through the sorted list of new deposits, double check a few
    // things, and then create an output paying the deposit to the destination
    // string if possible. We will also add an OP_RETURN output with the
    // serialization of the SidechainDeposit object.
    // (DepositCoinbaseOutputs: the payout if owed, then the record; the peg window's DepositNeverFitsTemplate asks
    // the same function)
    for (const SidechainDeposit& deposit : vDepositSorted)
        vOutPackages.push_back(DepositCoinbaseOutputs(deposit));


    // Deposits are budgeted FIRST, before the mempool's packages, so a full mempool can't hold them off for good, and
    // a deposit whose outputs don't fit the block's weight or sigop budget is skipped while the rest still go in
    // (records stand alone, DEPOSITS_664 R2), so one record too big for the block can't stop every deposit after it.
    std::vector<std::vector<CTxOut>> vDepositPackages;
    uint64_t nDepositWeight = 0;
    int64_t nDepositSigOpsCost = 0;
    for (const auto& v : vOutPackages) {
        uint64_t nWeight;
        int64_t nSigOpsCost;
        DepositOutputsCost(v, nWeight, nSigOpsCost);   // the peg window's DepositNeverFitsTemplate counts the same way
        // Deposits' share (DepositCapWeight / DepositCapSigOpsCost, the same on every path), not this assembler's
        // nBlockMaxWeight: get_block_template's -bmmblockmaxweight (300,000) caps its MEMPOOL transactions only
        // (a single deposit can weigh more, e.g. 722,300), and deposits may never take more than half the
        // room, so cheap deposits can't keep users' transactions out of blocks.
        if (nDepositWeight + nWeight > DepositCapWeight() || nDepositSigOpsCost + nSigOpsCost > DepositCapSigOpsCost()) {
            LogPrintf("%s: a deposit left out of this block: its outputs (weight %u, sigop cost %d) don't fit\n",
                      __func__, nWeight, nSigOpsCost);
            continue;
        }
        nBlockWeight += nWeight;
        nBlockSigOpsCost += nSigOpsCost;
        nDepositWeight += nWeight;
        nDepositSigOpsCost += nSigOpsCost;
        vDepositPackages.push_back(v);
    }
    // What packages (clock txs included) may fill to: this path's cap on packages alone, and -blockmaxweight overall.
    // Deposits take at most half the room after the reserve, so packages keep at least the other half (or this path's
    // smaller cap).
    nDepositReservedWeight = nDepositWeight;
    nPackageWeightLimit = std::min<uint64_t>(nBlockMaxWeight + nDepositReservedWeight, DepositMaxWeight());

    int nPackagesSelected = 0;
    int nDescendantsUpdated = 0;
    std::vector<CTxMemPool::txiter> vRefund;
    if (!fNoMempoolTxs) {
        // The template's issued ops are checked in order against the units state they build, on the tip only
        // (these views hold the tip's state). Both views live for this pass; the pointers are cleared after it.
        CUnitsView unitsTemplate(punitsdb.get());
        CCoinsViewMemPool viewTemplateBase(pcoinsTip.get(), mempool);
        CCoinsViewCache viewTemplate(&viewTemplateBase);
        if (pindexPrev == chainActive.Tip()) {
            pTemplateUnits = &unitsTemplate;
            pTemplateCoins = &viewTemplate;
        }
        // Rate ops (and packages holding one) wait for the last pass, which keeps a little room of its own
        ReserveRateWeight();
        fDeferRateOps = true;
        addClockTxs(nPackagesSelected);
        addPackageTxs(nPackagesSelected, nDescendantsUpdated, vRefund, !fCreatedWithdrawalBundle /* fIncludeRefunds */);
        fDeferRateOps = false;
        nPackageWeightLimit += nRateReservedWeight;
        nRateReservedWeight = 0;
        addRateTxs(nPackagesSelected);
        if (nIssuedFailed > 10)
            LogPrintf("%s: skipped %d token packages whose issued ops didn't follow the template's\n", __func__, nIssuedFailed);
        pTemplateUnits = nullptr;
        pTemplateCoins = nullptr;
    }

    int64_t nTime1 = GetTimeMicros();

    nLastBlockTx = nBlockTx;
    nLastBlockWeight = nBlockWeight;

    // Create coinbase transaction.
    CMutableTransaction coinbaseTx;
    coinbaseTx.vin.resize(1);
    coinbaseTx.vin[0].prevout.SetNull();
    coinbaseTx.vout.resize(1);
    coinbaseTx.vout[0].scriptPubKey = scriptPubKeyIn;

    // Create Withdrawal Bundle status updates
    // Lookup the current Withdrawal Bundle
    SidechainWithdrawalBundle withdrawalBundle;
    uint256 hashCurrentWithdrawalBundle;
    psidechaintree->GetLastWithdrawalBundleHash(hashCurrentWithdrawalBundle);
    if (psidechaintree->GetWithdrawalBundle(hashCurrentWithdrawalBundle, withdrawalBundle)) {
        if (withdrawalBundle.status == WITHDRAWAL_BUNDLE_CREATED) {
            // Check if the Withdrawal Bundle has been paid out or failed.
            // Decided exactly as ConnectBlock checks the mark
            // (GetBundleOutcomeOnL1), as of the L1 tip this block's bid builds
            // on; the check asks as of the L1 block that carries the bid, its
            // child. A builder that decided any other way could mark what
            // ConnectBlock refuses, and every block it built would be rejected.
            const uint256 hashMainForMark = hashMainTip.IsNull() ? bmmCache.GetLastMainBlockHash() : hashMainTip;
            char cOutcome = 0;
            if (GetBundleOutcomeOnL1(withdrawalBundle, pindexPrev, hashMainForMark, cOutcome) == L1Answer::YES) {
                if (cOutcome == 'F')
                    coinbaseTx.vout.push_back(CTxOut(0, GenerateWithdrawalBundleFailCommit(hashCurrentWithdrawalBundle)));
                else if (cOutcome == 'S')
                    coinbaseTx.vout.push_back(CTxOut(0, GenerateWithdrawalBundleSpentCommit(hashCurrentWithdrawalBundle)));
            }
        }
    }

    // D-2026-11-13-3: count each L1 payout from slot 130 that is not the pending bundle's own payment
    // (IsUnexpectedPayout) into the consensus shortfall. Each (m6id, L1 block) once; ConnectBlock checks each.
    {
        const uint256 hashMainForScan = hashMainTip.IsNull() ? bmmCache.GetLastMainBlockHash() : hashMainTip;
        // A fixed look-back of 144 L1 blocks, so a payout one builder missed is added by a later one
        // (HaveShortfall keeps each one counted once)
        static const int SHORTFALL_LOOKBACK = 144;
        uint256 hashScanFrom;
        const int nScanTip = hashMainForScan.IsNull() ? -1 : bmmCache.GetMainchainBlockHeight(hashMainForScan);
        if (nScanTip >= 0) {
            std::vector<uint256> vFrom;
            if (bmmCache.GetMainBlockHashesFrom(std::max(0, nScanTip - SHORTFALL_LOOKBACK), 1, vFrom) && !vFrom.empty())
                hashScanFrom = vFrom[0];
        }
        L1PegEvents events;
        if (!hashScanFrom.IsNull() &&
                GetL1Oracle().EventsInWindow(hashScanFrom, hashMainForScan, events) == L1Answer::YES) {
            const std::set<uint256> setPendingM6id = PendingBundleM6ids();
            std::set<std::pair<uint256, uint256>> setAdded;
            for (const L1WithdrawalEvent& ev : events.vWithdrawal) {
                if (ev.hashMainBlock.IsNull() || !IsUnexpectedPayout(ev, setPendingM6id) ||
                        psidechaintree->HaveShortfall(ev.m6id, ev.hashMainBlock) ||
                        !setAdded.insert(std::make_pair(ev.m6id, ev.hashMainBlock)).second)
                    continue;
                // CR2-1: skip what ConnectBlock refuses, with the same floor function: an L1 block below the chain's
                // start, or not on our list at or below this block's L1 block (the enforcer's window can run ahead of
                // a stale list). A refused commit would waste the producer's won bid.
                const int nEventPos = bmmCache.GetMainchainBlockHeight(ev.hashMainBlock);
                if (L1BlockBelowDepositStart(ev.hashMainBlock) || nEventPos < 0 || nEventPos > nScanTip)
                    continue;
                coinbaseTx.vout.push_back(CTxOut(0, GenerateUnexpectedPayoutCommit(ev.m6id, ev.hashMainBlock,
                                                                                  UnexpectedPayoutAmount(ev))));
            }
        }
    }

    // Add previous sidechain block hash & previous mainchain block hash to
    // the coinbase.
    // A caller that pinned the mainchain tip T (get_block_template)
    // passes it in, so the commit cannot race a cache refresh on another thread.
    CScript scriptPrev = GeneratePrevBlockCommit(hashMainTip.IsNull() ? bmmCache.GetLastMainBlockHash() : hashMainTip,
                                                 pindexPrev->GetBlockHash());
    coinbaseTx.vout.push_back(CTxOut(0, scriptPrev));

    // Add current hashWithdrawalBundle to coinbase output
    if (!hashCurrentWithdrawalBundle.IsNull()) {
        CScript scriptWithdrawalBundle = GenerateWithdrawalBundleHashCommit(hashCurrentWithdrawalBundle);
        coinbaseTx.vout.push_back(CTxOut(0, scriptWithdrawalBundle));
    }

    // Add block version to coinbase output
    CScript scriptVersion = GenerateBlockVersionCommit(pblock->nVersion);
    coinbaseTx.vout.push_back(CTxOut(0, scriptVersion));

    // Add Withdrawal Bundle to block if one was created earlier
    if (fCreatedWithdrawalBundle) {
        for (const CTxOut& out : withdrawalBundleDataTx->vout)
            coinbaseTx.vout.push_back(out);
    }

    // Create refund payout output(s) unless there is a Withdrawal Bundle in this block.
    //
    // Don't add too many refunds.
    //
    if (!fCreatedWithdrawalBundle) {
        uint64_t nRefundAdded = 0;
        for (const CTxMemPool::txiter& it : vRefund) {
            CTransactionRef tx = it->GetSharedTx();
            if (tx == nullptr) continue;

            // Find the refund script
            uint256 id;
            id.SetNull();
            std::vector<unsigned char> vchSig;
            for (const CTxOut& o : tx->vout) {
                if (!o.scriptPubKey.IsWithdrawalRefundRequest(id, vchSig))
                    continue;
                break;
            }
            if (id.IsNull())
                continue;

            // Verify refund request & get data
            SidechainWithdrawal withdrawal;
            if (!VerifyWithdrawalRefundRequest(id, vchSig, withdrawal)) {
                LogPrintf("%s: Miner failed to verify withdrawal refund request! ID: %s\n", __func__, id.ToString());
                return nullptr;
            }

            // Try to add the refund payout output - if we cannot then remove it
            // and stop trying to process more refunds

            // Figure out how much weight the refund payout will add
            coinbaseTx.vout.push_back(CTxOut(withdrawal.amount, GetScriptForDestination(DecodeDestination(withdrawal.strRefundDestination))));
            uint64_t nCoinbaseTxSize = GetVirtualTransactionSize(coinbaseTx);

            nRefundAdded += nCoinbaseTxSize;
        }
    }

    // Add the deposits budgeted before the packages (above). The coinbase also carries the commits, any
    // bundle data and refunds, so check the finished coinbase once more and drop deposits from the end until it fits.
    // nBlockWeight / nBlockSigOpsCost already hold the deposits' reservation (and 4000 / 400 for the coinbase), while
    // the coinbase's own weight and sigops now hold the deposits: count them once.
    for (const auto& v : vDepositPackages) {
        for (const CTxOut& o : v)
            coinbaseTx.vout.push_back(o);
        // If this deposit has a payout output, it had to pay a fee
        if (v.size() > 1)
            nFeesAdded += SIDECHAIN_DEPOSIT_FEE;
    }
    while (!vDepositPackages.empty()) {
        const uint64_t nCoinbaseWeight = GetTransactionWeight(coinbaseTx);
        const int64_t nCoinbaseSigOpsCost = WITNESS_SCALE_FACTOR * (int64_t)GetLegacySigOpCount(CTransaction(coinbaseTx));
        if (nCoinbaseWeight + nBlockWeight - nDepositWeight <= MAX_BLOCK_WEIGHT &&
                nCoinbaseSigOpsCost + nBlockSigOpsCost - nDepositSigOpsCost <= MAX_BLOCK_SIGOPS_COST)
            break;
        const std::vector<CTxOut>& v = vDepositPackages.back();
        for (size_t i = 0; i < v.size(); i++)
            coinbaseTx.vout.pop_back();
        if (v.size() > 1)
            nFeesAdded -= SIDECHAIN_DEPOSIT_FEE;
        vDepositPackages.pop_back();
    }
    if (vDepositPackages.size())
        LogPrintf("%s: Created deposit outputs for: %u deposits!\n", __func__, vDepositPackages.size());
    nFees += nFeesAdded;

    coinbaseTx.vout[0].nValue = nFees;

    if (nFeesOut)
        *nFeesOut = coinbaseTx.vout[0].nValue;   // what the producer keeps (it bids from this)

    // Signal the most recent Withdrawal Bundle created by this sidechain
    if (!hashCurrentWithdrawalBundle.IsNull())
        pblock->hashWithdrawalBundle = hashCurrentWithdrawalBundle;

    coinbaseTx.vin[0].scriptSig = CScript() << nHeight << OP_0;
    pblock->vtx[0] = MakeTransactionRef(std::move(coinbaseTx));
    pblocktemplate->vchCoinbaseCommitment = GenerateCoinbaseCommitment(*pblock, pindexPrev, chainparams.GetConsensus());
    pblocktemplate->vTxFees[0] = -nFees;

    LogPrintf("CreateNewBlock(): block weight: %u txs: %u fees: %ld sigops %d\n", GetBlockWeight(*pblock), nBlockTx, nFees, nBlockSigOpsCost);

    // Fill in header
    pblock->hashPrevBlock  = pindexPrev->GetBlockHash();
    UpdateTime(pblock, chainparams.GetConsensus(), pindexPrev);
    pblocktemplate->vTxSigOpsCost[0] = WITNESS_SCALE_FACTOR * GetLegacySigOpCount(*pblock->vtx[0]);

    // We have to skip BMM checks when first creating a block as we haven't
    // received BMM proof from the mainchain yet.
    if (!TestBlockValidity(state, chainparams, *pblock, pindexPrev, false,
                fCheckBMM, hashPrevBlock.IsNull() ? false : true)) {
        fInvalid = true;
        return std::move(pblocktemplate);
    }
    int64_t nTime2 = GetTimeMicros();

    LogPrint(BCLog::BENCH, "CreateNewBlock() packages: %.2fms (%d packages, %d updated descendants), validity: %.2fms (total %.2fms)\n", 0.001 * (nTime1 - nTimeStart), nPackagesSelected, nDescendantsUpdated, 0.001 * (nTime2 - nTime1), 0.001 * (nTime2 - nTimeStart));

    return std::move(pblocktemplate);
}

void BlockAssembler::onlyUnconfirmed(CTxMemPool::setEntries& testSet)
{
    for (CTxMemPool::setEntries::iterator iit = testSet.begin(); iit != testSet.end(); ) {
        // Only test txs not already in the block
        if (inBlock.count(*iit)) {
            testSet.erase(iit++);
        }
        else {
            iit++;
        }
    }
}

bool BlockAssembler::TestPackage(uint64_t packageSize, int64_t packageSigOpsCost) const
{
    // TODO: switch to weight-based accounting for packages instead of vsize-based accounting.
    if (nBlockWeight + WITNESS_SCALE_FACTOR * packageSize >= nPackageWeightLimit)   // deposits' share apart
        return false;
    if (nBlockSigOpsCost + packageSigOpsCost >= MAX_BLOCK_SIGOPS_COST)
        return false;
    return true;
}

// Perform transaction-level checks before adding to block:
// - transaction finality (locktime)
// - premature witness (in case segwit transactions are added to mempool before
//   segwit activation)
// - the withdrawal poison-row guard (from nWithdrawalGuardHeight)
// - credit transactions below nCreditBindingHeight
/** The ops the template's last pass adds: a write some op of the same block reads, by an op that takes no
 *  slot of that house or whose place in the block ATMP never saw. A rate op (POST, SETKEY) moves the 30-day highest
 *  ask; a SWAP_DONE closes a pending swap, which lowers the pending total that a
 *  pooled REDEEM's exact spread reads through the block-so-far view (HouseOwedOutsideNotesMg). Every pooled op was
 *  checked against the tip, where none of these had happened, so they go after every reader. DONE is the only op that
 *  changes pending or the live shortfall without a slot (SWAP, PAY and CLAIM take one; EXPIRE only fixes nBidT), and
 *  of their readers only the spread is not monotone in DONE's direction (caps, par eligibility, the recovery floor and
 *  the refusal of a new SWAP while a REDEEM would owe the spread all loosen as pending falls). */
static bool IsLastPassOp(const CTransaction& tx)
{
    uint32_t nHouse = 0;
    bool fSetKey = false;
    if (HouseRateOpOf(tx, nHouse, fSetKey))
        return true;
    return tx.nVersion == TRANSACTION_NOTE_VERSION && tx.nNoteOp == NOTE_OP_SWAP_DONE;
}

bool BlockAssembler::TestPackageTransactions(const CTxMemPool::setEntries& package)
{
    // Withdrawal poison-row guard: from nWithdrawalGuardHeight a block
    // holding an unpayable withdrawal is invalid (ConnectBlock
    // bad-withdrawal-unpayable), but ATMP applies the rule only from that height,
    // so one admitted earlier can still be pooled here. Included, the template
    // still passes TestBlockValidity (ConnectBlock returns under fJustCheck
    // before its sidechain-object checks), so we would BMM-mine a block that
    // ConnectBlock then rejects - again on every template while the tx stays
    // pooled: block production stalls and each try spends an L1 BMM bid. The
    // mempool sweep (EvictUnpayableWithdrawals) evicts it on the tip change;
    // this skip is the template-side half and holds whatever path the pool
    // took. Testing the whole package also drops every descendant, because a
    // descendant's package always carries its unconfirmed withdrawal ancestor.
    const bool fWithdrawalGuard = WithdrawalGuardActive(nHeight, chainparams.GetConsensus().nWithdrawalGuardHeight);
    // Credit binding: every credit transaction in the pool is signed over the bound digest, which a block
    // below the binding height rejects. ATMP admits none before that height, but a reorg back across it can leave
    // one pooled; included, it would fail TestBlockValidity and CreateNewBlock would drop it from the pool. Skipped,
    // it waits for the binding height.
    const bool fCreditBinding = chainparams.GetConsensus().CreditBindingActive(nHeight);
    std::set<uint32_t> setPackageRateHouses;
    const bool fRateGuard = gArgs.GetBoolArg("-rateopguard", true);   // -rateopguard=0: regtest, the block-rule gate
    std::set<uint256> setPackageTokenSlots;
    for (const CTxMemPool::txiter it : package) {
        // One op per token slot per block (CheckBlockCreditSlots); a package taking a slot the template
        // (or the package itself) already holds waits for the next block.
        {
            std::vector<uint256> vSlotKeys;
            TokenSlotKeys(it->GetTx(), vSlotKeys);
            for (const uint256& key : vSlotKeys)
                if (setBlockTokenSlots.count(key) || !setPackageTokenSlots.insert(key).second)
                    return false;
        }
        // In the clock and fee-rate passes a package holding a rate op (as the tx or an ancestor) is left for
        // addRateTxs, which adds only the rate op and its ancestors: its descendants wait for the next block, since
        // after the post they could read the new rate where ATMP checked them against the tip's. A SWAP_DONE
        // likewise (IsLastPassOp).
        if (fDeferRateOps && IsLastPassOp(it->GetTx()))
            return false;
        // D-2026-11-11-3: one rate op per house per block (bad-house-rate-multiple-ops). The pool holds at
        // most one per house, but a reorg's re-adds can leave two; then SETKEY goes first, so a POST
        // waits while its house has a SETKEY pooled.
        uint32_t nRateHouse = 0;
        bool fRateSetKey = false;
        if (fRateGuard && HouseRateOpOf(it->GetTx(), nRateHouse, fRateSetKey)) {
            if (setBlockRateHouses.count(nRateHouse) || !setPackageRateHouses.insert(nRateHouse).second)
                return false;
            if (!fRateSetKey) {
                for (CTxMemPool::txiter mi = mempool.mapTx.begin(); mi != mempool.mapTx.end(); mi++) {
                    uint32_t nTheirs = 0;
                    bool fTheirsSetKey = false;
                    if (HouseRateOpOf(mi->GetTx(), nTheirs, fTheirsSetKey) && fTheirsSetKey && nTheirs == nRateHouse)
                        return false;
                }
            }
        }
        if (!IsFinalTx(it->GetTx(), nHeight, nLockTimeCutoff))
            return false;
        if (!fIncludeWitness && it->GetTx().HasWitness())
            return false;
        if (!fCreditBinding && IsCreditBindingVersion(it->GetTx().nVersion))
            return false;
        std::string strUnpayable;
        if (fWithdrawalGuard && TxHasUnpayableWithdrawal(it->GetTx(), strUnpayable)) {
            LogPrintf("%s: skipping unpayable withdrawal %s (%s)\n", __func__, it->GetTx().GetHash().ToString(), strUnpayable);
            return false;
        }
        // A withdrawal id already stored, or already created in this
        // template, makes the block fail ConnectBlock (bad-withdrawal-not-new)
        // after TestBlockValidity passed it - skip the package instead.
        std::vector<uint256> vWID;
        GetTxWithdrawalIDs(it->GetTx(), vWID);
        for (const uint256& wid : vWID) {
            SidechainWithdrawal held;
            if (setBlockWithdrawalIDs.count(wid) || psidechaintree->GetWithdrawal(wid, held)) {
                LogPrintf("%s: skipping withdrawal %s: id %s is not new\n", __func__, it->GetTx().GetHash().ToString(), wid.ToString());
                return false;
            }
        }
    }
    return true;
}

bool BlockAssembler::TestPackageIssued(const std::vector<CTxMemPool::txiter>& sortedEntries)
{
    // ATMP checks an issued op against the
    // confirmed units state only, so two pooled ops can each be valid and still not both fit one block: two MINTs past
    // the supply cap, a FREEZE and a spend of its target, two liquidity changes on one pool. The
    // ATMP guards keep each known pair apart; this is the template-side half for the whole family. Each package's
    // issued-version txs run in block order on a copy of the template's units state, which moves on only if every one
    // passes, so a package that can't follow what the template already holds is skipped (its descendants with it),
    // instead of failing the template and costing one eviction a try until the block is built from no pool txs.
    if (!pTemplateUnits || !pTemplateCoins)
        return true;
    bool fIssued = false;
    for (const CTxMemPool::txiter it : sortedEntries) {
        if (it->GetTx().nVersion == TRANSACTION_TOKEN_VERSION) {
            fIssued = true;
            break;
        }
    }
    if (!fIssued)
        return true;
    // No cap on failures: one would let a class of pair the ATMP guards miss shut every later token op
    // out of the block. Each failure costs one ConnectIssuedTx under the signature cache - what the stale sweep already
    // spends on every pooled token op at each tip - and the pool bounds how many there are.
    // Applied in place under a journal and undone if any tx fails (a copy of the view per package would be
    // quadratic in the keys earlier packages wrote, ~1 s for 2,000 pooled BURNs).
    pTemplateUnits->BeginJournal();
    FbSigCacheScope sigCache;   // the issuer signatures ATMP verified come from the signature cache
    for (const CTxMemPool::txiter it : sortedEntries) {
        const CTransaction& tx = it->GetTx();
        if (tx.nVersion != TRANSACTION_TOKEN_VERSION)
            continue;
        CValidationState state;
        if (!ConnectIssuedTx(tx, *pTemplateCoins, *pTemplateUnits, nHeight, state)) {
            pTemplateUnits->RollBackJournal();
            if (++nIssuedFailed <= 10)   // the first few per template; the count says the rest
                LogPrintf("%s: skipping %s: its issued op doesn't follow the template's (%s)\n", __func__,
                          tx.GetHash().ToString(), FormatStateMessage(state));
            return false;
        }
    }
    pTemplateUnits->CommitJournal();
    return true;
}

void BlockAssembler::AddToBlock(CTxMemPool::txiter iter)
{
    pblock->vtx.emplace_back(iter->GetSharedTx());
    {
        std::vector<uint256> vWID;
        GetTxWithdrawalIDs(iter->GetTx(), vWID);
        setBlockWithdrawalIDs.insert(vWID.begin(), vWID.end());
    }
    {
        uint32_t nRateHouse = 0;
        bool fRateSetKey = false;
        if (HouseRateOpOf(iter->GetTx(), nRateHouse, fRateSetKey))
            setBlockRateHouses.insert(nRateHouse);
    }
    {
        std::vector<uint256> vSlotKeys;
        TokenSlotKeys(iter->GetTx(), vSlotKeys);   // one op per token slot per block
        setBlockTokenSlots.insert(vSlotKeys.begin(), vSlotKeys.end());
    }
    pblocktemplate->vTxFees.push_back(iter->GetFee());
    pblocktemplate->vTxSigOpsCost.push_back(iter->GetSigOpCost());
    nBlockWeight += iter->GetTxWeight();

    // If we are adding a refund, also account for the payout coinbase output
    if (iter->IsWithdrawalRefund()) {
        nBlockWeight += nRefundOutputSize;
    }

    ++nBlockTx;
    nBlockSigOpsCost += iter->GetSigOpCost();
    nFees += iter->GetFee();
    inBlock.insert(iter);

    bool fPrintPriority = gArgs.GetBoolArg("-printpriority", DEFAULT_PRINTPRIORITY);
    if (fPrintPriority) {
        LogPrintf("fee %s txid %s\n",
                  CFeeRate(iter->GetModifiedFee(), iter->GetTxSize()).ToString(),
                  iter->GetTx().GetHash().ToString());
    }
}

int BlockAssembler::UpdatePackagesForAdded(const CTxMemPool::setEntries& alreadyAdded,
        indexed_modified_transaction_set &mapModifiedTx)
{
    int nDescendantsUpdated = 0;
    for (const CTxMemPool::txiter it : alreadyAdded) {
        CTxMemPool::setEntries descendants;
        mempool.CalculateDescendants(it, descendants);
        // Insert all descendants (not yet in block) into the modified set
        for (CTxMemPool::txiter desc : descendants) {
            if (alreadyAdded.count(desc))
                continue;
            ++nDescendantsUpdated;
            modtxiter mit = mapModifiedTx.find(desc);
            if (mit == mapModifiedTx.end()) {
                CTxMemPoolModifiedEntry modEntry(desc);
                modEntry.nSizeWithAncestors -= it->GetTxSize();
                modEntry.nModFeesWithAncestors -= it->GetModifiedFee();
                modEntry.nSigOpCostWithAncestors -= it->GetSigOpCost();
                mapModifiedTx.insert(modEntry);
            } else {
                mapModifiedTx.modify(mit, update_for_parent_inclusion(it));
            }
        }
    }
    return nDescendantsUpdated;
}

// Skip entries in mapTx that are already in a block or are present
// in mapModifiedTx (which implies that the mapTx ancestor state is
// stale due to ancestor inclusion in the block)
// Also skip transactions that we've already failed to add. This can happen if
// we consider a transaction in mapModifiedTx and it fails: we can then
// potentially consider it again while walking mapTx.  It's currently
// guaranteed to fail again, but as a belt-and-suspenders check we put it in
// failedTx and avoid re-evaluation, since the re-evaluation would be using
// cached size/sigops/fee values that are not actually correct.
bool BlockAssembler::SkipMapTxEntry(CTxMemPool::txiter it, indexed_modified_transaction_set &mapModifiedTx, CTxMemPool::setEntries &failedTx)
{
    assert (it != mempool.mapTx.end());
    return mapModifiedTx.count(it) || inBlock.count(it) || failedTx.count(it);
}

void BlockAssembler::SortForBlock(const CTxMemPool::setEntries& package, CTxMemPool::txiter entry, std::vector<CTxMemPool::txiter>& sortedEntries)
{
    // Sort package by ancestor count
    // If a transaction A depends on transaction B, then A's ancestor count
    // must be greater than B's.  So this is sufficient to validly order the
    // transactions for block inclusion.
    sortedEntries.clear();
    sortedEntries.insert(sortedEntries.begin(), package.begin(), package.end());
    std::sort(sortedEntries.begin(), sortedEntries.end(), CompareTxIterByAncestorCount());
}

bool IsClockTx(const CTransaction& tx)
{
    // The clock lane's ops are the op table's (consensus_ops.cpp): the note and deposit ops that run on a deadline or a
    // turn, the token holders' turn (CLAIM, COLLECT), every swap op, and ATTEST.
    return GetOpRule(tx).fClock;
}

void BlockAssembler::addClockTxs(int &nPackagesSelected)
{
    // Oldest first, so a long-waiting demand goes in before a newer one.
    std::vector<CTxMemPool::txiter> vClock;
    for (CTxMemPool::txiter it = mempool.mapTx.begin(); it != mempool.mapTx.end(); ++it) {
        if (IsClockTx(it->GetTx()))
            vClock.push_back(it);
    }
    if (vClock.empty())
        return;
    std::sort(vClock.begin(), vClock.end(), [](CTxMemPool::txiter a, CTxMemPool::txiter b) {
        if (a->GetTime() != b->GetTime()) return a->GetTime() < b->GetTime();
        return a->GetTx().GetHash() < b->GetTx().GetHash();
    });

    // Half the block at most: the fee-rate pass keeps room for everything else.
    // (nPackageWeightLimit >= nBlockWeight here: deposits leave at least half the room; against nBlockMaxWeight this
    // underflowed once deposits passed get_block_template's 300,000 cap)
    const uint64_t nClockMaxWeight = nBlockWeight + (nPackageWeightLimit - nBlockWeight) / 2;
    uint64_t nNoLimit = std::numeric_limits<uint64_t>::max();
    std::string dummy;
    for (CTxMemPool::txiter iter : vClock) {
        if (inBlock.count(iter))
            continue;
        CTxMemPool::setEntries package;
        mempool.CalculateMemPoolAncestors(*iter, package, nNoLimit, nNoLimit, nNoLimit, nNoLimit, dummy, false);
        onlyUnconfirmed(package);
        package.insert(iter);

        // A refund is only ever added after the fee-rate pass has checked it on its
        // own, so a package that carries one waits for that pass.
        uint64_t nSize = 0;
        int64_t nSigOps = 0;
        CAmount nPackageFees = 0;
        bool fRefund = false;
        for (CTxMemPool::txiter it : package) {
            nSize += it->GetTxSize();
            nSigOps += it->GetSigOpCost();
            nPackageFees += it->GetModifiedFee();
            fRefund |= it->IsWithdrawalRefund();
        }
        if (fRefund)
            continue;
        if (nPackageFees < blockMinFeeRate.GetFee(nSize))
            continue;
        if (nBlockWeight + WITNESS_SCALE_FACTOR * nSize >= nClockMaxWeight || !TestPackage(nSize, nSigOps))
            continue;
        if (!TestPackageTransactions(package))
            continue;

        std::vector<CTxMemPool::txiter> sortedEntries;
        SortForBlock(package, iter, sortedEntries);
        if (!TestPackageIssued(sortedEntries))   // its issued ops must follow the template's
            continue;
        for (CTxMemPool::txiter it : sortedEntries)
            AddToBlock(it);
        ++nPackagesSelected;
    }
}

void BlockAssembler::ReserveRateWeight()
{
    // Without room of its own a house's post never lands once the other passes fill the
    // block, whatever fee it pays, and the house goes stale - a lever the house can't outbid. Reserve the pooled rate
    // ops' own weight, at most RATE_PASS_MAX_RESERVED_WEIGHT, out of the packages' share.
    // The pooled SWAP_DONEs share this room (IsLastPassOp).
    uint64_t nWeight = 0;
    for (CTxMemPool::txiter it = mempool.mapTx.begin(); it != mempool.mapTx.end(); ++it) {
        if (IsLastPassOp(it->GetTx()))
            nWeight += WITNESS_SCALE_FACTOR * it->GetTxSize();
        if (nWeight >= RATE_PASS_MAX_RESERVED_WEIGHT)
            break;
    }
    nRateReservedWeight = std::min<uint64_t>(nWeight, RATE_PASS_MAX_RESERVED_WEIGHT);
    nRateReservedWeight = std::min<uint64_t>(nRateReservedWeight, nPackageWeightLimit > nBlockWeight ? (nPackageWeightLimit - nBlockWeight) / 4 : 0);
    nPackageWeightLimit -= nRateReservedWeight;
}

void BlockAssembler::addRateTxs(int &nPackagesSelected)
{
    // A rate POST counts in its house's 30-day highest ask at its own
    // height, so placed before a same-house ASK30 reader (a bill repaid at exactly the old ask, a MINT or DISCOUNT near
    // the cap) it would make that reader fail, though ATMP checked it against the tip, and enough such readers would
    // empty every block while the post itself was never mined. Rate ops (POST and SETKEY, one per house) go last, after
    // every reader, with their unconfirmed ancestors, highest fee rate first. (D-2026-11-20-2 makes the order
    // irrelevant at switch-on.)
    // SWAP_DONEs too (IsLastPassOp), after every REDEEM whose spread reads the pending total they lower. The
    // rate ops and the DONEs don't read each other's writes (a DONE reads its swap record and the clock), so their
    // order within this pass is the fee rate's.
    std::vector<CTxMemPool::txiter> vRate;
    for (CTxMemPool::txiter it = mempool.mapTx.begin(); it != mempool.mapTx.end(); ++it) {
        if (!inBlock.count(it) && IsLastPassOp(it->GetTx()))
            vRate.push_back(it);
    }
    if (vRate.empty())
        return;
    std::sort(vRate.begin(), vRate.end(), [](CTxMemPool::txiter a, CTxMemPool::txiter b) {
        // a's ancestor fee rate > b's, cross-multiplied (sizes are small; 128 bits)
        const unsigned __int128 lhs = (unsigned __int128)std::max<CAmount>(a->GetModFeesWithAncestors(), 0) * (uint64_t)b->GetSizeWithAncestors();
        const unsigned __int128 rhs = (unsigned __int128)std::max<CAmount>(b->GetModFeesWithAncestors(), 0) * (uint64_t)a->GetSizeWithAncestors();
        if (lhs != rhs) return lhs > rhs;
        return a->GetTx().GetHash() < b->GetTx().GetHash();
    });

    uint64_t nNoLimit = std::numeric_limits<uint64_t>::max();
    std::string dummy;
    for (CTxMemPool::txiter iter : vRate) {
        if (inBlock.count(iter))
            continue;
        CTxMemPool::setEntries package;
        mempool.CalculateMemPoolAncestors(*iter, package, nNoLimit, nNoLimit, nNoLimit, nNoLimit, dummy, false);
        onlyUnconfirmed(package);
        package.insert(iter);

        uint64_t nSize = 0;
        int64_t nSigOps = 0;
        CAmount nPackageFees = 0;
        bool fRefund = false;
        bool fCreditAncestor = false;
        for (CTxMemPool::txiter it : package) {
            nSize += it->GetTxSize();
            nSigOps += it->GetSigOpCost();
            nPackageFees += it->GetModifiedFee();
            fRefund |= it->IsWithdrawalRefund();
            fCreditAncestor |= (it != iter && IsCreditBindingVersion(it->GetTx().nVersion));
        }
        if (fRefund)
            continue;
        // An unconfirmed credit op under a rate op would land after posts this pass has already
        // placed, where it could read another house's new ask; such a rate op waits for the next block.
        if (fCreditAncestor)
            continue;
        if (nPackageFees < blockMinFeeRate.GetFee(nSize))
            continue;
        if (!TestPackage(nSize, nSigOps))
            continue;
        if (!TestPackageTransactions(package))
            continue;

        std::vector<CTxMemPool::txiter> sortedEntries;
        SortForBlock(package, iter, sortedEntries);
        if (!TestPackageIssued(sortedEntries))
            continue;
        for (CTxMemPool::txiter it : sortedEntries)
            AddToBlock(it);
        ++nPackagesSelected;
    }
}

// This transaction selection algorithm orders the mempool based
// on feerate of a transaction including all unconfirmed ancestors.
// Since we don't remove transactions from the mempool as we select them
// for block inclusion, we need an alternate method of updating the feerate
// of a transaction with its not-yet-selected ancestors as we go.
// This is accomplished by walking the in-mempool descendants of selected
// transactions and storing a temporary modified state in mapModifiedTxs.
// Each time through the loop, we compare the best transaction in
// mapModifiedTxs with the next transaction in the mempool to decide what
// transaction package to work on next.
void BlockAssembler::addPackageTxs(int &nPackagesSelected, int &nDescendantsUpdated, std::vector<CTxMemPool::txiter>& vRefund, bool fIncludeRefunds)
{
    // mapModifiedTx will store sorted packages after they are modified
    // because some of their txs are already in the block
    indexed_modified_transaction_set mapModifiedTx;
    // Keep track of entries that failed inclusion, to avoid duplicate work
    CTxMemPool::setEntries failedTx;

    // Start by adding all descendants of previously added txs to mapModifiedTx
    // and modifying them for their already included ancestors
    UpdatePackagesForAdded(inBlock, mapModifiedTx);

    CTxMemPool::indexed_transaction_set::index<ancestor_score>::type::iterator mi = mempool.mapTx.get<ancestor_score>().begin();
    CTxMemPool::txiter iter;

    // Limit the number of attempts to add transactions to the block when it is
    // close to full; this is just a simple heuristic to finish quickly if the
    // mempool has a lot of entries.
    const int64_t MAX_CONSECUTIVE_FAILURES = 1000;
    int64_t nConsecutiveFailed = 0;

    std::set<uint256> setRefund;
    while (mi != mempool.mapTx.get<ancestor_score>().end() || !mapModifiedTx.empty())
    {
        // Skip refunds if we don't want to include them. (mi may be at the end
        // while mapModifiedTx still has entries: never read it then.)
        const bool fMapTxLeft = mi != mempool.mapTx.get<ancestor_score>().end();
        if (fMapTxLeft && !fIncludeRefunds && mi->IsWithdrawalRefund()) {
            ++mi;
            continue;
        }

        // Very refund in the mempool again before adding it to a block
        if (fMapTxLeft && mi->IsWithdrawalRefund()) {
            CTransactionRef tx = mi->GetSharedTx();
            if (tx == nullptr) {
                ++mi;
                continue;
            }

            // Find the refund script
            uint256 id;
            id.SetNull();
            std::vector<unsigned char> vchSig;
            for (const CTxOut& o : tx->vout) {
                if (!o.scriptPubKey.IsWithdrawalRefundRequest(id, vchSig))
                    continue;
                break;
            }
            if (id.IsNull()) {
                ++mi;
                continue;
            }

            // Double check that we haven't already added another refund request
            // txn for this same withdrawal ID (that would be invalid).
            if (setRefund.count(id)) {
                LogPrintf("%s: Invalid (duplicate withdrawal ID) refund in mempool!\n", __func__);
                ++mi;
                continue;
            }

            SidechainWithdrawal withdrawal;
            if (!VerifyWithdrawalRefundRequest(id, vchSig, withdrawal)) {
                ++mi;
                continue;
            }
        }

        // First try to find a new transaction in mapTx to evaluate.
        if (mi != mempool.mapTx.get<ancestor_score>().end() &&
                SkipMapTxEntry(mempool.mapTx.project<0>(mi), mapModifiedTx, failedTx)) {
            ++mi;
            continue;
        }

        // Now that mi is not stale, determine which transaction to evaluate:
        // the next entry from mapTx, or the best from mapModifiedTx?
        bool fUsingModified = false;

        modtxscoreiter modit = mapModifiedTx.get<ancestor_score>().begin();
        if (mi == mempool.mapTx.get<ancestor_score>().end()) {
            // We're out of entries in mapTx; use the entry from mapModifiedTx
            iter = modit->iter;
            fUsingModified = true;
        } else {
            // Try to compare the mapTx entry to the mapModifiedTx entry
            iter = mempool.mapTx.project<0>(mi);
            if (modit != mapModifiedTx.get<ancestor_score>().end() &&
                    CompareTxMemPoolEntryByAncestorFee()(*modit, CTxMemPoolModifiedEntry(iter))) {
                // The best entry in mapModifiedTx has higher score
                // than the one from mapTx.
                // Switch which transaction (package) to consider
                iter = modit->iter;
                fUsingModified = true;
            } else {
                // Either no entry in mapModifiedTx, or it's worse than mapTx.
                // Increment mi for the next loop iteration.
                ++mi;
            }
        }

        // We skip mapTx entries that are inBlock, and mapModifiedTx shouldn't
        // contain anything that is inBlock.
        assert(!inBlock.count(iter));

        uint64_t packageSize = iter->GetSizeWithAncestors();
        CAmount packageFees = iter->GetModFeesWithAncestors();
        int64_t packageSigOpsCost = iter->GetSigOpCostWithAncestors();
        if (fUsingModified) {
            packageSize = modit->nSizeWithAncestors;
            packageFees = modit->nModFeesWithAncestors;
            packageSigOpsCost = modit->nSigOpCostWithAncestors;
        }

        // Add the size of the refund payout that will be added to the coinbase
        if (iter->IsWithdrawalRefund()) {
            packageSize += nRefundOutputSize;
        }

        if (packageFees < blockMinFeeRate.GetFee(packageSize)) {
            // Everything else we might consider has a lower fee rate
            return;
        }

        if (!TestPackage(packageSize, packageSigOpsCost)) {
            if (fUsingModified) {
                // Since we always look at the best entry in mapModifiedTx,
                // we must erase failed entries so that we can consider the
                // next best entry on the next loop iteration
                mapModifiedTx.get<ancestor_score>().erase(modit);
                failedTx.insert(iter);
            }

            ++nConsecutiveFailed;

            if (nConsecutiveFailed > MAX_CONSECUTIVE_FAILURES && nBlockWeight >
                    nPackageWeightLimit - 4000) {
                // Give up if we're close to full and haven't succeeded in a while
                break;
            }
            continue;
        }

        CTxMemPool::setEntries ancestors;
        uint64_t nNoLimit = std::numeric_limits<uint64_t>::max();
        std::string dummy;
        mempool.CalculateMemPoolAncestors(*iter, ancestors, nNoLimit, nNoLimit, nNoLimit, nNoLimit, dummy, false);

        onlyUnconfirmed(ancestors);
        ancestors.insert(iter);

        // A refund goes into a block only when the loop above has met
        // and checked it on its own, and never into a block that creates a
        // bundle. A child's package must not pull one in as an ancestor: in a
        // bundle block the coinbase has no refund payout for it, so the
        // template would fail its own check and no block could be built.
        bool fRefundUnchecked = false;
        for (CTxMemPool::txiter it : ancestors) {
            if (it->IsWithdrawalRefund() && (it != iter || fUsingModified || !fIncludeRefunds)) {
                fRefundUnchecked = true;
                break;
            }
        }
        if (fRefundUnchecked) {
            if (fUsingModified) {
                mapModifiedTx.get<ancestor_score>().erase(modit);
                failedTx.insert(iter);
            }
            continue;
        }

        // Test if all tx's are Final
        if (!TestPackageTransactions(ancestors)) {
            if (fUsingModified) {
                mapModifiedTx.get<ancestor_score>().erase(modit);
                failedTx.insert(iter);
            }
            continue;
        }

        // Package can be added. Sort the entries in a valid order.
        std::vector<CTxMemPool::txiter> sortedEntries;
        SortForBlock(ancestors, iter, sortedEntries);

        // Its issued ops must follow the template's
        if (!TestPackageIssued(sortedEntries)) {
            if (fUsingModified) {
                mapModifiedTx.get<ancestor_score>().erase(modit);
                failedTx.insert(iter);
            }
            ++nConsecutiveFailed;   // counted like a package that doesn't fit
            continue;
        }

        // This transaction will make it in; reset the failed counter.
        nConsecutiveFailed = 0;

        for (size_t i=0; i<sortedEntries.size(); ++i) {
            // Keep track of withdrawal refunds that are added
            if (sortedEntries[i]->IsWithdrawalRefund()) {
                vRefund.push_back(sortedEntries[i]);
            }

            AddToBlock(sortedEntries[i]);

            // Erase from the modified set, if present
            mapModifiedTx.erase(sortedEntries[i]);
        }

        ++nPackagesSelected;

        // Update transactions that depend on each of these
        nDescendantsUpdated += UpdatePackagesForAdded(ancestors, mapModifiedTx);
    }
}

// The worst case of the coinbase scriptSig IncrementExtraNonce builds: the height
// and the extra nonce are unsigned ints, each at most a 5-byte CScriptNum behind a
// 1-byte push; the tag is one direct push (a length byte, then the bytes).
static_assert(MAX_COINBASE_TAG_BYTES < OP_PUSHDATA1, "the coinbase tag must fit one direct push");
static_assert((1 + 5) + (1 + 5) + (1 + MAX_COINBASE_TAG_BYTES) <= 100,
              "a tagged coinbase scriptSig must stay within the 100 bytes consensus allows");

bool ParseCoinbaseTag(const std::string& strIn, std::string& strTag, CScript& scriptTag, std::string& strError)
{
    const std::string strWhitespace = " \t\r\n";
    const size_t nBegin = strIn.find_first_not_of(strWhitespace);
    if (nBegin == std::string::npos) {
        strError = strprintf("-coinbasetag is empty. Set a name of 1 to %u printable ASCII characters, "
                             "or remove the setting to produce blocks without a tag.", MAX_COINBASE_TAG_BYTES);
        return false;
    }
    const size_t nEnd = strIn.find_last_not_of(strWhitespace);
    const std::string str = strIn.substr(nBegin, nEnd - nBegin + 1);

    if (str.size() > MAX_COINBASE_TAG_BYTES) {
        strError = strprintf("-coinbasetag is %u bytes long; the limit is %u bytes.", str.size(), MAX_COINBASE_TAG_BYTES);
        return false;
    }
    for (size_t i = 0; i < str.size(); i++) {
        const unsigned char c = str[i];
        if (c < 0x20 || c > 0x7e) {
            strError = strprintf("-coinbasetag has a byte outside printable ASCII (0x%02x at position %u). "
                                 "Use letters, digits, punctuation and spaces only.", c, i + 1);
            return false;
        }
    }

    strTag = str;
    scriptTag = CScript() << std::vector<unsigned char>(str.begin(), str.end());
    return true;
}

void IncrementExtraNonce(CBlock* pblock, const CBlockIndex* pindexPrev, unsigned int& nExtraNonce)
{
    // Update nExtraNonce
    static uint256 hashPrevBlock;
    if (hashPrevBlock != pblock->hashPrevBlock)
    {
        nExtraNonce = 0;
        hashPrevBlock = pblock->hashPrevBlock;
    }
    ++nExtraNonce;
    unsigned int nHeight = pindexPrev->nHeight+1; // Height first in coinbase required for block.version=2
    CMutableTransaction txCoinbase(*pblock->vtx[0]);
    txCoinbase.vin[0].scriptSig = (CScript() << nHeight << CScriptNum(nExtraNonce)) + COINBASE_FLAGS;
    assert(txCoinbase.vin[0].scriptSig.size() <= 100);

    pblock->vtx[0] = MakeTransactionRef(std::move(txCoinbase));
    pblock->hashMerkleRoot = BlockMerkleRoot(*pblock);
}

// The BMM templates' coinbase key, with upstream's semantics. One key is reserved for the
// templates (so getnewaddress can't hand it out meanwhile) and reused by every template until a block of ours paying it
// has been connected; then it is kept and a fresh one reserved. A key handed back to the keypool when each template
// returns would let getnewaddress hand out the key a pending block's coinbase pays: a "fresh" address collecting
// coinbase income. Keeping a key per template instead would spend one key per BMM attempt and stop BMM on a locked
// encrypted wallet once its keypool ran out. "Connected" is read from the template coinbases, since a submitted BMM
// block's header (time, mainchain hash) differs from its template's while its coinbase doesn't: the wallet holds the
// coinbase (added when its block connects, kept if the block is later orphaned), or its first output is in the UTXO
// set. Lock order: cs_main, g_csMiningKey, cs_wallet.
namespace {
// A CCriticalSection, so DEBUG_LOCKORDER sees it.
CCriticalSection g_csMiningKey;
std::shared_ptr<CReserveScript> g_pMiningScript;
CWallet* g_pMiningWallet = nullptr;
// The coinbases of the latest templates that pay g_pMiningScript, newest last. Bounded,
// so a run of lost BMM bids (which an outbidder can prolong) can't make each template's check under cs_main longer;
// a template older than this is long replaced, its bid out of date.
static const size_t MINING_COINBASES_MAX = 64;
std::deque<uint256> g_dqMiningCoinbases;
// Set by ReleaseMiningKey at shutdown; no key is reserved after it (the Qt SidechainPage's BMM
// timer can still call RefreshBMM during Shutdown(), and a key reserved then would outlive its wallet).
bool g_fMiningKeyReleased = false;

bool MiningKeyPaid()   // cs_main and g_csMiningKey held
{
#ifdef ENABLE_WALLET
    if (!g_pMiningWallet || g_dqMiningCoinbases.empty())
        return false;
    LOCK(g_pMiningWallet->cs_wallet);
    for (const uint256& txid : g_dqMiningCoinbases) {
        if (g_pMiningWallet->mapWallet.count(txid) || (pcoinsTip && pcoinsTip->HaveCoin(COutPoint(txid, 0))))
            return true;
    }
#endif
    return false;
}

std::shared_ptr<CReserveScript> TakeMiningScript(CWallet* pwallet)
{
    LOCK2(cs_main, g_csMiningKey);
    if (g_fMiningKeyReleased)
        return nullptr;   // shutting down
    if (g_pMiningScript && (g_pMiningWallet != pwallet || MiningKeyPaid())) {
        if (g_pMiningWallet == pwallet)
            g_pMiningScript->KeepScript();   // paid: keep it (another wallet's unpaid key just goes back to its pool)
        g_pMiningScript.reset();
        g_dqMiningCoinbases.clear();
    }
    if (!g_pMiningScript) {
        pwallet->GetScriptForMining(g_pMiningScript);
        g_pMiningWallet = g_pMiningScript ? pwallet : nullptr;
    }
    return g_pMiningScript;
}

void NoteMiningCoinbase(const uint256& txid)
{
    LOCK(g_csMiningKey);
    if (!g_pMiningScript)
        return;
    g_dqMiningCoinbases.push_back(txid);
    if (g_dqMiningCoinbases.size() > MINING_COINBASES_MAX)
        g_dqMiningCoinbases.pop_front();
}
} // namespace

void ReleaseMiningKey()
{
    LOCK2(cs_main, g_csMiningKey);
    if (g_pMiningScript && MiningKeyPaid())
        g_pMiningScript->KeepScript();
    g_pMiningScript.reset();   // an unpaid key goes back to the keypool, while its wallet still exists
    g_dqMiningCoinbases.clear();
    g_pMiningWallet = nullptr;
    g_fMiningKeyReleased = true;
}

bool BlockAssembler::GenerateBMMBlock(CBlock& block, std::string& strError, CAmount* nFeesOut, const std::vector<CMutableTransaction>& vtx, const uint256& hashPrevBlock, const CScript& scriptPubKey, const uint256& hashMainTip)
{
    // Replacing a BMM block's transactions is not supported: no caller passes
    // txs, so refuse them (that path would write through this temporary
    // assembler's unset member pblock and leave a stale witness commitment).
    if (vtx.size()) {
        strError = "Replacing a BMM block's transactions is not supported!\n";
        return false;
    }

    // Either generate a new scriptPubKey or use the one that has optionally
    // been passed in
    std::unique_ptr<CBlockTemplate> pblocktemplate;
    const bool fWalletScript = scriptPubKey.empty();
    if (scriptPubKey.empty()) {
        const std::vector<CWalletRef> wallets = GetWallets();
        if (wallets.empty()) {
            strError = "No wallet active!\n";
            return false;
        }

        // Create script (the templates' reserved key, kept once a block paying it has connected)
        std::shared_ptr<CReserveScript> coinbaseScript = TakeMiningScript(wallets[0]);

        if (!coinbaseScript || coinbaseScript->reserveScript.empty()) {
            strError = "Failed to get script for mining!\n";
            return false;
        }
        pblocktemplate = BlockAssembler(Params()).CreateNewBlock(coinbaseScript->reserveScript, true, false, hashPrevBlock, nFeesOut, hashMainTip);
    } else {
        pblocktemplate = BlockAssembler(Params()).CreateNewBlock(scriptPubKey, true, false, hashPrevBlock, nFeesOut, hashMainTip);
    }

    if (!pblocktemplate.get()) {
        strError = "Failed to get block template!\n";
        return false;
    }

    unsigned int nExtraNonce = 0;
    CBlock *pblock = &pblocktemplate->block;
    {
        // mapBlockIndex is read under cs_main
        LOCK(cs_main);
        BlockMap::iterator mi = mapBlockIndex.find(pblock->hashPrevBlock);
        if (mi == mapBlockIndex.end()) {
            strError = "Invalid hashPrevBlock!\n";
            return false;
        }
        IncrementExtraNonce(pblock, mi->second, nExtraNonce);
    }

    block = *pblock;
    if (fWalletScript)
        NoteMiningCoinbase(block.vtx[0]->GetHash());   // the final coinbase (the extra nonce is in it)

    return true;
}

// ---- the inclusion log (GOLD_USD_SCOPE.md 7j) ------------------------------------------------------------------

namespace {
std::mutex g_inclusionMutex;
std::deque<UniValue> g_inclusionRecent;
uint256 g_inclusionLastTemplate;
static const size_t INCLUSION_LOG_KEEP = 1000;

void InclusionLogWrite(UniValue entry)
{
    entry.pushKV("time", GetTime());
    const std::string strLine = entry.write() + "\n";
    std::lock_guard<std::mutex> lock(g_inclusionMutex);
    g_inclusionRecent.push_back(entry);
    while (g_inclusionRecent.size() > INCLUSION_LOG_KEEP)
        g_inclusionRecent.pop_front();
    FILE* file = fsbridge::fopen(GetDataDir() / "inclusion.log", "a");
    if (file) {
        fwrite(strLine.data(), 1, strLine.size(), file);
        fclose(file);
    }
}
} // namespace

void InclusionLogTemplate(int nHeight, const std::vector<uint256>& vIncluded,
                          const std::vector<std::pair<uint256, std::string>>& vLeftOut)
{
    // Logged when the template's height or transaction sets change, not on every BMM refresh.
    CHashWriter hw(SER_GETHASH, 0);
    hw << nHeight;
    for (const uint256& h : vIncluded)
        hw << h;
    for (const std::pair<uint256, std::string>& p : vLeftOut)
        hw << p.first;
    const uint256 hSet = hw.GetHash();
    {
        std::lock_guard<std::mutex> lock(g_inclusionMutex);
        if (hSet == g_inclusionLastTemplate)
            return;
        g_inclusionLastTemplate = hSet;
    }
    UniValue e(UniValue::VOBJ);
    e.pushKV("kind", "template");
    e.pushKV("height", nHeight);
    UniValue in(UniValue::VARR);
    for (const uint256& h : vIncluded)
        in.push_back(h.GetHex());
    e.pushKV("included", in);
    UniValue out(UniValue::VARR);
    for (const std::pair<uint256, std::string>& p : vLeftOut) {
        UniValue o(UniValue::VOBJ);
        o.pushKV("txid", p.first.GetHex());
        o.pushKV("reason", p.second);
        out.push_back(o);
    }
    e.pushKV("left_out", out);
    InclusionLogWrite(e);
}

void InclusionLogDrop(const uint256& txid, const std::string& strReason)
{
    UniValue e(UniValue::VOBJ);
    e.pushKV("kind", "template-drop");
    e.pushKV("txid", txid.GetHex());
    e.pushKV("reason", strReason);
    InclusionLogWrite(e);
}

UniValue InclusionLogRecent(size_t nMax)
{
    std::lock_guard<std::mutex> lock(g_inclusionMutex);
    UniValue arr(UniValue::VARR);
    const size_t nFrom = g_inclusionRecent.size() > nMax ? g_inclusionRecent.size() - nMax : 0;
    for (size_t i = nFrom; i < g_inclusionRecent.size(); i++)
        arr.push_back(g_inclusionRecent[i]);
    return arr;
}
