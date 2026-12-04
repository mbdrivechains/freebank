// Copyright (c) 2016 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <sidechainclient.h>

#include <algorithm>

#include <bmmcache.h>
#include <chainparams.h>
#include <consensus/validation.h>
#include <l1client.h>
#include <util.h>
#include <miner.h>
#include <sidechain.h>
#include <validation.h>   // cs_main, mapBlockIndex: the bid blocks' parents' anchors

#include <set>
#include <string>

SidechainClient::SidechainClient()
{

}

//
// Mainchain queries delegate to the L1Client backend selected by
// -mainchaintransport (jsonrpc | enforcer). BMM orchestration (RefreshBMM /
// CreateBMMBlock / SubmitBMMBlock) stays here - it is sidechain-node logic,
// not mainchain I/O.
//

bool SidechainClient::BroadcastWithdrawalBundle(const std::string& hex)
{
    return GetL1Client().BroadcastWithdrawalBundle(hex);
}

std::vector<SidechainDeposit> SidechainClient::UpdateDeposits(const uint256& hashLastDeposit, uint32_t nLastBurnIndex)
{
    return GetL1Client().UpdateDeposits(hashLastDeposit, nLastBurnIndex);
}

bool SidechainClient::VerifyDeposit(const uint256& hashMainBlock, const uint256& txid, const int nTx)
{
    return GetL1Client().VerifyDeposit(hashMainBlock, txid, nTx);
}

bool SidechainClient::VerifyBMM(const uint256& hashMainBlock, const uint256& hashBMM, uint256& txid, uint32_t& nTime)
{
    return GetL1Client().VerifyBMM(hashMainBlock, hashBMM, txid, nTime);
}

uint256 SidechainClient::SendBMMRequest(const uint256& hashBMM, const uint256& hashBlockMain, int nHeight, CAmount amount, bool* pfNotSent, bool* pfConflict)
{
    bool fNotSent = false;
    uint256 txid = GetL1Client().SendBMMRequest(hashBMM, hashBlockMain, nHeight, amount, fNotSent);
    if (pfNotSent)
        *pfNotSent = txid.IsNull() && fNotSent;
    if (pfConflict)
        *pfConflict = txid.IsNull() && !fNotSent && GetL1Client().LastBMMRequestConflicted();
    return txid;
}

bool SidechainClient::GetCTIP(std::pair<uint256, uint32_t>& ctip)
{
    return GetL1Client().GetCTIP(ctip);
}

// The RefreshBMM error text for a bid that got no txid back
static const char* BidFailureText(bool fNotSent, bool fConflict)
{
    if (fNotSent)
        return "BMM request refused, no bid sent; the next call bids again";
    if (fConflict)
        return "BMM request refused by the L1 node as a conflict with another bid from this wallet; the next call resends it";
    return "BMM request failed, the bid may have gone out; no new bid on this mainchain tip";
}

bool SidechainClient::RefreshBMM(const CAmount& amount, std::string& strError, uint256& hashCreatedMerkleRoot, uint256& hashConnected, uint256& hashConnectedMerkleRoot, uint256& txid, int& nTxn, CAmount& nFees, bool fCreateNew, const uint256& hashPrevBlock)
{
    //
    // A cache of recent mainchain block hashes and the mainchain tip is created
    // and updated.
    //
    // BMM blocks will be created if we haven't created one yet for the current
    // mainchain tip or if the mainchain tip has been updated since the last
    // time we created a BMM block. These BMM blocks do not have the critical
    // hash proof included yet as that requires a commit in a mainchain
    // coinbase.
    //
    // If a new BMM block is created then a BMM request will be sent via RPC to
    // the local mainchain node. This creates a transaction which pays miners to
    // include the critical hash required for our BMM block to be connected to
    // the sidechain.
    //
    // Then, the recent mainchain blocks including the tip will be scanned for
    // critical hash commitments for BMM blocks that we have created previously.
    //
    // If a critical hash commit is found in a mainchain block for one of the
    // BMM blocks we have created, a critical hash commit proof will be added
    // to our BMM block and then it will be submitted to the sidechain.
    //

    // The mainchain blocks the won-bid scan below reads, oldest first (back() is the L1 tip). It was the last three:
    // L1 blocks that came in a burst, or while the node was down (bid blocks restored from bmmbids.dat), left a won
    // bid unscanned, and the new-tip branch then dropped the block: the bid paid, the block never published (chain
    // work, testing 12-04). Now every L1 block after the earliest anchor among our bid blocks' parents: a bid for a
    // block on parent P can only win in an L1 block after P's anchor (anchors rise strictly along a chain), so this
    // is the whole range a win can be in, with no fixed reach. At least the last BMM_WON_SCAN_MIN (the parent
    // unknown, or anchored off our list). Blocks already answered for are skipped (MainBlockChecked), so each L1
    // block is asked about once.
    static const size_t BMM_WON_SCAN_MIN = 24;
    std::vector<uint256> vHashMainBlock = bmmCache.GetLastMainBlockHashes(BMM_WON_SCAN_MIN);
    vHashMainBlock.erase(std::remove_if(vHashMainBlock.begin(), vHashMainBlock.end(),
                                        [](const uint256& u) { return u.IsNull(); }), vHashMainBlock.end());
    {
        std::set<uint256> setParent;
        for (const CBlock& b : bmmCache.GetBMMBlockCache())
            setParent.insert(b.hashPrevBlock);
        std::vector<uint256> vAnchor;
        if (!setParent.empty()) {
            LOCK(cs_main);
            for (const uint256& hash : setParent) {
                const auto it = mapBlockIndex.find(hash);
                if (it != mapBlockIndex.end() && it->second && !it->second->hashMainBlock.IsNull())
                    vAnchor.push_back(it->second->hashMainBlock);
            }
        }
        for (const uint256& hashAnchor : vAnchor) {
            std::vector<std::pair<size_t, uint256>> vAfter;
            size_t nTipPos = 0;
            if (!bmmCache.GetMainBlocksAfter(hashAnchor, vAfter, nTipPos) || vAfter.size() <= vHashMainBlock.size())
                continue;
            vHashMainBlock.clear();
            for (const auto& p : vAfter)
                vHashMainBlock.push_back(p.second);
        }
    }

    if (vHashMainBlock.empty()) {
        strError = "Failed to request new mainchain block hashes!";
        return false;
    }

    // Get our cached BMM blocks
    std::vector<CBlock> vBMMCache = bmmCache.GetBMMBlockCache();

    // No new bid while the L1 view is behind its own node: the
    // bid would name an L1 block that already has a child (wasted, and it can
    // block the next bid). Asked only when a bid is about to be made.
    const auto MayBid = [&]() {
        std::string strWhy;
        if (!GetL1Client().IsBehindItsNode(strWhy))
            return true;
        LogPrintf("RefreshBMM: %s\n", strWhy);
        strError = strWhy;
        return false;
    };

    // If we don't have any existing BMM requests cached, create our first
    if (vBMMCache.empty() && fCreateNew && MayBid()) {
        CBlock block;
        if (CreateBMMBlock(block, strError, nFees, hashPrevBlock)) {
            nTxn = block.vtx.size();
            hashCreatedMerkleRoot = block.hashMerkleRoot;
            bool fNotSent = false, fConflict = false;
            // The bid carries BMMCommitment(block), not the merkle root
            txid = SendBMMRequest(BMMCommitment(block), vHashMainBlock.back(), 0, amount, &fNotSent, &fConflict);
            // A bid that may have gone out claims this tip, even without a
            // txid back (a timeout after the enforcer broadcast it): a second
            // bid would drop this block from the cache, and a win for it
            // would never be connected. Only a definite refusal leaves the
            // tip open, so the next call builds a new block and bids again.
            // A conflict with another bid from the same wallet keeps the
            // block and resends ITS bid (same h*) on the next call.
            if (!fNotSent)
                bmmCache.StorePrevBlockBMMCreated(vHashMainBlock.back());
            if (fConflict)
                bmmCache.MarkBidResend(vHashMainBlock.back(), BMMCommitment(block));
            if (txid.IsNull())
                strError = BidFailureText(fNotSent, fConflict);
            return true;
        } else {
            strError = "Failed to create new BMM block!";
            return false;
        }
    }

    // Check new main:blocks for our BMM requests
    bool fAnyUnknown = false;
    for (const uint256& u : vHashMainBlock) {
        // Skip if we've already checked this block
        if (bmmCache.MainBlockChecked(u))
            continue;

        // Check main:block for any of our current BMM requests.
        // The block is recorded as checked only after a definite answer for
        // every bid: recorded after every scan, a bid won while the enforcer
        // did not answer would never be connected (paid, no block).
        bool fUnknown = false;
        for (const CBlock& b : vBMMCache) {
            const uint256 hashCommitment = BMMCommitment(b);   // what our bid for b carried
            const L1Answer answer = GetL1Oracle().BmmCommitment(u, hashCommitment);
            if (answer == L1Answer::NO)
                continue;
            uint256 txid;
            uint32_t nTime = 0;
            if (answer != L1Answer::YES || !VerifyBMM(u, hashCommitment, txid, nTime)) {
                fUnknown = true;
                continue;
            }
            CBlock block = b;

            // Copy the block time and hash from the mainchain block into
            // our new sidechain block.
            block.nTime = nTime;
            block.hashMainchainBlock = u;

            // Submit BMM block. A block validation refuses for good (its parent invalidated, a timestamp at or below
            // the median time past, ...) is an answer: this L1 block is recorded as checked below and the call goes on
            // to bid. Returning here left the L1 block unchecked, and once the scan reached back past three L1 blocks
            // (chain work) every later call found the same win and stopped here: the producer never bid again (the
            // strict suite, 12-04). A failure that may pass later (the L1 can't tell yet) still returns, to retry.
            bool fRefused = false;
            if (SubmitBMMBlock(block, &fRefused)) {
                hashConnected = block.GetHash();
                hashConnectedMerkleRoot = block.hashMerkleRoot;
            } else if (fRefused) {
                LogPrintf("RefreshBMM: the won block %s (L1 block %s) was refused; not submitted again\n",
                          block.GetHash().ToString(), u.ToString());
            } else {
                strError = "Failed to submit block with valid BMM!";
                return false;
            }
        }

        // Record that we checked this mainchain block
        if (!fUnknown)
            bmmCache.AddCheckedMainBlock(u);
        fAnyUnknown |= fUnknown;
    }

    // Keep our bid blocks while an L1 block is still unanswered.
    // The L1 block that carries a won bid is usually the new L1 tip, and the
    // new-tip branch below clears the bid blocks: the won block would be gone
    // before the L1 could answer about it.
    if (fAnyUnknown) {
        strError = "Waiting for the L1 to answer about a new block before bidding again";
        return true;
    }

    // Was there a new mainchain block since the last request we made?
    if (!bmmCache.HaveBMMRequestForPrevBlock(vHashMainBlock.back())) {
        // Clear out the bmm cache, the old requests are invalid now as they
        // were created for the old mainchain tip.
        bmmCache.ClearBMMBlocks();

        // Create a new BMM request
        if (fCreateNew && MayBid()) {
            CBlock block;
            if (CreateBMMBlock(block, strError, nFees, hashPrevBlock)) {
                // Send BMM request to mainchain
                nTxn = block.vtx.size();
                hashCreatedMerkleRoot = block.hashMerkleRoot;
                bool fNotSent = false, fConflict = false;
                txid = SendBMMRequest(BMMCommitment(block), vHashMainBlock.back(), 0, amount, &fNotSent, &fConflict);
                // See above: only a definite refusal leaves the tip open, and
                // a conflict resends this block's bid.
                if (!fNotSent)
                    bmmCache.StorePrevBlockBMMCreated(vHashMainBlock.back());
                if (fConflict)
                    bmmCache.MarkBidResend(vHashMainBlock.back(), BMMCommitment(block));
                if (txid.IsNull())
                    strError = BidFailureText(fNotSent, fConflict);
            } else {
                strError = "Failed to create a new BMM request!";
                return false;
            }
        }
    } else {
        // A bid on this tip refused as a conflict with another bid from the
        // same wallet (two sidechains bidding at once from one enforcer
        // wallet): resend the same block's bid. Both bids commit to the same
        // h*, so whichever the L1 takes connects the cached block.
        uint256 hashResendRoot;
        CBlock blockResend;
        if (fCreateNew && bmmCache.GetBidResend(vHashMainBlock.back(), hashResendRoot) &&
                bmmCache.GetBMMBlock(hashResendRoot, blockResend)) {
            if (MayBid()) {
                nTxn = blockResend.vtx.size();
                hashCreatedMerkleRoot = blockResend.hashMerkleRoot;   // (hashResendRoot is the bid's commitment)
                bool fNotSent = false, fConflict = false;
                txid = SendBMMRequest(hashResendRoot, vHashMainBlock.back(), 0, amount, &fNotSent, &fConflict);
                if (fConflict)
                    bmmCache.MarkBidResend(vHashMainBlock.back(), hashResendRoot);
                else
                    bmmCache.ClearBidResend();
                // A definitely refused RESEND leaves this tip claimed (its first bid may still
                // be out), so say so instead of BidFailureText's "the next call bids again"
                if (txid.IsNull())
                    strError = fNotSent ? "BMM resend refused, no bid sent; no new bid on this mainchain tip"
                                        : BidFailureText(fNotSent, fConflict);
            }
        } else if (fCreateNew) {
            strError = "Can't create new BMM request - already created for mainchain tip!";
        }
    }

    return true;
}

bool SidechainClient::CreateBMMBlock(CBlock& block, std::string& strError, CAmount& nFees, const uint256& hashPrevBlock)
{
    if (!BlockAssembler(Params()).GenerateBMMBlock(block, strError, &nFees,
                std::vector<CMutableTransaction>(), hashPrevBlock)) {
        return false;
    }

    if (!bmmCache.StoreBMMBlock(block)) {
        // Failed to store BMM candidate block
        strError = "Failed to store BMM block!\n";
        return false;
    }

    return true;
}

bool SidechainClient::SubmitBMMBlock(const CBlock& block, bool* pfRefused)
{
    std::shared_ptr<const CBlock> shared_pblock = std::make_shared<const CBlock>(block);
    CValidationState stateRefused;
    const bool fOk = ProcessNewBlock(Params(), shared_pblock, true, NULL, false, &stateRefused);
    if (pfRefused)
        *pfRefused = !fOk && stateRefused.IsInvalid();
    return fOk;
}

bool SidechainClient::GetAverageFees(int nBlocks, int nStartHeight, CAmount& nAverageFee)
{
    return GetL1Client().GetAverageFees(nBlocks, nStartHeight, nAverageFee);
}

bool SidechainClient::GetBlockCount(int& nBlocks)
{
    return GetL1Client().GetBlockCount(nBlocks);
}

bool SidechainClient::GetWorkScore(const uint256& hash, int& nWorkScore)
{
    return GetL1Client().GetWorkScore(hash, nWorkScore);
}

bool SidechainClient::ListWithdrawalBundleStatus(std::vector<uint256>& vHashWithdrawalBundle)
{
    return GetL1Client().ListWithdrawalBundleStatus(vHashWithdrawalBundle);
}

bool SidechainClient::GetBlockHash(int nHeight, uint256& hashBlock)
{
    return GetL1Client().GetBlockHash(nHeight, hashBlock);
}

bool SidechainClient::GetAncestorHashes(const uint256& hashBlock, int nHeight, uint32_t nMax, std::vector<uint256>& vHash)
{
    return GetL1Client().GetAncestorHashes(hashBlock, nHeight, nMax, vHash);
}

bool SidechainClient::HaveSpentWithdrawalBundle(const uint256& hash)
{
    return GetL1Client().HaveSpentWithdrawalBundle(hash);
}

bool SidechainClient::HaveFailedWithdrawalBundle(const uint256& hash)
{
    return GetL1Client().HaveFailedWithdrawalBundle(hash);
}
