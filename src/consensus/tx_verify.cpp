// Copyright (c) 2017-2017 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <consensus/tx_verify.h>

#include <asset.h>
#include <issued.h>

#include <bill.h>
#include <house.h>
#include <note.h>
#include <token.h>
#include <deposit.h>
#include <pool.h>
#include <settle.h>
#include <consensus/consensus.h>
#include <consensus_ops.h>
#include <primitives/transaction.h>
#include <script/interpreter.h>
#include <consensus/validation.h>

// TODO remove the following dependencies
#include <chain.h>
#include <coins.h>
#include <utilmoneystr.h>

#include <algorithm>

// No family rules' switch is read here (gateway docs/freebank/fr1/optable.md 3.0, part 3): the tip sweep re-runs the
// contextual checks and CheckSwitchByteRules at a crossing, never CheckTxInputs, so a rule read here would never leave
// the pool after a reorg across the switch. Route a byte rule through CheckSwitchByteRules, a state rule through its
// op's contextual check. The one exception is WINDDOWN's escrow spend (OpMaySpendHouseEscrow), whose contextual check
// refuses any escrow input below the switch so the sweep can evict it. A use below fails to compile.
#define FamilyRulesOn FamilyRulesOn_is_not_read_in_CheckTxInputs

bool IsFinalTx(const CTransaction &tx, int nBlockHeight, int64_t nBlockTime)
{
    if (tx.nLockTime == 0)
        return true;
    if ((int64_t)tx.nLockTime < ((int64_t)tx.nLockTime < LOCKTIME_THRESHOLD ? (int64_t)nBlockHeight : nBlockTime))
        return true;
    for (const auto& txin : tx.vin) {
        if (!(txin.nSequence == CTxIn::SEQUENCE_FINAL))
            return false;
    }
    return true;
}

std::pair<int, int64_t> CalculateSequenceLocks(const CTransaction &tx, int flags, std::vector<int>* prevHeights, const CBlockIndex& block)
{
    assert(prevHeights->size() == tx.vin.size());

    // Will be set to the equivalent height- and time-based nLockTime
    // values that would be necessary to satisfy all relative lock-
    // time constraints given our view of block chain history.
    // The semantics of nLockTime are the last invalid height/time, so
    // use -1 to have the effect of any height or time being valid.
    int nMinHeight = -1;
    int64_t nMinTime = -1;

    // tx.nVersion is signed integer so requires cast to unsigned otherwise
    // we would be doing a signed comparison and half the range of nVersion
    // wouldn't support BIP 68.
    bool fEnforceBIP68 = static_cast<uint32_t>(tx.nVersion) >= 2
                      && flags & LOCKTIME_VERIFY_SEQUENCE;

    // Do not enforce sequence numbers as a relative lock time
    // unless we have been instructed to
    if (!fEnforceBIP68) {
        return std::make_pair(nMinHeight, nMinTime);
    }

    for (size_t txinIndex = 0; txinIndex < tx.vin.size(); txinIndex++) {
        const CTxIn& txin = tx.vin[txinIndex];

        // Sequence numbers with the most significant bit set are not
        // treated as relative lock-times, nor are they given any
        // consensus-enforced meaning at this point.
        if (txin.nSequence & CTxIn::SEQUENCE_LOCKTIME_DISABLE_FLAG) {
            // The height of this input is not relevant for sequence locks
            (*prevHeights)[txinIndex] = 0;
            continue;
        }

        int nCoinHeight = (*prevHeights)[txinIndex];

        if (txin.nSequence & CTxIn::SEQUENCE_LOCKTIME_TYPE_FLAG) {
            int64_t nCoinTime = block.GetAncestor(std::max(nCoinHeight-1, 0))->GetMedianTimePast();
            // NOTE: Subtract 1 to maintain nLockTime semantics
            // BIP 68 relative lock times have the semantics of calculating
            // the first block or time at which the transaction would be
            // valid. When calculating the effective block time or height
            // for the entire transaction, we switch to using the
            // semantics of nLockTime which is the last invalid block
            // time or height.  Thus we subtract 1 from the calculated
            // time or height.

            // Time-based relative lock-times are measured from the
            // smallest allowed timestamp of the block containing the
            // txout being spent, which is the median time past of the
            // block prior.
            nMinTime = std::max(nMinTime, nCoinTime + (int64_t)((txin.nSequence & CTxIn::SEQUENCE_LOCKTIME_MASK) << CTxIn::SEQUENCE_LOCKTIME_GRANULARITY) - 1);
        } else {
            nMinHeight = std::max(nMinHeight, nCoinHeight + (int)(txin.nSequence & CTxIn::SEQUENCE_LOCKTIME_MASK) - 1);
        }
    }

    return std::make_pair(nMinHeight, nMinTime);
}

bool EvaluateSequenceLocks(const CBlockIndex& block, std::pair<int, int64_t> lockPair)
{
    assert(block.pprev);
    int64_t nBlockTime = block.pprev->GetMedianTimePast();
    if (lockPair.first >= block.nHeight || lockPair.second >= nBlockTime)
        return false;

    return true;
}

bool SequenceLocks(const CTransaction &tx, int flags, std::vector<int>* prevHeights, const CBlockIndex& block)
{
    return EvaluateSequenceLocks(block, CalculateSequenceLocks(tx, flags, prevHeights, block));
}

unsigned int GetLegacySigOpCount(const CTransaction& tx)
{
    unsigned int nSigOps = 0;
    for (const auto& txin : tx.vin)
    {
        nSigOps += txin.scriptSig.GetSigOpCount(false);
    }
    for (const auto& txout : tx.vout)
    {
        // Switch-on consensus, from genesis: an unspendable output (OP_RETURN first, or over MAX_SCRIPT_SIZE) is never
        // executed, so it carries no signature checks. Counting the bytes of data carried after an OP_RETURN as
        // opcodes would let a data output weigh against the block's sigop limit.
        // One rule here, so CheckBlock, ConnectBlock and the mempool (GetTransactionSigOpCost) and the builder agree.
        if (txout.scriptPubKey.IsUnspendable())
            continue;
        nSigOps += txout.scriptPubKey.GetSigOpCount(false);
    }
    return nSigOps;
}

unsigned int GetP2SHSigOpCount(const CTransaction& tx, const CCoinsViewCache& inputs)
{
    if (tx.IsCoinBase())
        return 0;

    unsigned int nSigOps = 0;
    for (unsigned int i = 0; i < tx.vin.size(); i++)
    {
        const Coin& coin = inputs.AccessCoin(tx.vin[i].prevout);
        assert(!coin.IsSpent());
        const CTxOut &prevout = coin.out;
        if (prevout.scriptPubKey.IsPayToScriptHash())
            nSigOps += prevout.scriptPubKey.GetSigOpCount(tx.vin[i].scriptSig);
    }
    return nSigOps;
}

int64_t GetTransactionSigOpCost(const CTransaction& tx, const CCoinsViewCache& inputs, int flags)
{
    int64_t nSigOps = GetLegacySigOpCount(tx) * WITNESS_SCALE_FACTOR;

    if (tx.IsCoinBase())
        return nSigOps;

    if (flags & SCRIPT_VERIFY_P2SH) {
        nSigOps += GetP2SHSigOpCount(tx, inputs) * WITNESS_SCALE_FACTOR;
    }

    for (unsigned int i = 0; i < tx.vin.size(); i++)
    {
        const Coin& coin = inputs.AccessCoin(tx.vin[i].prevout);
        assert(!coin.IsSpent());
        const CTxOut &prevout = coin.out;
        nSigOps += CountWitnessSigOps(tx.vin[i].scriptSig, prevout.scriptPubKey, &tx.vin[i].scriptWitness, flags);
    }
    return nSigOps;
}

bool CheckTransaction(const CTransaction& tx, CValidationState &state, bool fCheckDuplicateInputs)
{
    // Basic checks that don't depend on any context
    if (tx.vin.empty())
        return state.DoS(10, false, REJECT_INVALID, "bad-txns-vin-empty");
    if (tx.vout.empty())
        return state.DoS(10, false, REJECT_INVALID, "bad-txns-vout-empty");
    // Size limits (this doesn't take the witness into account, as that hasn't been checked for malleability)
    if (::GetSerializeSize(tx, SER_NETWORK, PROTOCOL_VERSION | SERIALIZE_TRANSACTION_NO_WITNESS) * WITNESS_SCALE_FACTOR > MAX_BLOCK_WEIGHT)
        return state.DoS(100, false, REJECT_INVALID, "bad-txns-oversize");


    // BitAssets (D-2026-10-03-1): the genesis's shape and metadata are
    // context-free, so they are checked HERE - mempool acceptance and blocks
    // then agree. Value conservation covers every v10 output: 1 asset unit =
    // 1 sat.
    if (tx.nVersion == TRANSACTION_BITASSET_CREATE_VERSION) {
        // A coinbase is never a genesis: its outputs are the reward and deposit
        // payouts.
        if (tx.IsCoinBase())
            return state.DoS(100, false, REJECT_INVALID, "bad-asset-genesis-coinbase");
        std::string strReason;
        if (!CheckAssetGenesisShape(tx, strReason))
            return state.DoS(100, false, REJECT_INVALID, strReason);
    }

    // The issued-units annex (versions 11-18) and the v18 token ops' payloads.
    {
        std::string strReason;
        if (!CheckIssuedShape(tx, strReason))
            return state.DoS(100, false, REJECT_INVALID, strReason);
    }

    // Bill transactions: context-free shape + payload-signature checks
    if (tx.nVersion == TRANSACTION_BILL_VERSION) {
        if (!CheckBillTransactionShape(tx, state))
            return false;
    }

    // House transactions: context-free shape checks
    if (tx.nVersion == TRANSACTION_HOUSE_VERSION) {
        if (!CheckHouseTransactionShape(tx, state))
            return false;
    }

    // Note transactions: context-free shape checks
    if (tx.nVersion == TRANSACTION_NOTE_VERSION) {
        if (!CheckNoteTransactionShape(tx, state))
            return false;
    }

    // Term-deposit transactions: context-free shape checks
    if (tx.nVersion == TRANSACTION_DEPOSIT_VERSION) {
        if (!CheckDepositTransactionShape(tx, state))
            return false;
    }

    // Pool transactions: context-free shape checks
    if (tx.nVersion == TRANSACTION_POOL_VERSION) {
        if (!CheckPoolTransactionShape(tx, state))
            return false;
    }

    // Settle transactions: context-free shape checks
    if (tx.nVersion == TRANSACTION_SETTLE_VERSION) {
        if (!CheckSettleTransactionShape(tx, state))
            return false;
    }

    // Version 17 (the gold oracle) is retired (D-2026-11-07-1): no rule but this one rejects an unknown version (policy
    // does, consensus doesn't), and HasIssuedAnnex would otherwise parse it with an annex.
    if (tx.nVersion == TRANSACTION_ORACLE_VERSION)
        return state.DoS(100, false, REJECT_INVALID, "bad-txns-version-retired");

    // Check for negative or overflow output values
    // Every output, a BitAsset genesis's included, is range-checked and
    // summed — no output escapes conservation.
    CAmount nValueOut = 0;
    for (std::vector<CTxOut>::const_iterator it = tx.vout.begin(); it != tx.vout.end(); it++)
    {
        if (it->nValue < 0)
            return state.DoS(100, false, REJECT_INVALID, "bad-txns-vout-negative");
        if (it->nValue > MAX_MONEY)
            return state.DoS(100, false, REJECT_INVALID, "bad-txns-vout-toolarge");
        nValueOut += it->nValue;
        if (!MoneyRange(nValueOut))
            return state.DoS(100, false, REJECT_INVALID, "bad-txns-txouttotal-toolarge");
    }

    // Check for duplicate inputs - note that this check is slow so we skip it in CheckBlock
    if (fCheckDuplicateInputs) {
        std::set<COutPoint> vInOutPoints;
        for (const auto& txin : tx.vin)
        {
            if (!vInOutPoints.insert(txin.prevout).second)
                return state.DoS(100, false, REJECT_INVALID, "bad-txns-inputs-duplicate");
        }
    }

    if (tx.IsCoinBase())
    {
        if (tx.vin[0].scriptSig.size() < 2 || tx.vin[0].scriptSig.size() > 100)
            return state.DoS(100, false, REJECT_INVALID, "bad-cb-length");
    }
    else
    {
        for (const auto& txin : tx.vin)
            if (txin.prevout.IsNull())
                return state.DoS(10, false, REJECT_INVALID, "bad-txns-prevout-null");
    }

    return true;
}

bool FamilyOpTrueScriptSigsEmpty(const CTransaction& tx, const CCoinsViewCache& inputs)
{
    for (const CTxIn& in : tx.vin) {
        if (in.scriptSig.empty())
            continue;   // the coin is read only for an input that carries a scriptSig
        const CScript& script = inputs.AccessCoin(in.prevout).out.scriptPubKey;
        if (IsGoldUnpayableScript(script) && !script.IsUnspendable())
            return false;
    }
    return true;
}

// The four demand-term pins, one place each (CheckDemandTermsPinned). CheckTxInputs passes the payloads it decoded.
static bool DepositDemandTermsPinned(const DepositDemand& d, const Coin& coin, CValidationState& state)
{
    if (coin.nHouseID != d.nHouseID || coin.nDepositPrincipal != d.nPrincipal || coin.nDepositRateBps != d.nRateBps ||
            coin.nDepositMaturityHeight != d.nMaturityHeight || coin.nDepositOriginationHeight != d.nOriginationHeight)
        return state.DoS(100, false, REJECT_INVALID, "bad-deposit-demand-terms-mismatch");
    return true;
}

static bool DepositProtestTermsPinned(const DepositProtest& pr, const Coin& coin, CValidationState& state)
{
    if (coin.nHouseID != pr.nHouseID || coin.nDepositPrincipal != pr.nPrincipal || coin.nDepositRateBps != pr.nRateBps ||
            coin.nDepositMaturityHeight != pr.nMaturityHeight ||
            coin.nDepositOriginationHeight != pr.nOriginationHeight || coin.nDemandHeight != pr.nDemandTag)
        return state.DoS(100, false, REJECT_INVALID, "bad-deposit-protest-terms-mismatch");
    return true;
}

/** nDemandTagIn: the tag the spent notes carry. Only an upgrade (a pre-auth demand of plain-demanded notes) restates
 *  a prior height. */
static bool NoteDemandTermsPinned(const NoteDemand& d, uint32_t nDemandTagIn, CValidationState& state)
{
    const bool fUpgrade = nDemandTagIn != 0 && d.fPreAuth && !NoteDemandIsPreAuth(nDemandTagIn);
    if (fUpgrade && d.nPriorDemandHeight != NoteDemandHeightOf(nDemandTagIn))
        return state.DoS(100, false, REJECT_INVALID, "bad-note-demand-upgrade-prior");
    return true;
}

static bool NoteProtestTermsPinned(const NoteProtest& pro, uint32_t nDemandTagIn, CValidationState& state)
{
    if (pro.nDemandTag != (nDemandTagIn | NOTE_DEMAND_PROTESTED_BIT))
        return state.DoS(100, false, REJECT_INVALID, "bad-note-protest-tag-mismatch");
    return true;
}

bool CheckDemandTermsPinned(const CTransaction& tx, const Coin& coin, CValidationState& state)
{
    if (tx.nVersion == TRANSACTION_DEPOSIT_VERSION && coin.fDeposit) {
        if (tx.nDepositOp == DEPOSIT_OP_DEMAND) {
            DepositDemand d;
            return !DecodeDepositPayload(tx.vchDepositPayload, d) || DepositDemandTermsPinned(d, coin, state);
        }
        if (tx.nDepositOp == DEPOSIT_OP_PROTEST) {
            DepositProtest pr;
            return !DecodeDepositPayload(tx.vchDepositPayload, pr) || DepositProtestTermsPinned(pr, coin, state);
        }
    } else if (tx.nVersion == TRANSACTION_NOTE_VERSION && coin.fNote) {
        if (tx.nNoteOp == NOTE_OP_DEMAND) {
            NoteDemand d;
            return !DecodeNotePayload(tx.vchNotePayload, d) || NoteDemandTermsPinned(d, coin.nDemandHeight, state);
        }
        if (tx.nNoteOp == NOTE_OP_PROTEST) {
            NoteProtest pro;
            return !DecodeNotePayload(tx.vchNotePayload, pro) || NoteProtestTermsPinned(pro, coin.nDemandHeight, state);
        }
    }
    return true;   // an undecodable payload is CheckTransaction's refusal, not this one's
}

bool Consensus::CheckTxInputs(const CTransaction& tx, CValidationState& state, const CCoinsViewCache& inputs, int nSpendHeight, CAmount& txfee)
{
    // are the actual inputs available?
    if (!inputs.HaveInputs(tx)) {
        return state.DoS(100, false, REJECT_INVALID, "bad-txns-inputs-missingorspent", false,
                         strprintf("%s: inputs missing/spent", __func__));
    }

    // For a note TRANSFER/REDEEM, every spent note coin must be locked to the
    // declared sender/holder (so the payload sig actually authorizes THESE
    // notes). Decode once up front; the payload already passed shape.
    //
    // The pin is TAG-AWARE. An ordinary note coin sits on the holder's
    // P2PKH; a PRE-AUTH demanded coin sits on the holder's consensus-custody
    // script (script-level open so the house can discharge alone - see
    // note.h). Both scripts derive from the SAME payload key; each spent coin
    // is compared against the one its own tag implies, so a custody coin can
    // never satisfy a P2PKH pin or vice versa.
    CScript expectedNoteScript;
    std::vector<unsigned char> vchExpectedNoteKey;   // a note custody coin is pinned by its embedded keyid
    CKeyID expectedNoteKeyID;
    bool fHaveExpectedNote = false;
    bool fNoteDischarge = false;
    // A discharge that restates token choices may spend the payer's issued-token coins, to deliver them (draft 4 G;
    // issued.cpp IsTokenDischarge, the same two forms, lets its annex carry them).
    bool fTokenDischarge = false;
    // A discharge has no single holder: each burned coin is pinned to the entry its custody demand id names (ids
    // strictly ascending, shape), by that entry's keyid. vDischargeTag[k] is entry k's demand tag (protested marker
    // normalized away), uniform across its coins; vDischargeCoins[k] counts them.
    std::vector<uint256> vDischargeId;
    std::vector<CKeyID> vDischargeKeyID;
    std::vector<uint32_t> vDischargeTag;
    std::vector<uint32_t> vDischargeCoins;
    if (tx.nVersion == TRANSACTION_NOTE_VERSION) {
        std::vector<unsigned char> vchNoteKey;
        if (tx.nNoteOp == NOTE_OP_TRANSFER) {
            NoteTransfer x;
            if (DecodeNotePayload(tx.vchNotePayload, x)) vchNoteKey = x.vchSenderPubKey;
        } else if (tx.nNoteOp == NOTE_OP_REDEEM) {
            NoteRedeem r;
            if (DecodeNotePayload(tx.vchNotePayload, r)) {
                fNoteDischarge = r.fPreAuthDischarge != 0;
                fTokenDischarge = r.fPreAuthDischarge == NOTE_DISCHARGE_CHOICE;
                if (!fNoteDischarge) {
                    vchNoteKey = r.vchHolderPubKey;
                } else {
                    vDischargeId.reserve(r.vDischarge.size());
                    vDischargeKeyID.reserve(r.vDischarge.size());
                    for (const NoteDischargeEntry& e : r.vDischarge) {
                        vDischargeId.push_back(e.demandId);
                        vDischargeKeyID.push_back(CPubKey(e.vchHolderPubKey).GetID());   // hashed once per entry
                    }
                    vDischargeTag.assign(r.vDischarge.size(), 0);
                    vDischargeCoins.assign(r.vDischarge.size(), 0);
                }
            }
        } else if (tx.nNoteOp == NOTE_OP_CLAIM) {
            NoteClaim c;
            if (DecodeNotePayload(tx.vchNotePayload, c)) vchNoteKey = c.vchHolderPubKey;
        } else if (tx.nNoteOp == NOTE_OP_CLAIM_REGISTER) {
            // A failed-house claim registration burns the holder's notes, as CLAIM does (D-2026-12-24-4).
            FailedClaimRegister r;
            if (DecodeNotePayload(tx.vchNotePayload, r)) vchNoteKey = r.vchHolderPubKey;
        } else if (tx.nNoteOp == NOTE_OP_DEMAND) {
            NoteDemand d;
            if (DecodeNotePayload(tx.vchNotePayload, d)) vchNoteKey = d.vchHolderPubKey;
        } else if (tx.nNoteOp == NOTE_OP_SWAP) {
            NoteSwap s;
            if (DecodeNotePayload(tx.vchNotePayload, s)) vchNoteKey = s.vchHolderPubKey;
        } else if (tx.nNoteOp == NOTE_OP_PROTEST) {
            // The protest's standing IS this pin: only the demand's holder may
            // protest, and with the coins in custody the scriptSig proves
            // nothing - the payload key must match the coin's embedded keyid.
            NoteProtest pro;
            if (DecodeNotePayload(tx.vchNotePayload, pro)) vchNoteKey = pro.vchHolderPubKey;
        } else if (tx.nNoteOp == NOTE_OP_LOCK) {
            // The notes handed to the token backing are the holder's
            NoteLock l;
            if (DecodeNotePayload(tx.vchNotePayload, l)) vchNoteKey = l.vchHolderPubKey;
        }
        if (!vchNoteKey.empty()) {
            expectedNoteScript = NoteScriptForPubKey(vchNoteKey);
            vchExpectedNoteKey = vchNoteKey;
            expectedNoteKeyID = CPubKey(vchNoteKey).GetID();   // hashed once per tx, not per input
            fHaveExpectedNote = true;
        }
    }

    // Same for every deposit op but ORIGINATE (which spends no receipts): every
    // spent receipt coin must be on the declared sender/holder's key, so the
    // payload sig authorizes THIS receipt.
    CScript expectedDepositScript;
    bool fHaveExpectedDeposit = false;
    // A DEMANDED receipt sits on the custody script of the same holder key (tag-aware pin, as for notes).
    std::vector<unsigned char> vchDepositHolderKey;
    bool fDepositDemandOp = false, fDepositProtestOp = false, fDepositDischargeOp = false;
    DepositDemand depositDemand;
    DepositProtest depositProtest;
    std::vector<std::vector<unsigned char>> vDepositDischargeKey;   // a DISCHARGE: entry i's holder = the i-th receipt's
    if (tx.nVersion == TRANSACTION_DEPOSIT_VERSION) {
        if (tx.nDepositOp == DEPOSIT_OP_TRANSFER) {
            DepositTransfer x;
            if (DecodeDepositPayload(tx.vchDepositPayload, x)) { expectedDepositScript = DepositScriptForPubKey(x.vchSenderPubKey); fHaveExpectedDeposit = true; }
        } else if (tx.nDepositOp == DEPOSIT_OP_WITHDRAW) {
            DepositWithdraw w;
            if (DecodeDepositPayload(tx.vchDepositPayload, w)) { expectedDepositScript = DepositScriptForPubKey(w.vchHolderPubKey); fHaveExpectedDeposit = true; }
        } else if (tx.nDepositOp == DEPOSIT_OP_CLAIM) {
            DepositClaim c;
            if (DecodeDepositPayload(tx.vchDepositPayload, c)) { expectedDepositScript = DepositScriptForPubKey(c.vchHolderPubKey); vchDepositHolderKey = c.vchHolderPubKey; fHaveExpectedDeposit = true; }
        } else if (tx.nDepositOp == DEPOSIT_OP_CLAIM_REGISTER) {
            // A failed-house claim registration burns the holder's receipt, as CLAIM does (D-2026-12-24-4).
            FailedClaimRegister r;
            if (DecodeDepositPayload(tx.vchDepositPayload, r)) { expectedDepositScript = DepositScriptForPubKey(r.vchHolderPubKey); vchDepositHolderKey = r.vchHolderPubKey; fHaveExpectedDeposit = true; }
        } else if (tx.nDepositOp == DEPOSIT_OP_DEMAND) {
            DepositDemand d;
            if (DecodeDepositPayload(tx.vchDepositPayload, d)) { expectedDepositScript = DepositScriptForPubKey(d.vchHolderPubKey); vchDepositHolderKey = d.vchHolderPubKey; fHaveExpectedDeposit = true; fDepositDemandOp = true; depositDemand = d; }
        } else if (tx.nDepositOp == DEPOSIT_OP_PROTEST) {
            DepositProtest pr;
            if (DecodeDepositPayload(tx.vchDepositPayload, pr)) { expectedDepositScript = DepositScriptForPubKey(pr.vchHolderPubKey); vchDepositHolderKey = pr.vchHolderPubKey; fHaveExpectedDeposit = true; fDepositProtestOp = true; depositProtest = pr; }
        } else if (tx.nDepositOp == DEPOSIT_OP_DISCHARGE) {
            DepositDischarge dc;
            if (DecodeDepositPayload(tx.vchDepositPayload, dc)) {
                fDepositDischargeOp = true;
                fTokenDischarge = !dc.vChoice.empty();
                for (const DepositDischargeEntry& e : dc.vEntries)
                    vDepositDischargeKey.push_back(e.vchHolderPubKey);
            }
        }
    }

    // For a pool op, every spent trader note coin / LP coin must be a P2PKH to
    // the declared creator/provider/trader (so the payload sig authorizes
    // THOSE coins). Decode once up front; the payload already passed shape.
    CScript expectedPoolScript;
    bool fHaveExpectedPool = false;
    if (tx.nVersion == TRANSACTION_POOL_VERSION) {
        if (tx.nPoolOp == POOL_OP_CREATE) {
            PoolCreate c;
            if (DecodePoolPayload(tx.vchPoolPayload, c)) { expectedPoolScript = PoolScriptForPubKey(c.vchCreatorPubKey); fHaveExpectedPool = true; }
        } else if (tx.nPoolOp == POOL_OP_ADD_LIQ) {
            PoolAddLiq a;
            if (DecodePoolPayload(tx.vchPoolPayload, a)) { expectedPoolScript = PoolScriptForPubKey(a.vchProviderPubKey); fHaveExpectedPool = true; }
        } else if (tx.nPoolOp == POOL_OP_REMOVE_LIQ) {
            PoolRemoveLiq r;
            if (DecodePoolPayload(tx.vchPoolPayload, r)) { expectedPoolScript = PoolScriptForPubKey(r.vchProviderPubKey); fHaveExpectedPool = true; }
        } else if (tx.nPoolOp == POOL_OP_SWAP) {
            PoolSwap s;
            if (DecodePoolPayload(tx.vchPoolPayload, s)) { expectedPoolScript = PoolScriptForPubKey(s.vchTraderPubKey); fHaveExpectedPool = true; }
        }
    }

    // For a settle EXCHANGE (v16), the two presented bundles sit at FIXED vin
    // positions (vin[0..countA) = A-issued notes, the next countB = B-issued)
    // and every bundle coin must be P2PKH to its declared presentment key.
    // Decode once up front; the payload already passed shape. If the decode
    // fails here the note guard below rejects any note spend fail-closed.
    SettleExchange settle;
    bool fHaveSettle = false;
    CScript expectedSettleScriptA, expectedSettleScriptB;
    if (tx.nVersion == TRANSACTION_SETTLE_VERSION && tx.nSettleOp == SETTLE_OP_EXCHANGE) {
        if (DecodeSettlePayload(tx.vchSettlePayload, settle)) {
            expectedSettleScriptA = NoteScriptForPubKey(settle.vchPresentKeyOfANotes);
            expectedSettleScriptB = NoteScriptForPubKey(settle.vchPresentKeyOfBNotes);
            fHaveSettle = true;
        }
    }
    uint64_t nSettleUnitsAIn = 0;
    uint64_t nSettleUnitsBIn = 0;

    // A settle NET: the bundles sit at the front of vin, bundle by bundle, each coin P2PKH to its
    // presenter's key. vNetBundleOfInput maps each bundle input to its bundle. Same fail-closed rule as above.
    SettleNet settleNet;
    bool fHaveSettleNet = false;
    std::vector<size_t> vNetBundleOfInput;
    std::vector<CScript> vNetBundleScript;
    std::vector<uint64_t> vNetUnitsIn;
    if (tx.nVersion == TRANSACTION_SETTLE_VERSION && tx.nSettleOp == SETTLE_OP_NET &&
            DecodeSettlePayload(tx.vchSettlePayload, settleNet) &&
            settleNet.vPresentKey.size() == settleNet.vHouseID.size()) {
        bool fOK = true;
        for (size_t k = 0; k < settleNet.vBundle.size() && fOK; k++) {
            const auto it = std::lower_bound(settleNet.vHouseID.begin(), settleNet.vHouseID.end(),
                                             settleNet.vBundle[k].nPresenter);
            if (it == settleNet.vHouseID.end() || *it != settleNet.vBundle[k].nPresenter) {
                fOK = false;
                break;
            }
            vNetBundleScript.push_back(NoteScriptForPubKey(settleNet.vPresentKey[it - settleNet.vHouseID.begin()]));
            for (uint16_t c = 0; c < settleNet.vBundle[k].nCount; c++)
                vNetBundleOfInput.push_back(k);
            if (vNetBundleOfInput.size() > tx.vin.size())
                fOK = false;
        }
        if (fOK) {
            vNetUnitsIn.assign(settleNet.vBundle.size(), 0);
            fHaveSettleNet = true;
        }
    }

    // Repay in kind (bill op 9, REPAY_IN_KIND_DESIGN.md s2): a decoded op 9 is the fourth sanctioned spender
    // of fNote coins. Same fail-closed rule as the settles: if the payload does not decode, the note guard below
    // rejects every note input.
    BillHRetireNotes hretireNotes;
    bool fHaveHRetireNotes = false;
    // Op 10 (retire into escrow) carries the same payload and the same note rules, with notes optional.
    if (tx.nVersion == TRANSACTION_BILL_VERSION &&
            (tx.nBillOp == BILL_OP_HRETIRE_NOTES || tx.nBillOp == BILL_OP_HRETIRE_ESCROW) &&
            DecodeBillPayload(tx.vchBillPayload, hretireNotes))
        fHaveHRetireNotes = true;
    unsigned int nHRetireNoteIn = 0;
    uint64_t nHRetireUnitsIn = 0;

    std::vector<const Coin*> vSpentCoins;    // for ComputeAssetTags, in vin order
    vSpentCoins.reserve(tx.vin.size());
    CAmount nValueIn = 0;
    unsigned int nBillTitleIn = 0;
    unsigned int nBillEscrowIn = 0;
    uint32_t nBillIDIn = 0;
    unsigned int nHouseEscrowIn = 0;
    uint32_t nHouseIDIn = 0;
    unsigned int nNoteIn = 0;
    uint32_t nNoteHouseIn = 0;
    uint64_t nNoteUnitsIn = 0;
    uint32_t nDemandHeightIn = 0;
    unsigned int nDepositIn = 0;
    uint32_t nDepositHouseIn = 0;
    unsigned int nPoolNoteEscrowIn = 0;
    unsigned int nPoolBtxEscrowIn = 0;
    uint32_t nPoolEscrowIDIn = 0;
    uint64_t nPoolEscrowNoteUnitsIn = 0;
    unsigned int nLpIn = 0;
    uint32_t nLpPoolIDIn = 0;
    uint64_t nLpUnitsIn = 0;
    for (unsigned int i = 0; i < tx.vin.size(); ++i) {
        const COutPoint &prevout = tx.vin[i].prevout;
        const Coin& coin = inputs.AccessCoin(prevout);
        assert(!coin.IsSpent());

        // The coin form (coins.h nCoinForm): every coin is created with form 0 and no other form has a meaning, so a
        // coin of any other form can't be spent. First, before any family's spend logic, so a form a later fork adds stays
        // refused on every spend path the fork doesn't open. This covers every spend: ConnectBlock runs CheckTxInputs on
        // every non-coinbase transaction, and AcceptToMemoryPool on every transaction it admits. No coin has another
        // form in this release, so this changes no block's validity.
        if (coin.nCoinForm != COIN_FORM_V0)
            return state.DoS(100, false, REJECT_INVALID, "bad-txns-coin-form");

        // If prev is coinbase, check that it's matured
        if (coin.IsCoinBase() && nSpendHeight - coin.nHeight < COINBASE_MATURITY) {
            return state.Invalid(false,
                REJECT_INVALID, "bad-txns-premature-spend-of-coinbase",
                strprintf("tried to spend coinbase at depth %d", nSpendHeight - coin.nHeight));
        }

        // Check for negative or overflow input values
        nValueIn += coin.out.nValue;
        if (!MoneyRange(coin.out.nValue) || !MoneyRange(nValueIn)) {
            return state.DoS(100, false, REJECT_INVALID, "bad-txns-inputvalues-outofrange");
        }

        // Settle bundles (v16): positional discipline. Bundle
        // slots must be EXACTLY fNote-with-matching-issuer and no other tag
        // bit - never a script-shape test. The named catastrophic vector: the
        // pool's note-side custody coin is dual-tagged fNote+fPoolEscrow;
        // accepting it here would burn the pool's X while PoolDB still records
        // custody -> outNote spent -> every later pool op fails vin-pinning ->
        // LPs permanently locked out of Y. Everything past the bundles must be
        // PLAIN funding (v16 conservation is burn-only: units in, none out).
        if (fHaveSettle) {
            const unsigned int nBundleEnd = (unsigned int)settle.nCountANotes +
                                            (unsigned int)settle.nCountBNotes;
            if (i < nBundleEnd) {
                const bool fSideA = i < settle.nCountANotes;
                if (!coin.fNote || coin.HasNonNoteCreditTag())
                    return state.DoS(100, false, REJECT_INVALID, "bad-settle-tagged-input");
                if (coin.nHouseID != (fSideA ? settle.nHouseA : settle.nHouseB))
                    return state.DoS(100, false, REJECT_INVALID, "bad-settle-bundle-issuer");
                if (coin.nDemandHeight != 0)
                    return state.DoS(100, false, REJECT_INVALID, "bad-settle-demanded-note");
                if (coin.out.scriptPubKey != (fSideA ? expectedSettleScriptA : expectedSettleScriptB))
                    return state.DoS(100, false, REJECT_INVALID, "bad-settle-input-not-presenter");
                uint64_t& nUnits = fSideA ? nSettleUnitsAIn : nSettleUnitsBIn;
                if (coin.nNoteUnits > SETTLE_MAX_UNITS || nUnits > SETTLE_MAX_UNITS - coin.nNoteUnits)
                    return state.DoS(100, false, REJECT_INVALID, "bad-settle-units-overflow");
                nUnits += coin.nNoteUnits;
            } else {
                if (coin.fNote || coin.HasNonNoteCreditTag())
                    return state.DoS(100, false, REJECT_INVALID, "bad-settle-tagged-input");
            }
        }

        // Settle NET bundles: the exchange's rules, per bundle - a pure note of the bundle's issuer,
        // undemanded, on its presenter's key; plain funding after the last bundle.
        if (fHaveSettleNet) {
            if (i < vNetBundleOfInput.size()) {
                const size_t k = vNetBundleOfInput[i];
                if (!coin.fNote || coin.HasNonNoteCreditTag())
                    return state.DoS(100, false, REJECT_INVALID, "bad-settle-tagged-input");
                if (coin.nHouseID != settleNet.vBundle[k].nIssuer)
                    return state.DoS(100, false, REJECT_INVALID, "bad-settle-bundle-issuer");
                if (coin.nDemandHeight != 0)
                    return state.DoS(100, false, REJECT_INVALID, "bad-settle-demanded-note");
                if (coin.out.scriptPubKey != vNetBundleScript[k])
                    return state.DoS(100, false, REJECT_INVALID, "bad-settle-input-not-presenter");
                if (coin.nNoteUnits > SETTLE_MAX_UNITS || vNetUnitsIn[k] > SETTLE_MAX_UNITS - coin.nNoteUnits)
                    return state.DoS(100, false, REJECT_INVALID, "bad-settle-units-overflow");
                vNetUnitsIn[k] += coin.nNoteUnits;
            } else {
                if (coin.fNote || coin.HasNonNoteCreditTag())
                    return state.DoS(100, false, REJECT_INVALID, "bad-settle-tagged-input");
            }
        }

        // Repay in kind (op 9): every note input is a PLAIN note of the payload's house - no other tag bit (the pool's
        // dual-tagged custody coin above all: burning it would strand the pool), undemanded (so it sits on its
        // holder's P2PKH and that holder's scriptSig authorizes the spend; demanded and protested coins are already
        // in a demand), and its units are burned: a bill transaction makes no note outputs.
        if (fHaveHRetireNotes && coin.fNote) {
            if (coin.HasNonNoteCreditTag())
                return state.DoS(100, false, REJECT_INVALID, "bad-bill-hretirenotes-tagged-input");
            if (coin.nHouseID != hretireNotes.nOwnerHouseID)
                return state.DoS(100, false, REJECT_INVALID, "bad-bill-hretirenotes-issuer");
            if (coin.nDemandHeight != 0)
                return state.DoS(100, false, REJECT_INVALID, "bad-bill-hretirenotes-demanded");
            if (coin.nNoteUnits > (uint64_t)MAX_MONEY || nHRetireUnitsIn > (uint64_t)MAX_MONEY - coin.nNoteUnits)
                return state.DoS(100, false, REJECT_INVALID, "bad-bill-hretirenotes-units-overflow");
            nHRetireUnitsIn += coin.nNoteUnits;
            nHRetireNoteIn++;
        }

        // The noteholders' mutual fund output is LOCKED (FAILED_HOUSE_DESIGN.md E). It is open at the script layer, so
        // this rule is its whole protection: no op spends it, whatever the transaction (anything sent there by anyone
        // is locked the same way).
        if (IsMutualFundScript(coin.out.scriptPubKey))
            return state.DoS(100, false, REJECT_INVALID, "bad-txns-spend-mutual-fund");

        vSpentCoins.push_back(&coin);

        // Bill spend guard: title / escrow coins are locked to their bill's
        // v11 operations; bill transactions cannot spend asset-colored coins
        // (keeps asset coloring out of AddCoins' bill branch)
        if (coin.fBill || coin.fBillEscrow) {
            if (tx.nVersion != TRANSACTION_BILL_VERSION)
                return state.DoS(100, false, REJECT_INVALID, "bad-txns-spend-bill-coin");
            if (nBillIDIn != 0 && coin.nBillID != nBillIDIn)
                return state.DoS(100, false, REJECT_INVALID, "bad-bill-inputs-mixed");

            nBillIDIn = coin.nBillID;
            if (coin.fBill)
                nBillTitleIn++;
            else
                nBillEscrowIn++;
        }
        else if (tx.nVersion == TRANSACTION_BILL_VERSION && coin.IsAssetColoured()) {
            return state.DoS(100, false, REJECT_INVALID, "bad-bill-asset-input");
        }

        // House escrow guard: escrow coins are locked to their house's v12
        // RECLAIM (wind-down / tail expiry release / insolvency residual
        // settle), CLOSE, RELEASE and ESCROW_MERGE, and to the claims paid FROM
        // the escrow pot: the v13 CLAIM (the pro-rata waterfall), token COLLECT
        // and SWAP_CLAIM, and the v14 deposit CLAIM. House txs cannot spend
        // asset- or bill-colored coins.
        if (coin.fHouseEscrow) {
            // The op table's escrow column says which ops (ESC_SPENDS): RECLAIM, CLOSE, RELEASE, ESCROW_MERGE, the
            // note CLAIM, token COLLECT, SWAP_CLAIM and failed-house COLLECT, the deposit CLAIM, and from the family
            // rules' switch (ESC_FROM_SWITCH) WINDDOWN, whose contextual check spends the lists and never a pledge.
            // Below the switch a WINDDOWN's escrow input is refused here, 100 in a block; on the mempool path RULE-A's
            // exit scorer gives it 0, as a peer a block ahead relays it in good faith.
            if (!OpMaySpendHouseEscrow(GetOpRule(tx), nSpendHeight))
                return state.DoS(100, false, REJECT_INVALID, "bad-txns-spend-house-coin");
            if (nHouseIDIn != 0 && coin.nHouseID != nHouseIDIn)
                return state.DoS(100, false, REJECT_INVALID, "bad-house-inputs-mixed");

            nHouseIDIn = coin.nHouseID;
            nHouseEscrowIn++;
        }
        else if (tx.nVersion == TRANSACTION_HOUSE_VERSION &&
                ((coin.IsAssetColoured() && !coin.fIssued) || coin.fBill || coin.fBillEscrow)) {
            // Issued-token coins pass this guard; CheckIssuedFlow (below) refuses them in any tx but the v18 token ops
            // that carry an annex (MINT, BURN, TRANSFER and the pool ops).
            return state.DoS(100, false, REJECT_INVALID, "bad-house-colored-input");
        }

        // Pool custody guard: the two canonical escrow coins are locked to
        // their pool's v15 ADD_LIQ / REMOVE_LIQ / SWAP / RETIRE, at FIXED
        // positions (vin[0] = the dual-tagged note side, vin[1] = the BTX side)
        // - a plain tx sweeping the anyone-can-spend script is a reserve drain
        // and rejected. CREATE spends no pool coins.
        if (coin.fPoolEscrow) {
            if (tx.nVersion != TRANSACTION_POOL_VERSION ||
                    (tx.nPoolOp != POOL_OP_ADD_LIQ && tx.nPoolOp != POOL_OP_REMOVE_LIQ &&
                     tx.nPoolOp != POOL_OP_SWAP && tx.nPoolOp != POOL_OP_RETIRE))
                return state.DoS(100, false, REJECT_INVALID, "bad-txns-spend-pool-coin");
            if (nPoolEscrowIDIn != 0 && coin.nHouseID != nPoolEscrowIDIn)
                return state.DoS(100, false, REJECT_INVALID, "bad-pool-inputs-mixed");
            nPoolEscrowIDIn = coin.nHouseID;
            if (coin.fNote) {
                if (i != 0)
                    return state.DoS(100, false, REJECT_INVALID, "bad-pool-escrow-position");
                nPoolNoteEscrowIn++;
                nPoolEscrowNoteUnitsIn = coin.nNoteUnits;
            } else {
                if (i != 1)
                    return state.DoS(100, false, REJECT_INVALID, "bad-pool-escrow-position");
                nPoolBtxEscrowIn++;
            }
        }

        // LP-share guard: an LP coin is locked to its pool's v15 REMOVE_LIQ
        // (burn-only in v1) and must belong to the declared provider.
        if (coin.fLpShare) {
            if (tx.nVersion != TRANSACTION_POOL_VERSION || tx.nPoolOp != POOL_OP_REMOVE_LIQ)
                return state.DoS(100, false, REJECT_INVALID, "bad-txns-spend-lp-coin");
            if (nLpPoolIDIn != 0 && coin.nHouseID != nLpPoolIDIn)
                return state.DoS(100, false, REJECT_INVALID, "bad-pool-lp-inputs-mixed");
            if (fHaveExpectedPool && coin.out.scriptPubKey != expectedPoolScript)
                return state.DoS(100, false, REJECT_INVALID, "bad-pool-lp-input-not-provider");
            nLpPoolIDIn = coin.nHouseID;
            nLpIn++;
            if (nLpIn > MAX_POOL_LP_INPUTS)
                return state.DoS(100, false, REJECT_INVALID, "bad-pool-lp-inputs-count");
            if (coin.nLpUnits > POOL_MAX_AMOUNT || nLpUnitsIn > POOL_MAX_AMOUNT - coin.nLpUnits)
                return state.DoS(100, false, REJECT_INVALID, "bad-pool-lp-units-overflow");
            nLpUnitsIn += coin.nLpUnits;
        }

        // Custody guard: a custody-tagged coin sits on an anyone-can-spend script, so the tag is its whole protection.
        // The only custody coins are token pools' pairs.
        uint256 poolToken;
        if (coin.fCustody && IsTokenPoolScript(coin.out.scriptPubKey, &poolToken)) {
            // A token pool's custody pair is spent only by that pool's ADD / REMOVE / SWAP, the
            // token side at vin[0] and the sats side at vin[1].
            const bool fPoolOp = tx.nVersion == TRANSACTION_TOKEN_VERSION && IsIssuedPoolOp(tx.nIssuedOp) &&
                                 tx.nIssuedOp != ISSUED_OP_POOL_CREATE && IssuedPoolOpToken(tx) == poolToken;
            if (!fPoolOp)
                return state.DoS(100, false, REJECT_INVALID, "bad-txns-spend-pool-custody");
            if ((coin.fIssued && i != 0) || (!coin.fIssued && i != 1))
                return state.DoS(100, false, REJECT_INVALID, "bad-issued-pool-custody-position");
        } else if (coin.fCustody) {
            return state.DoS(100, false, REJECT_INVALID, "bad-txns-spend-custody");
        }

        // Note guard: a note coin is locked to its house's v13 TRANSFER /
        // REDEEM / CLAIM / DEMAND / PROTEST / LOCK / SWAP / CLAIM_REGISTER (its base value is
        // dust; the claim amount is nNoteUnits) - or its pool's v15 CREATE /
        // ADD_LIQ / SWAP (the trader/provider side; pool custody coins take the
        // fPoolEscrow branch above instead), a decoded settle or repay in kind
        // (bill ops 9 and 10), each validated above. Any other spender - a
        // plain tx, a bill/house/asset tx, or a MINT - is a value/claim drain
        // and rejected. All note inputs must share one house; note txs cannot
        // spend asset/bill coins, and only CLAIM, the token COLLECT and
        // SWAP_CLAIM may spend house escrow (checked above).
        if (coin.fNote && !coin.fPoolEscrow && !fHaveSettle && !fHaveSettleNet && !fHaveHRetireNotes) {
            // (fHaveSettle: a decoded v16 EXCHANGE is the third sanctioned
            // spender class of fNote coins; its bundles are fully validated by
            // the positional block above - issuer, tag purity, presenter
            // script, per-side sums - and the single-house/single-holder
            // accumulators here do not apply to a dual-issuer exchange. A v16
            // whose payload did NOT decode has fHaveSettle false and lands
            // here: neither fNoteOpOK nor fPoolOpOK -> rejected, fail-closed.
            // A decoded NET round is the same class, validated per bundle.)
            const bool fNoteOpOK = tx.nVersion == TRANSACTION_NOTE_VERSION &&
                    (tx.nNoteOp == NOTE_OP_TRANSFER || tx.nNoteOp == NOTE_OP_REDEEM ||
                     tx.nNoteOp == NOTE_OP_CLAIM || tx.nNoteOp == NOTE_OP_DEMAND ||
                     tx.nNoteOp == NOTE_OP_PROTEST || tx.nNoteOp == NOTE_OP_LOCK || tx.nNoteOp == NOTE_OP_SWAP ||
                     tx.nNoteOp == NOTE_OP_CLAIM_REGISTER);
            const bool fPoolOpOK = tx.nVersion == TRANSACTION_POOL_VERSION &&
                    (tx.nPoolOp == POOL_OP_CREATE || tx.nPoolOp == POOL_OP_ADD_LIQ ||
                     tx.nPoolOp == POOL_OP_SWAP);
            if (!fNoteOpOK && !fPoolOpOK)
                return state.DoS(100, false, REJECT_INVALID, "bad-txns-spend-note-coin");
            if (nNoteHouseIn != 0 && coin.nHouseID != nNoteHouseIn)
                return state.DoS(100, false, REJECT_INVALID, "bad-note-inputs-mixed-house");
            // Tag-aware holder pin: a pre-auth coin lives on the holder's
            // custody script, everything else on their P2PKH. Same key either
            // way - the coin's own tag selects which lock it must carry.
            // A pre-auth note coin sits on its demand's custody form (the demand id after the keyid); the pin
            // is the keyid, the id is the demand's own (checked where it matters: PROTEST and the discharge).
            if (fHaveExpectedNote &&
                    !(NoteDemandIsPreAuth(coin.nDemandHeight)
                          ? (IsNoteDemandCustodyScript(coin.out.scriptPubKey) &&
                             NoteCustodyKeyIDIs(coin.out.scriptPubKey, expectedNoteKeyID))
                          : coin.out.scriptPubKey == expectedNoteScript))
                return state.DoS(100, false, REJECT_INVALID, "bad-note-input-not-holder");
            // A discharge: every burned coin is a pre-auth demand's custody coin, of the entry its demand id names,
            // pinned by that entry's keyid. The id is looked up, never trusted from the payload alone: a key that
            // signed some other digest can't move these coins, because the custody script carries both.
            size_t nDischargeEntry = 0;
            if (fNoteDischarge) {
                uint256 idCoin;
                if (!NoteDemandIsPreAuth(coin.nDemandHeight))
                    return state.DoS(100, false, REJECT_INVALID, "bad-note-redeem-discharge-not-preauth");
                if (!NoteCustodyDemandId(coin.out.scriptPubKey, idCoin))
                    return state.DoS(100, false, REJECT_INVALID, "bad-note-redeem-discharge-custody");
                const auto itId = std::lower_bound(vDischargeId.begin(), vDischargeId.end(), idCoin);
                if (itId == vDischargeId.end() || *itId != idCoin)
                    return state.DoS(100, false, REJECT_INVALID, "bad-note-redeem-discharge-custody");
                nDischargeEntry = itId - vDischargeId.begin();
                if (!NoteCustodyKeyIDIs(coin.out.scriptPubKey, vDischargeKeyID[nDischargeEntry]))
                    return state.DoS(100, false, REJECT_INVALID, "bad-note-input-not-holder");
            }
            if (fPoolOpOK) {
                // Only UNDEMANDED notes may enter a pool:
                // a demanded note's interest clock is a personal claim that
                // would break the fungibility of the pool's note reserve.
                if (coin.nDemandHeight != 0)
                    return state.DoS(100, false, REJECT_INVALID, "bad-pool-demanded-note");
                if (coin.out.scriptPubKey != expectedPoolScript)
                    return state.DoS(100, false, REJECT_INVALID, "bad-pool-note-input-not-owner");
            }
            // Every spent note must carry the SAME demand height: the clock is
            // a per-note property, and mixing demanded with undemanded (or
            // notes demanded at different dates) inside one op would make the
            // output tag - and the interest owed - ambiguous.
            //
            // Discharge carve-out: a DISCHARGE compares the tag with the
            // PROTESTED marker normalized away. A holder may protest a SUBSET
            // of a demand's coins (consensus keeps no per-demand registry to
            // forbid it), splitting one demand into marked and unmarked coins.
            // The normalization lets one discharge retire both parts together.
            // (A discharge burns at most each entry's pre-authorised sum, not
            // exactly it - validation_note.cpp - so the parts could also go in
            // separate discharges.) The marker still
            // reaches the contextual layer per-coin (the discharge lowers
            // nProtestOpen by the marked inputs it counts via fnGetCoin); only
            // THIS equality relaxes, and only for a discharge - a PROTEST must
            // still see marked and unmarked apart or its per-coin idempotence
            // check dissolves.
            //
            // A batched discharge retires several demands, each with its own tag: the rule holds per entry there.
            uint32_t nTagCmp = coin.nDemandHeight;
            if (fNoteDischarge) {
                nTagCmp &= ~NOTE_DEMAND_PROTESTED_BIT;
                if (vDischargeCoins[nDischargeEntry] > 0 && nTagCmp != vDischargeTag[nDischargeEntry])
                    return state.DoS(100, false, REJECT_INVALID, "bad-note-inputs-mixed-demand");
                vDischargeTag[nDischargeEntry] = nTagCmp;
                vDischargeCoins[nDischargeEntry]++;
                nDemandHeightIn = nTagCmp;   // every entry's is pre-auth (above): the op block reads only that
            } else {
                if (nNoteIn > 0 && nTagCmp != nDemandHeightIn)
                    return state.DoS(100, false, REJECT_INVALID, "bad-note-inputs-mixed-demand");
                nDemandHeightIn = nTagCmp;
            }
            nNoteHouseIn = coin.nHouseID;
            nNoteIn++;
            if (coin.nNoteUnits > (uint64_t)MAX_MONEY || nNoteUnitsIn > (uint64_t)MAX_MONEY - coin.nNoteUnits)
                return state.DoS(100, false, REJECT_INVALID, "bad-note-units-overflow");
            nNoteUnitsIn += coin.nNoteUnits;
        }
        else if (tx.nVersion == TRANSACTION_NOTE_VERSION &&
                ((coin.IsAssetColoured() && !(coin.fIssued && fTokenDischarge)) || coin.fBill || coin.fBillEscrow ||
                 (coin.fHouseEscrow && tx.nNoteOp != NOTE_OP_CLAIM && tx.nNoteOp != NOTE_OP_TOKEN_COLLECT &&
                  tx.nNoteOp != NOTE_OP_SWAP_CLAIM && tx.nNoteOp != NOTE_OP_CLAIM_COLLECT))) {
            return state.DoS(100, false, REJECT_INVALID, "bad-note-colored-input");
        }

        // Pool txs cannot spend asset/bill/house-escrow/deposit-colored coins:
        // the asset branch of AddCoins would mis-tag pool outputs, and none of
        // those instruments has any business inside a swap. (Notes and pool
        // coins are handled by their own branches above.)
        if (tx.nVersion == TRANSACTION_POOL_VERSION &&
                (coin.IsAssetColoured() || coin.fBill || coin.fBillEscrow || coin.fHouseEscrow || coin.fDeposit)) {
            return state.DoS(100, false, REJECT_INVALID, "bad-pool-colored-input");
        }

        // Deposit-receipt guard: a receipt coin (dust base value; the claim is
        // the tagged principal + accrued) is locked to its house's v14
        // TRANSFER, WITHDRAW, CLAIM, DEMAND, PROTEST, DISCHARGE or CLAIM_REGISTER. Any other
        // spender (a plain tx, a bill/house/note/asset tx, or an ORIGINATE) is
        // a claim drain and rejected. All receipt inputs must share one house;
        // deposit txs cannot spend asset/bill/note coins, and only a CLAIM may
        // spend house escrow (checked above).
        if (coin.fDeposit) {
            if (tx.nVersion != TRANSACTION_DEPOSIT_VERSION ||
                    (tx.nDepositOp != DEPOSIT_OP_TRANSFER && tx.nDepositOp != DEPOSIT_OP_WITHDRAW &&
                     tx.nDepositOp != DEPOSIT_OP_CLAIM && tx.nDepositOp != DEPOSIT_OP_DEMAND &&
                     tx.nDepositOp != DEPOSIT_OP_PROTEST && tx.nDepositOp != DEPOSIT_OP_DISCHARGE &&
                     tx.nDepositOp != DEPOSIT_OP_CLAIM_REGISTER))
                return state.DoS(100, false, REJECT_INVALID, "bad-txns-spend-deposit-coin");
            if (nDepositHouseIn != 0 && coin.nHouseID != nDepositHouseIn)
                return state.DoS(100, false, REJECT_INVALID, "bad-deposit-inputs-mixed-house");
            // Which receipts each op may take. A demanded receipt (on custody) leaves only by PROTEST,
            // DISCHARGE or an insolvency CLAIM or claim registration; a plain one never by those first two; DEMAND
            // takes a plain one.
            const bool fDemanded = coin.nDemandHeight != 0;
            if (fDemanded && (tx.nDepositOp == DEPOSIT_OP_TRANSFER || tx.nDepositOp == DEPOSIT_OP_WITHDRAW ||
                              tx.nDepositOp == DEPOSIT_OP_DEMAND))
                return state.DoS(100, false, REJECT_INVALID, "bad-deposit-demanded");
            if (!fDemanded && (tx.nDepositOp == DEPOSIT_OP_PROTEST || tx.nDepositOp == DEPOSIT_OP_DISCHARGE))
                return state.DoS(100, false, REJECT_INVALID, "bad-deposit-not-demanded");
            // Tag-aware holder pin: a demanded receipt on the custody script of the SAME key (the form that carries
            // its demand id), any other on its P2PKH.
            if (fHaveExpectedDeposit &&
                    (fDemanded ? !(IsNoteDemandCustodyScript(coin.out.scriptPubKey) &&
                                   NoteCustodyKeyIs(coin.out.scriptPubKey, vchDepositHolderKey))
                               : coin.out.scriptPubKey != expectedDepositScript))
                return state.DoS(100, false, REJECT_INVALID, "bad-deposit-input-not-holder");
            // A DISCHARGE pays several receipts: the i-th receipt input is entry i's, on the custody script of entry
            // i's key (demanded: refused above otherwise).
            if (fDepositDischargeOp) {
                if (nDepositIn >= vDepositDischargeKey.size())
                    return state.DoS(100, false, REJECT_INVALID, "bad-deposit-demand-inputs");
                if (!(IsNoteDemandCustodyScript(coin.out.scriptPubKey) &&
                      NoteCustodyKeyIs(coin.out.scriptPubKey, vDepositDischargeKey[nDepositIn])))
                    return state.DoS(100, false, REJECT_INVALID, "bad-deposit-input-not-holder");
            }
            // The payload's terms (and, for PROTEST, the spent tag) are what AddCoins re-tags from: pinned here
            // (CheckDemandTermsPinned).
            if (fDepositDemandOp && !DepositDemandTermsPinned(depositDemand, coin, state))
                return false;
            if (fDepositProtestOp && !DepositProtestTermsPinned(depositProtest, coin, state))
                return false;
            nDepositHouseIn = coin.nHouseID;
            nDepositIn++;
        }
        else if (tx.nVersion == TRANSACTION_DEPOSIT_VERSION &&
                ((coin.IsAssetColoured() && !(coin.fIssued && fTokenDischarge)) || coin.fBill || coin.fBillEscrow ||
                 coin.fNote ||
                 (coin.fHouseEscrow && tx.nDepositOp != DEPOSIT_OP_CLAIM))) {
            return state.DoS(100, false, REJECT_INVALID, "bad-deposit-colored-input");
        }
    }

    if (tx.nVersion == TRANSACTION_BILL_VERSION) {
        // Structure per op: ISSUE spends only plain coins; ENDORSE spends
        // exactly its bill's title; RETIRE / CLAIM spend exactly its bill's
        // escrow. The payload's nBillID must match the spent coin's tag.
        uint32_t nBillIDPayload = 0;
        if (tx.nBillOp == BILL_OP_ENDORSE) {
            BillEndorse endorse;
            if (!DecodeBillPayload(tx.vchBillPayload, endorse))
                return state.DoS(100, false, REJECT_INVALID, "bad-bill-endorse-payload");
            nBillIDPayload = endorse.nBillID;
            if (nBillTitleIn != 1 || nBillEscrowIn != 0)
                return state.DoS(100, false, REJECT_INVALID, "bad-bill-endorse-inputs");
        }
        else if (tx.nBillOp == BILL_OP_RETIRE) {
            BillRetire retire;
            if (!DecodeBillPayload(tx.vchBillPayload, retire))
                return state.DoS(100, false, REJECT_INVALID, "bad-bill-retire-payload");
            nBillIDPayload = retire.nBillID;
            if (nBillTitleIn != 0 || nBillEscrowIn != 1)
                return state.DoS(100, false, REJECT_INVALID, "bad-bill-retire-inputs");
        }
        else if (tx.nBillOp == BILL_OP_CLAIM) {
            BillClaim claim;
            if (!DecodeBillPayload(tx.vchBillPayload, claim))
                return state.DoS(100, false, REJECT_INVALID, "bad-bill-claim-payload");
            nBillIDPayload = claim.nBillID;
            if (nBillTitleIn != 0 || nBillEscrowIn != 1)
                return state.DoS(100, false, REJECT_INVALID, "bad-bill-claim-inputs");
        }
        else if (tx.nBillOp == BILL_OP_DISCOUNT) {
            BillDiscount d;
            if (!DecodeBillPayload(tx.vchBillPayload, d))
                return state.DoS(100, false, REJECT_INVALID, "bad-bill-discount-payload");
            nBillIDPayload = d.nBillID;
            // A discount takes the title and plain house funding, nothing else:
            // the consideration is MINTED in this same transaction, never spent.
            // No fNote coin is spent, so the note guard above (which rejects
            // every v11 note spend but repay in kind's, ops 9 and 10, as
            // "bad-txns-spend-note-coin") needs no carve-out for it.
            if (nBillTitleIn != 1 || nBillEscrowIn != 0)
                return state.DoS(100, false, REJECT_INVALID, "bad-bill-discount-inputs");
        }
        else if (tx.nBillOp == BILL_OP_RECOURSE) {
            // RECOURSE spends NO tagged coin at all - the payer pays the holder
            // out of plain value, which is exactly what makes it work against an
            // uncooperative holder. nBillIDIn is therefore 0, and nBillIDPayload
            // is deliberately LEFT at 0: assigning the payload's bill id here
            // would make the shared id-match below reject every single recourse.
            if (nBillTitleIn != 0 || nBillEscrowIn != 0)
                return state.DoS(100, false, REJECT_INVALID, "bad-bill-recourse-inputs");
        }
        else if (tx.nBillOp == BILL_OP_HRETIRE) {
            BillHRetire h;
            if (!DecodeBillPayload(tx.vchBillPayload, h))
                return state.DoS(100, false, REJECT_INVALID, "bad-bill-hretire-payload");
            nBillIDPayload = h.nBillID;
            if (nBillTitleIn != 0 || nBillEscrowIn != 1)
                return state.DoS(100, false, REJECT_INVALID, "bad-bill-hretire-inputs");
        }
        else if (tx.nBillOp == BILL_OP_HRETIRE_NOTES) {
            // fHaveHRetireNotes is the same decode; failing it means no note input was admitted above.
            if (!fHaveHRetireNotes)
                return state.DoS(100, false, REJECT_INVALID, "bad-bill-hretirenotes-payload");
            nBillIDPayload = hretireNotes.nBillID;
            if (nBillTitleIn != 0 || nBillEscrowIn != 1)
                return state.DoS(100, false, REJECT_INVALID, "bad-bill-hretirenotes-inputs");
            // The burn the payload declares is exactly the notes spent: the contextual check and the house's
            // nMintedUnits move by nUnitsBurned, so this pin is what ties the counter to real coins.
            if (nHRetireNoteIn == 0 || nHRetireUnitsIn != hretireNotes.nUnitsBurned)
                return state.DoS(100, false, REJECT_INVALID, "bad-bill-hretirenotes-burn-mismatch");
        }
        else if (tx.nBillOp == BILL_OP_HRETIRE_ESCROW) {
            // Op 9's structure with the notes optional - any notes spent are exactly the units declared.
            if (!fHaveHRetireNotes)
                return state.DoS(100, false, REJECT_INVALID, "bad-bill-hretireescrow-payload");
            nBillIDPayload = hretireNotes.nBillID;
            if (nBillTitleIn != 0 || nBillEscrowIn != 1)
                return state.DoS(100, false, REJECT_INVALID, "bad-bill-hretireescrow-inputs");
            if (nHRetireUnitsIn != hretireNotes.nUnitsBurned || (nHRetireNoteIn == 0) != (hretireNotes.nUnitsBurned == 0))
                return state.DoS(100, false, REJECT_INVALID, "bad-bill-hretireescrow-burn-mismatch");
        }
        else if (tx.nBillOp == BILL_OP_HCLAIM_ESCROW) {
            // Exactly the bill's escrow (plus the submitter's plain fee coins).
            BillHClaimEscrow h;
            if (!DecodeBillPayload(tx.vchBillPayload, h))
                return state.DoS(100, false, REJECT_INVALID, "bad-bill-hclaimescrow-payload");
            nBillIDPayload = h.nBillID;
            if (nBillTitleIn != 0 || nBillEscrowIn != 1)
                return state.DoS(100, false, REJECT_INVALID, "bad-bill-hclaimescrow-inputs");
        }
        else if (tx.nBillOp == BILL_OP_HCLAIM) {
            BillHClaim h;
            if (!DecodeBillPayload(tx.vchBillPayload, h))
                return state.DoS(100, false, REJECT_INVALID, "bad-bill-hclaim-payload");
            nBillIDPayload = h.nBillID;
            if (nBillTitleIn != 0 || nBillEscrowIn != 1)
                return state.DoS(100, false, REJECT_INVALID, "bad-bill-hclaim-inputs");
        }
        else if (tx.nBillOp == BILL_OP_ISSUE) {
            if (nBillTitleIn != 0 || nBillEscrowIn != 0)
                return state.DoS(100, false, REJECT_INVALID, "bad-bill-issue-inputs");
        }
        else if (tx.nBillOp == BILL_OP_TITLE_RELEASE) {
            // Exactly one title (and plain coins); its tag must name the payload's bill (the shared id match below).
            BillTitleRelease r;
            if (!DecodeBillPayload(tx.vchBillPayload, r))
                return state.DoS(100, false, REJECT_INVALID, "bad-bill-titlerelease-payload");
            nBillIDPayload = r.nBillID;
            if (nBillTitleIn != 1 || nBillEscrowIn != 0)
                return state.DoS(100, false, REJECT_INVALID, "bad-bill-titlerelease-inputs");
        }
        else {
            // Unreachable: CheckTransaction's shape gate rejects every op outside
            // 1..12 before an input is ever looked at. Fail closed regardless -
            // an unhandled op here would otherwise skip the structure rules
            // entirely and be admitted on the id-match alone.
            return state.DoS(100, false, REJECT_INVALID, "bad-bill-op");
        }

        if (nBillIDPayload != nBillIDIn)
            return state.DoS(100, false, REJECT_INVALID, "bad-bill-input-id-mismatch");
    }

    if (tx.nVersion == TRANSACTION_HOUSE_VERSION) {
        // Structure per op: RECLAIM and RELEASE spend >= 1 of the house's
        // escrow coins, ESCROW_MERGE 2..MAX_HOUSE_ESCROW_MERGE_INPUTS, CLOSE
        // and (from the family rules' switch) WINDDOWN any number (plus plain
        // fee inputs); every other house op spends plain coins only. The payload's nHouseID must match the spent coins' tag;
        // the partner-index ownership check is contextual
        // (CheckHouseOperation).
        if (tx.nHouseOp == HOUSE_OP_RECLAIM) {
            HouseReclaim rec;
            if (!DecodeHousePayload(tx.vchHousePayload, rec))
                return state.DoS(100, false, REJECT_INVALID, "bad-house-reclaim-payload");
            if (nHouseEscrowIn == 0)
                return state.DoS(100, false, REJECT_INVALID, "bad-house-reclaim-inputs");
            if (rec.nHouseID != nHouseIDIn)
                return state.DoS(100, false, REJECT_INVALID, "bad-house-input-id-mismatch");
        } else if (tx.nHouseOp == HOUSE_OP_CLOSE) {
            // Every live escrow coin of the house (CheckHouseOperation checks none is missing); a house with
            // none left still closes, spending plain coins only.
            HouseClose cl;
            if (!DecodeHousePayload(tx.vchHousePayload, cl))
                return state.DoS(100, false, REJECT_INVALID, "bad-house-close-payload");
            if (nHouseEscrowIn != 0 && cl.nHouseID != nHouseIDIn)
                return state.DoS(100, false, REJECT_INVALID, "bad-house-input-id-mismatch");
        } else if (tx.nHouseOp == HOUSE_OP_ESCROW_MERGE) {
            // 2..500 of the house's escrow coins (list membership is contextual), plus plain fee coins.
            HouseEscrowMerge m;
            if (!DecodeHousePayload(tx.vchHousePayload, m))
                return state.DoS(100, false, REJECT_INVALID, "bad-house-merge-payload");
            if (nHouseEscrowIn < 2 || nHouseEscrowIn > MAX_HOUSE_ESCROW_MERGE_INPUTS)
                return state.DoS(100, false, REJECT_INVALID, "bad-house-merge-inputs");
            if (m.nHouseID != nHouseIDIn)
                return state.DoS(100, false, REJECT_INVALID, "bad-house-input-id-mismatch");
        } else if (tx.nHouseOp == HOUSE_OP_RELEASE) {
            HouseRelease rel;
            if (!DecodeHousePayload(tx.vchHousePayload, rel))
                return state.DoS(100, false, REJECT_INVALID, "bad-house-release-payload");
            if (nHouseEscrowIn == 0)
                return state.DoS(100, false, REJECT_INVALID, "bad-house-release-inputs");
            if (rel.nHouseID != nHouseIDIn)
                return state.DoS(100, false, REJECT_INVALID, "bad-house-input-id-mismatch");
        } else if (tx.nHouseOp == HOUSE_OP_WINDDOWN && nHouseEscrowIn != 0) {
            // Its escrow inputs (the two lists) reach here only from the family rules' switch: the spend guard above
            // refuses them below it. They are the payload's house's, as CLOSE's are; the contextual check takes the
            // list membership and the pledges.
            HouseWinddown wd;
            if (!DecodeHousePayload(tx.vchHousePayload, wd))
                return state.DoS(100, false, REJECT_INVALID, "bad-house-winddown-payload");
            if (wd.nHouseID != nHouseIDIn)
                return state.DoS(100, false, REJECT_INVALID, "bad-house-input-id-mismatch");
        } else {
            if (nHouseEscrowIn != 0)
                return state.DoS(100, false, REJECT_INVALID, "bad-house-op-spends-escrow");
        }
    }

    if (tx.nVersion == TRANSACTION_NOTE_VERSION) {
        // Structure + unit accounting (cheap). The ECDSA auth, the house
        // status/cap, and the nMintedUnits delta are contextual (CheckNoteOperation).
        if (tx.nNoteOp == NOTE_OP_MINT) {
            // A mint creates supply from plain fee inputs; it must not spend notes.
            if (nNoteIn != 0)
                return state.DoS(100, false, REJECT_INVALID, "bad-note-mint-spends-note");
        }
        else if (tx.nNoteOp == NOTE_OP_TRANSFER) {
            NoteTransfer x;
            if (!DecodeNotePayload(tx.vchNotePayload, x))
                return state.DoS(100, false, REJECT_INVALID, "bad-note-transfer-payload");
            if (nNoteIn == 0)
                return state.DoS(100, false, REJECT_INVALID, "bad-note-transfer-inputs");
            if (x.nHouseID != nNoteHouseIn)
                return state.DoS(100, false, REJECT_INVALID, "bad-note-input-house-mismatch");
            // The payload's demand height must be the one the spent notes
            // actually carry: AddCoins tags the new outputs from the PAYLOAD
            // (self-contained, so connect == rollforward), so a lie here would
            // mint or destroy an interest claim.
            if (x.nDemandHeight != nDemandHeightIn)
                return state.DoS(100, false, REJECT_INVALID, "bad-note-transfer-demand-mismatch");
            // A PRE-AUTHORISED demanded note is NOT transferable, and this
            // is load-bearing rather than conservative. The pre-auth binds a
            // payout SCRIPT that the house is later forced to pay; if the coin
            // could move, the new holder would own a claim the house discharges
            // to the OLD holder's script - the house pays, the protest clears,
            // and the wrong party is paid. An ordinary demanded note (demanded
            // while the house was Deferred) stays transferable: that secondary
            // exit is deliberate.
            if (NoteDemandIsPreAuth(nDemandHeightIn))
                return state.DoS(100, false, REJECT_INVALID, "bad-note-transfer-preauth");
            // Conservation: no minting via transfer. Out-units == in-units.
            uint64_t out = 0;
            if (!SumNoteUnits(x.vUnits, out))
                return state.DoS(100, false, REJECT_INVALID, "bad-note-transfer-units");
            if (out != nNoteUnitsIn)
                return state.DoS(100, false, REJECT_INVALID, "bad-note-transfer-conservation");
        }
        else if (tx.nNoteOp == NOTE_OP_DEMAND) {
            NoteDemand d;
            if (!DecodeNotePayload(tx.vchNotePayload, d))
                return state.DoS(100, false, REJECT_INVALID, "bad-note-demand-payload");
            if (nNoteIn == 0)
                return state.DoS(100, false, REJECT_INVALID, "bad-note-demand-inputs");
            if (d.nHouseID != nNoteHouseIn)
                return state.DoS(100, false, REJECT_INVALID, "bad-note-input-house-mismatch");
            // Demanding an already-demanded note would silently RESET its
            // clock, throwing away accrued interest.
            //
            // EXACTLY ONE transition is carved out: a plain demanded
            // note may be UPGRADED to pre-auth, keeping its ORIGINAL height. It
            // exists to close the RELEASE hole - a recovered house takes its
            // till back with no queue-cleared precondition, so a Deferred-era
            // queue (whose demands carry no pre-auth) could otherwise be
            // stonewalled with no protest path. The carve-out is safe for the
            // reason the original guard exists: it strictly ADDS house-side
            // obligation and takes nothing from the holder, and the clock is
            // PRESERVED, not reset - which the height equality below enforces.
            const bool fUpgrade = (nDemandHeightIn != 0) && d.fPreAuth &&
                                  !NoteDemandIsPreAuth(nDemandHeightIn);
            if (nDemandHeightIn != 0 && !fUpgrade)
                return state.DoS(100, false, REJECT_INVALID, "bad-note-demand-already-demanded");
            if (fUpgrade && NoteDemandHeightOf(nDemandHeightIn) == 0)
                return state.DoS(100, false, REJECT_INVALID, "bad-note-demand-upgrade-height");
            // The payload's prior-height claim must be EXACTLY what the spent
            // coins carry on an upgrade, and absent on a fresh demand - it is
            // what AddCoins re-stamps, so an unchecked value would let an
            // upgrade back-date its own clock and mint interest.
            if (fUpgrade) {
                if (!NoteDemandTermsPinned(d, nDemandHeightIn, state))   // CheckDemandTermsPinned
                    return false;
                // A plain demand is the option clause's queue (it only
                // exists at Deferred), so its upgrade must keep accruing from the
                // demand: the re-issue carries the QUEUE marker. Mode 1 here would
                // silently move the clock's start to window lapse.
                if (d.fPreAuth != NOTE_DEMAND_MODE_PREAUTH_QUEUE)
                    return state.DoS(100, false, REJECT_INVALID, "bad-note-demand-upgrade-mode");
            } else if (d.nPriorDemandHeight != 0) {
                return state.DoS(100, false, REJECT_INVALID, "bad-note-demand-prior-unexpected");
            }
            if (nHouseEscrowIn != 0)
                return state.DoS(100, false, REJECT_INVALID, "bad-note-op-spends-escrow");
            // The notes are re-issued, not surrendered: units conserved exactly.
            uint64_t out = 0;
            if (!SumNoteUnits(d.vUnits, out))
                return state.DoS(100, false, REJECT_INVALID, "bad-note-demand-units");
            if (out != nNoteUnitsIn)
                return state.DoS(100, false, REJECT_INVALID, "bad-note-demand-conservation");
        }
        else if (tx.nNoteOp == NOTE_OP_PROTEST) {
            NoteProtest pro;
            if (!DecodeNotePayload(tx.vchNotePayload, pro))
                return state.DoS(100, false, REJECT_INVALID, "bad-note-protest-payload");
            if (nNoteIn == 0)
                return state.DoS(100, false, REJECT_INVALID, "bad-note-protest-inputs");
            if (pro.nHouseID != nNoteHouseIn)
                return state.DoS(100, false, REJECT_INVALID, "bad-note-input-house-mismatch");
            // Only a PRE-AUTHORISED demand can be protested. That is the whole
            // justice of the teeth: the house can discharge a pre-auth demand
            // ALONE, so "it went stale" has exactly one meaning - the house
            // chose not to pay. A plain demand would let a holder withhold
            // their redeem signature and then protest an innocent house.
            if (!NoteDemandIsPreAuth(nDemandHeightIn))
                return state.DoS(100, false, REJECT_INVALID, "bad-note-protest-not-preauth");
            // A coin already carrying the PROTESTED marker has had its protest:
            // the marker is what keys nProtestOpen's decrement, so a second
            // protest of the same coin would inflate the counter and freeze the
            // insolvency clock's clear. Per-coin idempotence, for free.
            if (NoteDemandIsProtested(nDemandHeightIn))
                return state.DoS(100, false, REJECT_INVALID, "bad-note-protest-already");
            if (nHouseEscrowIn != 0)
                return state.DoS(100, false, REJECT_INVALID, "bad-note-op-spends-escrow");
            // Re-issued unchanged: units conserved exactly, and the tag (height
            // AND pre-auth bit) is preserved by AddCoins from the payload - a
            // protest must not become a way to alter the claim it asserts.
            uint64_t out = 0;
            if (!SumNoteUnits(pro.vUnits, out))
                return state.DoS(100, false, REJECT_INVALID, "bad-note-protest-units");
            if (out != nNoteUnitsIn)
                return state.DoS(100, false, REJECT_INVALID, "bad-note-protest-conservation");
            // The re-issue carries the input tag PLUS the protested marker -
            // that is the one bit a protest is allowed to change, and the only
            // way a later discharge can know it is retiring this protest.
            if (!NoteProtestTermsPinned(pro, nDemandHeightIn, state))   // CheckDemandTermsPinned
                return false;
        }
        else if (tx.nNoteOp == NOTE_OP_SWAP) {
            // The holder hands in undemanded notes of one house, all of them (no note outputs), exactly the payload's
            // units; they become the house's pending-swap liability (GOLD_B.md §4).
            NoteSwap s;
            if (!DecodeNotePayload(tx.vchNotePayload, s))
                return state.DoS(100, false, REJECT_INVALID, "bad-note-swap-payload");
            if (nNoteIn == 0 || s.nHouseID != nNoteHouseIn || nNoteUnitsIn != s.nUnits)
                return state.DoS(100, false, REJECT_INVALID, "bad-note-swap-inputs");
            if (nDemandHeightIn != 0)
                return state.DoS(100, false, REJECT_INVALID, "bad-note-swap-demanded");
            if (nHouseEscrowIn != 0)
                return state.DoS(100, false, REJECT_INVALID, "bad-note-swap-spends-escrow");
        }
        else if (tx.nNoteOp == NOTE_OP_SWAP_DONE || tx.nNoteOp == NOTE_OP_SWAP_PAY || tx.nNoteOp == NOTE_OP_SWAP_PROTEST ||
                 tx.nNoteOp == NOTE_OP_SWAP_EXPIRE) {
            // None of the four spends notes or escrow, and none pays into a house escrow or the noteholders' fund -
            // such an output would enter the UTXO set untagged, an anyone-can-spend coin.
            if (nNoteIn != 0 || nHouseEscrowIn != 0)
                return state.DoS(100, false, REJECT_INVALID, "bad-note-swap-inputs");
            for (const CTxOut& o : tx.vout)
                if (IsHouseEscrowScript(o.scriptPubKey) || IsMutualFundScript(o.scriptPubKey))
                    return state.DoS(100, false, REJECT_INVALID, "bad-note-swap-stray-escrow");
        }
        else if (tx.nNoteOp == NOTE_OP_SWAP_CLAIM) {
            // The waterfall: no notes in; escrow of the claimed house only (the entitlement bound is contextual).
            NoteSwapClaim c;
            if (!DecodeNotePayload(tx.vchNotePayload, c))
                return state.DoS(100, false, REJECT_INVALID, "bad-note-swap-claim-payload");
            if (nNoteIn != 0 || nHouseEscrowIn == 0 || nHouseIDIn != c.nHouseID)
                return state.DoS(100, false, REJECT_INVALID, "bad-note-swap-claim-inputs");
        }
        else if (tx.nNoteOp == NOTE_OP_REDEEM) {
            NoteRedeem r;
            if (!DecodeNotePayload(tx.vchNotePayload, r))
                return state.DoS(100, false, REJECT_INVALID, "bad-note-redeem-payload");
            if (nNoteIn == 0)
                return state.DoS(100, false, REJECT_INVALID, "bad-note-redeem-inputs");
            if (r.nHouseID != nNoteHouseIn)
                return state.DoS(100, false, REJECT_INVALID, "bad-note-input-house-mismatch");
            // A DISCHARGE may burn only PRE-AUTH demanded coins: it executes a
            // standing authorisation, and only those coins carry one. (The
            // uniformity rule above makes this one check cover every input.)
            // The converse - a plain redeem OF pre-auth coins - stays legal:
            // the holder cooperating voluntarily, with their fresh payload
            // signature; the discharge variant is additive, never exclusive.
            if (r.fPreAuthDischarge && !NoteDemandIsPreAuth(nDemandHeightIn))
                return state.DoS(100, false, REJECT_INVALID, "bad-note-redeem-discharge-not-preauth");
            // Each entry burns at least one coin of its demand (the coin loop pinned every coin to its entry), so an
            // entry's signature check always comes with an input of its own.
            for (const uint32_t n : vDischargeCoins) {
                if (n == 0)
                    return state.DoS(100, false, REJECT_INVALID, "bad-note-redeem-discharge-entry-unused");
            }
            // A redeem never touches escrow - the house pays from its own till
            if (nHouseEscrowIn != 0)
                return state.DoS(100, false, REJECT_INVALID, "bad-note-redeem-spends-escrow");
            // The U-unit burn = nNoteUnitsIn; the holder authorizes the exact
            // outputs by signing hashOutputs (CheckNoteOperation), so the payout
            // amount is their signed choice - no separate consensus floor.
        }
        else if (tx.nNoteOp == NOTE_OP_CLAIM) {
            NoteClaim c;
            if (!DecodeNotePayload(tx.vchNotePayload, c))
                return state.DoS(100, false, REJECT_INVALID, "bad-note-claim-payload");
            if (nNoteIn == 0)
                return state.DoS(100, false, REJECT_INVALID, "bad-note-claim-inputs");
            if (c.nHouseID != nNoteHouseIn)
                return state.DoS(100, false, REJECT_INVALID, "bad-note-input-house-mismatch");
            // Any escrow spent must belong to the SAME house being claimed
            if (nHouseEscrowIn != 0 && nHouseIDIn != c.nHouseID)
                return state.DoS(100, false, REJECT_INVALID, "bad-note-claim-escrow-mismatch");
            // The pro-rata entitlement bound (escrowIn - escrowChange <=
            // min(U, U*pot/units)) is contextual - it needs the insolvency
            // snapshot from the house record. (MINT / TRANSFER spending
            // escrow is already rejected by the coin-loop guard above.)
        }
        else if (tx.nNoteOp == NOTE_OP_CLAIM_REGISTER) {
            // D-2026-12-24-4: one or more notes of the payload's house, every one on the holder's key (pinned above).
            // The house escrow guard above refuses any escrow input.
            FailedClaimRegister r;
            if (!DecodeNotePayload(tx.vchNotePayload, r))
                return state.DoS(100, false, REJECT_INVALID, "bad-claim-register-payload");
            if (nNoteIn == 0)
                return state.DoS(100, false, REJECT_INVALID, "bad-claim-register-inputs");
            if (r.nHouseID != nNoteHouseIn)
                return state.DoS(100, false, REJECT_INVALID, "bad-note-input-house-mismatch");
        }
        else if (tx.nNoteOp == NOTE_OP_CLAIM_COLLECT) {
            // D-2026-12-24-4: a failed-house COLLECT spends no notes (the coin-loop guard already refuses them; this
            // names the reason), and only its own house's escrow.
            if (nNoteIn != 0)
                return state.DoS(100, false, REJECT_INVALID, "bad-note-collect-spends-note");
            if (nHouseEscrowIn != 0) {
                FailedClaimCollect c;
                if (!DecodeNotePayload(tx.vchNotePayload, c))
                    return state.DoS(100, false, REJECT_INVALID, "bad-note-collect-payload");
                if (nHouseIDIn != c.nHouseID)
                    return state.DoS(100, false, REJECT_INVALID, "bad-note-collect-escrow-mismatch");
            }
        }
        else if (tx.nNoteOp == NOTE_OP_LOCK) {
            // The token MINT RECORD. The status / members-only / approver
            // checks and the nTokenUnits delta are contextual (CheckNoteOperation).
            NoteLock l;
            if (!DecodeNotePayload(tx.vchNotePayload, l))
                return state.DoS(100, false, REJECT_INVALID, "bad-note-lock-payload");
            if (nNoteIn == 0)
                return state.DoS(100, false, REJECT_INVALID, "bad-note-lock-inputs");
            if (l.nHouseID != nNoteHouseIn)
                return state.DoS(100, false, REJECT_INVALID, "bad-note-input-house-mismatch");
            // Only plain par notes become token backing: a demanded note carries
            // an interest clock (and a pre-auth one a standing payout) that a
            // bearer token cannot carry. The uniformity rule above makes this
            // one check cover every input; with tag 0 the holder pin above has
            // already held each input to the holder's plain P2PKH.
            if (nDemandHeightIn != 0)
                return state.DoS(100, false, REJECT_INVALID, "bad-note-lock-demanded");
            if (nHouseEscrowIn != 0)
                return state.DoS(100, false, REJECT_INVALID, "bad-note-op-spends-escrow");
            // Conservation: in = locked + change, exactly.
            uint64_t nChange = 0;
            if (!l.vChangeUnits.empty() && !SumNoteUnits(l.vChangeUnits, nChange))
                return state.DoS(100, false, REJECT_INVALID, "bad-note-lock-change-units");
            if (l.nUnits > (uint64_t)MAX_MONEY - nChange || l.nUnits + nChange != nNoteUnitsIn)
                return state.DoS(100, false, REJECT_INVALID, "bad-note-lock-conservation");
            // Change goes back to the holder only: a lock must not double as a
            // transfer to someone else.
            for (size_t i = 0; i < l.vChangeUnits.size(); i++) {
                if (!fHaveExpectedNote || tx.vout[i].scriptPubKey != expectedNoteScript)
                    return state.DoS(100, false, REJECT_INVALID, "bad-note-lock-change-not-holder");
            }
        }
        else if (tx.nNoteOp == NOTE_OP_UNLOCK) {
            // The token BURN RECORD: backing returns as NEW note coins from
            // plain fee inputs; it must not spend notes (the coin-loop guard
            // already rejects it - this names the reason, like MINT).
            if (nNoteIn != 0)
                return state.DoS(100, false, REJECT_INVALID, "bad-note-unlock-spends-note");
        }
        else if (IsTokenClaimOp(tx.nNoteOp)) {
            // Token claim ops spend no notes (the coin-loop guard already refuses them); only a COLLECT
            // spends escrow, and only its own house's.
            if (nNoteIn != 0)
                return state.DoS(100, false, REJECT_INVALID, "bad-token-op-spends-note");
            if (tx.nNoteOp != NOTE_OP_TOKEN_COLLECT) {
                if (nHouseEscrowIn != 0)
                    return state.DoS(100, false, REJECT_INVALID, "bad-note-op-spends-escrow");
            } else if (nHouseEscrowIn != 0) {
                NoteTokenCollect c;
                if (!DecodeNotePayload(tx.vchNotePayload, c))
                    return state.DoS(100, false, REJECT_INVALID, "bad-token-collect-payload");
                if (nHouseIDIn != c.nHouseID)
                    return state.DoS(100, false, REJECT_INVALID, "bad-token-collect-escrow-mismatch");
            }
        }
    }

    if (tx.nVersion == TRANSACTION_DEPOSIT_VERSION) {
        // Structure per op. The ECDSA auth, the house status/cap, the maturity /
        // interest-floor / subordinated-entitlement checks are contextual
        // (CheckDepositOperation).
        if (tx.nDepositOp == DEPOSIT_OP_ORIGINATE) {
            // Originates receipts from plain fee/funding inputs; spends no receipt
            // and no escrow.
            if (nDepositIn != 0)
                return state.DoS(100, false, REJECT_INVALID, "bad-deposit-originate-spends-receipt");
            if (nHouseEscrowIn != 0)
                return state.DoS(100, false, REJECT_INVALID, "bad-deposit-op-spends-escrow");
        }
        else if (tx.nDepositOp == DEPOSIT_OP_TRANSFER) {
            DepositTransfer x;
            if (!DecodeDepositPayload(tx.vchDepositPayload, x))
                return state.DoS(100, false, REJECT_INVALID, "bad-deposit-transfer-payload");
            // Exactly one WHOLE receipt reassigned (no split/merge).
            if (nDepositIn != 1)
                return state.DoS(100, false, REJECT_INVALID, "bad-deposit-transfer-inputs");
            if (x.nHouseID != nDepositHouseIn)
                return state.DoS(100, false, REJECT_INVALID, "bad-deposit-input-house-mismatch");
            if (nHouseEscrowIn != 0)
                return state.DoS(100, false, REJECT_INVALID, "bad-deposit-op-spends-escrow");
        }
        else if (tx.nDepositOp == DEPOSIT_OP_WITHDRAW) {
            DepositWithdraw w;
            if (!DecodeDepositPayload(tx.vchDepositPayload, w))
                return state.DoS(100, false, REJECT_INVALID, "bad-deposit-withdraw-payload");
            // Burns exactly one receipt; the house funds the payout from its own
            // plain inputs (never escrow - a term claim is not a waterfall claim).
            if (nDepositIn != 1)
                return state.DoS(100, false, REJECT_INVALID, "bad-deposit-withdraw-inputs");
            if (w.nHouseID != nDepositHouseIn)
                return state.DoS(100, false, REJECT_INVALID, "bad-deposit-input-house-mismatch");
            if (nHouseEscrowIn != 0)
                return state.DoS(100, false, REJECT_INVALID, "bad-deposit-op-spends-escrow");
        }
        else if (tx.nDepositOp == DEPOSIT_OP_DEMAND || tx.nDepositOp == DEPOSIT_OP_PROTEST ||
                 tx.nDepositOp == DEPOSIT_OP_DISCHARGE) {
            // Exactly one receipt (the pins above applied to it) - a DISCHARGE: one per entry - never escrow; the
            // payload's house is its.
            uint32_t nPayloadHouse = 0;
            size_t nReceipts = 1;
            if (tx.nDepositOp == DEPOSIT_OP_DEMAND && fDepositDemandOp) nPayloadHouse = depositDemand.nHouseID;
            else if (tx.nDepositOp == DEPOSIT_OP_PROTEST && fDepositProtestOp) nPayloadHouse = depositProtest.nHouseID;
            else {
                DepositDischarge dc;
                if (DecodeDepositPayload(tx.vchDepositPayload, dc)) {
                    nPayloadHouse = dc.nHouseID;
                    nReceipts = dc.vEntries.size();
                }
            }
            if (nPayloadHouse == 0)
                return state.DoS(100, false, REJECT_INVALID, "bad-deposit-payload");
            if (nDepositIn != nReceipts)
                return state.DoS(100, false, REJECT_INVALID, "bad-deposit-demand-inputs");
            if (nPayloadHouse != nDepositHouseIn)
                return state.DoS(100, false, REJECT_INVALID, "bad-deposit-input-house-mismatch");
            if (nHouseEscrowIn != 0)
                return state.DoS(100, false, REJECT_INVALID, "bad-deposit-op-spends-escrow");
        }
        else if (tx.nDepositOp == DEPOSIT_OP_CLAIM) {
            DepositClaim c;
            if (!DecodeDepositPayload(tx.vchDepositPayload, c))
                return state.DoS(100, false, REJECT_INVALID, "bad-deposit-claim-payload");
            // Burns exactly one receipt and pays the subordinated tranche from the
            // escrow pot; any escrow spent must belong to the same house.
            if (nDepositIn != 1)
                return state.DoS(100, false, REJECT_INVALID, "bad-deposit-claim-inputs");
            if (c.nHouseID != nDepositHouseIn)
                return state.DoS(100, false, REJECT_INVALID, "bad-deposit-input-house-mismatch");
            if (nHouseEscrowIn != 0 && nHouseIDIn != c.nHouseID)
                return state.DoS(100, false, REJECT_INVALID, "bad-deposit-claim-escrow-mismatch");
        }
        else if (tx.nDepositOp == DEPOSIT_OP_CLAIM_REGISTER) {
            // D-2026-12-24-4: exactly one receipt of the payload's house, on the holder's key (pinned above); a
            // demanded one too, as CLAIM takes. The house escrow guard above refuses any escrow input.
            FailedClaimRegister r;
            if (!DecodeDepositPayload(tx.vchDepositPayload, r))
                return state.DoS(100, false, REJECT_INVALID, "bad-deposit-claim-register-payload");
            if (nDepositIn != 1)
                return state.DoS(100, false, REJECT_INVALID, "bad-deposit-claim-register-inputs");
            if (r.nHouseID != nDepositHouseIn)
                return state.DoS(100, false, REJECT_INVALID, "bad-deposit-input-house-mismatch");
        }
    }

    if (tx.nVersion == TRANSACTION_POOL_VERSION) {
        // Structure + conservation per op (cheap; the ECDSA auth, the priors-
        // vs-CPool equality, the swap formula and the house checks are
        // contextual in CheckPoolOperation). The load-bearing invariant here:
        // NO pool op mints or burns note-units but RETIRE, which burns the
        // floor's - every unit entering or leaving custody is accounted
        // against the trader/provider inputs.
        if (tx.nPoolOp == POOL_OP_CREATE) {
            PoolCreate create;
            if (!DecodePoolPayload(tx.vchPoolPayload, create))
                return state.DoS(100, false, REJECT_INVALID, "bad-pool-create-payload");
            // A CREATE builds the escrow pair fresh: no pool coins, no LP coins.
            if (nPoolNoteEscrowIn != 0 || nPoolBtxEscrowIn != 0)
                return state.DoS(100, false, REJECT_INVALID, "bad-pool-create-spends-escrow");
            if (nLpIn != 0)
                return state.DoS(100, false, REJECT_INVALID, "bad-pool-create-spends-lp");
            // Conservation: the creator's notes fund the seed exactly.
            if (nNoteIn == 0 || nNoteHouseIn != create.nPoolID)
                return state.DoS(100, false, REJECT_INVALID, "bad-pool-note-house-mismatch");
            if (nNoteUnitsIn != create.nInitNoteUnits + create.nNoteChangeUnits)
                return state.DoS(100, false, REJECT_INVALID, "bad-pool-create-conservation");
        }
        else if (tx.nPoolOp == POOL_OP_ADD_LIQ) {
            PoolAddLiq add;
            if (!DecodePoolPayload(tx.vchPoolPayload, add))
                return state.DoS(100, false, REJECT_INVALID, "bad-pool-add-payload");
            if (nPoolNoteEscrowIn != 1 || nPoolBtxEscrowIn != 1)
                return state.DoS(100, false, REJECT_INVALID, "bad-pool-escrow-inputs");
            if (nPoolEscrowIDIn != add.nPoolID)
                return state.DoS(100, false, REJECT_INVALID, "bad-pool-input-id-mismatch");
            // The spent custody coin must carry exactly the declared prior X
            // (belt-and-braces with the contextual CPool equality).
            if (nPoolEscrowNoteUnitsIn != add.nPriorNoteReserve)
                return state.DoS(100, false, REJECT_INVALID, "bad-pool-prior-mismatch");
            if (nLpIn != 0)
                return state.DoS(100, false, REJECT_INVALID, "bad-pool-add-spends-lp");
            if (nNoteIn == 0 || nNoteHouseIn != add.nPoolID)
                return state.DoS(100, false, REJECT_INVALID, "bad-pool-note-house-mismatch");
            if (nNoteUnitsIn != add.nAddNoteUnits + add.nNoteChangeUnits)
                return state.DoS(100, false, REJECT_INVALID, "bad-pool-add-conservation");
        }
        else if (tx.nPoolOp == POOL_OP_REMOVE_LIQ) {
            PoolRemoveLiq rem;
            if (!DecodePoolPayload(tx.vchPoolPayload, rem))
                return state.DoS(100, false, REJECT_INVALID, "bad-pool-remove-payload");
            if (nPoolNoteEscrowIn != 1 || nPoolBtxEscrowIn != 1)
                return state.DoS(100, false, REJECT_INVALID, "bad-pool-escrow-inputs");
            if (nPoolEscrowIDIn != rem.nPoolID)
                return state.DoS(100, false, REJECT_INVALID, "bad-pool-input-id-mismatch");
            if (nPoolEscrowNoteUnitsIn != rem.nPriorNoteReserve)
                return state.DoS(100, false, REJECT_INVALID, "bad-pool-prior-mismatch");
            // A remove burns LP shares against custody only - no trader notes.
            if (nNoteIn != 0)
                return state.DoS(100, false, REJECT_INVALID, "bad-pool-remove-note-inputs");
            if (nLpIn == 0)
                return state.DoS(100, false, REJECT_INVALID, "bad-pool-remove-lp-inputs");
            if (nLpPoolIDIn != rem.nPoolID)
                return state.DoS(100, false, REJECT_INVALID, "bad-pool-lp-id-mismatch");
            // LP conservation: burned + change == spent (no share minting).
            if (nLpUnitsIn != rem.nBurnLp + rem.nLpChangeUnits)
                return state.DoS(100, false, REJECT_INVALID, "bad-pool-remove-lp-conservation");
        }
        else if (tx.nPoolOp == POOL_OP_SWAP) {
            PoolSwap swap;
            if (!DecodePoolPayload(tx.vchPoolPayload, swap))
                return state.DoS(100, false, REJECT_INVALID, "bad-pool-swap-payload");
            if (nPoolNoteEscrowIn != 1 || nPoolBtxEscrowIn != 1)
                return state.DoS(100, false, REJECT_INVALID, "bad-pool-escrow-inputs");
            if (nPoolEscrowIDIn != swap.nPoolID)
                return state.DoS(100, false, REJECT_INVALID, "bad-pool-input-id-mismatch");
            if (nPoolEscrowNoteUnitsIn != swap.nPriorNoteReserve)
                return state.DoS(100, false, REJECT_INVALID, "bad-pool-prior-mismatch");
            if (nLpIn != 0)
                return state.DoS(100, false, REJECT_INVALID, "bad-pool-swap-spends-lp");
            if (swap.nDirection == POOL_SWAP_NOTE_TO_BTX) {
                // The trader's notes fund the in-side exactly.
                if (nNoteIn == 0 || nNoteHouseIn != swap.nPoolID)
                    return state.DoS(100, false, REJECT_INVALID, "bad-pool-note-house-mismatch");
                if (nNoteUnitsIn != swap.nAmountIn + swap.nNoteChangeUnits)
                    return state.DoS(100, false, REJECT_INVALID, "bad-pool-swap-conservation");
            } else {
                // BTX->note: the trader funds with plain sats only.
                if (nNoteIn != 0)
                    return state.DoS(100, false, REJECT_INVALID, "bad-pool-swap-note-inputs");
            }
        }
        else if (tx.nPoolOp == POOL_OP_RETIRE) {
            PoolRetire ret;
            if (!DecodePoolPayload(tx.vchPoolPayload, ret))
                return state.DoS(100, false, REJECT_INVALID, "bad-pool-retire-payload");
            // RETIRE spends the custody pair ONLY: no LP inputs (the fLpShare
            // guard already rejects them - op 5 is not in its op set), no trader
            // notes (the fNote guard rejects them likewise). The spent note-side
            // custody coin must carry exactly the declared prior X (belt-and-
            // braces with the contextual CPool equality).
            if (nPoolNoteEscrowIn != 1 || nPoolBtxEscrowIn != 1)
                return state.DoS(100, false, REJECT_INVALID, "bad-pool-escrow-inputs");
            if (nPoolEscrowIDIn != ret.nPoolID)
                return state.DoS(100, false, REJECT_INVALID, "bad-pool-input-id-mismatch");
            if (nPoolEscrowNoteUnitsIn != ret.nPriorNoteReserve)
                return state.DoS(100, false, REJECT_INVALID, "bad-pool-prior-mismatch");
            if (nLpIn != 0)
                return state.DoS(100, false, REJECT_INVALID, "bad-pool-retire-spends-lp");
            if (nNoteIn != 0)
                return state.DoS(100, false, REJECT_INVALID, "bad-pool-retire-note-inputs");
        }
    }

    if (tx.nVersion == TRANSACTION_SETTLE_VERSION && fHaveSettle) {
        // Exact-sum bundles, all-or-nothing (no partial fills at consensus -
        // partiality happens BEFORE the op via TransferNote denomination
        // surgery). The positional block above already forced every bundle
        // slot to be a pure fNote coin of the right issuer on the right
        // presenter key; the sums close the loop: each side's spent units
        // must equal the declared (and quorum-signed) figure exactly. Burn-only
        // conservation is structural - v16 has no coin tagger, so no output
        // can re-issue a unit.
        if (nSettleUnitsAIn != settle.nUnitsANotes || nSettleUnitsBIn != settle.nUnitsBNotes)
            return state.DoS(100, false, REJECT_INVALID, "bad-settle-bundle-sum");
    }
    if (tx.nVersion == TRANSACTION_SETTLE_VERSION && fHaveSettleNet) {
        for (size_t k = 0; k < settleNet.vBundle.size(); k++) {
            if (vNetUnitsIn[k] != settleNet.vBundle[k].nUnits)
                return state.DoS(100, false, REJECT_INVALID, "bad-settle-bundle-sum");
        }
    }

    // BitAssets: the one colouring rule - same identity on every coloured
    // input, genesis spends nothing coloured, one control coin passed to
    // vout[0], exact units in the leading outputs, coloured coins only in
    // plain transfers. UpdateCoins and crash replay
    // compute the outputs' colour with this same function.
    {
        AssetTags assetTags;
        std::string strReason;
        if (!ComputeAssetTags(tx, vSpentCoins, assetTags, strReason))
            return state.DoS(100, false, REJECT_INVALID, strReason);
    }

    // Issued-token units are conserved per token, and move only where an annex states them.
    {
        std::string strReason;
        if (!CheckIssuedFlow(tx, vSpentCoins, strReason))
            return state.DoS(100, false, REJECT_INVALID, strReason);
    }

    const CAmount value_out = tx.GetValueOut();
    if (nValueIn < value_out) {
        return state.DoS(100, false, REJECT_INVALID, "bad-txns-in-belowout", false,
            strprintf("value in (%s) < value out (%s)", FormatMoney(nValueIn), FormatMoney(value_out)));
    }

    // Tally transaction fees
    const CAmount txfee_aux = nValueIn - value_out;
    if (!MoneyRange(txfee_aux)) {
        return state.DoS(100, false, REJECT_INVALID, "bad-txns-fee-outofrange");
    }
    // A failed-house claim registration's fee floor (D-2026-12-24-4: with its burn, the price of a registration).
    if (tx.nVersion == TRANSACTION_NOTE_VERSION && tx.nNoteOp == NOTE_OP_CLAIM_REGISTER &&
            txfee_aux < FAILED_CLAIM_REGISTER_FEE)
        return state.DoS(100, false, REJECT_INVALID, "bad-claim-register-fee-floor");
    if (tx.nVersion == TRANSACTION_DEPOSIT_VERSION && tx.nDepositOp == DEPOSIT_OP_CLAIM_REGISTER &&
            txfee_aux < FAILED_CLAIM_REGISTER_FEE)
        return state.DoS(100, false, REJECT_INVALID, "bad-deposit-claim-register-fee-floor");

    txfee = txfee_aux;
    return true;
}
