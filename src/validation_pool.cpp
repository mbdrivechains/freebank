// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2017 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <crypto/common.h>   // ReadLE32
#include <validation.h>
#include <miner.h>   // the inclusion log (7j)

#include <arith_uint256.h>
#include <asset.h>
#include <base58.h>
#include <bmmcache.h>
#include <chain.h>
#include <chainparams.h>
#include <checkpoints.h>
#include <checkqueue.h>
#include <creditbind.h>
#include <consensus/consensus.h>
#include <consensus/merkle.h>
#include <consensus/params.h>
#include <consensus/tx_verify.h>
#include <consensus/validation.h>
#include <consensus_ops.h>
#include <core_io.h>
#include <cuckoocache.h>
#include <hash.h>
#include <init.h>
#include <net.h>
#include <policy/fees.h>
#include <policy/policy.h>
#include <policy/rbf.h>
#include <policy/withdrawalbundle.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <random.h>
#include <reverse_iterator.h>
#include <script/script.h>
#include <script/sigcache.h>
#include <mainchainaddress.h>
#include <script/standard.h>
#include <bill.h>
#include <houserate.h>
#include <crypto/sha256.h>
#include <house.h>
#include <note.h>
#include <token.h>
#include <cashu.h>
#include <deposit.h>
#include <pool.h>
#include <settle.h>
#include <sidechainclient.h>
#include <l1client.h>

#include <functional>
#include <timedata.h>
#include <tinyformat.h>
#include <txdb.h>
#include <units.h>
#include <issued.h>
#include <txmempool.h>
#include <ui_interface.h>
#include <undo.h>
#include <util.h>
#include <utilmoneystr.h>
#include <utilstrencodings.h>
#include <validationinterface.h>
#include <warnings.h>

#include <future>
#include <unistd.h>   // _exit (-testcrashpoint)
#include <sstream>

#include <boost/algorithm/string/replace.hpp>
#include <boost/algorithm/string/join.hpp>
#include <boost/thread.hpp>
#include <boost/bind/placeholders.hpp>
#include <validation_credit.h>

/** Contextual validation of a pool operation (the AMM). tx_verify has
 * done the input structure, custody positions and every conservation sum;
 * shape pinned the outputs (escrow pair, payouts, change) to the payload.
 * This does what needs DB state: the payload PRIORS must equal the CPool
 * record byte-exact (a replayed or displaced op fails; one op per pool per
 * block is ConnectBlock's setPoolTouched), the spent custody
 * coins must be THE canonical outpoints the record tracks, the SWAP formula
 * runs with the pool's stored fee, CREATE checks its house (existence,
 * effective-Open, M-of-N charter approval) and pool uniqueness, and every op
 * verifies its payload ECDSA. poolOut always carries the post-op record - the
 * caller stages it under the one-op-per-pool-per-block rule. CREATE is
 * house-status-DEPENDENT but house-state-NEUTRAL (like NOTE_OP_DEMAND): it
 * takes no house slot and reads the house as of the block's start, so the
 * mempool pairs it with nothing and a block may hold it beside a status or
 * approver change of its house. The record it makes comes from the payload
 * and txid alone (PoolCreateRecord). */
bool CheckPoolOperation(const CTransaction& tx, CValidationState& state, int nHeight,
                        const std::function<bool(uint32_t, CPool&)>& fnGetPool,
                        const std::function<bool(uint32_t, CHouse&)>& fnGetHouse,
                        CPool& poolOut, CHouse& houseOut, bool& fHouseChanged, bool& fPoolRetired, OpPath path)
{
    const MempoolRefusalScoresZero scoreZero(state, path);   // no ban on the mempool's paths
    // RULE-A's stages (consensus_ops.h): each arm decodes in BYTES, reads its house and verifies its authorizer in AUTH
    // (Authorized()), reads the pool record and the house's status in GUARD. The provider's or trader's signature of a
    // liquidity op or a swap reads nothing, so it comes before the pool.
    OpStages stages(tx, path);
    fHouseChanged = false;
    fPoolRetired = false;
    // House note pools are closed while one producer is the only one (D-2026-10-31-8 item 9); no forks
    // (D-2026-11-05-3): they open by themselves at nNotePoolTime. Every op: with no CREATE no pool exists, and the rule
    // stays plain.
    if (!LaterRuleOn(Params().GetConsensus().nNotePoolTime, nHeight))
        return state.DoS(100, false, REJECT_INVALID, "bad-pool-closed");

    if (tx.nPoolOp == POOL_OP_CREATE) {
        PoolCreate create;
        if (!DecodePoolPayload(tx.vchPoolPayload, create))
            return state.DoS(100, false, REJECT_INVALID, "bad-pool-create-payload");

        stages.Enter(OpStage::AUTH);
        CHouse house;
        // as of the block's start; writes nothing
        if (!ReadHouse(ReadView::BlockStart, create.nPoolID, house, fnGetHouse))
            return state.DoS(100, false, REJECT_INVALID, "bad-pool-unknown-house");
        // No pool for a members-only house (a redeem-only house is members-only too). Every later pool op needs the
        // pool, so this closes every pool and LP-share route.
        if (house.IsMembersOnly())
            return state.DoS(100, false, REJECT_INVALID, "bad-pool-members-only-house");

        const uint256 sighash = PoolCreateSigHash(tx, house.houseID);   // the house's permanent id
        if (!VerifyHouseApprovers(house, create.vApproverIndex, create.vApproverSig,
                sighash, house.nThresholdM, state, "bad-pool-create-approver"))
            return false;
        stages.Authorized();
        // The creator (who funds the seed and receives the LP coin) binds the
        // trailer to THIS tx; their note inputs' P2PKH scriptSigs authorize
        // the coins, this sig authorizes the pool semantics.
        if (!FbVerifyStrict(CPubKey(create.vchCreatorPubKey), sighash, create.vchCreatorSig))
            return state.DoS(100, false, REJECT_INVALID, "bad-pool-create-creator-sig");
        stages.Authorized();

        stages.Enter(OpStage::GUARD);
        // One pool per house, forever (nPoolID == nHouseID).
        CPool poolExisting;
        if (fnGetPool(create.nPoolID, poolExisting))
            return state.DoS(100, false, REJECT_INVALID, "bad-pool-already-exists");
        // The house charters its own venue - only while effectively Open.
        // Every LATER pool op is status-UNGATED.
        if (HouseEffectiveStatus(house, nHeight) != HOUSE_STATUS_OPEN)
            return state.DoS(100, false, REJECT_INVALID, "bad-pool-create-house-not-open");

        if (!PoolCreateRecord(tx, create, nHeight, poolOut))
            return state.DoS(100, false, REJECT_INVALID, "bad-pool-create-seed");
        return true;
    }

    if (tx.nPoolOp == POOL_OP_RETIRE) {
        PoolRetire ret;
        if (!DecodePoolPayload(tx.vchPoolPayload, ret))
            return state.DoS(100, false, REJECT_INVALID, "bad-pool-retire-payload");

        stages.Enter(OpStage::AUTH);
        CHouse house;
        if (!fnGetHouse(ret.nPoolID, house))
            return state.DoS(100, false, REJECT_INVALID, "bad-pool-unknown-house");
        // Burning the residual floor note-units is the ONE documented terminal
        // exception to "pool ops never burn units": house.nMintedUnits -= X.
        if (house.nMintedUnits < ret.nPriorNoteReserve)
            return state.DoS(100, false, REJECT_INVALID, "bad-pool-retire-underflow");

        // Hybrid auth over the retire sighash. The single-partner path is accepted
        // ONLY at effective Insolvent (checked after its signature, below) and mirrors the SETTLE trigger bar exactly
        // (any non-settled partner may trigger) - so insolvency liveness never
        // depends on assembling M-of-N. The M-of-N path is accepted at ANY
        // effective status.
        const uint256 sighash = PoolRetireSigHash(tx, house.houseID);   // the house's permanent id
        if (!ret.vchTriggerSig.empty()) {
            if (ret.nTriggerPartnerIndex >= house.vPartner.size())
                return state.DoS(100, false, REJECT_INVALID, "bad-pool-retire-trigger-partner");
            const HousePartner& partner = house.vPartner[ret.nTriggerPartnerIndex];
            if (partner.status == HOUSE_PARTNER_SETTLED)
                return state.DoS(100, false, REJECT_INVALID, "bad-pool-retire-trigger-settled");
            if (!FbVerifyStrict(CPubKey(partner.vchPubKey), sighash, ret.vchTriggerSig))
                return state.DoS(100, false, REJECT_INVALID, "bad-pool-retire-trigger-sig");
        } else {
            if (!VerifyHouseApprovers(house, ret.vApproverIndex, ret.vApproverSig,
                    sighash, house.nThresholdM, state, "bad-pool-retire-approver"))
                return false;
        }
        stages.Authorized();

        stages.Enter(OpStage::GUARD);
        if (!ret.vchTriggerSig.empty() && HouseEffectiveStatus(house, nHeight) != HOUSE_STATUS_INSOLVENT)
            return state.DoS(100, false, REJECT_INVALID, "bad-pool-retire-trigger-not-insolvent");
        CPool pool;
        if (!fnGetPool(ret.nPoolID, pool))
            return state.DoS(100, false, REJECT_INVALID, "bad-pool-unknown-pool");
        // The payload carries the FULL prior record (incl. nFeeBps +
        // nCreateHeight). All five fields must equal the record, so a replayed
        // or displaced RETIRE fails.
        if (pool.nNoteReserve != ret.nPriorNoteReserve ||
                pool.amountBtxReserve != ret.amountPriorBtxReserve ||
                pool.nLpSupply != ret.nPriorLpSupply ||
                pool.nFeeBps != ret.nFeeBps ||
                pool.nCreateHeight != ret.nCreateHeight)
            return state.DoS(100, false, REJECT_INVALID, "bad-pool-retire-priors-mismatch");
        // Floor-gated: only the never-issued locked floor may remain (every
        // issued LP share removed). The residual X note-units + Y BTX back NOBODY.
        if (pool.nLpSupply != POOL_MIN_LIQUIDITY)
            return state.DoS(100, false, REJECT_INVALID, "bad-pool-retire-not-floor");
        // Spends THE canonical custody pair (tx_verify pinned tags + positions;
        // this pins identity to the record).
        if (tx.vin.size() < 2 || !(tx.vin[0].prevout == pool.outNote) || !(tx.vin[1].prevout == pool.outBtx))
            return state.DoS(100, false, REJECT_INVALID, "bad-pool-wrong-escrow-outpoint");

        // Force-pay the floor BTX to P2PKH(vchRedemptionDestPK) at vout[0], value
        // >= Y (the note-side dust + any plain fee inputs cover the rest). The
        // deterministic destination kills the partner-capture race;
        // it strands floor-scale value if the redemption key is lost (accepted -
        // liveness is unaffected).
        if (house.vchRedemptionDestPK.empty())
            return state.DoS(100, false, REJECT_INVALID, "bad-pool-retire-no-dest");
        const CScript scriptPayout = PoolScriptForPubKey(house.vchRedemptionDestPK);
        if (tx.vout.empty() || tx.vout[0].scriptPubKey != scriptPayout ||
                tx.vout[0].nValue < ret.amountPriorBtxReserve)
            return state.DoS(100, false, REJECT_INVALID, "bad-pool-retire-payout");
        // Terminal: no output may re-create an escrow-shaped coin (it would enter
        // the UTXO set untagged - SETTLE's stray-escrow rule). Shape-checked too;
        // kept here so the contextual path is self-contained.
        for (const CTxOut& out : tx.vout) {
            if (IsPoolEscrowScript(out.scriptPubKey))
                return state.DoS(100, false, REJECT_INVALID, "bad-pool-retire-stray-escrow");
        }

        house.nMintedUnits -= ret.nPriorNoteReserve;
        houseOut = house;
        fHouseChanged = true;
        fPoolRetired = true;
        // poolOut carries only the id: ConnectBlock deletes the record (vPoolRemove)
        // rather than staging an update.
        poolOut.SetNull();
        poolOut.nPoolID = ret.nPoolID;
        return true;
    }

    // ADD_LIQ / REMOVE_LIQ / SWAP share the prior/custody discipline, after the provider's or trader's signature (it
    // reads nothing). The payload's priors must equal the record byte-exact, so a replayed or displaced op fails. In a
    // block fnGetPool reads the block's own updates, so a second op binding the first one's result would pass here:
    // ConnectBlock's setPoolTouched (bad-pool-multiple-ops) is what keeps one op per pool per block, the anti-sandwich
    // rule. The spent custody coins must be THE canonical pair the record tracks (tx_verify checked tags and
    // positions; this pins identity).
    auto fnPoolAtPriors = [&](uint32_t nPoolID, uint64_t nPriorNote, CAmount amountPriorBtx, uint64_t nPriorLp,
                              CPool& pool) {
        if (!fnGetPool(nPoolID, pool))
            return state.DoS(100, false, REJECT_INVALID, "bad-pool-unknown-pool");
        if (pool.nNoteReserve != nPriorNote || pool.amountBtxReserve != amountPriorBtx || pool.nLpSupply != nPriorLp)
            return state.DoS(100, false, REJECT_INVALID, "bad-pool-priors-mismatch");
        if (tx.vin.size() < 2 || !(tx.vin[0].prevout == pool.outNote) || !(tx.vin[1].prevout == pool.outBtx))
            return state.DoS(100, false, REJECT_INVALID, "bad-pool-wrong-escrow-outpoint");
        return true;
    };
    auto fnPoolOut = [&](CPool& pool) {
        pool.outNote = COutPoint(tx.GetHash(), 0);
        pool.outBtx = COutPoint(tx.GetHash(), 1);
        poolOut = pool;
        return true;
    };

    if (tx.nPoolOp == POOL_OP_ADD_LIQ) {
        PoolAddLiq add;
        if (!DecodePoolPayload(tx.vchPoolPayload, add))
            return state.DoS(100, false, REJECT_INVALID, "bad-pool-add-payload");
        stages.Enter(OpStage::AUTH);
        if (!FbVerifyStrict(CPubKey(add.vchProviderPubKey), PoolAddLiqSigHash(tx), add.vchProviderSig))
            return state.DoS(100, false, REJECT_INVALID, "bad-pool-add-sig");
        stages.Authorized();
        stages.Enter(OpStage::GUARD);
        CPool pool;
        if (!fnPoolAtPriors(add.nPoolID, add.nPriorNoteReserve, add.amountPriorBtxReserve, add.nPriorLpSupply, pool))
            return false;
        // The min-rule formula was verified context-free (payload-pure).
        pool.nNoteReserve += add.nAddNoteUnits;
        pool.amountBtxReserve += add.amountAddBtx;
        pool.nLpSupply += add.nLpMinted;
        return fnPoolOut(pool);
    }

    if (tx.nPoolOp == POOL_OP_REMOVE_LIQ) {
        PoolRemoveLiq rem;
        if (!DecodePoolPayload(tx.vchPoolPayload, rem))
            return state.DoS(100, false, REJECT_INVALID, "bad-pool-remove-payload");
        stages.Enter(OpStage::AUTH);
        if (!FbVerifyStrict(CPubKey(rem.vchProviderPubKey), PoolRemoveLiqSigHash(tx), rem.vchProviderSig))
            return state.DoS(100, false, REJECT_INVALID, "bad-pool-remove-sig");
        stages.Authorized();
        stages.Enter(OpStage::GUARD);
        CPool pool;
        if (!fnPoolAtPriors(rem.nPoolID, rem.nPriorNoteReserve, rem.amountPriorBtxReserve, rem.nPriorLpSupply, pool))
            return false;
        // The redeem formula was verified context-free (payload-pure).
        pool.nNoteReserve -= rem.nNoteOut;
        pool.amountBtxReserve -= rem.amountBtxOut;
        pool.nLpSupply -= rem.nBurnLp;
        return fnPoolOut(pool);
    }

    if (tx.nPoolOp == POOL_OP_SWAP) {
        PoolSwap swap;
        if (!DecodePoolPayload(tx.vchPoolPayload, swap))
            return state.DoS(100, false, REJECT_INVALID, "bad-pool-swap-payload");
        stages.Enter(OpStage::AUTH);
        if (!FbVerifyStrict(CPubKey(swap.vchTraderPubKey), PoolSwapSigHash(tx), swap.vchTraderSig))
            return state.DoS(100, false, REJECT_INVALID, "bad-pool-swap-sig");
        stages.Authorized();
        stages.Enter(OpStage::GUARD);
        CPool pool;
        if (!fnPoolAtPriors(swap.nPoolID, swap.nPriorNoteReserve, swap.amountPriorBtxReserve, swap.nPriorLpSupply,
                            pool))
            return false;
        // The x*y=k formula needs the pool's STORED fee - the one check that
        // could not run context-free. minOut <= out was shape-enforced.
        uint64_t out = 0;
        if (swap.nDirection == POOL_SWAP_NOTE_TO_BTX) {
            if (!PoolSwapOut(swap.nAmountIn, pool.nNoteReserve, (uint64_t)pool.amountBtxReserve,
                    pool.nFeeBps, out) || out != swap.nAmountOut)
                return state.DoS(100, false, REJECT_INVALID, "bad-pool-swap-formula");
            pool.nNoteReserve += swap.nAmountIn;
            pool.amountBtxReserve -= (CAmount)swap.nAmountOut;
        } else {
            if (!PoolSwapOut(swap.nAmountIn, (uint64_t)pool.amountBtxReserve, pool.nNoteReserve,
                    pool.nFeeBps, out) || out != swap.nAmountOut)
                return state.DoS(100, false, REJECT_INVALID, "bad-pool-swap-formula");
            pool.nNoteReserve -= swap.nAmountOut;
            pool.amountBtxReserve += (CAmount)swap.nAmountIn;
        }
        return fnPoolOut(pool);
    }

    return state.DoS(100, false, REJECT_INVALID, "bad-pool-op");
}
