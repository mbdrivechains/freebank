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
#include <consensus_ops.h>

/** A pre-auth payout script's class: 0 payable; 1 this house's escrow script, or one consensus refuses a payout to
 *  (unspendable, or an escrow, custody or fund script: IsGoldUnpayableScript); 2 not one every stock node relays a
 *  payment to (IsHousePayableScript). DEMAND refuses 1 and 2 at the door; a discharge, the same for a demand made from
 *  the family rules' switch. */
static int PreAuthPayoutClass(const CScript& script, const uint256& houseID)
{
    if (script == HouseEscrowScript(houseID) || IsGoldUnpayableScript(script))
        return 1;
    if (!IsHousePayableScript(script))
        return 2;
    return 0;
}

/** Contextual validation of a note operation. tx_verify has already
 * done the structure + unit accounting (conservation, single-house inputs,
 * holder-script match); this does the ECDSA authorization and the house-state
 * effects (cap / status / nMintedUnits). nNoteUnitsIn is the units burned by a
 * REDEEM (0 otherwise). On success, an op that changes the house (MINT, REDEEM,
 * CLAIM, PROTEST, LOCK, UNLOCK, SWAP, a protested SWAP_PAY, SWAP_CLAIM,
 * SWAP_PROTEST) returns it in houseOut with fHouseChanged true (the caller stages
 * it under the one-op-per-house-per-block rule, like a governance op); TRANSFER
 * and DEMAND change no house state (fHouseChanged=false). */
bool CheckNoteOperation(const CTransaction& tx, CValidationState& state, int nHeight, uint64_t nNoteUnitsIn,
                        const std::function<bool(uint32_t, CHouse&)>& fnGetHouse,
                        const std::function<bool(const COutPoint&, Coin&)>& fnGetCoin,
                        const std::function<bool(const COutPoint&, Coin&)>& fnGetProofCoin,
                        const std::function<bool(uint32_t, uint256&)>& fnGetBlockHash,
                        CHouse& houseOut, bool& fHouseChanged, OpPath path)
{
    return CheckNoteOperation(tx, state, nHeight, nNoteUnitsIn, fnGetHouse, HouseHeaderVia(fnGetHouse), fnGetCoin,
                              fnGetProofCoin, fnGetBlockHash, houseOut, fHouseChanged, path);
}

bool CheckNoteOperation(const CTransaction& tx, CValidationState& state, int nHeight, uint64_t nNoteUnitsIn,
                        const std::function<bool(uint32_t, CHouse&)>& fnGetHouse,
                        const std::function<bool(uint32_t, CHouseHeader&)>& fnGetHouseHeader,
                        const std::function<bool(const COutPoint&, Coin&)>& fnGetCoin,
                        const std::function<bool(const COutPoint&, Coin&)>& fnGetProofCoin,
                        const std::function<bool(uint32_t, uint256&)>& fnGetBlockHash,
                        CHouse& houseOut, bool& fHouseChanged, OpPath path)
{
    const MempoolRefusalScoresZero scoreZero(state, path);   // no ban on the mempool's paths
    // RULE-A's stages (consensus_ops.h): each arm decodes in BYTES, reads its authorizer's key and verifies it in AUTH,
    // then reads status, clock and records in GUARD, and walks state in WORK.
    OpStages stages(tx, path);
    const bool fMempool = (path != OpPath::BLOCK);   // the mempool's paths (ATMP, the sweep)
    fHouseChanged = false;
    const uint256 hashOutputs = BillHashOutputs(tx);

    // The swap (D-2026-11-07-1; GOLD_B.md §4). Checked here against the read views (readview.h: the block so far or the
    // mempool's); ConnectIssuedTx writes the swap records. Times are the chain clock's (active time for the deadline).
    if (IsNoteSwapOp(tx.nNoteOp)) {
        // The chain clock is an index read: each arm reads it as it enters GUARD, after its decode (and a SWAP's
        // holder signature).
        CChainClock clock;
        const auto fnClock = [&]() {   // a miss once a block has connected: damage, recorded
            return ChainClockForRefusal(ReadView::SoFar, clock) ||
                   state.DoS(0, false, REJECT_INVALID, "bad-note-swap-noclock");
        };
        if (tx.nNoteOp == NOTE_OP_SWAP) {
            NoteSwap sw;
            if (!DecodeNotePayload(tx.vchNotePayload, sw))
                return state.DoS(100, false, REJECT_INVALID, "bad-note-swap-payload");
            stages.Enter(OpStage::AUTH);
            CHouse house;
            if (!fnGetHouse(sw.nHouseID, house))
                return state.DoS(100, false, REJECT_INVALID, "bad-note-unknown-house");
            // No new swap while a REDEEM at this house would owe the spread, or while it is suspended. A swap exits
            // at par with no spread, and the house can SWAP_DONE an insider's swap, which is the waiver
            // D-2026-11-05-1 point 3 rules out; at a Deferred house it also jumps the suspension queue (undemanded
            // notes can't REDEEM there), so Deferred is refused even with the till at or above the floor.
            // GoldBrassageAmount is the REDEEM path's own spread predicate, so the two can't drift. Swaps already open
            // settle as usual (SWAP_PAY, DONE, CLAIM); the in-kind exit stays open through REDEEM, with the spread. No
            // ban: the status can move under the wallet.
            // The holder signature goes first (D-2026-11-29-1): at a Stressed house the spread predicate reads the
            // house's till (GoldTillRatioBps -> HouseTillMgForChecks: the 30-day rate window and the attested tokens,
            // not the capital walk), and its refusal has ban score 0, so an unsigned SWAP is refused before any of
            // those reads.
            if (!FbVerifyStrict(CPubKey(sw.vchHolderPubKey), NoteSwapSigHash(tx), sw.vchHolderSig))
                return state.DoS(100, false, REJECT_INVALID, "bad-note-swap-sig");
            stages.Authorized();
            stages.Enter(OpStage::GUARD);
            if (!fnClock())
                return false;
            const char chEff = HouseEffectiveStatus(house, nHeight);
            if (chEff != HOUSE_STATUS_OPEN && chEff != HOUSE_STATUS_STRESSED && chEff != HOUSE_STATUS_DEFERRED)
                return state.DoS(0, false, REJECT_INVALID, "bad-note-swap-house-closed");
            // After the status, as before it: a closed house's swap is refused for good, whatever its units.
            if (sw.nUnits != nNoteUnitsIn || house.nMintedUnits < sw.nUnits)
                return state.DoS(100, false, REJECT_INVALID, "bad-note-swap-units");
            stages.Enter(OpStage::WORK);
            if (chEff == HOUSE_STATUS_DEFERRED || GoldBrassageAmount(house, nHeight, sw.nUnits) > 0)
                return state.DoS(0, false, REJECT_INVALID, "bad-note-swap-spread-owed");
            CCharterToken token;
            if (!HouseCharterTokenForChecks(ReadView::SoFar, sw.nHouseID, sw.nChainID, sw.vchContract, clock, token))
                return state.DoS(0, false, REJECT_INVALID, "bad-note-swap-token");
            CSwapRecord existing;
            if (SwapRecordForChecks(ReadView::SoFar, sw.hashLock, existing))
                return state.DoS(100, false, REJECT_INVALID, "bad-note-swap-hash-used");
            uint64_t nBid = 0;
            if (!BoundHouseRate(sw.nHouseID, sw.nRateNamed, nHeight, HouseRateKind::BID, state, "bad-note-swap", nBid, 0,
                                true))   // the named bid is the holder's floor
                return false;
            const CScript scriptPayout(sw.vchPayoutScript.begin(), sw.vchPayoutScript.end());
            if (scriptPayout == HouseEscrowScript(house.houseID) || !IsHousePayableScript(scriptPayout))
                return state.DoS(100, false, REJECT_INVALID, "bad-note-swap-payout-script");
            // The notes leave circulation now; until DONE or PAID they are the house's pending-swap liability.
            house.nMintedUnits -= sw.nUnits;
            houseOut = house;
            fHouseChanged = true;
            return true;
        }
        if (tx.nNoteOp == NOTE_OP_SWAP_DONE) {
            NoteSwapDone d;
            if (!DecodeNotePayload(tx.vchNotePayload, d))
                return state.DoS(100, false, REJECT_INVALID, "bad-note-swap-done-payload");
            stages.Enter(OpStage::GUARD);
            if (!fnClock())
                return false;
            CSwapRecord r;
            if (!SwapRecordForChecks(ReadView::SoFar, d.hashLock, r) || r.nHouseID != d.nHouseID)
                return state.DoS(0, false, REJECT_INVALID, "bad-note-swap-unknown");
            if (!r.Open())
                return state.DoS(0, false, REJECT_INVALID, "bad-note-swap-settled");
            uint256 hashCheck;
            CSHA256().Write(d.vchPreimage.data(), d.vchPreimage.size()).Finalize(hashCheck.begin());
            if (hashCheck != d.hashLock)
                return state.DoS(100, false, REJECT_INVALID, "bad-note-swap-preimage");
            if (clock.nActiveTime >= r.nDeadlineActive)
                return state.DoS(0, false, REJECT_INVALID, "bad-note-swap-late");
            return true;
        }
        if (tx.nNoteOp == NOTE_OP_SWAP_PAY) {
            NoteSwapPay p;
            if (!DecodeNotePayload(tx.vchNotePayload, p))
                return state.DoS(100, false, REJECT_INVALID, "bad-note-swap-pay-payload");
            stages.Enter(OpStage::GUARD);
            if (!fnClock())
                return false;
            CSwapRecord r;
            if (!SwapRecordForChecks(ReadView::SoFar, p.hashLock, r) || r.nHouseID != p.nHouseID)
                return state.DoS(0, false, REJECT_INVALID, "bad-note-swap-unknown");
            if (!r.Open())
                return state.DoS(0, false, REJECT_INVALID, "bad-note-swap-settled");
            if ((p.fWasProtested != 0) != (r.nStatus == SWAP_PROTESTED))
                return state.DoS(0, false, REJECT_INVALID, "bad-note-swap-pay-protest-flag");
            {
                // A failed house's swaps are claimed from its escrow (SWAP_CLAIM), never paid outside the waterfall: a
                // payment then would also prune the shortfall ledger the snapshot reads.
                CHouse hPay;   // the status as of the block's start, so the op's place in the block can't change it
                if (ReadHouse(ReadView::BlockStart, p.nHouseID, hPay, fnGetHouse) &&
                        HouseEffectiveStatus(hPay, nHeight) == HOUSE_STATUS_INSOLVENT)
                    return state.DoS(0, false, REJECT_INVALID, "bad-note-swap-pay-insolvent");
            }
            // The named bid only gates freshness (the payment is at SwapPayRate, below): from the family rules' switch
            // it is a floor, so a bid the house raises doesn't make a pending payment stale.
            uint64_t nBidNow = 0;
            if (!BoundHouseRate(p.nHouseID, p.nRateNamed, nHeight, HouseRateKind::BID, state, "bad-note-swap-pay",
                                nBidNow, /*nAnchorHeight=*/0, /*fBidFloor=*/FamilyRulesOn(nHeight)))
                return false;
            const uint64_t nRate = SwapPayRate(r, SwapBidAtDeadlineForChecks(ReadView::SoFar, r, (uint32_t)nHeight),
                                               clock.nActiveTime);
            const CAmount amountOwed = MgToSats(r.nUnits, nRate);
            const CScript scriptPayout(r.vchPayoutScript.begin(), r.vchPayoutScript.end());
            CAmount amountPaid = 0;
            for (const CTxOut& o : tx.vout)
                if (o.scriptPubKey == scriptPayout)
                    amountPaid += o.nValue;
            if (amountPaid < amountOwed)
                return state.DoS(0, false, REJECT_INVALID, "bad-note-swap-pay-amount");
            if (!p.fWasProtested)
                return true;
            // A protested swap that is paid lifts its protest (as discharging a protested demand does).
            CHouse house;
            if (!fnGetHouse(p.nHouseID, house) || house.nProtestOpen == 0)
                return state.DoS(100, false, REJECT_INVALID, "bad-note-swap-pay-house");
            HouseProtestPaid(house, 1, (uint32_t)nHeight);   // refused above with none open, so the clamp never engages
            houseOut = house;
            fHouseChanged = true;
            return true;
        }
        if (tx.nNoteOp == NOTE_OP_SWAP_CLAIM) {
            // The waterfall (GOLD_B.md §6): a failed house's pending swap, or a shortfall it paid within the lapse before
            // it failed, claims at the noteholders' rank - exactly its pro-rata entitlement, from the escrow pot, to the
            // swap's payout script. Anyone may post it: the amount is fixed, so nobody can claim it short.
            NoteSwapClaim c;
            if (!DecodeNotePayload(tx.vchNotePayload, c))
                return state.DoS(100, false, REJECT_INVALID, "bad-note-swap-claim-payload");
            stages.Enter(OpStage::GUARD);
            if (!fnClock())
                return false;
            CHouse house;
            if (!fnGetHouse(c.nHouseID, house))
                return state.DoS(100, false, REJECT_INVALID, "bad-note-unknown-house");
            // One clock for the op (house_clock.h): E is read once, where the collection window first needs it.
            const HouseClock hclock = DeriveHouseClock(house, nHeight);
            if (HouseEffectiveStatus(hclock) != HOUSE_STATUS_INSOLVENT)
                return state.DoS(0, false, REJECT_INVALID, "bad-note-swap-claim-not-insolvent");
            if (HouseClosed(house))
                return state.DoS(10, false, REJECT_INVALID, "bad-note-swap-claim-house-closed");
            if (!HouseCollectionDone(hclock, house).ValueOr(false))
                return state.DoS(10, false, REJECT_INVALID, "bad-note-swap-claim-collecting");
            CSwapRecord r;
            if (!SwapRecordForChecks(ReadView::SoFar, c.hashLock, r) || r.nHouseID != c.nHouseID)
                return state.DoS(0, false, REJECT_INVALID, "bad-note-swap-unknown");
            uint64_t nUnits = 0;
            if (r.Open()) {
                // Only once its deadline has passed: before it the house's lock on Ethereum may still be claimed with s,
                // and the holder would take the gold and the claim.
                if (clock.nActiveTime < r.nDeadlineActive)
                    return state.DoS(0, false, REJECT_INVALID, "bad-note-swap-claim-early");
                nUnits = r.nUnits;
            } else if (r.nStatus == SWAP_PAID && r.nShortfallMg > 0) {
                const int64_t nClockE = ClockAtHeight(HouseFailureAnchor(hclock).ValueOr(ANCHOR_IF_UNKNOWN))
                        .ValueOr(CLOCK_IF_UNKNOWN);
                // The figures in force when the swap began (its demand's gram entry), as its bid window reads them.
                const Consensus::GramParams& gpSwap = Params().GetConsensus().GramAt(r.nDemandHeight);
                const int64_t nLapse = (int64_t)gpSwap.nShortfallLapseSecs / 600;
                if (r.nSettleClock > nClockE || r.nSettleClock + nLapse < nClockE)
                    return state.DoS(0, false, REJECT_INVALID, "bad-note-swap-claim-lapsed");
                nUnits = r.nShortfallMg;
            } else {
                return state.DoS(0, false, REJECT_INVALID, "bad-note-swap-claim-settled");
            }
            stages.Enter(OpStage::WORK);
            if (house.status != HOUSE_STATUS_INSOLVENT) {
                if (!HouseSwapsSettled(hclock, house).ValueOr(false))   // no snapshot while a pending swap can settle
                    return state.DoS(0, false, REJECT_INVALID, "bad-note-swap-claim-swaps-pending");
                if (!MaterializeInsolvency(house, hclock, nHeight, fnGetCoin, path))
                    return state.DoS(0, false, REJECT_INVALID, "bad-note-swap-claim-no-price");
            }
            CAmount amountEscrowIn = 0;
            for (const CTxIn& in : tx.vin) {
                Coin coin;
                if (fnGetCoin(in.prevout, coin) && !coin.IsSpent() && coin.fHouseEscrow)
                    amountEscrowIn += coin.out.nValue;
            }
            CAmount amountEscrowChange = 0;
            if (c.fEscrowChange) {
                if (tx.vout[1].scriptPubKey != HouseEscrowScript(house.houseID))
                    return state.DoS(100, false, REJECT_INVALID, "bad-note-swap-claim-escrow-script");
                amountEscrowChange = tx.vout[1].nValue;
            }
            for (size_t o = 0; o < tx.vout.size(); o++)
                if ((o != 1 || !c.fEscrowChange) && tx.vout[o].scriptPubKey == HouseEscrowScript(house.houseID))
                    return state.DoS(100, false, REJECT_INVALID, "bad-note-swap-claim-stray-escrow");
            const CAmount amountEntitlement = ClaimSatsEntitlement(nUnits, 0, house.amountInsolventPot,
                                                                   house.nInsolventUnits, house.nInsolventSatsPerGram);
            if (amountEscrowChange > amountEscrowIn || amountEscrowIn - amountEscrowChange != amountEntitlement)
                return state.DoS(100, false, REJECT_INVALID, "bad-note-swap-claim-amount");
            const CScript scriptPayout(r.vchPayoutScript.begin(), r.vchPayoutScript.end());
            if (tx.vout[0].scriptPubKey != scriptPayout || tx.vout[0].nValue < amountEntitlement)
                return state.DoS(100, false, REJECT_INVALID, "bad-note-swap-claim-payout");
            // The escrow lists, as a note CLAIM keeps them (live coins only; change must carry value).
            if (!ApplyEscrowLists(house, tx, nHeight, state))
                return false;
            houseOut = house;
            fHouseChanged = true;
            return true;
        }
        if (tx.nNoteOp == NOTE_OP_SWAP_EXPIRE) {
            // At or after the deadline: fix the swap's bid at T_f, the highest bid in effect in the window ending at
            // the deadline (SwapFixBidT at connect, from the rate history), not the bid named here. The named bid only
            // gates freshness; from the family rules' switch it is a floor.
            NoteSwapExpire e;
            if (!DecodeNotePayload(tx.vchNotePayload, e))
                return state.DoS(100, false, REJECT_INVALID, "bad-note-swap-expire-payload");
            stages.Enter(OpStage::GUARD);
            if (!fnClock())
                return false;
            CSwapRecord r;
            if (!SwapRecordForChecks(ReadView::SoFar, e.hashLock, r) || r.nHouseID != e.nHouseID)
                return state.DoS(0, false, REJECT_INVALID, "bad-note-swap-unknown");
            if (!r.Open() || r.nBidT != 0)
                return state.DoS(0, false, REJECT_INVALID, "bad-note-swap-expired");
            if (clock.nActiveTime < r.nDeadlineActive)
                return state.DoS(0, false, REJECT_INVALID, "bad-note-swap-expire-early");
            uint64_t nBidNow = 0;
            return BoundHouseRate(e.nHouseID, e.nRateNamed, nHeight, HouseRateKind::BID, state, "bad-note-swap-expire",
                                  nBidNow, /*nAnchorHeight=*/0, /*fBidFloor=*/FamilyRulesOn(nHeight));
        }
        // NOTE_OP_SWAP_PROTEST: undelivered and unpaid a day after its deadline - an unpaid formal demand, the stress
        // cascade (house.cpp's protest origin). An honest house can always pay sECX to the payout: the SWAP door
        // admits only a payout every stock node relays a payment to (IsHousePayableScript), so a holder can't name one
        // the house can't pay and protest it.
        NoteSwapProtest pro;
        if (!DecodeNotePayload(tx.vchNotePayload, pro))
            return state.DoS(100, false, REJECT_INVALID, "bad-note-swap-protest-payload");
        stages.Enter(OpStage::GUARD);
        if (!fnClock())
            return false;
        CSwapRecord r;
        if (!SwapRecordForChecks(ReadView::SoFar, pro.hashLock, r) || r.nHouseID != pro.nHouseID)
            return state.DoS(0, false, REJECT_INVALID, "bad-note-swap-unknown");
        if (r.nStatus != SWAP_PENDING)
            return state.DoS(0, false, REJECT_INVALID, "bad-note-swap-not-pending");
        CHouse house;
        if (!fnGetHouse(pro.nHouseID, house))
            return state.DoS(100, false, REJECT_INVALID, "bad-note-unknown-house");
        // The day to pay restarts at a recovery from suspension, as a note demand's week does: no protest is valid
        // while the house is suspended, so a day that ran out then would open the block after the reopen. The reopen
        // counts from the clock its block was judged on; a missing record never shortens the wait (fail closed).
        // The figures in force when the swap began (its demand's gram entry), as its bid window reads them.
        const Consensus::GramParams& gpSwap = Params().GetConsensus().GramAt(r.nDemandHeight);
        const Readout<int64_t> rLapseActive = HouseSwapPayLapse(house, r.nDeadlineActive, gpSwap,
                                                                &ClockActiveOfBlockSoFar);
        if (!rLapseActive.IsKnown())
            return state.DoS(0, false, REJECT_INVALID, "bad-note-swap-protest-clock");
        const int64_t nLapseActive = rLapseActive.Value();
        if (clock.nActiveTime < nLapseActive)
            return state.DoS(0, false, REJECT_INVALID, "bad-note-swap-protest-early");
        const char chEff = HouseEffectiveStatus(house, nHeight);
        if (chEff != HOUSE_STATUS_OPEN && chEff != HOUSE_STATUS_STRESSED)
            return state.DoS(0, false, REJECT_INVALID, "bad-note-swap-protest-status");
        if (pro.nPrevProtestOpen != house.nProtestOpen || pro.nPrevProtestHeight != house.nProtestHeight ||
                pro.nPrevProtestDemandHeight != house.nProtestDemandHeight)
            return state.DoS(0, false, REJECT_INVALID, "bad-note-swap-protest-priors");
        // A swap whose day to pay ran out by the last episode's end was owed in that episode (HouseSwapOwedInLastEpisode,
        // which from the family rules' switch reads no record: it decides nothing there); a missing record never decides
        // (fail closed).
        const Readout<bool> rOwed = HouseSwapOwedInLastEpisode(house, nHeight, nLapseActive, &ClockActiveOfBlockSoFar);
        if (!rOwed.IsKnown())
            return state.DoS(0, false, REJECT_INVALID, "bad-note-swap-protest-clock");
        // From the family rules' switch the record keeps this protest's lapse as a height: the first whose block clock
        // reached the day's end, from the swap's demand (HouseSwapProtestLapseHeight; the walk units charge its reads,
        // ClockSearchUnits). A missing record never decides (fail closed).
        const Readout<uint32_t> rLapseHeight = HouseSwapProtestLapseHeight(nLapseActive, r.nDemandHeight, nHeight,
                                                                           &ClockActiveOfBlockSoFar);
        if (!rLapseHeight.IsKnown())
            return state.DoS(0, false, REJECT_INVALID, "bad-note-swap-protest-clock");
        HouseRecordProtest(house, (uint32_t)nHeight, 1, r.nDemandHeight, rLapseHeight.Value(), rOwed.Value());
        houseOut = house;
        fHouseChanged = true;
        return true;
    }

    if (tx.nNoteOp == NOTE_OP_MINT) {
        NoteMint mint;
        if (!DecodeNotePayload(tx.vchNotePayload, mint))
            return state.DoS(100, false, REJECT_INVALID, "bad-note-mint-payload");

        uint64_t total = 0;
        if (!SumNoteUnits(mint.vUnits, total))
            return state.DoS(100, false, REJECT_INVALID, "bad-note-mint-units");

        stages.Enter(OpStage::AUTH);
        CHouse house;
        if (!fnGetHouse(mint.nHouseID, house))
            return state.DoS(100, false, REJECT_INVALID, "bad-note-unknown-house");
        // House M-of-N authorizes the exact issuance (the approvers sign the whole tx). Binding the inputs makes the
        // approver signatures tx-unique so a confirmed mint cannot be replayed with fresh funding to re-issue the same
        // notes without new consent. The approvers go first, before the status read, the dearer member reads, the
        // capital read (tranches, rate days) and the reserve proofs.
        if (!VerifyHouseApprovers(house, mint.vApproverIndex, mint.vApproverSig,
                NoteMintSigHash(tx, house.houseID),
                house.nThresholdM, state, "bad-note-mint-approver"))
            return false;
        stages.Authorized();
        stages.Enter(OpStage::GUARD);
        // Mint only while EFFECTIVELY Open: a stressed house - ratio
        // breach or missed attestation cadence, both possibly derived rather
        // than stored - cannot issue; only redemption and recovery capital.
        if (HouseEffectiveStatus(house, nHeight) != HOUSE_STATUS_OPEN)
            return state.DoS(100, false, REJECT_INVALID, "bad-note-mint-house-not-open");
        stages.Enter(OpStage::WORK);
        // Members-only: new notes go to members
        if (!CheckMembersOnlyOutputs(tx, state, nHeight, house, MembersOnlyMove::ISSUE, nullptr))
            return false;

        // CAPITAL cap: N + total + D <= CapitalCapUnits, the house's capital capacity (its active escrow in mg at the
        // 30-day highest ask, each tranche at its ramp multiple, GOLD_B.md §5) less what it owes outside notes. D =
        // outstanding term deposits: notes and deposits SHARE the one ceiling, so live deposits shrink mint headroom
        // (and vice-versa - ORIGINATE reads live nMintedUnits). All terms are money-range (<= MAX_MONEY), so
        // N + D + total <= 3*MAX_MONEY fits u64; HouseIssueFitsMoneyRange keeps the whole book (with pending swaps
        // and live shortfalls) in money range. Issuing needs a rate posted within GramParams::nRateRefreshSecs
        // (GOLD_B.md §1).
        if (!HouseRateFreshForChecks(ReadView::SoFar, house.nHouseID, nHeight, (int64_t)Params().GetConsensus().GramAt(nHeight).nRateRefreshSecs))
            return state.DoS(0, false, REJECT_INVALID, "bad-note-mint-rate-stale");
        if (house.nMintedUnits > (uint64_t)MAX_MONEY - total ||
                house.nMintedUnits + total > (uint64_t)MAX_MONEY - house.nDepositUnits ||
                !HouseIssueFitsMoneyRange(house, total, nHeight) ||   // the whole book stays in money range
                house.nMintedUnits + total + house.nDepositUnits > CapitalCapUnits(house, nHeight))
            return state.DoS(100, false, REJECT_INVALID, "bad-note-mint-over-cap");

        // RESERVE cap ("the till-at-mint gate"): issuance is ALSO bounded by the
        // house's liquid till - N + mint <= till / nTillMinBps, less what the
        // house owes outside notes (TillCapUnits).
        //
        // The capital cap and the till floor are a PAIR. With the capital cap
        // alone a house could top up escrow and mint against it holding ZERO
        // reserves, in one transaction, walking itself through the floor and
        // only being caught a cadence later at attestation. A bank whose mint
        // room is till-gated survives every modelled panic with no fee at all;
        // capital-gated only, it dies at all of them.
        //
        // The till is the sECX this mint itself proves unspent (the reserve proofs, GOLD_B.md §5), not a stored
        // attestation the house could have spent since. No proofs: a till of 0.
        // From the gold and USD switch the proofs may show gold and USD tokens too (D-2026-12-23-3, draft 4 F and I).
        CAmount amountTill = 0;
        HouseTillTokens vTillTokens;
        if (!mint.vReserveProofs.empty() &&
                !VerifyReserveProofs(house.houseID, mint.nAsOfHeight, mint.vReserveProofs, tx.vin, nHeight, fnGetProofCoin,
                                     fnGetBlockHash, amountTill, state, "bad-note-mint-reserve", path,
                                     NativeTokensOn(nHeight) ? &vTillTokens : nullptr, house.nHouseID))
            return false;
        const uint64_t reserveCap = TillCapUnits(house, nHeight, amountTill, &vTillTokens);
        if (house.nMintedUnits + total > reserveCap)
            return state.DoS(100, false, REJECT_INVALID, "bad-note-mint-under-reserved");

        house.nMintedUnits += total;
        houseOut = house;
        fHouseChanged = true;
        return true;
    }

    if (tx.nNoteOp == NOTE_OP_TRANSFER) {
        NoteTransfer xfer;
        if (!DecodeNotePayload(tx.vchNotePayload, xfer))
            return state.DoS(100, false, REJECT_INVALID, "bad-note-transfer-payload");

        // The sender authorizes the exact split + destinations (this is what
        // binds the trailer payload the legacy input sighash does not cover).
        stages.Enter(OpStage::AUTH);
        if (!FbVerifyStrict(CPubKey(xfer.vchSenderPubKey),
                NoteTransferSigHash(tx), xfer.vchSenderSig))
            return state.DoS(100, false, REJECT_INVALID, "bad-note-transfer-sig");
        stages.Authorized();
        // Members-only: notes pass on only to members, or back to the sender's own key. The house must be known
        // (fail closed; notes of a house that does not exist cannot exist).
        CHouseHeader house;   // its header alone
        if (!fnGetHouseHeader(xfer.nHouseID, house))
            return state.DoS(100, false, REJECT_INVALID, "bad-note-unknown-house");
        stages.Enter(OpStage::WORK);
        if (!CheckMembersOnlyOutputs(tx, state, nHeight, house, MembersOnlyMove::PASS_ON, &xfer.vchSenderPubKey))
            return false;
        return true; // no house-state change
    }

    if (tx.nNoteOp == NOTE_OP_REDEEM) {
        NoteRedeem redeem;
        if (!DecodeNotePayload(tx.vchNotePayload, redeem))
            return state.DoS(100, false, REJECT_INVALID, "bad-note-redeem-payload");
        // Draft 4 A and G (D-2026-12-23-3): the discharge that restates token choices, from the gold and USD switch.
        const bool fChoiceDischarge = redeem.fPreAuthDischarge == NOTE_DISCHARGE_CHOICE;
        if (fChoiceDischarge && !NativeTokensOn(nHeight))
            return state.DoS(100, false, REJECT_INVALID, "bad-note-redeem-discharge-choice-not-yet");
        const bool fDischarge = redeem.fPreAuthDischarge != 0;
        const size_t nEntries = redeem.vDischarge.size();   // 1..MAX_NOTE_DISCHARGE_ENTRIES in a discharge (shape)
        // A discharge the house authorised (protective in the mempool) carries its rate key and that key's signature
        // over the whole transaction (shape: both or neither). Without them nothing in it is signed over this tx: each
        // entry's pre-auth is a standing signature, made public by its DEMAND, so the form has no tx-binding authorizer
        // (record checks first, every pre-auth verify after them).
        const bool fHouseAuth = fDischarge && !redeem.vchHolderPubKey.empty();
        if (fDischarge && !fHouseAuth)
            stages.SetForm(OpAuth::NONE);
        // Each entry is paid at its own output (NoteDischargePayoutVout, mirroring CLAIM; in range by the shape check),
        // to the script its holder pre-authorised: compared from the tx's bytes alone, before any signature or record.
        if (fDischarge) {
            for (size_t k = 0; k < nEntries; k++) {
                const std::vector<unsigned char>& vchPayout = redeem.vDischarge[k].vchPayoutScript;
                if (tx.vout[NoteDischargePayoutVout(k, redeem.fBrassage != 0)].scriptPubKey !=
                        CScript(vchPayout.begin(), vchPayout.end()))
                    return state.DoS(100, false, REJECT_INVALID, "bad-note-redeem-discharge-payout-script");
            }
        }

        stages.Enter(OpStage::AUTH);
        CHouse house;
        if (!fnGetHouse(redeem.nHouseID, house))
            return state.DoS(100, false, REJECT_INVALID, "bad-note-unknown-house");

        // The house's authorisation: its rate key as of the block's start, and that key's signature over the whole
        // transaction. A key that is no longer the house's is a race with its SETKEY in the mempool (0; the stale sweep
        // evicts it). A bad signature scores as the refusals around it do (0 on the mempool's paths), never as
        // state-independent: its digest commits to the house's dense id, which a reorg can remap (and two houses can
        // share a rate key), so a discharge honest on its sender's chain can fail it on ours.
        if (fHouseAuth) {
            std::vector<unsigned char> vchRateKey;
            if (!HouseRateKeyForChecks(ReadView::BlockStart, redeem.nHouseID, vchRateKey) ||
                    vchRateKey != redeem.vchHolderPubKey)
                return state.DoS(fMempool ? 0 : 100, false, REJECT_INVALID, "bad-note-redeem-discharge-house-key");
            if (!FbVerifyStrict(CPubKey(redeem.vchHolderPubKey), NoteDischargeHouseSigHash(tx, house.houseID),
                                redeem.vchHolderSig))
                return state.DoS(100, false, REJECT_INVALID, "bad-note-redeem-discharge-house-auth");
            stages.Authorized();
        }

        // ONE pass over the inputs for everything the checks below read from them - a plain redeem's uniform demand
        // tag; a discharge's coins mapped to their entries (each entry's units and uniform tag); and the count of
        // protested coins - instead of a coin read per input per check.
        std::vector<uint64_t> vEntryUnits(nEntries, 0);
        std::vector<uint64_t> vEntryAuthTotal(nEntries, 0);   // each demand's signed total (the rounding's measure)
        std::vector<uint32_t> vEntryTag(nEntries, 0);         // the protested marker normalized away
        std::vector<CAmount> vEntryDust(nEntries, 0);         // the sats its burned custody coins carry
        bool fBurnCustodyBad = false, fBurnMixedDemand = false;
        uint32_t nDemandTagIn = 0, nProtestedBurnedIn = 0;
        for (const CTxIn& in : tx.vin) {
            Coin coin;
            if (!fnGetCoin(in.prevout, coin) || !coin.fNote)
                continue;
            if (NoteDemandIsProtested(coin.nDemandHeight))
                nProtestedBurnedIn++;
            if (!fDischarge) {
                if (coin.nDemandHeight != 0 && nDemandTagIn == 0)
                    nDemandTagIn = coin.nDemandHeight;   // tx_verify: uniform across inputs
                continue;
            }
            // The entry this coin's custody names (tx_verify pins the same; kept here so the sums below can never
            // count a coin against an entry it doesn't belong to).
            uint256 id;
            if (!NoteCustodyDemandId(coin.out.scriptPubKey, id)) {
                fBurnCustodyBad = true;
                continue;
            }
            const auto it = std::lower_bound(redeem.vDischarge.begin(), redeem.vDischarge.end(), id,
                [](const NoteDischargeEntry& e, const uint256& v) { return e.demandId < v; });
            if (it == redeem.vDischarge.end() || it->demandId != id ||
                    !NoteCustodyKeyIs(coin.out.scriptPubKey, it->vchHolderPubKey)) {
                fBurnCustodyBad = true;
                continue;
            }
            const size_t k = it - redeem.vDischarge.begin();
            const uint32_t nTag = coin.nDemandHeight & ~NOTE_DEMAND_PROTESTED_BIT;
            if (vEntryUnits[k] != 0 && nTag != vEntryTag[k])
                fBurnMixedDemand = true;
            vEntryTag[k] = nTag;
            vEntryUnits[k] += coin.nNoteUnits;   // the sum over all entries is nNoteUnitsIn (tx_verify, range-checked)
            vEntryDust[k] += coin.out.nValue;    // the inputs' sum is in MoneyRange (tx_verify)
        }

        // Authorization, two modes:
        // - PLAIN: the holder authorizes burning U units AND (by binding hashOutputs) the exact payout - so they
        //   never surrender notes without the payment they signed for.
        // - DISCHARGE: the house executes each entry's STANDING authorisation alone. The demand-time signature
        //   binds (house, unit vector, payout script, demand id) - NOT this tx's outputs, which did not exist when
        //   it was signed. What protects each holder instead is the consensus floor and the exact-script payout at
        //   its own output (above); what protects the house is that each digest verifies against the holder key the
        //   burned coins' custody scripts pin, so only the real authorisation can move these coins. The pre-auths are
        //   payload work: verified after the record checks, below.
        if (fDischarge) {
            if (fBurnCustodyBad)
                return state.DoS(100, false, REJECT_INVALID, "bad-note-redeem-discharge-custody");
            if (fBurnMixedDemand)
                return state.DoS(100, false, REJECT_INVALID, "bad-note-redeem-discharge-mixed-demand");
            // A discharge burns AT MOST each vector's sum, not exactly it. The holder can plain-REDEEM part of its own
            // demand (legal, tx_verify), and with an exact sum the house could never discharge the rest, so a
            // protest would run its cure out. Strangers' units still can't ride a signature: every burned coin
            // carries its entry's demand id. Each floor is priced on the units burned for that entry, and the protest
            // counter is per marked coin, so partial discharges stay exact. Every entry burns at least one coin.
            // All of these before any signature is checked.
            for (size_t k = 0; k < nEntries; k++) {
                uint64_t nAuthTotal = 0;
                for (const uint64_t u : redeem.vDischarge[k].vPreAuthUnits)
                    nAuthTotal += u;   // overflow-checked at shape (SumNoteUnits)
                if (vEntryUnits[k] == 0 || vEntryUnits[k] > nAuthTotal)
                    return state.DoS(100, false, REJECT_INVALID, "bad-note-redeem-discharge-sum");
                vEntryAuthTotal[k] = nAuthTotal;
                // Unreachable (tx_verify refuses any coin that isn't pre-auth): the floor below must never be skipped.
                if (NoteDemandHeightOf(vEntryTag[k]) == 0)
                    return state.DoS(100, false, REJECT_INVALID, "bad-note-redeem-discharge-not-preauth");
            }
        } else {
            if (!FbVerifyStrict(CPubKey(redeem.vchHolderPubKey),
                    NoteRedeemSigHash(tx), redeem.vchHolderSig))
                return state.DoS(100, false, REJECT_INVALID, "bad-note-redeem-sig");
            stages.Authorized();   // tx_verify pins every spent note to this key
        }

        stages.Enter(OpStage::GUARD);
        // Redemption stays open AT PAR through Stressed to the last day (the
        // record's invariant: the window never quietly closes). Blocked at
        // effective Insolvent (the pro-rata waterfall replaces it) and after
        // wind-down.
        //
        // At DEFERRED the option clause has been invoked: par redemption stops
        // and the holder QUEUES instead (NOTE_OP_DEMAND), accruing interest
        // from the date of demand. The suspended house MAY pay DEMANDED notes
        // - from new money (a redeem never spends escrow, so the locked till
        // stays locked until reopen) and at least the consensus floor below.
        // UNDEMANDED notes cannot redeem while suspended. The demanded/undemanded test needs the input coins, so
        // the Deferred arm is decided after the tag scan (fDeferredHouse).
        const char chEffRedeem = HouseEffectiveStatus(house, nHeight);
        const bool fDeferredHouse = (chEffRedeem == HOUSE_STATUS_DEFERRED);
        if (!fDeferredHouse && chEffRedeem != HOUSE_STATUS_OPEN && chEffRedeem != HOUSE_STATUS_STRESSED)
            return state.DoS(100, false, REJECT_INVALID, "bad-note-redeem-house-closed");

        // Draft 4 A: the token units a discharge delivers are unfrozen at the parent block (in the payment too: its
        // annex carries nothing frozen, and ConnectIssuedTx's frozen flow refuses frozen units going anywhere else).
        if (fChoiceDischarge && !DischargeTokenInputsUnfrozenForChecks(tx, fnGetCoin))
            return state.DoS(100, false, REJECT_INVALID, "bad-note-redeem-discharge-token-frozen");
        // The sECX paid is valued at the house's own bid in effect (D-2026-11-07-1), which the payload names (none
        // named: a holder-signed redemption, whose signature over the outputs alone protects the holder). A discharge
        // pays each entry at least the bid recorded at that entry's demand (GOLD_B §3): vEntryPrice.
        uint64_t nRedeemPrice = 0;   // sats per gram; 0 = none named
        std::vector<uint64_t> vEntryPrice(nEntries, 0);
        if (fDischarge) {
            if (!BoundDischargeRate(redeem.nHouseID, redeem.nRateNamed, nHeight, state, "bad-note-redeem", nRedeemPrice))
                return false;
        } else if (redeem.nRateNamed != 0 || g_nHouseRateTestOverride) {
            if (!BoundHouseRate(redeem.nHouseID, redeem.nRateNamed, nHeight, HouseRateKind::BID, state, "bad-note-redeem",
                                nRedeemPrice))
                return false;
        }

        stages.Enter(OpStage::WORK);
        if (fDischarge) {
            // A choice demand's pre-auth signed its choice (draft 4 A): it verifies only with that choice restated, so
            // a discharge can't relabel the kind or the set the holder named, nor drop them.
            for (size_t k = 0; k < nEntries; k++) {
                const NoteDischargeEntry& e = redeem.vDischarge[k];
                const DemandTokenChoice& c = fChoiceDischarge ? redeem.vDischargeChoice[k] : DemandTokenChoice();
                if (!FbVerifyStrict(CPubKey(e.vchHolderPubKey),
                        NotePreAuthSigHash(redeem.nHouseID, e.vPreAuthUnits, e.vchPayoutScript, e.demandId, c),
                        e.vchPreAuthSig))
                    return state.DoS(100, false, REJECT_INVALID, "bad-note-redeem-discharge-sig-invalid");
            }
            std::map<uint32_t, uint64_t> mapPriceAt;   // one record read per demand height
            for (size_t k = 0; k < nEntries; k++) {
                const uint32_t nDemandH = NoteDemandHeightOf(vEntryTag[k]);
                auto itP = mapPriceAt.find(nDemandH);
                if (itP == mapPriceAt.end())
                    itP = mapPriceAt.emplace(nDemandH, DischargePriceAt(redeem.nHouseID, nRedeemPrice, nDemandH)).first;
                vEntryPrice[k] = itP->second;
            }
        }
        // The value paid to a script, in mg: sECX at the house's bid (no gold on FreeBank, so issued-token outputs pay
        // nothing). A plain redeem sums every output to the holder's script; a discharge values one output per entry.
        const auto fnOutMg = [&](size_t o, uint64_t nPrice) -> unsigned __int128 {
            if (!nPrice || FindIssuedOut(tx, (uint32_t)o))
                return 0;
            return (unsigned __int128)tx.vout[o].nValue * 1000 / nPrice;
        };
        // Unclamped: below a price of 1,000 sats per gram a payment within the money range is worth more than
        // MAX_MONEY mg. (Each output's value is at most MAX_MONEY sats, so the sum stays far inside 128 bits.)
        const auto fnPaidMg = [&](const CScript& script) {
            unsigned __int128 nMg = 0;
            for (size_t o = 0; o < tx.vout.size(); o++) {
                if (tx.vout[o].scriptPubKey == script)
                    nMg += fnOutMg(o, nRedeemPrice);
            }
            return nMg;
        };

        // Brassage inputs, computed ONCE here because the interest floors
        // below need the spread before the brassage block enforces it (the
        // runner bears the spread: a floor of U + interest with no spread
        // deduction would make demand-then-redeem the universal brassage
        // bypass below the till floor).
        // No spread at an Open house (D-2026-11-05-1); otherwise the curve on the till (attested sECX at the 30-day
        // highest ask) against the 2% till floor. The spread is paid in sECX at the house's bid into the escrow pot.
        // The amount is rounded up once over the exact curve (GoldBrassageAmount), not the floored bps times U.
        // A discharge: each entry bears the spread on its own units, at its own price (GoldBrassageAmounts), and the
        // escrow output carries their sum.
        // From the family rules' switch a payment of at least 1 g (NoteDemandRoundsUp) bears the spread rounded down,
        // a smaller one rounded up; the pot takes it rounded up either way.
        const bool fFamilyRules = FamilyRulesOn(nHeight);
        std::vector<CAmount> vEntrySpread, vEntrySpreadDown;
        CAmount amountSpreadOwed = 0;      // mg
        CAmount amountSpreadDown = 0;      // mg, rounded down
        CAmount amountSpreadSats = 0;      // what vout[1] must carry
        if (fDischarge) {
            GoldBrassageAmounts(house, nHeight, vEntryUnits, vEntrySpread, &vEntrySpreadDown);
            for (size_t k = 0; k < nEntries; k++) {
                amountSpreadOwed += vEntrySpread[k];   // each <= its units, so the sum <= nNoteUnitsIn <= MAX_MONEY
                if (vEntrySpread[k] > 0)
                    amountSpreadSats = std::min<CAmount>(amountSpreadSats + MgToSats((uint64_t)vEntrySpread[k], vEntryPrice[k]),
                                                         MAX_MONEY);
            }
        } else {
            std::vector<CAmount> vSpread, vSpreadDown;
            GoldBrassageAmounts(house, nHeight, std::vector<uint64_t>{nNoteUnitsIn}, vSpread, &vSpreadDown);
            amountSpreadOwed = vSpread[0];   // GoldBrassageAmount
            amountSpreadDown = vSpreadDown[0];
            // In sats, rounded up. From the family rules' switch held to MAX_MONEY (MgToSats, as a discharge's
            // entries): below it the cast wraps at a price near 2^62 sats per gram, and a 1-sat pot could pass.
            if (nRedeemPrice)
                amountSpreadSats = fFamilyRules ? MgToSats((uint64_t)amountSpreadOwed, nRedeemPrice)
                    : (CAmount)(((unsigned __int128)amountSpreadOwed * nRedeemPrice + 999) / 1000);
        }
        // At a house that owes a spread, a REDEEM pays it whatever rate it names: naming none (rate 0) is no way around
        // it. The spread is valued at the bound price, so one is needed.
        // (No ban: the house can turn Stressed between the wallet building it and the block.)
        if (amountSpreadOwed > 0 && !nRedeemPrice)
            return state.DoS(0, false, REJECT_INVALID, "bad-note-redeem-brassage-no-price");
        const CAmount amountBrassageSpread = amountSpreadOwed;   // the sECX output
        // What the runner bears: the demanded-note floor below deducts the spread owed, which is paid in sECX at the
        // bound price (a REDEEM that owes a spread must bind one, above). From the family rules' switch a redemption
        // of at least 1 g deducts it rounded down, as a discharge entry of a demand that size does.
        const CAmount amountSpreadBorne = (fFamilyRules && NoteDemandRoundsUp(nNoteUnitsIn)) ? amountSpreadDown
                                                                                            : amountSpreadOwed;
        CAmount amountInterestOwed = 0;   // the demanded notes' interest, set below (no check reads it)

        // DEFERRAL INTEREST (the rate schedule, 10%/yr from block 0).
        // Redeeming notes that were DEMANDED pays principal + interest at
        // the scheduled rate - and unlike ordinary redemption (the holder
        // signs whatever payout they accept), this one has a FLOOR. The compensation
        // for a forced wait must not be renegotiable under duress: a holder who
        // has been queued for months is exactly the party with no bargaining
        // power left.
        {
            // From the one pass over the inputs above: the demand tags for the interest clock (one per entry in a
            // discharge), and the count of PROTESTED coins for the protest-counter decrement below. THE TAG IS READ
            // MASKED from here on: the raw field carries the pre-auth marker bits, and read raw on a pre-auth coin
            // (bit 31 set) it would make nDemandHeight ~2^31, the accrual window compute as zero, and the interest
            // floor vanish on exactly the coins the formal demand exists to protect.
            const uint32_t nProtestedBurned = nProtestedBurnedIn;
            if (!fDischarge) {
                const uint32_t nDemandTag = nDemandTagIn;              // the one pass above
                const uint32_t nDemandHeight = NoteDemandHeightOf(nDemandTag);
                // A suspended house pays DEMANDED notes only. The
                // demand tag is uniform across a redeem's inputs (tx_verify
                // bad-note-inputs-mixed-demand), so one tag decides for all.
                if (fDeferredHouse && nDemandHeight == 0)
                    return state.DoS(100, false, REJECT_INVALID, "bad-note-redeem-deferred");
                if (nDemandHeight != 0) {
                    // The accrual window and the rate schedule live in ONE helper
                    // the wallet mirrors (note.h NoteDemandAccrualWindow): start =
                    // D (plain, suspension-queue demand) or D + W (a formal
                    // pre-auth demand: from window lapse); end = the payment
                    // height, EXCEPT that a note paid while the house is open and
                    // within W of its latest reopen (nDeferEndedHeight >= D) stops
                    // at that reopen. So the note accrues until it is PAID, a
                    // reopen-then-resuspend cannot freeze it, and a house that pays
                    // promptly after reopening owes nothing for the time since.
                    // From the family rules' switch: one division over every window, up on a redemption of at least
                    // 1 g, down below it (NoteDemandInterestOwed).
                    const CAmount amountInterest = fFamilyRules
                        ? NoteDemandInterestOwed(house, nDemandTag, nNoteUnitsIn, (uint32_t)nHeight,
                                                 Params().GetConsensus(), NoteDemandRoundsUp(nNoteUnitsIn))
                        : NoteDemandInterest(house, nDemandTag, nNoteUnitsIn, (uint32_t)nHeight,
                                             Params().GetConsensus());
                    amountInterestOwed = amountInterest;
                    // THE FLOOR, the same in both modes (the two redeem paths agree
                    // on who bears the spread): U + interest - spread to the
                    // holder's side, the spread to the pot via the ordinary
                    // brassage block below. The RUNNER bears the brassage; the
                    // house's total outlay is U + interest either way.
                    const CAmount amountDue = (CAmount)nNoteUnitsIn + amountInterest - amountSpreadBorne;
                    // Sum everything paid to the holder's own script. Below the family rules' switch the sum is held
                    // to MAX_MONEY first, so a floor past it (units + interest) could never be met; from it, compared
                    // whole.
                    const CScript scriptHolder = NoteScriptForPubKey(redeem.vchHolderPubKey);
                    const unsigned __int128 nPaidMg = fnPaidMg(scriptHolder);
                    const unsigned __int128 nPaidCounted = FamilyRulesOn(nHeight) ? nPaidMg
                        : std::min<unsigned __int128>(nPaidMg, (unsigned __int128)MAX_MONEY);
                    if (amountDue > 0 && nPaidCounted < (unsigned __int128)amountDue)
                        return state.DoS(100, false, REJECT_INVALID, "bad-note-redeem-interest-short");
                }
            } else {
                // Each entry's floor on its own: its units + its interest (from its own demand tag) - the spread on its
                // units, paid to ITS pre-authorised script (the standing instruction its holder signed, not the
                // holder-key script) at ITS own output, valued at ITS price. The output positions are fixed
                // (NoteDischargePayoutVout, mirroring CLAIM) and distinct, so no output meets two floors.
                DischargeTokenCache mapDischargeToken;   // each delivered token's record read once for the op
                for (size_t k = 0; k < nEntries; k++) {
                    const NoteDischargeEntry& e = redeem.vDischarge[k];
                    // From the family rules' switch the rounding is measured by the demand's signed total, not the
                    // units this entry burns: a demand of at least 1 g paid in pieces still rounds for the holder.
                    const bool fUp = fFamilyRules && NoteDemandRoundsUp(vEntryAuthTotal[k]);
                    const CAmount amountInterest = fFamilyRules
                        ? NoteDemandInterestOwed(house, vEntryTag[k], vEntryUnits[k], (uint32_t)nHeight,
                                                 Params().GetConsensus(), fUp)
                        : NoteDemandInterest(house, vEntryTag[k], vEntryUnits[k], (uint32_t)nHeight,
                                             Params().GetConsensus());
                    amountInterestOwed += amountInterest;
                    const CAmount amountEntrySpreadBorne = fUp ? vEntrySpreadDown[k] : vEntrySpread[k];
                    const CAmount amountDue = (CAmount)vEntryUnits[k] + amountInterest - amountEntrySpreadBorne;
                    const size_t o = NoteDischargePayoutVout(k, redeem.fBrassage != 0);   // its script compared in BYTES
                    const CScript scriptPayout(e.vchPayoutScript.begin(), e.vchPayoutScript.end());
                    // A demand made from the family rules' switch passed DEMAND's payout checks on its own payout, so
                    // the house always holds a pre-auth it can pay; one its holder signed over the same id to another
                    // script meets the same checks here. An older demand may predate them: its payout stands.
                    if (FamilyRulesOn((int)NoteDemandHeightOf(vEntryTag[k])) &&
                            PreAuthPayoutClass(scriptPayout, house.houseID) != 0)
                        return state.DoS(100, false, REJECT_INVALID, "bad-note-redeem-discharge-payout-script");
                    // From the family rules' switch the output also carries the sats of the custody coins the entry
                    // burns, on top of its floor: anyone may build a discharge, and the dust would otherwise be the
                    // builder's to spend (on its fee, or on outputs no rule pins). Only the rest counts toward the floor.
                    CAmount amountOut = tx.vout[o].nValue;
                    if (fFamilyRules) {
                        if (amountOut < vEntryDust[k])
                            return state.DoS(100, false, REJECT_INVALID, "bad-note-redeem-interest-short");
                        amountOut -= vEntryDust[k];
                    }
                    // Draft 4 H: with the tokens its holder named delivered at its output (draft 4 A, B, G), the entry's
                    // value is their grams plus the output's sECX at its price; the floor and the spread are unchanged.
                    unsigned __int128 nPaidMg = (!vEntryPrice[k] || FindIssuedOut(tx, (uint32_t)o))
                                                    ? 0 : (unsigned __int128)amountOut * 1000 / vEntryPrice[k];
                    if (fChoiceDischarge) {
                        const DemandTokenChoice& c = redeem.vDischargeChoice[k];
                        uint64_t nTokenMg = 0;
                        std::string strToken;
                        if (!DischargeTokenValueForChecks(tx, (uint32_t)o, redeem.nHouseID, c,
                                                          NoteDemandHeightOf(vEntryTag[k]), nHeight, nTokenMg, strToken,
                                                          &mapDischargeToken))
                            return state.DoS(100, false, REJECT_INVALID, "bad-note-redeem-discharge-" + strToken);
                        if (FindIssuedOut(tx, (uint32_t)o))
                            nPaidMg = (unsigned __int128)nTokenMg +
                                (vEntryPrice[k] ? (unsigned __int128)amountOut * 1000 / vEntryPrice[k] : 0);
                        // Draft 4 B: the public count rises whenever the tokens fall short of what the entry is owed.
                        if (c.IsSet() && (CAmount)nTokenMg < amountDue)
                            house.CountChoicePaidShort(c.nKind == ISSUED_KIND_USD_CENTS);
                    }
                    if (amountDue > 0 && nPaidMg < (unsigned __int128)amountDue)
                        return state.DoS(100, false, REJECT_INVALID, "bad-note-redeem-interest-short");
                }
            }
            // The decrement: burning PROTESTED coins retires their share of the
            // open-protest count, and the origin fields clear ONLY at zero -
            // one continuous insolvency clock until the protested queue is
            // GENUINELY clear (house.cpp: "the window clock never resets
            // without a real recovery"). Counted per COIN, not per protest op:
            // the counter is incremented by the number of marked coins a
            // protest re-issues, so per-coin decrement is the exact inverse
            // and partial-protest splits stay conserved. Applies to BOTH
            // redeem modes - a voluntary holder-signed redeem satisfies the
            // demand just as fully as a discharge - and across every entry of a batch. (CLAIM does not decrement:
            // effective-Insolvent is terminal and the waterfall has replaced
            // the protest machinery outright.) The clamp is defensive only -
            // exact bookkeeping cannot underflow - because a REJECT here would
            // let a counter bug brick redemption for every holder of the
            // house, which is strictly worse than a wrong counter.
            // HouseProtestPaid: the clamp, and the last protest paid ends the episode (nEpisodeEndHeight); the heights
            // are not cleared at zero.
            if (nProtestedBurned > 0)
                HouseProtestPaid(house, nProtestedBurned, (uint32_t)nHeight);
        }

        // DYNAMIC BRASSAGE (D-2026-11-05-1). A redemption from a
        // house that is not Open (Stressed, Deferred) while its counted gold till
        // is below the 2% floor pays a spread INTO THE ESCROW POT - so the holder
        // who runs compensates the holders who stay, instead of stranding them.
        // Par redemption on a fractional reserve always lowers the ratio, which
        // is what makes the exit a race; this prices it.
        //
        // Demanded notes are NOT exempt: an exemption keyed on the permanent
        // nDemandHeight coin tag would make a once-demanded note brassage-free
        // forever. A queued note paid WHILE SUSPENDED owes whatever spread the
        // house's gold till implies, like any other exit; the interest floor
        // above already deducts it (the runner bears it).
        {
            const CAmount amountSpread = amountBrassageSpread;   // hoisted above (the interest floor needs it first)

            const CScript scriptEscrow = HouseEscrowScript(house.houseID);
            if (amountSpread > 0) {
                if (!redeem.fBrassage)
                    return state.DoS(100, false, REJECT_INVALID, "bad-note-redeem-brassage-missing");
                if (tx.vout[1].scriptPubKey != scriptEscrow)
                    return state.DoS(100, false, REJECT_INVALID, "bad-note-redeem-brassage-script");
                // The spread is in mg, paid in sECX at the bound price, so a redemption that owes one must bind a
                // price. (amountSpreadSats, above: a discharge sums each entry's spread at its own price.)
                if (!nRedeemPrice)
                    return state.DoS(100, false, REJECT_INVALID, "bad-note-redeem-brassage-no-price");
                if (tx.vout[1].nValue < amountSpreadSats)
                    return state.DoS(100, false, REJECT_INVALID, "bad-note-redeem-brassage-short");
            } else if (redeem.fBrassage) {
                // No spread owed: an escrow-script output here would enter the
                // UTXO set with no consensus tracking behind it.
                return state.DoS(100, false, REJECT_INVALID, "bad-note-redeem-brassage-unexpected");
            }
            // No OTHER output may carry the escrow script (only vout[1] is
            // re-tagged, so any other would be an untagged anyone-can-spend coin).
            for (size_t o = 0; o < tx.vout.size(); o++) {
                if ((o != 1 || !redeem.fBrassage) && tx.vout[o].scriptPubKey == scriptEscrow)
                    return state.DoS(100, false, REJECT_INVALID, "bad-note-redeem-stray-escrow");
            }
            // The spread joins the pot, so its outpoint must be enumerable.
            // (Escrow change must carry value: the spread is at least 1 sat here - fBrassage needs amountSpread > 0
            // and a price - so this never refuses; it lists through the one helper all the same.)
            if (!ApplyEscrowLists(house, tx, nHeight, state))
                return false;
        }

        // Retire the burned units from the outstanding total (cannot underflow -
        // the units exist as spent note coins the house minted).
        if (house.nMintedUnits < nNoteUnitsIn)
            return state.DoS(100, false, REJECT_INVALID, "bad-note-redeem-underflow");
        house.nMintedUnits -= nNoteUnitsIn;
        houseOut = house;
        fHouseChanged = true;
        return true;
    }

    if (tx.nNoteOp == NOTE_OP_DEMAND) {
        NoteDemand dem;
        if (!DecodeNotePayload(tx.vchNotePayload, dem))
            return state.DoS(100, false, REJECT_INVALID, "bad-note-demand-payload");
        // Draft 4 A (D-2026-12-23-3): the holder's token choice, modes 3 and 4, from the gold and USD switch. In every
        // rule below but the choice's own, a choice demand is its base mode (1 or 2).
        const bool fChoice = NoteDemandModeHasChoice(dem.fPreAuth);
        if (fChoice && !NativeTokensOn(nHeight))
            return state.DoS(100, false, REJECT_INVALID, "bad-note-demand-choice-not-yet");
        // D-2026-12-23-9: from the switch every mode carries S, the height whose bid its holder saw, and confirms only
        // at S <= h <= S + 11, the window it is priced over (none before the switch). Only this confirmation: nothing
        // later on its notes is refused for its age.
        if (const char* pszBid = DemandBidHeightRefusal(dem.nBidHeight, nHeight, NativeTokensOn(nHeight)))
            return state.DoS(100, false, REJECT_INVALID, std::string("bad-note-demand-") + pszBid);
        const uint8_t nMode = NoteDemandBaseMode(dem.fPreAuth);
        const DemandTokenChoice choice = fChoice ? dem.choice : DemandTokenChoice();
        // From the family rules' switch a pre-authorised demand under 1 g is one coin. Its payment rounds against the
        // holder (NoteDemandRoundsUp), and a discharge entry may burn part of a demand's coins, so a house could pay a
        // multi-coin one in pieces, each rounded down. One coin is one payment. (The wallets build one coin.)
        if (nMode != NOTE_DEMAND_MODE_PLAIN && dem.vUnits.size() > 1 && FamilyRulesOn(nHeight)) {
            uint64_t nTotal = 0;
            for (const uint64_t u : dem.vUnits)
                nTotal += u;   // overflow-checked at shape (SumNoteUnits)
            if (!NoteDemandRoundsUp(nTotal))
                return state.DoS(100, false, REJECT_INVALID, "bad-note-demand-preauth-coins");
        }

        stages.Enter(OpStage::AUTH);
        CHouse house;
        // as of the block's start; writes nothing on it
        if (!ReadHouse(ReadView::BlockStart, dem.nHouseID, house, fnGetHouse))
            return state.DoS(100, false, REJECT_INVALID, "bad-note-unknown-house");

        // CheckTxInputs pins an upgrade's prior height to the spent notes' tag; the tip sweep re-runs only this check,
        // so notes a reorg re-tagged (their plain DEMAND now at another height) evict the upgrade. One tag across the
        // inputs (CheckTxInputs), so the first note coin is read (the tx's own input: AUTH allows it).
        if (dem.fPreAuth) {
            for (const CTxIn& in : tx.vin) {
                Coin coin;
                if (fnGetCoin(in.prevout, coin) && coin.fNote) {
                    if (!CheckDemandTermsPinned(tx, coin, state))
                        return false;
                    break;
                }
            }
        }
        // The holder authorizes the exact re-issue (units + outputs). Checked before the status read and the member
        // reads below, so a refused demand costs a peer a real signature first.
        if (!FbVerifyStrict(CPubKey(dem.vchHolderPubKey),
                NoteDemandSigHash(tx), dem.vchHolderSig))
            return state.DoS(100, false, REJECT_INVALID, "bad-note-demand-sig");
        stages.Authorized();
        stages.Enter(OpStage::GUARD);
        // One op, modes keyed on house status (D-2026-10-02-1):
        // - DEFERRED: the option clause is running; the holder queues, either
        //   PLAIN (mode 0: only the holder can redeem it, and the note stays
        //   transferable) or PRE-AUTH QUEUE (mode 2: the house can pay it alone,
        //   so it can always end the 10% by paying). Mode 1 is refused here: it
        //   would start the clock at window lapse, but a suspended house's
        //   queue accrues from the demand.
        // - OPEN / STRESSED: the formal demand - pre-auth REQUIRED (mode 1).
        //   It starts no interest clock the house never agreed to: inside the
        //   window the house owes par exactly, and the clock the house DID
        //   agree to - by being a note issuer - starts only when it lets the
        //   demand lapse.
        //   Mode 2 here only as an UPGRADE of an earlier plain queue demand
        //   (tx_verify pins that an upgrade is mode 2 with the original height).
        // - INSOLVENT / wound down: the waterfall (or nothing) has replaced
        //   redemption; nothing to demand.
        {
            const char chEff = HouseEffectiveStatus(house, nHeight);
            const bool fUpgrade = dem.nPriorDemandHeight != 0;
            if (chEff == HOUSE_STATUS_DEFERRED) {
                if (nMode == NOTE_DEMAND_MODE_PREAUTH)
                    return state.DoS(100, false, REJECT_INVALID, "bad-note-demand-preauth-queue-required");
            } else if (chEff == HOUSE_STATUS_OPEN || chEff == HOUSE_STATUS_STRESSED) {
                if (nMode == NOTE_DEMAND_MODE_PLAIN)
                    return state.DoS(100, false, REJECT_INVALID, "bad-note-demand-preauth-required");
                if (nMode == NOTE_DEMAND_MODE_PREAUTH_QUEUE && !fUpgrade)
                    return state.DoS(100, false, REJECT_INVALID, "bad-note-demand-queue-not-deferred");
            } else {
                return state.DoS(100, false, REJECT_INVALID, "bad-note-demand-house-closed");
            }
        }
        stages.Enter(OpStage::WORK);
        // Members-only: a PLAIN demand re-issues to any P2PKH the holder names (shape only), so it is held to the
        // rule. Pre-auth demands re-issue into custody pinned to the holder.
        if (nMode == NOTE_DEMAND_MODE_PLAIN &&
                !CheckMembersOnlyOutputs(tx, state, nHeight, house, MembersOnlyMove::PASS_ON, &dem.vchHolderPubKey))
            return false;

        if (nMode != NOTE_DEMAND_MODE_PLAIN) {
            // The demand's id, the choice in it when there is one (draft 4 A): the custody carries it, the pre-auth signs it.
            const uint256 demandId = NoteDemandId(tx, dem.vUnits, dem.vchPayoutScript, choice, dem.nBidHeight);
            // The STANDING authorisation must verify NOW, at demand time - a
            // demand carrying a bad pre-auth sig would be a claim the house
            // can never discharge, and the teeth would fire against a house
            // that was never actually authorized to pay.
            if (!FbVerifyStrict(CPubKey(dem.vchHolderPubKey),
                    NotePreAuthSigHash(dem.nHouseID, dem.vUnits, dem.vchPayoutScript, demandId, choice), dem.vchPreAuthSig))
                return state.DoS(100, false, REJECT_INVALID, "bad-note-demand-preauth-sig-invalid");
            // Draft 4 A: the tokens the holder names are native charter entries of this house, live for 30 days or
            // more at the block's start and of the choice's kind; a USD choice needs the house's USD bid in effect
            // (the discharge values USD tokens at it, draft 4 H). Read as of the block's start (draft 4 J).
            if (fChoice) {
                std::string strChoice;
                if (!DemandChoiceAllowedForChecks(ReadView::BlockStart, dem.nHouseID, choice, nHeight, strChoice))
                    return state.DoS(100, false, REJECT_INVALID, "bad-note-demand-choice-" + strChoice);
            }
            // The payout script must not be THIS house's escrow script: the
            // discharge's stray-escrow rule (an untracked escrow-script output
            // would enter the UTXO set anyone-can-spend) makes such a payout
            // UNBUILDABLE, so accepting the demand would hand the holder a
            // claim whose non-payment is guaranteed - protest teeth against a
            // house that cannot comply. Reject the poison at the door.
            // Nor any script consensus refuses a payout to (unspendable, or an escrow, custody or fund script) - such
            // a demand could never be discharged and, the oldest in the queue, would hold up every capital payout
            // behind it. And only a script every stock node relays a payment to (the discharge pays it exactly).
            const CScript scriptPayout(dem.vchPayoutScript.begin(), dem.vchPayoutScript.end());
            const int nPayoutClass = PreAuthPayoutClass(scriptPayout, house.houseID);
            if (nPayoutClass == 1)
                return state.DoS(100, false, REJECT_INVALID, "bad-note-demand-preauth-script-escrow");
            if (nPayoutClass == 2)
                return state.DoS(100, false, REJECT_INVALID, "bad-note-demand-preauth-script-unpayable");
            // The re-issue must land on the DEMANDING HOLDER's custody script
            // exactly (shape only proved custody-shaped): the protest pin and
            // the discharge digest both resolve through the keyid embedded
            // here, so a stranger's keyid would strand the coins.
            // Every custody output carries this DEMAND's id, the one the pre-auth signed. The id commits to the payout
            // script and the unit vector too (NoteDemandId), so a replaced DEMAND's signature can't discharge it.
            const CScript scriptCustody = NoteDemandCustodyScript(dem.vchHolderPubKey, demandId);
            for (size_t i = 0; i < dem.vUnits.size(); i++) {
                if (tx.vout[i].scriptPubKey != scriptCustody)
                    return state.DoS(100, false, REJECT_INVALID, "bad-note-demand-custody-script");
            }
        }

        // No house state changes: the units stay outstanding (a demanded note
        // is still a liability), so a demand does NOT take the one-op-per-house
        // slot and any number of holders can queue in the same block. True in
        // BOTH modes - the pre-auth writes nothing onto CHouse either; only a
        // PROTEST does.
        return true;
    }

    if (tx.nNoteOp == NOTE_OP_PROTEST) {
        NoteProtest pro;
        if (!DecodeNotePayload(tx.vchNotePayload, pro))
            return state.DoS(100, false, REJECT_INVALID, "bad-note-protest-payload");

        stages.Enter(OpStage::AUTH);
        CHouse house;
        if (!fnGetHouse(pro.nHouseID, house))
            return state.DoS(100, false, REJECT_INVALID, "bad-note-unknown-house");

        // The window edge, INCLUSIVE at D + W: the sheet's "sat undischarged
        // for HOUSE_DEMAND_WINDOW blocks" is first true at exactly that
        // height. tx_verify has pinned pro.nDemandTag to the spent coins'
        // tag (with the marker added), so the height read here is the real
        // demand's; the zero check is defensive depth only.
        const uint32_t nDemandH = NoteDemandHeightOf(pro.nDemandTag);
        if (nDemandH == 0)
            return state.DoS(100, false, REJECT_INVALID, "bad-note-protest-tag");
        // Every demand's week to pay starts again at a recovery from suspension: no protest is valid while the house
        // is suspended, so a week that ran out then would let its holder protest the block the house recovers, and a
        // recovery would trigger the stress cascade (or, inside the cure spacing, insolvency). A QUEUE demand (filed
        // while suspended) could not be paid at par then either. Deposits restart the same way
        // (validation_deposit.cpp), and the interest rule counts payment within the week after the reopen as on time.
        uint32_t nWindowStart = HouseDemandWindowStart(house, nDemandH);
        if (NoteDemandIsQueue(pro.nDemandTag)) {
            // A QUEUE demand's week also starts no earlier than the coins became pre-auth: an upgrade keeps
            // the ORIGINAL demand height in the tag, but until the upgrade the
            // house could not pay alone, so its week starts at the upgrade. An
            // unprotested queue coin cannot be transferred, so its creation
            // height IS its demand or upgrade height (a protest re-issue only
            // happens after the window, and then the protested bit refuses a
            // second protest anyway).
            // Only note inputs move the start. An input the tip can't resolve is a fee coin from a pooled parent:
            // ATMP refuses a PROTEST of a pooled note output first (unconfirmed-credit-parent,
            // SpendsPooledCreditOutput (b)), and in a block every input resolves (CheckTxInputs), so skipping it
            // can't shorten the window.
            for (const CTxIn& in : tx.vin) {
                Coin coin;
                if (!fnGetCoin(in.prevout, coin) || coin.IsSpent())
                    continue;
                if (coin.fNote && (uint32_t)coin.nHeight > nWindowStart)
                    nWindowStart = (uint32_t)coin.nHeight;
            }
        }

        // The payload's priors must equal the record being overwritten (the
        // nPrevLastActivation idiom), so a replayed or displaced PROTEST fails.
        if (pro.nPrevProtestOpen != house.nProtestOpen ||
                pro.nPrevProtestHeight != house.nProtestHeight ||
                pro.nPrevProtestDemandHeight != house.nProtestDemandHeight)
            return state.DoS(fMempool ? 0 : 100, false, REJECT_INVALID, "bad-note-protest-prior");

        // The holder authorizes the exact re-issue (units + outputs). With the
        // coins in custody this signature IS the standing proof - the
        // scriptSig is empty by design.
        if (!FbVerifyStrict(CPubKey(pro.vchHolderPubKey),
                NoteProtestSigHash(tx), pro.vchHolderSig))
            return state.DoS(100, false, REJECT_INVALID, "bad-note-protest-sig");
        stages.Authorized();
        stages.Enter(OpStage::GUARD);

        // Valid at Open or Stressed only: at Deferred the option clause
        // already governs (its queue is the declared, compensated form of
        // exactly this grievance), and at effective Insolvent the waterfall
        // has it. A protest at Stressed is deliberate - stress from one origin
        // does not silence protests from another; the origins merge
        // earliest-wins.
        {
            const char chEff = HouseEffectiveStatus(house, nHeight);
            if (chEff != HOUSE_STATUS_OPEN && chEff != HOUSE_STATUS_STRESSED)
                return state.DoS(100, false, REJECT_INVALID, "bad-note-protest-status");
        }
        const uint32_t nLapse = HouseDemandLapse(nWindowStart, nHeight).ValueOr(DEADLINE_IF_UNKNOWN);   // a clock read
        if ((uint32_t)nHeight < nLapse)
            return state.DoS(100, false, REJECT_INVALID, "bad-note-protest-early");

        // Custody preserved, same holder (shape proved custody-SHAPED only), and the same demand - the re-issue copies
        // the demand id the protested coins carry (one demand per protest), so the standing authorisation the DEMAND
        // signed still discharges them.
        uint256 demandIdPro;
        bool fHaveDemandId = false;
        for (const CTxIn& in : tx.vin) {
            Coin coin;
            if (!fnGetCoin(in.prevout, coin) || !coin.fNote)
                continue;
            // CheckTxInputs pins the restated tag to the coins too; the tip sweep re-runs only this check, so coins a
            // reorg re-tagged (their DEMAND now at another height) evict the protest.
            if (!fHaveDemandId && !CheckDemandTermsPinned(tx, coin, state))
                return false;
            uint256 id;
            if (!NoteCustodyDemandId(coin.out.scriptPubKey, id))
                return state.DoS(100, false, REJECT_INVALID, "bad-note-protest-custody-script");
            if (fHaveDemandId && id != demandIdPro)
                return state.DoS(100, false, REJECT_INVALID, "bad-note-protest-mixed-demand");
            demandIdPro = id;
            fHaveDemandId = true;
        }
        if (!fHaveDemandId)
            return state.DoS(100, false, REJECT_INVALID, "bad-note-protest-custody-script");
        const CScript scriptCustody = NoteDemandCustodyScript(pro.vchHolderPubKey, demandIdPro);
        for (size_t i = 0; i < pro.vUnits.size(); i++) {
            if (tx.vout[i].scriptPubKey != scriptCustody)
                return state.DoS(100, false, REJECT_INVALID, "bad-note-protest-custody-script");
        }

        // Effects (the COUNTER): +1 per marked coin re-issued - the exact inverse of the REDEEM decrement, which counts
        // marked coins burned. Before the family rules, a demand whose week ran out by the last episode's end continues
        // that episode while its cure runs; with them on, any protest does (HouseRecordProtest). Either way a holder who
        // paid its own protested coin can't spend the house's cure for it.
        HouseRecordProtest(house, (uint32_t)nHeight, (uint32_t)pro.vUnits.size(), nDemandH, nLapse,
                           HouseClaimOwedInLastEpisode(house, nLapse));
        houseOut = house;
        fHouseChanged = true;
        return true;
    }

    if (tx.nNoteOp == NOTE_OP_CLAIM) {
        NoteClaim claim;
        if (!DecodeNotePayload(tx.vchNotePayload, claim))
            return state.DoS(100, false, REJECT_INVALID, "bad-note-claim-payload");
        // D-2026-12-24-4: with the family rules on, a failed house's claims are paid in two steps (a registration,
        // then a COLLECT); the one-step claim is refused, once its bytes have passed (the shape checked its flag).
        if (FamilyRulesOn(nHeight))
            return state.DoS(10, false, REJECT_INVALID, "bad-note-claim-two-step");

        stages.Enter(OpStage::AUTH);
        CHouse house;
        if (!fnGetHouse(claim.nHouseID, house))
            return state.DoS(100, false, REJECT_INVALID, "bad-note-unknown-house");

        // The holder authorizes burning U units AND (hashOutputs) the exact
        // payout + escrow change they computed.
        if (!FbVerifyStrict(CPubKey(claim.vchHolderPubKey),
                NoteClaimSigHash(tx), claim.vchHolderSig))
            return state.DoS(100, false, REJECT_INVALID, "bad-note-claim-sig");
        stages.Authorized();
        stages.Enter(OpStage::GUARD);

        // The waterfall replaces redemption ONLY at insolvency (usually
        // derived: window expiry is lazy - the claim itself materializes it). One clock for the op (house_clock.h).
        const HouseClock hclock = DeriveHouseClock(house, nHeight);
        if (HouseEffectiveStatus(hclock) != HOUSE_STATUS_INSOLVENT)
            return state.DoS(100, false, REJECT_INVALID, "bad-note-claim-not-insolvent");
        // No claim once the house is closed; none until its book has run off (or the collection window has passed),
        // so the snapshot carries every repayment (FAILED_HOUSE_DESIGN.md B, E).
        if (HouseClosed(house))
            return state.DoS(10, false, REJECT_INVALID, "bad-note-claim-house-closed");
        if (!HouseCollectionDone(hclock, house).ValueOr(false))
            return state.DoS(10, false, REJECT_INVALID, "bad-note-claim-collecting");

        // First waterfall op materializes: status char + the pro-rata
        // denominator snapshot (pot = LIVE escrow coins, units = outstanding).
        stages.Enter(OpStage::WORK);
        if (house.status != HOUSE_STATUS_INSOLVENT) {
            if (!HouseSwapsSettled(hclock, house).ValueOr(false))   // no snapshot while a pending swap can settle
                return state.DoS(0, false, REJECT_INVALID, "bad-note-claim-swaps-pending");
            if (!MaterializeInsolvency(house, hclock, nHeight, fnGetCoin, path))
                return state.DoS(0, false, REJECT_INVALID, "bad-note-claim-no-price");
        }

        // Escrow accounting: what this tx takes out of the pot.
        CAmount amountEscrowIn = 0;
        for (const CTxIn& in : tx.vin) {
            Coin coin;
            if (fnGetCoin(in.prevout, coin) && !coin.IsSpent() && coin.fHouseEscrow)
                amountEscrowIn += coin.out.nValue;
        }
        CAmount amountEscrowChange = 0;
        if (claim.fEscrowChange) {
            // Shape guaranteed vout[1] exists; it must carry the canonical
            // escrow script so AddCoins' payload-driven re-tag matches it.
            if (tx.vout[1].scriptPubKey != HouseEscrowScript(house.houseID))
                return state.DoS(100, false, REJECT_INVALID, "bad-note-claim-escrow-script");
            amountEscrowChange = tx.vout[1].nValue;
        }
        // No other output may carry the escrow script (tag confusion: only
        // vout[1] is re-tagged, so any other escrow-script output would enter
        // the UTXO set as an UNTAGGED anyone-can-spend coin).
        for (size_t o = 0; o < tx.vout.size(); o++) {
            if ((o != 1 || !claim.fEscrowChange) &&
                    tx.vout[o].scriptPubKey == HouseEscrowScript(house.houseID))
                return state.DoS(100, false, REJECT_INVALID, "bad-note-claim-stray-escrow");
        }
        if (amountEscrowChange > amountEscrowIn)
            return state.DoS(100, false, REJECT_INVALID, "bad-note-claim-escrow-inflation");

        const uint64_t nClaimGoldMg = 0;   // no gold on FreeBank; claims are paid in sECX only

        // Pro-rata bound: the fixed snapshot denominator makes claims
        // order-independent - no front-running in the terminal state - and no more than par still owes after the
        // gold, at the snapshot price.
        const CAmount amountEntitlement = ClaimSatsEntitlement(nNoteUnitsIn, nClaimGoldMg, house.amountInsolventPot,
                                                               house.nInsolventUnits, house.nInsolventSatsPerGram);
        if (amountEscrowIn - amountEscrowChange > amountEntitlement)
            return state.DoS(100, false, REJECT_INVALID, "bad-note-claim-over-entitlement");

        if (house.nMintedUnits < nNoteUnitsIn)
            return state.DoS(100, false, REJECT_INVALID, "bad-note-claim-underflow");
        house.nMintedUnits -= nNoteUnitsIn;
        // Track the change outpoint - the pledge lists keep the (now spent)
        // originals, so later claims/settles enumerate the pot through this.
        // Drop any listed coin THIS claim consumed first, so the lists hold
        // only LIVE coins: O(inputs), one key each. Change must carry value.
        if (!ApplyEscrowLists(house, tx, nHeight, state))
            return false;
        houseOut = house;
        fHouseChanged = true;
        return true;
    }

    if (tx.nNoteOp == NOTE_OP_LOCK) {
        // Token MINT RECORD (D-2026-10-08-1; docs-local/MINT_RECORD_SPEC.md). tx_verify has already pinned the inputs
        // to the holder's undemanded P2PKH notes of this house and checked in = locked + change.
        NoteLock lock;
        if (!DecodeNotePayload(tx.vchNotePayload, lock))
            return state.DoS(100, false, REJECT_INVALID, "bad-note-lock-payload");
        stages.Enter(OpStage::AUTH);
        CHouse house;
        if (!fnGetHouse(lock.nHouseID, house))
            return state.DoS(100, false, REJECT_INVALID, "bad-note-unknown-house");
        // Tokens are bearer: anyone can hold them, which a members-only house exists to prevent (as for pools).
        if (house.IsMembersOnly())
            return state.DoS(100, false, REJECT_INVALID, "bad-note-lock-members-only");
        // Both the holder and the house approve the exact lock.
        const uint256 sighash = NoteLockSigHash(tx, house.houseID);
        if (!FbVerifyStrict(CPubKey(lock.vchHolderPubKey), sighash, lock.vchHolderSig))
            return state.DoS(100, false, REJECT_INVALID, "bad-note-lock-sig");
        stages.Authorized();
        stages.Enter(OpStage::GUARD);
        // No new tokens at a suspended or failed house; a stressed house may still convert
        // existing notes, since a lock issues no new liability. Wound down has no notes to lock.
        // State-dependent, so a low ban score (the member-op precedent): an honest relayer can send a lock across a
        // status change.
        const char status = HouseEffectiveStatus(house, nHeight);
        if (status != HOUSE_STATUS_OPEN && status != HOUSE_STATUS_STRESSED)
            return state.DoS(10, false, REJECT_INVALID, "bad-note-lock-house-status");
        if (!VerifyHouseApprovers(house, lock.vApproverIndex, lock.vApproverSig, sighash, house.nThresholdM, state,
                "bad-note-lock-approver"))
            return false;
        // The backing is part of the outstanding notes, never more (defence in depth: locked notes existed).
        if (house.nTokenUnits > house.nMintedUnits || lock.nUnits > house.nMintedUnits - house.nTokenUnits)
            return state.DoS(10, false, REJECT_INVALID, "bad-note-lock-over-outstanding");
        house.nTokenUnits += lock.nUnits;
        houseOut = house;
        fHouseChanged = true;
        return true;
    }

    if (tx.nNoteOp == NOTE_OP_UNLOCK) {
        // Token BURN RECORD: refused once the house is suspended or insolvent, so partners can't burn the token
        // backing into their own notes in the weeks before a failure; from then on it leaves only through token claims.
        // While merely Stressed, burns stay allowed so holders can still redeem at par.
        NoteUnlock unlock;
        if (!DecodeNotePayload(tx.vchNotePayload, unlock))
            return state.DoS(100, false, REJECT_INVALID, "bad-note-unlock-payload");
        uint64_t total = 0;
        if (!SumNoteUnits(unlock.vUnits, total))
            return state.DoS(100, false, REJECT_INVALID, "bad-note-unlock-units");
        stages.Enter(OpStage::AUTH);
        CHouse house;
        if (!fnGetHouse(unlock.nHouseID, house))
            return state.DoS(100, false, REJECT_INVALID, "bad-note-unknown-house");
        // The rule the record exists for: a burn can never exceed what was minted.
        if (total > house.nTokenUnits)
            return state.DoS(10, false, REJECT_INVALID, "bad-note-unlock-over-locked");   // state-dependent
        if (!VerifyHouseApprovers(house, unlock.vApproverIndex, unlock.vApproverSig,
                NoteUnlockSigHash(tx, house.houseID),
                house.nThresholdM, state, "bad-note-unlock-approver"))
            return false;
        stages.Authorized();
        stages.Enter(OpStage::GUARD);
        const char statusUnlock = HouseEffectiveStatus(house, nHeight);
        if (statusUnlock == HOUSE_STATUS_DEFERRED || statusUnlock == HOUSE_STATUS_INSOLVENT)
            return state.DoS(10, false, REJECT_INVALID, "bad-note-unlock-house-status");   // state-dependent
        stages.Enter(OpStage::WORK);
        // A members-only house can't have locked anything; kept so new notes always pass the one rule.
        if (!CheckMembersOnlyOutputs(tx, state, nHeight, house, MembersOnlyMove::ISSUE, nullptr))
            return false;
        house.nTokenUnits -= total;
        houseOut = house;
        fHouseChanged = true;
        return true;
    }

    return state.DoS(100, false, REJECT_INVALID, "bad-note-op");
}
