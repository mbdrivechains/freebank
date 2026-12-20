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
                        CHouse& houseOut, bool& fHouseChanged, bool fMempool)
{
    const MempoolRefusalScoresZero scoreZero(state, fMempool);   // no ban on the mempool path
    fHouseChanged = false;
    const uint256 hashOutputs = BillHashOutputs(tx);

    // The swap (D-2026-11-07-1; GOLD_B.md §4). Checked here against the units check scope (the block so far or the
    // mempool's); ConnectIssuedTx writes the swap records. Times are the chain clock's (active time for the deadline).
    if (IsNoteSwapOp(tx.nNoteOp)) {
        CChainClock clock;
        if (!ChainClockForChecks(clock))
            return state.DoS(0, false, REJECT_INVALID, "bad-note-swap-noclock");
        const Consensus::GramParams& gpSwap = Params().GetConsensus().GramAt(nHeight);
        if (tx.nNoteOp == NOTE_OP_SWAP) {
            NoteSwap sw;
            if (!DecodeNotePayload(tx.vchNotePayload, sw))
                return state.DoS(100, false, REJECT_INVALID, "bad-note-swap-payload");
            CHouse house;
            if (!fnGetHouse(sw.nHouseID, house))
                return state.DoS(100, false, REJECT_INVALID, "bad-note-unknown-house");
            const char chEff = HouseEffectiveStatus(house, nHeight);
            if (chEff != HOUSE_STATUS_OPEN && chEff != HOUSE_STATUS_STRESSED && chEff != HOUSE_STATUS_DEFERRED)
                return state.DoS(0, false, REJECT_INVALID, "bad-note-swap-house-closed");
            if (sw.nUnits != nNoteUnitsIn || house.nMintedUnits < sw.nUnits)
                return state.DoS(100, false, REJECT_INVALID, "bad-note-swap-units");
            // No new swap while a REDEEM at this house would owe the spread, or while it is suspended. A swap exits
            // at par with no spread, and the house can SWAP_DONE an insider's swap, which is the waiver
            // D-2026-11-05-1 point 3 rules out; at a Deferred house it also jumps the suspension queue (undemanded
            // notes can't REDEEM there), so Deferred is refused even with the till at or above the floor.
            // GoldBrassageAmount is the REDEEM path's own spread predicate, so the two can't drift. Swaps already open
            // settle as usual (SWAP_PAY, DONE, CLAIM); the in-kind exit stays open through REDEEM, with the spread. No
            // ban: the status can move under the wallet.
            // The holder signature goes first (D-2026-11-29-1): at a Stressed house the spread predicate walks the
            // house's capital (GoldTillRatioBps -> HouseCapitalForChecks), and its refusal is free (DoS 0), so an
            // unsigned SWAP would be a free probe of that walk.
            if (!FbVerifyStrict(CPubKey(sw.vchHolderPubKey), NoteSwapSigHash(tx), sw.vchHolderSig))
                return state.DoS(100, false, REJECT_INVALID, "bad-note-swap-sig");
            if (chEff == HOUSE_STATUS_DEFERRED || GoldBrassageAmount(house, nHeight, sw.nUnits) > 0)
                return state.DoS(0, false, REJECT_INVALID, "bad-note-swap-spread-owed");
            CCharterToken token;
            if (!HouseCharterTokenForChecks(sw.nHouseID, sw.nChainID, sw.vchContract, clock.nMonoTime, token))
                return state.DoS(0, false, REJECT_INVALID, "bad-note-swap-token");
            CSwapRecord existing;
            if (SwapRecordForChecks(sw.hashLock, existing))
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
            CSwapRecord r;
            if (!SwapRecordForChecks(d.hashLock, r) || r.nHouseID != d.nHouseID)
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
            CSwapRecord r;
            if (!SwapRecordForChecks(p.hashLock, r) || r.nHouseID != p.nHouseID)
                return state.DoS(0, false, REJECT_INVALID, "bad-note-swap-unknown");
            if (!r.Open())
                return state.DoS(0, false, REJECT_INVALID, "bad-note-swap-settled");
            if ((p.fWasProtested != 0) != (r.nStatus == SWAP_PROTESTED))
                return state.DoS(0, false, REJECT_INVALID, "bad-note-swap-pay-protest-flag");
            {
                // A failed house's swaps are claimed from its escrow (SWAP_CLAIM), never paid outside the waterfall: a
                // payment then would also prune the shortfall ledger the snapshot reads.
                CHouse hPay;   // the status as of the block's start, so the op's place in the block can't change it
                if (HouseAtBlockStart(p.nHouseID, hPay, fnGetHouse) && HouseEffectiveStatus(hPay, nHeight) == HOUSE_STATUS_INSOLVENT)
                    return state.DoS(0, false, REJECT_INVALID, "bad-note-swap-pay-insolvent");
            }
            uint64_t nBidNow = 0;
            if (!BoundHouseRate(p.nHouseID, p.nRateNamed, nHeight, HouseRateKind::BID, state, "bad-note-swap-pay", nBidNow))
                return false;
            const uint64_t nRate = SwapPayRate(r, SwapBidAtDeadlineForChecks(r, (uint32_t)nHeight), clock.nActiveTime);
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
            house.nProtestOpen--;
            HouseDischargeMaybeEndsEpisode(house, (uint32_t)nHeight);   // the last protest paid ends the episode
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
            CHouse house;
            if (!fnGetHouse(c.nHouseID, house))
                return state.DoS(100, false, REJECT_INVALID, "bad-note-unknown-house");
            if (HouseEffectiveStatus(house, nHeight) != HOUSE_STATUS_INSOLVENT)
                return state.DoS(0, false, REJECT_INVALID, "bad-note-swap-claim-not-insolvent");
            if (HouseClosed(house))
                return state.DoS(10, false, REJECT_INVALID, "bad-note-swap-claim-house-closed");
            if (!HouseCollectionDone(house, nHeight))
                return state.DoS(10, false, REJECT_INVALID, "bad-note-swap-claim-collecting");
            CSwapRecord r;
            if (!SwapRecordForChecks(c.hashLock, r) || r.nHouseID != c.nHouseID)
                return state.DoS(0, false, REJECT_INVALID, "bad-note-swap-unknown");
            const uint32_t nE = HouseInsolventSince(house, nHeight);
            uint64_t nUnits = 0;
            if (r.Open()) {
                // Only once its deadline has passed: before it the house's lock on Ethereum may still be claimed with s,
                // and the holder would take the gold and the claim.
                if (clock.nActiveTime < r.nDeadlineActive)
                    return state.DoS(0, false, REJECT_INVALID, "bad-note-swap-claim-early");
                nUnits = r.nUnits;
            } else if (r.nStatus == SWAP_PAID && r.nShortfallMg > 0) {
                const int64_t nClockE = ClockAtHeight(nE ? (int)nE : nHeight);
                const int64_t nLapse = (int64_t)gpSwap.nShortfallLapseSecs / 600;
                if (r.nSettleClock > nClockE || r.nSettleClock + nLapse < nClockE)
                    return state.DoS(0, false, REJECT_INVALID, "bad-note-swap-claim-lapsed");
                nUnits = r.nShortfallMg;
            } else {
                return state.DoS(0, false, REJECT_INVALID, "bad-note-swap-claim-settled");
            }
            if (house.status != HOUSE_STATUS_INSOLVENT) {
                if (!InsolvencySwapsSettled(house, nHeight))   // no snapshot while a pending swap can settle
                    return state.DoS(0, false, REJECT_INVALID, "bad-note-swap-claim-swaps-pending");
                if (!MaterializeInsolvency(house, nHeight, fnGetCoin, fMempool))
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
            // The escrow change list, as a note CLAIM keeps it (live change only).
            house.EscrowListRemoveSpent(HOUSE_ESCROW_LIST_CHANGE, tx);
            if (c.fEscrowChange && !ListEscrowChange(house, tx, 1, state))   // change must carry value (D-2026-12-02-2)
                return false;
            houseOut = house;
            fHouseChanged = true;
            return true;
        }
        if (tx.nNoteOp == NOTE_OP_SWAP_EXPIRE) {
            // At or after the deadline: fix the swap's bid at T_f, the house's bid in effect now.
            NoteSwapExpire e;
            if (!DecodeNotePayload(tx.vchNotePayload, e))
                return state.DoS(100, false, REJECT_INVALID, "bad-note-swap-expire-payload");
            CSwapRecord r;
            if (!SwapRecordForChecks(e.hashLock, r) || r.nHouseID != e.nHouseID)
                return state.DoS(0, false, REJECT_INVALID, "bad-note-swap-unknown");
            if (!r.Open() || r.nBidT != 0)
                return state.DoS(0, false, REJECT_INVALID, "bad-note-swap-expired");
            if (clock.nActiveTime < r.nDeadlineActive)
                return state.DoS(0, false, REJECT_INVALID, "bad-note-swap-expire-early");
            uint64_t nBidNow = 0;
            return BoundHouseRate(e.nHouseID, e.nRateNamed, nHeight, HouseRateKind::BID, state, "bad-note-swap-expire",
                                  nBidNow);
        }
        // NOTE_OP_SWAP_PROTEST: undelivered and unpaid a day after its deadline - an unpaid formal demand, the stress
        // cascade (house.cpp's protest origin). An honest house can always pay sECX to the payout: the SWAP door
        // admits only a payout every stock node relays a payment to (IsHousePayableScript), so a holder can't name one
        // the house can't pay and protest it.
        NoteSwapProtest pro;
        if (!DecodeNotePayload(tx.vchNotePayload, pro))
            return state.DoS(100, false, REJECT_INVALID, "bad-note-swap-protest-payload");
        CSwapRecord r;
        if (!SwapRecordForChecks(pro.hashLock, r) || r.nHouseID != pro.nHouseID)
            return state.DoS(0, false, REJECT_INVALID, "bad-note-swap-unknown");
        if (r.nStatus != SWAP_PENDING)
            return state.DoS(0, false, REJECT_INVALID, "bad-note-swap-not-pending");
        CHouse house;
        if (!fnGetHouse(pro.nHouseID, house))
            return state.DoS(100, false, REJECT_INVALID, "bad-note-unknown-house");
        // The day to pay restarts at a recovery from suspension, as a note demand's week does: no protest is valid
        // while the house is suspended, so a day that ran out then would open the block after the reopen. The reopen
        // counts from the clock its block was judged on; a missing record never shortens the wait (fail closed).
        int64_t nPayFrom = r.nDeadlineActive;
        if (house.nDeferEndedHeight != 0) {
            int64_t nReopenActive = 0;
            if (!ClockActiveOfBlockForChecks(house.nDeferEndedHeight, nReopenActive))
                return state.DoS(0, false, REJECT_INVALID, "bad-note-swap-protest-clock");
            nPayFrom = std::max(nPayFrom, nReopenActive);
        }
        const int64_t nLapseActive = nPayFrom + (int64_t)gpSwap.nSwapPayWindowSecs;
        if (clock.nActiveTime < nLapseActive)
            return state.DoS(0, false, REJECT_INVALID, "bad-note-swap-protest-early");
        const char chEff = HouseEffectiveStatus(house, nHeight);
        if (chEff != HOUSE_STATUS_OPEN && chEff != HOUSE_STATUS_STRESSED)
            return state.DoS(0, false, REJECT_INVALID, "bad-note-swap-protest-status");
        if (pro.nPrevProtestOpen != house.nProtestOpen || pro.nPrevProtestHeight != house.nProtestHeight ||
                pro.nPrevProtestDemandHeight != house.nProtestDemandHeight)
            return state.DoS(0, false, REJECT_INVALID, "bad-note-swap-protest-priors");
        // A swap whose day to pay ran out by the last episode's end was owed in that episode: while that episode's cure
        // runs its protest continues it (HouseRecordProtest), so only then is the end's record read. The day is clock
        // time, so it is judged against the clock the end's block was judged on; a missing record never decides (fail
        // closed).
        bool fOwed = false;
        if (HouseLastEpisodeCureRuns(house, (uint32_t)nHeight)) {
            int64_t nEndActive = 0;
            if (!ClockActiveOfBlockForChecks(house.nEpisodeEndHeight, nEndActive))
                return state.DoS(0, false, REJECT_INVALID, "bad-note-swap-protest-clock");
            fOwed = nLapseActive <= nEndActive;
        }
        HouseRecordProtest(house, (uint32_t)nHeight, 1, r.nDemandHeight, fOwed);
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

        CHouse house;
        if (!fnGetHouse(mint.nHouseID, house))
            return state.DoS(100, false, REJECT_INVALID, "bad-note-unknown-house");
        // Mint only while EFFECTIVELY Open: a stressed house - ratio
        // breach or missed attestation cadence, both possibly derived rather
        // than stored - cannot issue; only redemption and recovery capital.
        if (HouseEffectiveStatus(house, nHeight) != HOUSE_STATUS_OPEN)
            return state.DoS(100, false, REJECT_INVALID, "bad-note-mint-house-not-open");
        // House M-of-N authorizes the exact issuance (the approvers sign the whole tx). Binding the inputs makes the
        // approver signatures tx-unique so a confirmed mint cannot be replayed with fresh funding to re-issue the same
        // notes without new consent. The approvers go first, before the dearer member reads, the capital read
        // (tranches, rate days) and the reserve proofs.
        if (!VerifyHouseApprovers(house, mint.vApproverIndex, mint.vApproverSig,
                NoteMintSigHash(tx, house.houseID),
                house.nThresholdM, state, "bad-note-mint-approver"))
            return false;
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
        if (!HouseRateFreshForChecks(house.nHouseID, nHeight, (int64_t)Params().GetConsensus().GramAt(nHeight).nRateRefreshSecs))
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
        CAmount amountTill = 0;
        if (!mint.vReserveProofs.empty() &&
                !VerifyReserveProofs(house.houseID, mint.nAsOfHeight, mint.vReserveProofs, tx.vin, nHeight, fnGetProofCoin,
                                     fnGetBlockHash, amountTill, state, "bad-note-mint-reserve", fMempool))
            return false;
        const uint64_t reserveCap = TillCapUnits(house, nHeight, amountTill);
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
        if (!FbVerifyStrict(CPubKey(xfer.vchSenderPubKey),
                NoteTransferSigHash(tx), xfer.vchSenderSig))
            return state.DoS(100, false, REJECT_INVALID, "bad-note-transfer-sig");
        // Members-only: notes pass on only to members, or back to the sender's own key. The house must be known
        // (fail closed; notes of a house that does not exist cannot exist).
        CHouse house;
        if (!fnGetHouse(xfer.nHouseID, house))
            return state.DoS(100, false, REJECT_INVALID, "bad-note-unknown-house");
        if (!CheckMembersOnlyOutputs(tx, state, nHeight, house, MembersOnlyMove::PASS_ON, &xfer.vchSenderPubKey))
            return false;
        return true; // no house-state change
    }

    if (tx.nNoteOp == NOTE_OP_REDEEM) {
        NoteRedeem redeem;
        if (!DecodeNotePayload(tx.vchNotePayload, redeem))
            return state.DoS(100, false, REJECT_INVALID, "bad-note-redeem-payload");

        CHouse house;
        if (!fnGetHouse(redeem.nHouseID, house))
            return state.DoS(100, false, REJECT_INVALID, "bad-note-unknown-house");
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

        // A discharge the house authorised (protective in the mempool) carries its rate key, as of the block's start,
        // and that key's signature over the whole transaction (shape: both or neither). A key that is no longer the
        // house's is a race with its SETKEY in the mempool (0; the stale sweep evicts it); a bad signature is not.
        if (redeem.fPreAuthDischarge != 0 && !redeem.vchHolderPubKey.empty()) {
            std::vector<unsigned char> vchRateKey;
            if (!HouseRateKeyAtBlockStartForChecks(redeem.nHouseID, vchRateKey) || vchRateKey != redeem.vchHolderPubKey)
                return state.DoS(fMempool ? 0 : 100, false, REJECT_INVALID, "bad-note-redeem-discharge-house-key");
            if (!FbVerifyStrict(CPubKey(redeem.vchHolderPubKey), NoteDischargeHouseSigHash(tx, house.houseID),
                                redeem.vchHolderSig))
                return state.DoS(100, false, REJECT_INVALID, "bad-note-redeem-discharge-house-auth");
        }

        // ONE pass over the inputs for everything the checks below read from them - a plain redeem's uniform demand
        // tag; a discharge's coins mapped to their entries (each entry's units and uniform tag); and the count of
        // protested coins - instead of a coin read per input per check.
        const bool fDischarge = redeem.fPreAuthDischarge != 0;
        const size_t nEntries = redeem.vDischarge.size();   // 1..MAX_NOTE_DISCHARGE_ENTRIES in a discharge (shape)
        std::vector<uint64_t> vEntryUnits(nEntries, 0);
        std::vector<uint32_t> vEntryTag(nEntries, 0);         // the protested marker normalized away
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
        }

        // Authorization, two modes:
        // - PLAIN: the holder authorizes burning U units AND (by binding hashOutputs) the exact payout - so they
        //   never surrender notes without the payment they signed for.
        // - DISCHARGE: the house executes each entry's STANDING authorisation alone. The demand-time signature
        //   binds (house, unit vector, payout script, demand id) - NOT this tx's outputs, which did not exist when
        //   it was signed. What protects each holder instead is the consensus floor and the exact-script payout at
        //   its own output below; what protects the house is that each digest verifies against the holder key the
        //   burned coins' custody scripts pin, so only the real authorisation can move these coins.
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
                // Unreachable (tx_verify refuses any coin that isn't pre-auth): the floor below must never be skipped.
                if (NoteDemandHeightOf(vEntryTag[k]) == 0)
                    return state.DoS(100, false, REJECT_INVALID, "bad-note-redeem-discharge-not-preauth");
            }
            for (const NoteDischargeEntry& e : redeem.vDischarge) {
                if (!FbVerifyStrict(CPubKey(e.vchHolderPubKey),
                        NotePreAuthSigHash(redeem.nHouseID, e.vPreAuthUnits, e.vchPayoutScript, e.demandId),
                        e.vchPreAuthSig))
                    return state.DoS(100, false, REJECT_INVALID, "bad-note-redeem-discharge-sig-invalid");
            }
        } else {
            if (!FbVerifyStrict(CPubKey(redeem.vchHolderPubKey),
                    NoteRedeemSigHash(tx), redeem.vchHolderSig))
                return state.DoS(100, false, REJECT_INVALID, "bad-note-redeem-sig");
        }

        // The sECX paid is valued at the house's own bid in effect (D-2026-11-07-1), which the payload names (none
        // named: a holder-signed redemption, whose signature over the outputs alone protects the holder). A discharge
        // pays each entry at least the bid recorded at that entry's demand (GOLD_B §3): vEntryPrice.
        uint64_t nRedeemPrice = 0;   // sats per gram; 0 = none named
        std::vector<uint64_t> vEntryPrice(nEntries, 0);
        if (fDischarge) {
            if (!BoundDischargeRate(redeem.nHouseID, redeem.nRateNamed, nHeight, state, "bad-note-redeem", nRedeemPrice))
                return false;
            std::map<uint32_t, uint64_t> mapPriceAt;   // one record read per demand height
            for (size_t k = 0; k < nEntries; k++) {
                const uint32_t nDemandH = NoteDemandHeightOf(vEntryTag[k]);
                auto itP = mapPriceAt.find(nDemandH);
                if (itP == mapPriceAt.end())
                    itP = mapPriceAt.emplace(nDemandH, DischargePriceAt(redeem.nHouseID, nRedeemPrice, nDemandH)).first;
                vEntryPrice[k] = itP->second;
            }
        } else if (redeem.nRateNamed != 0 || g_nHouseRateTestOverride) {
            if (!BoundHouseRate(redeem.nHouseID, redeem.nRateNamed, nHeight, HouseRateKind::BID, state, "bad-note-redeem",
                                nRedeemPrice))
                return false;
        }
        // The value paid to a script, in mg: sECX at the house's bid (no gold on FreeBank, so issued-token outputs pay
        // nothing). A plain redeem sums every output to the holder's script; a discharge values one output per entry.
        const auto fnOutMg = [&](size_t o, uint64_t nPrice) -> unsigned __int128 {
            if (!nPrice || FindIssuedOut(tx, (uint32_t)o))
                return 0;
            return (unsigned __int128)tx.vout[o].nValue * 1000 / nPrice;
        };
        const auto fnPaidMg = [&](const CScript& script) {
            unsigned __int128 nMg = 0;
            for (size_t o = 0; o < tx.vout.size(); o++) {
                if (tx.vout[o].scriptPubKey == script)
                    nMg += fnOutMg(o, nRedeemPrice);
            }
            return (CAmount)std::min<unsigned __int128>(nMg, (unsigned __int128)MAX_MONEY);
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
        std::vector<CAmount> vEntrySpread;
        CAmount amountSpreadOwed = 0;      // mg
        CAmount amountSpreadSats = 0;      // what vout[1] must carry
        if (fDischarge) {
            GoldBrassageAmounts(house, nHeight, vEntryUnits, vEntrySpread);
            for (size_t k = 0; k < nEntries; k++) {
                amountSpreadOwed += vEntrySpread[k];   // each <= its units, so the sum <= nNoteUnitsIn <= MAX_MONEY
                if (vEntrySpread[k] > 0)
                    amountSpreadSats = std::min<CAmount>(amountSpreadSats + MgToSats((uint64_t)vEntrySpread[k], vEntryPrice[k]),
                                                         MAX_MONEY);
            }
        } else {
            amountSpreadOwed = GoldBrassageAmount(house, nHeight, nNoteUnitsIn);
            if (nRedeemPrice)
                amountSpreadSats = (CAmount)(((unsigned __int128)amountSpreadOwed * nRedeemPrice + 999) / 1000);
        }
        // At a house that owes a spread, a REDEEM pays it whatever rate it names: naming none (rate 0) is no way around
        // it. The spread is valued at the bound price, so one is needed.
        // (No ban: the house can turn Stressed between the wallet building it and the block.)
        if (amountSpreadOwed > 0 && !nRedeemPrice)
            return state.DoS(0, false, REJECT_INVALID, "bad-note-redeem-brassage-no-price");
        const CAmount amountBrassageSpread = amountSpreadOwed;   // the sECX output
        // What the runner bears: the demanded-note floor below deducts the spread owed, which is paid in sECX at the
        // bound price (a REDEEM that owes a spread must bind one, above).
        const CAmount amountSpreadBorne = amountSpreadOwed;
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
                    const CAmount amountInterest = NoteDemandInterest(house, nDemandTag, nNoteUnitsIn,
                                                                      (uint32_t)nHeight, Params().GetConsensus());
                    amountInterestOwed = amountInterest;
                    // THE FLOOR, the same in both modes (the two redeem paths agree
                    // on who bears the spread): U + interest - spread to the
                    // holder's side, the spread to the pot via the ordinary
                    // brassage block below. The RUNNER bears the brassage; the
                    // house's total outlay is U + interest either way.
                    const CAmount amountDue = (CAmount)nNoteUnitsIn + amountInterest - amountSpreadBorne;
                    // Sum everything paid to the holder's own script.
                    const CScript scriptHolder = NoteScriptForPubKey(redeem.vchHolderPubKey);
                    if (fnPaidMg(scriptHolder) < amountDue)
                        return state.DoS(100, false, REJECT_INVALID, "bad-note-redeem-interest-short");
                }
            } else {
                // Each entry's floor on its own: its units + its interest (from its own demand tag) - the spread on its
                // units, paid to ITS pre-authorised script (the standing instruction its holder signed, not the
                // holder-key script) at ITS own output, valued at ITS price. The output positions are fixed
                // (NoteDischargePayoutVout, mirroring CLAIM) and distinct, so no output meets two floors.
                for (size_t k = 0; k < nEntries; k++) {
                    const NoteDischargeEntry& e = redeem.vDischarge[k];
                    const CAmount amountInterest = NoteDemandInterest(house, vEntryTag[k], vEntryUnits[k],
                                                                      (uint32_t)nHeight, Params().GetConsensus());
                    amountInterestOwed += amountInterest;
                    const CAmount amountDue = (CAmount)vEntryUnits[k] + amountInterest - vEntrySpread[k];
                    const size_t o = NoteDischargePayoutVout(k, redeem.fBrassage != 0);
                    const CScript scriptPayout(e.vchPayoutScript.begin(), e.vchPayoutScript.end());
                    if (tx.vout[o].scriptPubKey != scriptPayout)
                        return state.DoS(100, false, REJECT_INVALID, "bad-note-redeem-discharge-payout-script");
                    if (amountDue > 0 && fnOutMg(o, vEntryPrice[k]) < (unsigned __int128)amountDue)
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
            if (nProtestedBurned > 0) {
                house.nProtestOpen = house.nProtestOpen > nProtestedBurned
                                   ? house.nProtestOpen - nProtestedBurned : 0;
                HouseDischargeMaybeEndsEpisode(house, (uint32_t)nHeight);   // the last protest paid ends the episode
                // The heights are NOT cleared at zero: the escrow ramp reads
                // nProtestHeight ungated (a protest is its clean start), and the
                // episode counters name the episode by it. The status readers
                // gate on ProtestLive(), and the next FRESH episode overwrites
                // the heights (the PROTEST arm branches on the counter). The
                // last protest paid writes nEpisodeEndHeight (above).
            }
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
            if (redeem.fBrassage && !ListEscrowChange(house, tx, 1, state))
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

        CHouse house;
        if (!HouseAtBlockStart(dem.nHouseID, house, fnGetHouse))   // as of the block's start; writes nothing on it
            return state.DoS(100, false, REJECT_INVALID, "bad-note-unknown-house");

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
                if (dem.fPreAuth == NOTE_DEMAND_MODE_PREAUTH)
                    return state.DoS(100, false, REJECT_INVALID, "bad-note-demand-preauth-queue-required");
            } else if (chEff == HOUSE_STATUS_OPEN || chEff == HOUSE_STATUS_STRESSED) {
                if (dem.fPreAuth == NOTE_DEMAND_MODE_PLAIN)
                    return state.DoS(100, false, REJECT_INVALID, "bad-note-demand-preauth-required");
                if (dem.fPreAuth == NOTE_DEMAND_MODE_PREAUTH_QUEUE && !fUpgrade)
                    return state.DoS(100, false, REJECT_INVALID, "bad-note-demand-queue-not-deferred");
            } else {
                return state.DoS(100, false, REJECT_INVALID, "bad-note-demand-house-closed");
            }
        }
        // The holder authorizes the exact re-issue (units + outputs). Checked before the member reads below, so a
        // refused demand costs a peer a real signature first.
        if (!FbVerifyStrict(CPubKey(dem.vchHolderPubKey),
                NoteDemandSigHash(tx), dem.vchHolderSig))
            return state.DoS(100, false, REJECT_INVALID, "bad-note-demand-sig");

        // Members-only: a PLAIN demand re-issues to any P2PKH the holder names (shape only), so it is held to the
        // rule. Pre-auth demands re-issue into custody pinned to the holder.
        if (dem.fPreAuth == NOTE_DEMAND_MODE_PLAIN &&
                !CheckMembersOnlyOutputs(tx, state, nHeight, house, MembersOnlyMove::PASS_ON, &dem.vchHolderPubKey))
            return false;

        if (dem.fPreAuth) {
            // The STANDING authorisation must verify NOW, at demand time - a
            // demand carrying a bad pre-auth sig would be a claim the house
            // can never discharge, and the teeth would fire against a house
            // that was never actually authorized to pay.
            if (!FbVerifyStrict(CPubKey(dem.vchHolderPubKey),
                    NotePreAuthSigHash(dem.nHouseID, dem.vUnits, dem.vchPayoutScript,
                                       NoteDemandId(tx, dem.vUnits, dem.vchPayoutScript)), dem.vchPreAuthSig))
                return state.DoS(100, false, REJECT_INVALID, "bad-note-demand-preauth-sig-invalid");
            // The payout script must not be THIS house's escrow script: the
            // discharge's stray-escrow rule (an untracked escrow-script output
            // would enter the UTXO set anyone-can-spend) makes such a payout
            // UNBUILDABLE, so accepting the demand would hand the holder a
            // claim whose non-payment is guaranteed - protest teeth against a
            // house that cannot comply. Reject the poison at the door.
            const CScript scriptPayout(dem.vchPayoutScript.begin(), dem.vchPayoutScript.end());
            if (scriptPayout == HouseEscrowScript(house.houseID))
                return state.DoS(100, false, REJECT_INVALID, "bad-note-demand-preauth-script-escrow");
            // Nor any script consensus refuses a payout to (unspendable, or an escrow, custody or fund script) - such
            // a demand could never be discharged and, the oldest in the queue, would hold up every capital payout
            // behind it.
            if (IsGoldUnpayableScript(scriptPayout))
                return state.DoS(100, false, REJECT_INVALID, "bad-note-demand-preauth-script-escrow");
            // And only a script every stock node relays a payment to (the discharge pays it exactly).
            if (!IsHousePayableScript(scriptPayout))
                return state.DoS(100, false, REJECT_INVALID, "bad-note-demand-preauth-script-unpayable");
            // The re-issue must land on the DEMANDING HOLDER's custody script
            // exactly (shape only proved custody-shaped): the protest pin and
            // the discharge digest both resolve through the keyid embedded
            // here, so a stranger's keyid would strand the coins.
            // Every custody output carries this DEMAND's id, the one the pre-auth signed. The id commits to the payout
            // script and the unit vector too (NoteDemandId), so a replaced DEMAND's signature can't discharge it.
            const CScript scriptCustody = NoteDemandCustodyScript(dem.vchHolderPubKey,
                                                                  NoteDemandId(tx, dem.vUnits, dem.vchPayoutScript));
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

        CHouse house;
        if (!fnGetHouse(pro.nHouseID, house))
            return state.DoS(100, false, REJECT_INVALID, "bad-note-unknown-house");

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
        uint32_t nWindowStart = std::max(nDemandH, house.nDeferEndedHeight);
        if (NoteDemandIsQueue(pro.nDemandTag)) {
            // A QUEUE demand's week also starts no earlier than the coins became pre-auth: an upgrade keeps
            // the ORIGINAL demand height in the tag, but until the upgrade the
            // house could not pay alone, so its week starts at the upgrade. An
            // unprotested queue coin cannot be transferred, so its creation
            // height IS its demand or upgrade height (a protest re-issue only
            // happens after the window, and then the protested bit refuses a
            // second protest anyway).
            // Fail closed: an unresolvable input cannot shorten the window.
            for (const CTxIn& in : tx.vin) {
                Coin coin;
                if (!fnGetCoin(in.prevout, coin) || coin.IsSpent())
                    return state.DoS(100, false, REJECT_INVALID, "bad-note-protest-coin");
                if (coin.fNote && (uint32_t)coin.nHeight > nWindowStart)
                    nWindowStart = (uint32_t)coin.nHeight;
            }
        }
        const uint32_t nLapse = ClockDeadlineHeight(nWindowStart, Params().GetConsensus().nDemandWindow, nHeight);
        if ((uint32_t)nHeight < nLapse)
            return state.DoS(100, false, REJECT_INVALID, "bad-note-protest-early");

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

        // Custody preserved, same holder (shape proved custody-SHAPED only), and the same demand - the re-issue copies
        // the demand id the protested coins carry (one demand per protest), so the standing authorisation the DEMAND
        // signed still discharges them.
        uint256 demandIdPro;
        bool fHaveDemandId = false;
        for (const CTxIn& in : tx.vin) {
            Coin coin;
            if (!fnGetCoin(in.prevout, coin) || !coin.fNote)
                continue;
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
        // marked coins burned. A demand whose week ran out by the last episode's end continues that episode
        // (HouseRecordProtest), so a holder who paid its own protested coin can't spend the house's cure for it.
        HouseRecordProtest(house, (uint32_t)nHeight, (uint32_t)pro.vUnits.size(), nDemandH,
                           HouseClaimOwedInLastEpisode(house, nLapse));
        houseOut = house;
        fHouseChanged = true;
        return true;
    }

    if (tx.nNoteOp == NOTE_OP_CLAIM) {
        NoteClaim claim;
        if (!DecodeNotePayload(tx.vchNotePayload, claim))
            return state.DoS(100, false, REJECT_INVALID, "bad-note-claim-payload");

        CHouse house;
        if (!fnGetHouse(claim.nHouseID, house))
            return state.DoS(100, false, REJECT_INVALID, "bad-note-unknown-house");
        // The waterfall replaces redemption ONLY at insolvency (usually
        // derived: window expiry is lazy - the claim itself materializes it).
        if (HouseEffectiveStatus(house, nHeight) != HOUSE_STATUS_INSOLVENT)
            return state.DoS(100, false, REJECT_INVALID, "bad-note-claim-not-insolvent");
        // No claim once the house is closed; none until its book has run off (or the collection window has passed),
        // so the snapshot carries every repayment (FAILED_HOUSE_DESIGN.md B, E).
        if (HouseClosed(house))
            return state.DoS(10, false, REJECT_INVALID, "bad-note-claim-house-closed");
        if (!HouseCollectionDone(house, nHeight))
            return state.DoS(10, false, REJECT_INVALID, "bad-note-claim-collecting");

        // The holder authorizes burning U units AND (hashOutputs) the exact
        // payout + escrow change they computed.
        if (!FbVerifyStrict(CPubKey(claim.vchHolderPubKey),
                NoteClaimSigHash(tx), claim.vchHolderSig))
            return state.DoS(100, false, REJECT_INVALID, "bad-note-claim-sig");

        // First waterfall op materializes: status char + the pro-rata
        // denominator snapshot (pot = LIVE escrow coins, units = outstanding).
        if (house.status != HOUSE_STATUS_INSOLVENT) {
            if (!InsolvencySwapsSettled(house, nHeight))   // no snapshot while a pending swap can settle
                return state.DoS(0, false, REJECT_INVALID, "bad-note-claim-swaps-pending");
            if (!MaterializeInsolvency(house, nHeight, fnGetCoin, fMempool))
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
        // Drop any change coin THIS claim consumed first, so the list holds
        // only LIVE change: O(inputs), one key each.
        house.EscrowListRemoveSpent(HOUSE_ESCROW_LIST_CHANGE, tx);
        if (claim.fEscrowChange && !ListEscrowChange(house, tx, 1, state))   // change must carry value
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
        CHouse house;
        if (!fnGetHouse(lock.nHouseID, house))
            return state.DoS(100, false, REJECT_INVALID, "bad-note-unknown-house");
        // Tokens are bearer: anyone can hold them, which a members-only house exists to prevent (as for pools).
        if (house.IsMembersOnly())
            return state.DoS(100, false, REJECT_INVALID, "bad-note-lock-members-only");
        // No new tokens at a suspended or failed house; a stressed house may still convert
        // existing notes, since a lock issues no new liability. Wound down has no notes to lock.
        // State-dependent, so a low ban score (the member-op precedent): an honest relayer can send a lock across a
        // status change.
        const char status = HouseEffectiveStatus(house, nHeight);
        if (status != HOUSE_STATUS_OPEN && status != HOUSE_STATUS_STRESSED)
            return state.DoS(10, false, REJECT_INVALID, "bad-note-lock-house-status");
        // Both the holder and the house approve the exact lock.
        const uint256 sighash = NoteLockSigHash(tx, house.houseID);
        if (!FbVerifyStrict(CPubKey(lock.vchHolderPubKey), sighash, lock.vchHolderSig))
            return state.DoS(100, false, REJECT_INVALID, "bad-note-lock-sig");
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
        CHouse house;
        if (!fnGetHouse(unlock.nHouseID, house))
            return state.DoS(100, false, REJECT_INVALID, "bad-note-unknown-house");
        const char statusUnlock = HouseEffectiveStatus(house, nHeight);
        if (statusUnlock == HOUSE_STATUS_DEFERRED || statusUnlock == HOUSE_STATUS_INSOLVENT)
            return state.DoS(10, false, REJECT_INVALID, "bad-note-unlock-house-status");   // state-dependent
        // The rule the record exists for: a burn can never exceed what was minted.
        if (total > house.nTokenUnits)
            return state.DoS(10, false, REJECT_INVALID, "bad-note-unlock-over-locked");   // state-dependent
        // A members-only house can't have locked anything; kept so new notes always pass the one rule.
        if (!CheckMembersOnlyOutputs(tx, state, nHeight, house, MembersOnlyMove::ISSUE, nullptr))
            return false;
        if (!VerifyHouseApprovers(house, unlock.vApproverIndex, unlock.vApproverSig,
                NoteUnlockSigHash(tx, house.houseID),
                house.nThresholdM, state, "bad-note-unlock-approver"))
            return false;
        house.nTokenUnits -= total;
        houseOut = house;
        fHouseChanged = true;
        return true;
    }

    return state.DoS(100, false, REJECT_INVALID, "bad-note-op");
}
