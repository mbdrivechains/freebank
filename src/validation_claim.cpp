// Copyright (c) 2026 The FreeBank developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// A failed house's note and deposit claims, paid in two steps (D-2026-12-24-4; gateway/docs/freebank/
// FAILED_HOUSE_DESIGN.md). The registration: a holder burns its notes of the house (note op 19) or one receipt
// (deposit op 8) and writes one claim record, which a later COLLECT pays at the insolvency
// snapshot's fixed amounts. A registration takes no house slot: it reads the confirmed house and the confirmed count,
// writes a record under a key of its own (a burned outpoint), and its count is added to the house at the block's end,
// so any number of them, in any order, give the same block. The COLLECT (note op 20) takes the house's slot and pays
// up to 100 confirmed records from the escrow, so where a registration sits in the block never changes its verdict.

#include <validation.h>

#include <chainparams.h>
#include <coins.h>
#include <consensus_ops.h>
#include <consensus/validation.h>
#include <deposit.h>
#include <house.h>
#include <note.h>
#include <pubkey.h>
#include <token.h>

#include <atomic>
#include <functional>
#include <set>

#include <bill.h>
#include <pool.h>
#include <txdb.h>
#include <validation_credit.h>   // after the types it uses (its header's contract)

namespace {
std::atomic<uint64_t> g_nClaimRegisterSigHashes{0};
} // namespace

uint64_t FailedClaimRegisterSigHashesForTest() { return g_nClaimRegisterSigHashes.load(); }

bool CheckFailedClaimRegister(const CTransaction& tx, CValidationState& state, int nHeight,
                              const std::function<bool(uint32_t, CHouse&)>& fnGetHouseConfirmed,
                              const std::function<bool(const COutPoint&, Coin&)>& fnGetInputCoin,
                              TokenEffects& eff, OpPath path, bool fSkipStateFree)
{
    // fSkipStateFree (the mempool's stale sweep): the registration passed this check at admission. Everything the chain
    // can change (the switch, the house's status and claim window, the confirmed count) is checked again; what it burns
    // and its signature are not: its inputs are fixed while it is pooled (a block that spends one removes it), and the
    // signature is over its own bytes. So the sweep reads no coin and hashes nothing for it. Never on a block's path.
    const MempoolRefusalScoresZero scoreZero(state, path);   // no ban on the mempool path
    const bool fNote = tx.nVersion == TRANSACTION_NOTE_VERSION && tx.nNoteOp == NOTE_OP_CLAIM_REGISTER;
    if (!fNote && !(tx.nVersion == TRANSACTION_DEPOSIT_VERSION && tx.nDepositOp == DEPOSIT_OP_CLAIM_REGISTER))
        return state.Error("CheckFailedClaimRegister: not a claim registration");
    FailedClaimRegister reg;
    if (fNote ? !DecodeNotePayload(tx.vchNotePayload, reg) : !DecodeDepositPayload(tx.vchDepositPayload, reg))
        return state.DoS(100, false, REJECT_INVALID, fNote ? "bad-claim-register-payload" : "bad-deposit-claim-register-payload");
    if (!FamilyRulesOn(nHeight))
        return state.DoS(100, false, REJECT_INVALID,
                         fNote ? "bad-claim-register-not-active" : "bad-deposit-claim-register-not-active");

    // The holder's signature over the whole transaction but the signatures: the burned coins, the payout script, the
    // fee terms and every output. Its key is the payload's (CheckTxInputs pins every burned coin to it), so it is
    // checked before any record is read (RULE-A: an op authorized by its payload verifies before its index reads). Not
    // on the sweep (above).
    if (!fSkipStateFree) {
        g_nClaimRegisterSigHashes++;
        const uint256 hash = fNote ? NoteClaimRegisterSigHash(tx) : DepositClaimRegisterSigHash(tx);
        if (!FbVerifyStrict(CPubKey(reg.vchHolderPubKey), hash, reg.vchHolderSig))
            return state.DoSStateIndependent(100, false, REJECT_INVALID,
                                             fNote ? "bad-claim-register-sig" : "bad-deposit-claim-register-sig");
    }

    // The confirmed house, as the token claims read it: insolvency and its height E are functions of the record's
    // stored fields and the height, which no op in the block moves once the house is insolvent (insolvency is
    // absorbing). Registration ends where CLOSE may start (HouseClaimWindowCloses, the same function of the same E),
    // so no block holds both.
    CHouse house;
    if (!fnGetHouseConfirmed(reg.nHouseID, house))
        return state.DoS(100, false, REJECT_INVALID, fNote ? "bad-note-unknown-house" : "bad-deposit-unknown-house");
    const HouseClock hclock = DeriveHouseClock(house, nHeight);   // one clock for the op (house_clock.h)
    if (hclock.E().ValueOr(DEADLINE_IF_UNKNOWN) == 0)
        return state.DoS(10, false, REJECT_INVALID,
                         fNote ? "bad-claim-register-not-insolvent" : "bad-deposit-claim-register-not-insolvent");
    if (HouseClosed(house))
        return state.DoS(10, false, REJECT_INVALID,
                         fNote ? "bad-claim-register-house-closed" : "bad-deposit-claim-register-house-closed");
    if ((uint32_t)nHeight >= HouseClaimWindowCloses(hclock).ValueOr(DEADLINE_IF_UNKNOWN))
        return state.DoS(10, false, REJECT_INVALID,
                         fNote ? "bad-claim-register-window-closed" : "bad-deposit-claim-register-window-closed");

    // The bound reads the CONFIRMED count only, so the verdict is the same in the mempool and in any block order (the
    // block's registrations are added at its end; the gap to the flush limit is token.h's).
    if (house.nFailedClaimRegs >= FAILED_CLAIM_REGS_CONFIRMED_MAX)
        return state.DoS(10, false, REJECT_INVALID, fNote ? "bad-claim-register-total" : "bad-deposit-claim-register-total");
    if (fSkipStateFree)
        return true;   // the sweep: nothing below can change while the registration is pooled, and its effects are dropped

    // What it burns (CheckTxInputs pinned every burned coin to the payload's key and house): the note inputs' units,
    // keyed by the first in input order; or the one receipt's principal, and its clock-weighted maturity as the
    // one-step claim computes it, fixed now for the COLLECT that pays it.
    COutPoint outKey;
    bool fKey = false;
    uint64_t nAmount = 0, nWeight = 0;
    for (const CTxIn& in : tx.vin) {
        Coin coin;
        if (!fnGetInputCoin(in.prevout, coin))
            continue;
        if (fNote && coin.fNote) {
            if (!fKey) {
                outKey = in.prevout;
                fKey = true;
            }
            if (coin.nNoteUnits > (uint64_t)MAX_MONEY - nAmount)   // CheckTxInputs bounds the sum: unreachable
                return state.DoS(100, false, REJECT_INVALID, "bad-claim-register-units");
            nAmount += coin.nNoteUnits;
        } else if (!fNote && coin.fDeposit) {
            outKey = in.prevout;
            fKey = true;
            nAmount = coin.nDepositPrincipal;
            // As the deposit book weighs it (DepositBookExit): a missing clock record is recorded by the read, and the
            // block aborts on it before anything is written, so the fold never reaches a record.
            nWeight = TermClockMaturity(coin.nDepositOriginationHeight, coin.nDepositMaturityHeight)
                          .ValueOr((uint64_t)(coin.nDepositMaturityHeight - coin.nDepositOriginationHeight));
            break;
        }
    }
    if (!fKey)
        return state.DoS(100, false, REJECT_INVALID, fNote ? "bad-claim-register-inputs" : "bad-deposit-claim-register-inputs");
    if (nAmount == 0)
        return state.DoS(100, false, REJECT_INVALID, fNote ? "bad-claim-register-units" : "bad-deposit-claim-register-units");

    CFailedClaim rec;
    rec.nKind = fNote ? FAILED_CLAIM_NOTE : FAILED_CLAIM_DEPOSIT;
    rec.nAmount = nAmount;
    rec.nWeight = nWeight;
    rec.vchPayoutScript = reg.vchPayoutScript;
    rec.nFeeBps = reg.nFeeBps;
    rec.vchRelayerScript = reg.vchRelayerScript;
    rec.nHeight = (uint32_t)nHeight;
    rec.nCollectHeight = 0;
    // A coin is spent once, so no other registration has this key, in this block or before it.
    eff.mapFailedClaim[std::make_pair(reg.nHouseID, outKey)] = rec;
    eff.mapFailedClaimTotals[reg.nHouseID]++;   // a block holds far fewer than 2^32 (token.h)
    return true;   // no house record written here: the count is added at the block's end
}

bool ConfirmedFailedClaim(uint32_t nHouseID, const COutPoint& out, CFailedClaim& rec)
{
    OpRead(OpReadKind::INDEX, "ConfirmedFailedClaim");
    return phousetree->GetFailedClaim(nHouseID, out, rec);
}

bool CheckFailedClaimCollect(const CTransaction& tx, CValidationState& state, int nHeight,
                             const std::function<bool(uint32_t, CHouse&)>& fnGetHouse,
                             const std::function<bool(const COutPoint&, Coin&)>& fnGetCoin,
                             const std::function<bool(uint32_t, const COutPoint&, CFailedClaim&)>& fnGetClaimConfirmed,
                             TokenEffects& eff, CHouse& houseOut, bool& fHouseChanged, OpPath path,
                             size_t* pnPinnedPayouts)
{
    const MempoolRefusalScoresZero scoreZero(state, path);   // no ban on the mempool path
    if (pnPinnedPayouts)
        *pnPinnedPayouts = 0;
    if (tx.nVersion != TRANSACTION_NOTE_VERSION || tx.nNoteOp != NOTE_OP_CLAIM_COLLECT)
        return state.Error("CheckFailedClaimCollect: not a claim collect");
    FailedClaimCollect col;
    if (!DecodeNotePayload(tx.vchNotePayload, col))
        return state.DoS(100, false, REJECT_INVALID, "bad-note-collect-payload");
    if (!FamilyRulesOn(nHeight))
        return state.DoS(100, false, REJECT_INVALID, "bad-note-collect-not-active");

    // The block's house (a slot op), in TOKEN_COLLECT's order: insolvent, not closed, its book run off. An unknown
    // clock reads as not insolvent yet and the book as still collecting, as TOKEN_COLLECT's (the read records the damage).
    CHouse house;
    if (!fnGetHouse(col.nHouseID, house))
        return state.DoS(100, false, REJECT_INVALID, "bad-note-unknown-house");
    const HouseClock hclock = DeriveHouseClock(house, nHeight);   // one clock for the op (house_clock.h)
    if (hclock.E().ValueOr(DEADLINE_IF_UNKNOWN) == 0)
        return state.DoS(10, false, REJECT_INVALID, "bad-note-collect-not-insolvent");
    if (HouseClosed(house))
        return state.DoS(10, false, REJECT_INVALID, "bad-note-collect-house-closed");
    if (!HouseCollectionDone(hclock, house).ValueOr(false))
        return state.DoS(10, false, REJECT_INVALID, "bad-note-collect-collecting");
    if (col.vClaim.empty() || col.vClaim.size() > MAX_FAILED_CLAIM_COLLECT_ENTRIES)   // the shape's bound, again
        return state.DoS(100, false, REJECT_INVALID, "bad-note-collect-shape");

    // A waterfall op: the first one materializes the pro-rata snapshot, as a note claim does.
    if (house.status != HOUSE_STATUS_INSOLVENT) {
        if (!HouseSwapsSettled(hclock, house).ValueOr(false))   // no snapshot while a pending swap can settle
            return state.DoS(0, false, REJECT_INVALID, "bad-note-collect-swaps-pending");
        if (!MaterializeInsolvency(house, hclock, nHeight, fnGetCoin, path))
            return state.DoS(0, false, REJECT_INVALID, "bad-note-collect-no-price");
    }

    // Each entry: a CONFIRMED record (a registration in this block reads as unknown, wherever it sits, and the mempool
    // reads the same), unpaid, paid its fixed entitlement less the relayer's share at the outputs from vout[0] or
    // vout[1], in entry order: the payout (at least what is owed), then the fee (exactly) when above 0.
    size_t o = col.fEscrowChange ? 1 : 0;
    CAmount amountDue = 0;
    std::set<COutPoint> setClaim;
    std::vector<CFailedClaim> vRec;
    vRec.reserve(col.vClaim.size());
    for (const COutPoint& out : col.vClaim) {
        if (!setClaim.insert(out).second)
            return state.DoS(100, false, REJECT_INVALID, "bad-note-collect-duplicate");
        CFailedClaim rec;
        if (!fnGetClaimConfirmed(col.nHouseID, out, rec))
            return state.DoS(10, false, REJECT_INVALID, "bad-note-collect-unknown");
        if (rec.nCollectHeight != 0)
            return state.DoS(10, false, REJECT_INVALID, "bad-note-collect-collected");
        if (rec.nKind != FAILED_CLAIM_NOTE && rec.nKind != FAILED_CLAIM_DEPOSIT)   // only registrations write records
            return state.Error("CheckFailedClaimCollect: a claim record of unknown kind");
        const CAmount amountEnt = FailedClaimEntitlement(house, rec);
        CAmount amountPay = 0, amountFee = 0;
        TokenCollectSplit(amountEnt, rec.nFeeBps, CScript(rec.vchRelayerScript.begin(), rec.vchRelayerScript.end()),
                          amountPay, amountFee);
        if (amountPay > 0) {
            const CScript scriptPay(rec.vchPayoutScript.begin(), rec.vchPayoutScript.end());
            if (o >= tx.vout.size() || tx.vout[o].scriptPubKey != scriptPay || tx.vout[o].nValue < amountPay)
                return state.DoS(100, false, REJECT_INVALID, "bad-note-collect-payout");
            o++;
        }
        if (amountFee > 0) {
            const CScript scriptFee(rec.vchRelayerScript.begin(), rec.vchRelayerScript.end());
            if (o >= tx.vout.size() || tx.vout[o].scriptPubKey != scriptFee || tx.vout[o].nValue != amountFee)
                return state.DoS(100, false, REJECT_INVALID, "bad-note-collect-fee");
            o++;
        }
        amountDue += amountEnt;   // each at most the pot (MAX_MONEY), 100 of them: no overflow
        vRec.push_back(rec);
    }

    // Escrow accounting, TOKEN_COLLECT's: only this house's escrow, change only at vout[0].
    CAmount amountEscrowIn = 0;
    for (const CTxIn& in : tx.vin) {
        Coin coin;
        if (fnGetCoin(in.prevout, coin) && !coin.IsSpent() && coin.fHouseEscrow) {
            if (coin.nHouseID != col.nHouseID)
                return state.DoS(100, false, REJECT_INVALID, "bad-note-collect-other-escrow");
            amountEscrowIn += coin.out.nValue;
        }
    }
    const CScript scriptEscrow = HouseEscrowScript(house.houseID);
    CAmount amountEscrowChange = 0;
    if (col.fEscrowChange) {
        if (tx.vout.empty() || tx.vout[0].scriptPubKey != scriptEscrow)
            return state.DoS(100, false, REJECT_INVALID, "bad-note-collect-escrow-script");
        amountEscrowChange = tx.vout[0].nValue;
    }
    for (size_t n = 0; n < tx.vout.size(); n++) {
        if ((n != 0 || !col.fEscrowChange) && tx.vout[n].scriptPubKey == scriptEscrow)
            return state.DoS(100, false, REJECT_INVALID, "bad-note-collect-stray-escrow");
    }
    if (amountEscrowChange > amountEscrowIn)
        return state.DoS(100, false, REJECT_INVALID, "bad-note-collect-escrow-inflation");
    if (amountEscrowIn - amountEscrowChange > amountDue)
        return state.DoS(100, false, REJECT_INVALID, "bad-note-collect-over-entitlement");

    // The senior counters move only now, at payment, per entry: a note's units leave nMintedUnits; a deposit's
    // principal and its clock-weighted maturity (the weight fixed at registration) leave the deposit book together,
    // through its single exit (DepositBookExitWeighed), the book untouched on refusal.
    for (const CFailedClaim& rec : vRec) {
        if (rec.nKind == FAILED_CLAIM_NOTE) {
            if (house.nMintedUnits < rec.nAmount)
                return state.DoS(100, false, REJECT_INVALID, "bad-note-collect-underflow");
            house.nMintedUnits -= rec.nAmount;
        } else {
            if (house.nDepositUnits < rec.nAmount)
                return state.DoS(100, false, REJECT_INVALID, "bad-note-collect-underflow");
            if (!DepositBookExitWeighed(house, rec.nAmount, rec.nWeight, state, "bad-note-collect-book-underflow"))
                return false;
        }
    }
    // Paid never passes registered: each record named is confirmed, so counted, and is paid once.
    house.nFailedClaimPaid += (uint32_t)vRec.size();
    for (size_t i = 0; i < vRec.size(); i++) {
        vRec[i].nCollectHeight = (uint32_t)nHeight;
        eff.mapFailedClaim[std::make_pair(col.nHouseID, col.vClaim[i])] = vRec[i];
    }
    // The escrow lists, as the note claim's (the row's ESC_PRUNE and ESC_ADD_CHANGE): drop the listed coins the tx
    // spent, and list its escrow change (vout[0], tagged when fEscrowChange), which must carry value.
    if (!ApplyEscrowLists(house, tx, nHeight, state))
        return false;
    if (pnPinnedPayouts)
        *pnPinnedPayouts = o;   // policy's dust waiver covers these alone, as CLOSE's (MP1-13)
    houseOut = house;
    fHouseChanged = true;
    return true;
}
