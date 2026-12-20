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

/** The consensus-locked script families - never a payout destination (each is open at the script layer and
 * protected only by its coin tag, so a payment to one would be an untagged, anyone-can-spend coin). */
static bool IsLockedScriptFamily(const CScript& script)
{
    return IsHouseEscrowScript(script) || IsBillEscrowScript(script) || IsMutualFundScript(script) ||
           IsNotePreAuthScript(script) || IsPoolEscrowScript(script);
}

/** Contextual validation of a term-deposit operation. tx_verify has
 * done the structure + receipt-input guards; this does the ECDSA authorization
 * and the house-state effects. For ORIGINATE, WITHDRAW, PROTEST, DISCHARGE and
 * CLAIM houseOut carries the house with its updated deposit accounting and
 * fHouseChanged is true (the caller stages it under the
 * one-house-state-change-per-house-per-block rule); TRANSFER and DEMAND change no
 * house state (fHouseChanged=false). */
bool CheckDepositOperation(const CTransaction& tx, CValidationState& state, int nHeight,
                           const std::function<bool(uint32_t, CHouse&)>& fnGetHouse,
                           const std::function<bool(const COutPoint&, Coin&)>& fnGetCoin,
                           CHouse& houseOut, bool& fHouseChanged, bool fMempool)
{
    const MempoolRefusalScoresZero scoreZero(state, fMempool);   // no ban on the mempool path
    fHouseChanged = false;
    const uint256 hashOutputs = BillHashOutputs(tx);

    if (tx.nDepositOp == DEPOSIT_OP_ORIGINATE) {
        DepositOriginate org;
        if (!DecodeDepositPayload(tx.vchDepositPayload, org))
            return state.DoS(100, false, REJECT_INVALID, "bad-deposit-originate-payload");
        uint64_t total = 0;
        if (!SumDepositPrincipal(org.vPrincipal, total))
            return state.DoS(100, false, REJECT_INVALID, "bad-deposit-originate-principal");

        CHouse house;
        if (!fnGetHouse(org.nHouseID, house))
            return state.DoS(100, false, REJECT_INVALID, "bad-deposit-unknown-house");
        // Originate only while effectively Open: a stressed / deferred / insolvent
        // house cannot take on new term liabilities (it is already in trouble).
        if (HouseEffectiveStatus(house, nHeight) != HOUSE_STATUS_OPEN)
            return state.DoS(100, false, REJECT_INVALID, "bad-deposit-originate-house-not-open");
        // Members-only: receipts go to members
        if (!CheckMembersOnlyOutputs(tx, state, nHeight, house, MembersOnlyMove::ISSUE, nullptr))
            return false;

        // Per-receipt maturity: strictly in the future (a term is > 0 blocks) and
        // within the bound. Accumulate the 128-bit weighted maturity in one pass.
        unsigned __int128 wtDelta = 0;
        for (size_t i = 0; i < org.vMaturityHeight.size(); i++) {
            const uint32_t m = org.vMaturityHeight[i];
            if (nHeight < 0 || m <= (uint32_t)nHeight)
                return state.DoS(100, false, REJECT_INVALID, "bad-deposit-originate-not-future");
            if (m - (uint32_t)nHeight > MAX_DEPOSIT_TERM_BLOCKS)
                return state.DoS(100, false, REJECT_INVALID, "bad-deposit-originate-term-too-long");
            wtDelta += (unsigned __int128)org.vPrincipal[i] * (unsigned __int128)TermClockMaturity((uint32_t)nHeight, m);
        }

        // The approvers first: the cheaper check, before any capital or state read that grows with the house.
        // House M-of-N authorizes the exact batch (house_id + terms + inputs +
        // outputs). Binding DepositHashPrevouts makes a confirmed origination's
        // approver sigs non-replayable with fresh funding (the notes-MINT lesson).
        if (!VerifyHouseApprovers(house, org.vApproverIndex, org.vApproverSig,
                DepositOriginateSigHash(tx, house.houseID),   // the whole tx and the house's id
                house.nThresholdM, state, "bad-deposit-originate-approver"))
            return false;

        // CAPITAL cap, SHARED with notes: N + D + total <= CapitalCapUnits (the
        // house's capital capacity less what it owes outside notes). Reads LIVE
        // nMintedUnits (notes and deposits share the one ceiling). Deposits are
        // OUTSIDE the till floor - NO reserve proof, NO till gate: a term-locked,
        // non-redeemable claim cannot run, so it is not backed against liquidity.
        // Issuing needs a rate posted within GramParams::nRateRefreshSecs (GOLD_B.md §1).
        if (!HouseRateFreshForChecks(house.nHouseID, nHeight, (int64_t)Params().GetConsensus().GramAt(nHeight).nRateRefreshSecs))
            return state.DoS(0, false, REJECT_INVALID, "bad-deposit-originate-rate-stale");
        if (house.nDepositUnits > (uint64_t)MAX_MONEY - total ||
                house.nMintedUnits > (uint64_t)MAX_MONEY - (house.nDepositUnits + total) ||
                house.nMintedUnits + house.nDepositUnits + total > CapitalCapUnits(house, nHeight))
            return state.DoS(100, false, REJECT_INVALID, "bad-deposit-originate-over-cap");

        house.nDepositUnits += total;
        house.SetDepositWtMaturity(house.DepositWtMaturity() + wtDelta);

        // Post-state match funding. ORIGINATE is one of the two ops that MOVE an
        // operand of the rule - it lengthens or shortens the deposit side - so
        // it must leave the rule satisfied, exactly as a DISCOUNT must on the
        // loan side. HOUSE_OP_ATTEST is never gated on it: publishing your
        // numbers is never gated. WITHDRAW is deliberately NOT gated either - a
        // depositor's contractual exit is never hostage to the house's book,
        // and deposit maturation is the one way a violation self-cures.
        if (!HouseMatchFundingOK(house, nHeight))
            return state.DoS(100, false, REJECT_INVALID, "bad-deposit-originate-match-funding");

        houseOut = house;
        fHouseChanged = true;
        return true;
    }

    if (tx.nDepositOp == DEPOSIT_OP_TRANSFER) {
        DepositTransfer x;
        if (!DecodeDepositPayload(tx.vchDepositPayload, x))
            return state.DoS(100, false, REJECT_INVALID, "bad-deposit-transfer-payload");
        // The ONE receipt input's coin-tag terms MUST equal the payload byte-exact
        // (no re-pricing - the terms are immutable). tx_verify already enforced
        // exactly one receipt input, scripted to the declared sender, and a single
        // receipt output; AddCoins tags that output from this payload, so a lie
        // here would mint different terms out of thin air.
        Coin receipt;
        bool fFound = false;
        for (const CTxIn& in : tx.vin) {
            Coin c;
            if (fnGetCoin(in.prevout, c) && c.fDeposit) { receipt = c; fFound = true; break; }
        }
        if (!fFound)
            return state.DoS(100, false, REJECT_INVALID, "bad-deposit-transfer-no-receipt");
        if (receipt.nHouseID != x.nHouseID || receipt.nDepositPrincipal != x.nPrincipal ||
                receipt.nDepositRateBps != x.nRateBps ||
                receipt.nDepositMaturityHeight != x.nMaturityHeight ||
                receipt.nDepositOriginationHeight != x.nOriginationHeight)
            return state.DoS(100, false, REJECT_INVALID, "bad-deposit-transfer-terms-mismatch");
        // The sender authorizes the exact terms + destination (hashOutputs). This
        // binds the trailer payload the legacy input sighash does not cover.
        if (!FbVerifyStrict(CPubKey(x.vchSenderPubKey),
                DepositTransferSigHash(tx),   // the sender signs the whole tx
                x.vchSenderSig))
            return state.DoS(100, false, REJECT_INVALID, "bad-deposit-transfer-sig");
        // Members-only: a receipt passes on only to a member, or back to the sender's own key. Fail closed on an
        // unknown house.
        CHouse house;
        if (!fnGetHouse(x.nHouseID, house))
            return state.DoS(100, false, REJECT_INVALID, "bad-deposit-unknown-house");
        if (!CheckMembersOnlyOutputs(tx, state, nHeight, house, MembersOnlyMove::PASS_ON, &x.vchSenderPubKey))
            return false;
        return true; // whole-receipt reassignment - no house-state change
    }

    if (tx.nDepositOp == DEPOSIT_OP_WITHDRAW) {
        DepositWithdraw wd;
        if (!DecodeDepositPayload(tx.vchDepositPayload, wd))
            return state.DoS(100, false, REJECT_INVALID, "bad-deposit-withdraw-payload");
        CHouse house;
        if (!fnGetHouse(wd.nHouseID, house))
            return state.DoS(100, false, REJECT_INVALID, "bad-deposit-unknown-house");
        // Withdrawable ONLY while effectively Open, where no spread is owed. This is the subordination: a matured
        // deposit "queues behind notes". At a Stressed house it leaves only by DEMAND and DISCHARGE, paying the spread
        // a note pays there (the DISCHARGE arm); while the house is Deferred it waits, accruing at its own rate until
        // recovery; at insolvency it drops into CLAIM.
        if (HouseEffectiveStatus(house, nHeight) != HOUSE_STATUS_OPEN)
            return state.DoS(100, false, REJECT_INVALID, "bad-deposit-withdraw-house-not-open");

        // The one burned receipt carries the terms (tx_verify enforced exactly one
        // receipt input, scripted to the declared holder).
        Coin receipt;
        bool fFound = false;
        for (const CTxIn& in : tx.vin) {
            Coin c;
            if (fnGetCoin(in.prevout, c) && c.fDeposit) { receipt = c; fFound = true; break; }
        }
        if (!fFound)
            return state.DoS(100, false, REJECT_INVALID, "bad-deposit-withdraw-no-receipt");
        // Term-locked: no early withdrawal from the house (early liquidity is a
        // market sale of the receipt - TRANSFER).
        if (nHeight < 0 || (uint32_t)nHeight < TermDeadlineHeight(receipt.nDepositOriginationHeight,
                                                                  receipt.nDepositMaturityHeight, 0, nHeight))
            return state.DoS(100, false, REJECT_INVALID, "bad-deposit-not-matured");   // the term in clock time

        // CONSENSUS interest FLOOR (unlike note par-redemption's free-choice
        // payout): the holder must be paid >= principal + accrued, at the RECEIPT'S
        // OWN rate on ONE CONTINUOUS clock from origination (a deposit paid late
        // simply earns more). A matured saver has no leverage and must not be able
        // to be shortchanged of accrued.
        const uint32_t nBlocks = (uint32_t)ClockSince(receipt.nDepositOriginationHeight, nHeight);   // clock blocks (GOLD_B §6)
        const CAmount amountInterest = DepositMaturityInterest(receipt.nDepositPrincipal, nBlocks, receipt.nDepositRateBps);
        // Principal and interest are mg; paid in sECX at the bound payout price.
        uint64_t nPrice = 0;
        if (!BoundHouseRate(wd.nHouseID, wd.nRateNamed, nHeight, HouseRateKind::BID, state, "bad-deposit-withdraw", nPrice))
            return false;
        const CAmount amountDue = MgToSats((uint64_t)receipt.nDepositPrincipal + (uint64_t)amountInterest, nPrice);
        const CScript scriptHolder = DepositScriptForPubKey(wd.vchHolderPubKey);
        CAmount amountPaid = 0;
        for (const CTxOut& out : tx.vout) {
            if (out.scriptPubKey == scriptHolder)
                amountPaid += out.nValue;
        }
        if (amountPaid < amountDue)
            return state.DoS(100, false, REJECT_INVALID, "bad-deposit-withdraw-underpaid");

        // The holder authorizes the exact payout (binds hashOutputs) AND supplies
        // the P2PKH scriptSig on the burned receipt (SIGHASH_ALL) - both bind the
        // output set, so they never surrender the receipt without the payout.
        if (!FbVerifyStrict(CPubKey(wd.vchHolderPubKey),
                DepositWithdrawSigHash(tx),   // the holder signs the whole tx
                wd.vchHolderSig))
            return state.DoS(100, false, REJECT_INVALID, "bad-deposit-withdraw-sig");

        if (house.nDepositUnits < receipt.nDepositPrincipal)
            return state.DoS(100, false, REJECT_INVALID, "bad-deposit-withdraw-accounting");
        house.nDepositUnits -= receipt.nDepositPrincipal;
        house.SetDepositWtMaturity(house.DepositWtMaturity() -
            (unsigned __int128)receipt.nDepositPrincipal *
            (unsigned __int128)TermClockMaturity(receipt.nDepositOriginationHeight, receipt.nDepositMaturityHeight));
        houseOut = house;
        fHouseChanged = true;
        return true;
    }

    // A saver can force payment at maturity (gateway/docs/freebank/FAILED_HOUSE_DESIGN.md D) - the notes' formal
    // demand/protest, for deposits. tx_verify already pinned the one receipt input (plain for DEMAND, demanded for
    // PROTEST / DISCHARGE) to the payload's holder key and, for DEMAND / PROTEST, its terms.
    if (tx.nDepositOp == DEPOSIT_OP_DEMAND) {
        DepositDemand d;
        if (!DecodeDepositPayload(tx.vchDepositPayload, d))
            return state.DoS(100, false, REJECT_INVALID, "bad-deposit-demand-payload");
        CHouse house;
        if (!HouseAtBlockStart(d.nHouseID, house, fnGetHouse))   // as of the block's start; writes nothing on it
            return state.DoS(100, false, REJECT_INVALID, "bad-deposit-unknown-house");
        // While the house is Open or Stressed - where it could pay. Suspended, its savers queue behind its noteholders;
        // insolvent, they claim.
        const char chEff = HouseEffectiveStatus(house, nHeight);
        if (chEff != HOUSE_STATUS_OPEN && chEff != HOUSE_STATUS_STRESSED)
            return state.DoS(10, false, REJECT_INVALID, "bad-deposit-demand-house-status");
        if (nHeight < 0 || (uint32_t)nHeight < TermDeadlineHeight(d.nOriginationHeight, d.nMaturityHeight, 0, nHeight))
            return state.DoS(10, false, REJECT_INVALID, "bad-deposit-demand-early");   // the term in clock time
        // The payout must be a real destination, never one of the consensus-locked script families.
        if (IsLockedScriptFamily(CScript(d.vchPayoutScript.begin(), d.vchPayoutScript.end())) ||
                !IsHousePayableScript(CScript(d.vchPayoutScript.begin(), d.vchPayoutScript.end())))
            return state.DoS(100, false, REJECT_INVALID, "bad-deposit-demand-payout-script");
        // Into custody, same holder: the house can pay it alone from now on. The custody script carries this demand's
        // id, and the standing pre-auth signs it.
        COutPoint outReceipt;
        {
            bool fReceipt = false;
            for (const CTxIn& in : tx.vin) {
                Coin c;
                if (fnGetCoin(in.prevout, c) && c.fDeposit) { outReceipt = in.prevout; fReceipt = true; break; }
            }
            if (!fReceipt)
                return state.DoS(10, false, REJECT_INVALID, "bad-deposit-demand-no-receipt");
        }
        const uint256 demandId = DepositDemandId(outReceipt, d);
        if (tx.vout[0].scriptPubKey != NoteDemandCustodyScript(d.vchHolderPubKey, demandId))
            return state.DoS(100, false, REJECT_INVALID, "bad-deposit-demand-custody-script");
        if (!FbVerifyStrict(CPubKey(d.vchHolderPubKey),
                DepositPreAuthSigHash(d.nHouseID, d.nPrincipal, d.nRateBps, d.nMaturityHeight, d.nOriginationHeight,
                                      d.vchPayoutScript, demandId), d.vchPreAuthSig))
            return state.DoS(100, false, REJECT_INVALID, "bad-deposit-demand-preauth-sig");
        // No house state: the demand lives on the coin, and takes no house slot (a willing house can clear any
        // number of demands). It is status-dependent, so the mempool keeps it apart from a pooled op on its house
        // that could change the status (the note DEMAND rule, in AcceptToMemoryPool).
        return true;
    }

    if (tx.nDepositOp == DEPOSIT_OP_PROTEST) {
        DepositProtest pr;
        if (!DecodeDepositPayload(tx.vchDepositPayload, pr))
            return state.DoS(100, false, REJECT_INVALID, "bad-deposit-protest-payload");
        CHouse house;
        if (!fnGetHouse(pr.nHouseID, house))
            return state.DoS(100, false, REJECT_INVALID, "bad-deposit-unknown-house");
        // As a note protest: at Open or Stressed (while suspended, the clause governs).
        const char chEff = HouseEffectiveStatus(house, nHeight);
        if (chEff != HOUSE_STATUS_OPEN && chEff != HOUSE_STATUS_STRESSED)
            return state.DoS(10, false, REJECT_INVALID, "bad-deposit-protest-house-status");
        // A week after the demand - restarted by a recovery from suspension, so a window that ran while the house was
        // suspended (and could not pay) never counts.
        const uint32_t nDemandH = NoteDemandHeightOf(pr.nDemandTag);
        // A confirmed demand always carries its height (the mempool view's tag does not): never protest without one.
        if (nDemandH == 0)
            return state.DoS(10, false, REJECT_INVALID, "bad-deposit-protest-no-demand-height");
        const uint32_t nWindowStart = std::max(nDemandH, house.nDeferEndedHeight);
        const uint32_t nLapse = ClockDeadlineHeight(nWindowStart, Params().GetConsensus().nDemandWindow, nHeight);
        if ((uint32_t)nHeight < nLapse)
            return state.DoS(10, false, REJECT_INVALID, "bad-deposit-protest-early");
        if (pr.nPrevProtestOpen != house.nProtestOpen || pr.nPrevProtestHeight != house.nProtestHeight ||
                pr.nPrevProtestDemandHeight != house.nProtestDemandHeight)
            return state.DoS(10, false, REJECT_INVALID, "bad-deposit-protest-prior");   // stale state, not malice
        // The protest signs the whole transaction, so it protests only the receipt it spends.
        if (!FbVerifyStrict(CPubKey(pr.vchHolderPubKey), DepositProtestSigHash(tx), pr.vchHolderSig))
            return state.DoS(100, false, REJECT_INVALID, "bad-deposit-protest-sig");
        // The demand id the spent receipt's custody script carries (tx_verify pinned the one receipt input).
        uint256 demandIdPro;
        {
            bool fId = false;
            for (const CTxIn& in : tx.vin) {
                Coin c;
                if (fnGetCoin(in.prevout, c) && c.fDeposit) {
                    fId = NoteCustodyDemandId(c.out.scriptPubKey, demandIdPro);
                    break;
                }
            }
            if (!fId)
                return state.DoS(10, false, REJECT_INVALID, "bad-deposit-protest-custody");   // e.g. unconfirmed, reorged
        }
        if (IsLockedScriptFamily(CScript(pr.vchPayoutScript.begin(), pr.vchPayoutScript.end())) ||
                !IsHousePayableScript(CScript(pr.vchPayoutScript.begin(), pr.vchPayoutScript.end())))
            return state.DoS(100, false, REJECT_INVALID, "bad-deposit-protest-payout-script");
        // The standing authorization, re-stated: whoever later pays reads it from this transaction.
        if (!FbVerifyStrict(CPubKey(pr.vchHolderPubKey),
                DepositPreAuthSigHash(pr.nHouseID, pr.nPrincipal, pr.nRateBps, pr.nMaturityHeight, pr.nOriginationHeight,
                                      pr.vchPayoutScript, demandIdPro), pr.vchPreAuthSig))
            return state.DoS(100, false, REJECT_INVALID, "bad-deposit-protest-preauth-sig");
        // The re-issue copies the demand id.
        if (tx.vout[0].scriptPubKey != NoteDemandCustodyScript(pr.vchHolderPubKey, demandIdPro))
            return state.DoS(100, false, REJECT_INVALID, "bad-deposit-protest-custody-script");
        // Effects: exactly a note protest's (one marked coin) - the house is Stressed from here (HouseStressOrigin). A
        // demand whose week ran out by the last episode's end continues that episode (HouseRecordProtest).
        HouseRecordProtest(house, (uint32_t)nHeight, 1, nDemandH, HouseClaimOwedInLastEpisode(house, nLapse));
        houseOut = house;
        fHouseChanged = true;
        return true;
    }

    if (tx.nDepositOp == DEPOSIT_OP_DISCHARGE) {
        DepositDischarge dc;
        if (!DecodeDepositPayload(tx.vchDepositPayload, dc))
            return state.DoS(100, false, REJECT_INVALID, "bad-deposit-discharge-payload");
        CHouse house;
        if (!fnGetHouse(dc.nHouseID, house))
            return state.DoS(100, false, REJECT_INVALID, "bad-deposit-unknown-house");
        // Open or Stressed only: while suspended, deposits stay junior to the noteholders the house has stopped paying.
        const char chEff = HouseEffectiveStatus(house, nHeight);
        if (chEff != HOUSE_STATUS_OPEN && chEff != HOUSE_STATUS_STRESSED)
            return state.DoS(10, false, REJECT_INVALID, "bad-deposit-discharge-house-status");
        if (dc.nPrevProtestOpen != house.nProtestOpen)
            return state.DoS(10, false, REJECT_INVALID, "bad-deposit-discharge-prior");   // stale state, not malice
        // A discharge the house authorised (protective in the mempool): its rate key as of the block's start, and that
        // key's signature over the whole transaction (shape: both or neither). A key that is no longer the house's is
        // stale state (a race with its SETKEY), a bad signature is not.
        if (!dc.vchHousePubKey.empty()) {
            std::vector<unsigned char> vchRateKey;
            if (!HouseRateKeyAtBlockStartForChecks(dc.nHouseID, vchRateKey) || vchRateKey != dc.vchHousePubKey)
                return state.DoS(10, false, REJECT_INVALID, "bad-deposit-discharge-house-key");
            if (!FbVerifyStrict(CPubKey(dc.vchHousePubKey), DepositDischargeHouseSigHash(tx, house.houseID),
                                dc.vchHouseSig))
                return state.DoS(100, false, REJECT_INVALID, "bad-deposit-discharge-house-auth");
        }
        // Entry i is the i-th receipt input (tx_verify: one receipt per entry, each on its entry's custody key), paid
        // at DepositDischargePayoutVout(i): vout[i], or vout[i+1] for i >= 1 when the spread is paid at vout[1] (shape:
        // vout.size() >= entries + fBrassage). One read per input.
        const size_t nEntries = dc.vEntries.size();
        std::vector<Coin> vReceipt;
        vReceipt.reserve(nEntries);
        for (const CTxIn& in : tx.vin) {
            Coin c;
            if (fnGetCoin(in.prevout, c) && c.fDeposit)
                vReceipt.push_back(c);
        }
        if (vReceipt.size() != nEntries)
            return state.DoS(10, false, REJECT_INVALID, "bad-deposit-discharge-no-receipt");   // e.g. unconfirmed, reorged
        std::vector<uint256> vDemandId(nEntries);
        for (size_t i = 0; i < nEntries; i++) {
            if (!NoteDemandIsPreAuth(vReceipt[i].nDemandHeight))
                return state.DoS(10, false, REJECT_INVALID, "bad-deposit-discharge-no-receipt");
            if (IsLockedScriptFamily(CScript(dc.vEntries[i].vchPayoutScript.begin(), dc.vEntries[i].vchPayoutScript.end())))
                return state.DoS(100, false, REJECT_INVALID, "bad-deposit-discharge-payout-script");
            if (!NoteCustodyDemandId(vReceipt[i].out.scriptPubKey, vDemandId[i]))
                return state.DoS(100, false, REJECT_INVALID, "bad-deposit-discharge-custody");
        }
        // Each holder's standing authorization, made at DEMAND, re-verified against its receipt's own terms and the
        // demand id its custody script carries.
        for (size_t i = 0; i < nEntries; i++) {
            const Coin& receipt = vReceipt[i];
            const DepositDischargeEntry& e = dc.vEntries[i];
            if (!FbVerifyStrict(CPubKey(e.vchHolderPubKey),
                    DepositPreAuthSigHash(dc.nHouseID, receipt.nDepositPrincipal, receipt.nDepositRateBps,
                                          receipt.nDepositMaturityHeight, receipt.nDepositOriginationHeight,
                                          e.vchPayoutScript, vDemandId[i]), e.vchPreAuthSig))
                return state.DoS(100, false, REJECT_INVALID, "bad-deposit-discharge-preauth-sig");
        }
        // What each is owed: WITHDRAW's principal + interest at the receipt's own rate on one continuous clock from
        // origination (mg), at the higher of the bid in effect and the bid at its demand (GOLD_B §3).
        uint64_t nBid = 0;
        if (!BoundDischargeRate(dc.nHouseID, dc.nRateNamed, nHeight, state, "bad-deposit-discharge", nBid))
            return false;
        std::map<uint32_t, uint64_t> mapPriceAt;   // one record read per demand height
        std::vector<uint64_t> vEntryPrice(nEntries), vEntryOwedMg(nEntries), vEntrySpreadBase(nEntries);
        for (size_t i = 0; i < nEntries; i++) {
            const Coin& receipt = vReceipt[i];
            const uint32_t nDemandH = NoteDemandHeightOf(receipt.nDemandHeight);
            auto itP = mapPriceAt.find(nDemandH);
            if (itP == mapPriceAt.end())
                itP = mapPriceAt.emplace(nDemandH, DischargePriceAt(dc.nHouseID, nBid, nDemandH)).first;
            vEntryPrice[i] = itP->second;
            const uint32_t nBlocks = (uint32_t)ClockSince(receipt.nDepositOriginationHeight, nHeight);   // clock blocks (GOLD_B §6)
            vEntryOwedMg[i] = (uint64_t)receipt.nDepositPrincipal +
                (uint64_t)DepositMaturityInterest(receipt.nDepositPrincipal, nBlocks, receipt.nDepositRateBps);
            vEntrySpreadBase[i] = std::min<uint64_t>(vEntryOwedMg[i], (uint64_t)MAX_MONEY);   // the curve's input bound
        }
        // THE SPREAD (D-2026-11-05-1; for deposits, D-2026-12-20-1): a deposit paid at a house that isn't Open,
        // whose till is below the floor, pays the spread a note pays there, or the junior class would leave whole
        // where the notes pay it. As a note discharge: each entry bears it on its own amount (principal + interest),
        // valued at its own price, and vout[1] pays the sum into the escrow pot. Read on the house before this op
        // changes it; 0 at an Open house and with no notes out.
        std::vector<CAmount> vEntrySpread;
        GoldBrassageAmounts(house, nHeight, vEntrySpreadBase, vEntrySpread);
        bool fSpreadOwed = false;
        CAmount amountSpreadSats = 0;   // what vout[1] must carry
        for (size_t i = 0; i < nEntries; i++) {
            if (vEntrySpread[i] > 0) {
                fSpreadOwed = true;
                amountSpreadSats = std::min<CAmount>(
                    amountSpreadSats + MgToSats((uint64_t)vEntrySpread[i], vEntryPrice[i]), MAX_MONEY);
            }
        }
        // The flag first: whether a spread is owed moves with the house's till and status, not with this tx (DoS 10),
        // so a discharge built at a Stressed house that has since recovered is refused here, before the layout checks.
        if (fSpreadOwed && !dc.fBrassage)
            return state.DoS(10, false, REJECT_INVALID, "bad-deposit-discharge-brassage-missing");
        if (!fSpreadOwed && dc.fBrassage)
            return state.DoS(10, false, REJECT_INVALID, "bad-deposit-discharge-brassage-unexpected");
        const CScript scriptEscrow = HouseEscrowScript(house.houseID);
        if (dc.fBrassage) {
            if (tx.vout[1].scriptPubKey != scriptEscrow)
                return state.DoS(100, false, REJECT_INVALID, "bad-deposit-discharge-brassage-script");
            if (tx.vout[1].nValue < amountSpreadSats)
                return state.DoS(10, false, REJECT_INVALID, "bad-deposit-discharge-brassage-short");
        }
        // No OTHER output may carry the escrow script: only vout[1] is tagged, so any other would be an untagged
        // anyone-can-spend coin.
        for (size_t o = 0; o < tx.vout.size(); o++) {
            if ((o != 1 || !dc.fBrassage) && tx.vout[o].scriptPubKey == scriptEscrow)
                return state.DoS(100, false, REJECT_INVALID, "bad-deposit-discharge-stray-escrow");
        }
        // The spread joins the pot, so its outpoint must be enumerable. (Escrow change must carry value: an owed spread
        // is at least a sat - MgToSats rounds up - so the short check above refuses a 0-value output first; it lists
        // through the one helper all the same, as the note's does.)
        if (dc.fBrassage && !ListEscrowChange(house, tx, 1, state))
            return false;

        // Each entry's floor: what it is owed less the spread it bears, to its own payout script at its own output.
        uint32_t nProtestedPaid = 0;
        for (size_t i = 0; i < nEntries; i++) {
            const Coin& receipt = vReceipt[i];
            const uint64_t nSpreadMg = (uint64_t)vEntrySpread[i];
            const uint64_t nDueMg = vEntryOwedMg[i] > nSpreadMg ? vEntryOwedMg[i] - nSpreadMg : 0;
            const CAmount amountDue = MgToSats(nDueMg, vEntryPrice[i]);
            const size_t o = DepositDischargePayoutVout(i, dc.fBrassage != 0);
            const CScript scriptPayout(dc.vEntries[i].vchPayoutScript.begin(), dc.vEntries[i].vchPayoutScript.end());
            if (tx.vout[o].scriptPubKey != scriptPayout || tx.vout[o].nValue < amountDue)
                return state.DoS(10, false, REJECT_INVALID, "bad-deposit-discharge-underpaid");   // the floor rises each block
            if (house.nDepositUnits < receipt.nDepositPrincipal)
                return state.DoS(100, false, REJECT_INVALID, "bad-deposit-discharge-accounting");
            house.nDepositUnits -= receipt.nDepositPrincipal;
            house.SetDepositWtMaturity(house.DepositWtMaturity() -
                (unsigned __int128)receipt.nDepositPrincipal *
                (unsigned __int128)TermClockMaturity(receipt.nDepositOriginationHeight, receipt.nDepositMaturityHeight));
            if (NoteDemandIsProtested(receipt.nDemandHeight))
                nProtestedPaid++;
        }
        // Each protested receipt paid: one fewer open protest (the exact inverse of its PROTEST).
        // (Clamped, as the note REDEEM clamps: the counts are exact, so 0 here is unreachable - and must never brick.)
        if (nProtestedPaid > 0 && house.nProtestOpen > 0) {
            house.nProtestOpen = house.nProtestOpen > nProtestedPaid ? house.nProtestOpen - nProtestedPaid : 0;
            HouseDischargeMaybeEndsEpisode(house, (uint32_t)nHeight);   // the last protest paid ends the episode
        }
        houseOut = house;
        fHouseChanged = true;
        return true;
    }

    if (tx.nDepositOp == DEPOSIT_OP_CLAIM) {
        DepositClaim clm;
        if (!DecodeDepositPayload(tx.vchDepositPayload, clm))
            return state.DoS(100, false, REJECT_INVALID, "bad-deposit-claim-payload");
        CHouse house;
        if (!fnGetHouse(clm.nHouseID, house))
            return state.DoS(100, false, REJECT_INVALID, "bad-deposit-unknown-house");
        // The subordinated waterfall replaces withdrawal ONLY at insolvency
        // (usually derived: window/deferral expiry is lazy - a claim itself
        // materializes it).
        if (HouseEffectiveStatus(house, nHeight) != HOUSE_STATUS_INSOLVENT)
            return state.DoS(100, false, REJECT_INVALID, "bad-deposit-claim-not-insolvent");
        // As the note claim (FAILED_HOUSE_DESIGN.md B, E).
        if (HouseClosed(house))
            return state.DoS(10, false, REJECT_INVALID, "bad-deposit-claim-house-closed");
        if (!HouseCollectionDone(house, nHeight))
            return state.DoS(10, false, REJECT_INVALID, "bad-deposit-claim-collecting");

        // The one burned receipt's principal (tx_verify enforced exactly one
        // receipt input, scripted to the declared holder).
        Coin receipt;
        bool fFound = false;
        for (const CTxIn& in : tx.vin) {
            Coin c;
            if (fnGetCoin(in.prevout, c) && c.fDeposit) { receipt = c; fFound = true; break; }
        }
        if (!fFound)
            return state.DoS(100, false, REJECT_INVALID, "bad-deposit-claim-no-receipt");

        // The holder authorizes burning the receipt AND (hashOutputs) the exact
        // payout + escrow change.
        if (!FbVerifyStrict(CPubKey(clm.vchHolderPubKey),
                DepositClaimSigHash(tx), clm.vchHolderSig))   // the holder signs the whole tx
            return state.DoS(100, false, REJECT_INVALID, "bad-deposit-claim-sig");

        // First waterfall op materializes: freezes pot, the note snapshot, AND the
        // deposit snapshot.
        if (house.status != HOUSE_STATUS_INSOLVENT) {
            if (!InsolvencySwapsSettled(house, nHeight))   // no snapshot while a pending swap can settle
                return state.DoS(0, false, REJECT_INVALID, "bad-deposit-claim-swaps-pending");
            if (!MaterializeInsolvency(house, nHeight, fnGetCoin, fMempool))
                return state.DoS(0, false, REJECT_INVALID, "bad-deposit-claim-no-price");
        }

        // Escrow accounting: what this tx takes out of the pot (same shape as the
        // note CLAIM; only the tranche denominator differs).
        CAmount amountEscrowIn = 0;
        for (const CTxIn& in : tx.vin) {
            Coin coin;
            if (fnGetCoin(in.prevout, coin) && !coin.IsSpent() && coin.fHouseEscrow)
                amountEscrowIn += coin.out.nValue;
        }
        CAmount amountEscrowChange = 0;
        if (clm.fEscrowChange) {
            if (tx.vout.size() < 2 || tx.vout[1].scriptPubKey != HouseEscrowScript(house.houseID))
                return state.DoS(100, false, REJECT_INVALID, "bad-deposit-claim-escrow-script");
            amountEscrowChange = tx.vout[1].nValue;
        }
        for (size_t o = 0; o < tx.vout.size(); o++) {
            if ((o != 1 || !clm.fEscrowChange) &&
                    tx.vout[o].scriptPubKey == HouseEscrowScript(house.houseID))
                return state.DoS(100, false, REJECT_INVALID, "bad-deposit-claim-stray-escrow");
        }
        if (amountEscrowChange > amountEscrowIn)
            return state.DoS(100, false, REJECT_INVALID, "bad-deposit-claim-escrow-inflation");


        const uint64_t nClaimGoldMg = 0;   // no gold on FreeBank

        // JUNIOR deposit tranche = what the pot has left AFTER notes take their par
        // (nInsolventUnits). Capped at principal (accrued interest does not survive
        // materialization, symmetric with notes). Both operands are the FROZEN
        // snapshot, so claims are order-independent and provably cannot reach the
        // senior note par tranche. Par is in value - notes take the gold first, then sECX at the
        // snapshot price, so the deposits' sECX is the pot less what notes need after the gold (rounded up, the notes'
        // side); a deposit takes no more than par still owes after its own gold, at that price.
        const CAmount amountDepositPot = house.amountInsolventPot -
            SeniorSatsReserved(house.nInsolventUnits, house.nInsolventGoldMg, house.amountInsolventPot,
                               house.nInsolventSatsPerGram);
        const CAmount amountEntitlement =
            ClaimSatsEntitlement(receipt.nDepositPrincipal, nClaimGoldMg, amountDepositPot,
                                 house.nInsolventDepositPrincipal, house.nInsolventSatsPerGram);
        if (amountEscrowIn - amountEscrowChange > amountEntitlement)
            return state.DoS(100, false, REJECT_INVALID, "bad-deposit-claim-over-entitlement");

        if (house.nDepositUnits < receipt.nDepositPrincipal)
            return state.DoS(100, false, REJECT_INVALID, "bad-deposit-claim-underflow");
        house.nDepositUnits -= receipt.nDepositPrincipal;
        house.SetDepositWtMaturity(house.DepositWtMaturity() -
            (unsigned __int128)receipt.nDepositPrincipal *
            (unsigned __int128)TermClockMaturity(receipt.nDepositOriginationHeight, receipt.nDepositMaturityHeight));
        // Track the escrow-change outpoint (identical bookkeeping to the note
        // CLAIM): drop any change this claim consumed, add the change it created.
        house.EscrowListRemoveSpent(HOUSE_ESCROW_LIST_CHANGE, tx);
        if (clm.fEscrowChange && !ListEscrowChange(house, tx, 1, state))   // change must carry value
            return false;
        houseOut = house;
        fHouseChanged = true;
        return true;
    }

    return state.DoS(100, false, REJECT_INVALID, "bad-deposit-op");
}
