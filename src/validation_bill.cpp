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

/** Every payload ECDSA site is strict (SECURITY_GATE_SIGNOFF_A5.md):
 * canonical encoding AND a valid signature, so no confirmed op ever has a
 * second valid encoding. Every one, the VerifyHouseApprovers choke-point that
 * serves the house-quorum ops included, goes through FbVerifyStrict
 * (CPubKey::VerifyStrict, cached only in the mempool's scopes). */
static bool BillVerifyStrict(const std::vector<unsigned char>& vchPubKey,
                             const uint256& hash, const std::vector<unsigned char>& vchSig)
{
    return FbVerifyStrict(CPubKey(vchPubKey), hash, vchSig);
}

static int RefHouseAnchor(uint32_t nRefHouseID, int nHeight,
                          const std::function<bool(uint32_t, CHouseHeader&)>& fnGetHouseHeader)
{
    OpRead(OpReadKind::INDEX, "RefHouseAnchor");
    CHouseHeader ref;   // its header alone
    if (nRefHouseID == 0 || !ReadHouseHeader(ReadView::BlockStart, nRefHouseID, ref, fnGetHouseHeader))   // block start
        return 0;
    const HouseClock clock = DeriveHouseClock(ref, nHeight);
    if (HouseEffectiveStatus(clock) != HOUSE_STATUS_INSOLVENT)
        return 0;
    return (int)clock.E().ValueOr(DEADLINE_IF_UNKNOWN);
}

/** D-2026-11-20-1 (switch-on): a bill repays at one price whoever holds it. The part paid in sECX (nRestMg: the face,
 *  or what notes burned at par leave of it) is owed at the bill's REFERENCE house's 30-day highest ask (anchored at its
 *  failure; nRefHouseID is in the drawee-signed issue digest), and at least that part's share of the bond,
 *  ceil(bond x rest / face) - the whole bond when it is the whole face (D-2026-11-11-2 rule 1). Ops 3, 7, 9 and 10.
 *  The owner house's ask counts nowhere: a holder could move a bill into a house of its own and post any first ask, or
 *  defer that house to push the drawee onto op 10. */
static bool BillRepaymentOwed(const CBill& bill, uint64_t nRestMg, uint64_t nRateNamed, int nHeight,
                              const std::function<bool(uint32_t, CHouseHeader&)>& fnGetHouseHeader, CValidationState& state,
                              const std::string& strPrefix, CAmount& amountOwed)
{
    amountOwed = 0;
    if (nRestMg == 0)
        return true;
    uint64_t nPrice = 0;
    if (!BoundHouseRate(bill.nRefHouseID, nRateNamed, nHeight, HouseRateKind::ASK30, state, strPrefix, nPrice,
                        RefHouseAnchor(bill.nRefHouseID, nHeight, fnGetHouseHeader)))
        return false;
    CAmount amountBondShare = std::max<CAmount>(bill.amountEscrow, 0);
    if (bill.amount > 0 && nRestMg < (uint64_t)bill.amount)
        amountBondShare = (CAmount)(((unsigned __int128)(uint64_t)amountBondShare * nRestMg + (uint64_t)bill.amount - 1) /
                                    (uint64_t)bill.amount);
    amountOwed = std::max(MgToSats(nRestMg, nPrice), amountBondShare);
    return true;
}

bool CheckBillOperation(const CTransaction& tx, CValidationState& state, int nHeight, const CAmount& nTxFee,
                        const std::function<bool(uint32_t, CBill&)>& fnGetBill,
                        const std::function<bool(const uint256&)>& fnHaveBillHash,
                        const std::function<bool(uint32_t, CHouse&)>& fnGetHouse,
                        const std::function<bool(const COutPoint&, Coin&)>& fnGetProofCoin,
                        const std::function<bool(uint32_t, uint256&)>& fnGetBlockHash,
                        CBill& billOut, CHouse& houseOut, bool& fHouseChanged, OpPath path)
{
    return CheckBillOperation(tx, state, nHeight, nTxFee, fnGetBill, fnHaveBillHash, fnGetHouse, HouseHeaderVia(fnGetHouse),
                              fnGetProofCoin, fnGetBlockHash, billOut, houseOut, fHouseChanged, path);
}

bool CheckBillOperation(const CTransaction& tx, CValidationState& state, int nHeight, const CAmount& nTxFee,
                        const std::function<bool(uint32_t, CBill&)>& fnGetBill,
                        const std::function<bool(const uint256&)>& fnHaveBillHash,
                        const std::function<bool(uint32_t, CHouse&)>& fnGetHouse,
                        const std::function<bool(uint32_t, CHouseHeader&)>& fnGetHouseHeader,
                        const std::function<bool(const COutPoint&, Coin&)>& fnGetProofCoin,
                        const std::function<bool(uint32_t, uint256&)>& fnGetBlockHash,
                        CBill& billOut, CHouse& houseOut, bool& fHouseChanged, OpPath path)
{
    const MempoolRefusalScoresZero scoreZero(state, path);   // no ban on the mempool's paths
    // RULE-A's stages (consensus_ops.h): each arm decodes in BYTES, reads the bill and the house (its authorizers'
    // keys) and verifies its authorizer in AUTH, then reads status, clock and rates in GUARD, and walks state in WORK.
    // ISSUE (a SCRIPT row: its drawer and acceptor keys name themselves) and the NONE rows (ENDORSE, HCLAIM_ESCROW,
    // TITLE_RELEASE) read their guards in GUARD with nothing moved.
    OpStages stages(tx, path);
    const bool fMempool = (path != OpPath::BLOCK);   // the mempool's paths (ATMP, the sweep)
    fHouseChanged = false;

    if (tx.nBillOp == BILL_OP_ISSUE) {
        BillIssue issue;
        if (!DecodeBillPayload(tx.vchBillPayload, issue))
            return state.DoS(100, false, REJECT_INVALID, "bad-bill-issue-payload");
        // The acceptance expires from the family rules' switch.
        if (const char* pszExpiry = ApprovalExpiryRefusal(issue.nExpiryHeight, nHeight))
            return state.DoS(100, false, REJECT_INVALID, std::string("bad-bill-issue-") + pszExpiry);

        // Shape (CheckTransaction) guarantees >= 2 outputs before we get here;
        // guard anyway so this contextual check is self-contained.
        if (tx.vout.size() < 2)
            return state.DoS(100, false, REJECT_INVALID, "bad-bill-issue-vout-size");

        const uint256 billID = BillIDFromBody(issue.vchEncryptedBody);
        stages.Enter(OpStage::GUARD);   // a SCRIPT row: nothing moves; the id's index and the reference house's rate
        if (fnHaveBillHash(billID))
            return state.DoS(100, false, REJECT_INVALID, "bad-bill-duplicate");

        if (issue.nMaturityHeight <= (uint32_t)nHeight)
            return state.DoS(100, false, REJECT_INVALID, "bad-bill-issue-maturity-past");

        // Bound the tenor. Computed in uint64 so the addition cannot wrap; with
        // the grace cap this keeps maturity + grace well inside uint32 (closes
        // the CLAIM-gate overflow).
        if ((uint64_t)issue.nMaturityHeight > (uint64_t)nHeight + MAX_BILL_TENOR_BLOCKS)
            return state.DoS(100, false, REJECT_INVALID, "bad-bill-issue-tenor");

        // Outer-record signatures. These two ECDSA verifies live here (a
        // contextual check that runs AFTER Consensus::CheckTxInputs) rather than
        // in the context-free CheckTransaction path, so a stream of orphan v11
        // txs with non-existent inputs cannot force free signature work. The
        // acceptor signature IS the acceptance. Binding tx.vout[1].nValue
        // stops a relay observer from replaying the payload with a token escrow
        // bond (the bond is the holder's default-recovery collateral).
        // The reference house whose ask governs sECX repayment while the bill is privately held (GOLD_B.md §3). It
        // must exist and have posted a rate, so "the drawee can always discharge" holds from issue.
        CHouseHeader houseRef;   // its header alone
        {
            uint64_t nRefBid = 0, nRefAsk = 0;
            if (issue.nRefHouseID == 0 || !fnGetHouseHeader(issue.nRefHouseID, houseRef))
                return state.DoS(100, false, REJECT_INVALID, "bad-bill-issue-ref-house");
            if (!HouseRateForChecks(ReadView::SoFar, issue.nRefHouseID, nHeight, nRefBid, nRefAsk))
                return state.DoS(0, false, REJECT_INVALID, "bad-bill-issue-ref-no-rate");
        }
        // With an expiry the drawer and acceptor sign BillIssueSigHashV2, which covers it.
        const uint256 sighash = BillIssueDigest(issue, billID, tx.vout[1].nValue,
                houseRef.houseID);   // the reference house's permanent id
        if (!FbVerifyStrict(CPubKey(issue.vchDrawerPubKey), sighash, issue.vchDrawerSig))
            return state.DoS(100, false, REJECT_INVALID, "bad-bill-issue-drawer-sig");
        if (!FbVerifyStrict(CPubKey(issue.vchAcceptorPubKey), sighash, issue.vchAcceptorSig))
            return state.DoS(100, false, REJECT_INVALID, "bad-bill-issue-acceptor-sig");

        billOut = CBill();
        billOut.billID = billID;
        billOut.vchEncryptedBody = issue.vchEncryptedBody;
        billOut.amount = issue.amount;
        billOut.amountEscrow = tx.vout[1].nValue;
        billOut.nIssuedHeight = nHeight;
        billOut.nMaturityHeight = issue.nMaturityHeight;
        billOut.nGraceBlocks = issue.nGraceBlocks;
        billOut.vchDrawerPubKey = issue.vchDrawerPubKey;
        billOut.vchAcceptorPubKey = issue.vchAcceptorPubKey;
        billOut.vchHolderPubKey = issue.vchHolderPubKey;
        billOut.nRefHouseID = issue.nRefHouseID;
        billOut.status = BILL_STATUS_ACTIVE;
        billOut.txidIssue = tx.GetHash();
        billOut.outEscrow = COutPoint(tx.GetHash(), 1);
        billOut.outTitle = COutPoint(tx.GetHash(), 0);
        return true;
    }

    if (tx.nBillOp == BILL_OP_ENDORSE) {
        BillEndorse endorse;
        if (!DecodeBillPayload(tx.vchBillPayload, endorse))
            return state.DoS(100, false, REJECT_INVALID, "bad-bill-endorse-payload");

        // A NONE row: the endorser signs the link, not this tx. Nothing moves, and nothing past the bill is read.
        stages.Enter(OpStage::AUTH);
        CBill bill;
        if (!fnGetBill(endorse.nBillID, bill))
            return state.DoS(100, false, REJECT_INVALID, "bad-bill-unknown");
        if (bill.status != BILL_STATUS_ACTIVE)
            return state.DoS(100, false, REJECT_INVALID, "bad-bill-endorse-inactive");
        // UNCONDITIONAL: a bill inside a house's loan book leaves it only
        // through HRETIRE or HCLAIM. There is deliberately NO carve-out for an
        // insolvent owner house - one would open, at a publicly computable
        // height, a window in which a single custody key could endorse an entire
        // book to itself.
        if (bill.nOwnerHouseID != 0)
            return state.DoS(100, false, REJECT_INVALID, "bad-bill-endorse-house-held");
        if (endorse.endorsement.vchFrom != bill.vchHolderPubKey)
            return state.DoS(100, false, REJECT_INVALID, "bad-bill-endorse-not-holder");

        // The recorded height must be at or slightly below the connection
        // height (records stay accurate; txs survive small reorgs)
        const uint32_t nAtHeight = endorse.endorsement.nAtHeight;
        if (nAtHeight > (uint32_t)nHeight || (uint32_t)nHeight - nAtHeight > BILL_ENDORSE_HEIGHT_SLACK)
            return state.DoS(10, false, REJECT_INVALID, "bad-bill-endorse-height");

        const uint256 sighash = BillEndorseSigHash(bill.billID, endorse.endorsement.vchFrom, endorse.endorsement.vchTo,
                                                   nAtHeight, (uint32_t)bill.vEndorsement.size());   // the link's index
        if (!FbVerifyStrict(CPubKey(endorse.endorsement.vchFrom), sighash, endorse.endorsement.vchSig))
            return state.DoS(100, false, REJECT_INVALID, "bad-bill-endorse-sig");

        // From the family rules' switch, the chain's cap (before it, none); then the fee escalation past the soft cap
        if (FamilyRulesOn(nHeight) && bill.vEndorsement.size() + 1 > BILL_ENDORSE_MAX_LINKS)
            return state.DoS(100, false, REJECT_INVALID, "bad-bill-endorse-chain-full");
        if (nTxFee < BillEndorseFeeFloor(bill.vEndorsement.size() + 1))
            return state.DoS(10, false, REJECT_INVALID, "bad-bill-endorse-fee");

        billOut = bill;
        billOut.vEndorsement.push_back(endorse.endorsement);
        billOut.vchHolderPubKey = endorse.endorsement.vchTo;
        billOut.outTitle = COutPoint(tx.GetHash(), 0);
        return true;
    }

    if (tx.nBillOp == BILL_OP_RETIRE) {
        BillRetire retire;
        if (!DecodeBillPayload(tx.vchBillPayload, retire))
            return state.DoS(100, false, REJECT_INVALID, "bad-bill-retire-payload");

        stages.Enter(OpStage::AUTH);
        CBill bill;
        if (!fnGetBill(retire.nBillID, bill))
            return state.DoS(100, false, REJECT_INVALID, "bad-bill-unknown");
        if (bill.status != BILL_STATUS_ACTIVE)
            return state.DoS(100, false, REJECT_INVALID, "bad-bill-retire-inactive");
        // House-held paper retires through the house ops instead, which pay the
        // consensus-pinned custody key and take the bill out of the book: op 7
        // (or op 9 with notes) while the owner house is Open or Stressed, op 10
        // at Deferred or Insolvent - so the drawee is never blocked from
        // discharging, it simply uses the op that keeps the book honest.
        if (bill.nOwnerHouseID != 0)
            return state.DoS(100, false, REJECT_INVALID, "bad-bill-retire-house-held");

        const uint256 sighash = BillRetireSigHash(tx, bill.billID, false);   // the acceptor signs the whole tx
        if (!FbVerifyStrict(CPubKey(bill.vchAcceptorPubKey), sighash, retire.vchAcceptorSig))
            return state.DoS(100, false, REJECT_INVALID, "bad-bill-retire-sig");
        stages.Authorized();
        stages.Enter(OpStage::GUARD);

        // Retirement is the drawee paying face to the current holder. The face is mg, paid in sECX at the reference
        // house's highest ask of the last 30 days (GOLD_B.md §3).
        // At least the bond too (D-2026-11-11-2) - RECOURSE's floor. A reference house the drawee controls could drag
        // its ask to nothing and let the drawee discharge for nothing AND take its bond back, which beats defaulting;
        // with the floor a drag leaves the holder the bond, exactly what a default gives. The bond is the least repaid.
        // D-2026-11-20-1: the same price as ops 7, 9 and 10 (BillRepaymentOwed).
        CAmount amountRetireFloor = 0;
        if (!BillRepaymentOwed(bill, (uint64_t)bill.amount, retire.nRateNamed, nHeight, fnGetHouseHeader, state, "bad-bill-retire",
                               amountRetireFloor))
            return false;
        if (BillValuePaidTo(tx, bill.vchHolderPubKey) < amountRetireFloor)
            return state.DoS(100, false, REJECT_INVALID, "bad-bill-retire-payment");

        billOut = bill;
        billOut.status = BILL_STATUS_RETIRED;
        return true;
    }

    if (tx.nBillOp == BILL_OP_CLAIM) {
        BillClaim claim;
        if (!DecodeBillPayload(tx.vchBillPayload, claim))
            return state.DoS(100, false, REJECT_INVALID, "bad-bill-claim-payload");

        stages.Enter(OpStage::AUTH);
        CBill bill;
        if (!fnGetBill(claim.nBillID, bill))
            return state.DoS(100, false, REJECT_INVALID, "bad-bill-unknown");
        if (bill.status != BILL_STATUS_ACTIVE)
            return state.DoS(100, false, REJECT_INVALID, "bad-bill-claim-inactive");
        // The escrow on house-held paper is taken by HCLAIM (op 8),
        // where the house QUORUM replaces the single holder signature - the
        // custody key alone must never direct an escrow payout.
        if (bill.nOwnerHouseID != 0)
            return state.DoS(100, false, REJECT_INVALID, "bad-bill-claim-house-held");

        // The holder signs the exact output set - where the escrow goes is
        // the holder's choice, the signature is the authorization. It goes before the clock read.
        const uint256 sighash = BillClaimSigHash(tx, bill.billID, false);   // the holder signs the whole tx
        if (!FbVerifyStrict(CPubKey(bill.vchHolderPubKey), sighash, claim.vchHolderSig))
            return state.DoS(100, false, REJECT_INVALID, "bad-bill-claim-sig");
        stages.Authorized();
        stages.Enter(OpStage::GUARD);

        // Default: only past maturity + grace (uint64 sum - cannot wrap), in clock time (TermDeadlineHeight)
        if ((uint32_t)nHeight < TermDeadlineHeight(bill.nIssuedHeight, bill.nMaturityHeight, (uint64_t)bill.nGraceBlocks + 1, nHeight)
                .ValueOr(DEADLINE_IF_UNKNOWN))
            return state.DoS(10, false, REJECT_INVALID, "bad-bill-claim-early");

        billOut = bill;
        billOut.status = BILL_STATUS_DEFAULTED;
        return true;
    }

    //
    // Ops 5-12: the house loan book, recourse and the title release. Every
    // one of them is reached only after CheckTxInputs, so all ECDSA lives here.
    //

    if (tx.nBillOp == BILL_OP_DISCOUNT) {
        BillDiscount d;
        if (!DecodeBillPayload(tx.vchBillPayload, d))
            return state.DoS(100, false, REJECT_INVALID, "bad-bill-discount-payload");

        // -- 12: the bill ------------------------------------------------
        // AUTH: the bill and the house (the seller's and the approvers' keys), the compares against them and the tx's
        // bytes, and both authorizers (26). The clock, status, rate and member reads follow them (GUARD, WORK).
        stages.Enter(OpStage::AUTH);
        CBill bill;
        if (!fnGetBill(d.nBillID, bill))
            return state.DoS(100, false, REJECT_INVALID, "bad-bill-unknown");
        if (bill.status != BILL_STATUS_ACTIVE)
            return state.DoS(100, false, REJECT_INVALID, "bad-bill-discount-inactive");
        if (bill.nOwnerHouseID != 0)
            return state.DoS(100, false, REJECT_INVALID, "bad-bill-discount-already-held");
        // The two bill facts every house delta is computed from, pinned to
        // the bill's record, so the house's book moves by exactly this bill's
        // face and maturity. Both are also bound into the shared digest, so a
        // bill substitution fails on signature, not merely here.
        if (d.amountFace != bill.amount || d.nBillMaturityHeight != bill.nMaturityHeight)
            return state.DoS(100, false, REJECT_INVALID, "bad-bill-discount-bill-mismatch");

        // -- 13/14: the buying house --------------------------------------
        CHouse house;
        if (!fnGetHouse(d.nHouseID, house))
            return state.DoS(100, false, REJECT_INVALID, "bad-bill-discount-no-house");
        // (No attestation-cadence gate: the house's gold till is exact on-chain.)
        // The title must land on the house's consensus-known custody key, not on
        // any key the approvers feel like naming - that is what makes HRETIRE's
        // "pay the pinned custody key" a real constraint later.
        if (d.vchCustodyPubKey != house.vchRedemptionDestPK)
            return state.DoS(100, false, REJECT_INVALID, "bad-bill-discount-custody-key");
        // From the family rules' switch a house buys no bill it accepted itself, through its custody key or a partner's
        // key in its record: that would be the house lending to itself against its own promise to pay. (The rate key
        // lives in the units DB, which this check doesn't read.)
        if (FamilyRulesOn(nHeight)) {
            bool fOwn = bill.vchAcceptorPubKey == house.vchRedemptionDestPK;
            for (const HousePartner& p : house.vPartner)
                fOwn = fOwn || bill.vchAcceptorPubKey == p.vchPubKey;
            if (fOwn)
                return state.DoS(100, false, REJECT_INVALID, "bad-bill-discount-own-acceptance");
        }

        // -- 16: payment equality, and no side payment --------------------
        // The seller is paid EXACTLY the price, in the note leg, and is paid
        // nothing else anywhere in the transaction. Since shape pinned
        // sum(vUnits) == amountPrice, requiring the units reaching the seller to
        // equal the price forces EVERY note output to be the seller's.
        // vout[0] is exempt: the mandatory title output pays the custody key,
        // which shape check 4 already forced to differ from the seller.
        const CScript scriptSeller = BillScriptForPubKey(bill.vchHolderPubKey);
        const size_t nNoteEnd = (size_t)d.nNoteOutputs;   // notes at vout[1..nNoteEnd]
        uint64_t nUnitsToSeller = 0;
        // The j-1 index into vUnits is bounded here rather than resting on the
        // shape gate having equated nNoteOutputs with vUnits.size() first.
        for (size_t j = 1; j <= nNoteEnd && j < tx.vout.size() && j - 1 < d.vUnits.size(); j++) {
            if (tx.vout[j].scriptPubKey == scriptSeller)
                nUnitsToSeller += d.vUnits[j - 1];
        }
        if (nUnitsToSeller != (uint64_t)d.amountPrice)
            return state.DoS(100, false, REJECT_INVALID, "bad-bill-discount-payment");
        for (size_t j = nNoteEnd + 1; j < tx.vout.size(); j++) {
            if (tx.vout[j].scriptPubKey == scriptSeller)
                return state.DoS(100, false, REJECT_INVALID, "bad-bill-discount-seller-side-payment");
        }

        // The cheaper checks first: the link and the authorization (25/26) come before the capital read (tranches,
        // rate days) and the reserve proofs (17-19), out of number order.
        // -- 25: the link ----------------------------------------------------
        if (d.endorsement.vchFrom != bill.vchHolderPubKey)
            return state.DoS(100, false, REJECT_INVALID, "bad-bill-discount-not-holder");
        const uint32_t nAtHeight = d.endorsement.nAtHeight;
        if (nAtHeight > (uint32_t)nHeight || (uint32_t)nHeight - nAtHeight > BILL_ENDORSE_HEIGHT_SLACK)
            return state.DoS(10, false, REJECT_INVALID, "bad-bill-discount-height");
        // The stored link signature is the CLASSIC endorse digest, so the
        // endorsement chain stays verifiable from CBill alone by anyone who
        // never saw the discount payload. A standing signature (over the link, not this tx): it authorizes nothing.
        if (!BillVerifyStrict(d.endorsement.vchFrom,
                BillEndorseSigHash(bill.billID, d.endorsement.vchFrom, d.endorsement.vchTo, nAtHeight,
                                   (uint32_t)bill.vEndorsement.size()),   // the link's index
                d.endorsement.vchSig))
            return state.DoS(100, false, REJECT_INVALID, "bad-bill-discount-link-sig");

        // -- 26: authorization - two authorities over one shared digest -----
        // The house quorum signs the shared digest and the seller signs a digest
        // taken over it, so neither side can alter any term after the other has
        // signed. The seller's also covers the link's height and signature, which
        // the binding strips: a link pair published in one of the seller's
        // attempts can't be pasted into another.
        const uint256 sighashDiscount = BillDiscountSigHash(tx, bill.billID, house.houseID);   // the whole tx
        if (!BillVerifyStrict(bill.vchHolderPubKey, BillDiscountSellerSigHash(sighashDiscount, d.endorsement),
                              d.vchSellerSig))
            return state.DoS(100, false, REJECT_INVALID, "bad-bill-discount-seller-sig");
        stages.Authorized();
        if (!VerifyHouseApprovers(house, d.vApproverIndex, d.vApproverSig, sighashDiscount,
                house.nThresholdM, state, "bad-bill-discount-approvers"))
            return false;
        stages.Authorized();
        stages.Enter(OpStage::GUARD);

        // -- 12 (clock time): not matured, and the tenor --------------------
        if ((uint32_t)nHeight >= TermDeadlineHeight(bill.nIssuedHeight, bill.nMaturityHeight, 0, nHeight)
                .ValueOr(DEADLINE_IF_UNKNOWN))   // matured (clock time)
            return state.DoS(100, false, REJECT_INVALID, "bad-bill-discount-matured");
        // A house buys no bill whose maturity PLUS grace lies further ahead than the collection window
        // (FAILED_HOUSE_DESIGN.md B(i)), so a failed house's book always runs off - repaid, or defaulted and its bond
        // claimed - before its holders are paid.
        // In clock time: the term left from issue, plus grace, within the collection window.
        const uint32_t nIssueT = (bill.nIssuedHeight != 0 && bill.nIssuedHeight <= bill.nMaturityHeight) ? bill.nIssuedHeight
                                                                                                       : bill.nMaturityHeight;
        const int64_t nLeftT = (int64_t)(bill.nMaturityHeight - nIssueT) + (int64_t)bill.nGraceBlocks - ClockSince(nIssueT, nHeight)
                .ValueOr(CLOCK_IF_UNKNOWN);
        if (nLeftT > (int64_t)Params().GetConsensus().nCollectWindow)
            return state.DoS(100, false, REJECT_INVALID, "bad-bill-discount-tenor");
        // -- 13/14: the house's status --------------------------------------
        // Effective-Open only: a Stressed or Deferred house may not expand its
        // book or its issue while holders are queueing.
        if (HouseEffectiveStatus(house, nHeight) != HOUSE_STATUS_OPEN)
            return state.DoS(100, false, REJECT_INVALID, "bad-bill-discount-house-status");
        // Issuing needs a rate posted within GramParams::nRateRefreshSecs (GOLD_B.md §1).
        if (!HouseRateFreshForChecks(ReadView::SoFar, house.nHouseID, nHeight, (int64_t)Params().GetConsensus().GramAt(nHeight).nRateRefreshSecs))
            return state.DoS(0, false, REJECT_INVALID, "bad-bill-discount-rate-stale");

        stages.Enter(OpStage::WORK);
        // Members-only: the seller is paid in the house's new notes, so the seller must be a member
        if (!CheckMembersOnlyOutputs(tx, state, nHeight, house, MembersOnlyMove::ISSUE, nullptr))
            return false;

        // -- 17: capital cap - the NOTE_OP_MINT conjunct verbatim ----------
        const uint64_t nPrice = (uint64_t)d.amountPrice;
        if (house.nMintedUnits > (uint64_t)MAX_MONEY - nPrice ||
                house.nMintedUnits + nPrice > (uint64_t)MAX_MONEY - house.nDepositUnits ||
                !HouseIssueFitsMoneyRange(house, nPrice, nHeight) ||   // the whole book stays in money range
                house.nMintedUnits + nPrice + house.nDepositUnits > CapitalCapUnits(house, nHeight))
            return state.DoS(100, false, REJECT_INVALID, "bad-bill-discount-capital-cap");

        // -- 18/19: the till floor -----------------------------------------
        // A discount mints, so it needs the till floor too (GOLD_B.md §5) - read from the sECX this discount itself
        // proves unspent (its reserve proofs), as MINT's; no proofs, a till of 0. Discounting is the main way a house
        // issues, so attest-then-spend must not work here.
        // From the gold and USD switch the proofs may show gold and USD tokens too (D-2026-12-23-3, draft 4 F and I).
        CAmount amountTill = 0;
        HouseTillTokens vTillTokens;
        if (!d.vReserveProofs.empty() &&
                !VerifyReserveProofs(house.houseID, d.nAsOfHeight, d.vReserveProofs, tx.vin, nHeight, fnGetProofCoin,
                                     fnGetBlockHash, amountTill, state, "bad-bill-discount-reserve", path,
                                     NativeTokensOn(nHeight) ? &vTillTokens : nullptr, house.nHouseID))
            return false;
        if (house.nMintedUnits + nPrice > TillCapUnits(house, nHeight, amountTill, &vTillTokens))
            return state.DoS(100, false, REJECT_INVALID, "bad-bill-discount-reserve-cap");

        // -- 20: book envelope ---------------------------------------------
        if (house.nLoanBookFace > LOAN_BOOK_MAX_FACE - (uint64_t)d.amountFace)
            return state.DoS(100, false, REJECT_INVALID, "bad-bill-discount-book-overflow");

        // -- 21: priors (the ATTEST pattern) -------------------------------
        // One prior per mutated field, each equal to the house record, so a
        // replayed or displaced DISCOUNT fails.
        // Every prior-mismatch reject scores 0 in the mempool and 100 at connect. A relayed op can go stale on its
        // priors after a reorg; the honest relayer must not be banned (as with the timing rejects).
        if (d.nPrevMintedUnits != house.nMintedUnits ||
                d.nPrevLoanBookFace != house.nLoanBookFace ||
                d.nPrevLoanWtMatHi != house.nLoanWtMatHi ||
                d.nPrevLoanWtMatLo != house.nLoanWtMatLo)
            return state.DoS(fMempool ? 0 : 100, false, REJECT_INVALID, "bad-bill-discount-priors");

        // Effects on the house, computed before the post-state gate below.
        house.nMintedUnits += nPrice;
        house.nLoanBookFace += (uint64_t)d.amountFace;
        house.SetLoanWtMaturity(house.LoanWtMaturity() +
                (unsigned __int128)(uint64_t)d.amountFace *
                (unsigned __int128)TermClockMaturity(bill.nIssuedHeight, d.nBillMaturityHeight)
                        .ValueOr((uint64_t)(d.nBillMaturityHeight - bill.nIssuedHeight)));

        // -- 22: post-state match funding -----------------------------------
        // Derived, non-terminal, self-curing: the house must not END this op
        // funding a longer book with shorter money. Nothing is stored and no
        // clock starts - the cures (longer deposits, run-off, TOPUP, deposit
        // maturity) are all inside the house's or its savers' own control.
        if (!HouseMatchFundingOK(house, nHeight))
            return state.DoS(100, false, REJECT_INVALID, "bad-bill-discount-match-funding");

        // -- 23: expiry ------------------------------------------------------
        if ((uint32_t)nHeight > d.nExpiryHeight)
            return state.DoS(fMempool ? 0 : 100, false, REJECT_INVALID, "bad-bill-discount-expired");   // timing
        if ((uint64_t)d.nExpiryHeight > (uint64_t)nHeight + BILL_DISCOUNT_MAX_EXPIRY_AHEAD)
            return state.DoS(10, false, REJECT_INVALID, "bad-bill-discount-expiry-far");

        // -- 24: a discount IS an endorsement, so the chain's cap (from the family rules' switch) and the endorse
        //        fee floor apply
        if (FamilyRulesOn(nHeight) && bill.vEndorsement.size() + 1 > BILL_ENDORSE_MAX_LINKS)
            return state.DoS(100, false, REJECT_INVALID, "bad-bill-discount-chain-full");
        if (nTxFee < BillEndorseFeeFloor(bill.vEndorsement.size() + 1))
            return state.DoS(10, false, REJECT_INVALID, "bad-bill-discount-fee");

        billOut = bill;
        billOut.vEndorsement.push_back(d.endorsement);
        billOut.vchHolderPubKey = d.vchCustodyPubKey;
        billOut.outTitle = COutPoint(tx.GetHash(), 0);
        billOut.nOwnerHouseID = d.nHouseID;

        houseOut = house;
        fHouseChanged = true;
        return true;
    }

    if (tx.nBillOp == BILL_OP_HRETIRE_ESCROW || tx.nBillOp == BILL_OP_HCLAIM_ESCROW) {
        // At a Deferred or Insolvent house (gateway/docs/freebank/FAILED_HOUSE_DESIGN.md A) a house-held bill's money
        // goes into the house's ESCROW - joining the locked till in the reserve lock list,
        // so RELEASE frees it if the house recovers and the waterfall pot holds it if it fails. Op 10 is op 9 (notes
        // optional) paid into escrow; op 11 is op 8 without the quorum, the destination being fixed.
        const bool fRetire = (tx.nBillOp == BILL_OP_HRETIRE_ESCROW);
        BillHRetireNotes hr;
        BillHClaimEscrow hc;
        if (fRetire ? !DecodeBillPayload(tx.vchBillPayload, hr) : !DecodeBillPayload(tx.vchBillPayload, hc))
            return state.DoS(100, false, REJECT_INVALID,
                fRetire ? "bad-bill-hretireescrow-payload" : "bad-bill-hclaimescrow-payload");
        const uint32_t nBillID       = fRetire ? hr.nBillID : hc.nBillID;
        const uint32_t nOwnerHouseID = fRetire ? hr.nOwnerHouseID : hc.nOwnerHouseID;
        const CAmount  amountFace    = fRetire ? hr.amountFace : hc.amountFace;
        const uint32_t nMaturity     = fRetire ? hr.nBillMaturityHeight : hc.nBillMaturityHeight;
        const uint64_t nPrevFace     = fRetire ? hr.nPrevLoanBookFace : hc.nPrevLoanBookFace;
        const uint64_t nPrevWtHi     = fRetire ? hr.nPrevLoanWtMatHi : hc.nPrevLoanWtMatHi;
        const uint64_t nPrevWtLo     = fRetire ? hr.nPrevLoanWtMatLo : hc.nPrevLoanWtMatLo;
        const std::string strOp      = fRetire ? "hretireescrow" : "hclaimescrow";
        if (fRetire && hr.nUnitsBurned > (uint64_t)hr.amountFace)
            return state.DoS(100, false, REJECT_INVALID, "bad-bill-hretireescrow-units");

        stages.Enter(OpStage::AUTH);
        CBill bill;
        if (!fnGetBill(nBillID, bill))
            return state.DoS(100, false, REJECT_INVALID, "bad-bill-unknown");
        if (bill.status != BILL_STATUS_ACTIVE)
            return state.DoS(100, false, REJECT_INVALID, "bad-bill-" + strOp + "-inactive");
        if (nOwnerHouseID != bill.nOwnerHouseID || amountFace != bill.amount || nMaturity != bill.nMaturityHeight)
            return state.DoS(100, false, REJECT_INVALID, "bad-bill-" + strOp + "-bill-mismatch");

        CHouse house;
        if (!fnGetHouse(nOwnerHouseID, house))
            return state.DoS(100, false, REJECT_INVALID, "bad-bill-" + strOp + "-no-house");
        // A CLOSEd house has no escrow left to join: its book is settled for good. (A closed house is insolvent, so
        // it never fails the status check below as well.)
        if (HouseClosed(house))
            return state.DoS(100, false, REJECT_INVALID, "bad-bill-" + strOp + "-house-closed");
        // Op 10's authorizer, the acceptor, before the status read. Op 11 is a NONE row (anyone, once defaulted).
        if (fRetire) {
            if (!BillVerifyStrict(bill.vchAcceptorPubKey,
                    BillHRetireEscrowSigHash(tx, bill.billID),   // the acceptor signs the whole tx
                    hr.vchAcceptorSig))
                return state.DoS(100, false, REJECT_INVALID, "bad-bill-hretireescrow-sig");
            stages.Authorized();
        }
        stages.Enter(OpStage::GUARD);
        const char chEff = HouseEffectiveStatus(house, nHeight);
        if (chEff != HOUSE_STATUS_DEFERRED && chEff != HOUSE_STATUS_INSOLVENT)
            return state.DoS(10, false, REJECT_INVALID, "bad-bill-" + strOp + "-house-not-failed");   // flips with no tx

        // The money: vout[0] is the house's escrow, carrying at least what is owed in sECX.
        CAmount amountOwed = 0;
        if (fRetire) {
            // What's left after the notes burned at par is mg, paid in sECX at the bound price.
            // D-2026-11-20-1: at the reference house's 30-day highest ask with the bond's share as a floor, as ops 3,
            // 7 and 9. The owner's ask counts nowhere, so a failing owner dragging it down changes nothing, and a
            // failed reference house is anchored at its failure.
            // At an Insolvent house (D-2026-11-27-3) the house's notes are worth less than par, so burning them at par
            // would repay the bill at a discount out of the other holders' pot. There op 10 takes no notes, and pays
            // the whole face in sECX at the bound price, never less than the bond. A Deferred house keeps par reflux.
            const bool fInsolvent = chEff == HOUSE_STATUS_INSOLVENT;
            if (fInsolvent && hr.nUnitsBurned != 0)
                return state.DoS(10, false, REJECT_INVALID, "bad-bill-hretireescrow-notes-insolvent");   // flips with no tx
            const uint64_t nRestMg = (uint64_t)(hr.amountFace - (CAmount)hr.nUnitsBurned);
            if (!BillRepaymentOwed(bill, nRestMg, hr.nRateNamed, nHeight, fnGetHouseHeader, state, "bad-bill-hretireescrow",
                                   amountOwed))
                return false;
            if (fInsolvent)
                amountOwed = std::max(amountOwed, bill.amountEscrow);
        } else {
            // Anyone, but only once the drawee has defaulted (op 8's maturity gate); the whole bond goes in.
            if ((uint32_t)nHeight < TermDeadlineHeight(bill.nIssuedHeight, bill.nMaturityHeight, (uint64_t)bill.nGraceBlocks + 1, nHeight)
                    .ValueOr(DEADLINE_IF_UNKNOWN))
                return state.DoS(10, false, REJECT_INVALID, "bad-bill-hclaimescrow-early");
            amountOwed = bill.amountEscrow;
        }
        if (tx.vout.empty() || tx.vout[0].scriptPubKey != HouseEscrowScript(house.houseID) ||
                tx.vout[0].nValue < amountOwed)
            return state.DoS(100, false, REJECT_INVALID, "bad-bill-" + strOp + "-payment");
        // vout[0] is the only escrow-shaped output (any other would enter the UTXO set untagged).
        for (size_t o = 1; o < tx.vout.size(); o++) {
            if (IsHouseEscrowScript(tx.vout[o].scriptPubKey) || IsMutualFundScript(tx.vout[o].scriptPubKey))
                return state.DoS(100, false, REJECT_INVALID, "bad-bill-" + strOp + "-stray-escrow");
        }

        if (nPrevFace != house.nLoanBookFace || nPrevWtHi != house.nLoanWtMatHi || nPrevWtLo != house.nLoanWtMatLo ||
                (fRetire && hr.nPrevMintedUnits != house.nMintedUnits))
            return state.DoS(fMempool ? 0 : 100, false, REJECT_INVALID, "bad-bill-" + strOp + "-priors");
        if (fRetire && hr.nUnitsBurned > house.nMintedUnits)
            return state.DoS(100, false, REJECT_INVALID, "bad-bill-hretireescrow-units-exceed-minted");

        // The book exit, exactly ops 7/8's.
        const unsigned __int128 nWeight =
                (unsigned __int128)(uint64_t)amountFace * (unsigned __int128)TermClockMaturity(bill.nIssuedHeight, nMaturity)
                        .ValueOr((uint64_t)(nMaturity - bill.nIssuedHeight));
        if (house.nLoanBookFace < (uint64_t)amountFace || house.LoanWtMaturity() < nWeight)
            return state.DoS(100, false, REJECT_INVALID, "bad-bill-" + strOp + "-book-underflow");
        house.nLoanBookFace -= (uint64_t)amountFace;
        house.SetLoanWtMaturity(house.LoanWtMaturity() - nWeight);
        if (fRetire)
            house.nMintedUnits -= hr.nUnitsBurned;
        // The money joins the locked till: RELEASE frees it on recovery; the pot holds it at insolvency.
        if (!ApplyEscrowLists(house, tx, nHeight, state))
            return false;

        billOut = bill;
        billOut.status = fRetire ? BILL_STATUS_RETIRED : BILL_STATUS_DEFAULTED;
        billOut.nOwnerHouseID = 0;
        billOut.nEscrowHouseID = house.nHouseID;   // RECOURSE refuses it from here on
        houseOut = house;
        fHouseChanged = true;
        return true;
    }

    if (tx.nBillOp == BILL_OP_TITLE_RELEASE) {
        // The title of a bill that has ended. Not at a failed house's bill: after op 11 the title sits with the
        // house's custody key, and its 10,000 sats must not reach the operator either. No state changes; the stale
        // sweep re-runs this, so a reorg that makes the bill ACTIVE again evicts a pooled release, and a house whose
        // status flips (with no tx) has its pooled releases judged again.
        BillTitleRelease r;
        if (!DecodeBillPayload(tx.vchBillPayload, r))
            return state.DoS(100, false, REJECT_INVALID, "bad-bill-titlerelease-payload");
        stages.Enter(OpStage::AUTH);   // a NONE row: nothing moves
        CBill bill;
        if (!fnGetBill(r.nBillID, bill))
            return state.DoS(100, false, REJECT_INVALID, "bad-bill-unknown");
        if (bill.status == BILL_STATUS_ACTIVE)
            return state.DoS(fMempool ? 0 : 100, false, REJECT_INVALID, "bad-bill-titlerelease-active");
        // With the family rules on, one rule for every house-held title: the title house is the escrow house after ops
        // 10/11 (dense ids are never reused), else the house hclaimHouseID names (op 8; ops 7 and 9 from the switch).
        // The release waits while that house is failed and is valid once it recovers. Before the switch an escrowed
        // bill's title is never released.
        const bool fFamily = FamilyRulesOn(nHeight);
        const bool fEscrow = bill.nEscrowHouseID != 0;
        if (fEscrow && !fFamily)
            return state.DoS(100, false, REJECT_INVALID, "bad-bill-titlerelease-escrowed");
        // After op 8 the title sits with the op-8 house's custody key; while that house is Deferred, Insolvent or
        // closed its 10,000 sats must not reach the operator. A closed house is stored Insolvent (HouseClosed), so its
        // header's status says so. Its status as of the block's start, so the order of the block doesn't matter.
        if (fEscrow ? r.nHClaimHouseID != bill.nEscrowHouseID : bill.hclaimHouseID.IsNull() != (r.nHClaimHouseID == 0))
            return state.DoS(100, false, REJECT_INVALID, "bad-bill-titlerelease-house");
        stages.Enter(OpStage::GUARD);
        if (r.nHClaimHouseID != 0) {
            CHouseHeader houseHC;
            if (!ReadHouseHeader(ReadView::BlockStart, r.nHClaimHouseID, houseHC, fnGetHouseHeader) ||
                    (!fEscrow && houseHC.houseID != bill.hclaimHouseID))
                return state.DoS(100, false, REJECT_INVALID, "bad-bill-titlerelease-house");
            const char chHC = HouseEffectiveStatus(houseHC, nHeight);
            if (chHC == HOUSE_STATUS_DEFERRED || chHC == HOUSE_STATUS_INSOLVENT)
                return state.DoS(10, false, REJECT_INVALID, "bad-bill-titlerelease-house-failed");   // flips with no tx
        }
        billOut = bill;
        return true;
    }

    if (tx.nBillOp == BILL_OP_HRETIRE_NOTES) {
        // Repay in kind (gateway/docs/freebank/REPAY_IN_KIND_DESIGN.md s2):
        // op 7's checks, then the burn, kept apart from the shared op 7/8
        // block below. The input layer already pinned nUnitsBurned to the
        // unit sum of plain, undemanded notes of nOwnerHouseID spent by this
        // transaction.
        BillHRetireNotes hn;
        if (!DecodeBillPayload(tx.vchBillPayload, hn))
            return state.DoS(100, false, REJECT_INVALID, "bad-bill-hretirenotes-payload");
        // Shape caps this too; checked again because the subtraction below
        // must never wrap.
        if (hn.nUnitsBurned == 0 || hn.amountFace <= 0 || hn.nUnitsBurned > (uint64_t)hn.amountFace)
            return state.DoS(100, false, REJECT_INVALID, "bad-bill-hretirenotes-units");

        stages.Enter(OpStage::AUTH);
        CBill bill;
        if (!fnGetBill(hn.nBillID, bill))
            return state.DoS(100, false, REJECT_INVALID, "bad-bill-unknown");
        if (bill.status != BILL_STATUS_ACTIVE)
            return state.DoS(100, false, REJECT_INVALID, "bad-bill-hretirenotes-inactive");
        // The ownership pin, as op 7 (a reorg makes staleness a single-tx
        // contextual failure the mempool sweep evicts).
        if (hn.nOwnerHouseID != bill.nOwnerHouseID || hn.amountFace != bill.amount ||
                hn.nBillMaturityHeight != bill.nMaturityHeight)
            return state.DoS(100, false, REJECT_INVALID, "bad-bill-hretirenotes-bill-mismatch");

        CHouse house;
        if (!fnGetHouse(hn.nOwnerHouseID, house))
            return state.DoS(100, false, REJECT_INVALID, "bad-bill-hretirenotes-no-house");

        if (!BillVerifyStrict(bill.vchAcceptorPubKey,
                BillHRetireNotesSigHash(tx, bill.billID),   // the acceptor signs the whole tx
                hn.vchAcceptorSig))
            return state.DoS(100, false, REJECT_INVALID, "bad-bill-hretirenotes-sig");
        stages.Authorized();
        stages.Enter(OpStage::GUARD);
        // Once the house is Deferred or Insolvent the sECX part must go into its escrow - op 10, not this op
        // (FAILED_HOUSE_DESIGN.md A).
        {
            const char chEff = HouseEffectiveStatus(house, nHeight);
            if (chEff == HOUSE_STATUS_DEFERRED || chEff == HOUSE_STATUS_INSOLVENT)   // 10: status flips with no tx
                return state.DoS(10, false, REJECT_INVALID, "bad-bill-hretirenotes-house-failed");
        }
        // Notes burn at par (one unit for 1 mg of face); the rest of face is mg, owed to the current holder - the
        // custody key the discount pinned - in sECX at the bound price (no price needed when notes cover it all).
        const CAmount amountRestMg = hn.amountFace - (CAmount)hn.nUnitsBurned;
        CAmount amountRest = 0;
        // D-2026-11-20-1: the reference house's price with the bond's share as a floor (BillRepaymentOwed)
        if (amountRestMg > 0 &&
                !BillRepaymentOwed(bill, (uint64_t)amountRestMg, hn.nRateNamed, nHeight, fnGetHouseHeader, state,
                                   "bad-bill-hretirenotes", amountRest))
            return false;
        if (BillValuePaidTo(tx, bill.vchHolderPubKey) < amountRest)
            return state.DoS(100, false, REJECT_INVALID, "bad-bill-hretirenotes-payment");

        if (hn.nPrevLoanBookFace != house.nLoanBookFace || hn.nPrevLoanWtMatHi != house.nLoanWtMatHi ||
                hn.nPrevLoanWtMatLo != house.nLoanWtMatLo || hn.nPrevMintedUnits != house.nMintedUnits)
            return state.DoS(fMempool ? 0 : 100, false, REJECT_INVALID, "bad-bill-hretirenotes-priors");
        // Defensive: the coins-equal-counter invariant makes this unreachable
        // (the settle precedent); it keeps the counter from ever wrapping.
        if (hn.nUnitsBurned > house.nMintedUnits)
            return state.DoS(100, false, REJECT_INVALID, "bad-bill-hretirenotes-units-exceed-minted");

        // The book exit, exactly op 7's.
        const unsigned __int128 nWeight =
                (unsigned __int128)(uint64_t)hn.amountFace *
                (unsigned __int128)TermClockMaturity(bill.nIssuedHeight, hn.nBillMaturityHeight)
                        .ValueOr((uint64_t)(hn.nBillMaturityHeight - bill.nIssuedHeight));
        if (house.nLoanBookFace < (uint64_t)hn.amountFace || house.LoanWtMaturity() < nWeight)
            return state.DoS(100, false, REJECT_INVALID, "bad-bill-hretirenotes-book-underflow");
        house.nLoanBookFace -= (uint64_t)hn.amountFace;
        house.SetLoanWtMaturity(house.LoanWtMaturity() - nWeight);
        // The reflux: the notes came home and are gone (REDEEM semantics).
        house.nMintedUnits -= hn.nUnitsBurned;

        billOut = bill;
        billOut.status = BILL_STATUS_RETIRED;
        billOut.nOwnerHouseID = 0;
        // With the family rules on, the bill records whose custody key holds its title (as op 8 always has), so
        // TITLE_RELEASE holds the title while that house is failed.
        if (FamilyRulesOn(nHeight))
            billOut.hclaimHouseID = house.houseID;

        houseOut = house;
        fHouseChanged = true;
        return true;
    }

    if (tx.nBillOp == BILL_OP_HRETIRE || tx.nBillOp == BILL_OP_HCLAIM) {
        // The two house-held terminal events share every structural check; only
        // the maturity gate, the authority and the resulting status differ.
        const bool fRetire = (tx.nBillOp == BILL_OP_HRETIRE);

        BillHRetire hr;
        BillHClaim hc;
        if (fRetire) {
            if (!DecodeBillPayload(tx.vchBillPayload, hr))
                return state.DoS(100, false, REJECT_INVALID, "bad-bill-hretire-payload");
        } else {
            if (!DecodeBillPayload(tx.vchBillPayload, hc))
                return state.DoS(100, false, REJECT_INVALID, "bad-bill-hclaim-payload");
        }
        const uint32_t nBillID       = fRetire ? hr.nBillID : hc.nBillID;
        const uint32_t nOwnerHouseID = fRetire ? hr.nOwnerHouseID : hc.nOwnerHouseID;
        const CAmount  amountFace    = fRetire ? hr.amountFace : hc.amountFace;
        const uint32_t nMaturity     = fRetire ? hr.nBillMaturityHeight : hc.nBillMaturityHeight;
        const uint64_t nPrevFace     = fRetire ? hr.nPrevLoanBookFace : hc.nPrevLoanBookFace;
        const uint64_t nPrevWtHi     = fRetire ? hr.nPrevLoanWtMatHi : hc.nPrevLoanWtMatHi;
        const uint64_t nPrevWtLo     = fRetire ? hr.nPrevLoanWtMatLo : hc.nPrevLoanWtMatLo;

        stages.Enter(OpStage::AUTH);
        CBill bill;
        if (!fnGetBill(nBillID, bill))
            return state.DoS(100, false, REJECT_INVALID, "bad-bill-unknown");
        if (bill.status != BILL_STATUS_ACTIVE)
            return state.DoS(100, false, REJECT_INVALID,
                fRetire ? "bad-bill-hretire-inactive" : "bad-bill-hclaim-inactive");
        // The ownership pin. Payload shape already forced nOwnerHouseID != 0, so
        // this also rejects an op aimed at a bill no house holds. Pinning it
        // byte-exact is what makes ownership staleness after a reorg a
        // SINGLE-TRANSACTION contextual failure the mempool sweep evicts, rather
        // than a stale slot key that would brick a template.
        if (nOwnerHouseID != bill.nOwnerHouseID || amountFace != bill.amount ||
                nMaturity != bill.nMaturityHeight)
            return state.DoS(100, false, REJECT_INVALID,
                fRetire ? "bad-bill-hretire-bill-mismatch" : "bad-bill-hclaim-bill-mismatch");

        CHouse house;
        if (!fnGetHouse(nOwnerHouseID, house))
            return state.DoS(100, false, REJECT_INVALID,
                fRetire ? "bad-bill-hretire-no-house" : "bad-bill-hclaim-no-house");

        // The authorizer before the status and the clock: op 7's acceptor, op 8's quorum.
        if (fRetire) {
            if (!BillVerifyStrict(bill.vchAcceptorPubKey,
                    BillRetireSigHash(tx, bill.billID, true),   // the acceptor signs the whole tx
                    hr.vchAcceptorSig))
                return state.DoS(100, false, REJECT_INVALID, "bad-bill-hretire-sig");
            stages.Authorized();
        } else {
            // The QUORUM replaces the single holder signature of op 4: the
            // custody key alone must never direct the escrow payout.
            if (!VerifyHouseApprovers(house, hc.vApproverIndex, hc.vApproverSig,
                    BillClaimSigHash(tx, bill.billID, true, house.houseID),   // the whole tx and the house's id
                    house.nThresholdM, state, "bad-bill-hclaim-approvers"))
                return false;
            stages.Authorized();
        }
        stages.Enter(OpStage::GUARD);
        // Valid while the house is Open or Stressed only (FAILED_HOUSE_DESIGN.md A). Once it is Deferred or
        // Insolvent its bills' money goes into its escrow, where the holders it stopped paying can reach it: op 10
        // (the drawee retires) and op 11 (anyone claims the bond) take over. The drawee can still always discharge.
        {
            const char chEff = HouseEffectiveStatus(house, nHeight);
            if (chEff == HOUSE_STATUS_DEFERRED || chEff == HOUSE_STATUS_INSOLVENT)
                return state.DoS(10, false, REJECT_INVALID,   // 10: the status can flip with no transaction
                    fRetire ? "bad-bill-hretire-house-failed" : "bad-bill-hclaim-house-failed");
        }

        if (fRetire) {
            // Face paid to the current holder - which check 12 pinned to the
            // house's custody key when the discount happened. D-2026-11-20-1: at the bill's REFERENCE house's
            // 30-day highest ask and never less than the bond, as op 3 - not the owner house's, which the holder may run.
            CAmount amountOwed = 0;
            if (!BillRepaymentOwed(bill, (uint64_t)amountFace, hr.nRateNamed, nHeight, fnGetHouseHeader, state, "bad-bill-hretire",
                                   amountOwed))
                return false;
            if (BillValuePaidTo(tx, bill.vchHolderPubKey) < amountOwed)
                return state.DoS(100, false, REJECT_INVALID, "bad-bill-hretire-payment");
        } else if ((uint32_t)nHeight < TermDeadlineHeight(bill.nIssuedHeight, bill.nMaturityHeight,
                                                          (uint64_t)bill.nGraceBlocks + 1, nHeight)
                                               .ValueOr(DEADLINE_IF_UNKNOWN)) {
            return state.DoS(10, false, REJECT_INVALID, "bad-bill-hclaim-early");
        }

        if (nPrevFace != house.nLoanBookFace || nPrevWtHi != house.nLoanWtMatHi ||
                nPrevWtLo != house.nLoanWtMatLo)
            return state.DoS(100, false, REJECT_INVALID,
                fRetire ? "bad-bill-hretire-priors" : "bad-bill-hclaim-priors");

        // The book exit. The state invariant (sum of face over house-held bills
        // == nLoanBookFace, and likewise for the weight) makes both subtractions
        // safe, but a wrap here would be a silent supply-shaped corruption, so
        // the invariant is ENFORCED rather than assumed.
        const unsigned __int128 nWeight =
                (unsigned __int128)(uint64_t)amountFace * (unsigned __int128)TermClockMaturity(bill.nIssuedHeight, nMaturity)
                        .ValueOr((uint64_t)(nMaturity - bill.nIssuedHeight));
        if (house.nLoanBookFace < (uint64_t)amountFace || house.LoanWtMaturity() < nWeight)
            return state.DoS(100, false, REJECT_INVALID,
                fRetire ? "bad-bill-hretire-book-underflow" : "bad-bill-hclaim-book-underflow");
        house.nLoanBookFace -= (uint64_t)amountFace;
        house.SetLoanWtMaturity(house.LoanWtMaturity() - nWeight);

        billOut = bill;
        billOut.status = fRetire ? BILL_STATUS_RETIRED : BILL_STATUS_DEFAULTED;
        billOut.nOwnerHouseID = 0;
        // Whose custody key now holds the title: op 8 always records it; op 7 too with the family rules on, so
        // TITLE_RELEASE holds the title while that house is failed.
        if (!fRetire || FamilyRulesOn(nHeight))
            billOut.hclaimHouseID = house.houseID;

        houseOut = house;
        fHouseChanged = true;
        return true;
    }

    if (tx.nBillOp == BILL_OP_RECOURSE) {
        BillRecourse r;
        if (!DecodeBillPayload(tx.vchBillPayload, r))
            return state.DoS(100, false, REJECT_INVALID, "bad-bill-recourse-payload");

        stages.Enter(OpStage::AUTH);
        CBill bill;
        if (!fnGetBill(r.nBillID, bill))
            return state.DoS(100, false, REJECT_INVALID, "bad-bill-unknown");
        // -- 30: NEVER on house-held paper ---------------------------------
        // A bill in a book leaves it only through HRETIRE or HCLAIM, so one
        // custody key can never pay itself and walk an asset out of the loan
        // book, bypassing HCLAIM's quorum. It also puts the cure in the
        // historical cascade order: drawee, then escrow, then the endorsers.
        if (bill.nOwnerHouseID != 0)
            return state.DoS(100, false, REJECT_INVALID, "bad-bill-recourse-house-held");
        // Nor on a bill a failed house's escrow took (ops 10/11). Op 11 leaves the holder as the house's custody key,
        // so the payment would reach the operator's key; the money the bill owed is already in the pot. Endorsers'
        // liability on it can then be settled only off chain.
        if (bill.nEscrowHouseID != 0)
            return state.DoS(100, false, REJECT_INVALID, "bad-bill-recourse-escrowed");
        if (bill.status != BILL_STATUS_ACTIVE && bill.status != BILL_STATUS_DEFAULTED)
            return state.DoS(100, false, REJECT_INVALID, "bad-bill-recourse-status");

        // -- 31: the priors ------------------------------------------------
        // The holder, and what the floor below reads: the status and the bond. A RECOURSE paid for an ACTIVE bill
        // (max(face, bond)) must not connect once the holder's CLAIM has defaulted it and taken the bond (the floor
        // then is face - bond): the holder would keep both and the payer hold a bill with no bond. The per-bill slot
        // keeps the two out of one block; these priors keep a pooled RECOURSE from meeting the changed bill at a
        // later tip (the stale sweep re-runs this check there).
        if (r.vchPrevHolderPubKey != bill.vchHolderPubKey || r.nPrevStatus != (uint8_t)bill.status ||
                r.amountPrevEscrow != bill.amountEscrow)
            return state.DoS(fMempool ? 0 : 100, false, REJECT_INVALID, "bad-bill-recourse-priors");
        // Independent of the shape gate (the VerifyHouseApprovers precedent):
        // one key paying itself must never be a way to take the position.
        if (r.vchPayerPubKey == bill.vchHolderPubKey)
            return state.DoS(100, false, REJECT_INVALID, "bad-bill-recourse-self");

        // -- 32: the liable set --------------------------------------------
        // k is the INCLUSIVE index of the link that delivered the bill to the
        // current holder, so the immediate endorser - the discount seller, the
        // moment a house takes their paper - is liable. A holder who arrived by
        // an earlier RECOURSE has no delivering link (recourse appends none), in
        // which case the whole chain answers. The ACCEPTOR is deliberately NOT
        // in the set: its escrow bond already answers, and including it would
        // enable a default-then-self-recourse expropriation. Joint and
        // several, as protest made it; the scan is bounded by the fee-priced
        // chain length.
        size_t nLiableEnd = bill.vEndorsement.size();       // one PAST the last liable link
        for (size_t j = bill.vEndorsement.size(); j-- > 0; ) {
            if (bill.vEndorsement[j].vchTo == bill.vchHolderPubKey) {
                nLiableEnd = j + 1;
                break;
            }
        }
        bool fLiable = (r.vchPayerPubKey == bill.vchDrawerPubKey);
        for (size_t j = 0; !fLiable && j < nLiableEnd; j++) {
            if (bill.vEndorsement[j].vchFrom == r.vchPayerPubKey)
                fLiable = true;
        }
        if (!fLiable)
            return state.DoS(100, false, REJECT_INVALID, "bad-bill-recourse-not-liable");

        // -- 34: authorization ----------------------------------------------
        // The payer alone, a key the bill's record names (drawer or a liable endorser, 32), so it goes before the
        // clock, the rate and the op-8 house. Holder consent is structurally unnecessary: they are
        // being paid at their own key, at or above their best alternative.
        if (!BillVerifyStrict(r.vchPayerPubKey,
                BillRecourseSigHash(tx, bill.billID),   // the payer signs the whole tx
                r.vchPayerSig))
            return state.DoS(100, false, REJECT_INVALID, "bad-bill-recourse-payer-sig");
        stages.Authorized();
        stages.Enter(OpStage::GUARD);

        if (bill.status == BILL_STATUS_ACTIVE &&
                (uint32_t)nHeight < TermDeadlineHeight(bill.nIssuedHeight, bill.nMaturityHeight, (uint64_t)bill.nGraceBlocks + 1, nHeight)
                        .ValueOr(DEADLINE_IF_UNKNOWN))
            return state.DoS(10, false, REJECT_INVALID, "bad-bill-recourse-early");

        // -- 33: the floor --------------------------------------------------
        // The floor must cover the holder's best alternative under the ENTIRE
        // op set - a standing invariant that any future op touching bill value
        // flows has to re-prove.
        // The face is mg (valued at the bound payout price); the escrow bond is sats.
        uint64_t nRecoursePrice = 0;
        if (!BoundHouseRate(bill.nRefHouseID, r.nRateNamed, nHeight, HouseRateKind::ASK30, state, "bad-bill-recourse",
                            nRecoursePrice, RefHouseAnchor(bill.nRefHouseID, nHeight, fnGetHouseHeader)))
            return false;
        const CAmount amountFaceSats = MgToSats((uint64_t)bill.amount, nRecoursePrice);
        CAmount amountFloor = 0;
        if (bill.status == BILL_STATUS_ACTIVE) {
            // The holder still owns the escrow claim, so recourse must beat
            // simply claiming it.
            amountFloor = std::max(amountFaceSats, bill.amountEscrow);
        } else {
            // 'd': the escrow is already taken. Recourse buys the shortfall, and
            // if there is none it buys nothing - refuse rather than let a payer
            // take the position for free.
            if (amountFaceSats <= bill.amountEscrow)
                return state.DoS(100, false, REJECT_INVALID, "bad-bill-recourse-no-deficiency");
            amountFloor = amountFaceSats - bill.amountEscrow;
        }
        // On a bill op 8 defaulted (D-2026-11-27-3), the op-8 house's custody key is the holder. The payload names that
        // house (nEscrowHouseID, its dense id, checked against the bill's permanent id); its status decides the form.
        // Deferred or Insolvent: the escrow form is forced - vout[0] is the house's escrow, at least the floor, and the
        // coin joins the reserve lock list (the op takes the house's slot), so the money reaches its holders. Paid
        // after the insolvency snapshot, the coin is outside the frozen pot: no claim reaches it, and it goes to the
        // mutual fund at CLOSE (D-2026-11-27-3). Closed: refused. Otherwise the plain form, paying the holder. A bill op
        // 8 didn't default names 0.
        CHouse houseHC;
        bool fEscrowForm = false;
        // Only the first recourse after op 8 (the custody key still holds the bill) names the house:
        // after it the payer is the holder, and later recourses pay them.
        const bool fNamesHouse = !bill.hclaimHouseID.IsNull() && bill.nHClaimRecourses == 0;
        if (fNamesHouse != (r.nEscrowHouseID != 0))
            return state.DoS(100, false, REJECT_INVALID, "bad-bill-recourse-escrow-house");
        if (r.nEscrowHouseID != 0) {
            // The checks read the house as of the block's start (its status decides the form). The escrow form's coin
            // is added to the record as the block has staged it so far (below), which only slot-free writers
            // (ESCROW_MERGE's list edit) can have changed: the escrow form takes the slot (HR1-1).
            if (!ReadHouse(ReadView::BlockStart, r.nEscrowHouseID, houseHC, fnGetHouse) ||
                    houseHC.houseID != bill.hclaimHouseID)
                return state.DoS(100, false, REJECT_INVALID, "bad-bill-recourse-escrow-house");
            if (HouseClosed(houseHC))
                return state.DoS(10, false, REJECT_INVALID, "bad-bill-recourse-house-closed");
            const char chHC = HouseEffectiveStatus(houseHC, nHeight);
            fEscrowForm = chHC == HOUSE_STATUS_DEFERRED || chHC == HOUSE_STATUS_INSOLVENT;
        }
        if (fEscrowForm) {
            if (tx.vout.empty() || tx.vout[0].scriptPubKey != HouseEscrowScript(houseHC.houseID) ||
                    tx.vout[0].nValue < amountFloor)
                return state.DoS(10, false, REJECT_INVALID, "bad-bill-recourse-escrow-payment");   // flips with no tx
        } else {
            // The escrow form's vout[0] at a named op-8 house that has recovered (no longer Deferred or Insolvent) is a
            // stray escrow coin, refused as one before the holder-payment test (which it would fail too, paying the
            // house): the status flips with no tx.
            if (r.nEscrowHouseID != 0 && !tx.vout.empty() && IsHouseEscrowScript(tx.vout[0].scriptPubKey))
                return state.DoS(10, false, REJECT_INVALID, "bad-bill-recourse-stray-escrow");
            if (BillValuePaidTo(tx, bill.vchHolderPubKey) < amountFloor)
                return state.DoS(100, false, REJECT_INVALID, "bad-bill-recourse-payment");
        }
        for (size_t o = fEscrowForm ? 1 : 0; o < tx.vout.size(); o++) {   // only the escrow form's vout[0] is escrow-shaped
            if (IsHouseEscrowScript(tx.vout[o].scriptPubKey))
                return state.DoS(100, false, REJECT_INVALID, "bad-bill-recourse-stray-escrow");
        }

        // Effects: subrogation. No status change, no owner change (it is already 0). The plain form touches no house
        // record and takes no house slot; the escrow form adds its coin to the op-8 house's locked till, where
        // the pot reaches it, as ops 10/11 do.
        billOut = bill;
        billOut.vchHolderPubKey = r.vchPayerPubKey;
        if (!bill.hclaimHouseID.IsNull())
            billOut.nHClaimRecourses++;   // only the first recourse after op 8 names the house
        if (fEscrowForm) {
            // HR1-1: on the staged record, so a same-block ESCROW_MERGE's list edit stays (HouseBlockStage refuses a
            // record built on the block-start copy after it).
            CHouse houseNow;
            if (!fnGetHouse(r.nEscrowHouseID, houseNow) || houseNow.houseID != houseHC.houseID)
                return state.DoS(100, false, REJECT_INVALID, "bad-bill-recourse-escrow-house");
            if (!ApplyEscrowLists(houseNow, tx, nHeight, state))
                return false;
            houseOut = houseNow;
            fHouseChanged = true;
        }
        return true;
    }

    return state.DoS(100, false, REJECT_INVALID, "bad-bill-op");
}
