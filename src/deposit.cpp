// Copyright (c) 2016 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <deposit.h>

#include <house.h>   // BLOCKS_PER_YEAR (accrued interest denominator)
#include <issued.h>  // CreditTxSigHash
#include <note.h>    // the demand custody script and demand tag bits, shared with deposits
#include <token.h>   // FailedClaimRegister, the registration payload shared with notes

#include <coins.h>
#include <consensus/arith.h>   // DivUp (a receipt's interest rounded up)
#include <consensus/validation.h>
#include <consensus_ops.h>
#include <hash.h>
#include <pubkey.h>
#include <script/standard.h>
#include <streams.h>
#include <version.h>

#include <algorithm>

CScript DepositScriptForPubKey(const std::vector<unsigned char>& vchPubKey)
{
    CPubKey pubkey(vchPubKey);
    return GetScriptForDestination(pubkey.GetID());
}

static bool IsDepositP2PKH(const CScript& script)
{
    // OP_DUP OP_HASH160 <20-byte push> OP_EQUALVERIFY OP_CHECKSIG
    return script.size() == 25 && script[0] == OP_DUP && script[1] == OP_HASH160 &&
           script[2] == 0x14 && script[23] == OP_EQUALVERIFY && script[24] == OP_CHECKSIG;
}

uint256 DepositHashPrevouts(const CTransaction& tx)
{
    CHashWriter ss(SER_GETHASH, 0);
    for (const CTxIn& in : tx.vin)
        ss << in.prevout;
    return ss.GetHash();
}

uint256 DepositOriginateSigHash(const CTransaction& tx, const uint256& houseID)
{
    // The whole transaction except the signatures (issued.h CreditTxSigHash), and the house's permanent id.
    return CreditTxSigHash(tx, "FreeBankDeposit/originate", houseID);
}

uint256 DepositTransferSigHash(const CTransaction& tx)
{
    // The whole transaction except the signatures (issued.h CreditTxSigHash).
    return CreditTxSigHash(tx, "FreeBankDeposit/transfer");
}

uint256 DepositWithdrawSigHash(const CTransaction& tx)
{
    // The whole transaction except the signatures (issued.h CreditTxSigHash).
    return CreditTxSigHash(tx, "FreeBankDeposit/withdraw");
}

uint256 DepositDischargeHouseSigHash(const CTransaction& tx, const uint256& houseID)
{
    // The whole transaction except the signatures (issued.h CreditTxSigHash), for this house.
    return CreditTxSigHash(tx, "FreeBankDeposit/discharge-house", houseID);
}

uint256 DepositClaimSigHash(const CTransaction& tx)
{
    // The whole transaction except the signatures (issued.h CreditTxSigHash).
    return CreditTxSigHash(tx, "FreeBankDeposit/claim");
}

uint256 DepositClaimRegisterSigHash(const CTransaction& tx)
{
    // The whole transaction except the signatures (issued.h CreditTxSigHash): the burned receipt, the payout script,
    // the fee terms and every output.
    return CreditTxSigHash(tx, "FreeBankDeposit/claim-register");
}

uint256 DepositPreAuthSigHash(uint32_t nHouseID, uint64_t nPrincipal, uint32_t nRateBps, uint32_t nMaturityHeight,
                              uint32_t nOriginationHeight, const std::vector<unsigned char>& vchPayoutScript,
                              const uint256& demandId, const DemandTokenChoice& choice)
{
    CHashWriter ss(SER_GETHASH, 0);
    ss << std::string("FreeBankDeposit/preauth");
    HashNetworkTag(ss);   // the network: a pre-auth signed on one chain never verifies on another
    ss << nHouseID << nPrincipal << nRateBps << nMaturityHeight << nOriginationHeight;
    ss << vchPayoutScript;
    ss << demandId;   // this one demand, never another receipt's or a replaced DEMAND's
    if (choice.IsSet())   // draft 4 A: the holder's token choice, signed; absent, the old digest
        ss << choice;
    return ss.GetHash();
}

uint256 DepositDemandId(const COutPoint& receipt, const DepositDemand& d)
{
    CHashWriter ss(SER_GETHASH, 0);
    ss << std::string("FreeBankDeposit/demandid");
    ss << receipt;   // the receipt this DEMAND spends: another receipt with the same terms is another id
    ss << d.nHouseID << d.nPrincipal << d.nRateBps << d.nMaturityHeight << d.nOriginationHeight;
    ss << d.vchPayoutScript;
    if (d.choice.IsSet())   // draft 4 A: a choice demand's id commits to its kind and set; one without keeps its old id
        ss << d.choice;
    if (d.nBidHeight != 0)   // D-2026-12-23-9: S, so a relayer can't re-date it (the pre-auth signs the id)
        ss << d.nBidHeight;
    return ss.GetHash();
}

uint256 DepositProtestDemandId(const uint256& priorId, const std::vector<unsigned char>& vchPayoutScript,
                               const DemandTokenChoice& choice)
{
    CHashWriter ss(SER_GETHASH, 0);
    ss << std::string("FreeBankDeposit/protestid");
    ss << priorId;
    ss << vchPayoutScript;
    if (choice.IsSet())
        ss << choice;
    return ss.GetHash();
}

uint256 DepositProtestSigHash(const CTransaction& tx)
{
    // The whole transaction except the signatures (issued.h CreditTxSigHash).
    return CreditTxSigHash(tx, "FreeBankDeposit/protest");
}

CAmount DepositMaturityInterest(uint64_t nPrincipal, uint32_t nBlocks, uint32_t nRateBps, bool fUp)
{
    if (nPrincipal == 0 || nBlocks == 0 || nRateBps == 0)
        return 0;
    // principal * rate_bps * blocks / (10000 * blocks_per_year); 128-bit
    // intermediate (principal <= MAX_MONEY times an unbounded block count wraps
    // u64). Simple, not compounding - the receipt's OWN rate, not a fixed one.
    const unsigned __int128 num = (unsigned __int128)nPrincipal
                                * (unsigned __int128)nRateBps
                                * (unsigned __int128)nBlocks;
    const unsigned __int128 den = (unsigned __int128)10000 * (unsigned __int128)BLOCKS_PER_YEAR;
    unsigned __int128 interest = fUp ? DivUp(num, den) : num / den;
    if (interest > (unsigned __int128)MAX_MONEY)
        interest = (unsigned __int128)MAX_MONEY;
    return (CAmount)interest;
}


bool SumDepositPrincipal(const std::vector<uint64_t>& vPrincipal, uint64_t& total)
{
    total = 0;
    if (vPrincipal.empty())
        return false;
    for (const uint64_t p : vPrincipal) {
        if (p == 0)
            return false;
        if (p > (uint64_t)MAX_MONEY || total > (uint64_t)MAX_MONEY - p)
            return false;
        total += p;
    }
    return true;
}

template <typename T>
bool DecodeDepositPayload(const std::vector<unsigned char>& vch, T& payload)
{
    try {
        CDataStream ss(vch, SER_NETWORK, PROTOCOL_VERSION);
        ss >> payload;
        if (!ss.empty())
            return false;
    } catch (const std::exception&) {
        return false;
    }
    return true;
}

template bool DecodeDepositPayload<DepositOriginate>(const std::vector<unsigned char>&, DepositOriginate&);
template bool DecodeDepositPayload<DepositTransfer>(const std::vector<unsigned char>&, DepositTransfer&);
template bool DecodeDepositPayload<DepositWithdraw>(const std::vector<unsigned char>&, DepositWithdraw&);
template bool DecodeDepositPayload<DepositClaim>(const std::vector<unsigned char>&, DepositClaim&);
template bool DecodeDepositPayload<DepositDemand>(const std::vector<unsigned char>&, DepositDemand&);
template bool DecodeDepositPayload<DepositProtest>(const std::vector<unsigned char>&, DepositProtest&);
template bool DecodeDepositPayload<DepositDischarge>(const std::vector<unsigned char>&, DepositDischarge&);
template bool DecodeDepositPayload<FailedClaimRegister>(const std::vector<unsigned char>&, FailedClaimRegister&);

namespace {

/** The receipt terms ApplyDepositCoinTags stamps, decoded from tx's payload by its op (false if it doesn't decode). */
bool DecodeDepositTagTerms(const CTransaction& tx, bool fConnected, uint32_t nHeight, DepositTagCache& c)
{
    switch (tx.nDepositOp) {
    case DEPOSIT_OP_ORIGINATE: {
        DepositOriginate o;
        if (!DecodeDepositPayload(tx.vchDepositPayload, o))
            return false;
        c.nHouseID = o.nHouseID;
        c.vPrincipal = o.vPrincipal;
        c.vRateBps = o.vRateBps;
        c.vMaturityHeight = o.vMaturityHeight;
        c.nOriginationHeight = fConnected ? nHeight : 0;   // born at the connect height, unknown in the mempool
        return true;
    }
    case DEPOSIT_OP_TRANSFER: {
        DepositTransfer x;
        if (!DecodeDepositPayload(tx.vchDepositPayload, x))
            return false;
        c.nHouseID = x.nHouseID;
        c.vPrincipal = {x.nPrincipal};
        c.vRateBps = {x.nRateBps};
        c.vMaturityHeight = {x.nMaturityHeight};
        c.nOriginationHeight = x.nOriginationHeight;   // the spent receipt's (tx_verify), so it keeps its birth height
        return true;
    }
    case DEPOSIT_OP_DEMAND: {
        // vout[0] is the receipt, now in custody, with the pre-auth bit; connected, also the demand height.
        DepositDemand d;
        if (!DecodeDepositPayload(tx.vchDepositPayload, d))
            return false;
        c.nHouseID = d.nHouseID;
        c.vPrincipal = {d.nPrincipal};
        c.vRateBps = {d.nRateBps};
        c.vMaturityHeight = {d.nMaturityHeight};
        c.nOriginationHeight = d.nOriginationHeight;
        c.fDemandTag = true;
        c.nDemandTag = fConnected ? NoteDemandTag(nHeight, NOTE_DEMAND_MODE_PREAUTH) : NOTE_DEMAND_PREAUTH_BIT;
        return true;
    }
    case DEPOSIT_OP_PROTEST: {
        // The same receipt re-issued with the protested bit on its (payload-pinned) demand tag.
        DepositProtest pr;
        if (!DecodeDepositPayload(tx.vchDepositPayload, pr))
            return false;
        c.nHouseID = pr.nHouseID;
        c.vPrincipal = {pr.nPrincipal};
        c.vRateBps = {pr.nRateBps};
        c.vMaturityHeight = {pr.nMaturityHeight};
        c.nOriginationHeight = pr.nOriginationHeight;
        c.fDemandTag = true;
        c.nDemandTag = pr.nDemandTag | NOTE_DEMAND_PROTESTED_BIT;
        return true;
    }
    case DEPOSIT_OP_CLAIM: {
        DepositClaim cl;
        if (!DecodeDepositPayload(tx.vchDepositPayload, cl))
            return false;
        c.nHouseID = cl.nHouseID;
        c.fEscrowChange = cl.fEscrowChange;
        return true;
    }
    case DEPOSIT_OP_DISCHARGE: {
        // The spread, when owed, is an escrow output at vout[1] (the contextual check pinned its script and value).
        DepositDischarge dc;
        if (!DecodeDepositPayload(tx.vchDepositPayload, dc))
            return false;
        c.nHouseID = dc.nHouseID;
        c.fEscrowChange = dc.fBrassage != 0;
        return true;
    }
    default:
        return false;
    }
}

} // namespace

void ApplyDepositCoinTags(const CTransaction& tx, uint32_t n, Coin& coin, bool fConnected, uint32_t nHeight,
                          DepositTagCache* pCache)
{
    if (tx.nVersion != TRANSACTION_DEPOSIT_VERSION)
        return;
    const OpCoinTag coinTag = GetOpRule(tx).coinTag;
    if (coinTag != OpCoinTag::DEPOSIT_RECEIPTS && coinTag != OpCoinTag::DEPOSIT_VOUT0 &&
            coinTag != OpCoinTag::DEPOSIT_ESCROW_VOUT1)
        return;
    // Only vout[0] can carry a VOUT0 tag and only vout[1] the escrow change: no decode for the other outputs.
    if ((coinTag == OpCoinTag::DEPOSIT_VOUT0 && n != 0) || (coinTag == OpCoinTag::DEPOSIT_ESCROW_VOUT1 && n != 1))
        return;
    DepositTagCache local;
    DepositTagCache& c = pCache ? *pCache : local;
    if (!c.fTried) {
        c.fOk = DecodeDepositTagTerms(tx, fConnected, nHeight, c);
        c.fTried = true;
    }
    if (!c.fOk)
        return;
    if (coinTag == OpCoinTag::DEPOSIT_ESCROW_VOUT1) {
        if (n == 1 && c.fEscrowChange)
            coin.SetHouseEscrow(fConnected ? c.nHouseID : 0);
        return;
    }
    // DEPOSIT_RECEIPTS: a receipt per originated principal; DEPOSIT_VOUT0: the one receipt at vout[0]. The shape check
    // has made the three term vectors one length.
    const size_t nReceipts = coinTag == OpCoinTag::DEPOSIT_RECEIPTS ? c.vPrincipal.size() : std::min<size_t>(1, c.vPrincipal.size());
    if (n < nReceipts && (!fConnected || c.nHouseID != 0)) {
        coin.SetDeposit(c.nHouseID, c.vPrincipal[n], c.vRateBps[n], c.vMaturityHeight[n], c.nOriginationHeight);
        if (fConnected || c.fDemandTag)
            coin.nDemandHeight = c.nDemandTag;   // connected, 0 except a DEMAND / PROTEST re-issue
    }
}

static bool IsValidDepositPubKey(const std::vector<unsigned char>& vch)
{
    if (vch.size() != CPubKey::COMPRESSED_PUBLIC_KEY_SIZE)
        return false;
    CPubKey pubkey(vch);
    return pubkey.IsFullyValid();
}

/** A compressed key's bytes only (33 bytes, 0x02/0x03) - no curve work. For lists a peer can fill for free inside
 *  CheckTransaction (a DISCHARGE's up to 400 entries); the point is parsed by each entry's signature check at connect. */
static bool IsDepositPubKeyShape(const std::vector<unsigned char>& vch)
{
    return vch.size() == CPubKey::COMPRESSED_PUBLIC_KEY_SIZE && (vch[0] == 0x02 || vch[0] == 0x03);
}

/** vout[0..nReceipts-1] must each be a dust-valued P2PKH receipt output. */
static bool CheckDepositReceiptOutputs(const CTransaction& tx, size_t nReceipts, CValidationState& state)
{
    if (nReceipts == 0 || nReceipts > MAX_DEPOSIT_OUTPUTS)
        return state.DoS(100, false, REJECT_INVALID, "bad-deposit-receipt-count");
    if (tx.vout.size() < nReceipts)
        return state.DoS(100, false, REJECT_INVALID, "bad-deposit-vout-size");
    for (size_t i = 0; i < nReceipts; i++) {
        if (tx.vout[i].nValue != DEPOSIT_DUST_VALUE)
            return state.DoS(100, false, REJECT_INVALID, "bad-deposit-output-value");
        if (!IsDepositP2PKH(tx.vout[i].scriptPubKey))
            return state.DoS(100, false, REJECT_INVALID, "bad-deposit-output-script");
    }
    return true;
}

bool CheckDepositTransactionShape(const CTransaction& tx, CValidationState& state)
{
    if (tx.IsCoinBase())
        return state.DoS(100, false, REJECT_INVALID, "bad-deposit-coinbase");
    if (tx.nDepositOp < DEPOSIT_OP_ORIGINATE || tx.nDepositOp > DEPOSIT_OP_CLAIM_REGISTER)
        return state.DoS(100, false, REJECT_INVALID, "bad-deposit-op");

    // Up to 100 receipts x (u64 + 2x u32) + M approver sigs; bounded above worst. A DISCHARGE pays up to
    // MAX_DEPOSIT_DISCHARGE_ENTRIES receipts (~135 bytes each with a P2PKH payout).
    if (tx.vchDepositPayload.size() > (tx.nDepositOp == DEPOSIT_OP_DISCHARGE ? 100000u : 32768u))
        return state.DoS(100, false, REJECT_INVALID, "bad-deposit-payload-oversize");

    if (tx.nDepositOp == DEPOSIT_OP_ORIGINATE) {
        DepositOriginate org;
        if (!DecodeDepositPayload(tx.vchDepositPayload, org))
            return state.DoS(100, false, REJECT_INVALID, "bad-deposit-originate-payload");

        // Parallel arrays: one (principal, rate, maturity) per receipt output.
        const size_t n = org.vPrincipal.size();
        if (n == 0 || n > MAX_DEPOSIT_OUTPUTS ||
                org.vRateBps.size() != n || org.vMaturityHeight.size() != n)
            return state.DoS(100, false, REJECT_INVALID, "bad-deposit-originate-arrays");
        uint64_t total = 0;
        if (!SumDepositPrincipal(org.vPrincipal, total))
            return state.DoS(100, false, REJECT_INVALID, "bad-deposit-originate-principal");
        // D-2026-11-20-1 (switch-on): no receipt above MAX_DEPOSIT_RATE_BPS (100% a year)
        for (const uint32_t nRateBps : org.vRateBps)
            if (nRateBps > MAX_DEPOSIT_RATE_BPS)
                return state.DoS(100, false, REJECT_INVALID, "bad-deposit-originate-rate");
        // maturity > origination (term > 0) and the term bound are CONTEXTUAL
        // (they need this block's height) - checked in CheckDepositOperation.
        if (!CheckDepositReceiptOutputs(tx, n, state))
            return false;

        // Approver arrays: non-empty, ascending, sized. Ranges vs the partner set
        // + the ECDSA are contextual.
        if (org.vApproverIndex.empty() || org.vApproverIndex.size() != org.vApproverSig.size())
            return state.DoS(100, false, REJECT_INVALID, "bad-deposit-originate-approvers");
        for (size_t i = 0; i < org.vApproverIndex.size(); i++) {
            if (i > 0 && org.vApproverIndex[i] <= org.vApproverIndex[i - 1])
                return state.DoS(100, false, REJECT_INVALID, "bad-deposit-originate-approvers");
            if (org.vApproverSig[i].empty() || org.vApproverSig[i].size() > 80)
                return state.DoS(100, false, REJECT_INVALID, "bad-deposit-originate-approvers");
        }
    }
    else if (tx.nDepositOp == DEPOSIT_OP_TRANSFER) {
        DepositTransfer xfer;
        if (!DecodeDepositPayload(tx.vchDepositPayload, xfer))
            return state.DoS(100, false, REJECT_INVALID, "bad-deposit-transfer-payload");
        if (xfer.nPrincipal == 0 || xfer.nPrincipal > (uint64_t)MAX_MONEY)
            return state.DoS(100, false, REJECT_INVALID, "bad-deposit-transfer-principal");
        // Exactly one receipt output to the new holder (dust P2PKH).
        if (!CheckDepositReceiptOutputs(tx, 1, state))
            return false;
        if (!IsValidDepositPubKey(xfer.vchSenderPubKey) ||
                xfer.vchSenderSig.empty() || xfer.vchSenderSig.size() > 80)
            return state.DoS(100, false, REJECT_INVALID, "bad-deposit-transfer-sig-shape");
    }
    else if (tx.nDepositOp == DEPOSIT_OP_WITHDRAW) {
        DepositWithdraw wd;
        if (!DecodeDepositPayload(tx.vchDepositPayload, wd))
            return state.DoS(100, false, REJECT_INVALID, "bad-deposit-withdraw-payload");
        if (tx.vout.empty())
            return state.DoS(100, false, REJECT_INVALID, "bad-deposit-withdraw-vout");
        if (!IsValidDepositPubKey(wd.vchHolderPubKey) ||
                wd.vchHolderSig.empty() || wd.vchHolderSig.size() > 80)
            return state.DoS(100, false, REJECT_INVALID, "bad-deposit-withdraw-sig-shape");
    }
    else if (tx.nDepositOp == DEPOSIT_OP_DEMAND || tx.nDepositOp == DEPOSIT_OP_PROTEST) {
        // One receipt re-issued at vout[0], dust-valued and custody-SHAPED (the exact keyid is contextual).
        std::vector<unsigned char> vchKey;
        bool fSigOK = false;
        if (tx.nDepositOp == DEPOSIT_OP_DEMAND) {
            DepositDemand d;
            if (!DecodeDepositPayload(tx.vchDepositPayload, d))
                return state.DoS(100, false, REJECT_INVALID, "bad-deposit-demand-payload");
            if (d.nPrincipal == 0 || d.nPrincipal > (uint64_t)MAX_MONEY || d.vchPayoutScript.empty() ||
                    d.vchPayoutScript.size() > 128)
                return state.DoS(100, false, REJECT_INVALID, "bad-deposit-demand-fields");
            // Draft 4 A: a token choice is well formed, and on a receipt of at least the swap's 10 g of principal
            // (design, minimum size; note.h NOTE_SWAP_MIN_MG).
            if (d.choice.IsSet()) {
                if (!DemandTokenChoiceShapeOK(d.choice))
                    return state.DoS(100, false, REJECT_INVALID, "bad-deposit-demand-choice");
                if (d.nPrincipal < NOTE_SWAP_MIN_MG)
                    return state.DoS(100, false, REJECT_INVALID, "bad-deposit-demand-choice-small");
            }
            vchKey = d.vchHolderPubKey;
            fSigOK = !d.vchPreAuthSig.empty() && d.vchPreAuthSig.size() <= 80;
        } else {
            DepositProtest pr;
            if (!DecodeDepositPayload(tx.vchDepositPayload, pr))
                return state.DoS(100, false, REJECT_INVALID, "bad-deposit-protest-payload");
            // The payout script and pre-auth signature it restates take DEMAND's bounds here: past them no protest
            // could pass its contextual checks (a payable script, a strict-DER signature), so they are refused before
            // anything is read.
            if (pr.nPrincipal == 0 || pr.nPrincipal > (uint64_t)MAX_MONEY || !NoteDemandIsPreAuth(pr.nDemandTag) ||
                    NoteDemandIsProtested(pr.nDemandTag) || pr.vchPayoutScript.empty() || pr.vchPayoutScript.size() > 128)
                return state.DoS(100, false, REJECT_INVALID, "bad-deposit-protest-fields");
            if (pr.choice.IsSet() && !DemandTokenChoiceShapeOK(pr.choice))
                return state.DoS(100, false, REJECT_INVALID, "bad-deposit-protest-choice");
            vchKey = pr.vchHolderPubKey;
            fSigOK = !pr.vchHolderSig.empty() && pr.vchHolderSig.size() <= 80 && !pr.vchPreAuthSig.empty() &&
                     pr.vchPreAuthSig.size() <= 80;
        }
        if (!IsValidDepositPubKey(vchKey) || !fSigOK)
            return state.DoS(100, false, REJECT_INVALID, "bad-deposit-demand-sig-shape");
        // The custody output carries the demand id (the 57-byte form, NoteDemandCustodyScript): the contextual check
        // pins the exact script, and the 23-byte form without an id never passes it.
        if (tx.vout.empty() || tx.vout[0].nValue != DEPOSIT_DUST_VALUE || !IsNoteDemandCustodyScript(tx.vout[0].scriptPubKey))
            return state.DoS(100, false, REJECT_INVALID, "bad-deposit-demand-vout");
    }
    else if (tx.nDepositOp == DEPOSIT_OP_DISCHARGE) {
        DepositDischarge dc;
        if (!DecodeDepositPayload(tx.vchDepositPayload, dc))
            return state.DoS(100, false, REJECT_INVALID, "bad-deposit-discharge-payload");
        // The count first, then each entry's fields, before anything is read. Entry i is the i-th receipt input and
        // is paid at DepositDischargePayoutVout(i) (tx_verify, contextual), so each entry's signature check comes with
        // an input and an output of its own.
        if (dc.vEntries.empty() || dc.vEntries.size() > MAX_DEPOSIT_DISCHARGE_ENTRIES)
            return state.DoS(100, false, REJECT_INVALID, "bad-deposit-discharge-count");
        for (const DepositDischargeEntry& e : dc.vEntries) {
            if (!IsDepositPubKeyShape(e.vchHolderPubKey) || e.vchPayoutScript.empty() || e.vchPayoutScript.size() > 128 ||
                    e.vchPreAuthSig.empty() || e.vchPreAuthSig.size() > 80)
                return state.DoS(100, false, REJECT_INVALID, "bad-deposit-discharge-fields");
        }
        // The house's authorisation: both or neither (its key and signature are checked at connect).
        if (dc.vchHousePubKey.empty() != dc.vchHouseSig.empty() ||
                (!dc.vchHousePubKey.empty() && (!IsDepositPubKeyShape(dc.vchHousePubKey) || dc.vchHouseSig.size() > 80)))
            return state.DoS(100, false, REJECT_INVALID, "bad-deposit-discharge-house-auth");
        // The spread's flag is a byte (one encoding), and with it vout[1] is the escrow output besides the payouts.
        if (dc.fBrassage > 1)
            return state.DoS(100, false, REJECT_INVALID, "bad-deposit-discharge-brassage-flag");
        if (tx.vout.size() < dc.vEntries.size() + dc.fBrassage)
            return state.DoS(100, false, REJECT_INVALID, "bad-deposit-discharge-vout");
        // Draft 4 A: the choices re-stated, when present, are one per entry, each none (kind 0, no ids) or well formed,
        // and at least one set: without one the trailer would be the plain discharge's other encoding.
        if (!dc.vChoice.empty()) {
            if (dc.vChoice.size() != dc.vEntries.size())
                return state.DoS(100, false, REJECT_INVALID, "bad-deposit-discharge-choice");
            bool fAnySet = false;
            for (const DemandTokenChoice& c : dc.vChoice) {
                if (c.IsSet() ? !DemandTokenChoiceShapeOK(c) : !c.vTokenID.empty())
                    return state.DoS(100, false, REJECT_INVALID, "bad-deposit-discharge-choice");
                fAnySet |= c.IsSet();
            }
            if (!fAnySet)
                return state.DoS(100, false, REJECT_INVALID, "bad-deposit-discharge-choice");
        }
    }
    else if (tx.nDepositOp == DEPOSIT_OP_CLAIM_REGISTER) {
        // D-2026-12-24-4: no receipt output (it burns its receipt; the op tags none of its outputs).
        FailedClaimRegister reg;
        if (!DecodeDepositPayload(tx.vchDepositPayload, reg))
            return state.DoS(100, false, REJECT_INVALID, "bad-deposit-claim-register-payload");
        if (!CheckFailedClaimRegisterShape(tx, reg, /*fNote=*/false, state))
            return false;
    }
    else { // DEPOSIT_OP_CLAIM
        DepositClaim clm;
        if (!DecodeDepositPayload(tx.vchDepositPayload, clm))
            return state.DoS(100, false, REJECT_INVALID, "bad-deposit-claim-payload");
        if (tx.vout.empty())
            return state.DoS(100, false, REJECT_INVALID, "bad-deposit-claim-vout");
        if (!IsValidDepositPubKey(clm.vchHolderPubKey) ||
                clm.vchHolderSig.empty() || clm.vchHolderSig.size() > 80)
            return state.DoS(100, false, REJECT_INVALID, "bad-deposit-claim-sig-shape");
    }

    return true;
}
