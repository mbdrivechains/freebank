// Copyright (c) 2016 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <crypto/common.h>   // ReadLE32
#include <bill.h>
#include <issued.h>   // CreditTxSigHash
#include <house.h>   // HashNetworkTag

#include <coins.h>            // Coin, for the shared payload-pure output tagger
#include <consensus/validation.h>
#include <crypto/sha256.h>
#include <hash.h>
#include <note.h>             // NOTE_DUST_VALUE / MAX_NOTE_OUTPUTS / SumNoteUnits
#include <pool.h>             // IsPoolEscrowScript (TITLE_RELEASE's stray-escrow rule)
#include <pubkey.h>
#include <script/standard.h>
#include <streams.h>
#include <version.h>

#include <atomic>
#include <set>

void BlockNewBills::Add(const CBill& bill)
{
    m_mapID.emplace(bill.nBillID, m_v.size());   // the first bill with the id stays
    m_setHash.insert(bill.billID);
    m_v.push_back(bill);
}

const CBill* BlockNewBills::Find(uint32_t nID) const
{
    const std::map<uint32_t, size_t>::const_iterator it = m_mapID.find(nID);
    return it == m_mapID.end() ? nullptr : &m_v[it->second];
}

bool BlockNewBills::Replace(const CBill& bill)
{
    const std::map<uint32_t, size_t>::const_iterator it = m_mapID.find(bill.nBillID);
    if (it == m_mapID.end())
        return false;
    CBill& b = m_v[it->second];
    if (b.billID != bill.billID) {   // the new bills' hashes are distinct: the old one leaves with its bill
        m_setHash.erase(b.billID);
        m_setHash.insert(bill.billID);
    }
    b = bill;
    return true;
}

uint256 BillIDFromBody(const std::vector<unsigned char>& vchBody)
{
    uint256 hash;
    CSHA256().Write(vchBody.data(), vchBody.size()).Finalize(hash.begin());
    return hash;
}

uint256 BillIssueSigHash(const uint256& billID, const CAmount& amount, const CAmount& amountEscrow, uint32_t nMaturityHeight, uint32_t nGraceBlocks, const std::vector<unsigned char>& vchDrawerPubKey, const std::vector<unsigned char>& vchAcceptorPubKey, const std::vector<unsigned char>& vchHolderPubKey, uint32_t nRefHouseID, const uint256& refHouseCanonical)
{
    CHashWriter ss(SER_GETHASH, 0);
    ss << std::string("FreeBankBill/issue");
    HashNetworkTag(ss);   // the network: signed on one chain, never valid on another
    ss << billID;
    ss << amount;
    ss << amountEscrow;   // binds the posted bond -> no token-escrow replay
    ss << nMaturityHeight;
    ss << nGraceBlocks;
    ss << vchDrawerPubKey;
    ss << vchAcceptorPubKey;
    ss << vchHolderPubKey;
    ss << nRefHouseID;   // the reference house is part of the acceptance
    // D-2026-11-27-2 (1): and its permanent id, so a reorg that renumbers houses can't repoint the bill's price.
    ss << refHouseCanonical;
    return ss.GetHash();
}

uint256 BillIssueSigHashV2(const uint256& billID, const CAmount& amount, const CAmount& amountEscrow,
                           uint32_t nMaturityHeight, uint32_t nGraceBlocks,
                           const std::vector<unsigned char>& vchDrawerPubKey,
                           const std::vector<unsigned char>& vchAcceptorPubKey,
                           const std::vector<unsigned char>& vchHolderPubKey, uint32_t nRefHouseID,
                           const uint256& refHouseCanonical, uint32_t nExpiryHeight)
{
    CHashWriter ss(SER_GETHASH, 0);
    ss << std::string("FreeBankBill/issue/v2");
    HashNetworkTag(ss);
    ss << billID << amount << amountEscrow << nMaturityHeight << nGraceBlocks;
    ss << vchDrawerPubKey << vchAcceptorPubKey << vchHolderPubKey;
    ss << nRefHouseID << refHouseCanonical;
    ss << nExpiryHeight;   // the acceptance's last valid height
    return ss.GetHash();
}

uint256 BillIssueDigest(const BillIssue& issue, const uint256& billID, const CAmount& amountEscrow,
                        const uint256& refHouseCanonical)
{
    if (issue.nExpiryHeight != 0)
        return BillIssueSigHashV2(billID, issue.amount, amountEscrow, issue.nMaturityHeight, issue.nGraceBlocks,
                                  issue.vchDrawerPubKey, issue.vchAcceptorPubKey, issue.vchHolderPubKey,
                                  issue.nRefHouseID, refHouseCanonical, issue.nExpiryHeight);
    return BillIssueSigHash(billID, issue.amount, amountEscrow, issue.nMaturityHeight, issue.nGraceBlocks,
                            issue.vchDrawerPubKey, issue.vchAcceptorPubKey, issue.vchHolderPubKey, issue.nRefHouseID,
                            refHouseCanonical);
}

uint256 BillEndorseSigHash(const uint256& billID, const std::vector<unsigned char>& vchFrom,
                           const std::vector<unsigned char>& vchTo, uint32_t nAtHeight, uint32_t nLinkIndex)
{
    CHashWriter ss(SER_GETHASH, 0);
    ss << std::string("FreeBankBill/endorse");
    HashNetworkTag(ss);   // the network: signed on one chain, never valid on another
    ss << billID;
    ss << vchFrom;      // the endorser
    ss << vchTo;
    ss << nAtHeight;
    ss << nLinkIndex;   // this link's place in the chain; recourse appends none, so a replay lands elsewhere
    return ss.GetHash();
}

uint256 BillHashOutputs(const CTransaction& tx)
{
    CHashWriter ss(SER_GETHASH, 0);
    for (const CTxOut& out : tx.vout)
        ss << out;
    return ss.GetHash();
}

uint256 BillTxBindingHash(const CTransaction& tx)
{
    // Every input (prevout and nSequence) and nLockTime. An escrow-only bill op has no input signature (the escrow
    // is OP_TRUE), so with outputs alone signed a relayer could change nLockTime or add an input and relay a new txid
    // with the same effects, orphaning any child of the original.
    CHashWriter ss(SER_GETHASH, 0);
    ss << std::string("FreeBankBill/txbind");
    for (const CTxIn& in : tx.vin) {
        ss << in.prevout;
        ss << in.nSequence;
    }
    ss << tx.nLockTime;
    return ss.GetHash();
}

uint256 BillRetireSigHash(const CTransaction& tx, const uint256& billID, bool fHouseHeld)
{
    // The whole transaction except the signatures (CreditTxSigHash), and the bill's canonical id. Op 7 (house-held)
    // keeps its own domain, so an op 3 signature never verifies as op 7's or back.
    return CreditTxSigHash(tx, fHouseHeld ? "FreeBankBill/hretire" : "FreeBankBill/retire", billID);
}

/** D-2026-11-27-2 (1): one id binding a bill and the house acting on it by their permanent ids. */
static uint256 BillHouseBindID(const uint256& billID, const uint256& houseID)
{
    CHashWriter ss(SER_GETHASH, 0);
    ss << std::string("FreeBankBill/house") << billID << houseID;
    return ss.GetHash();
}

uint256 BillClaimSigHash(const CTransaction& tx, const uint256& billID, bool fHouseHeld, const uint256& houseID)
{
    // Op 8 vs op 4 by domain. Op 8's approvers also bind the holding house's permanent id.
    return CreditTxSigHash(tx, fHouseHeld ? "FreeBankBill/hclaim" : "FreeBankBill/claim",
                           fHouseHeld ? BillHouseBindID(billID, houseID) : billID);
}

uint256 BillHashPrevouts(const CTransaction& tx)
{
    CHashWriter ss(SER_GETHASH, 0);
    for (const CTxIn& in : tx.vin)
        ss << in.prevout;
    return ss.GetHash();
}

uint256 BillDiscountSigHash(const CTransaction& tx, const uint256& billID, const uint256& houseID)
{
    // The seller and the house's approvers sign the whole transaction (CreditTxSigHash). The reserve proofs carry their
    // own per-coin challenge signatures, and the endorsement link carries its standing BillEndorseSigHash; the binding
    // form strips their signature fields and the link's height (bound by the link's own signature), nothing else. The
    // seller signs this extended by the link (BillDiscountSellerSigHash).
    return CreditTxSigHash(tx, "FreeBankBill/discount", BillHouseBindID(billID, houseID));   // the house too
}

uint256 BillDiscountSellerSigHash(const uint256& sighashDiscount, const BillEndorsement& link)
{
    // The seller signs after setting the link, so its signature covers the link's height and signature too. The
    // quorum signs the shared digest alone: it signs in round 2, before the link exists. From and to are in the
    // binding already.
    CHashWriter ss(SER_GETHASH, 0);
    ss << std::string("FreeBankBill/discount-seller") << sighashDiscount << link.nAtHeight << link.vchSig;
    return ss.GetHash();
}

uint256 BillRecourseSigHash(const CTransaction& tx, const uint256& billID)
{
    return CreditTxSigHash(tx, "FreeBankBill/recourse", billID);
}

uint256 BillHRetireNotesSigHash(const CTransaction& tx, const uint256& billID)
{
    return CreditTxSigHash(tx, "FreeBankBill/hretire-notes", billID);
}

uint256 BillHRetireEscrowSigHash(const CTransaction& tx, const uint256& billID)
{
    return CreditTxSigHash(tx, "FreeBankBill/hretire-escrow", billID);   // op 10's own domain
}

CScript BillEscrowScript(const uint256& billID)
{
    return CScript() << std::vector<unsigned char>(billID.begin(), billID.end()) << OP_DROP << OP_TRUE;
}

bool IsBillEscrowScript(const CScript& script)
{
    // <32-byte push> OP_DROP OP_TRUE
    return script.size() == 35 && script[0] == 0x20 &&
           script[33] == OP_DROP && script[34] == OP_TRUE;
}

CScript BillScriptForPubKey(const std::vector<unsigned char>& vchPubKey)
{
    CPubKey pubkey(vchPubKey);
    return GetScriptForDestination(pubkey.GetID());
}

template <typename T>
bool DecodeBillPayload(const std::vector<unsigned char>& vch, T& payload)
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

template bool DecodeBillPayload<BillIssue>(const std::vector<unsigned char>&, BillIssue&);
template bool DecodeBillPayload<BillEndorse>(const std::vector<unsigned char>&, BillEndorse&);
template bool DecodeBillPayload<BillRetire>(const std::vector<unsigned char>&, BillRetire&);
template bool DecodeBillPayload<BillClaim>(const std::vector<unsigned char>&, BillClaim&);
template bool DecodeBillPayload<BillDiscount>(const std::vector<unsigned char>&, BillDiscount&);
template bool DecodeBillPayload<BillRecourse>(const std::vector<unsigned char>&, BillRecourse&);
template bool DecodeBillPayload<BillHRetire>(const std::vector<unsigned char>&, BillHRetire&);
template bool DecodeBillPayload<BillHRetireNotes>(const std::vector<unsigned char>&, BillHRetireNotes&);
template bool DecodeBillPayload<BillHClaimEscrow>(const std::vector<unsigned char>&, BillHClaimEscrow&);
template bool DecodeBillPayload<BillHClaim>(const std::vector<unsigned char>&, BillHClaim&);
template bool DecodeBillPayload<BillTitleRelease>(const std::vector<unsigned char>&, BillTitleRelease&);

static std::atomic<uint64_t> g_nBillTagDecodes{0};

uint64_t BillTagDecodesForTest() { return g_nBillTagDecodes; }

void ApplyBillCoinTags(const CTransaction& tx, uint32_t n, Coin& coin, BillTagCache* pCache)
{
    if (tx.nVersion != TRANSACTION_BILL_VERSION)
        return;

    if (tx.nBillOp == BILL_OP_ISSUE) {
        // vout[0] = title, vout[1] = the escrow bond.
        if (n < 2)
            coin.SetBill(n == 1 /* fEscrow */, 0);
        return;
    }
    if (tx.nBillOp == BILL_OP_ENDORSE) {
        if (n == 0)
            coin.SetBill(false, 0);
        return;
    }
    if (tx.nBillOp == BILL_OP_TITLE_RELEASE)
        return;   // the released value is plain
    if (tx.nBillOp == BILL_OP_DISCOUNT) {
        // vout[0] = the title moving into house custody; vout[1..nNoteOutputs]
        // = the house's OWN notes, minted in this transaction as the
        // consideration. Both are consensus-locked, and the note leg is what the
        // seller is actually paid - it must reach the wallet's note machinery,
        // not its fee-coin pool.
        if (n == 0) {
            coin.SetBill(false, 0);
            return;
        }
        // Decoded once per transaction when the caller passes a cache (AddCoins tags every output).
        BillDiscount dLocal;
        const BillDiscount* d = &dLocal;
        if (pCache) {
            if (!pCache->fTried) {
                g_nBillTagDecodes++;
                pCache->fOk = DecodeBillPayload(tx.vchBillPayload, pCache->d);
                pCache->fTried = true;
            }
            if (!pCache->fOk)
                return;
            d = &pCache->d;
        } else {
            g_nBillTagDecodes++;
            if (!DecodeBillPayload(tx.vchBillPayload, dLocal))
                return;
        }
        if (n >= 1 && (size_t)(n - 1) < d->vUnits.size() && n <= (uint32_t)d->nNoteOutputs)
            coin.SetNote(d->nHouseID, d->vUnits[n - 1], 0);
        return;
    }
    // Ops 10/11 put the money into the owning HOUSE's escrow at vout[0] (consensus pins the exact script and
    // value) - tagged here from the payload alone (bytes 4..8 = the house id), like every other tagger.
    if (tx.nBillOp == BILL_OP_HRETIRE_ESCROW || tx.nBillOp == BILL_OP_HCLAIM_ESCROW) {
        if (n == 0 && tx.vchBillPayload.size() >= 8) {
            uint32_t nHouseID = 0;
            nHouseID = ReadLE32(tx.vchBillPayload.data() + 4);
            if (nHouseID != 0)
                coin.SetHouseEscrow(nHouseID);
        }
        return;
    }
    // A RECOURSE's escrow form pays the op-8 house's escrow at vout[0] (consensus pins script and value; the plain
    // form may hold no escrow-shaped output at all), tagged from the payload alone like ops 10/11: bytes 4..8 = the
    // house id, and the script is the house-escrow shape.
    if (tx.nBillOp == BILL_OP_RECOURSE) {
        if (n == 0 && tx.vchBillPayload.size() >= 8 && !tx.vout.empty() && IsHouseEscrowScript(tx.vout[0].scriptPubKey)) {
            const uint32_t nHouseID = ReadLE32(tx.vchBillPayload.data() + 4);
            if (nHouseID != 0)
                coin.SetHouseEscrow(nHouseID);
        }
        return;
    }
    // HRETIRE / HCLAIM create no tagged output: the two terminal events pay out of the escrow.
}

static bool IsValidBillPubKey(const std::vector<unsigned char>& vch)
{
    if (vch.size() != CPubKey::COMPRESSED_PUBLIC_KEY_SIZE)
        return false;

    CPubKey pubkey(vch);
    return pubkey.IsFullyValid();
}

/** vout[1..n] of a DISCOUNT are note coins; same dust P2PKH shape a MINT pins
 * (note.cpp:23). Duplicated rather than exported, as IsValidBillPubKey /
 * IsValidNotePubKey already are - each family owns its own shape predicates. */
static bool IsBillNoteP2PKH(const CScript& script)
{
    // OP_DUP OP_HASH160 <20-byte push> OP_EQUALVERIFY OP_CHECKSIG
    return script.size() == 25 && script[0] == OP_DUP && script[1] == OP_HASH160 &&
           script[2] == 0x14 && script[23] == OP_EQUALVERIFY && script[24] == OP_CHECKSIG;
}

/** Every payload signature of ops 5-10 is born canonical: strict minimal DER
 * (raw, no sighash byte) AND low-S, checked here before any verify, so a relayed
 * discount can never be re-encoded into a different txid and orphan a child
 * transaction built on it. Ops 1-4 get the same encoding checks at their verify
 * (FbVerifyStrict, contextual).
 *
 * This runs in the context-free path, which the ISSUE branch below deliberately
 * keeps ECDSA-free - so it is worth being explicit about why it is not the same
 * kind of cost. Neither predicate VERIFIES anything: CheckStrictDER is byte
 * inspection, and CheckLowS is a DER parse plus a scalar compare - no field or
 * group arithmetic, ~1000x cheaper than the verify that lives contextually.
 * The work is bounded by, and proportional to, bytes already received: at most
 * 2 + MAX_HOUSE_PARTNERS + MAX_ATTEST_PROOFS = 130 sigs of <= 72 bytes on the
 * largest op, under a payload cap that is itself the binding constraint. An
 * attacker gets no leverage he did not already have from making us deserialize
 * the payload at all. */
static bool IsCanonicalBillSig(const std::vector<unsigned char>& vchSig)
{
    return CPubKey::CheckStrictDER(vchSig) && CPubKey::CheckLowS(vchSig);
}

/** House M-of-N approver arrays: parallel, non-empty, strictly ascending,
 * bounded by the partner cap. Index ranges against the CURRENT partner set and
 * the ECDSA verifies are contextual (CheckBillOperation). Mirrors the MINT
 * approver shape checks at note.cpp:217-224. */
static bool CheckBillApproverShape(const std::vector<uint32_t>& vIndex,
                                   const std::vector<std::vector<unsigned char>>& vSig)
{
    if (vIndex.empty() || vIndex.size() != vSig.size() || vIndex.size() > MAX_HOUSE_PARTNERS)
        return false;
    for (size_t i = 0; i < vIndex.size(); i++) {
        if (i > 0 && vIndex[i] <= vIndex[i - 1])
            return false;
        if (vSig[i].empty() || vSig[i].size() > 80)
            return false;
    }
    return true;
}

bool CheckBillTransactionShape(const CTransaction& tx, CValidationState& state)
{
    if (tx.IsCoinBase())
        return state.DoS(100, false, REJECT_INVALID, "bad-bill-coinbase");

    if (tx.nBillOp < BILL_OP_ISSUE || tx.nBillOp > BILL_OP_TITLE_RELEASE)
        return state.DoS(100, false, REJECT_INVALID, "bad-bill-op");

    // Per-op payload ceilings. Ops 1-4 take the body bound (an ISSUE carries the
    // encrypted body); a DISCOUNT is the only op that can carry a full approver
    // set AND a full reserve-proof set, and ops 6-12 carry neither, so they get
    // the tightest cap of the three.
    const size_t nPayloadCap =
            tx.nBillOp == BILL_OP_DISCOUNT ? MAX_BILL_DISCOUNT_PAYLOAD :
            (tx.nBillOp > BILL_OP_DISCOUNT ? MAX_BILL_OP_PAYLOAD : MAX_BILL_BODY_BYTES + 1024);
    if (tx.vchBillPayload.size() > nPayloadCap)
        return state.DoS(100, false, REJECT_INVALID, "bad-bill-payload-oversize");

    if (tx.nBillOp == BILL_OP_ISSUE) {
        BillIssue issue;
        if (!DecodeBillPayload(tx.vchBillPayload, issue) || !ApprovalExpiryShapeOK(issue.nExpiryHeight))
            return state.DoS(100, false, REJECT_INVALID, "bad-bill-issue-payload");

        if (issue.vchEncryptedBody.empty() || issue.vchEncryptedBody.size() > MAX_BILL_BODY_BYTES)
            return state.DoS(100, false, REJECT_INVALID, "bad-bill-issue-body");
        if (issue.amount <= 0 || issue.amount > MAX_MONEY)
            return state.DoS(100, false, REJECT_INVALID, "bad-bill-issue-amount");
        if (issue.nMaturityHeight == 0)
            return state.DoS(100, false, REJECT_INVALID, "bad-bill-issue-maturity");
        if (issue.nGraceBlocks > MAX_BILL_GRACE_BLOCKS)
            return state.DoS(100, false, REJECT_INVALID, "bad-bill-issue-grace");
        if (!IsValidBillPubKey(issue.vchDrawerPubKey) ||
                !IsValidBillPubKey(issue.vchAcceptorPubKey) ||
                !IsValidBillPubKey(issue.vchHolderPubKey))
            return state.DoS(100, false, REJECT_INVALID, "bad-bill-issue-pubkey");

        // vout[0] = title to the initial holder, vout[1] = the escrow bond
        if (tx.vout.size() < 2)
            return state.DoS(100, false, REJECT_INVALID, "bad-bill-issue-vout-size");
        if (tx.vout[0].nValue != BILL_TITLE_VALUE ||
                tx.vout[0].scriptPubKey != BillScriptForPubKey(issue.vchHolderPubKey))
            return state.DoS(100, false, REJECT_INVALID, "bad-bill-issue-title");

        const uint256 billID = BillIDFromBody(issue.vchEncryptedBody);
        if (tx.vout[1].nValue <= 0 ||
                tx.vout[1].scriptPubKey != BillEscrowScript(billID))
            return state.DoS(100, false, REJECT_INVALID, "bad-bill-issue-escrow");

        // NB: the drawer/acceptor ECDSA verifies are deliberately NOT done here.
        // CheckBillTransactionShape runs in the context-free CheckTransaction
        // path (before inputs/fees are checked), so verifying signatures here
        // would let a stream of orphan v11 txs force free CPU. The two verifies
        // run in CheckBillOperation (validation.cpp), after CheckTxInputs.
    }
    else
    if (tx.nBillOp == BILL_OP_ENDORSE) {
        BillEndorse endorse;
        if (!DecodeBillPayload(tx.vchBillPayload, endorse))
            return state.DoS(100, false, REJECT_INVALID, "bad-bill-endorse-payload");

        if (!IsValidBillPubKey(endorse.endorsement.vchFrom) ||
                !IsValidBillPubKey(endorse.endorsement.vchTo))
            return state.DoS(100, false, REJECT_INVALID, "bad-bill-endorse-pubkey");

        // vout[0] = the title moving to the endorsee. The endorsement
        // signature needs the bill hash, so it is checked contextually.
        if (tx.vout.empty())
            return state.DoS(100, false, REJECT_INVALID, "bad-bill-endorse-vout-size");
        if (tx.vout[0].nValue != BILL_TITLE_VALUE ||
                tx.vout[0].scriptPubKey != BillScriptForPubKey(endorse.endorsement.vchTo))
            return state.DoS(100, false, REJECT_INVALID, "bad-bill-endorse-title");
    }
    else
    if (tx.nBillOp == BILL_OP_RETIRE) {
        BillRetire retire;
        if (!DecodeBillPayload(tx.vchBillPayload, retire))
            return state.DoS(100, false, REJECT_INVALID, "bad-bill-retire-payload");
    }
    else
    if (tx.nBillOp == BILL_OP_CLAIM) {
        BillClaim claim;
        if (!DecodeBillPayload(tx.vchBillPayload, claim))
            return state.DoS(100, false, REJECT_INVALID, "bad-bill-claim-payload");
    }
    else
    if (tx.nBillOp == BILL_OP_DISCOUNT) {
        BillDiscount d;
        if (!DecodeBillPayload(tx.vchBillPayload, d))
            return state.DoS(100, false, REJECT_INVALID, "bad-bill-discount-payload");

        if (d.nBillID == 0 || d.nHouseID == 0)
            return state.DoS(100, false, REJECT_INVALID, "bad-bill-discount-ids");

        // The <= face rail is payload-pure - both quantities are bound into the
        // shared digest and byte-exact-pinned to the record at connect - so it
        // is a SHAPE rule, not a contextual one: a house may never book a bill
        // above its face, and a discount at zero is not a purchase.
        if (d.amountFace <= 0 || d.amountFace > MAX_MONEY ||
                d.amountPrice <= 0 || d.amountPrice > d.amountFace)
            return state.DoS(100, false, REJECT_INVALID, "bad-bill-discount-price-range");
        if (d.nBillMaturityHeight == 0)
            return state.DoS(100, false, REJECT_INVALID, "bad-bill-discount-maturity");

        // The priced note leg: one coin per unit entry, summing EXACTLY to the
        // price. SumNoteUnits is the shipped MINT helper - non-empty, every
        // entry >= 1, overflow-safe and money-ranged.
        uint64_t nUnitsTotal = 0;
        if (d.vUnits.size() > MAX_NOTE_OUTPUTS ||
                (size_t)d.nNoteOutputs != d.vUnits.size() ||
                !SumNoteUnits(d.vUnits, nUnitsTotal) ||
                nUnitsTotal != (uint64_t)d.amountPrice)
            return state.DoS(100, false, REJECT_INVALID, "bad-bill-discount-units");

        if (!IsValidBillPubKey(d.vchCustodyPubKey))
            return state.DoS(100, false, REJECT_INVALID, "bad-bill-discount-custody-shape");
        // Mandatory, bounded expiry: a signed discount must not sit around as a
        // free option on the house's own credit.
        if (d.nExpiryHeight == 0)
            return state.DoS(100, false, REJECT_INVALID, "bad-bill-discount-no-expiry");

        // The stored link must move the title from the seller to the pinned
        // custody key, so the endorsement chain stays verifiable from CBill alone.
        if (!IsValidBillPubKey(d.endorsement.vchFrom) ||
                !IsValidBillPubKey(d.endorsement.vchTo) ||
                d.endorsement.vchTo != d.vchCustodyPubKey)
            return state.DoS(100, false, REJECT_INVALID, "bad-bill-discount-link-shape");
        // ...and the custody key may not sell to itself: that would mint notes
        // against paper the house already holds, with no seller being paid.
        if (d.endorsement.vchFrom == d.vchCustodyPubKey)
            return state.DoS(100, false, REJECT_INVALID, "bad-bill-discount-self-purchase");

        if (!CheckBillApproverShape(d.vApproverIndex, d.vApproverSig))
            return state.DoS(100, false, REJECT_INVALID, "bad-bill-discount-approver-shape");

        // GOLD_B.md §5: the reserve proof set is the till this discount proves (none: a till of 0);
        // every proof must be well formed.
        if (d.vReserveProofs.size() > MAX_ATTEST_PROOFS)
            return state.DoS(100, false, REJECT_INVALID, "bad-bill-discount-proofs-shape");
        std::set<COutPoint> setProof;
        for (const AttestProof& p : d.vReserveProofs) {
            if (p.vchPubKey.size() != 33 || p.vchSig.empty() || p.vchSig.size() > 80)
                return state.DoS(100, false, REJECT_INVALID, "bad-bill-discount-proofs-shape");
            if (p.outpoint.IsNull() || !setProof.insert(p.outpoint).second)
                return state.DoS(100, false, REJECT_INVALID, "bad-bill-discount-proofs-shape");
        }

        // Born strict: seller, stored endorsement, every approver, every proof.
        if (!IsCanonicalBillSig(d.vchSellerSig) || !IsCanonicalBillSig(d.endorsement.vchSig))
            return state.DoS(100, false, REJECT_INVALID, "bad-bill-discount-sig-encoding");
        for (const std::vector<unsigned char>& vchSig : d.vApproverSig) {
            if (!IsCanonicalBillSig(vchSig))
                return state.DoS(100, false, REJECT_INVALID, "bad-bill-discount-sig-encoding");
        }
        for (const AttestProof& p : d.vReserveProofs) {
            if (!IsCanonicalBillSig(p.vchSig))
                return state.DoS(100, false, REJECT_INVALID, "bad-bill-discount-sig-encoding");
        }

        // vout[0] = the title moving into custody; vout[1..n] = the priced note
        // leg. Everything past that is free change at this layer; the
        // no-side-payment rule (and vout[0]'s exemption from it) is contextual.
        if (tx.vout.size() < (size_t)1 + d.nNoteOutputs)
            return state.DoS(100, false, REJECT_INVALID, "bad-bill-discount-vout-size");
        if (tx.vout[0].nValue != BILL_TITLE_VALUE ||
                tx.vout[0].scriptPubKey != BillScriptForPubKey(d.vchCustodyPubKey))
            return state.DoS(100, false, REJECT_INVALID, "bad-bill-discount-title-out");
        for (size_t i = 1; i <= (size_t)d.nNoteOutputs; i++) {
            if (tx.vout[i].nValue != NOTE_DUST_VALUE ||
                    !IsBillNoteP2PKH(tx.vout[i].scriptPubKey))
                return state.DoS(100, false, REJECT_INVALID, "bad-bill-discount-note-out");
        }
    }
    else
    if (tx.nBillOp == BILL_OP_RECOURSE) {
        BillRecourse r;
        if (!DecodeBillPayload(tx.vchBillPayload, r))
            return state.DoS(100, false, REJECT_INVALID, "bad-bill-recourse-payload");

        if (r.nBillID == 0 ||
                !IsValidBillPubKey(r.vchPayerPubKey) ||
                !IsValidBillPubKey(r.vchPrevHolderPubKey) ||
                (r.nPrevStatus != (uint8_t)BILL_STATUS_ACTIVE && r.nPrevStatus != (uint8_t)BILL_STATUS_DEFAULTED) ||
                !MoneyRange(r.amountPrevEscrow))
            return state.DoS(100, false, REJECT_INVALID, "bad-bill-recourse-fields");
        // One key paying itself is not a cure, it is a way to strip a bill out
        // of a loan book without the house quorum HCLAIM requires. The other
        // half of that fix - recourse is legal ONLY on a bill that is not
        // house-held - needs the record, so it lives in CheckBillOperation.
        if (r.vchPayerPubKey == r.vchPrevHolderPubKey)
            return state.DoS(100, false, REJECT_INVALID, "bad-bill-recourse-self");
        if (!IsCanonicalBillSig(r.vchPayerSig))
            return state.DoS(100, false, REJECT_INVALID, "bad-bill-recourse-sig-encoding");
    }
    else
    if (tx.nBillOp == BILL_OP_HRETIRE) {
        BillHRetire h;
        if (!DecodeBillPayload(tx.vchBillPayload, h))
            return state.DoS(100, false, REJECT_INVALID, "bad-bill-hretire-payload");

        if (h.nBillID == 0 || h.nOwnerHouseID == 0 ||
                h.amountFace <= 0 || h.amountFace > MAX_MONEY ||
                h.nBillMaturityHeight == 0)
            return state.DoS(100, false, REJECT_INVALID, "bad-bill-hretire-fields");
        if (!IsCanonicalBillSig(h.vchAcceptorSig))
            return state.DoS(100, false, REJECT_INVALID, "bad-bill-hretire-sig-encoding");
    }
    else
    if (tx.nBillOp == BILL_OP_HRETIRE_NOTES) {
        BillHRetireNotes h;
        if (!DecodeBillPayload(tx.vchBillPayload, h))
            return state.DoS(100, false, REJECT_INVALID, "bad-bill-hretirenotes-payload");

        if (h.nBillID == 0 || h.nOwnerHouseID == 0 ||
                h.amountFace <= 0 || h.amountFace > MAX_MONEY ||
                h.nBillMaturityHeight == 0)
            return state.DoS(100, false, REJECT_INVALID, "bad-bill-hretirenotes-fields");
        // At least one unit (zero is op 7), and never more than face: a mistake
        // must not be able to burn notes for nothing.
        if (h.nUnitsBurned == 0 || h.nUnitsBurned > (uint64_t)h.amountFace)
            return state.DoS(100, false, REJECT_INVALID, "bad-bill-hretirenotes-units");
        if (!IsCanonicalBillSig(h.vchAcceptorSig))
            return state.DoS(100, false, REJECT_INVALID, "bad-bill-hretirenotes-sig-encoding");
    }
    else
    if (tx.nBillOp == BILL_OP_HRETIRE_ESCROW) {
        BillHRetireNotes h;
        if (!DecodeBillPayload(tx.vchBillPayload, h))
            return state.DoS(100, false, REJECT_INVALID, "bad-bill-hretireescrow-payload");
        if (h.nBillID == 0 || h.nOwnerHouseID == 0 ||
                h.amountFace <= 0 || h.amountFace > MAX_MONEY ||
                h.nBillMaturityHeight == 0)
            return state.DoS(100, false, REJECT_INVALID, "bad-bill-hretireescrow-fields");
        // Notes are optional here (0 = all in sECX), never more than face.
        if (h.nUnitsBurned > (uint64_t)h.amountFace)
            return state.DoS(100, false, REJECT_INVALID, "bad-bill-hretireescrow-units");
        if (!IsCanonicalBillSig(h.vchAcceptorSig))
            return state.DoS(100, false, REJECT_INVALID, "bad-bill-hretireescrow-sig-encoding");
        // vout[0] is the house escrow (the exact script and value are contextual).
        if (tx.vout.empty() || !IsBillEscrowScript(tx.vout[0].scriptPubKey))   // the shared <32-byte id> OP_DROP OP_TRUE shape
            return state.DoS(100, false, REJECT_INVALID, "bad-bill-hretireescrow-vout");
    }
    else
    if (tx.nBillOp == BILL_OP_TITLE_RELEASE) {
        // The bill id, and plain outputs only - no escrow shape, which would enter the UTXO set untagged and
        // spendable by anyone (the stray-escrow rule).
        BillTitleRelease r;
        if (!DecodeBillPayload(tx.vchBillPayload, r) || r.nBillID == 0)
            return state.DoS(100, false, REJECT_INVALID, "bad-bill-titlerelease-payload");
        if (tx.vout.empty())
            return state.DoS(100, false, REJECT_INVALID, "bad-bill-titlerelease-vout");
        for (const CTxOut& out : tx.vout) {
            if (IsBillEscrowScript(out.scriptPubKey) || IsHouseEscrowScript(out.scriptPubKey) ||
                    IsPoolEscrowScript(out.scriptPubKey) || IsNotePreAuthScript(out.scriptPubKey))
                return state.DoS(100, false, REJECT_INVALID, "bad-bill-titlerelease-stray-escrow");
        }
    }
    else
    if (tx.nBillOp == BILL_OP_HCLAIM_ESCROW) {
        BillHClaimEscrow h;
        if (!DecodeBillPayload(tx.vchBillPayload, h))
            return state.DoS(100, false, REJECT_INVALID, "bad-bill-hclaimescrow-payload");
        if (h.nBillID == 0 || h.nOwnerHouseID == 0 ||
                h.amountFace <= 0 || h.amountFace > MAX_MONEY ||
                h.nBillMaturityHeight == 0)
            return state.DoS(100, false, REJECT_INVALID, "bad-bill-hclaimescrow-fields");
        if (tx.vout.empty() || !IsBillEscrowScript(tx.vout[0].scriptPubKey))   // the shared <32-byte id> OP_DROP OP_TRUE shape
            return state.DoS(100, false, REJECT_INVALID, "bad-bill-hclaimescrow-vout");
    }
    else
    if (tx.nBillOp == BILL_OP_HCLAIM) {
        BillHClaim h;
        if (!DecodeBillPayload(tx.vchBillPayload, h))
            return state.DoS(100, false, REJECT_INVALID, "bad-bill-hclaim-payload");

        if (h.nBillID == 0 || h.nOwnerHouseID == 0 ||
                h.amountFace <= 0 || h.amountFace > MAX_MONEY ||
                h.nBillMaturityHeight == 0)
            return state.DoS(100, false, REJECT_INVALID, "bad-bill-hclaim-fields");
        // The quorum REPLACES the single holder signature here, so its shape is
        // load-bearing: no approvers means no authority at all.
        if (!CheckBillApproverShape(h.vApproverIndex, h.vApproverSig))
            return state.DoS(100, false, REJECT_INVALID, "bad-bill-hclaim-approver-shape");
        for (const std::vector<unsigned char>& vchSig : h.vApproverSig) {
            if (!IsCanonicalBillSig(vchSig))
                return state.DoS(100, false, REJECT_INVALID, "bad-bill-hclaim-sig-encoding");
        }
    }

    return true;
}

CAmount BillValuePaidTo(const CTransaction& tx, const std::vector<unsigned char>& vchPubKey)
{
    const CScript script = BillScriptForPubKey(vchPubKey);

    CAmount nValue = 0;
    for (const CTxOut& out : tx.vout) {
        if (out.scriptPubKey == script)
            nValue += out.nValue;
    }
    return nValue;
}

CAmount BillEndorseFeeFloor(size_t nLen)
{
    if (nLen <= BILL_ENDORSE_SOFT_CAP)
        return CAmount(0);

    size_t nShift = nLen - BILL_ENDORSE_SOFT_CAP;
    if (nShift > 30)
        nShift = 30;

    return BILL_ENDORSE_BASE_FEE << nShift;
}
