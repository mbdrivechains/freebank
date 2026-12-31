// Copyright (c) 2016 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_BILL_H
#define BITCOIN_BILL_H

#include <amount.h>
#include <credittrailer.h>    // SerU32Trailer (the ISSUE expiry)
#include <house.h>            // AttestProof (the reserve proof a DISCOUNT carries)
#include <pubkey.h>
#include <primitives/transaction.h>
#include <script/script.h>
#include <serialize.h>
#include <uint256.h>

#include <map>
#include <set>
#include <string>
#include <vector>

class CValidationState;
class Coin;

//
// Bills of exchange.
//
// A bill is a unique, stateful credit instrument: identity is
// bill_id = sha256(encrypted_body) (consensus never decrypts the body), the
// drawee/acceptor posts a sidechain-native escrow bond at issue, ownership is
// a title UTXO advanced by endorsement, and the bill terminates Retired
// (drawee pays face to the current holder) or Defaulted (maturity + grace
// elapsed; the escrow pays out to the current holder).
//
// All constants are PROVISIONAL.
//

// Bill operations carried by TRANSACTION_BILL_VERSION transactions
static const uint8_t BILL_OP_ISSUE   = 1;
static const uint8_t BILL_OP_ENDORSE = 2;
static const uint8_t BILL_OP_RETIRE  = 3;
static const uint8_t BILL_OP_CLAIM   = 4;
// Discounting. Spec: docs-local/PHASE3_9_DISCOUNT.md. DISCOUNT is an
// endorsement FOR VALUE: it appends
// a real endorsement link and binds the consideration - the buying house's own
// notes, minted in the op - to the title transfer atomically, which is the one
// thing BILL_OP_ENDORSE lacks. HRETIRE/HCLAIM are the house-held twins of
// RETIRE/CLAIM: they carry the owning house id in the payload so the mempool
// slot guard can stay a pure memcpy, and they exit the loan book. RECOURSE is
// the dishonour cure - a liable party pays the holder and takes the position by
// subrogation, with no title spend and no holder signature.
static const uint8_t BILL_OP_DISCOUNT = 5;
static const uint8_t BILL_OP_RECOURSE = 6;
static const uint8_t BILL_OP_HRETIRE  = 7;
static const uint8_t BILL_OP_HCLAIM   = 8;
// Repay in kind (gateway/docs/freebank/REPAY_IN_KIND_DESIGN.md): op 7's twin
// that pays some or all of the face in the owning house's OWN notes, burned at
// par (1 unit = 1 mg of face). The notes a house minted to
// buy the bill come home as the loan is repaid - the law of reflux.
static const uint8_t BILL_OP_HRETIRE_NOTES = 9;
// gateway/docs/freebank/FAILED_HOUSE_DESIGN.md A: once the owning house is Deferred
// or Insolvent, a house-held bill's money goes into the house's ESCROW, where the holders it stopped paying can reach
// it - never to the operator's custody key. Ops 7/8/9 refuse there; these two take their place.
//   10 HRETIRE_ESCROW: the drawee retires it, face into escrow (optionally part in the house's own notes, burned);
//                      payload = BillHRetireNotes (nUnitsBurned may be 0), its own digest tag.
//   11 HCLAIM_ESCROW:  after maturity + grace, ANYONE moves its bond into escrow - no quorum, the destination is fixed.
static const uint8_t BILL_OP_HRETIRE_ESCROW = 10;
static const uint8_t BILL_OP_HCLAIM_ESCROW  = 11;
//   12 TITLE_RELEASE:  spends the 10,000-sat title coin of a bill that is no longer ACTIVE, to plain outputs. Only
//                      ENDORSE and DISCOUNT spend a title and both need an ACTIVE bill, so without it a title would be
//                      stranded once its bill ended. The title's own script authorises it (P2PKH of whoever it sits
//                      with, the old holder after a RECOURSE too); no bill or house state changes.
static const uint8_t BILL_OP_TITLE_RELEASE  = 12;

// On-chain bill status (Issued / Endorsed collapse to active)
static const char BILL_STATUS_ACTIVE    = 'a';
static const char BILL_STATUS_RETIRED   = 'r';
static const char BILL_STATUS_DEFAULTED = 'd';
// Reserved for a dispute module - no op reaches it. PROVISIONAL
static const char BILL_STATUS_DISPUTED  = 'x';

// Encrypted body size cap. PROVISIONAL
static const size_t MAX_BILL_BODY_BYTES = 4096;

// Grace period: default and cap. PROVISIONAL
static const uint32_t DEFAULT_BILL_GRACE_BLOCKS = 1008;
static const uint32_t MAX_BILL_GRACE_BLOCKS = 52560;

// Maturity may be at most this many blocks ahead of issuance (~10 years at
// 10-min blocks). Bounds the tenor to a sane range and — with the grace cap —
// keeps maturity_height + grace_blocks far below uint32 overflow. Consensus
// only enforces this outer bound; the ≤12-month real-bills discipline is
// app-layer. PROVISIONAL
static const uint32_t MAX_BILL_TENOR_BLOCKS = 525600;

// Endorsement-chain DoS rule: fee doubles per endorsement past the soft cap; before the family rules' switch, no hard
// cap. PROVISIONAL
static const size_t BILL_ENDORSE_SOFT_CAP = 16;
// From the family rules' switch a bill's chain holds at most this many links (ENDORSE's and DISCOUNT's "-chain-full"):
// where the fee floor stops doubling (BillEndorseFeeFloor's shift caps at 30), so a longer chain costs no more a link.
static const size_t BILL_ENDORSE_MAX_LINKS = BILL_ENDORSE_SOFT_CAP + 30;
static const CAmount BILL_ENDORSE_BASE_FEE = 10000;

// Value carried by the title (ownership) output - above dust. PROVISIONAL
static const CAmount BILL_TITLE_VALUE = 10000;

// Endorsement record atHeight must be within this many blocks below the
// height it connects at (records stay accurate, txs survive small reorgs
// and mempool delay). PROVISIONAL
static const uint32_t BILL_ENDORSE_HEIGHT_SLACK = 64;

// DISCOUNT payload ceiling: the M-of-N approver set plus up to MAX_ATTEST_PROOFS
// reserve proofs (the till it proves). As the house payload cap. PROVISIONAL
static const size_t MAX_BILL_DISCOUNT_PAYLOAD = 16384;

// Ceiling for the ops 6-12 payloads (no proof sets, no approver-scale vectors
// beyond one quorum). PROVISIONAL
static const size_t MAX_BILL_OP_PAYLOAD = 4096;

// A co-signed discount offer must expire, and may not be dated arbitrarily far
// ahead: a dangling co-signed authorization is a live grenade. PROVISIONAL
static const uint32_t BILL_DISCOUNT_MAX_EXPIRY_AHEAD = 1008;

// Loan-book magnitude ceiling: a book cannot exceed the money supply at face.
// With every remaining term bounded by MAX_BILL_TENOR_BLOCKS this is what keeps
// the match-funding cross-multiplication inside u128 (house.h).
static const uint64_t LOAN_BOOK_MAX_FACE = (uint64_t)MAX_MONEY;

// CBill serialization discriminator. CBill has no version prefix and its first
// field is nBillID, a dense id assigned from 1 - so a sentinel value no live
// record can hold buys in-band versioning with NO disk-format bump and NO
// reindex.
//
// The encoding is CANONICAL-MINIMAL and that is load-bearing: a record with no
// post-legacy state (nOwnerHouseID, nRefHouseID, nEscrowHouseID, hclaimHouseID
// and nHClaimRecourses all zero) is written in the EXACT legacy byte layout, so
// upgraded, reorged and fresh-synced nodes hold byte-identical records and a
// deep-reorg check can stay a STRICT byte compare (which is what catches u128
// accumulator drift). Any other record takes the versioned layout.
static const uint32_t BILL_SER_SENTINEL = 0xFFFFFFFFU;
static const uint8_t BILL_SER_VERSION = 5;   // 2: nOwnerHouseID; 3: nRefHouseID; 4: nEscrowHouseID;
                                             // 5: hclaimHouseID and nHClaimRecourses

/** One link of the endorsement chain: signed over (bill_id, from_pk, to_pk,
 * at_height, link index) with a domain tag (BillEndorseSigHash). */
struct BillEndorsement {
    std::vector<unsigned char> vchFrom;   // 33-byte compressed pubkey
    std::vector<unsigned char> vchTo;
    uint32_t nAtHeight;
    std::vector<unsigned char> vchSig;

    BillEndorsement() : nAtHeight(0) {}

    ADD_SERIALIZE_METHODS

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        READWRITE(vchFrom);
        READWRITE(vchTo);
        READWRITE(nAtHeight);
        READWRITE(vchSig);
    }
};

/** The consensus bill record persisted in BillDB. */
struct CBill {
    uint32_t nBillID;                             // dense id (BitAsset nID pattern); coin tags carry this
    uint256 billID;                               // sha256(encrypted_body) - canonical identity
    std::vector<unsigned char> vchEncryptedBody;  // opaque to consensus
    CAmount amount;                               // face, mg of gold
    CAmount amountEscrow;                         // bond actually posted (issue vout[1] value)
    uint32_t nIssuedHeight;
    uint32_t nMaturityHeight;
    uint32_t nGraceBlocks;
    std::vector<unsigned char> vchDrawerPubKey;
    std::vector<unsigned char> vchAcceptorPubKey; // drawee
    std::vector<unsigned char> vchHolderPubKey;   // current holder
    std::vector<BillEndorsement> vEndorsement;
    char status;
    uint256 txidIssue;
    COutPoint outEscrow;                          // escrow_lock_ref, sidechain-native
    COutPoint outTitle;                           // current title (ownership) UTXO
    // 0 = not house-held; else the house holding this bill for its own
    // account. Written by BILL_OP_DISCOUNT, cleared by the house-held terminal
    // ops 7-11. While nonzero the bill is in exactly one house's loan book and
    // the plain ops 2/3/4 and RECOURSE refuse to touch it, so a single custody
    // key can move nothing.
    uint32_t nOwnerHouseID;
    // D-2026-11-07-1 (GOLD_B.md §3): the reference house named at ISSUE. The drawee repays in sECX at this
    // house's highest ask of the last 30 days, whoever holds the bill (D-2026-11-20-1: ops 3, 7, 9 and 10 alike), and
    // RECOURSE values the face at it.
    uint32_t nRefHouseID;
    // The failed house whose escrow took this bill's money (ops 10 and
    // 11 set it, their undo clears it). RECOURSE refuses such a bill: after op 11 the holder is still the house's
    // custody key, and a liable party's payment must never reach the operator's key (FAILED_HOUSE_DESIGN A). What that
    // gives up: an endorser's liability on such a bill can be settled only off chain.
    uint32_t nEscrowHouseID;
    // D-2026-11-27-3: the permanent id of the house whose quorum defaulted this bill by op 8 (HCLAIM), which left
    // its custody key as the holder. While that house is Deferred or Insolvent a RECOURSE pays its escrow, and once it
    // is closed RECOURSE and TITLE_RELEASE are refused. Zero otherwise.
    uint256 hclaimHouseID;
    // Recourses taken on it since op 8. The escrow form applies only before the first (while the
    // op-8 custody key still holds it); after that the payer is the holder, and later recourses pay them.
    uint32_t nHClaimRecourses;

    CBill() : nBillID(0), amount(0), amountEscrow(0), nIssuedHeight(0),
              nMaturityHeight(0), nGraceBlocks(0), status(BILL_STATUS_ACTIVE),
              nOwnerHouseID(0), nRefHouseID(0), nEscrowHouseID(0), nHClaimRecourses(0) {}

    ADD_SERIALIZE_METHODS

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        // Canonical-minimal versioning - see BILL_SER_SENTINEL. This
        // is the ONE choke-point; no caller cooperation is required, and no
        // stream rewind is needed (on read we peek the first u32 and, when it is
        // not the sentinel, that value IS nBillID).
        uint8_t nSerVersion = 1;
        if (ser_action.ForRead()) {
            uint32_t nFirst = 0;
            READWRITE(nFirst);
            if (nFirst == BILL_SER_SENTINEL) {
                READWRITE(nSerVersion);
                if (nSerVersion < 2 || nSerVersion > BILL_SER_VERSION)
                    throw std::ios_base::failure("CBill: unknown serialization version");
                READWRITE(nBillID);
            } else {
                nBillID = nFirst;
            }
        } else {
            // Emit the legacy layout iff the record carries no post-legacy
            // state, so the on-disk bytes of an untouched bill never change.
            if (nOwnerHouseID != 0 || nRefHouseID != 0 || nEscrowHouseID != 0 || !hclaimHouseID.IsNull() ||
                    nHClaimRecourses != 0) {
                uint32_t nSentinel = BILL_SER_SENTINEL;
                nSerVersion = BILL_SER_VERSION;
                READWRITE(nSentinel);
                READWRITE(nSerVersion);
            }
            READWRITE(nBillID);
        }
        READWRITE(billID);
        READWRITE(vchEncryptedBody);
        READWRITE(amount);
        READWRITE(amountEscrow);
        READWRITE(nIssuedHeight);
        READWRITE(nMaturityHeight);
        READWRITE(nGraceBlocks);
        READWRITE(vchDrawerPubKey);
        READWRITE(vchAcceptorPubKey);
        READWRITE(vchHolderPubKey);
        READWRITE(vEndorsement);
        READWRITE(status);
        READWRITE(txidIssue);
        READWRITE(outEscrow);
        READWRITE(outTitle);
        if (nSerVersion >= 2) {
            READWRITE(nOwnerHouseID);
        } else if (ser_action.ForRead()) {
            nOwnerHouseID = 0;
        }
        if (nSerVersion >= 3) {
            READWRITE(nRefHouseID);
        } else if (ser_action.ForRead()) {
            nRefHouseID = 0;
        }
        if (nSerVersion >= 4) {
            READWRITE(nEscrowHouseID);
        } else if (ser_action.ForRead()) {
            nEscrowHouseID = 0;
        }
        if (nSerVersion >= 5) {
            READWRITE(hclaimHouseID);
            READWRITE(nHClaimRecourses);
        } else if (ser_action.ForRead()) {
            hclaimHouseID.SetNull();
            nHClaimRecourses = 0;
        }
    }
};

/** The bills a block issues, in the order it issues them, with lookups by id and hash (ConnectBlock's reads of the block
 *  so far). A block's new bills have distinct ids and hashes (ISSUE refuses a taken hash); a lookup finds the first bill
 *  added with the key, as a scan of Records() in order would. A later op of the block on a bill it issued replaces
 *  the bill (Replace). */
class BlockNewBills
{
    std::vector<CBill> m_v;
    std::map<uint32_t, size_t> m_mapID;
    std::set<uint256> m_setHash;

public:
    void Add(const CBill& bill);
    /** The new bill nID, or nullptr. */
    const CBill* Find(uint32_t nID) const;
    /** Replace the new bill with bill's id by bill (an op's result for it); false if the block issued no such bill. */
    bool Replace(const CBill& bill);
    bool HaveHash(const uint256& hash) const { return m_setHash.count(hash) != 0; }
    const std::vector<CBill>& Records() const { return m_v; }
    size_t size() const { return m_v.size(); }
};

//
// v11 trailer payloads, one per BILL_OP_*
//

struct BillIssue {
    std::vector<unsigned char> vchEncryptedBody;
    CAmount amount;                               // face
    uint32_t nMaturityHeight;
    uint32_t nGraceBlocks;
    std::vector<unsigned char> vchDrawerPubKey;
    std::vector<unsigned char> vchAcceptorPubKey;
    std::vector<unsigned char> vchHolderPubKey;
    std::vector<unsigned char> vchDrawerSig;      // over BillIssueSigHash (BillIssueSigHashV2 with an expiry)
    std::vector<unsigned char> vchAcceptorSig;    // over the same digest - this IS acceptance
    uint32_t nRefHouseID;                         // the reference house (see CBill::nRefHouseID)
    /** The acceptance's last valid height, an optional trailer (credittrailer.h): required from the family
     *  rules' switch, refused below it, so an ISSUE before the switch keeps its bytes, binding form and digests. With
     *  one, the drawer and acceptor sign BillIssueSigHashV2, which covers it; the binding keeps it too. 0: none. */
    uint32_t nExpiryHeight = 0;

    BillIssue() : amount(0), nMaturityHeight(0), nGraceBlocks(0), nRefHouseID(0) {}

    ADD_SERIALIZE_METHODS

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        READWRITE(vchEncryptedBody);
        READWRITE(amount);
        READWRITE(nMaturityHeight);
        READWRITE(nGraceBlocks);
        READWRITE(vchDrawerPubKey);
        READWRITE(vchAcceptorPubKey);
        READWRITE(vchHolderPubKey);
        READWRITE(vchDrawerSig);
        READWRITE(vchAcceptorSig);
        READWRITE(nRefHouseID);
        SerU32Trailer(s, nExpiryHeight, ser_action);
    }
};

struct BillEndorse {
    uint32_t nBillID;
    BillEndorsement endorsement;

    BillEndorse() : nBillID(0) {}

    ADD_SERIALIZE_METHODS

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        READWRITE(nBillID);
        READWRITE(endorsement);
    }
};

struct BillRetire {
    uint32_t nBillID;
    std::vector<unsigned char> vchAcceptorSig;    // over BillRetireSigHash

    // The reference house's 30-day highest ask the sECX paid is valued at (sats per gram; the face is mg), or a
    // higher one: naming more only pays more (BoundHouseRate).
    uint64_t nRateNamed = 0;   // sats per gram

    BillRetire() : nBillID(0) {}

    ADD_SERIALIZE_METHODS

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        READWRITE(nBillID);
        READWRITE(vchAcceptorSig);
        READWRITE(nRateNamed);
    }
};

struct BillClaim {
    uint32_t nBillID;
    std::vector<unsigned char> vchHolderSig;      // over BillClaimSigHash

    BillClaim() : nBillID(0) {}

    ADD_SERIALIZE_METHODS

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        READWRITE(nBillID);
        READWRITE(vchHolderSig);
    }
};

//
// Ops 5-12 payloads. Every one of them LEADS with nBillID, and every op that
// takes a house slot (5-11; RECOURSE only when it names the op-8 house) carries
// that house's id in bytes 4..8, so GetHouseSlotIDs stays a pure memcpy (the op
// table, consensus_ops.cpp).
//

/** DISCOUNT: a house purchases the bill from its current holder, paying in its
 * own notes minted by this transaction.
 *
 * amountFace / nBillMaturityHeight are the two bill facts every house delta is
 * computed from. They are payload-carried AND pinned to the record at connect,
 * and bound into the digest, so both parties sign the face and maturity they
 * believe they are trading. */
struct BillDiscount {
    uint32_t nBillID;                                     // LEADING
    uint32_t nHouseID;                                    // buying house (slot key)
    CAmount amountPrice;                                  // note-units; 0 < price <= amountFace
    CAmount amountFace;                                   // == bill.amount
    uint32_t nBillMaturityHeight;                         // == bill.nMaturityHeight
    uint16_t nNoteOutputs;                                // note coins at vout[1..nNoteOutputs]
    std::vector<uint64_t> vUnits;                         // parallel; sum == amountPrice
    std::vector<unsigned char> vchCustodyPubKey;          // 33B; == house.vchRedemptionDestPK
    uint32_t nExpiryHeight;                               // mandatory nonzero, bounded ahead
    uint32_t nAsOfHeight;                                 // the reserve proofs' height (VerifyReserveProofs)
    std::vector<AttestProof> vReserveProofs;              // <= MAX_ATTEST_PROOFS: the till this discount proves
    uint64_t nPrevMintedUnits;                            // priors, one per mutated field: must equal the record
    uint64_t nPrevLoanBookFace;
    uint64_t nPrevLoanWtMatHi;
    uint64_t nPrevLoanWtMatLo;
    BillEndorsement endorsement;                          // from = seller, to = custody key;
                                                          // its stored sig is the CLASSIC
                                                          // BillEndorseSigHash, so the chain
                                                          // stays verifiable from CBill alone
    std::vector<unsigned char> vchSellerSig;              // over BillDiscountSellerSigHash (excluded)
    std::vector<uint32_t> vApproverIndex;                 // strictly ascending (excluded)
    std::vector<std::vector<unsigned char>> vApproverSig; // house M-of-N over BillDiscountSigHash

    BillDiscount() : nBillID(0), nHouseID(0), amountPrice(0), amountFace(0),
                     nBillMaturityHeight(0), nNoteOutputs(0), nExpiryHeight(0),
                     nAsOfHeight(0), nPrevMintedUnits(0), nPrevLoanBookFace(0),
                     nPrevLoanWtMatHi(0), nPrevLoanWtMatLo(0) {}

    ADD_SERIALIZE_METHODS

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        READWRITE(nBillID);
        READWRITE(nHouseID);
        READWRITE(amountPrice);
        READWRITE(amountFace);
        READWRITE(nBillMaturityHeight);
        READWRITE(nNoteOutputs);
        READWRITE(vUnits);
        READWRITE(vchCustodyPubKey);
        READWRITE(nExpiryHeight);
        READWRITE(nAsOfHeight);
        READWRITE(vReserveProofs);
        READWRITE(nPrevMintedUnits);
        READWRITE(nPrevLoanBookFace);
        READWRITE(nPrevLoanWtMatHi);
        READWRITE(nPrevLoanWtMatLo);
        READWRITE(endorsement);
        READWRITE(vchSellerSig);
        READWRITE(vApproverIndex);
        READWRITE(vApproverSig);
    }
};

/** RECOURSE: a liable party pays the current holder and takes the position by
 * subrogation. Payment is base coin to P2PKH(holder) - no title spend and no
 * holder signature, which is the uncooperative-holder answer.
 *
 * Legal ONLY on a bill that is not house-held, so it carries NO house priors.
 * The one house effect: on a bill op 8 defaulted, the first recourse
 * names the op-8 house, takes its slot, and (escrow form, while that house is
 * Deferred or Insolvent) adds its coin to the house's reserve lock list. The
 * not-house-held restriction is what
 * stops a single custody key from paying itself and walking an asset out of the
 * house's loan book, bypassing HCLAIM's quorum - and it puts the cure in the
 * historical cascade order: drawee, then escrow, then the endorser chain. */
struct BillRecourse {
    uint32_t nBillID;                                     // LEADING
    // D-2026-11-27-3: the dense id of the op-8 house, named by the FIRST recourse on a bill op 8 defaulted (its
    // escrow form is forced while that house is Deferred or Insolvent); 0 on any other recourse. Bytes 4..8, so
    // GetHouseSlotIDs reads it like the other house-held ops' (the escrow form takes that house's slot). Signed
    // (CreditTxSigHash).
    uint32_t nEscrowHouseID = 0;
    std::vector<unsigned char> vchPayerPubKey;            // in the liable set, != holder
    std::vector<unsigned char> vchPrevHolderPubKey;       // prior; == bill.vchHolderPubKey
    // Priors on what the floor reads: the bill's status and bond as the payer saw them (== bill.status,
    // bill.amountEscrow). The floor is max(face, bond) at ACTIVE and face - bond at DEFAULTED, so a RECOURSE paid for
    // an ACTIVE bill must not connect once a CLAIM has defaulted it and taken the bond. Signed (CreditTxSigHash).
    // 0 is no status: a builder that leaves it unset fails the shape check.
    uint8_t nPrevStatus = 0;
    CAmount amountPrevEscrow = -1;
    std::vector<unsigned char> vchPayerSig;               // over BillRecourseSigHash

    // The reference house's 30-day highest ask the sECX paid is valued at (sats per gram; the face is mg), or a
    // higher one: naming more only pays more (BoundHouseRate).
    uint64_t nRateNamed = 0;   // sats per gram

    BillRecourse() : nBillID(0) {}

    ADD_SERIALIZE_METHODS

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        READWRITE(nBillID);
        READWRITE(nEscrowHouseID);
        READWRITE(vchPayerPubKey);
        READWRITE(vchPrevHolderPubKey);
        READWRITE(nPrevStatus);
        READWRITE(amountPrevEscrow);
        READWRITE(vchPayerSig);
        READWRITE(nRateNamed);
    }
};

/** HRETIRE: the drawee retires a HOUSE-HELD bill. The digest is
 * BillRetireSigHash under op 7's own domain, so an op 3 signature never
 * verifies here; op 3 also rejects house-held bills and op 7 requires them, and
 * the signed outputs must pay the pinned custody key. Valid while the owner
 * house is Open or Stressed; at Deferred or Insolvent op 10 takes its place, so
 * the drawee can always discharge its debt. */
struct BillHRetire {
    uint32_t nBillID;                                     // LEADING
    uint32_t nOwnerHouseID;                               // == bill.nOwnerHouseID (slot key)
    CAmount amountFace;                                   // == bill.amount (book delta)
    uint32_t nBillMaturityHeight;                         // == bill.nMaturityHeight
    uint64_t nPrevLoanBookFace;                           // priors: must equal the record
    uint64_t nPrevLoanWtMatHi;
    uint64_t nPrevLoanWtMatLo;
    std::vector<unsigned char> vchAcceptorSig;            // over BillRetireSigHash

    // The reference house's 30-day highest ask the sECX paid is valued at (sats per gram; the face is mg), or a
    // higher one: naming more only pays more (BoundHouseRate).
    uint64_t nRateNamed = 0;   // sats per gram

    BillHRetire() : nBillID(0), nOwnerHouseID(0), amountFace(0), nBillMaturityHeight(0),
                    nPrevLoanBookFace(0), nPrevLoanWtMatHi(0), nPrevLoanWtMatLo(0) {}

    ADD_SERIALIZE_METHODS

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        READWRITE(nBillID);
        READWRITE(nOwnerHouseID);
        READWRITE(amountFace);
        READWRITE(nBillMaturityHeight);
        READWRITE(nPrevLoanBookFace);
        READWRITE(nPrevLoanWtMatHi);
        READWRITE(nPrevLoanWtMatLo);
        READWRITE(vchAcceptorSig);
        READWRITE(nRateNamed);
    }
};

/** HRETIRE_NOTES (op 9): op 7 paid partly or wholly in the owning house's own
 * notes. The note coins (plain: undemanded, no other tag, all of nOwnerHouseID)
 * are inputs and are burned - a bill transaction makes no note outputs; the
 * input layer pins their unit sum to nUnitsBurned, at most face. The notes count
 * at par (one unit for 1 mg of face); the rest of face is owed to the custody key
 * in sECX at the bill's reference-house price, never less than that part's share
 * of the bond (BillRepaymentOwed). Valid while the owner house is Open or
 * Stressed, like op 7. At Deferred op 10 takes its place with the same par burn;
 * at Insolvent op 10 takes no notes (they are worth less than par there) and
 * pays the whole face in sECX, never less than the bond. At a Stressed house
 * below its till floor the notes still count at par, no spread taken, as op 10
 * takes them at Deferred (D-2026-11-20-1): notes coming home are a reflux, not a
 * payout from the till. The acceptor signs
 * its own digest (BillHRetireNotesSigHash: the whole transaction under op 9's
 * domain), so an op 7 signature can never be replayed as op 9. */
struct BillHRetireNotes {
    uint32_t nBillID;                                     // LEADING
    uint32_t nOwnerHouseID;                               // == bill.nOwnerHouseID (slot key, bytes 4..8)
    CAmount amountFace;                                   // == bill.amount (book delta)
    uint32_t nBillMaturityHeight;                         // == bill.nMaturityHeight
    uint64_t nUnitsBurned;                                // 1..amountFace; == the note inputs' unit sum
    uint64_t nPrevMintedUnits;                            // prior: must equal the record
    uint64_t nPrevLoanBookFace;                           // priors: must equal the record
    uint64_t nPrevLoanWtMatHi;
    uint64_t nPrevLoanWtMatLo;
    std::vector<unsigned char> vchAcceptorSig;            // over BillHRetireNotesSigHash

    // The reference house's 30-day highest ask the sECX paid is valued at (sats per gram; the face is mg), or a
    // higher one: naming more only pays more (BoundHouseRate). Unread when notes cover the whole face.
    uint64_t nRateNamed = 0;   // sats per gram

    BillHRetireNotes() : nBillID(0), nOwnerHouseID(0), amountFace(0), nBillMaturityHeight(0), nUnitsBurned(0),
                         nPrevMintedUnits(0), nPrevLoanBookFace(0), nPrevLoanWtMatHi(0), nPrevLoanWtMatLo(0) {}

    ADD_SERIALIZE_METHODS

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        READWRITE(nBillID);
        READWRITE(nOwnerHouseID);
        READWRITE(amountFace);
        READWRITE(nBillMaturityHeight);
        READWRITE(nUnitsBurned);
        READWRITE(nPrevMintedUnits);
        READWRITE(nPrevLoanBookFace);
        READWRITE(nPrevLoanWtMatHi);
        READWRITE(nPrevLoanWtMatLo);
        READWRITE(vchAcceptorSig);
        READWRITE(nRateNamed);
    }
};

/** TITLE_RELEASE (op 12): the bill whose title the transaction spends. */
struct BillTitleRelease {
    uint32_t nBillID;
    // The dense id of the house whose custody key holds the title (its status is read;
    // refused while that house is Deferred, Insolvent or closed): op 8's house; with the
    // family rules on, also ops 7 and 9's, and the escrow house after ops 10/11. 0 otherwise.
    uint32_t nHClaimHouseID;

    BillTitleRelease() : nBillID(0), nHClaimHouseID(0) {}

    ADD_SERIALIZE_METHODS

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        READWRITE(nBillID);
        READWRITE(nHClaimHouseID);
    }
};

/** HCLAIM_ESCROW (op 11): op 8's fields without approvers - at a Deferred/Insolvent house anyone may move a
 * defaulted bill's bond into the house's escrow (vout[0], pinned; the fee comes from the submitter's own coins). */
struct BillHClaimEscrow {
    uint32_t nBillID;                                     // LEADING
    uint32_t nOwnerHouseID;                               // == bill.nOwnerHouseID (slot key, bytes 4..8)
    CAmount amountFace;
    uint32_t nBillMaturityHeight;
    uint64_t nPrevLoanBookFace;
    uint64_t nPrevLoanWtMatHi;
    uint64_t nPrevLoanWtMatLo;

    BillHClaimEscrow() : nBillID(0), nOwnerHouseID(0), amountFace(0), nBillMaturityHeight(0),
                         nPrevLoanBookFace(0), nPrevLoanWtMatHi(0), nPrevLoanWtMatLo(0) {}

    ADD_SERIALIZE_METHODS

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        READWRITE(nBillID);
        READWRITE(nOwnerHouseID);
        READWRITE(amountFace);
        READWRITE(nBillMaturityHeight);
        READWRITE(nPrevLoanBookFace);
        READWRITE(nPrevLoanWtMatHi);
        READWRITE(nPrevLoanWtMatLo);
    }
};

/** HCLAIM: the owning house takes the escrow on default. The house quorum
 * REPLACES the single holder signature - the custody key alone must never direct
 * the escrow payout, nor take a bill out of the book. */
struct BillHClaim {
    uint32_t nBillID;                                     // LEADING
    uint32_t nOwnerHouseID;                               // == bill.nOwnerHouseID (slot key)
    CAmount amountFace;
    uint32_t nBillMaturityHeight;
    uint64_t nPrevLoanBookFace;
    uint64_t nPrevLoanWtMatHi;
    uint64_t nPrevLoanWtMatLo;
    std::vector<uint32_t> vApproverIndex;                 // strictly ascending
    std::vector<std::vector<unsigned char>> vApproverSig; // M-of-N over BillClaimSigHash

    BillHClaim() : nBillID(0), nOwnerHouseID(0), amountFace(0), nBillMaturityHeight(0),
                   nPrevLoanBookFace(0), nPrevLoanWtMatHi(0), nPrevLoanWtMatLo(0) {}

    ADD_SERIALIZE_METHODS

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        READWRITE(nBillID);
        READWRITE(nOwnerHouseID);
        READWRITE(amountFace);
        READWRITE(nBillMaturityHeight);
        READWRITE(nPrevLoanBookFace);
        READWRITE(nPrevLoanWtMatHi);
        READWRITE(nPrevLoanWtMatLo);
        READWRITE(vApproverIndex);
        READWRITE(vApproverSig);
    }
};

/** Round-1 blob of the discount ceremony: the SELLER's offer, carried
 * out-of-band to the buying house. UNSIGNED and advisory, exactly like
 * SettleProposalV1 - and for the same reason. The shared digest
 * (CreditTxSigHash) binds the whole transaction, so no party can sign until it is
 * complete, and the house is the only side able to complete it. The seller's
 * protection is therefore not in this blob at all: it is that round 3
 * re-verifies every term against the chain before it signs anything.
 *
 * It is a wallet-layer message and never touches consensus - nothing here is
 * serialized into a transaction. outTitle is carried so the house need not trust
 * its own view of who holds the bill, and is re-checked against the record. */
struct DiscountProposalV1 {
    uint8_t nVersion;                             // = 1
    uint32_t nBillID;
    uint32_t nHouseID;                            // the house asked to buy
    CAmount amountPrice;                          // note-units offered; 0 < price <= face
    std::vector<unsigned char> vchSellerPubKey;   // == bill.vchHolderPubKey
    COutPoint outTitle;                           // == bill.outTitle
    uint32_t nExpiryHeight;

    DiscountProposalV1() : nVersion(1), nBillID(0), nHouseID(0), amountPrice(0),
                           nExpiryHeight(0) {}

    ADD_SERIALIZE_METHODS

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        READWRITE(nVersion);
        READWRITE(nBillID);
        READWRITE(nHouseID);
        READWRITE(amountPrice);
        READWRITE(vchSellerPubKey);
        READWRITE(outTitle);
        READWRITE(nExpiryHeight);
    }
};

/** bill_id = single sha256 of the encrypted body. */
uint256 BillIDFromBody(const std::vector<unsigned char>& vchBody);

//
// Domain-separated signature messages. The legacy input sighash does not
// cover v11 trailer fields, so every payload field a party relies on MUST be
// bound by one of these payload-level signatures.
//
uint256 BillIssueSigHash(const uint256& billID, const CAmount& amount, const CAmount& amountEscrow, uint32_t nMaturityHeight, uint32_t nGraceBlocks, const std::vector<unsigned char>& vchDrawerPubKey, const std::vector<unsigned char>& vchAcceptorPubKey, const std::vector<unsigned char>& vchHolderPubKey, uint32_t nRefHouseID, const uint256& refHouseCanonical);
/** An ISSUE with an expiry (from the family rules' switch): BillIssueSigHash's fields and nExpiryHeight, under its own
 *  domain ("FreeBankBill/issue/v2"), so a signature over one is never valid as the other. */
uint256 BillIssueSigHashV2(const uint256& billID, const CAmount& amount, const CAmount& amountEscrow,
                           uint32_t nMaturityHeight, uint32_t nGraceBlocks,
                           const std::vector<unsigned char>& vchDrawerPubKey,
                           const std::vector<unsigned char>& vchAcceptorPubKey,
                           const std::vector<unsigned char>& vchHolderPubKey, uint32_t nRefHouseID,
                           const uint256& refHouseCanonical, uint32_t nExpiryHeight);
/** The digest an ISSUE's drawer and acceptor sign: V2 with an expiry, else the original. */
uint256 BillIssueDigest(const BillIssue& issue, const uint256& billID, const CAmount& amountEscrow,
                        const uint256& refHouseCanonical);
/** The link also binds its endorser and its index in the chain (the bill's vEndorsement.size() when it is
 *  appended). RECOURSE appends no link, so with (bill, to, height) alone the endorsee of a link whose endorser later
 *  paid recourse could replay that link within BILL_ENDORSE_HEIGHT_SLACK and take the bill back. The chain stays
 *  verifiable from CBill alone: link j's index is j. */
uint256 BillEndorseSigHash(const uint256& billID, const std::vector<unsigned char>& vchFrom,
                           const std::vector<unsigned char>& vchTo, uint32_t nAtHeight, uint32_t nLinkIndex);

// Retire / claim spend the escrow coin with an EMPTY scriptSig, so nothing
// else pins the transaction's outputs - these signatures bind every output
// (BillHashOutputs, through CreditTxSigHash) or a miner could replay them into a
// transaction paying itself.
uint256 BillHashOutputs(const CTransaction& tx);
/** nRateNamed is part of the digest ops 3 RETIRE and 7 HRETIRE sign. */
/** A hash of every input (prevout, nSequence) and nLockTime, so a bill op's payload signature fixes the whole
 *  transaction even when no input carries a signature (an escrow-only CLAIM, HCLAIM, HRETIRE or HRETIRE_ESCROW). */
uint256 BillTxBindingHash(const CTransaction& tx);
uint256 BillRetireSigHash(const CTransaction& tx, const uint256& billID, bool fHouseHeld);   // CreditTxSigHash
/** Op 8 (fHouseHeld) binds the holding house's permanent id with the bill's; op 4 names none. */
uint256 BillClaimSigHash(const CTransaction& tx, const uint256& billID, bool fHouseHeld,
                         const uint256& houseID = uint256());    // CreditTxSigHash

/** SHA256d over every input outpoint of tx. No bill digest calls it:
 * CreditTxSigHash binds every prevout itself (BillTxBindingHash). */
uint256 BillHashPrevouts(const CTransaction& tx);

//
// The digests of ops 5, 6, 9 and 10: CreditTxSigHash under each op's own domain - the whole
// transaction with the payload's signature and approver-index fields stripped,
// so signatures can land after transaction assembly. One shared digest per op
// carries every authority: for DISCOUNT the house quorum signs it and the seller
// signs a digest taken over it, so neither side can alter any term after the
// other signs.
//
uint256 BillDiscountSigHash(const CTransaction& tx, const uint256& billID, const uint256& houseID);   // + the house
/** The DISCOUNT seller's digest: the shared one plus the link's height and signature. The binding strips those two
 * (the seller sets them in round 3, after the house signed), so without them a link pair the seller published in one
 * attempt could be pasted into another attempt with no key. */
uint256 BillDiscountSellerSigHash(const uint256& sighashDiscount, const BillEndorsement& link);
uint256 BillRecourseSigHash(const CTransaction& tx, const uint256& billID);   // CreditTxSigHash
uint256 BillHRetireNotesSigHash(const CTransaction& tx, const uint256& billID);   // CreditTxSigHash
/** Op 10's digest: op 9's fields under its own tag, so neither op's signature verifies as the other's. */
uint256 BillHRetireEscrowSigHash(const CTransaction& tx, const uint256& billID);   // CreditTxSigHash

/** The escrow output script: <bill_id> OP_DROP OP_TRUE - open at script
 * layer, locked by the consensus spend rules on fBillEscrow coins. */
CScript BillEscrowScript(const uint256& billID);
bool IsBillEscrowScript(const CScript& script);

/** P2PKH script for a compressed pubkey (payments to holder / title outputs). */
CScript BillScriptForPubKey(const std::vector<unsigned char>& vchPubKey);

/** Deserialize a v11 trailer payload; false on failure or trailing bytes. */
template <typename T>
bool DecodeBillPayload(const std::vector<unsigned char>& vch, T& payload);

/** PAYLOAD-PURE tagger for a v11 output: sets fBill / fBillEscrow / fNote on
 * vout[n] and nothing else. The dense bill id is deliberately NOT set - it only
 * exists once the issuing transaction connects - so callers that have it
 * (AddCoins) overwrite it afterwards and callers that do not (the mempool view,
 * the wallet) get id 0, which fails closed.
 *
 * ONE decision point, shared by consensus tagging, the mempool view, the
 * wallet's funding skip and the wallet's note collector - the ApplyPoolCoinTags
 * discipline. Four separate enumerations of "which v11 outputs are tagged"
 * would let a discount's minted notes be offered as fee coins.
 * `bill_coin_tagger_matches_addcoins` pins the tagger against AddCoins for every
 * op and index. */
/** D-2026-11-11-3: one transaction's decoded DISCOUNT payload, for ApplyBillCoinTags called once per output
 *  (AddCoins): decoded on the first call and reused, the same result as a fresh decode. One cache, one transaction. */
struct BillTagCache {
    bool fTried = false;
    bool fOk = false;
    BillDiscount d;
};
void ApplyBillCoinTags(const CTransaction& tx, uint32_t n, Coin& coin, BillTagCache* pCache = nullptr);
/** The DISCOUNT payload decodes ApplyBillCoinTags has made (tests). */
uint64_t BillTagDecodesForTest();

/** Context-free checks for a v11 transaction (shape, sizes, payload
 * signatures). Called from CheckTransaction. */
bool CheckBillTransactionShape(const CTransaction& tx, CValidationState& state);

/** Sum of tx outputs paying P2PKH(vchPubKey). */
CAmount BillValuePaidTo(const CTransaction& tx, const std::vector<unsigned char>& vchPubKey);

/** The consensus fee floor for an endorsement making the chain nLen long.
 * PROVISIONAL: base fee doubles per endorsement past the soft cap. */
CAmount BillEndorseFeeFloor(size_t nLen);

#endif // BITCOIN_BILL_H
