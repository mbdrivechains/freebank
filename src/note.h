// Copyright (c) 2016 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_NOTE_H
#define BITCOIN_NOTE_H

#include <amount.h>
#include <consensus/params.h>
#include <house.h>            // AttestProof (the reserve proof a MINT carries)
#include <issued.h>           // DemandTokenChoice (draft 4 A)
#include <pubkey.h>
#include <primitives/transaction.h>
#include <script/script.h>
#include <serialize.h>
#include <uint256.h>

#include <string>
#include <vector>

class CValidationState;
class Coin;

//
// Notes - the per-house named credit asset.
//
// A note is a CREDIT CLAIM, not a locked coin. A house mints note-units against
// its counted capital (CapitalCapUnits: its escrow at a ramped multiple, less
// what it owes outside notes) and its till (TillCapUnits), so notes are NOT
// 100%-reserved - they cannot be modelled as colored sats (that would force a
// full reserve and defeat fractional credit). Instead each note UTXO carries
// its claim `nNoteUnits` as a SEPARATE coin field and holds only a dust
// base-value; minting creates claims (tracked in CHouse.nMintedUnits), never
// base-coin, and redemption pays real base-coin from the house's own reserves.
// Structurally this is the Bills model (dust UTXO + separate amount) made
// fungible and divisible.
//
// One note-unit is one mg of gold, paid in sECX at the house's own rate
// (houserate.h). Full transparency; holder identity = pubkey pseudonym.
//
// All constants PROVISIONAL - revisit before real value.
//

// Note operations carried by TRANSACTION_NOTE_VERSION transactions
static const uint8_t NOTE_OP_MINT     = 1;
static const uint8_t NOTE_OP_TRANSFER = 2;
static const uint8_t NOTE_OP_REDEEM   = 3;
// D-2026-10-08-1: the on-chain record of a house's Chaumian tokens. LOCK is the
// MINT RECORD (notes leave circulation into the house's token backing), UNLOCK
// the BURN RECORD (backing returns to note coins when tokens are redeemed).
// Rules: docs-local/MINT_RECORD_SPEC.md.
static const uint8_t NOTE_OP_LOCK     = 4;
static const uint8_t NOTE_OP_UNLOCK   = 5;
// The insolvency waterfall: holder claims pro-rata from the escrow pot
static const uint8_t NOTE_OP_CLAIM    = 6;
// The option clause: the holder LODGES A DEMAND, which starts their interest
// clock at the scheduled rate (DeferInterestBpsAt; the modes at NoteDemand).
static const uint8_t NOTE_OP_DEMAND   = 7;
// A holder whose PRE-AUTHORISED demand has gone undischarged
// for HOUSE_DEMAND_WINDOW protests, putting the house on the stress cascade.
static const uint8_t NOTE_OP_PROTEST  = 8;
// (9-12 are the token holders' claim, token.h.)
// D-2026-11-07-1 (GOLD_B.md §4): the swap - a demand for gold tokens in kind, settled by a hash lock nobody judges.
// SWAP: the holder hands in >= 10 g of a house's notes against hash H, naming a charter token and an Ethereum address;
// the notes leave circulation and become the house's pending-swap liability. SWAP_DONE: anyone reveals s with
// sha256(s) = H before the deadline (72 h of active time): the house delivered (the payee revealed s claiming the gold
// tokens), the liability ends. SWAP_PAY: anyone pays it in sECX - before the deadline at the bid at the demand, after
// it at the lower of that and the bid then (a shortfall in grams is recorded for the waterfall). SWAP_PROTEST: unpaid a
// day after the deadline, anyone protests it, as an unpaid formal demand (the stress cascade). A failed swap is never a
// protest by itself: the chain can't tell "never locked" from "never claimed".
static const uint8_t NOTE_OP_SWAP          = 13;
static const uint8_t NOTE_OP_SWAP_DONE     = 14;
static const uint8_t NOTE_OP_SWAP_PAY      = 15;
static const uint8_t NOTE_OP_SWAP_PROTEST  = 16;
// SWAP_EXPIRE: at or after the deadline, anyone fixes the failed swap's rate - the house's bid then (fixed at T_f,
// so the house can't pick a lower bid by choosing when to pay). Any later swap op fixes it too if unset.
static const uint8_t NOTE_OP_SWAP_EXPIRE   = 17;
// SWAP_CLAIM (GOLD_B.md §6, the waterfall): at a failed house, a pending swap (its notes left circulation, the house still
// owes them) or a shortfall paid within the lapse before failure claims at the noteholders' rank - exactly its pro-rata
// entitlement, from the escrow pot, to the swap's payout script. Anyone may post it: the amount is fixed, so no grief.
static const uint8_t NOTE_OP_SWAP_CLAIM    = 18;
inline bool IsNoteSwapOp(uint8_t nOp) { return nOp >= NOTE_OP_SWAP && nOp <= NOTE_OP_SWAP_CLAIM; }
// D-2026-12-24-4 (switch-on): at a failed house a holder registers a claim (FailedClaimRegister, token.h), burning its
// notes of the house; a later COLLECT pays registered claims from the escrow. No house slot: any number register in a
// block, and their count is added to the house at the block's end.
static const uint8_t NOTE_OP_CLAIM_REGISTER  = 19;
// D-2026-12-24-4: anyone pays up to 100 registered claims of one failed house (FailedClaimCollect, token.h) from its
// escrow, at the snapshot's fixed amounts. Takes the house's slot; reads only confirmed claim records.
static const uint8_t NOTE_OP_CLAIM_COLLECT   = 20;
static const uint64_t NOTE_SWAP_MIN_MG = 10000;   // the smallest swap: 10 g (an Ethereum delivery costs gas)
// From the family rules' switch a demanded note payment of at least 1 g rounds its interest up and the spread it bears
// down; a smaller one the other way (NoteDemandRoundsUp). A pre-authorised demand under 1 g is a single coin.
static const uint64_t NOTE_DEMAND_ROUND_UP_MIN_MG = 1000;

// PRE-AUTH MARKER: the HIGH BIT of the coin's nDemandHeight, NOT a new Coin
// field. A new bool would change the Coin serialization => a disk-format bump
// => a one-time -reindex on every datadir. The high bit costs a mask at the
// read sites and is safe for ~40k years of heights.
//
// A pre-auth demanded coin is one whose holder has signed a STANDING
// redemption authorisation, so the house can discharge it UNILATERALLY. That
// is what makes the protest teeth just: "the demand went stale" can then only
// mean the house chose not to pay.
static const uint32_t NOTE_DEMAND_PREAUTH_BIT = 0x80000000;
// The PROTESTED marker, stamped by NOTE_OP_PROTEST onto the re-issued coins.
// It exists because the protest counter (nProtestOpen) needs an EXACT decrement: CHouse
// carries only {count, oldest height}, so without a per-coin marker consensus
// could not tell whether a discharged demand was among the PROTESTED ones -
// the decrement would be a heuristic, and a heuristic on the insolvency clock
// is a hole. With the marker: discharge of a marked coin decrements, discharge
// of an unmarked pre-auth coin does not, and a second protest of a marked coin
// is idempotence-rejected for free. Same no-format-bump class as the pre-auth
// bit; plain heights stay safe below 2^29, the queue bit below (~10k years at
// 10 minutes).
static const uint32_t NOTE_DEMAND_PROTESTED_BIT = 0x40000000;
// D-2026-10-02-1: the QUEUE marker. A pre-auth demand normally starts accruing
// at window LAPSE ("pay in a week and it costs you par"). A pre-auth demand filed while the house is SUSPENDED is
// the option clause's queue instead - the holder is forced to wait - so it
// accrues from the demand itself, like a plain demand. The house record keeps
// only the latest episode's heights, so at payment time consensus cannot tell
// whether an old demand was filed during a suspension: the coin carries it.
// Set by AddCoins from the payload (NOTE_DEMAND_MODE_PREAUTH_QUEUE), preserved
// by every re-issue that copies the tag. Plain demands never carry it: they
// only exist at Deferred, so a plain tag is a queue tag by construction.
// Same no-format-bump class as the bits above; heights stay safe below 2^29.
static const uint32_t NOTE_DEMAND_QUEUE_BIT = 0x20000000;
static const uint32_t NOTE_DEMAND_TAG_BITS = NOTE_DEMAND_PREAUTH_BIT | NOTE_DEMAND_PROTESTED_BIT |
                                             NOTE_DEMAND_QUEUE_BIT;
// NoteDemand::fPreAuth values.
static const uint8_t NOTE_DEMAND_MODE_PLAIN = 0;          // Deferred only; holder-signed redeem only
static const uint8_t NOTE_DEMAND_MODE_PREAUTH = 1;        // the formal demand, Open/Stressed only
static const uint8_t NOTE_DEMAND_MODE_PREAUTH_QUEUE = 2;  // pre-auth filed at Deferred, or an upgrade of a plain one
// Draft 4 A (D-2026-12-23-3), from the gold and USD switch: modes 1 and 2 with the holder's token choice
// (NoteDemand::choice, serialized only for these two, so a mode 0-2 payload keeps its bytes). Each is its base mode in
// every other rule (status, tag, custody). A choice rides only a fresh demand: an upgrade must be mode 2 (tx_verify).
static const uint8_t NOTE_DEMAND_MODE_PREAUTH_CHOICE = 3;
static const uint8_t NOTE_DEMAND_MODE_PREAUTH_QUEUE_CHOICE = 4;
inline bool NoteDemandModeHasChoice(uint8_t nMode)
{
    return nMode == NOTE_DEMAND_MODE_PREAUTH_CHOICE || nMode == NOTE_DEMAND_MODE_PREAUTH_QUEUE_CHOICE;
}
/** The mode a demand is in every rule but the choice: 3 is 1, 4 is 2, the others themselves. */
inline uint8_t NoteDemandBaseMode(uint8_t nMode)
{
    if (nMode == NOTE_DEMAND_MODE_PREAUTH_CHOICE)
        return NOTE_DEMAND_MODE_PREAUTH;
    if (nMode == NOTE_DEMAND_MODE_PREAUTH_QUEUE_CHOICE)
        return NOTE_DEMAND_MODE_PREAUTH_QUEUE;
    return nMode;
}
// CONSENSUS CUSTODY. The house must be able to discharge a pre-auth demand
// UNILATERALLY, but note coins are real P2PKH: the house cannot produce the
// holder's scriptSig, so a pre-auth demand's re-issued coins CANNOT stay on the
// holder's P2PKH. They move onto a CUSTODY script instead - the escrow family
// (<push> OP_DROP OP_TRUE), script-level open, protected entirely by the
// consensus layers: the tx_verify holder pin (the embedded keyid), the
// contextual pre-auth digest, and the discharge floor. No script check is
// skipped in CheckInputs, and the demand's meaning is literal on-chain - the
// holder relinquished unilateral control the moment they signed the pre-auth.
// The holder's remaining rights (protest; voluntary redeem; insolvency claim)
// are all exercised through payload signatures, which never needed the
// scriptSig.
inline bool NoteDemandIsPreAuth(uint32_t nTag) { return (nTag & NOTE_DEMAND_PREAUTH_BIT) != 0; }
inline bool NoteDemandIsProtested(uint32_t nTag) { return (nTag & NOTE_DEMAND_PROTESTED_BIT) != 0; }
inline bool NoteDemandIsQueue(uint32_t nTag) { return (nTag & NOTE_DEMAND_QUEUE_BIT) != 0; }
inline uint32_t NoteDemandHeightOf(uint32_t nTag) { return nTag & ~NOTE_DEMAND_TAG_BITS; }
// True when interest runs from the demand height (the option clause's queue):
// every plain demand, and a pre-auth demand carrying the queue marker. Only a
// formal demand (pre-auth, filed at Open/Stressed) starts at window lapse.
inline bool NoteDemandAccruesFromDemand(uint32_t nTag)
{
    return !NoteDemandIsPreAuth(nTag) || NoteDemandIsQueue(nTag);
}
inline uint32_t NoteDemandTag(uint32_t nHeight, uint8_t nModeIn)
{
    const uint8_t nMode = NoteDemandBaseMode(nModeIn);   // a choice demand is tagged as its base mode
    if (nMode == NOTE_DEMAND_MODE_PREAUTH)
        return nHeight | NOTE_DEMAND_PREAUTH_BIT;
    if (nMode == NOTE_DEMAND_MODE_PREAUTH_QUEUE)
        return nHeight | NOTE_DEMAND_PREAUTH_BIT | NOTE_DEMAND_QUEUE_BIT;
    return nHeight;
}

// Dust base-value each note UTXO carries (it holds the claim, not value).
static const CAmount NOTE_DUST_VALUE = 1000;

// Bound on a pre-auth payout script. Standard scripts are well under this
// (P2PKH 25, P2WSH 34, a large bare multisig ~200); the cap exists so a demand
// cannot carry an unbounded blob that every discharge must then compare.
static const size_t MAX_NOTE_PAYOUT_SCRIPT = 256;

// Max note outputs per MINT/TRANSFER (bounds payload + per-tx loops). PROVISIONAL.
static const size_t MAX_NOTE_OUTPUTS = 100;

/** MINT: a house mints note-units to holders. vout[0..vUnits.size()-1] are the
 * new note coins (P2PKH to holders), each carrying vUnits[i] claim units and
 * NOTE_DUST_VALUE sats (funded by the house). Approved by the house M-of-N over
 * the mint sighash (NoteMintSigHash: the whole transaction and the house's
 * permanent id). Caps: notes + deposits + sum(vUnits) <= CapitalCapUnits, and
 * notes + sum(vUnits) <= TillCapUnits (the till the reserve proofs show). */
struct NoteMint {
    uint32_t nHouseID;
    std::vector<uint64_t> vUnits;                         // parallel to the note outputs
    // The till gate: the mint proves its liquid reserves are still unspent AT
    // MINT TIME, rather than the cap trusting a stored attestation snapshot the
    // house could have spent. Same proof primitive as HOUSE_OP_ATTEST: declared
    // outpoints + per-coin sigs over a recency challenge at nAsOfHeight. The
    // till cap (TillCapUnits) uses the freshly-proven sum; no proofs, a till of 0.
    uint32_t nAsOfHeight;
    std::vector<AttestProof> vReserveProofs;              // <= MAX_ATTEST_PROOFS
    std::vector<uint32_t> vApproverIndex;                 // strictly ascending
    std::vector<std::vector<unsigned char>> vApproverSig;

    NoteMint() : nHouseID(0), nAsOfHeight(0) {}

    ADD_SERIALIZE_METHODS

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        READWRITE(nHouseID);
        READWRITE(vUnits);
        READWRITE(nAsOfHeight);
        READWRITE(vReserveProofs);
        READWRITE(vApproverIndex);
        READWRITE(vApproverSig);
    }
};

/** TRANSFER: the current holder (single sender) spends note coin(s) of one
 * house and re-issues note coin(s) to new holders at vout[0..vUnits.size()-1].
 * Conserves sum(in units) == sum(vUnits). Authorized by the sender's signature
 * over the whole transaction (NoteTransferSigHash) - which is what binds the
 * trailer payload the legacy input sighash does NOT cover. */
struct NoteTransfer {
    uint32_t nHouseID;
    std::vector<uint64_t> vUnits;                         // parallel to the note outputs
    // The demand height carried by the notes being moved (0 = undemanded).
    // A DEMANDED note stays TRANSFERABLE and keeps its clock: consensus
    // requires every spent note input to carry exactly this height, and tags
    // the new outputs with it. That is what gives a queued holder a secondary
    // exit - sell at a market discount - rather than being trapped for the
    // whole window, and it is the only thing the record says legitimises a
    // private suspension (a suspension AT PAR is what it calls the crime).
    uint32_t nDemandHeight;
    std::vector<unsigned char> vchSenderPubKey;           // must hash to every spent note input
    std::vector<unsigned char> vchSenderSig;

    NoteTransfer() : nHouseID(0), nDemandHeight(0) {}

    ADD_SERIALIZE_METHODS

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        READWRITE(nHouseID);
        READWRITE(vUnits);
        READWRITE(nDemandHeight);
        READWRITE(vchSenderPubKey);
        READWRITE(vchSenderSig);
    }
};

/** DEMAND: the holder presents their notes for payment. The notes are NOT
 * surrendered - they are re-issued to the same holder (a pre-auth demand: onto
 * the holder's custody script), now stamped with the demand height, so
 * interest runs from the date of demand (the historical rule: "5% per annum
 * from the date of demand"; a formal demand's from window lapse). A plain
 * demand is valid ONLY at effective Deferred; at Open or Stressed only a
 * pre-authorised one (fPreAuth, below), and once Insolvent the pro-rata
 * waterfall replaces redemption entirely. Changes no house state -
 * outstanding units are unchanged (a demanded note is still a liability, and if
 * it left nMintedUnits the wind-down and escrow-reclaim gates would open under
 * the queued holders' feet). */
struct NoteDemand {
    uint32_t nHouseID;
    std::vector<uint64_t> vUnits;                         // parallel to the re-issued note outputs
    std::vector<unsigned char> vchHolderPubKey;           // must hash to every spent note input
    std::vector<unsigned char> vchHolderSig;
    // ---- the PRE-AUTHORISED mode ---------------------------------------------
    // Non-zero => this demand carries a standing redemption authorisation so the
    // house can discharge it ALONE. Values (NOTE_DEMAND_MODE_*):
    //   0 plain        - Deferred only; only the holder can redeem it.
    //   1 pre-auth     - the formal demand; Open/Stressed only, accrues from
    //                    window lapse.
    //   2 pre-auth queue - D-2026-10-02-1: a pre-auth demand filed
    //                    at Deferred, or an upgrade of a plain one; accrues
    //                    from the demand, and the house can pay it alone, so it
    //                    can always end the interest by paying.
    uint8_t fPreAuth;
    // UPGRADE ONLY (a plain demand re-filed as mode 2): the height the spent notes already carry, so the clock
    // is PRESERVED rather than reset. 0 on a fresh demand (AddCoins then stamps
    // the connect height). It lives in the PAYLOAD for the same reason
    // NoteTransfer::nDemandHeight does - AddCoins is self-contained, so connect
    // and rollforward tag identically with nothing threaded through; tx_verify
    // forces this to equal the spent coins' height, so a lie here cannot mint
    // or destroy an interest claim.
    uint32_t nPriorDemandHeight;
    // The script the discharge must pay. Bound by vchPreAuthSig, which is a
    // SEPARATE digest from vchHolderSig (NotePreAuthSigHash - domain-separated,
    // never a NoteDemandSigHash reuse), because the two authorise different
    // things: one the re-issue, one a future payout the holder will not be
    // present to sign.
    std::vector<unsigned char> vchPayoutScript;
    std::vector<unsigned char> vchPreAuthSig;
    // Modes 3 and 4 only (draft 4 A): the token kind the holder asks for and the charter tokens it accepts. In the
    // demand id and the pre-auth digest (NoteDemandId, NotePreAuthSigHash).
    DemandTokenChoice choice;
    // D-2026-12-23-9, every mode from the gold and USD switch (never before it): S, the height whose bid the holder saw.
    // The demand confirms only at S <= h <= S + 11 (issued.h DEMAND_PRICE_WINDOW_BLOCKS). A trailer
    // (SerBidHeightTrailer), in the demand id when present (so in the pre-auth digest, which signs the id) and in the
    // holder's NoteDemandSigHash; 0 is none.
    uint32_t nBidHeight;

    NoteDemand() : nHouseID(0), fPreAuth(0), nPriorDemandHeight(0), nBidHeight(0) {}

    ADD_SERIALIZE_METHODS

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        READWRITE(nHouseID);
        READWRITE(vUnits);
        READWRITE(vchHolderPubKey);
        READWRITE(vchHolderSig);
        READWRITE(fPreAuth);
        READWRITE(nPriorDemandHeight);
        READWRITE(vchPayoutScript);
        READWRITE(vchPreAuthSig);
        if (NoteDemandModeHasChoice(fPreAuth))   // the mode is read first: the choice follows from it, never the size
            READWRITE(choice);
        SerBidHeightTrailer(s, nBidHeight, ser_action);
    }
};

/** PROTEST (op 8): the holder of a PRE-AUTHORISED demand that
 * has sat undischarged for HOUSE_DEMAND_WINDOW blocks puts the house onto the
 * stress cascade. The demanded notes are spent and re-issued UNCHANGED (the
 * DEMAND idiom) - conservation exact - which both proves standing (only the
 * demand's holder can spend them) and keeps the op self-contained.
 *
 * Effects on CHouse: nProtestOpen++ (a COUNTER - see house.h), nProtestHeight
 * takes the earliest live value, nProtestDemandHeight the oldest protested
 * demand. From there NOTHING NEW IS NEEDED: the third stress origin makes the
 * house effectively Stressed, which prices exits through brassage, drops
 * par-eligibility, blocks discounting and minting, and expires into Insolvent
 * and the waterfall if the house still will not pay.
 *
 * The priors ride in the payload and must equal the house record at connect,
 * so a replayed or displaced protest fails. */
struct NoteProtest {
    uint32_t nHouseID;
    std::vector<uint64_t> vUnits;                         // parallel to the re-issued note outputs
    std::vector<unsigned char> vchHolderPubKey;           // must hash to every spent note input
    std::vector<unsigned char> vchHolderSig;
    // The tag the spent notes carry (height WITH the pre-auth bit), re-stamped
    // unchanged onto the re-issued outputs. In the payload for AddCoins'
    // self-containment; tx_verify forces it to match the spent coins.
    uint32_t nDemandTag;
    // priors (must match the house record at connect)
    uint32_t nPrevProtestOpen;
    uint32_t nPrevProtestHeight;
    uint32_t nPrevProtestDemandHeight;

    NoteProtest() : nHouseID(0), nDemandTag(0), nPrevProtestOpen(0),
                    nPrevProtestHeight(0), nPrevProtestDemandHeight(0) {}

    ADD_SERIALIZE_METHODS

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        READWRITE(nHouseID);
        READWRITE(vUnits);
        READWRITE(vchHolderPubKey);
        READWRITE(vchHolderSig);
        READWRITE(nDemandTag);
        READWRITE(nPrevProtestOpen);
        READWRITE(nPrevProtestHeight);
        READWRITE(nPrevProtestDemandHeight);
    }
};

/** LOCK (the token MINT RECORD): the holder hands note coin(s) of one
 * house to that house's token backing; the house's Chaumian mint signs the same
 * amount of bearer tokens off-chain. The spent notes leave circulation:
 * CHouse.nTokenUnits += nUnits, nMintedUnits unchanged (a token is the same
 * liability as the note it replaces). vout[0..vChangeUnits.size()-1] are change
 * notes back to the holder's own P2PKH (tx_verify), so any amount can be locked
 * in one tx. Approved by BOTH the holder and the house's M-of-N over
 * NoteLockSigHash (the whole transaction and the house's permanent id).
 * Refused for a members-only house (tokens are bearer) and at an effectively
 * Deferred / Insolvent / wound-down house; only undemanded P2PKH notes. */
struct NoteLock {
    uint32_t nHouseID;                                    // leading - guard convention
    uint64_t nUnits;                                      // units moved into the token backing
    std::vector<uint64_t> vChangeUnits;                   // parallel to the change note outputs (may be empty)
    std::vector<unsigned char> vchHolderPubKey;           // must hash to every spent note input
    std::vector<unsigned char> vchHolderSig;
    std::vector<uint32_t> vApproverIndex;                 // strictly ascending
    std::vector<std::vector<unsigned char>> vApproverSig;

    NoteLock() : nHouseID(0), nUnits(0) {}

    ADD_SERIALIZE_METHODS

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        READWRITE(nHouseID);
        READWRITE(nUnits);
        READWRITE(vChangeUnits);
        READWRITE(vchHolderPubKey);
        READWRITE(vchHolderSig);
        READWRITE(vApproverIndex);
        READWRITE(vApproverSig);
    }
};

/** UNLOCK (the token BURN RECORD): the house releases backing into new
 * note coins when its mint burns redeemed tokens. vout[0..vUnits.size()-1] are
 * the note coins (the MINT output shape) to whoever redeemed. Spends no notes.
 * Rule: sum(vUnits) <= CHouse.nTokenUnits - a burn can never exceed what was
 * minted, so tokens a mint over-issued off-chain can never be cashed against the
 * backing. CHouse.nTokenUnits -= sum, nMintedUnits unchanged. Approved by the
 * house's M-of-N over NoteUnlockSigHash. Refused while the house is suspended
 * or insolvent (bad-note-unlock-house-status): a failed house's token holders
 * claim instead (TOKEN_CLAIM_DESIGN.md). */
struct NoteUnlock {
    uint32_t nHouseID;                                    // leading - guard convention
    std::vector<uint64_t> vUnits;                         // parallel to the note outputs
    std::vector<uint32_t> vApproverIndex;                 // strictly ascending
    std::vector<std::vector<unsigned char>> vApproverSig;

    NoteUnlock() : nHouseID(0) {}

    ADD_SERIALIZE_METHODS

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        READWRITE(nHouseID);
        READWRITE(vUnits);
        READWRITE(vApproverIndex);
        READWRITE(vApproverSig);
    }
};

/** One demand a pre-auth discharge retires: that demand's standing authorisation, re-supplied verbatim from its DEMAND.
 *  vchPreAuthSig is verified over NotePreAuthSigHash(house, vPreAuthUnits, vchPayoutScript, demandId) against
 *  vchHolderPubKey. The coins it burns are the ones whose custody script carries demandId and this key's keyid
 *  (tx_verify). vPreAuthUnits is re-supplied because the digest binds the VECTOR, which cannot be rebuilt from an
 *  unordered burned-coin set; consensus burns at most its sum, so a lie cannot change what is owed. */
struct NoteDischargeEntry {
    uint256 demandId;                                     // the id its burned coins' custody scripts carry
    std::vector<unsigned char> vchHolderPubKey;           // the key the custody scripts pin; the pre-auth signer
    std::vector<uint64_t> vPreAuthUnits;
    std::vector<unsigned char> vchPayoutScript;           // paid at this entry's own output (NoteDischargePayoutVout)
    std::vector<unsigned char> vchPreAuthSig;

    ADD_SERIALIZE_METHODS

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        READWRITE(demandId);
        READWRITE(vchHolderPubKey);
        READWRITE(vPreAuthUnits);
        READWRITE(vchPayoutScript);
        READWRITE(vchPreAuthSig);
    }
};

/** NoteRedeem::fPreAuthDischarge values: 0 a holder-signed redeem, 1 the house-alone discharge, 2 the discharge with
 *  each entry's token choice restated (from the gold and USD switch). */
static const uint8_t NOTE_DISCHARGE_PREAUTH = 1;
static const uint8_t NOTE_DISCHARGE_CHOICE = 2;

/** The most demands one discharge retires (D-2026-12-18-1). A house can change its state once a block and holders
 *  can file any number of demands, so with one demand per discharge a backlog lapses. 400 entries of the smallest
 *  demand (one coin, a P2PKH payout) fill about the standard transaction weight, so the house's batch always relays. */
static const size_t MAX_NOTE_DISCHARGE_ENTRIES = 400;

/** Where a discharge pays entry i: vout[0] for the first, then on past the brassage output when there is one (vout[1]
 *  stays the spread for every REDEEM). Each entry has its own output, so no output meets two floors. */
inline size_t NoteDischargePayoutVout(size_t i, bool fBrassage) { return (i == 0 || !fBrassage) ? i : i + 1; }

/** REDEEM: the holder burns note coin(s) of one house (U units total) and is
 * paid base-coin. Holder protection is by SIGNATURE, not a consensus payout
 * floor: the holder signs the whole transaction (NoteRedeemSigHash) AND supplies the P2PKH
 * scriptSig for every burned note input (SIGHASH_ALL) - both bind the exact
 * output set, so the holder never surrenders notes without endorsing the payout
 * they receive. The house funds the payout from its own key-signed base-coin
 * inputs. Consensus does NOT enforce a >= U floor on undemanded notes;
 * demanded notes have one (U + interest - spread). nMintedUnits -= U. */
struct NoteRedeem {
    uint32_t nHouseID;
    // 1 -> vout[1] is the DYNAMIC BRASSAGE output: the redemption spread, paid
    // into the house's escrow pot. Required whenever the house owes a spread
    // (GoldBrassageAmount: Stressed or Deferred, the till below its floor); forbidden when the spread is zero (an
    // untracked escrow-script output would enter the UTXO set anyone-can-spend).
    uint8_t fBrassage;
    // The plain form: the holder's key (must hash to every spent note input; receives the payout) and its signature
    // over the whole transaction. In a discharge, where each entry names its own holder, both are empty, or they are the
    // HOUSE'S AUTHORISATION: the house's rate key (as of the block's start) and its signature over
    // NoteDischargeHouseSigHash. Only an authorised discharge is protective in the mempool (validation.cpp
    // IsHouseSlotProtective): anyone may pay a demand, but a discharge the house didn't sign meets the house's ATTEST,
    // MINT and settles by fee instead of holding the slot against them. The key stays in the credit binding (only the
    // signature is stripped), so a relay can't strip the authorisation from the house's own discharge.
    std::vector<unsigned char> vchHolderPubKey;
    std::vector<unsigned char> vchHolderSig;
    // ---- the PRE-AUTHORISED DISCHARGE ----------------------------------------
    // 1 => the house executes standing authorisations ALONE, one per entry of vDischarge (1 to
    // MAX_NOTE_DISCHARGE_ENTRIES, demand ids strictly ascending): no holder signs this transaction. Each entry is paid
    // at least its own floor at its own output.
    // 2 (draft 4 A and G; D-2026-12-23-3), from the gold and USD switch: the same, with each entry's token choice
    // restated (vDischargeChoice) and the issued annex allowed, so the house can pay a choice demand in the tokens it
    // named. A choice demand's pre-auth verifies only with its choice restated, so only this form discharges one.
    uint8_t fPreAuthDischarge;
    std::vector<NoteDischargeEntry> vDischarge;
    // ---- the rate (GOLD_USD_SCOPE.md step 6) -----------------------------------
    // nRateNamed (D-2026-11-07-1): the house's bid in effect, which values the sECX paid. A discharge names the bid in
    // effect and pays each entry at the higher of it and the bid recorded at that entry's demand (BoundDischargeRate).
    // 0 = none: a holder-signed redemption at a house that owes no spread, which the holder's signature alone protects.
    uint64_t nRateNamed;
    // fPreAuthDischarge 2 only: entry k's choice as its DEMAND stated it (nKind 0: that demand made none), one per entry.
    std::vector<DemandTokenChoice> vDischargeChoice;

    NoteRedeem() : nHouseID(0), fBrassage(0), fPreAuthDischarge(0), nRateNamed(0) {}

    ADD_SERIALIZE_METHODS

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        READWRITE(nHouseID);
        READWRITE(fBrassage);
        READWRITE(vchHolderPubKey);
        READWRITE(vchHolderSig);
        READWRITE(fPreAuthDischarge);
        READWRITE(vDischarge);
        READWRITE(nRateNamed);
        if (fPreAuthDischarge == NOTE_DISCHARGE_CHOICE)   // the flag is read first: the choices follow from it
            READWRITE(vDischargeChoice);
    }
};

/** CLAIM: at effective-Insolvent, the holder burns note coin(s) of the house
 * (U units) and takes AT MOST its entitlement from the house's escrow coins
 * (ClaimSatsEntitlement: U*pot/units, and no more than par at the snapshot
 * price) - pot, units and price are the FIXED snapshot written by the first
 * claim (order-independent, no front-running; claims never expire, holders
 * senior forever).
 * vin = holder's note coins + house escrow coins + plain fee coins;
 * vout[0] = payout (the holder signs the exact output set); if fEscrowChange,
 * vout[1] returns escrow change to the canonical escrow script (re-tagged
 * from this self-contained payload - AddCoins/mempool/rollforward identical). */
struct NoteClaim {
    uint32_t nHouseID;                                    // leading - guard convention
    uint8_t fEscrowChange;                                // 1 -> vout[1] is escrow change
    std::vector<unsigned char> vchHolderPubKey;           // must hash to every spent note input
    std::vector<unsigned char> vchHolderSig;

    NoteClaim() : nHouseID(0), fEscrowChange(0) {}

    ADD_SERIALIZE_METHODS

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        READWRITE(nHouseID);
        READWRITE(fEscrowChange);
        READWRITE(vchHolderPubKey);
        READWRITE(vchHolderSig);
    }
};

//
// Pure helpers (note.cpp)
//

/** Note UTXO lock: standard P2PKH to the holder. Note-ness is carried by the
 * coin tag (fNote + nHouseID + nNoteUnits), never the script - so a transfer is
 * an ordinary key-spend and the tag propagates via the v13 op (Bills pattern). */
CScript NoteScriptForPubKey(const std::vector<unsigned char>& vchPubKey);

/** The 23-byte consensus-custody lock (no demand creates it: note and deposit
 * demands both use NoteDemandCustodyScript, below; IsNotePreAuthScript still
 * recognises its shape):
 *   <20-byte holder keyid> OP_DROP OP_TRUE
 * The escrow family (house.cpp:183), 20-byte push where the escrows push 32 -
 * distinguished from them by coin tags, never by script inspection. Script-
 * level open so the HOUSE can build the discharge alone; the embedded keyid
 * keeps the tx_verify holder pin byte-compare exact (protest / voluntary
 * redeem / insolvency claim all still require the HOLDER's payload signature
 * against the key this keyid pins). See the CONSENSUS CUSTODY note above
 * NoteDemandIsPreAuth for why P2PKH cannot carry a pre-auth coin. */
CScript NotePreAuthScript(const std::vector<unsigned char>& vchPubKey);
/** Either custody form: the 23-byte one above or the 57-byte demand form below (note and deposit demands). */
bool IsNotePreAuthScript(const CScript& script);

/** A pre-auth demand's custody lock carries its demand id, so the standing authorisation can be bound to that one
 *  demand:
 *   <20-byte holder keyid> OP_DROP <32-byte demand id> OP_DROP OP_TRUE
 *  The demand id is NoteDemandId(the DEMAND tx): unique, and known when the holder signs the pre-auth inside the
 *  DEMAND (its block height isn't). A PROTEST re-issue copies it; the discharge REDEEM reads it from the coins it burns.
 *  A deposit DEMAND uses the same form with its DepositDemandId. */
CScript NoteDemandCustodyScript(const std::vector<unsigned char>& vchPubKey, const uint256& demandId);
bool IsNoteDemandCustodyScript(const CScript& script);
/** The demand id a note demand's custody script carries; false for any other script. */
bool NoteCustodyDemandId(const CScript& script, uint256& demandId);
/** Does a custody script (either form) pin this holder key? */
bool NoteCustodyKeyIs(const CScript& script, const std::vector<unsigned char>& vchPubKey);
/** The same against a keyid already hashed (tx_verify hashes the payload key once per tx). */
bool NoteCustodyKeyIDIs(const CScript& script, const CKeyID& keyid);

/** SHA256d over every input outpoint of tx - part of NoteDemandId. No note
 * sighash calls it: CreditTxSigHash binds every prevout itself, so reused M-of-N
 * approver signatures cannot authorize a second, differently-funded mint. */
uint256 NoteHashPrevouts(const CTransaction& tx);

/** A pre-auth note demand's id commits to the DEMAND's payout script and unit vector as well as its inputs. With
 *  the inputs alone a replaced DEMAND over the same inputs would have the confirmed one's id, so the replaced one's
 *  pre-auth signature would discharge the confirmed demand's coins to the payout the holder had replaced. */
uint256 NoteDemandId(const CTransaction& tx, const std::vector<uint64_t>& vUnits,
                     const std::vector<unsigned char>& vchPayoutScript,
                     const DemandTokenChoice& choice = DemandTokenChoice(),   // in the preimage only when set (draft 4 A)
                     uint32_t nBidHeight = 0);   // S, in the preimage only when set (D-2026-12-23-9)

uint256 NoteMintSigHash(const CTransaction& tx, const uint256& houseID);   // CreditTxSigHash, with the house id
uint256 NoteTransferSigHash(const CTransaction& tx);   // CreditTxSigHash
uint256 NoteRedeemSigHash(const CTransaction& tx);     // CreditTxSigHash
/** What the house's rate key signs to authorise a pre-auth discharge (NoteRedeem's holder fields in a discharge): the
 *  whole transaction except the signatures, bound to the house's permanent id. */
uint256 NoteDischargeHouseSigHash(const CTransaction& tx, const uint256& houseID);
uint256 NoteClaimSigHash(const CTransaction& tx);      // CreditTxSigHash
uint256 NoteClaimRegisterSigHash(const CTransaction& tx);   // CreditTxSigHash (D-2026-12-24-4)
struct FailedClaimRegister;
/** A claim registration's context-free shape, the note and deposit forms alike (D-2026-12-24-4): the payload's fields
 *  (a holder key, a house-payable payout script of at most 34 bytes, TOKEN_CLAIM's fee terms with a house-payable
 *  relayer script, a signature's size), vout[0] a bare OP_RETURN burning at least FAILED_CLAIM_REGISTER_BURN, and no
 *  later output unspendable or a family script. fNote picks the reasons' prefix ("bad-claim-register-" or
 *  "bad-deposit-claim-register-"). */
bool CheckFailedClaimRegisterShape(const CTransaction& tx, const FailedClaimRegister& reg, bool fNote,
                                   CValidationState& state);
struct CFailedClaim;
/** What a COLLECT pays one registered claim, before the relayer's share (D-2026-12-24-4): the one-step claims' own
 *  formulas over the insolvency snapshot. A note claim: ClaimSatsEntitlement over the pot and the snapshot units, as
 *  the note CLAIM. A deposit claim: the junior pot (the pot less SeniorSatsReserved) over the snapshot principal, as the
 *  deposit CLAIM. No gold on FreeBank. 0 for any other kind. */
CAmount FailedClaimEntitlement(const CHouseHeader& house, const CFailedClaim& rec);
/** NOTE_OP_SWAP payload (leading nHouseID, the slot convention). The holder (vchHolderPubKey, owning every
 *  note input) signs NoteSwapSigHash. nRateNamed: a floor on the house's bid in effect (D-2026-11-27-2 (7)); the
 *  swap's bid at demand is the bid in effect. */
struct NoteSwap {
    uint32_t nHouseID;
    uint64_t nUnits;                          // mg handed in: the note inputs' sum, >= NOTE_SWAP_MIN_MG
    std::vector<unsigned char> vchHolderPubKey;
    std::vector<unsigned char> vchHolderSig;
    uint64_t nChainID;                        // the charter token
    std::vector<unsigned char> vchContract;   // 20 bytes
    std::vector<unsigned char> vchEthAddress; // 20 bytes: where the gold tokens are to be locked for
    uint256 hashLock;                         // H = sha256(s)
    uint64_t nRateNamed;
    std::vector<unsigned char> vchPayoutScript;   // where an sECX payment goes (SWAP_PAY)

    NoteSwap() : nHouseID(0), nUnits(0), nChainID(0), nRateNamed(0) {}

    ADD_SERIALIZE_METHODS
    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        READWRITE(nHouseID);
        READWRITE(nUnits);
        READWRITE(vchHolderPubKey);
        READWRITE(vchHolderSig);
        READWRITE(nChainID);
        READWRITE(vchContract);
        READWRITE(vchEthAddress);
        READWRITE(hashLock);
        READWRITE(nRateNamed);
        READWRITE(vchPayoutScript);
    }
};
/** NOTE_OP_SWAP_DONE: the preimage (32 bytes). Anyone may post it. */
struct NoteSwapDone {
    uint32_t nHouseID;
    uint256 hashLock;
    std::vector<unsigned char> vchPreimage;

    NoteSwapDone() : nHouseID(0) {}

    ADD_SERIALIZE_METHODS
    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        READWRITE(nHouseID);
        READWRITE(hashLock);
        READWRITE(vchPreimage);
    }
};
/** NOTE_OP_SWAP_PAY: names the house's bid in effect, which only gates freshness (exactly; from the family rules'
 *  switch, as a floor). The payment is at SwapPayRate: the swap's bid at demand, and from the deadline the lower of it
 *  and the bid at the deadline (from the rate history, not the named bid). fWasProtested restates whether the swap
 *  stood protested (connect checks it against the swap record, and lowers the house's protest count when it is set).
 *  Anyone may pay. */
struct NoteSwapPay {
    uint32_t nHouseID;
    uint256 hashLock;
    uint64_t nRateNamed;
    uint8_t fWasProtested;

    NoteSwapPay() : nHouseID(0), nRateNamed(0), fWasProtested(0) {}

    ADD_SERIALIZE_METHODS
    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        READWRITE(nHouseID);
        READWRITE(hashLock);
        READWRITE(nRateNamed);
        READWRITE(fWasProtested);
    }
};
/** NOTE_OP_SWAP_EXPIRE: fixes the swap's bid at T_f, the highest bid in effect in the window ending at the deadline
 *  (from the rate history). The named bid in effect only gates freshness (exactly; from the family rules' switch, as a
 *  floor). Anyone. */
struct NoteSwapExpire {
    uint32_t nHouseID;
    uint256 hashLock;
    uint64_t nRateNamed;

    NoteSwapExpire() : nHouseID(0), nRateNamed(0) {}

    ADD_SERIALIZE_METHODS
    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        READWRITE(nHouseID);
        READWRITE(hashLock);
        READWRITE(nRateNamed);
    }
};
/** NOTE_OP_SWAP_PROTEST: the house's protest fields before it (priors that must equal the house record, as
 *  NOTE_OP_PROTEST's). Anyone. */
struct NoteSwapProtest {
    uint32_t nHouseID;
    uint256 hashLock;
    uint32_t nPrevProtestOpen;
    uint32_t nPrevProtestHeight;
    uint32_t nPrevProtestDemandHeight;

    NoteSwapProtest() : nHouseID(0), nPrevProtestOpen(0), nPrevProtestHeight(0), nPrevProtestDemandHeight(0) {}

    ADD_SERIALIZE_METHODS
    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        READWRITE(nHouseID);
        READWRITE(hashLock);
        READWRITE(nPrevProtestOpen);
        READWRITE(nPrevProtestHeight);
        READWRITE(nPrevProtestDemandHeight);
    }
};
/** NOTE_OP_SWAP_CLAIM: vout[0] pays the swap's payout script its entitlement; fEscrowChange: vout[1] is escrow change. */
struct NoteSwapClaim {
    uint32_t nHouseID;
    uint256 hashLock;
    uint8_t fEscrowChange;
    NoteSwapClaim() : nHouseID(0), fEscrowChange(0) {}

    ADD_SERIALIZE_METHODS

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        READWRITE(nHouseID);
        READWRITE(hashLock);
        READWRITE(fEscrowChange);
    }
};
/** What the holder signs for a SWAP: the whole transaction except the signatures (CreditTxSigHash). */
uint256 NoteSwapSigHash(const CTransaction& tx);
/** The hash lock a swap op (NOTE_OP_SWAP .. NOTE_OP_SWAP_CLAIM) names, or false if tx isn't one or its payload doesn't
 *  decode. The mempool keeps at most one pooled swap op per hash lock. */
bool NoteSwapOpHashLock(const CTransaction& tx, uint256& hashLock);

uint256 NoteDemandSigHash(const CTransaction& tx);   // CreditTxSigHash
/** The STANDING authorisation. Domain-separated from every other note
 * digest because it authorises a payout the holder will not be present to sign,
 * and binds the payout SCRIPT rather than a transaction's outputs - the
 * discharge that satisfies it does not exist yet when this is signed. */
uint256 NotePreAuthSigHash(uint32_t nHouseID, const std::vector<uint64_t>& vUnits,
                           const std::vector<unsigned char>& vchPayoutScript, const uint256& demandId,
                           const DemandTokenChoice& choice = DemandTokenChoice());   // bound only when set (draft 4 A)
uint256 NoteProtestSigHash(const CTransaction& tx);  // CreditTxSigHash: it protests only the coins it spends
/** The token records. Both are CreditTxSigHash with the house's permanent id: every prevout (tx-unique: approvals
 * can't be replayed onto a second, differently-funded tx) and every output. The holder and the house's approvers
 * sign the SAME lock digest. */
uint256 NoteLockSigHash(const CTransaction& tx, const uint256& houseID);
uint256 NoteUnlockSigHash(const CTransaction& tx, const uint256& houseID);

/** The scheduled suspension-interest rate (bps/yr) at block nHeight: the last
 * step with nHeight <= the block. 0 for an empty schedule. */
uint32_t DeferInterestBpsAt(const std::vector<Consensus::DeferInterestStep>& vSchedule, uint32_t nHeight);

/** Deferral interest (the rate schedule): nUnits demanded,
 * accruing over the blocks b in [nFrom, nTo), each block at the scheduled rate
 * for b, per year of BLOCKS_PER_YEAR blocks. Simple (not compounding), per
 * block. PIECEWISE but floored ONCE: the bps*blocks products of every schedule
 * segment are summed first and the division happens at the end, so a one-step
 * schedule gives exactly units*bps*blocks/(10000*BLOCKS_PER_YEAR).
 * 128-bit intermediate; clamped to MAX_MONEY. Returns the INTEREST only. */
CAmount NoteDeferralInterest(uint64_t nUnits, uint32_t nFrom, uint32_t nTo,
                             const std::vector<Consensus::DeferInterestStep>& vSchedule);
/** The bps x blocks NoteDeferralInterest sums over [nFrom, nTo) before its one division (0 when nTo <= nFrom). */
unsigned __int128 NoteDeferralBpsBlocks(uint32_t nFrom, uint32_t nTo,
                                        const std::vector<Consensus::DeferInterestStep>& vSchedule);

/** From the family rules' switch (and in the wallets' builders at every height): whether a demanded note payment
 * rounds its interest up and the spread it bears down. A discharge entry is measured by its demand's signed total (the
 * house can't take a demand under 1 g by paying it in pieces, nor the holder raise it), a plain REDEEM by the units it
 * redeems. */
inline bool NoteDemandRoundsUp(uint64_t nMeasureMg) { return nMeasureMg >= NOTE_DEMAND_ROUND_UP_MIN_MG; }

/** The sECX a claim of nUnits mg takes from a failed house's pot when it also takes
 *  nGoldMg of gold - its pro-rata share of the (tranche) pot, floor(nUnits x amountPot / nSnapshotUnits), but no more than
 *  par still owes after the gold, floor((nUnits - nGoldMg) x nSatsPerGram / 1000). 0 when nSatsPerGram is 0. */
CAmount ClaimSatsEntitlement(uint64_t nUnits, uint64_t nGoldMg, const CAmount& amountPot, uint64_t nSnapshotUnits,
                             uint64_t nSatsPerGram);

/** The sECX of the pot the first nSeniorMg of claims (in value) need once they have taken the gold:
 *  ceil(max(0, nSeniorMg - nGoldMg) x nSatsPerGram / 1000), at most the pot. Rounded up: the senior tranche's side. */
CAmount SeniorSatsReserved(uint64_t nSeniorMg, uint64_t nGoldMg, const CAmount& amountPot, uint64_t nSatsPerGram);

/** A partner's residual share at whole-house settlement: distributes
 * amountResidual pro-rata by pledge over amountPledgeSum. 128-bit; 0 if the
 * pledge sum is 0. Sum over partners never exceeds amountResidual. */
CAmount HouseResidualShare(const CAmount& amountPledge, const CAmount& amountResidual, const CAmount& amountPledgeSum);
/** The partners' tier of the waterfall: each unsettled partner's floor share of amountResidual - first its late money
 *  back at par (amountInsolventPar, pro rata if short; HR3-2), then the rest by its frozen weight
 *  (amountInsolventPledge; by the par amounts if every weight is 0) - in partner order; a share of 0 is left out. The one place the CLOSE and settle checks and the
 *  wallet's builders of both compute it (the settle's rounding sweep stays its caller's). amountShareSum: their sum. */
void HouseResidualShares(const CHouse& house, const CAmount& amountResidual,
                         std::vector<std::pair<size_t, CAmount>>& vShare, CAmount& amountShareSum);

/** Sum a vUnits vector with overflow protection (returns false on overflow or
 * a zero total / any zero element). */
bool SumNoteUnits(const std::vector<uint64_t>& vUnits, uint64_t& total);

template <typename T>
bool DecodeNotePayload(const std::vector<unsigned char>& vch, T& payload);

/** Context-free shape rules for v13 note txs (no DB, no ECDSA - signatures and
 * the cap/status checks run contextually in CheckNoteOperation, DoS pricing). */
bool CheckNoteTransactionShape(const CTransaction& tx, CValidationState& state);

/** PAYLOAD-PURE tagger for a v13 output: sets the note / escrow tag of vout[n]
 * and nothing else. ONE decision point for AddCoins (fConnected, at nHeight)
 * and the mempool view (!fConnected): with two copies of the list, an op tagged
 * in AddCoins only (a PROTEST's notes) would let a plain spend of its
 * unconfirmed notes pass mempool acceptance and fail ConnectBlock.
 * Unconfirmed, two things are not knowable and fail closed instead:
 *  - a fresh DEMAND's stamp is the height it confirms at: its notes get tag 0,
 *    and mempool acceptance refuses to spend them (unconfirmed-stamp-parent);
 *  - escrow outputs (REDEEM brassage, CLAIM change) get house id 0, so nothing
 *    can chain off them. */
/** D-2026-11-11-3: one transaction's decoded note payload, for ApplyNoteCoinTags called once per output
 *  (AddCoins). The payload is decoded on the first call and reused: the same result a fresh decode gives each time, at
 *  one decode per transaction instead of one per output. One cache serves exactly one transaction. */
struct NoteTagCache {
    bool fTried = false;
    bool fOk = false;
    NoteMint m;
    NoteTransfer x;
    NoteDemand d;
    NoteProtest pro;
    NoteLock l;
    NoteUnlock u;
};
void ApplyNoteCoinTags(const CTransaction& tx, uint32_t n, Coin& coin, bool fConnected, uint32_t nHeight,
                       NoteTagCache* pCache = nullptr);

#endif // BITCOIN_NOTE_H
