// Copyright (c) 2026 The FreeBank developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef FREEBANK_TOKEN_H
#define FREEBANK_TOKEN_H

// The token holders' claim at a failed house, without the partners (gateway docs/freebank/TOKEN_CLAIM_DESIGN.md;
// overriding rule: "keep noteholders whole" - claims are paid only out of the token backing, at a note's per-unit
// share).
//
//   NOTE_OP_TOKEN_KEYSET  the partners record a mint keyset (its posting key and one public key per amount 2^i).
//                         No house slot; the same keyset recorded twice in a block keeps its first record.
//   NOTE_OP_TOKEN_POST    the posting key records blinded messages the mint signed (B_, amount) and spent token Ys.
//                         No house slot; a record already present is ignored. Refused once the house is insolvent.
//   NOTE_OP_TOKEN_CLAIM   during the window E .. E+W: tokens, each signed with its blinding factor (key B_ - Y).
//                         No house slot (any number of holders per block); its totals are added at the block's end.
//   NOTE_OP_TOKEN_COLLECT after the window: pays claims from the escrow. Takes the house slot.
//
// Words: Y = hash_to_curve(secret), stored as the 32-byte x of its 0x02 point; B_ = Y + r*G the blinded message the
// mint signed; E the height from which the chain counts the house insolvent (HouseInsolventSince).

#include <amount.h>
#include <credittrailer.h>   // SerVectorTrailer (the claim's keyset txids)
#include <consensus/consensus.h>
#include <primitives/transaction.h>
#include <pubkey.h>
#include <script/script.h>
#include <serialize.h>
#include <uint256.h>

#include <functional>
#include <limits>
#include <map>
#include <set>
#include <vector>

class CTransaction;   // the token digests take the whole tx

static const uint8_t NOTE_OP_TOKEN_KEYSET  = 9;
static const uint8_t NOTE_OP_TOKEN_POST    = 10;
static const uint8_t NOTE_OP_TOKEN_CLAIM   = 11;
static const uint8_t NOTE_OP_TOKEN_COLLECT = 12;

inline bool IsTokenClaimOp(uint8_t nNoteOp) { return nNoteOp >= NOTE_OP_TOKEN_KEYSET && nNoteOp <= NOTE_OP_TOKEN_COLLECT; }

/** Highest amount exponent: 2^50 <= MAX_MONEY (2.1e15) < 2^51. */
static const uint8_t MAX_TOKEN_AMOUNT_EXP = 50;
/** Entries per POST (issued + spent), tokens per CLAIM, claims per COLLECT. */
static const size_t MAX_TOKEN_POST_ENTRIES = 2000;
static const size_t MAX_TOKEN_CLAIM_ENTRIES = 64;
/** Relay takes a claim of
 *  at most MAX_TOKEN_CLAIM_ENTRIES_RELAY entries and hashes its secrets within 2 x entries + TOKEN_CLAIM_RELAY_EXTRA_TRIES
 *  hash-to-curve tries in all: at most 96 tries (about 0.64 ms), and an honest 32-entry claim needs 64 +/- 8, so it is
 *  essentially never refused. The holder's Cashu wallet makes the secrets (a random one needs 2 tries on average), so
 *  FreeBank's wallet splits a larger claim at 32. Policy only; consensus keeps 64 entries, and 2^16 tries per secret
 *  below the family rules' switch, TokenClaimBlockTryBudget from it. */
static const size_t MAX_TOKEN_CLAIM_ENTRIES_RELAY = 32;
static const uint32_t TOKEN_CLAIM_RELAY_EXTRA_TRIES = 32;
inline uint32_t TokenClaimRelayTryBudget(size_t nEntries) { return 2 * (uint32_t)nEntries + TOKEN_CLAIM_RELAY_EXTRA_TRIES; }
/** Block cost, part 3: from the family rules' switch, a claim's secrets hash to the curve within 2 x entries +
 *  TOKEN_CLAIM_BLOCK_EXTRA_TRIES tries in all (CheckTokenOperation), as its op column counts them (CHECKS_CURVE_TRY
 *  each). Wider than relay's budget, so a claim relay took is never refused for it in a block. */
static const uint32_t TOKEN_CLAIM_BLOCK_EXTRA_TRIES = 128;
inline uint32_t TokenClaimBlockTryBudget(size_t nEntries) { return 2 * (uint32_t)nEntries + TOKEN_CLAIM_BLOCK_EXTRA_TRIES; }
/** A house's claim total T. A CLAIM is checked against the
 *  CONFIRMED T only (T <= MAX_TOKEN_CLAIM_CONFIRMED_TOTAL - its sum), and ConnectBlock adds the block's claims at the
 *  flush, which stops with a system error past TOKEN_CLAIM_FLUSH_MAX. The gap between them, 3 x 2^61, is about 96
 *  full claims (64 x 2^50); a block holds about 67, so no block can reach the flush limit.
 *  token_tests pins the gap against the smallest claim entry a block can carry. */
static const uint64_t MAX_TOKEN_CLAIM_CONFIRMED_TOTAL = std::numeric_limits<uint64_t>::max() / 8;
static const uint64_t TOKEN_CLAIM_FLUSH_MAX = std::numeric_limits<uint64_t>::max() / 2;
static const size_t MAX_TOKEN_COLLECT_ENTRIES = 100;
/** A token secret's length: Cashu's default is 64 hex characters. */
static const size_t MAX_TOKEN_SECRET_SIZE = 256;
/** The relayer's script (a standard output script). */
static const size_t MAX_TOKEN_RELAYER_SCRIPT = 34;
/** The holder's payout script: a standard output script (P2PKH, P2SH, P2WPKH, P2WSH). */
static const size_t MAX_TOKEN_PAYOUT_SCRIPT = 34;
static const uint16_t TOKEN_FEE_BPS_MAX = 10000;

/** One key of a keyset: amount 2^nExp. */
struct TokenKey {
    uint8_t nExp;
    std::vector<unsigned char> vchPubKey;   // 33-byte compressed

    TokenKey() : nExp(0) {}
    TokenKey(uint8_t n, const std::vector<unsigned char>& v) : nExp(n), vchPubKey(v) {}

    ADD_SERIALIZE_METHODS
    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        READWRITE(nExp);
        READWRITE(vchPubKey);
    }
};

/** NOTE_OP_TOKEN_KEYSET payload. The keyset id is derived from the keys (TokenKeysetID), not carried. */
struct NoteTokenKeyset {
    uint32_t nHouseID;                                  // leading - guard convention
    std::vector<unsigned char> vchPostingPubKey;        // signs this keyset's POSTs
    std::vector<TokenKey> vKey;                         // 1..51, exponents strictly ascending
    std::vector<uint32_t> vApproverIndex;               // M-of-N, as every house op
    std::vector<std::vector<unsigned char>> vApproverSig;

    NoteTokenKeyset() : nHouseID(0) {}

    ADD_SERIALIZE_METHODS
    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        READWRITE(nHouseID);
        READWRITE(vchPostingPubKey);
        READWRITE(vKey);
        READWRITE(vApproverIndex);
        READWRITE(vApproverSig);
    }
};

/** A blinded message the mint signed. */
struct TokenIssued {
    std::vector<unsigned char> vchB;   // B_, 33-byte compressed
    uint64_t nAmount;

    TokenIssued() : nAmount(0) {}
    TokenIssued(const std::vector<unsigned char>& v, uint64_t n) : vchB(v), nAmount(n) {}

    ADD_SERIALIZE_METHODS
    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        READWRITE(vchB);
        READWRITE(nAmount);
    }
};

/** NOTE_OP_TOKEN_POST payload, signed by the keyset's posting key. */
struct NoteTokenPost {
    uint32_t nHouseID;
    uint64_t nKeysetID;
    std::vector<TokenIssued> vIssued;   // B_s this keyset signed, with their amounts
    std::vector<uint256> vSpent;        // Ys the mint marked spent (any of the house's keysets)
    std::vector<unsigned char> vchSig;

    NoteTokenPost() : nHouseID(0), nKeysetID(0) {}

    ADD_SERIALIZE_METHODS
    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        READWRITE(nHouseID);
        READWRITE(nKeysetID);
        READWRITE(vIssued);
        READWRITE(vSpent);
        READWRITE(vchSig);
    }
};

/** One token in a claim, with the payout terms its holder signed with the key P = B_ - Y. */
struct TokenClaimEntry {
    uint64_t nKeysetID;
    uint64_t nAmount;
    std::vector<unsigned char> vchSecret;        // the token's secret, as the mint hashed it
    std::vector<unsigned char> vchB;             // B_
    std::vector<unsigned char> vchC;             // C_ = k * B_, the mint's blind signature
    std::vector<unsigned char> vchE;             // DLEQ e (32 bytes)
    std::vector<unsigned char> vchS;             // DLEQ s (32 bytes)
    std::vector<unsigned char> vchPayoutScript;  // the holder's payout script (a standard output script)
    uint16_t nFeeBps;                            // the relayer's share of the payout
    std::vector<unsigned char> vchRelayerScript; // empty iff nFeeBps == 0
    std::vector<unsigned char> vchSig;           // under P over TokenClaimSigHash

    TokenClaimEntry() : nKeysetID(0), nAmount(0), nFeeBps(0) {}

    ADD_SERIALIZE_METHODS
    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        READWRITE(nKeysetID);
        READWRITE(nAmount);
        READWRITE(vchSecret);
        READWRITE(vchB);
        READWRITE(vchC);
        READWRITE(vchE);
        READWRITE(vchS);
        READWRITE(vchPayoutScript);
        READWRITE(nFeeBps);
        READWRITE(vchRelayerScript);
        READWRITE(vchSig);
    }
};

struct NoteTokenClaim {
    uint32_t nHouseID;
    std::vector<TokenClaimEntry> vEntry;
    /** From the family rules' switch, each entry's keyset record by the txid of its KEYSET (an optional trailer,
     *  credittrailer.h; one per entry when present). An entry's nKeysetID hashes the mint keys alone, so a reorg can
     *  put another record (other amounts) under it; the txid fixes the record, and with it the key the DLEQ checks.
     *  Required from the switch, refused below it. The funders' input signatures cover it, not TokenClaimSigHash. */
    std::vector<uint256> vKeysetTxid;

    NoteTokenClaim() : nHouseID(0) {}

    ADD_SERIALIZE_METHODS
    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        READWRITE(nHouseID);
        READWRITE(vEntry);
        SerVectorTrailer(s, vKeysetTxid, ser_action);
    }
};

/** NOTE_OP_TOKEN_COLLECT payload. Outputs, in order: vout[0] escrow change if fEscrowChange; then, for each claim,
 *  its payout (if above 0) and its relayer fee (if above 0); anything after is the sender's (no escrow script). */
struct NoteTokenCollect {
    uint32_t nHouseID;
    uint8_t fEscrowChange;
    std::vector<uint256> vY;

    NoteTokenCollect() : nHouseID(0), fEscrowChange(0) {}

    ADD_SERIALIZE_METHODS
    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        READWRITE(nHouseID);
        READWRITE(fEscrowChange);
        READWRITE(vY);
    }
};

//
// Records (HouseDB)
//

struct CTokenKeyset {
    uint32_t nHeight;
    uint256 txid;
    std::vector<unsigned char> vchPostingPubKey;
    std::vector<TokenKey> vKey;

    CTokenKeyset() : nHeight(0) {}

    /** The key for amount nAmount, or false if the amount is not 2^i with a key here. */
    bool KeyFor(uint64_t nAmount, CPubKey& key) const;

    ADD_SERIALIZE_METHODS
    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        READWRITE(nHeight);
        READWRITE(txid);
        READWRITE(vchPostingPubKey);
        READWRITE(vKey);
    }
};

/** An issued B_ or a spent Y: who posted it first, when. A reorg undoes only the records its own txs wrote. */
struct CTokenMark {
    uint32_t nHeight;
    uint256 txid;
    uint64_t nKeysetID;   // issued only
    uint64_t nAmount;     // issued only

    CTokenMark() : nHeight(0), nKeysetID(0), nAmount(0) {}

    ADD_SERIALIZE_METHODS
    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        READWRITE(nHeight);
        READWRITE(txid);
        READWRITE(nKeysetID);
        READWRITE(nAmount);
    }
};

struct CTokenClaim {
    uint64_t nAmount;
    std::vector<unsigned char> vchPayoutScript;
    uint16_t nFeeBps;
    std::vector<unsigned char> vchRelayerScript;
    uint32_t nHeight;
    uint32_t nCollectHeight;   // 0 = not collected

    CTokenClaim() : nAmount(0), nFeeBps(0), nHeight(0), nCollectHeight(0) {}

    ADD_SERIALIZE_METHODS
    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        READWRITE(nAmount);
        READWRITE(vchPayoutScript);
        READWRITE(nFeeBps);
        READWRITE(vchRelayerScript);
        READWRITE(nHeight);
        READWRITE(nCollectHeight);
    }
};

/** D-2026-12-24-4 (switch-on, FamilyRulesOn): a failed house pays its note and deposit claims in two steps. A
 *  registration, which takes no house slot, burns the holder's notes or receipt and writes one of these records; a
 *  COLLECT, which takes the house's slot, pays registered claims at the insolvency snapshot's fixed amounts and sets
 *  nCollectHeight. Keyed by (house id, the outpoint of the first burned note, or of the receipt): a coin is spent once,
 *  and the holder's signatures fix it. Kept once paid, as token claims are. */
static const uint8_t FAILED_CLAIM_NOTE = 1;      // nAmount is note units
static const uint8_t FAILED_CLAIM_DEPOSIT = 2;   // nAmount is the receipt's principal
struct CFailedClaim {
    uint8_t nKind;
    uint64_t nAmount;
    uint64_t nWeight;   // a deposit's TermClockMaturity(origination, maturity), fixed at registration; 0 for notes
    std::vector<unsigned char> vchPayoutScript;
    uint16_t nFeeBps;
    std::vector<unsigned char> vchRelayerScript;
    uint32_t nHeight;
    uint32_t nCollectHeight;   // 0 = not paid

    CFailedClaim() : nKind(0), nAmount(0), nWeight(0), nFeeBps(0), nHeight(0), nCollectHeight(0) {}

    ADD_SERIALIZE_METHODS
    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        READWRITE(nKind);
        READWRITE(nAmount);
        READWRITE(nWeight);
        READWRITE(vchPayoutScript);
        READWRITE(nFeeBps);
        READWRITE(vchRelayerScript);
        READWRITE(nHeight);
        READWRITE(nCollectHeight);
    }

    friend bool operator==(const CFailedClaim& a, const CFailedClaim& b)
    {
        return a.nKind == b.nKind && a.nAmount == b.nAmount && a.nWeight == b.nWeight &&
               a.vchPayoutScript == b.vchPayoutScript && a.nFeeBps == b.nFeeBps &&
               a.vchRelayerScript == b.vchRelayerScript && a.nHeight == b.nHeight && a.nCollectHeight == b.nCollectHeight;
    }
};
/** A house's registered claims, CHouse::nFailedClaimRegs, a count. A registration is checked against the CONFIRMED
 *  count only (refused at FAILED_CLAIM_REGS_CONFIRMED_MAX or more), and ConnectBlock adds the block's registrations at
 *  the flush, which stops with a system error past UINT32_MAX. The gap, 2^31, is far wider than the transactions any
 *  block can hold, so no block reaches the flush limit. A COLLECT pays only confirmed records, each once, so the paid
 *  count never passes the registered one. */
static const uint32_t FAILED_CLAIM_REGS_CONFIRMED_MAX = 1U << 31;
static_assert((uint64_t)std::numeric_limits<uint32_t>::max() - FAILED_CLAIM_REGS_CONFIRMED_MAX >
                  MAX_BLOCK_WEIGHT / MIN_TRANSACTION_WEIGHT,
              "one block's registrations must not reach the flush limit");

/** A failed-house claim registration's payload, the same for the note form (NOTE_OP_CLAIM_REGISTER, note.h) and the
 *  deposit form (DEPOSIT_OP_CLAIM_REGISTER, deposit.h). The holder names the payout script COLLECT will pay and the
 *  relayer's fee terms (TOKEN_CLAIM's: nFeeBps of the payout to vchRelayerScript, empty iff nFeeBps is 0); both
 *  scripts are ones a house can pay (IsHousePayableScript), at most 34 bytes. vchHolderSig is the holder's signature
 *  over the whole transaction (NoteClaimRegisterSigHash, DepositClaimRegisterSigHash). */
struct FailedClaimRegister {
    uint32_t nHouseID;                              // leading - guard convention
    std::vector<unsigned char> vchHolderPubKey;     // the burned coins' key (CheckTxInputs pins every one to it)
    std::vector<unsigned char> vchPayoutScript;
    uint16_t nFeeBps;
    std::vector<unsigned char> vchRelayerScript;
    std::vector<unsigned char> vchHolderSig;

    FailedClaimRegister() : nHouseID(0), nFeeBps(0) {}

    ADD_SERIALIZE_METHODS
    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        READWRITE(nHouseID);
        READWRITE(vchHolderPubKey);
        READWRITE(vchPayoutScript);
        READWRITE(nFeeBps);
        READWRITE(vchRelayerScript);
        READWRITE(vchHolderSig);
    }
};
/** A registration's price (D-2026-12-24-4, a price on dust registrations): vout[0] burns at least
 *  FAILED_CLAIM_REGISTER_BURN sats to a bare OP_RETURN, which no block producer gets back, and the fee is at least
 *  FAILED_CLAIM_REGISTER_FEE. The burned note coins' or receipt's own 1,000-sat dust value covers both. */
static const CAmount FAILED_CLAIM_REGISTER_BURN = 700;
static const CAmount FAILED_CLAIM_REGISTER_FEE = 300;

/** A failed-house COLLECT's payload (NOTE_OP_CLAIM_COLLECT, note.h; D-2026-12-24-4). It pays the registered claims
 *  vClaim, each the key (the first burned outpoint) of a CONFIRMED CFailedClaim of nHouseID, notes and deposits mixed,
 *  from the house's escrow at the insolvency snapshot's fixed amounts. Outputs, in order, as TOKEN_COLLECT's: vout[0]
 *  escrow change if fEscrowChange; then, for each claim, its payout (if above 0) and its relayer fee (if above 0);
 *  anything after is the sender's (no escrow script). Anyone may send it: every amount and script is fixed. */
struct FailedClaimCollect {
    uint32_t nHouseID;   // leading - guard convention
    uint8_t fEscrowChange;
    std::vector<COutPoint> vClaim;

    FailedClaimCollect() : nHouseID(0), fEscrowChange(0) {}

    ADD_SERIALIZE_METHODS
    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        READWRITE(nHouseID);
        READWRITE(fEscrowChange);
        READWRITE(vClaim);
    }
};
/** A COLLECT pays 1 to 100 claims (TOKEN_COLLECT's bound). */
static const size_t MAX_FAILED_CLAIM_COLLECT_ENTRIES = 100;

/** What token ops read: the confirmed records (plus, in ConnectBlock, the block's staged POST records). */
struct TokenView {
    std::function<bool(uint32_t, uint64_t, CTokenKeyset&)> fnGetKeyset;
    std::function<bool(uint32_t, const std::vector<unsigned char>&, CTokenMark&)> fnGetIssued;
    std::function<bool(uint32_t, const uint256&, CTokenMark&)> fnGetSpent;
    std::function<bool(uint32_t, const uint256&, CTokenClaim&)> fnGetClaim;
};

/** The keyset records a pooled token POST's or CLAIM's keyset-dependent checks (a POST's posting signature and its
 *  amounts' keys, a CLAIM's DLEQs) last passed against: one hash over each keyset record the op read, whole (not
 *  TokenKeysetID, which hashes the mint keys only), in the order read. hashPassed: in, from the last pass (null: none);
 *  hashRead: out, the records read now. On SWEEP, Seen() skips those checks: the same records give the same verdict.
 *  CheckTokenOperation takes it; the mempool keeps one per pooled POST and CLAIM (validation.cpp). */
struct TokenKeysetMemo {
    uint256 hashPassed;
    uint256 hashRead;
    bool Seen() const { return !hashPassed.IsNull() && hashPassed == hashRead; }
};

/** One block's token record writes (records are only added, or a claim's collect height set), and the claim totals
 *  each house gains (claims take no house slot: their totals are added to the house at the block's end). The failed
 *  house's note and deposit claim records ride here too, with their registration counts, in the same way. */
struct TokenEffects {
    std::map<std::pair<uint32_t, uint64_t>, CTokenKeyset> mapKeyset;
    std::map<uint32_t, std::pair<uint64_t, uint32_t>> mapClaimTotals;   // house -> (amount claimed, claims)
    std::map<std::pair<uint32_t, std::vector<unsigned char>>, CTokenMark> mapIssued;
    std::map<std::pair<uint32_t, uint256>, CTokenMark> mapSpent;
    std::map<std::pair<uint32_t, uint256>, CTokenClaim> mapClaim;
    std::map<std::pair<uint32_t, COutPoint>, CFailedClaim> mapFailedClaim;
    std::map<uint32_t, uint32_t> mapFailedClaimTotals;   // house -> claims registered in this block

    bool empty() const
    {
        return mapKeyset.empty() && mapIssued.empty() && mapSpent.empty() && mapClaim.empty() && mapFailedClaim.empty();
    }
};

//
// Helpers (token.cpp)
//

/** Cashu NUT-02 keyset id: 0x00 || the first 7 bytes of SHA256 over the compressed keys in amount order, read as a
 *  big-endian integer. */
uint64_t TokenKeysetID(const std::vector<TokenKey>& vKey);

/** Y's stored form from a hash_to_curve point (always 0x02-prefixed): its 32-byte x. */
uint256 TokenYID(const CPubKey& Y);
/** The point back from its stored form. */
CPubKey TokenYPoint(const uint256& y);

uint256 TokenKeysetSigHash(const CTransaction& tx, const uint256& houseID);   // CreditTxSigHash, with the house id
uint256 TokenPostSigHash(const CTransaction& tx);   // CreditTxSigHash
/** What a holder signs with P = B_ - Y: the house, the token, and its payout terms. Not bound to the tx, so any
 *  relayer can carry it; a token can be claimed once, so it can't be replayed. */
uint256 TokenClaimSigHash(uint32_t nHouseID, const uint256& y, const std::vector<unsigned char>& vchPayoutScript,
                          uint16_t nFeeBps, const std::vector<unsigned char>& vchRelayerScript);

/** A Cashu NUT-10 secret (a spending condition: P2PK, HTLC) - a JSON array. Such tokens can't claim. */
bool IsTokenConditionSecret(const std::vector<unsigned char>& vchSecret);

/** A claim's units after the pro-rata cut: amount x min(1, B / T), floored. */
uint64_t TokenClaimUnits(uint64_t nAmount, uint64_t nBase, uint64_t nClaimed);

/** The payout split of one claim's escrow entitlement: the relayer's share, floored; the holder gets the rest. */
CAmount TokenRelayerFee(const CAmount& amountEntitlement, uint16_t nFeeBps);
/** A consensus payout's dust floor for script: policy's dust threshold at its default rate (DUST_RELAY_TX_FEE, 3,000 sat
 *  per kB, so 3 sat a byte: 546 at P2PKH), fixed here because consensus can't read -dustrelayfee. */
CAmount ConsensusDustFloor(const CScript& script);
/** A COLLECT entry's split (S1X-51): the relayer's fee, unless it is below the relayer script's dust floor, when it
 *  folds into the payout (a sub-dust fee output would make the collect non-standard, so nobody could relay it). The
 *  payout output carries at least amountPay (consensus), so a collector may top up a sub-dust payout from its own coins. */
void TokenCollectSplit(const CAmount& amountEntitlement, uint16_t nFeeBps, const CScript& scriptRelayer,
                       CAmount& amountPay, CAmount& amountFee);

#endif // FREEBANK_TOKEN_H
