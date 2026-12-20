// Copyright (c) 2016 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_DEPOSIT_H
#define BITCOIN_DEPOSIT_H

#include <amount.h>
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
// Term deposits - the Scottish funding flywheel.
//
// A deposit is a TERM-LOCKED, NON-REDEEMABLE-EARLY, TRANSFERABLE receipt: the
// saver lends the house `principal` at a house-set `rate` until `maturity`, and
// takes principal + accrued interest at maturity. There is NO run channel - the
// house never redeems a live receipt; early liquidity is a market sale of the
// receipt (the AMM prices it). Deposits are the D in the capital cap
// N + D <= CapitalCapUnits (a liability sharing the notes' issuing ceiling), sit
// OUTSIDE the till cap (notes only: a term-locked claim cannot run), and are
// JUNIOR to notes in the failure waterfall (loss order escrow -> deposits ->
// notes; notes senior). Receipt-ness rides the coin TAG (fDeposit + terms), never
// the script - like notes/bills.
//
// The principal (nDepositUnits) is in mg of gold, like notes and the loan book.
// Whole-receipt atomic transfers (divisibility via batch origination).
// Mint-model funding (ORIGINATE authorizes the liability + emits
// the receipt; the saver->house payment is built in-tx by the wallet but is not a
// consensus invariant, exactly as NoteMint does not verify a note holder paid).
//
// All constants PROVISIONAL - revisit before real value.
//

// Deposit operations carried by TRANSACTION_DEPOSIT_VERSION transactions
static const uint8_t DEPOSIT_OP_ORIGINATE = 1;   // house issues receipt(s) (batch)
static const uint8_t DEPOSIT_OP_TRANSFER  = 2;   // holder reassigns a whole receipt
static const uint8_t DEPOSIT_OP_WITHDRAW  = 3;   // holder takes principal + accrued at maturity (Open)
static const uint8_t DEPOSIT_OP_CLAIM     = 4;   // holder takes the subordinated pro-rata at Insolvent
// FAILED_HOUSE_DESIGN.md D (gateway/docs/freebank/): a saver can force payment at maturity, mirroring the notes'
// pre-authorized demand / protest. The receipt moves onto the demand custody script (NoteDemandCustodyScript of the
// holder key and DepositDemandId) with the pre-auth bit in nDemandHeight, so the house can pay it ALONE to the payout
// script the holder pre-authorized; unpaid a week later, the holder protests and the house is Stressed.
static const uint8_t DEPOSIT_OP_DEMAND    = 5;   // holder: matured receipt into custody + pre-authorized payout (Open/Stressed)
static const uint8_t DEPOSIT_OP_PROTEST   = 6;   // holder: unpaid nDemandWindow after the demand -> the house is Stressed
static const uint8_t DEPOSIT_OP_DISCHARGE = 7;   // anyone: pays a demanded receipt to its payout script (Open/Stressed)

// Dust base-value each receipt UTXO carries (it holds the claim, not value).
static const CAmount DEPOSIT_DUST_VALUE = 1000;

// Max receipts originated per ORIGINATE tx (bounds payload + per-tx loops).
static const size_t MAX_DEPOSIT_OUTPUTS = 100;
/** D-2026-11-20-1 (switch-on): the highest annual rate a receipt may carry at ORIGINATE, 10,000 bps (100% a
 *  year). It throws out absurd rates, whose interest saturates at MAX_MONEY and makes the receipt unpayable; it is not a
 *  usury cap. TRANSFER carries the terms unchanged. */
static const uint32_t MAX_DEPOSIT_RATE_BPS = 10000;

// Max term (blocks) a receipt may run: bounds the 128-bit weighted-maturity
// accumulator magnitude and rejects absurd maturities. ~50 years at 10-min
// blocks. PROVISIONAL.
static const uint32_t MAX_DEPOSIT_TERM_BLOCKS = 2628000;

/** ORIGINATE: a house issues a BATCH of term-deposit receipts. vout[0..n-1] are
 * the receipt coins (P2PKH to savers), each carrying (vPrincipal[i], vRateBps[i],
 * vMaturityHeight[i], origination = this block's height) and DEPOSIT_DUST_VALUE
 * sats. A batch is how divisibility is achieved (transfers are whole-receipt).
 * Approved by the house M-of-N over the ORIGINATE sighash, which binds
 * every prevout (ORIGINATE spends only fungible plain inputs, so without them
 * the approval would be replayable with fresh funding). Cap:
 * N + D + sum(vPrincipal) <= CapitalCapUnits (the house's counted capital less
 * what it owes outside notes). */
struct DepositOriginate {
    uint32_t nHouseID;                                    // LEADING (mempool one-op guard memcpys first 4 bytes)
    std::vector<uint64_t> vPrincipal;                     // parallel to the receipt outputs
    std::vector<uint32_t> vRateBps;                       // per-receipt annual rate (house-set)
    std::vector<uint32_t> vMaturityHeight;                // per-receipt term-lock end
    std::vector<uint32_t> vApproverIndex;                 // strictly ascending
    std::vector<std::vector<unsigned char>> vApproverSig;

    DepositOriginate() : nHouseID(0) {}

    ADD_SERIALIZE_METHODS

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        READWRITE(nHouseID);
        READWRITE(vPrincipal);
        READWRITE(vRateBps);
        READWRITE(vMaturityHeight);
        READWRITE(vApproverIndex);
        READWRITE(vApproverSig);
    }
};

/** TRANSFER: the holder reassigns ONE whole receipt to a new holder. The
 * immutable terms are carried in the payload and MUST equal the spent receipt's
 * coin-tag fields exactly (no re-pricing); the new output is tagged
 * identically to the new holder. Authorized by the sender's signature over
 * the whole tx (CreditTxSigHash). Changes NO house state (the liability is
 * unchanged - only its bearer moves), so it does not take the house's per-block
 * op slot and is unlimited per block. */
struct DepositTransfer {
    uint32_t nHouseID;
    uint64_t nPrincipal;
    uint32_t nRateBps;
    uint32_t nMaturityHeight;
    uint32_t nOriginationHeight;
    std::vector<unsigned char> vchSenderPubKey;           // must hash to the spent receipt input
    std::vector<unsigned char> vchSenderSig;

    DepositTransfer() : nHouseID(0), nPrincipal(0), nRateBps(0), nMaturityHeight(0), nOriginationHeight(0) {}

    ADD_SERIALIZE_METHODS

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        READWRITE(nHouseID);
        READWRITE(nPrincipal);
        READWRITE(nRateBps);
        READWRITE(nMaturityHeight);
        READWRITE(nOriginationHeight);
        READWRITE(vchSenderPubKey);
        READWRITE(vchSenderSig);
    }
};

/** WITHDRAW: at or after maturity AND while the house is effectively Open, the
 * holder burns the receipt and is paid principal + accrued interest. The receipt
 * terms come from the spent coin tag (not the payload). Consensus enforces a
 * FLOOR (unlike note par-redemption's free-choice payout): the outputs to the
 * holder's script pay >= principal + DepositMaturityInterest(principal, clock
 * blocks since origination, rate), mg paid in sECX at the bid the payload names -
 * a matured saver with no leverage must not be forced to sign away accrued.
 * The holder also signs the exact output set (SIGHASH_ALL on the burned
 * receipt input) so cannot be shortchanged. House funds the payout
 * from its own base-coin inputs. nDepositUnits -= principal. */
struct DepositWithdraw {
    uint32_t nHouseID;
    std::vector<unsigned char> vchHolderPubKey;           // must hash to the burned receipt input; receives payout
    std::vector<unsigned char> vchHolderSig;
    uint64_t nRateNamed;   // the house's bid in effect, named exactly (sats per gram): values the sECX paid

    DepositWithdraw() : nHouseID(0), nRateNamed(0) {}

    ADD_SERIALIZE_METHODS

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        READWRITE(nHouseID);
        READWRITE(vchHolderPubKey);
        READWRITE(vchHolderSig);
        READWRITE(nRateNamed);
    }
};

/** CLAIM: at effective-Insolvent, the holder burns the receipt and takes the
 * SUBORDINATED pro-rata entitlement from the escrow pot - AFTER notes are made
 * whole at par (deposits are junior). The deposit tranche = max(0, pot -
 * note-par-snapshot), and the entitlement is capped at principal (accrued
 * interest does NOT survive materialization, symmetric with notes). Both the
 * tranche and the deposit snapshot are frozen at materialization, so claims are
 * order-independent and provably cannot touch the senior note par tranche.
 * vout[0] = payout (holder signs the exact output set); if fEscrowChange,
 * vout[1] returns escrow change to the canonical escrow script. */
struct DepositClaim {
    uint32_t nHouseID;                                    // leading
    uint8_t fEscrowChange;                                // 1 -> vout[1] is escrow change
    std::vector<unsigned char> vchHolderPubKey;           // must hash to the burned receipt input
    std::vector<unsigned char> vchHolderSig;

    DepositClaim() : nHouseID(0), fEscrowChange(0) {}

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
// Pure helpers (deposit.cpp)
//

/** DEMAND: the receipt's terms ride in the payload (AddCoins tags the re-issued vout[0] from it alone;
 * tx_verify pins them to the spent receipt). vout[0] = the receipt on NoteDemandCustodyScript(holder, DepositDemandId),
 * dust value. The pre-auth signature covers (house, terms, payout script, demand id) only - no transaction - so the
 * house can reuse it to pay. */
struct DepositDemand {
    uint32_t nHouseID;                                    // LEADING
    uint64_t nPrincipal;
    uint32_t nRateBps;
    uint32_t nMaturityHeight;
    uint32_t nOriginationHeight;
    std::vector<unsigned char> vchHolderPubKey;           // the receipt's P2PKH key; its keyid goes into the custody script
    std::vector<unsigned char> vchPayoutScript;           // where the house must pay
    std::vector<unsigned char> vchPreAuthSig;             // over DepositPreAuthSigHash

    DepositDemand() : nHouseID(0), nPrincipal(0), nRateBps(0), nMaturityHeight(0), nOriginationHeight(0) {}

    ADD_SERIALIZE_METHODS

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        READWRITE(nHouseID);
        READWRITE(nPrincipal);
        READWRITE(nRateBps);
        READWRITE(nMaturityHeight);
        READWRITE(nOriginationHeight);
        READWRITE(vchHolderPubKey);
        READWRITE(vchPayoutScript);
        READWRITE(vchPreAuthSig);
    }
};

/** PROTEST: re-issues the demanded receipt (terms + the spent tag, pinned by tx_verify) with the protested
 * bit; the house's protest count and heights move exactly as a note protest moves them (the priors must equal the
 * house record, so a stale protest fails). */
struct DepositProtest {
    uint32_t nHouseID;                                    // LEADING (house slot)
    uint64_t nPrincipal;
    uint32_t nRateBps;
    uint32_t nMaturityHeight;
    uint32_t nOriginationHeight;
    uint32_t nDemandTag;                                  // the spent receipt's tag (height + pre-auth bit)
    std::vector<unsigned char> vchHolderPubKey;
    uint32_t nPrevProtestOpen;
    uint32_t nPrevProtestHeight;
    uint32_t nPrevProtestDemandHeight;
    std::vector<unsigned char> vchPayoutScript;           // the DEMAND's, re-stated (re-verified) so the receipt's
    std::vector<unsigned char> vchPreAuthSig;             //   creating tx always carries what a DISCHARGE needs
    std::vector<unsigned char> vchHolderSig;              // over DepositProtestSigHash

    DepositProtest() : nHouseID(0), nPrincipal(0), nRateBps(0), nMaturityHeight(0), nOriginationHeight(0),
                       nDemandTag(0), nPrevProtestOpen(0), nPrevProtestHeight(0), nPrevProtestDemandHeight(0) {}

    ADD_SERIALIZE_METHODS

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        READWRITE(nHouseID);
        READWRITE(nPrincipal);
        READWRITE(nRateBps);
        READWRITE(nMaturityHeight);
        READWRITE(nOriginationHeight);
        READWRITE(nDemandTag);
        READWRITE(vchHolderPubKey);
        READWRITE(nPrevProtestOpen);
        READWRITE(nPrevProtestHeight);
        READWRITE(nPrevProtestDemandHeight);
        READWRITE(vchPayoutScript);
        READWRITE(vchPreAuthSig);
        READWRITE(vchHolderSig);
    }
};

/** One demanded receipt a DISCHARGE pays: the holder's standing authorisation, as its DEMAND (or a PROTEST) stated it. */
struct DepositDischargeEntry {
    std::vector<unsigned char> vchHolderPubKey;
    std::vector<unsigned char> vchPayoutScript;
    std::vector<unsigned char> vchPreAuthSig;

    ADD_SERIALIZE_METHODS

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        READWRITE(vchHolderPubKey);
        READWRITE(vchPayoutScript);
        READWRITE(vchPreAuthSig);
    }
};

/** The most receipts one DISCHARGE pays (D-2026-12-18-1, as the note discharge's MAX_NOTE_DISCHARGE_ENTRIES). */
static const size_t MAX_DEPOSIT_DISCHARGE_ENTRIES = 400;

/** Where a DISCHARGE pays entry i: the note discharge's layout (NoteDischargePayoutVout). With the spread, vout[1] is
 *  the escrow output, so entry 0 stays at vout[0] and entry i >= 1 moves to vout[i + 1]. */
inline size_t DepositDischargePayoutVout(size_t i, bool fBrassage) { return (i == 0 || !fBrassage) ? i : i + 1; }

/** DISCHARGE: anyone pays demanded receipts, up to MAX_DEPOSIT_DISCHARGE_ENTRIES in one op. Entry i is the i-th receipt
 * input (in vin order) and is paid at DepositDischargePayoutVout(i), to its pre-authorized payout script, no less than
 * principal + interest at its own rate from origination, less the spread a note pays at the same house (below); each
 * holder's pre-auth signature is re-verified. Each protested receipt takes one off the house's protest count (the prior
 * must equal the house record). */
struct DepositDischarge {
    uint32_t nHouseID;                                    // LEADING (house slot)
    std::vector<DepositDischargeEntry> vEntries;
    uint32_t nPrevProtestOpen;
    // The bid in effect (sats per gram). Each receipt is paid at the higher of it and the bid at its demand
    // (BoundDischargeRate).
    uint64_t nRateNamed;
    // 1 when the house owes the redemption spread (GoldBrassageAmounts: a house that isn't Open and whose till is below
    // the floor, with notes out): each entry bears it on its own principal + interest, at its own price, and vout[1]
    // pays the sum into the escrow pot, as a note discharge does (D-2026-11-05-1; for deposits, D-2026-12-20-1).
    // 0 otherwise.
    uint8_t fBrassage;
    // The HOUSE'S AUTHORISATION, as a note discharge's (NoteRedeem): both empty, or the house's rate key (as of the
    // block's start) and its signature over DepositDischargeHouseSigHash. Only an authorised discharge is protective in
    // the mempool; anyone else's stays valid but meets the house's ops by fee. The key is bound (the credit binding
    // strips only the signature), so a relay can't strip the authorisation.
    std::vector<unsigned char> vchHousePubKey;
    std::vector<unsigned char> vchHouseSig;

    DepositDischarge() : nHouseID(0), nPrevProtestOpen(0), nRateNamed(0), fBrassage(0) {}

    ADD_SERIALIZE_METHODS

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        READWRITE(nHouseID);
        READWRITE(vEntries);
        READWRITE(nPrevProtestOpen);
        READWRITE(nRateNamed);
        READWRITE(fBrassage);
        READWRITE(vchHousePubKey);
        READWRITE(vchHouseSig);
    }
};

/** Receipt UTXO lock: standard P2PKH to the holder. Deposit-ness is carried by
 * the coin tag (fDeposit + terms), never the script - so a transfer is an
 * ordinary key-spend and the tag propagates via the v14 op (notes/bills pattern). */
CScript DepositScriptForPubKey(const std::vector<unsigned char>& vchPubKey);

/** SHA256d over every input outpoint of tx. The ORIGINATE sighash doesn't call
 * it: CreditTxSigHash binds every prevout itself, so reused M-of-N approver
 * signatures cannot authorize a second, differently-funded origination. */
uint256 DepositHashPrevouts(const CTransaction& tx);

uint256 DepositOriginateSigHash(const CTransaction& tx, const uint256& houseID);   // CreditTxSigHash, with the house id
uint256 DepositTransferSigHash(const CTransaction& tx);    // CreditTxSigHash
uint256 DepositWithdrawSigHash(const CTransaction& tx);    // CreditTxSigHash
uint256 DepositClaimSigHash(const CTransaction& tx);       // CreditTxSigHash
/** What the house's rate key signs to authorise a DISCHARGE (vchHouseSig): the whole transaction except the signatures,
 *  bound to the house's permanent id. */
uint256 DepositDischargeHouseSigHash(const CTransaction& tx, const uint256& houseID);
/** The holder's standing authorization - (house, terms, payout script, demand id), no transaction, so a DISCHARGE
 * built by anyone re-verifies it. */
uint256 DepositPreAuthSigHash(uint32_t nHouseID, uint64_t nPrincipal, uint32_t nRateBps, uint32_t nMaturityHeight,
                              uint32_t nOriginationHeight, const std::vector<unsigned char>& vchPayoutScript,
                              const uint256& demandId);
/** A deposit demand's id - H(the receipt the DEMAND spends, its terms, its
 *  payout). It goes into the custody script at DEMAND, PROTEST copies it, DISCHARGE reads it from the receipt it spends,
 *  and the standing pre-auth signs it: another receipt's pre-auth (another outpoint) or a replaced DEMAND's (another
 *  payout) pays nothing. The receipt outpoint rather than every prevout: the wallet funds a DEMAND after the holder has
 *  signed its pre-auth, and the receipt is what makes the demand unique. */
uint256 DepositDemandId(const COutPoint& receipt, const DepositDemand& d);
uint256 DepositProtestSigHash(const CTransaction& tx);     // CreditTxSigHash: it protests only the receipt it spends

/** Accrued interest on a matured receipt: principal held nBlocks at rateBps per
 * year, pro-rated by block (simple, not compounding). 128-bit intermediate
 * (principal <= MAX_MONEY times an unbounded block count overflows u64). Returns
 * the INTEREST only, capped at MAX_MONEY. */
CAmount DepositMaturityInterest(uint64_t nPrincipal, uint32_t nBlocks, uint32_t nRateBps);

/** Sum a principal vector with overflow protection (false on overflow or a zero
 * total / any zero element). */
bool SumDepositPrincipal(const std::vector<uint64_t>& vPrincipal, uint64_t& total);

template <typename T>
bool DecodeDepositPayload(const std::vector<unsigned char>& vch, T& payload);

/** Context-free shape rules for v14 deposit txs (no DB, no ECDSA - signatures and
 * the cap/status/maturity checks run contextually in CheckDepositOperation). */
bool CheckDepositTransactionShape(const CTransaction& tx, CValidationState& state);

/** Refactor step 3c (3b): one transaction's receipt terms, decoded once for ApplyDepositCoinTags called per output. */
struct DepositTagCache {
    bool fTried = false;
    bool fOk = false;
    uint32_t nHouseID = 0;
    std::vector<uint64_t> vPrincipal;
    std::vector<uint32_t> vRateBps, vMaturityHeight;
    uint32_t nOriginationHeight = 0;
    bool fDemandTag = false;   // DEMAND and PROTEST re-issue the receipt with a demand tag
    uint32_t nDemandTag = 0;
    bool fEscrowChange = false;   // CLAIM: vout[1] is the house's escrow change; DISCHARGE: vout[1] is the spread
};

/** The deposit tags on output n of tx: the one rule for the block view (AddCoins, fConnected) and the mempool view
 * (PooledOutputCoin), which outputs from the op table's coinTag and the terms from the payload. The two views differ only
 * where the connect height matters: connected, an ORIGINATE's receipts are born at nHeight and a DEMAND's tag carries
 * it, and a receipt naming house 0 is left untagged; in the mempool the origination is 0, a DEMAND's tag is the
 * pre-auth bit alone, and CLAIM's escrow change carries house id 0. */
void ApplyDepositCoinTags(const CTransaction& tx, uint32_t n, Coin& coin, bool fConnected, uint32_t nHeight,
                          DepositTagCache* pCache = nullptr);

#endif // BITCOIN_DEPOSIT_H
