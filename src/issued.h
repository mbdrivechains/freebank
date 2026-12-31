// Copyright (c) 2026 The FreeBank developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_ISSUED_H
#define BITCOIN_ISSUED_H

// Issued tokens (tx v18; docs-local/GOLD_USD_SCOPE.md call 1, step 2; D-2026-10-31-2). A dollar token (cents) minted
// and burned by its issuer and backed by a balance on Ethereum; gold tokens live on Ethereum, so CREATE refuses the
// gold kind (D-2026-11-07-1). "Issued" because the token-claim records (token.h) already use "token".
//  - Units sit on the coin (Coin::nIssuedUnits on a dust output), like notes; not v10 assets, whose supply is fixed and
//    which lock one sat per unit.
//  - Which outputs of a transaction carry which token's units is stated once, in the transaction's issued-units annex
//    (CTransaction::vIssuedOut, a field of versions 11-18), checked against the inputs by one rule (CheckIssuedFlow)
//    and bound by every input signature (CreditBindingHash). Only the v18 MINT, BURN, TRANSFER and pool ops, and from
//    the gold and USD switch the note and deposit discharges that restate token choices, may fill it
//    (IssuedAnnexAllowed); the other credit ops carry it empty.
//  - Frozen units are chain state (units DB, by outpoint), not a coin field: a freeze doesn't spend the coin it
//    freezes. A transaction spending frozen units states where they go (CIssuedOut::nFrozen); they stay frozen.

#include <amount.h>
#include <credittrailer.h>
#include <primitives/transaction.h>   // CIssuedOut, TRANSACTION_TOKEN_VERSION
#include <serialize.h>
#include <readview.h>
#include <uint256.h>

#include <algorithm>
#include <functional>
#include <tuple>
#include <map>
#include <string>
#include <vector>

class CTransaction;
class Coin;

static const uint8_t ISSUED_OP_CREATE = 1;     // a new token: kind, keys, backing contract and address
static const uint8_t ISSUED_OP_MINT = 2;       // the issuer adds units
static const uint8_t ISSUED_OP_BURN = 3;       // a holder burns units, naming where on Ethereum to be paid
static const uint8_t ISSUED_OP_TRANSFER = 4;   // units move; nothing else
static const uint8_t ISSUED_OP_FREEZE = 5;     // the freeze key zeroes the value of some coins (never spendability)
static const uint8_t ISSUED_OP_UNFREEZE = 6;
// 7 and 8, the issuer bond's BOND / UNBOND, are retired (D-2026-11-07-1).
static const uint8_t ISSUED_OP_RETIRED_BOND = 7;
static const uint8_t ISSUED_OP_RETIRED_UNBOND = 8;
// Token pools (GOLD_USD_SCOPE.md step 4): a token/sECX constant-product pool per dollar token (from nDollarPoolTime;
// never a freeze-keyed token), owned by no house.
static const uint8_t ISSUED_OP_POOL_CREATE = 9;
static const uint8_t ISSUED_OP_POOL_ADD = 10;
static const uint8_t ISSUED_OP_POOL_REMOVE = 11;
static const uint8_t ISSUED_OP_POOL_SWAP = 12;
// Gold and USD on FreeBank (D-2026-12-23-3): CREATE and BURN in a second form, with an explicit version and the backing
// and burn forms, never inferred from field sizes. From the gold and USD switch (NativeTokensOn) these replace CREATE
// and BURN, which are refused from then; before it these are refused.
static const uint8_t ISSUED_OP_CREATE_V2 = 13;   // a new token: kind (gold, USD or general), keys, backing, burn forms
static const uint8_t ISSUED_OP_BURN_V2 = 14;     // a holder burns units, paid on Ethereum or off FreeBank
// Key rotation (D-2026-12-23-4), from the switch. Each takes the token's issuer slot, so no other issuer op on the token
// shares its block and the new key signs from the next block.
static const uint8_t ISSUED_OP_ROTATE_ISSUER = 15;   // the issuer key names its successor
static const uint8_t ISSUED_OP_ROTATE_FREEZE = 16;   // both current keys change or remove the freeze key

static const uint8_t ISSUED_KIND_GOLD_MG = 1;      // one unit = 1 mg of gold: CREATE refuses it, CREATE_V2 takes it
static const uint8_t ISSUED_KIND_USD_CENTS = 2;    // one unit = one US cent
static const uint8_t ISSUED_KIND_POOL_LP = 3;      // a token pool's LP shares (never created by CREATE)
static const uint8_t ISSUED_KIND_GENERAL = 4;      // a unit the issuer names, with its decimals (CREATE_V2); counted nowhere

/** CREATE_V2's layout version (its leading byte). */
static const uint8_t ISSUED_CREATE_V2_VERSION = 1;
/** Backing forms (CREATE_V2; a CREATE token's is Ethereum). The chain checks shape only. */
static const uint8_t ISSUED_BACKING_ETHEREUM = 1;  // the backing contract and the account holding it, 20 bytes each
static const uint8_t ISSUED_BACKING_OFFCHAIN = 2;  // a statement of where and by whom the asset is held
/** Burn forms: BURN_V2's form, and its bit in the token's accepted burn forms (CREATE_V2 declares them; a CREATE
 *  token accepts Ethereum). Ethereum: a 20-byte address. Off FreeBank: a 32-byte reference hash,
 *  SHA256(domain || salt || reference), salted so the reference can't be guessed from it (wallet: the burn reference). */
static const uint8_t ISSUED_BURN_ETHEREUM = 1;
static const uint8_t ISSUED_BURN_OFFCHAIN = 2;
static const uint8_t ISSUED_BURN_FORMS_ALL = ISSUED_BURN_ETHEREUM | ISSUED_BURN_OFFCHAIN;
static const size_t ISSUED_BURN_REF_SIZE = 32;
/** A backing statement and a general token's unit name: printable ASCII, shown to holders as written. */
static const size_t ISSUED_STATEMENT_MAX = 64;
static const size_t ISSUED_UNIT_NAME_MAX = 12;
static const uint8_t ISSUED_DECIMALS_MAX = 8;

/** Most outputs one annex may name (also bounds the per-token sums). */
static const size_t MAX_ISSUED_OUTS = 64;
/** Most distinct tokens one transaction may move (a closing house pays out each token it holds). */
static const size_t MAX_ISSUED_TOKENS_PER_TX = 8;
/** Most outpoints one FREEZE / UNFREEZE names. */
static const size_t MAX_ISSUED_FREEZE_OUTPOINTS = 64;
static const size_t MAX_ISSUED_PAYLOAD = 4096;
static const size_t ISSUED_TICKER_MAX = 12;
static const size_t ISSUED_UPSTREAM_MAX = 32;
/** The dust value an issued-token output carries (policy; consensus only needs nValue > 0 off OP_RETURN). */
static const CAmount ISSUED_COIN_VALUE = 1000;

/** The holder names the token (draft 4 A; D-2026-12-23-3), from the gold and USD switch: a pre-auth note or deposit
 *  demand may carry the kind it asks for, gold (option c) or USD (option d), and the 1 to MAX_DEMAND_CHOICE_TOKENS
 *  native charter tokens of that kind it accepts, ids strictly ascending (one encoding, and the set binary-searches).
 *  nKind 0 is no choice. The choice goes into the demand's id and its pre-auth digest only when it is present, so a
 *  demand without one keeps its bytes, id and digest; the discharge restates it, and the holder's pre-auth signature
 *  binds it to the demand id its custody carries, so a relabelled discharge doesn't verify. */
static const size_t MAX_DEMAND_CHOICE_TOKENS = 8;   // a charter's live entries (MAX_CHARTER_TOKENS)
struct DemandTokenChoice
{
    uint8_t nKind = 0;                 // ISSUED_KIND_GOLD_MG or ISSUED_KIND_USD_CENTS; 0: none
    std::vector<uint256> vTokenID;

    ADD_SERIALIZE_METHODS

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action)
    {
        READWRITE(nKind);
        READWRITE(vTokenID);
    }

    bool IsSet() const { return nKind != 0; }
    bool Contains(const uint256& id) const { return std::binary_search(vTokenID.begin(), vTokenID.end(), id); }
    friend bool operator==(const DemandTokenChoice& a, const DemandTokenChoice& b)
    {
        return a.nKind == b.nKind && a.vTokenID == b.vTokenID;
    }
};
/** A deposit DEMAND, PROTEST or DISCHARGE has no mode byte to key a choice on, so its choice is an optional trailer
 *  (D-2026-12-23-3): written only when set, read only when bytes follow the payload's last field. A payload without one
 *  keeps its old bytes; every valid payload before the switch ends at its last field (DecodeDepositPayload needs the
 *  stream empty), so a trailer was never valid there. One encoding: a trailer that reads as no choice (kind 0, or an
 *  empty list) doesn't decode. The kind byte leads the trailer and the shape checks it, so its fields never follow from
 *  a size. */
template <typename Stream>
void SerChoiceTrailer(Stream& s, DemandTokenChoice& c, CSerActionSerialize)
{
    if (c.IsSet())
        ::Serialize(s, c);
}
template <typename Stream>
void SerChoiceTrailer(Stream& s, DemandTokenChoice& c, CSerActionUnserialize)
{
    if (s.empty())
        return;
    ::Unserialize(s, c);
    if (!c.IsSet())
        throw std::ios_base::failure("a token choice trailer of no kind");
}
template <typename Stream>
void SerChoiceTrailer(Stream& s, std::vector<DemandTokenChoice>& v, CSerActionSerialize)
{
    if (!v.empty())
        ::Serialize(s, v);
}
template <typename Stream>
void SerChoiceTrailer(Stream& s, std::vector<DemandTokenChoice>& v, CSerActionUnserialize)
{
    if (s.empty())
        return;
    ::Unserialize(s, v);
    if (v.empty())
        throw std::ios_base::failure("an empty token choice trailer");
}
/** A present choice's shape: the gold or USD kind, 1 to MAX_DEMAND_CHOICE_TOKENS ids, strictly ascending, none null.
 *  (A choice demand is also at least 10 g, the swap's minimum: note.h NOTE_SWAP_MIN_MG.) */
bool DemandTokenChoiceShapeOK(const DemandTokenChoice& c);
/** Draft 4 B: the house may deliver the named tokens only within this many clock blocks of the demand (about an hour);
 *  after that it pays sECX at the bid recorded at the demand (RecordDemandBid). */
static const int64_t DEMAND_CHOICE_TOKEN_CLOCK_BLOCKS = 6;
/** Draft 4 A: a charter entry a choice names must have been added at least this long before the demand's block (the
 *  chain clock's monotone time, the clock its nAddedTime is in). */
static const int64_t DEMAND_CHOICE_CHARTER_AGE_SECS = 30 * 86400;
/** D-2026-12-23-9: W, a demand's window in blocks. A demand is priced over the W blocks ending at its own (the highest
 *  bid in them, recorded by RecordDemandBid), so from the gold and USD switch every note and deposit DEMAND carries S, the
 *  height whose bid its holder saw (the wallet signs tip + 1), and confirms only at S <= h <= S + W - 1: a demand left
 *  waiting while the house cuts its bid expires instead of confirming at the cut price. The window binds only the
 *  demand's own confirmation: no later op on its notes or receipt (a REDEEM, a discharge, a protest, an upgrade) is
 *  refused for its age. S rides in the payload's trailer (NoteDemand, DepositDemand), in the demand id only when
 *  present, so a demand without one keeps its old bytes, id and digests. */
static const uint32_t DEMAND_PRICE_WINDOW_BLOCKS = 12;
/** A demand carrying S = nBidHeight can no longer confirm at block nHeight (h > S + 11). 0 is no S. */
inline bool DemandBidWindowPassed(uint32_t nBidHeight, int nHeight)
{
    return nBidHeight != 0 && (int64_t)nHeight > (int64_t)nBidHeight + DEMAND_PRICE_WINDOW_BLOCKS - 1;
}
/** Why a demand carrying S = nBidHeight (0: none) can't confirm at block nHeight, with fSwitchOn = NativeTokensOn(nHeight):
 *  nullptr if it can, else the refusal's suffix ("bad-note-demand-" or "bad-deposit-demand-" goes before it):
 *  "no-bid-height" (the switch is on and there is no S), "bid-height-not-yet" (S before the switch), "bid-height"
 *  (h < S, signed for a bid not yet in effect) or "expired" (h > S + 11). */
const char* DemandBidHeightRefusal(uint32_t nBidHeight, int nHeight, bool fSwitchOn);
/** tx is a note or deposit DEMAND whose payload decodes; nBidHeight is its S (0: none). */
bool DemandTxBidHeight(const CTransaction& tx, uint32_t& nBidHeight);
/** S's trailer on a NoteDemand (D-2026-12-23-9): written only when set, read only when bytes follow the payload's last
 *  field (the choice in modes 3 and 4, which the mode keys, never a size). One encoding: a trailer of 0 doesn't decode.
 *  SerU32Trailer (credittrailer.h) under its old name. */
template <typename Stream, typename Operation>
void SerBidHeightTrailer(Stream& s, uint32_t& nBidHeight, Operation ser_action)
{
    SerU32Trailer(s, nBidHeight, ser_action);
}

/** CREATE: a new token. Its id is this transaction's txid. The issuer key signs MINT, the freeze key (optional, declared
 *  here or never) signs FREEZE / UNFREEZE. The backing contract is the Ethereum token held as backing, the backing
 *  address the Ethereum account holding it; the upstream id names the company behind the contract (checked for shape
 *  and kept in the token record; no consensus limit counts by it). */
struct IssuedCreate
{
    uint8_t nKind = 0;
    std::string strTicker;
    std::vector<unsigned char> vchIssuerKey;        // 33-byte compressed key
    std::vector<unsigned char> vchFreezeKey;        // empty, or a 33-byte compressed key
    std::vector<unsigned char> vchBackingContract;  // 20 bytes
    std::vector<unsigned char> vchBackingAddress;   // 20 bytes
    std::string strUpstream;
    uint32_t nIssuerHouseID = 0;                    // 0: no house issues it (the house link comes with the house machine)
    std::vector<unsigned char> vchIssuerSig;        // the issuer key over IssuedSigHash

    ADD_SERIALIZE_METHODS

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action)
    {
        READWRITE(nKind);
        READWRITE(LIMITED_STRING(strTicker, ISSUED_TICKER_MAX));
        READWRITE(vchIssuerKey);
        READWRITE(vchFreezeKey);
        READWRITE(vchBackingContract);
        READWRITE(vchBackingAddress);
        READWRITE(LIMITED_STRING(strUpstream, ISSUED_UPSTREAM_MAX));
        READWRITE(nIssuerHouseID);
        READWRITE(vchIssuerSig);
    }
};

/** CREATE_V2 (D-2026-12-23-3): CREATE with a version, the gold and general kinds, the backing form and the burn forms.
 *  Kind: gold (mg) or USD (cents), with no unit name and decimals 0 (the kind fixes them); or general, with a unit name
 *  (1-12 printable characters) and 0-8 decimals. Backing: Ethereum (contract and address, statement empty) or off
 *  FreeBank (a 1-64 character statement, contract and address empty). Burn forms: a non-empty subset of
 *  ISSUED_BURN_FORMS_ALL. The burn minimum is the issuer's smallest redemption, at least the kind's floor
 *  (IssuedBurnMinFloor). The rest as CREATE.
 *  A freeze key, when named, signs too (D-2026-12-24-1: no key is named without its holder's act): vchFreezeKeySig over
 *  IssuedSigHash, empty when no freeze key is named. */
struct IssuedCreateV2
{
    uint8_t nVersion = ISSUED_CREATE_V2_VERSION;
    uint8_t nKind = 0;
    std::string strTicker;
    std::string strUnitName;
    uint8_t nDecimals = 0;
    std::vector<unsigned char> vchIssuerKey;
    std::vector<unsigned char> vchFreezeKey;
    uint8_t nBackingForm = 0;
    std::vector<unsigned char> vchBackingContract;
    std::vector<unsigned char> vchBackingAddress;
    std::string strBackingStatement;
    uint8_t nBurnForms = 0;
    uint64_t nBurnMinUnits = 0;
    std::string strUpstream;
    uint32_t nIssuerHouseID = 0;
    std::vector<unsigned char> vchIssuerSig;
    std::vector<unsigned char> vchFreezeKeySig;   // the named freeze key's signature; empty when none is named

    ADD_SERIALIZE_METHODS

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action)
    {
        READWRITE(nVersion);
        READWRITE(nKind);
        READWRITE(LIMITED_STRING(strTicker, ISSUED_TICKER_MAX));
        READWRITE(LIMITED_STRING(strUnitName, ISSUED_UNIT_NAME_MAX));
        READWRITE(nDecimals);
        READWRITE(vchIssuerKey);
        READWRITE(vchFreezeKey);
        READWRITE(nBackingForm);
        READWRITE(vchBackingContract);
        READWRITE(vchBackingAddress);
        READWRITE(LIMITED_STRING(strBackingStatement, ISSUED_STATEMENT_MAX));
        READWRITE(nBurnForms);
        READWRITE(nBurnMinUnits);
        READWRITE(LIMITED_STRING(strUpstream, ISSUED_UPSTREAM_MAX));
        READWRITE(nIssuerHouseID);
        READWRITE(vchIssuerSig);
        READWRITE(vchFreezeKeySig);
    }
};

/** MINT: nUnits new units of tokenID, placed by the annex. */
struct IssuedMint
{
    uint256 tokenID;
    uint64_t nUnits = 0;
    std::vector<unsigned char> vchIssuerSig;

    ADD_SERIALIZE_METHODS

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action)
    {
        READWRITE(tokenID);
        READWRITE(nUnits);
        READWRITE(vchIssuerSig);
    }
};

/** BURN: the holder (whose inputs' signatures authorise it) burns nUnits of tokenID and asks to be paid on Ethereum
 *  at vchEthDest. The burn joins the token's queue (CIssuedBurn, with the token's running total nCumUnits). */
struct IssuedBurn
{
    uint256 tokenID;
    uint64_t nUnits = 0;
    std::vector<unsigned char> vchEthDest;   // 20 bytes

    ADD_SERIALIZE_METHODS

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action)
    {
        READWRITE(tokenID);
        READWRITE(nUnits);
        READWRITE(vchEthDest);
    }
};

/** BURN_V2 (D-2026-12-23-3): BURN in one of the token's burn forms, with at least its burn minimum. vchDest is the
 *  20-byte Ethereum address (ISSUED_BURN_ETHEREUM) or the 32-byte reference hash (ISSUED_BURN_OFFCHAIN), never all
 *  zero. The burn joins the token's queue as BURN's does. */
struct IssuedBurnV2
{
    uint256 tokenID;
    uint64_t nUnits = 0;
    uint8_t nForm = 0;
    std::vector<unsigned char> vchDest;

    ADD_SERIALIZE_METHODS

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action)
    {
        READWRITE(tokenID);
        READWRITE(nUnits);
        READWRITE(nForm);
        READWRITE(vchDest);
    }
};

/** ROTATE_ISSUER (D-2026-12-23-4): the current issuer key signs its successor (a 33-byte compressed key, not the
 *  current one), and the successor signs too (D-2026-12-24-1). Both over IssuedSigHash, like MINT. */
struct IssuedRotateIssuer
{
    uint256 tokenID;
    std::vector<unsigned char> vchNewKey;
    std::vector<unsigned char> vchIssuerSig;
    std::vector<unsigned char> vchNewKeySig;   // the successor's signature

    ADD_SERIALIZE_METHODS

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action)
    {
        READWRITE(tokenID);
        READWRITE(vchNewKey);
        READWRITE(vchIssuerSig);
        READWRITE(vchNewKeySig);
    }
};

/** ROTATE_FREEZE (D-2026-12-23-4): the current issuer key and the current freeze key both sign a new freeze key (33
 *  bytes, not the current one) or its removal (empty). A token with no freeze key never gets one, and a freeze key
 *  can't be removed while any of the token's units are frozen (nobody could unfreeze them, and frozen units can't be
 *  burnt). A new freeze key signs too (D-2026-12-24-1); a removal has no new key and no third signature. */
struct IssuedRotateFreeze
{
    uint256 tokenID;
    std::vector<unsigned char> vchNewKey;
    std::vector<unsigned char> vchIssuerSig;
    std::vector<unsigned char> vchFreezeSig;
    std::vector<unsigned char> vchNewKeySig;   // the new freeze key's signature; empty on a removal

    ADD_SERIALIZE_METHODS

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action)
    {
        READWRITE(tokenID);
        READWRITE(vchNewKey);
        READWRITE(vchIssuerSig);
        READWRITE(vchFreezeSig);
        READWRITE(vchNewKeySig);
    }
};

/** FREEZE / UNFREEZE: the freeze key sets the frozen units of each named coin of tokenID (FREEZE may only raise them,
 *  UNFREEZE only lower them). A freeze zeroes value for counting, never spendability. */
struct IssuedFreeze
{
    uint256 tokenID;
    std::vector<COutPoint> vOutpoint;
    std::vector<uint64_t> vFrozen;           // the new frozen units, parallel to vOutpoint
    std::vector<unsigned char> vchFreezeSig;

    ADD_SERIALIZE_METHODS

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action)
    {
        READWRITE(tokenID);
        READWRITE(vOutpoint);
        READWRITE(vFrozen);
        READWRITE(vchFreezeSig);
    }
};

/** Token pools (GOLD_USD_SCOPE.md step 4, call 3; D-2026-11-01-6 items 1 and 4). The pool's reserves ARE its two
 *  custody coins at TokenPoolScript: vout[0] carries the token units (annex), vout[1] the sats. Every pool op spends
 *  the current pair at vin[0] / vin[1] and re-creates it at vout[0] / vout[1], so a swap is checked from the coins it
 *  spends and swaps chain within a block. Amounts out are exact (the inputs fix the reserves). */
struct IssuedPoolCreate
{
    uint256 tokenID;
    uint32_t nFeeBps = 0;
    uint64_t nInitUnits = 0;
    int64_t nInitSats = 0;
    uint64_t nLpOut = 0;       // the creator's LP shares: floor(sqrt(units * sats)) - POOL_MIN_LIQUIDITY, at vout[2]

    ADD_SERIALIZE_METHODS

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action)
    {
        READWRITE(tokenID);
        READWRITE(nFeeBps);
        READWRITE(nInitUnits);
        READWRITE(nInitSats);
        READWRITE(nLpOut);
    }
};

struct IssuedPoolAdd
{
    uint256 tokenID;
    uint64_t nPriorLpSupply = 0;   // checked against the pool record at connect
    uint64_t nAddUnits = 0;
    int64_t nAddSats = 0;
    uint64_t nLpMinted = 0;        // at vout[2]

    ADD_SERIALIZE_METHODS

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action)
    {
        READWRITE(tokenID);
        READWRITE(nPriorLpSupply);
        READWRITE(nAddUnits);
        READWRITE(nAddSats);
        READWRITE(nLpMinted);
    }
};

struct IssuedPoolRemove
{
    uint256 tokenID;
    uint64_t nPriorLpSupply = 0;
    uint64_t nBurnLp = 0;
    uint64_t nUnitsOut = 0;
    int64_t nSatsOut = 0;

    ADD_SERIALIZE_METHODS

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action)
    {
        READWRITE(tokenID);
        READWRITE(nPriorLpSupply);
        READWRITE(nBurnLp);
        READWRITE(nUnitsOut);
        READWRITE(nSatsOut);
    }
};

struct IssuedPoolSwap
{
    uint256 tokenID;
    uint8_t fSellTokens = 0;   // 1: token units in, sats out; 0: sats in, token units out
    uint64_t nAmountIn = 0;
    uint64_t nAmountOut = 0;   // == PoolSwapOut on the reserves the inputs carry

    ADD_SERIALIZE_METHODS

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action)
    {
        READWRITE(tokenID);
        READWRITE(fSellTokens);
        READWRITE(nAmountIn);
        READWRITE(nAmountOut);
    }
};

/** The pool record (units DB, UNITS_TOKEN_POOL + token id): what the custody pair holds, and the LP supply. */
struct CTokenPool
{
    uint256 tokenID;
    uint32_t nFeeBps = 0;
    uint64_t nLpSupply = 0;        // including the locked POOL_MIN_LIQUIDITY
    uint64_t nUnits = 0;           // = the token custody coin's units
    int64_t nSats = 0;             // = the sats custody coin's value
    COutPoint outToken;
    COutPoint outSats;
    int32_t nCreateHeight = 0;

    ADD_SERIALIZE_METHODS

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action)
    {
        READWRITE(tokenID);
        READWRITE(nFeeBps);
        READWRITE(nLpSupply);
        READWRITE(nUnits);
        READWRITE(nSats);
        READWRITE(outToken);
        READWRITE(outSats);
        READWRITE(nCreateHeight);
    }
};

/** The token's chain record (units DB, key UNITS_ISSUED_TOKEN + id). */
struct CIssuedToken
{
    uint256 tokenID;
    uint8_t nKind = 0;
    std::string strTicker;
    std::vector<unsigned char> vchIssuerKey;
    std::vector<unsigned char> vchFreezeKey;
    std::vector<unsigned char> vchBackingContract;
    std::vector<unsigned char> vchBackingAddress;
    std::string strUpstream;
    uint32_t nIssuerHouseID = 0;
    int32_t nCreateHeight = 0;
    uint64_t nSupply = 0;          // units minted less units burned
    uint64_t nBurnSeq = 0;         // burns queued so far (the next burn's sequence number)
    // Gold and USD (D-2026-12-23-3; disk format 8). A CREATE token: no unit name, decimals 0, Ethereum backing, the
    // Ethereum burn form, a burn minimum of ISSUED_BURN_MIN_UNITS. LP shares: no backing, no burn form (never burnt).
    std::string strUnitName;
    uint8_t nDecimals = 0;
    uint8_t nBackingForm = 0;
    std::string strBackingStatement;
    uint8_t nBurnForms = 0;
    uint64_t nBurnMinUnits = 0;
    // The token's frozen units across its live coins (disk format 8): FREEZE raises it, UNFREEZE lowers it, and the
    // frozen-flow rule keeps it through every spend (frozen units are never burnt). ROTATE_FREEZE's removal reads it.
    uint64_t nFrozenUnits = 0;
    // When each key last changed (D-2026-12-23-4: the app shows it; disk format 8): the creation height, then each
    // rotation's.
    int32_t nIssuerKeyHeight = 0;
    int32_t nFreezeKeyHeight = 0;

    ADD_SERIALIZE_METHODS

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action)
    {
        READWRITE(tokenID);
        READWRITE(nKind);
        READWRITE(LIMITED_STRING(strTicker, ISSUED_TICKER_MAX));
        READWRITE(vchIssuerKey);
        READWRITE(vchFreezeKey);
        READWRITE(vchBackingContract);
        READWRITE(vchBackingAddress);
        READWRITE(LIMITED_STRING(strUpstream, ISSUED_UPSTREAM_MAX));
        READWRITE(nIssuerHouseID);
        READWRITE(nCreateHeight);
        READWRITE(nSupply);
        READWRITE(nBurnSeq);
        READWRITE(LIMITED_STRING(strUnitName, ISSUED_UNIT_NAME_MAX));
        READWRITE(nDecimals);
        READWRITE(nBackingForm);
        READWRITE(LIMITED_STRING(strBackingStatement, ISSUED_STATEMENT_MAX));
        READWRITE(nBurnForms);
        READWRITE(nBurnMinUnits);
        READWRITE(nFrozenUnits);
        READWRITE(nIssuerKeyHeight);
        READWRITE(nFreezeKeyHeight);
    }
};

class CScript;
/** A token pool's custody script: <"FBTP" + token id> OP_DROP OP_TRUE, custody-tagged. */
CScript TokenPoolScript(const uint256& tokenID);
/** D-2026-11-04-1 (3b): the unspendable output a token or pool creation burns its fee to (OP_RETURN "FBCF"). */
CScript CreationBurnScript();
/** D-2026-11-04-1 (3d): the smallest BURN: 1,000 units (ten dollars of a dollar token). */
static const uint64_t ISSUED_BURN_MIN_UNITS = 1000;
/** The highest burn minimum a token a house's charter names may declare (design 12-23, D-2026-12-23-3): the
 *  native-demand minimum, 10 g of gold or 1,000 dollars. Above it an issuer could end on-chain redemption, and with it
 *  the public count of unpaid burns; such a token is never a charter entry. Issuers outside houses keep any minimum. */
static const uint64_t ISSUED_CHARTER_BURN_MIN_CAP_GOLD_MG = 10000;
static const uint64_t ISSUED_CHARTER_BURN_MIN_CAP_USD_CENTS = 100000;
/** The lowest burn minimum a CREATE_V2 may declare, by kind (D-2026-12-23-3, design K): USD ISSUED_BURN_MIN_UNITS (ten
 *  dollars, as BURN); gold 100 mg (about ten dollars at today's price); general 1 unit (its issuer knows what it costs
 *  to redeem). 0 for a kind CREATE_V2 refuses. */
static const uint64_t ISSUED_BURN_MIN_GOLD_MG = 100;
uint64_t IssuedBurnMinFloor(uint8_t nKind);
class CUnitsView;
namespace Consensus { struct GramParams; }
bool IsTokenPoolScript(const CScript& script, uint256* pTokenID = nullptr);
/** The pool's LP-share token id: SHA256d("FreeBank token pool LP" || token id). */
uint256 LpTokenID(const uint256& tokenID);
/** Is this a pool op (ISSUED_OP_POOL_*)? */
inline bool IsIssuedPoolOp(uint8_t nOp) { return nOp >= ISSUED_OP_POOL_CREATE && nOp <= ISSUED_OP_POOL_SWAP; }
/** The token a pool op names, from its payload (null if it doesn't decode). */
uint256 IssuedPoolOpToken(const CTransaction& tx);
/** The token a key rotation (ROTATE_ISSUER, ROTATE_FREEZE) names, from its payload (null if it doesn't decode or the
 *  op is another). */
uint256 IssuedRotateOpToken(const CTransaction& tx);

/** One queued burn (units DB, key UNITS_ISSUED_BURN + token + sequence). */
struct CIssuedBurn
{
    uint64_t nUnits = 0;
    std::vector<unsigned char> vchDest;   // the Ethereum address (20 bytes) or the reference hash (32), by nForm
    int32_t nHeight = 0;
    uint256 txid;
    uint64_t nCumUnits = 0;   // D-2026-11-04-1 (3d): this burn's units plus every earlier burn's of the token
    uint8_t nForm = ISSUED_BURN_ETHEREUM;   // disk format 8 (BURN's is Ethereum)

    ADD_SERIALIZE_METHODS

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action)
    {
        READWRITE(nUnits);
        READWRITE(vchDest);
        READWRITE(nHeight);
        READWRITE(txid);
        READWRITE(nCumUnits);
        READWRITE(nForm);
    }
};

template <typename T>
bool DecodeIssuedPayload(const std::vector<unsigned char>& vch, T& payload);

/** The digest a token key signs for a v18 op: the op, the payload with its signature emptied, the transaction's
 *  prevouts (so a signature can't be replayed in another transaction), its outputs and its annex. */
uint256 IssuedSigHash(const CTransaction& tx);

/** The units and frozen units a transaction's annex places, per token. False on a units overflow. */
bool IssuedSumAnnex(const CTransaction& tx, std::map<uint256, uint64_t>& mapUnits, std::map<uint256, uint64_t>& mapFrozen);

/** The annex entry for output n, or null. */
const CIssuedOut* FindIssuedOut(const CTransaction& tx, uint32_t n);
/** What a payload signature over "the outputs" binds on a credit transaction - the outputs (BillHashOutputs) AND the
 *  annex, so a relayer can't move or drop the issued units when no input is script-signed. CreditTxSigHash binds it. */
uint256 CreditHashOutputs(const CTransaction& tx);

/** The ONE digest every payload tx signature signs (docs-local/drafts/STAGE0_BC_DESIGN.md). It covers the whole
 *  transaction except the signatures: a per-op domain string (it also separates roles within one op), the network,
 *  the version, the op and the payload's binding form (CreditBindingHash: the payload with its signature fields and
 *  their approver indices stripped, plus the issued annex), every prevout and nSequence and nLockTime
 *  (BillTxBindingHash), and every output (CreditHashOutputs). A payload signature made with it can never be moved to
 *  another transaction, nor survive a change to any field it doesn't strip. Standing authorizations (signed before the
 *  tx exists) are the declared exceptions: IsStandingAuthorizationDomain. */
uint256 CreditTxSigHash(const CTransaction& tx, const std::string& strDomain);
/** The same, also binding the canonical id (a bill's billID, a house's houseID) of the record the op acts on: payloads
 *  name bills and houses by dense id, which a reorg can renumber, so a signature stays with the record it was made
 *  for. */
uint256 CreditTxSigHash(const CTransaction& tx, const std::string& strDomain, const uint256& canonicalId);
/** A script gold can't be paid to - unspendable, or another family's tagged script (house / bill / pool escrow,
 *  pre-auth custody, a token pool's custody, the mutual fund). Annex outputs, pre-auth demands' and token claims'
 *  payout scripts are all refused on these. */
bool IsGoldUnpayableScript(const CScript& script);
/** A payout a house must pay (SWAP, note DEMAND, deposit DEMAND/PROTEST): exactly P2PKH, P2SH, P2WPKH or P2WSH,
 *  and not gold-unpayable. */
bool IsHousePayableScript(const CScript& script);

/** AddCoins / the mempool view: tag output n from the annex (payload-pure, so connect == rollforward == mempool). */
void ApplyIssuedCoinTags(const CTransaction& tx, uint32_t n, Coin& coin);

/** Context-free (CheckTransaction): the annex's shape (sorted, in range, units > 0, frozen <= units, at most
 *  MAX_ISSUED_TOKENS_PER_TX tokens, no OP_RETURN output), which transactions may carry one, and the shape of a v18
 *  payload. False with strReason set otherwise. */
bool CheckIssuedShape(const CTransaction& tx, std::string& strReason);

/** CheckTxInputs: issued units are conserved per token (a MINT adds, a BURN removes); issued inputs only in a
 *  transaction that may carry an annex; an annex token not among the inputs only as a MINT's. vSpent[i] is the coin
 *  vin[i] spends. */
bool CheckIssuedFlow(const CTransaction& tx, const std::vector<const Coin*>& vSpent, std::string& strReason);
/** May tx carry issued units (and so spend issued coins, CheckIssuedFlow)? The v18 MINT, BURN, BURN_V2, TRANSFER and pool
 *  ops, and the token discharges (a note REDEEM of the choice form, a deposit DISCHARGE with choices). Payload bytes
 *  only. */
bool IssuedAnnexAllowed(const CTransaction& tx);

class CCoinsViewCache;
class CUnitsView;
class CValidationState;
enum class OpPath : uint8_t;   // consensus/validation.h
namespace Consensus { struct GramParams; }

/** Against and into the units state (ConnectBlock; the mempool on a throwaway view): the frozen units a transaction
 *  spends go where its annex says (a later FREEZE is read from the units DB); a v18 op's keys, token and effects. The
 *  inputs must still be unspent in `view`. */
struct CHouse;
/** Would a pooled rate POST still apply at the tip? The same
 *  checks as ConnectIssuedTx's POST branch (the rate key's signature, then spread, rise cap and restore at the tip's
 *  clock), on a scratch view over the units DB, and no coins: safe before a reorg's re-adds. False with strReject when
 *  it no longer would. A non-POST tx is never stale here. */
bool HouseRatePostStillValid(const CTransaction& tx, int nHeight, std::string& strReject);
/** Is tx a SETKEY, charter or vault op whose op count a newer one has passed (stale at the tip)? */
bool HouseRateOpCountStale(const CTransaction& tx, std::string& strReject);
/** The ops HouseRateOpCountStale can find stale (a rate op, CHARTER, VAULT), by kind alone: it answers false for any
 *  other, and CTxMemPool::check() asserts each pooled one is in the rate walks' index (IsRateWalkOp). */
bool HouseRateOpStaleCountable(const CTransaction& tx);

/** On the pool's paths (ATMP, the sweep) every refusal scores DoS 0 (MempoolRefusalScoresZero): its verdicts read units
 *  state a block can change (a pool created, a pooled MINT's supply). The block path keeps DoS 100. */
bool ConnectIssuedTx(const CTransaction& tx, const CCoinsViewCache& view, CUnitsView& units, int nHeight,
                     CValidationState& state, OpPath path);

/** D-2026-11-07-1 (GOLD_B.md §5): a house's capital as the floors and the ramp count it, in mg at the house's
 *  highest ask of the last 30 days (so a lower quote can't raise it): its sECX escrow (the active partners' pledges) and
 *  its till - sECX it proved it controls, amountTillSats (the issuing transaction's own reserve proofs where it carries
 *  them, else its last attestation while fresh: HouseAttestedTillSats). False: the house has posted no rate, and so
 *  can't issue. Against the open ReadViewScope's views, each read's named inside (readview.h). */
struct CHouseCapital {
    uint64_t nEscrowMg = 0;
    uint64_t nTillMg = 0;
    uint64_t nCapacityMg = 0;   // the ramp (GOLD_B §5): notes + deposits may reach this (each tranche at its multiple)
};
class CHouse;
/** A till's gold and USD token holdings, (token id, unfrozen units); the same typedef as house.h's. */
typedef std::vector<std::pair<uint256, uint64_t>> HouseTillTokens;
bool HouseCapitalForChecks(const CHouse& house, int nHeight, CAmount amountTillSats, CHouseCapital& cap);
/** D-2026-11-29-1: HouseCapitalForChecks' verdict and nTillMg without its tranche walk (the till needs only the
 *  30-day highest ask) - for the callers that read the till alone (the till cap, GoldParEligible, GoldTillRatioBps, the
 *  deferral floor). Under the unit tests' override it asks HouseCapitalForChecks, so the two never differ. */
/** pvTokens (D-2026-12-23-3, draft 4 F): the till's gold and USD token holdings, counted as TillWithTokensMg says. */
bool HouseTillMgForChecks(const CHouse& house, int nHeight, CAmount amountTillSats, uint64_t& nTillMgOut,
                          const HouseTillTokens* pvTokens = nullptr);
/** Draft 4 F: K = the sum over tokens of min(t_i, floor(T / 2)), T = the sum of t_i (each in mg): no token counts for
 *  more than half of the tokens held, so a house with one issuer counts half its holdings. */
uint64_t TillTokenHalfSum(const std::vector<uint64_t>& vValueMg);
/** Each token's part of K: min(t_i, floor(T / 2)), in vValueMg's order (TillTokenHalfSum is their sum, capped at
 *  MAX_MONEY). gethousecapital shows them, so the app reads the chain's split and never computes its own. */
std::vector<uint64_t> TillTokenCounted(const std::vector<uint64_t>& vValueMg);
/** Draft 4 F: the till in mg, S + min(K, S): the tokens count for at most as much as the sECX (S, in mg). */
uint64_t TillWithTokensMg(uint64_t nSecxMg, uint64_t nTokenMg);
/** K for a house's token holdings at nHeight. Each token counts while it is a live native entry of the house's charter
 *  and gold or USD, read at the block's start (draft 4 J): gold at its units (mg), USD at floor(cents x 1000 / the
 *  house's 30-day highest USD ask), 0 with no USD rate. 0 before the switch. */
uint64_t HouseTokenTillMg(const CHouseHeader& house, int nHeight, const HouseTillTokens& vTokens);
/** t_i for each of vTokens, in its order, as HouseTokenTillMg values them (0 for a token that doesn't count; all 0
 *  before the switch). HouseTokenTillMg is TillTokenHalfSum of these. */
std::vector<uint64_t> HouseTokenTillValues(const CHouseHeader& house, int nHeight, const HouseTillTokens& vTokens);
struct HouseTokenCountMemo;   // houserate.h (it holds a CChainClock)
/** Draft 4 I: may this token coin (a reserve proof's) count in house nHouseID's till at nHeight? Gold or USD, a live
 *  native entry of the house's charter, read at the block's start; nUnitsOut = its unfrozen units. strWhy: the
 *  refusal's suffix (-coin-token-kind, -coin-token-charter). pMemo: reads shared with the set's other coins (none: this
 *  coin's own). */
bool HouseTokenCoinCountable(uint32_t nHouseID, const COutPoint& out, const Coin& coin, int nHeight, uint64_t& nUnitsOut,
                             std::string& strWhy, HouseTokenCountMemo* pMemo = nullptr);
/** The token holdings the house last attested, while that attestation is fresh (as HouseAttestedTillSats); else none. */
HouseTillTokens HouseAttestedTillTokens(const CHouseHeader& house, int nHeight);
/** Draft 4 C: what a DEFER must lock in sECX: the attested sECX plus the token part of the till at its 30-day highest
 *  ask, rounded up: amountLastAttestReserves + ceil(min(K, S) x A30 / 1000). */
CAmount HouseDeferLockSats(const CHouseHeader& house, int nHeight);
/** Regtest log only: the cap inputs (rate, ramp tranches, owed parts, till) and the
 *  results HouseCapitalForChecks gives for the house at nHeight, as key=value fields on one line. */
std::string HouseCapsLogFields(const CHouse& house, int nHeight, CAmount amountTillSats);
/** The house's active escrow in mg at its highest ask of the last 30 days (HouseCapitalForChecks' nEscrowMg on the
 *  real path, never the test override). False and 0 when the house has no rate. */
bool HouseEscrowMgForChecks(const CHouse& house, int nHeight, uint64_t& nEscrowMg);
/** What the house owes at the noteholders' rank beyond its notes - pending swaps plus live shortfalls
 *  (MaterializeInsolvency's lapse) - in mg, 128-bit. Counted by the issuing caps, the deferred house's recovery floor,
 *  GoldParEligible and GoldTillRatioBps. */
unsigned __int128 HouseOwedOutsideNotesMg(const CHouse& house, int nHeight);
/** The sECX the house last attested, while that attestation is fresh at nHeight (HOUSE_ATTEST_STALENESS); else 0. */
CAmount HouseAttestedTillSats(const CHouseHeader& house, int nHeight);
/** Unit tests only: when set, HouseCapitalForChecks returns this instead (the fixture emulates the pre-gram caps). */
extern std::function<void(const CHouse&, int, CHouseCapital&)> g_fnCapitalForChecksTestOverride;

/* The view a check reads (the block so far, or its start) and the scope that sets it: readview.h ReadViewScope. */

/** Par-eligible for settlement: effectively Open, and its till (attested sECX at A30) at least nTillMinBps of
 *  its notes. */
bool GoldParEligible(const CHouse& house, int nHeight);
/** D-2026-11-05-1: the redemption spread, basis points. Zero at an Open house (par while it pays) and at a house
 *  with no notes. Otherwise (Stressed, Deferred) the brassage curve (BrassageBpsAt) on the till / notes (both mg; the
 *  till is attested sECX at A30) against the till floor (nTillMinBps, 2%): par at or above the floor, rising to
 *  the full 4% at a quarter of it. Paid in sECX at the house's bid into the escrow pot. */
uint32_t GoldBrassageBps(const CHouse& house, int nHeight);
/** The spread nUnits owe at this house now - GoldBrassageBps's cases, the amount rounded up once over the exact
 *  curve (BrassageAmountAt). What consensus charges; GoldBrassageBps stays for display. */
CAmount GoldBrassageAmount(const CHouse& house, int nHeight, uint64_t nUnits);
/** GoldBrassageAmount for each of several redemptions against one house state (a batched discharge: each holder bears
 *  the spread on its own units), the till ratio read once. vSpread[i] is what GoldBrassageAmount(vUnits[i]) returns.
 *  With pvSpreadDown, the same amounts rounded down too: the deduction from a holder's floor where the family rules
 *  round it down (the pot keeps vSpread). */
void GoldBrassageAmounts(const CHouse& house, int nHeight, const std::vector<uint64_t>& vUnits,
                         std::vector<CAmount>& vSpread, std::vector<CAmount>* pvSpreadDown = nullptr);
/** The till / notes ratio, basis points, capped at 10000 (10000 with no notes). */
uint32_t GoldTillRatioBps(const CHouse& house, int nHeight);

/** D-2026-11-04-1 (3c): the interest a house's demanded notes (plain and pre-auth) have accrued by nHeight, in mg,
 *  in view v (readview.h). */
uint64_t HouseDemandInterestForChecks(ReadView v, const CHouse& house, int nHeight);
/** D-2026-11-04-1 (3c): the demanded-notes index (units DB 'q': units of demanded notes per house and demand tag), kept
 *  from the note coins each block spends (before its coins update) and creates (after); HouseDemandInterestForChecks
 *  reads it. */
class CCoinsViewCache;
void UnitsQueueSpend(CUnitsView& units, const CTransaction& tx, const CCoinsViewCache& view);
void UnitsQueueCreate(CUnitsView& units, const CTransaction& tx, const CCoinsViewCache& view);


#endif // BITCOIN_ISSUED_H
