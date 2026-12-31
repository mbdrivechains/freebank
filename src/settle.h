// Copyright (c) 2026 The FreeBank developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_SETTLE_H
#define BITCOIN_SETTLE_H

// SETTLEMENT / PAR-ATTRACTOR: SETTLE_EXCHANGE and SETTLE_OP_NET.
// Design: docs-local/PHASE3_7_SETTLEMENT.md; netting: gateway/docs/freebank/NETTING_DESIGN.md.
//
// Settlement is a TRANSACTION, not an epoch. Two par-eligible houses co-sign
// one v16 tx: each presents an exact-sum bundle of the OTHER's notes; both
// bundles burn (REDEEM semantics - the counters only ever move against real
// spent coins), both nMintedUnits fall, and the net difference (mg) is paid in
// base coin to the creditor house's declared vchRedemptionDestPK, between the
// lower bid and the higher ask of the two houses' rates in effect (GOLD_B.md §3).
// Par needs no oracle: the rates are the houses' own posts, read from the chain.
// Nothing here is block-periodic (cadence is an eligibility
// comparison against CHouse.nLastSettleHeight, never a sweep) and NO v16
// consensus path reads, writes or spends pool state - LP neutrality is
// structural, not policed.
//
// Op namespace: EXCHANGE (1) and NET (4). PRESENT (unilateral presentment) and
// DRAW (a consensus-drawable response from escrowed reserves) keep 2 and 3
// RESERVED.

#include <amount.h>
#include <serialize.h>
#include <uint256.h>

#include <stdint.h>
#include <string>
#include <vector>

class CTransaction;

static const uint8_t SETTLE_OP_EXCHANGE = 1;   // bilateral co-signed par-exchange
// static const uint8_t SETTLE_OP_PRESENT = 2; // RESERVED - unilateral presentment
// static const uint8_t SETTLE_OP_DRAW    = 3; // RESERVED - escrowed-reserve response
// Multilateral netting, the Edinburgh exchange opt-in (gateway/docs/freebank/NETTING_DESIGN.md). Two or more
// houses, every one signs; only net positions pay. No cap on the number of houses.
static const uint8_t SETTLE_OP_NET = 4;

// A residual band around par, basis points. No consensus check reads it: a
// mode-1 residual is bounded by the houses' rates (SettleResidualInBand: |dU| at
// the lower bid <= residual*1000 <= |dU| at the higher ask), and the band's
// width by SETTLE_MAX_BAND_BPS.
static const uint32_t SETTLE_PAR_BAND_BPS = 50;

// Minimum mode-1 residual. Below it the pair should equalize to mode 0 via
// note-splitting.
/** D-2026-11-11-2: the least a mode-1 residual, and each netting receipt, may pay - in sats, the payment, not
 *  the grams: P2PKH dust at DUST_RELAY_TX_FEE (policy.h). */
static const CAmount SETTLE_MIN_RESIDUAL_SATS = 546;
/** D-2026-11-11-2: a settlement's band - the highest ask over the lowest bid of its houses - is at most 5%
 *  wide, or the settlement is invalid. Final at switch-on (D-2026-11-05-3). */
static const uint32_t SETTLE_MAX_BAND_BPS = 500;

// Per-house settlement cadence, blocks: a house may enter at most one exchange
// per window (nLastSettleHeight + cadence <= height). An eligibility comparison,
// never a sweep - nothing happens ON a schedule; the schedule gates when
// parties may act. Per-network: Consensus::Params::nSettleCadence (main 144,
// regtest 12). Consensus-critical, deliberately NOT runtime-settable — the
// HOUSE_ATTEST_CADENCE -attestcadence pattern is a fork hazard; do not copy
// it. PROVISIONAL sizing (Scottish twice-weekly ~ 504).

// Max note inputs per presented bundle (bounds per-tx loops; the wallet
// consolidates to typically one coin per side first). MAX_POOL_LP_INPUTS scale.
static const size_t SETTLE_MAX_BUNDLE_INPUTS = 100;

// Payload ceiling (largest realistic op: 2 presenter keys + 2 sigs + 2 full
// M-of-N approver sets ~ 2.5KB at 15 partners each).
static const size_t MAX_SETTLE_PAYLOAD = 4096;
/** Relay policy only: the most houses a NET round may name to enter the
 *  mempool. Consensus keeps no cap (NETTING_DESIGN.md); each named house costs every node reads before the round's
 *  quorum is known good, so without it a free round over thousands of invented houses would be a repeatable cost. */
static const size_t MAX_SETTLE_NET_HOUSES_POLICY = 100;

// Magnitude ceiling for presented units - the shared overflow envelope
// (== POOL_MAX_AMOUNT; equality is static_asserted in settle_tests.cpp).
// units <= 3*MAX_MONEY < 2^53 and rates are u64, so units*rate < 2^117 -> the
// band arithmetic MUST run u128 (every consensus multiplication carries its
// named ceiling and a max-magnitude test vector).
static const uint64_t SETTLE_MAX_UNITS = (uint64_t)3 * (uint64_t)MAX_MONEY;

/** SETTLE_OP_EXCHANGE payload. Canonical ordering nHouseA < nHouseB
 * (structurally bans self-exchange); the two house ids are the LEADING 8
 * bytes so ATMP guards can identify both houses by memcpy of the decoded
 * prefix (the pool nPoolID-leading precedent).
 *
 * Naming: nUnitsANotes = units of A-ISSUED notes presented (held/presented by
 * B's side from vchPresentKeyOfANotes); mirrored for B. Direction rule:
 * dU = nUnitsANotes - nUnitsBNotes; dU > 0 means more of A's paper came home,
 * A is net debtor, the residual flows to B's vchRedemptionDestPK (and mirror).
 * nMode == (dU != 0): 0 = pure swap, 1 = residual.
 *
 * Prior-state binding (ATTEST pattern): one nPrev* per mutated house field,
 * BOTH houses - connect requires them equal to the house records, so any
 * replay is structurally invalid.
 *
 * Authorization = four signatures over ONE shared digest (SettleExchangeSigHash:
 * the whole transaction with the sig/index fields stripped from the payload,
 * and both houses' permanent ids): both houses' M-of-N approver quorums
 * (VerifyHouseApprovers - parallel index/sig vectors, the chassis M-of-N form)
 * and both presentment-key holder sigs. Approver indices ride OUTSIDE the
 * digest (chassis form): a sig moved to another index fails ECDSA against that
 * partner's key, so binding them would be redundant. */
struct SettleExchange {
    uint32_t nHouseA;                                     // LEADING; lower dense id
    uint32_t nHouseB;                                     // higher dense id
    uint8_t nMode;                                        // 0 = pure swap (dU==0), 1 = residual
    uint64_t nUnitsANotes;                                // A-issued units presented, >= 1
    uint64_t nUnitsBNotes;                                // B-issued units presented, >= 1
    uint16_t nCountANotes;                                // vin bundle sizes
    uint16_t nCountBNotes;
    std::vector<unsigned char> vchPresentKeyOfANotes;     // 33B; holds the A-note bundle
    std::vector<unsigned char> vchPresentKeyOfBNotes;     // 33B; holds the B-note bundle
    CAmount amountResidual;                               // mode 1 only (else 0); == vout[0].nValue
    uint64_t nPrevMintedUnitsA;                           // priors, ATTEST pattern
    uint64_t nPrevMintedUnitsB;
    uint32_t nPrevLastSettleHeightA;
    uint32_t nPrevLastSettleHeightB;
    uint32_t nExpiryHeight;                               // 0 = none; wallet default tip+72
    std::vector<unsigned char> vchPresentSigOfANotes;     // holder sigs (excluded from digest)
    std::vector<unsigned char> vchPresentSigOfBNotes;
    std::vector<uint32_t> vApproverIndexA;                // strictly ascending (excluded from digest)
    std::vector<std::vector<unsigned char>> vApproverSigA;
    std::vector<uint32_t> vApproverIndexB;
    std::vector<std::vector<unsigned char>> vApproverSigB;

    // D-2026-11-07-1 (GOLD_B.md §3): notes are mg; the residual is sECX between the lower bid and the higher ask of
    // the two houses' rates in effect (no price field: the band is read from the chain).

    SettleExchange() : nHouseA(0), nHouseB(0), nMode(0), nUnitsANotes(0), nUnitsBNotes(0),
                       nCountANotes(0), nCountBNotes(0), amountResidual(0),
                       nPrevMintedUnitsA(0), nPrevMintedUnitsB(0),
                       nPrevLastSettleHeightA(0), nPrevLastSettleHeightB(0), nExpiryHeight(0) {}

    ADD_SERIALIZE_METHODS

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        READWRITE(nHouseA);
        READWRITE(nHouseB);
        READWRITE(nMode);
        READWRITE(nUnitsANotes);
        READWRITE(nUnitsBNotes);
        READWRITE(nCountANotes);
        READWRITE(nCountBNotes);
        READWRITE(vchPresentKeyOfANotes);
        READWRITE(vchPresentKeyOfBNotes);
        READWRITE(amountResidual);
        READWRITE(nPrevMintedUnitsA);
        READWRITE(nPrevMintedUnitsB);
        READWRITE(nPrevLastSettleHeightA);
        READWRITE(nPrevLastSettleHeightB);
        READWRITE(nExpiryHeight);
        READWRITE(vchPresentSigOfANotes);
        READWRITE(vchPresentSigOfBNotes);
        READWRITE(vApproverIndexA);
        READWRITE(vApproverSigA);
        READWRITE(vApproverIndexB);
        READWRITE(vApproverSigB);
    }
};

/** SHA256d over every input outpoint of tx. The settle digests don't call it:
 * they sign CreditTxSigHash, which binds every prevout itself. */
uint256 SettleHashPrevouts(const CTransaction& tx);

/** D-2026-11-27-2 (1): one id for a round's houses - their permanent ids, in payload order - bound by its digest. */
uint256 SettleHousesID(const std::vector<uint256>& vHouseCanonical);
/** The ONE shared digest all four signatures cover: CreditTxSigHash (the whole
 * transaction, sig/index fields stripped from the payload) with SettleHousesID.
 * Atomic mutual consent - neither side can alter any term after the other
 * signs. */
uint256 SettleExchangeSigHash(const CTransaction& tx, const uint256& housesID);

/** Residual band check (NO DB read: the caller passes the rates). For dU =
 * nUnitsANotes - nUnitsBNotes (mg):
 *   mode 0: dU == 0 and amountResidual == 0;
 *   mode 1: residual >= SETTLE_MIN_RESIDUAL_SATS and
 *           |dU|*lo <= amountResidual*1000 <= |dU|*hi, lo the lower bid and
 *           hi the higher ask (sats per gram). With both rates 0 (the
 *           context-free shape check) only the structure is checked.
 * fWide (the family rules, from their switch: FamilyRulesOn): the band to the
 * whole sat, floor(|dU|*lo/1000) <= amountResidual <= ceil(|dU|*hi/1000), i.e.
 * |dU|*lo <= amountResidual*1000 + 999 and amountResidual*1000 <= |dU|*hi + 999.
 * The exact band holds no whole residual when lo == hi and |dU|*lo is not a
 * multiple of 1000; the wide one always holds one, and no more than a sat off.
 * All arithmetic u128 under the SETTLE_MAX_UNITS envelope (callers must have
 * shape-checked units <= SETTLE_MAX_UNITS and amountResidual in [0, MAX_MONEY]
 * first; the helper additionally hard-bounds both). */
bool SettleResidualInBand(uint64_t nUnitsANotes, uint64_t nUnitsBNotes,
                          uint8_t nMode, CAmount amountResidual, uint64_t nLoSatsPerGram, uint64_t nHiSatsPerGram,
                          bool fWide = false);

/** One bundle of a NET round: nUnits of nIssuer's notes handed in by nPresenter (both in the round, never the same
 * house), spent as nCount consecutive inputs on the presenter's key. */
struct SettleNetBundle {
    uint32_t nPresenter;
    uint32_t nIssuer;
    uint64_t nUnits;
    uint16_t nCount;

    SettleNetBundle() : nPresenter(0), nIssuer(0), nUnits(0), nCount(0) {}

    ADD_SERIALIZE_METHODS

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        READWRITE(nPresenter);
        READWRITE(nIssuer);
        READWRITE(nUnits);
        READWRITE(nCount);
    }
};

/** SETTLE_OP_NET payload. Every per-house vector is parallel to vHouseID, which is strictly ascending and
 * LEADS the payload, so the slot guards read the house set from its first bytes (SettleSlotHouses).
 *
 * A house's net = units it presents - units of its notes presented. Every bundle burns; each issuer's nMintedUnits
 * falls by what was presented of it. Each net creditor is paid vReceive[i] (its net between the round's lowest bid
 * and highest ask, receipt >= SETTLE_MIN_RESIDUAL_SATS) at the front of the outputs, ascending house order, to its
 * vchRedemptionDestPK; every other vReceive is 0. Which debtor's coins fund which creditor is the signers' business,
 * as in the exchange.
 *
 * Priors as in the exchange: they must equal the house records, so a replay fails. A house may join a round only if
 * it has never settled or has attested since its last settle, so every round starts from freshly proven reserves.
 *
 * One digest (SettleNetSigHash: the whole transaction, the signature lists stripped, and every house's permanent id) is
 * signed by every house's M-of-N approvers and by every presenting house's key. vPresentKey[i] is empty for a house
 * that presents nothing. */
struct SettleNet {
    std::vector<uint32_t> vHouseID;                                  // LEADING; >= 2, strictly ascending
    std::vector<CAmount> vReceive;                                   // per house: its creditor payment, else 0
    std::vector<uint64_t> vPrevMintedUnits;                          // per house: priors
    std::vector<uint32_t> vPrevLastSettleHeight;
    std::vector<std::vector<unsigned char>> vPresentKey;             // per house: 33B, or empty
    std::vector<SettleNetBundle> vBundle;                            // ascending (presenter, issuer), unique pairs
    uint32_t nExpiryHeight;                                          // 0 = none
    std::vector<std::vector<unsigned char>> vPresentSig;             // per house (excluded from digest)
    std::vector<std::vector<uint32_t>> vApproverIndex;               // per house (excluded from digest)
    std::vector<std::vector<std::vector<unsigned char>>> vApproverSig;


    SettleNet() : nExpiryHeight(0) {}

    ADD_SERIALIZE_METHODS

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        READWRITE(vHouseID);
        READWRITE(vReceive);
        READWRITE(vPrevMintedUnits);
        READWRITE(vPrevLastSettleHeight);
        READWRITE(vPresentKey);
        READWRITE(vBundle);
        READWRITE(nExpiryHeight);
        READWRITE(vPresentSig);
        READWRITE(vApproverIndex);
        READWRITE(vApproverSig);
    }
};

/** The digest every NET signature covers: CreditTxSigHash (the whole transaction, signatures and approver indices
 * stripped from the payload) with SettleHousesID. */
uint256 SettleNetSigHash(const CTransaction& tx, const uint256& housesID);

/** Each house's net position and burn (units of its notes presented), parallel to vHouseID. False if a bundle names
 * a house outside the round, or a house's presented or presented-of total leaves SETTLE_MAX_UNITS. */
bool SettleNetPositions(const SettleNet& n, std::vector<int64_t>& vNet, std::vector<uint64_t>& vBurn);

/** The house slots a v16 tx takes: both houses of an EXCHANGE, every house of a NET. Reads only the payload's
 * leading bytes, never a full decode (the slot guards' contract). False for anything else or a short payload. */
bool SettleSlotHouses(const CTransaction& tx, std::vector<uint32_t>& vHouse);

template <typename T>
bool DecodeSettlePayload(const std::vector<unsigned char>& vch, T& payload);

class CValidationState;

#include <primitives/transaction.h>   // COutPoint (wallet-protocol blob below)

/** Round-1 blob of the two-round wallet ceremony (proposesettle -> signsettle
 * -> completesettle). WALLET PROTOCOL, NOT CONSENSUS - versioned so it can
 * evolve freely. The initiator (the CREDITOR-to-be, or either side of a pure
 * swap) exports its half: which paper it presents (counterparty-issued notes
 * it holds, consolidated on ONE key) and under what expiry. The responder -
 * who must turn out to be the DEBTOR, because only the debtor's wallet can
 * fund the residual and finalize the tx skeleton the SIGHASH_ALL scriptSigs
 * bind - assembles the full transaction. Mechanical soundness note: the P2PKH
 * signature hash covers, from the binding height, the op and the payload's
 * binding form (CreditBindingHash), but never the payload's signature fields, so the
 * initiator's payload signatures can land AFTER the responder's scriptSigs
 * without breaking them (and the shared payload digest excludes sig fields for
 * the same reason). */
struct SettleProposalV1 {
    uint8_t nVersion;                          // = 1
    uint32_t nHouseInitiator;
    uint32_t nHouseCounterparty;
    uint64_t nUnitsPresented;                  // counterparty-ISSUED units the initiator presents
    std::vector<unsigned char> vchPresentKey;  // the ONE key holding that bundle
    std::vector<COutPoint> vBundle;            // the exact coins (sum == nUnitsPresented)
    uint32_t nExpiryHeight;

    SettleProposalV1() : nVersion(1), nHouseInitiator(0), nHouseCounterparty(0),
                         nUnitsPresented(0), nExpiryHeight(0) {}

    ADD_SERIALIZE_METHODS

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        READWRITE(nVersion);
        READWRITE(nHouseInitiator);
        READWRITE(nHouseCounterparty);
        READWRITE(nUnitsPresented);
        READWRITE(vchPresentKey);
        READWRITE(vBundle);
        READWRITE(nExpiryHeight);
    }
};

/** A netting round as it passes between houses. WALLET PROTOCOL, NOT CONSENSUS - versioned so it can
 * change. createnetting starts it, each house joins (its bundles), then funds (debtors, and the starter for the fee),
 * then signs; every house builds the identical transaction from this blob and the chain, and the last signature
 * broadcasts it. Bundle and funding coins must be confirmed, so every house reads the same values. */
struct SettleNetRoundBundle {
    uint32_t nIssuer;
    uint64_t nUnits;
    std::vector<COutPoint> vCoin;

    SettleNetRoundBundle() : nIssuer(0), nUnits(0) {}

    ADD_SERIALIZE_METHODS

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        READWRITE(nIssuer);
        READWRITE(nUnits);
        READWRITE(vCoin);
    }
};

struct SettleNetRoundPart {
    uint32_t nHouseID;
    std::vector<unsigned char> vchPresentKey;     // empty: presents nothing
    std::vector<SettleNetRoundBundle> vBundle;    // ascending issuer
    bool fFunded;
    std::vector<COutPoint> vFunding;              // plain coins paying its net debt (and the starter's fee)
    CScript scriptChange;

    SettleNetRoundPart() : nHouseID(0), fFunded(false) {}

    ADD_SERIALIZE_METHODS

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        READWRITE(nHouseID);
        READWRITE(vchPresentKey);
        READWRITE(vBundle);
        READWRITE(fFunded);
        READWRITE(vFunding);
        READWRITE(*(CScriptBase*)(&scriptChange));
    }
};

struct SettleNetRoundV1 {
    uint8_t nVersion;                             // = 1
    std::vector<uint32_t> vHouseID;               // the round's houses, ascending
    uint32_t nStarter;                            // pays the fee
    uint32_t nExpiryHeight;
    CAmount nFee;
    std::vector<SettleNetRoundPart> vPart;        // ascending house id, one per house that has joined
    std::vector<unsigned char> vchTx;             // the transaction being signed (empty before the first signature)
    uint64_t nRoundRate;                          // the one rate (sats per gram) every house builds with - the
                                                  // midpoint of the round's band when it started

    SettleNetRoundV1() : nVersion(1), nStarter(0), nExpiryHeight(0), nFee(0), nRoundRate(0) {}

    ADD_SERIALIZE_METHODS

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        READWRITE(nVersion);
        READWRITE(vHouseID);
        READWRITE(nStarter);
        READWRITE(nExpiryHeight);
        READWRITE(nFee);
        READWRITE(vPart);
        READWRITE(vchTx);
        READWRITE(nRoundRate);
    }
};

/** The round's bundles in transaction order (ascending presenter, then issuer) and each house's net position,
 * parallel to vHouseID. False if a part or bundle is malformed or a house is outside the round. */
bool SettleNetRoundBundles(const SettleNetRoundV1& r, SettleNet& n, std::vector<int64_t>& vNet, std::string& strFail);

/** Context-free shape rules for v16 settle txs (no DB, no ECDSA - priors,
 * eligibility, cadence, approver ranges and all signature verification run
 * contextually in CheckSettleOperation, DoS pricing). Decode-exact payload,
 * canonical house order, unit/bundle bounds, key/sig well-formedness, mode
 * discipline and the residual's floor (the band itself needs the houses' rates:
 * contextual), and the mode-1 residual output pinned at vout[0]. */
bool CheckSettleTransactionShape(const CTransaction& tx, CValidationState& state);

#endif // BITCOIN_SETTLE_H
