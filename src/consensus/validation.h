// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2017 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_CONSENSUS_VALIDATION_H
#define BITCOIN_CONSENSUS_VALIDATION_H

#include <string>
#include <version.h>
#include <consensus/consensus.h>
#include <primitives/transaction.h>
#include <primitives/block.h>

/** "reject" message codes */
static const unsigned char REJECT_MALFORMED = 0x01;
static const unsigned char REJECT_INVALID = 0x10;
static const unsigned char REJECT_OBSOLETE = 0x11;
static const unsigned char REJECT_DUPLICATE = 0x12;
static const unsigned char REJECT_NONSTANDARD = 0x40;
// static const unsigned char REJECT_DUST = 0x41; // part of BIP 61
static const unsigned char REJECT_INSUFFICIENTFEE = 0x42;
static const unsigned char REJECT_CHECKPOINT = 0x43;

/** Capture information about block/transaction validation */
class CValidationState {
private:
    enum mode_state {
        MODE_VALID,   //!< everything ok
        MODE_INVALID, //!< network rule violation (DoS value may be set)
        MODE_ERROR,   //!< run-time error
    } mode;
    int nDoS;
    std::string strRejectReason;
    unsigned int chRejectCode;
    bool corruptionPossible;
    std::string strDebugMessage;
    bool fStateIndependent = false;   // see DoSStateIndependent
public:
    CValidationState() : mode(MODE_VALID), nDoS(0), chRejectCode(0), corruptionPossible(false) {}
    /** A refusal that doesn't depend on chain state (a bad point, a wrong signature over state-free bytes), made after
     *  a signature with standing verified, or after the inputs that make a probe costly (REGISTER's pledges). It keeps
     *  its score on the mempool path too: MempoolRefusalScoresZero (which exists for tip differences) leaves it, so a
     *  key holder's repeats cost peer connections as in Core. */
    bool DoSStateIndependent(int level, bool ret, unsigned int chRejectCodeIn, const std::string& strRejectReasonIn)
    {
        DoS(level, ret, chRejectCodeIn, strRejectReasonIn);
        fStateIndependent = true;
        return ret;
    }
    bool StateIndependent() const { return fStateIndependent; }
    bool DoS(int level, bool ret = false,
             unsigned int chRejectCodeIn=0, const std::string &strRejectReasonIn="",
             bool corruptionIn=false,
             const std::string &strDebugMessageIn="") {
        chRejectCode = chRejectCodeIn;
        strRejectReason = strRejectReasonIn;
        corruptionPossible = corruptionIn;
        strDebugMessage = strDebugMessageIn;
        if (mode == MODE_ERROR)
            return ret;
        nDoS += level;
        mode = MODE_INVALID;
        return ret;
    }
    bool Invalid(bool ret = false,
                 unsigned int _chRejectCode=0, const std::string &_strRejectReason="",
                 const std::string &_strDebugMessage="") {
        return DoS(0, ret, _chRejectCode, _strRejectReason, false, _strDebugMessage);
    }
    bool Error(const std::string& strRejectReasonIn) {
        if (mode == MODE_VALID)
            strRejectReason = strRejectReasonIn;
        mode = MODE_ERROR;
        return false;
    }
    bool IsValid() const {
        return mode == MODE_VALID;
    }
    bool IsInvalid() const {
        return mode == MODE_INVALID;
    }
    bool IsError() const {
        return mode == MODE_ERROR;
    }
    bool IsInvalid(int &nDoSOut) const {
        if (IsInvalid()) {
            nDoSOut = nDoS;
            return true;
        }
        return false;
    }
    bool CorruptionPossible() const {
        return corruptionPossible;
    }
    void SetCorruptionPossible() {
        corruptionPossible = true;
    }
    unsigned int GetRejectCode() const { return chRejectCode; }
    std::string GetRejectReason() const { return strRejectReason; }
    std::string GetDebugMessage() const { return strDebugMessage; }
};

/** Which path runs a FreeBank op checker: admission to the mempool, the mempool's stale sweep at a new tip, or a block
 *  (ConnectBlock, and the template, which judges what a block will hold). Every checker and the helpers below them
 *  take it with no default, and no bool converts to it, so each call site names its path. */
enum class OpPath : uint8_t { ATMP, SWEEP, BLOCK };

/** A FreeBank op checker on the mempool's paths refuses without a ban. Its verdicts
 *  read chain state (house and pool records, status, height, caps, clocks, the L1 view), which an honest peer one
 *  block apart sees differently, so a refusal there must not score DoS > 0. Declared first in each checker; on ATMP
 *  and SWEEP, when the checker leaves the state invalid, the guard re-issues the same code, reason, corruption flag and
 *  debug message at DoS 0 (nDoS only adds up, so via a fresh state). A run-time error, or a state already invalid on
 *  entry, is left alone. The block path keeps every score. */
class MempoolRefusalScoresZero {
public:
    MempoolRefusalScoresZero(CValidationState& state, OpPath path)
        : m_state(state), m_fActive(path != OpPath::BLOCK && state.IsValid()) {}
    MempoolRefusalScoresZero(CValidationState& state, bool fActive) = delete;   // name the path
    ~MempoolRefusalScoresZero()
    {
        if (!m_fActive || !m_state.IsInvalid() || m_state.StateIndependent())   // a state-free refusal keeps its score
            return;
        CValidationState zero;
        zero.DoS(0, false, m_state.GetRejectCode(), m_state.GetRejectReason(), m_state.CorruptionPossible(),
                 m_state.GetDebugMessage());
        m_state = zero;
    }
    MempoolRefusalScoresZero(const MempoolRefusalScoresZero&) = delete;
    MempoolRefusalScoresZero& operator=(const MempoolRefusalScoresZero&) = delete;
private:
    CValidationState& m_state;
    const bool m_fActive;
};

// These implement the weight = (stripped_size * 4) + witness_size formula,
// using only serialization with and without witness data. As witness_size
// is equal to total_size - stripped_size, this formula is identical to:
// weight = (stripped_size * 3) + total_size.
static inline int64_t GetTransactionWeight(const CTransaction& tx)
{
    return ::GetSerializeSize(tx, SER_NETWORK, PROTOCOL_VERSION | SERIALIZE_TRANSACTION_NO_WITNESS) * (WITNESS_SCALE_FACTOR - 1) + ::GetSerializeSize(tx, SER_NETWORK, PROTOCOL_VERSION);
}
static inline int64_t GetBlockWeight(const CBlock& block)
{
    return ::GetSerializeSize(block, SER_NETWORK, PROTOCOL_VERSION | SERIALIZE_TRANSACTION_NO_WITNESS) * (WITNESS_SCALE_FACTOR - 1) + ::GetSerializeSize(block, SER_NETWORK, PROTOCOL_VERSION);
}

#endif // BITCOIN_CONSENSUS_VALIDATION_H
