// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2017 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_SCRIPT_INTERPRETER_H
#define BITCOIN_SCRIPT_INTERPRETER_H

#include <script/script_error.h>
#include <primitives/transaction.h>
#include <hash.h>

#include <memory>

#include <vector>
#include <stdint.h>
#include <string>

class CPubKey;
class CScript;
class CTransaction;
class uint256;

/** Signature hash types/flags */
enum
{
    SIGHASH_ALL = 1,
    SIGHASH_NONE = 2,
    SIGHASH_SINGLE = 3,
    SIGHASH_ANYONECANPAY = 0x80,
};

/** Script verification flags.
 *
 *  All flags are intended to be soft forks: the set of acceptable scripts under
 *  flags (A | B) is a subset of the acceptable scripts under flag (A).
 */
enum
{
    SCRIPT_VERIFY_NONE      = 0,

    // Evaluate P2SH subscripts (BIP16).
    SCRIPT_VERIFY_P2SH      = (1U << 0),

    // Passing a non-strict-DER signature or one with undefined hashtype to a checksig operation causes script failure.
    // Evaluating a pubkey that is not (0x04 + 64 bytes) or (0x02 or 0x03 + 32 bytes) by checksig causes script failure.
    // (not used or intended as a consensus rule).
    SCRIPT_VERIFY_STRICTENC = (1U << 1),

    // Passing a non-strict-DER signature to a checksig operation causes script failure (BIP62 rule 1)
    SCRIPT_VERIFY_DERSIG    = (1U << 2),

    // Passing a non-strict-DER signature or one with S > order/2 to a checksig operation causes script failure
    // (BIP62 rule 5).
    SCRIPT_VERIFY_LOW_S     = (1U << 3),

    // verify dummy stack item consumed by CHECKMULTISIG is of zero-length (BIP62 rule 7).
    SCRIPT_VERIFY_NULLDUMMY = (1U << 4),

    // Using a non-push operator in the scriptSig causes script failure (BIP62 rule 2).
    SCRIPT_VERIFY_SIGPUSHONLY = (1U << 5),

    // Require minimal encodings for all push operations (OP_0... OP_16, OP_1NEGATE where possible, direct
    // pushes up to 75 bytes, OP_PUSHDATA up to 255 bytes, OP_PUSHDATA2 for anything larger). Evaluating
    // any other push causes the script to fail (BIP62 rule 3).
    // In addition, whenever a stack element is interpreted as a number, it must be of minimal length (BIP62 rule 4).
    SCRIPT_VERIFY_MINIMALDATA = (1U << 6),

    // Discourage use of NOPs reserved for upgrades (NOP1-10)
    //
    // Provided so that nodes can avoid accepting or mining transactions
    // containing executed NOP's whose meaning may change after a soft-fork,
    // thus rendering the script invalid; with this flag set executing
    // discouraged NOPs fails the script. This verification flag will never be
    // a mandatory flag applied to scripts in a block. NOPs that are not
    // executed, e.g.  within an unexecuted IF ENDIF block, are *not* rejected.
    // NOPs that have associated forks to give them new meaning (CLTV, CSV)
    // are not subject to this rule.
    SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_NOPS  = (1U << 7),

    // Require that only a single stack element remains after evaluation. This changes the success criterion from
    // "At least one stack element must remain, and when interpreted as a boolean, it must be true" to
    // "Exactly one stack element must remain, and when interpreted as a boolean, it must be true".
    // (BIP62 rule 6)
    // Note: CLEANSTACK should never be used without P2SH or WITNESS.
    SCRIPT_VERIFY_CLEANSTACK = (1U << 8),

    // Verify CHECKLOCKTIMEVERIFY
    //
    // See BIP65 for details.
    SCRIPT_VERIFY_CHECKLOCKTIMEVERIFY = (1U << 9),

    // support CHECKSEQUENCEVERIFY opcode
    //
    // See BIP112 for details
    SCRIPT_VERIFY_CHECKSEQUENCEVERIFY = (1U << 10),

    // Support segregated witness
    //
    SCRIPT_VERIFY_WITNESS = (1U << 11),

    // Making v1-v16 witness program non-standard
    //
    SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM = (1U << 12),

    // Segwit script only: Require the argument of OP_IF/NOTIF to be exactly 0x01 or empty vector
    //
    SCRIPT_VERIFY_MINIMALIF = (1U << 13),

    // Signature(s) must be empty vector if a CHECK(MULTI)SIG operation failed
    //
    SCRIPT_VERIFY_NULLFAIL = (1U << 14),

    // Public keys in segregated witness scripts must be compressed
    //
    SCRIPT_VERIFY_WITNESS_PUBKEYTYPE = (1U << 15),

    // Credit transactions (v11-18): both input digests also bind the op and the payload minus its signature fields
    // (creditbind.h). Mandatory from consensus.nCreditBindingHeight (genesis on mainnet).
    //
    SCRIPT_VERIFY_CREDIT_BINDING = (1U << 16),

    // Making OP_CODESEPARATOR and FindAndDelete fail any non-segwit scripts (Core's CONST_SCRIPTCODE, policy only;
    // SEC-12-10-1: a P2SH redeem script whose CHECKSIGs see different script codes defeats the legacy sighash cache)
    //
    SCRIPT_VERIFY_CONST_SCRIPTCODE = (1U << 17),
};

bool CheckSignatureEncoding(const std::vector<unsigned char> &vchSig, unsigned int flags, ScriptError* serror);

struct PrecomputedTransactionData
{
    uint256 hashPrevouts, hashSequence, hashOutputs;
    bool ready = false;
    // CreditBindingHash, for a credit transaction whatever its witness (the legacy digest uses it too).
    uint256 hashCreditBinding;
    bool fCreditBindingReady = false;

    explicit PrecomputedTransactionData(const CTransaction& tx);
};

enum SigVersion
{
    SIGVERSION_BASE = 0,
    SIGVERSION_WITNESS_V0 = 1,
};

/** The legacy sighash's midstate for one input (Core #32473; SEC-12-09-1, CVE-2025-46598): the hash state after the
 *  transaction is serialised with a given script code, kept per hash-type class (the three flags the serialiser reads:
 *  ANYONECANPAY, SINGLE, NONE), so the CHECKSIGs of one input that share a script code serialise the transaction once,
 *  not once each. The digest is unchanged: only the hashing is shared. Held by one input's checker, so one thread. */
class SigHashCache
{
    struct Entry {
        CScript scriptCode;
        std::unique_ptr<CHashWriter> pWriter;
    };
    Entry m_entries[6];
    static int Index(int nHashType);

public:
    /** The midstate stored for this hash-type class and script code, or null */
    const CHashWriter* Load(int nHashType, const CScript& scriptCode) const;
    void Store(int nHashType, const CScript& scriptCode, const CHashWriter& writer);
};

/** fCreditBinding: bind a credit transaction's op and payload (SCRIPT_VERIFY_CREDIT_BINDING). Signers always do;
 * only a block below the binding height verifies without it. pSigHashCache: the legacy midstate cache (verifiers). */
uint256 SignatureHash(const CScript &scriptCode, const CTransaction& txTo, unsigned int nIn, int nHashType, const CAmount& amount, SigVersion sigversion, const PrecomputedTransactionData* cache = nullptr, bool fCreditBinding = true, SigHashCache* pSigHashCache = nullptr);

class BaseSignatureChecker
{
public:
    virtual bool CheckSig(const std::vector<unsigned char>& scriptSig, const std::vector<unsigned char>& vchPubKey, const CScript& scriptCode, SigVersion sigversion) const
    {
        return false;
    }

    virtual bool CheckLockTime(const CScriptNum& nLockTime) const
    {
         return false;
    }

    virtual bool CheckSequence(const CScriptNum& nSequence) const
    {
         return false;
    }

    virtual ~BaseSignatureChecker() {}
};

/** TransactionSignatureChecker::CheckSig's calls so far, each at most one signature verification (block cost: the
 *  signature-check count's unit tests). */
uint64_t ScriptCheckSigCalls();

/** The bytes a legacy signature digest of txTo hashes with an empty script code under SIGHASH_ALL, the 4-byte hash type
 *  and a credit binding (for a bound version, whatever the flags) included: through the digest's own serializer, so the
 *  most any of its legacy checks hashes besides the script code (the block cost's count). */
size_t LegacySignatureDigestSize(const CTransaction& txTo);

/** Script work counters for the block cost's unit tests, off by default (SetScriptWorkCounting): the hash ops EvalScript
 *  has run, the bytes legacy signature digests have hashed (a cached midstate counts its 4-byte hash type), and the
 *  script-code bytes witness v0 digests have hashed. Totals since start; tests read the difference. */
struct ScriptWorkCounts {
    uint64_t nHashOps = 0;
    uint64_t nLegacyDigestBytes = 0;
    uint64_t nWitnessScriptCodeBytes = 0;
};
void SetScriptWorkCounting(bool fOn);
ScriptWorkCounts GetScriptWorkCounts();

class TransactionSignatureChecker : public BaseSignatureChecker
{
private:
    const CTransaction* txTo;
    unsigned int nIn;
    const CAmount amount;
    const PrecomputedTransactionData* txdata;
    const bool fCreditBinding;
    mutable SigHashCache m_sighashCache;   // this input's legacy midstates (SEC-12-09-1)

protected:
    virtual bool VerifySignature(const std::vector<unsigned char>& vchSig, const CPubKey& vchPubKey, const uint256& sighash) const;

public:
    TransactionSignatureChecker(const CTransaction* txToIn, unsigned int nInIn, const CAmount& amountIn) : txTo(txToIn), nIn(nInIn), amount(amountIn), txdata(nullptr), fCreditBinding(true) {}
    TransactionSignatureChecker(const CTransaction* txToIn, unsigned int nInIn, const CAmount& amountIn, const PrecomputedTransactionData& txdataIn, bool fCreditBindingIn = true) : txTo(txToIn), nIn(nInIn), amount(amountIn), txdata(&txdataIn), fCreditBinding(fCreditBindingIn) {}
    bool CheckSig(const std::vector<unsigned char>& scriptSig, const std::vector<unsigned char>& vchPubKey, const CScript& scriptCode, SigVersion sigversion) const override;
    bool CheckLockTime(const CScriptNum& nLockTime) const override;
    bool CheckSequence(const CScriptNum& nSequence) const override;
};

class MutableTransactionSignatureChecker : public TransactionSignatureChecker
{
private:
    const CTransaction txTo;

public:
    MutableTransactionSignatureChecker(const CMutableTransaction* txToIn, unsigned int nInIn, const CAmount& amountIn) : TransactionSignatureChecker(&txTo, nInIn, amountIn), txTo(*txToIn) {}
};

bool EvalScript(std::vector<std::vector<unsigned char> >& stack, const CScript& script, unsigned int flags, const BaseSignatureChecker& checker, SigVersion sigversion, ScriptError* error = nullptr);
bool VerifyScript(const CScript& scriptSig, const CScript& scriptPubKey, const CScriptWitness* witness, unsigned int flags, const BaseSignatureChecker& checker, ScriptError* serror = nullptr);

size_t CountWitnessSigOps(const CScript& scriptSig, const CScript& scriptPubKey, const CScriptWitness* witness, unsigned int flags);

/** The witness script a v0 32-byte program runs (its witness's last item), direct or wrapped in P2SH, as
 *  CountWitnessSigOps finds it; false if the input runs none (no such program, an empty witness, or flags without
 *  SCRIPT_VERIFY_WITNESS). */
bool GetWitnessV0Script(const CScript& scriptSig, const CScript& scriptPubKey, const CScriptWitness* witness,
                        unsigned int flags, CScript& scriptOut);

#endif // BITCOIN_SCRIPT_INTERPRETER_H
