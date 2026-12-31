// Copyright (c) 2017-2020 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_PRIMITIVES_SIDECHAIN_H
#define BITCOIN_PRIMITIVES_SIDECHAIN_H

#include <amount.h>
#include <merkleblock.h>
#include <primitives/transaction.h>
#include <pubkey.h>
#include <script/script.h>
#include <serialize.h>
#include <uint256.h>

#include <limits.h>
#include <deque>
#include <map>
#include <set>
#include <string>
#include <vector>

//
//
//
//
// TODO note to sidechain developers:
//
// You must update THIS_SIDECHAIN to the sidechain number that gets
// assigned to this sidechain once activated.
//
// BUILD_COMMIT_HASH & BUILD_TAR_HASH all may be set by you.
//
// You must also update the genesis block, port numbers (including rpc server)
// magic bytes, data directory, checkpoint blocks, and other chainparams.
//
//
//
//
//

/* Sidechain Identifiers */

//! Sidechain number
// LOCKED: FreeBank = slot 130
static const unsigned int THIS_SIDECHAIN = 130;

//! Sidechain build commit hash (M1 hash_id_2). Display-only; the authoritative
//! per-release values live in the M1 proposal and the GitHub release notes
//! (github.com/mbdrivechains/freebank/releases). A binary cannot embed the
//! hash of the tarball that contains it, so these stay empty in-source.
static const std::string SIDECHAIN_BUILD_COMMIT_HASH = "";

//! Sidechain build tar hash (M1 hash_id_1). See SIDECHAIN_BUILD_COMMIT_HASH.
static const std::string SIDECHAIN_BUILD_TAR_HASH = "";

//! Required workscore for mainchain payout
static const int MAINCHAIN_WITHDRAWAL_BUNDLE_MIN_WORKSCORE = 131;

//! Minimum number of pooled withdrawals to create new bundle
static const unsigned int DEFAULT_MIN_WITHDRAWAL_CREATE_BUNDLE = 10;

// Temporary testnet value
static const int WITHDRAWAL_BUNDLE_FAIL_WAIT_PERIOD = 20;
// Real value final release: static const int WITHDRAWAL_BUNDLE_FAIL_WAIT_PERIOD = 144;

// The destination string for the change of a bundle
static const std::string SIDECHAIN_WITHDRAWAL_BUNDLE_RETURN_DEST = "D";

struct Sidechain {
    uint8_t nSidechain;
    CScript depositScript;

    std::string ToString() const;
    std::string GetSidechainName() const;
};

//! Withdrawal status / zone (unspent, included in a bundle, paid out)
static const char WITHDRAWAL_UNSPENT = 'u';
static const char WITHDRAWAL_IN_BUNDLE = 'p';
static const char WITHDRAWAL_SPENT = 's';

//! Withdrawal Bundle status / zone
static const char WITHDRAWAL_BUNDLE_CREATED = 'c';
static const char WITHDRAWAL_BUNDLE_FAILED = 'f';
static const char WITHDRAWAL_BUNDLE_SPENT = 'o';

//! Key ID for fee script
static const std::string feeKey = "5f8f196a4f0c212fee1b4eda31e3ef383c52d9fc";
// 19iGcwHuZA1edpd6veLfbkHtbDPS9hAXbh
// ed7565854e9b7a334e39e33614abce078a6c06603b048a9536a7e41abf3da504

//! The default payment amount to mainchain miner for critical data commitment
static const CAmount DEFAULT_CRITICAL_DATA_AMOUNT = 0.0001 * COIN;

//! The fee for sidechain deposits on this sidechain
static const CAmount SIDECHAIN_DEPOSIT_FEE = 0.00001 * COIN;

static const char DB_SIDECHAIN_DEPOSIT_OP = 'D';
static const char DB_SIDECHAIN_WITHDRAWAL_OP = 'W';
//! The unspent-withdrawal index: one key -> 1 exactly for each withdrawal row 'W' with status WITHDRAWAL_UNSPENT, its
//! bytes in the order a bundle takes the row: DB_SIDECHAIN_UNSPENT_WITHDRAWAL, a class byte, then
//! - UNSPENT_CLASS_REFUND: a deposit refund a bundle would pay; its sentinel's text after DEPOSIT_REFUND_TAG (fixed
//!   width, no length prefix: first in, first out);
//! - UNSPENT_CLASS_USER: a user withdrawal a bundle would pay; ~fee as a big-endian uint64 (fee > 0: fee descending),
//!   then the id's 32 bytes (ascending, as uint256's <);
//! - UNSPENT_CLASS_REFUSED: a row a bundle would refuse (WithdrawalPayoutRefused); the id's 32 bytes.
//! The class and the key are fixed by the row's own fields, so a status change only writes or erases its key.
//! Written in the same batch as the row (the block's undo record covers it, so a restore puts it back); start-up checks
//! it against the rows (CheckUnspentWithdrawalIndex). A datadir of an older key layout is refused by the layout stamp
//! (the golden table holds these keys' bytes).
static const char DB_SIDECHAIN_UNSPENT_WITHDRAWAL = 'X';
static const unsigned char UNSPENT_CLASS_REFUND = 0x00;
static const unsigned char UNSPENT_CLASS_USER = 0x01;
static const unsigned char UNSPENT_CLASS_REFUSED = 0x02;
static const char DB_SIDECHAIN_WITHDRAWAL_BUNDLE_OP = 'P';

/**
 * Base object for sidechain related database entries
 */
struct SidechainObj {
    char sidechainop;

    SidechainObj(void) { }
    virtual ~SidechainObj(void) { }

    uint256 GetHash(void) const;
    CScript GetScript(void) const;
    virtual std::string ToString(void) const;
};

struct BitAssetObj {
    char assetop;

    BitAssetObj(void) { }
    virtual ~BitAssetObj(void) { }

    CScript GetScript(void) const;
};

/**
 * BitAsset
 */
struct BitAsset : public BitAssetObj {
    // Identified by its genesis txid (the RPC index's key; consensus
    // never reads this record - the coins carry the id themselves).
    uint256 txid;
    std::string strTicker;
    std::string strHeadline;
    uint256 payload;
    uint8_t nDecimals = 0;
    int64_t nSupply = 0;
    std::string strController;   // the genesis control output's destination
    std::string strOwner;        // the genesis supply output's destination
    uint256 hashBlock;           // the block that confirmed the genesis
    int nHeight = 0;

    ADD_SERIALIZE_METHODS

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        READWRITE(txid);
        READWRITE(strTicker);
        READWRITE(strHeadline);
        READWRITE(payload);
        READWRITE(nDecimals);
        READWRITE(nSupply);
        READWRITE(strController);
        READWRITE(strOwner);
        READWRITE(hashBlock);
        READWRITE(nHeight);
    }
};

/**
 * Sidechain individual withdrawal database object
 */
struct SidechainWithdrawal: public SidechainObj {
    uint8_t nSidechain;
    std::string strDestination;
    std::string strRefundDestination;
    CAmount amount;
    CAmount mainchainFee;
    char status;
    uint256 hashBlindTx; // Hash of transaction minus the serialization output

    SidechainWithdrawal(void) : SidechainObj() { sidechainop = DB_SIDECHAIN_WITHDRAWAL_OP; nSidechain = 0; amount = 0; mainchainFee = 0; status = WITHDRAWAL_UNSPENT; }
    virtual ~SidechainWithdrawal(void) { }

    ADD_SERIALIZE_METHODS

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        READWRITE(sidechainop);
        READWRITE(nSidechain);
        READWRITE(strDestination);
        READWRITE(strRefundDestination);
        READWRITE(amount);
        READWRITE(mainchainFee);
        READWRITE(status);
        READWRITE(hashBlindTx);
    }

    std::string ToString(void) const;
    std::string GetStatusStr(void) const;

    uint256 GetID() const {
        SidechainWithdrawal withdrawal(*this);
        withdrawal.status = WITHDRAWAL_UNSPENT;
        return withdrawal.GetHash();
    }
};

/**
 * Sidechain withdrawal bundle proposal database object
 */
struct SidechainWithdrawalBundle: public SidechainObj {
    uint8_t nSidechain;
    CMutableTransaction tx;
    std::vector<uint256> vWithdrawalID; // The id in ldb of bundle's withdrawals
    int nHeight;
    // If the bundle fails we keep track of the sidechain height that it was
    // marked failed at so that we can wait WITHDRAWAL_BUNDLE_FAIL_WAIT_PERIOD
    // before trying the next bundle.
    int nFailHeight;
    char status;

    // Every scalar is set: the producer default-constructs the bundle and writes
    // it into the coinbase, where an unset nFailHeight would go out as 4 bytes
    // of stack. Validators ignore those bytes (replication compares the bundle
    // tx; GetID zeroes them).
    SidechainWithdrawalBundle(void) : SidechainObj() { sidechainop = DB_SIDECHAIN_WITHDRAWAL_BUNDLE_OP; nSidechain = 0; nHeight = 0; nFailHeight = 0; status = WITHDRAWAL_BUNDLE_CREATED; }
    virtual ~SidechainWithdrawalBundle(void) { }

    ADD_SERIALIZE_METHODS

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        READWRITE(sidechainop);
        READWRITE(nSidechain);
        READWRITE(tx);
        READWRITE(vWithdrawalID);
        READWRITE(status);
        READWRITE(nHeight);
        READWRITE(nFailHeight);
    }

    uint256 GetID() const {
        SidechainWithdrawalBundle bundle(*this);
        bundle.status = WITHDRAWAL_BUNDLE_CREATED;
        bundle.nHeight = 0;
        bundle.nFailHeight = 0;
        return bundle.GetHash();
    }

    std::string ToString(void) const;

    std::string GetStatusStr(void) const;
};

/**
 * Sidechain deposit database object
 */
struct SidechainDeposit : public SidechainObj {
    uint8_t nSidechain;
    std::string strDest;
    CAmount amtUserPayout;
    L1MutableTransaction dtx; // Mainchain deposit transaction (read and hashed as the L1 does)
    uint32_t nBurnIndex; // Deposit burn output index
    uint32_t nTx; // Deposit transaction number in mainchain block
    uint256 hashMainchainBlock;

    SidechainDeposit(void) : SidechainObj() { sidechainop = DB_SIDECHAIN_DEPOSIT_OP; nSidechain = 0; amtUserPayout = 0; nBurnIndex = 0; nTx = 0; }
    virtual ~SidechainDeposit(void) { }

    SidechainDeposit(const SidechainDeposit* d) {
        sidechainop = d->sidechainop;
        nSidechain = d->nSidechain;
        strDest = d->strDest;
        amtUserPayout = d->amtUserPayout;
        dtx = d->dtx;
        nBurnIndex = d->nBurnIndex;
        nTx = d->nTx;
        hashMainchainBlock = d->hashMainchainBlock;
    }

    ADD_SERIALIZE_METHODS

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        READWRITE(sidechainop);
        READWRITE(nSidechain);
        READWRITE(strDest);
        READWRITE(amtUserPayout);
        READWRITE(dtx);
        READWRITE(nBurnIndex);
        READWRITE(nTx);
        READWRITE(hashMainchainBlock);
    }

    std::string ToString(void) const;

    bool operator==(const SidechainDeposit& d) const
    {
        if (sidechainop == d.sidechainop &&
                nSidechain == d.nSidechain &&
                strDest == d.strDest &&
                amtUserPayout == d.amtUserPayout &&
                dtx == d.dtx &&
                nBurnIndex == d.nBurnIndex &&
                nTx == d.nTx &&
                hashMainchainBlock == d.hashMainchainBlock) {
            return true;
        }
        return false;
    }

    uint256 GetID() const
    {
        SidechainDeposit deposit(*this);
        deposit.amtUserPayout = CAmount(0);
        return deposit.GetHash();
    }
};

/**
 * Parse sidechain object from a sidechain object script
 */
SidechainObj* ParseSidechainObj(const std::vector<unsigned char>& vch);

// Functions for both withdrawal bundle creation and the GUI to use in order to
// make sure that what the GUI displays (on the pending table) is the same
// as what the bundle creation code will actually select.

// Sort a vector of SidechainWithdrawal by mainchain fee in descending order
void SortWithdrawalByFee(std::vector<SidechainWithdrawal>& vWithdrawal);

// Sort a vector of SidechainWithdrawalBundle by height in descending order
void SortWithdrawalBundleByHeight(std::vector<SidechainWithdrawalBundle>& vWithdrawalBundle);

// Erase all SidechainWithdrawal from a vector which do not have WITHDRAWAL_UNSPENT status
void SelectUnspentWithdrawal(std::vector<SidechainWithdrawal>& vWithdrawal);

/**
 * Does this deposit require a payout output in the coinbase, and if so, what?
 *
 * SINGLE SOURCE OF TRUTH for the block BUILDER (miner.cpp) and the block
 * VALIDATOR (validation.cpp).
 *
 * Two independent implementations would disagree: a builder declining to pay
 * a deposit whose destination does not decode, or whose payout does not exceed
 * SIDECHAIN_DEPOSIT_FEE, against a validator demanding a payout output for
 * every deposit, leaves the node looping on blocks its OWN validator rejects
 * ("invalid-deposit-missing-output"). Any depositor could trigger that with
 * dust.
 *
 * Returns false when nothing is owed (bundle-change return, dust at or below the
 * fee, or an undecodable destination) - such a deposit is still RECORDED, it is
 * simply not paid out. Returns true and fills `out` otherwise.
 *
 * Callers must pass a deposit whose amtUserPayout is already the CTIP INCREMENT,
 * not the cumulative burn.
 */
bool GetDepositPayoutOutput(const SidechainDeposit& deposit, CTxOut& out);

/**
 * Consensus: if strDest is exactly a full deposit address for this
 * sidechain, s130_<address>_<checksum> as GenerateDepositAddress makes it,
 * with <address> valid and canonical, set strAddressOut to <address> and
 * return true. Anything else returns false.
 */
bool ParseFullDepositAddress(const std::string& strDest, std::string& strAddressOut);

/**
 * Consensus: the address a BIP300 deposit transaction carries,
 * read exactly as the enforcer reads it (try_parse_op_return_address): output
 * nBurnIndex + 1 must be OP_RETURN followed by one data push (any push opcode,
 * an empty push included) and nothing else; the pushed bytes are the address.
 * False when there is no such output.
 */
bool GetDepositAddressFromL1Tx(const CMutableTransaction& tx, uint32_t nBurnIndex, std::string& strAddressOut);

/**
 * Claim a coinbase output satisfying `required`, marking it consumed.
 *
 * Two deposits in one block to the same destination for the same CTIP
 * increment produce two IDENTICAL requirements. A check that stopped at the
 * FIRST matching (value, scriptPubKey) without consuming it would let a SINGLE
 * coinbase output satisfy both - a miner could emit one output instead of two,
 * pocket the second deposit, and every node would accept the block. No
 * attacker is needed: a depositor sending the same amount twice to the same
 * address is enough.
 *
 * Two identical deposits require two identical outputs. `setClaimed` carries
 * the indices already spoken for by earlier deposits in the same block.
 */
bool ClaimDepositPayoutOutput(const CTxOut& required,
                              const std::vector<CTxOut>& vout,
                              std::set<size_t>& setClaimed);

/**
 * ClaimDepositPayoutOutput over one coinbase indexed once: Claim gives the same
 * output (the lowest index equal to `required` not in `setClaimed`) without a
 * scan of the coinbase for each record. `vout` must outlive the index.
 */
class CoinbasePayoutIndex
{
public:
    explicit CoinbasePayoutIndex(const std::vector<CTxOut>& vout);
    bool Claim(const CTxOut& required, std::set<size_t>& setClaimed);

private:
    std::map<std::pair<CAmount, CScript>, std::deque<size_t>> m_free;   // indices of each output, ascending
};

/**
 * The withdrawal-side twin of ClaimDepositPayoutOutput. A withdrawal
 * object must be backed by a DISTINCT burn OP_RETURN whose value equals its
 * amount (with a valid amount/fee). A check that set a flag on ANY match and
 * never consumed it would let one burn satisfy every withdrawal object of the
 * same amount in a transaction (distinct destinations -> distinct GetID ->
 * distinct rows), each later paid independently (N* escrow draw on the bundle
 * path, N* mint on the refund path). Claim the lowest-indexed not-yet-claimed
 * matching output and mark it used; `setClaimed` carries the indices already
 * spoken for by earlier withdrawals in the same transaction.
 */
bool ClaimWithdrawalBurn(const SidechainWithdrawal& withdrawal,
                         const std::vector<CTxOut>& vout,
                         std::set<size_t>& setClaimed);

/** Withdrawal poison-row guard: true iff the withdrawal's
 *  payout (amount - mainchainFee > 0) goes to a standard, non-dust L1 script
 *  under a family-independent decode (MainchainPayoutScriptAnyFamily). A row
 *  failing this could never be paid, and a bundle builder that took it would
 *  fail on it forever, blocking every peg-out. Pure. */
bool CheckWithdrawalPayable(const SidechainWithdrawal& withdrawal, std::string& strReason);

/** The longest withdrawal address string: bech32's own limit (90 characters), which every bech32 and bech32m
 *  address meets; a base58check address is at most 35. */
static const size_t MAX_WITHDRAWAL_ADDRESS_BYTES = 90;

/** True iff str is empty, or is at most MAX_WITHDRAWAL_ADDRESS_BYTES and is either the base58check encoding of its own
 *  decoded bytes or the lowercase bech32 (BIP173) or bech32m (BIP350) encoding of its own hrp and data, each read from
 *  str alone: no chain or L1 family parameter. Pure. */
bool WithdrawalAddressCanonical(const std::string& str);

/** From the family rules' switch: every withdrawal object tx carries has a canonical strDestination and
 *  strRefundDestination (WithdrawalAddressCanonical); false with strReject "bad-withdrawal-address-encoding"
 *  otherwise. An object that does not parse is left to the checks that refuse it. Pure. */
bool TxWithdrawalAddressesCanonical(const CTransaction& tx, std::string& strReject);

/** Is the withdrawal poison-row guard active at sidechain height nHeight? */
bool WithdrawalGuardActive(int nHeight, int nGuardHeight);

/** Withdrawal poison-row guard, transaction level: true iff `tx` carries a
 *  withdrawal object that fails CheckWithdrawalPayable (the first failure's
 *  reason goes to strReason). Exactly the objects the ConnectBlock guard
 *  checks. Used where a POOLED transaction meets the guard: ATMP applies it
 *  only from nWithdrawalGuardHeight, so a withdrawal admitted while the next
 *  block was below that height can still be pooled when the chain reaches it -
 *  the mempool sweep evicts it and the block assembler skips it (a block
 *  holding it would be rejected at connect, on every try). An object that
 *  does not parse is not reported: ATMP refuses those outright. Pure. */
bool TxHasUnpayableWithdrawal(const CTransaction& tx, std::string& strReason);

/** The ids of the withdrawal objects tx creates (in output order). A
 *  block may create an id only once, and never one already stored. */
void GetTxWithdrawalIDs(const CTransaction& tx, std::vector<uint256>& vID);

std::string GenerateDepositAddress(const std::string& strDestIn);

bool ParseDepositAddress(const std::string& strAddressIn, std::string& strAddressOut, unsigned int& nSidechainOut);

#endif // BITCOIN_PRIMITIVES_SIDECHAIN_H
