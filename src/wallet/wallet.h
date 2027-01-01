// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2017 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_WALLET_WALLET_H
#define BITCOIN_WALLET_WALLET_H

#include <functional>
#include <amount.h>
#include <coins.h>
#include <policy/feerate.h>
#include <streams.h>
#include <tinyformat.h>
#include <ui_interface.h>
#include <utilstrencodings.h>
#include <validationinterface.h>
#include <script/ismine.h>
#include <script/sign.h>
#include <wallet/crypter.h>
#include <wallet/walletdb.h>
#include <wallet/rpcwallet.h>

#include <algorithm>
#include <atomic>
#include <map>
#include <set>
#include <stdexcept>
#include <sync.h>

#include <stdint.h>
#include <string>
#include <utility>
#include <vector>

typedef CWallet* CWalletRef;
/** The loaded wallets. loadwallet / createwallet add to it while RPC
 *  threads read it, so it is guarded by cs_wallets: read it through GetWallets()
 *  (a copy) or HasWallets(), add through AddWallet(). Wallets are never removed
 *  while the node runs (no unloadwallet), so a CWalletRef stays valid. */
extern CCriticalSection cs_wallets;
extern std::vector<CWalletRef> vpwallets;
std::vector<CWalletRef> GetWallets();
bool HasWallets();
void AddWallet(CWalletRef pwallet);

/**
 * Settings
 */
extern CFeeRate payTxFee;
extern unsigned int nTxConfirmTarget;
extern bool bSpendZeroConfChange;
extern bool fWalletRbf;

static const unsigned int DEFAULT_KEYPOOL_SIZE = 1000;
//! The most blocks a settle proposal (and the settle it becomes) may stay live: proposesettle's expiryblocks is 1 to
//! this, and SignSettle refuses a proposal with no expiry or one further out (the last signer holds the option to
//! broadcast until then). Equal to the netting round's cap.
static const uint32_t SETTLE_MAX_EXPIRY_BLOCKS = 144;
//! -paytxfee default
static const CAmount DEFAULT_TRANSACTION_FEE = 0;
//! -fallbackfee default
static const CAmount DEFAULT_FALLBACK_FEE = 20000;
//! -m_discard_rate default
static const CAmount DEFAULT_DISCARD_FEE = 10000;
//! -mintxfee default: 1000 sat/kvB (1 sat/vB), above the node's relay floor of
//! 100: nodes of older releases relay only >= 1000, so a lower wallet floor
//! would make transactions that part of the network drops.
static const CAmount DEFAULT_TRANSACTION_MINFEE = 1000;

/** Self-audit: the warning text for a wallet that is not encrypted
 * while it holds nHeld sats, or "" when there is nothing to warn about
 * (encrypted, or nothing held). A warning only: the node never refuses to
 * start, because unattended signers (the seed's BMM ticker) need an
 * unlocked wallet. */
std::string WalletEncryptionWarning(bool fCrypted, CAmount nHeld);
//! minimum recommended increment for BIP 125 replacement txs
static const CAmount WALLET_INCREMENTAL_RELAY_FEE = 5000;
//! target minimum change amount
static const CAmount MIN_CHANGE = CENT;
//! final minimum change amount after paying for fees
static const CAmount MIN_FINAL_CHANGE = MIN_CHANGE/2;
//! Default for -spendzeroconfchange
static const bool DEFAULT_SPEND_ZEROCONF_CHANGE = true;
//! Default for -walletrejectlongchains
static const bool DEFAULT_WALLET_REJECT_LONG_CHAINS = false;
//! -txconfirmtarget default
static const unsigned int DEFAULT_TX_CONFIRM_TARGET = 6;
//! -walletrbf default
static const bool DEFAULT_WALLET_RBF = false;
static const bool DEFAULT_WALLETBROADCAST = true;
static const bool DEFAULT_DISABLE_WALLET = false;

extern const char * DEFAULT_WALLET_DAT;

static const int64_t TIMESTAMP_MIN = 0;

struct BitAssetTransactionData;
class CBlockIndex;
class CCoinControl;
class COutput;
struct CBill;
struct CHouse;
struct CreditTagCache;
struct DemandTokenChoice;
struct NoteLock;
#include <cashu.h>   // token claim: CashuScalar
#include <token.h>   // token claim: TokenKey, TokenIssued

/** One token as a holder has it (a Cashu proof with its NUT-12 DLEQ, r included). */
struct TokenProofIn {
    uint64_t nKeysetID;
    uint64_t nAmount;
    std::vector<unsigned char> vchSecret;
    CPubKey C;
    CashuScalar e, s, r;
};
class CReserveKey;
class CScript;
class CScheduler;
class CTxMemPool;
class CBlockPolicyEstimator;
class CWalletTx;
struct FeeCalculation;
enum class FeeEstimateMode;

/** (client) version numbers for particular wallet features */
enum WalletFeature
{
    FEATURE_BASE = 10000, // the earliest version new wallets supports (only useful for getwalletinfo's clientversion output)

    FEATURE_WALLETCRYPT = 10000, // wallet encryption
    FEATURE_COMPRPUBKEY = 10000, // compressed public keys

    FEATURE_HD = 10000, // Hierarchical key derivation after BIP32 (HD Wallet)

    FEATURE_HD_SPLIT = 10000, // Wallet with HD chain split (change outputs will use m/0'/1'/k)

    FEATURE_NO_DEFAULT_KEY = 10000, // Wallet without a default key written

    FEATURE_LATEST = FEATURE_COMPRPUBKEY // HD is optional, use FEATURE_COMPRPUBKEY as latest version
};

enum OutputType : int
{
    OUTPUT_TYPE_NONE,
    OUTPUT_TYPE_LEGACY,
    OUTPUT_TYPE_P2SH_SEGWIT,
    OUTPUT_TYPE_BECH32,

    OUTPUT_TYPE_DEFAULT = OUTPUT_TYPE_P2SH_SEGWIT
};

extern OutputType g_address_type;
extern OutputType g_change_type;


/** A key pool entry */
class CKeyPool
{
public:
    int64_t nTime;
    CPubKey vchPubKey;
    bool fInternal; // for change outputs

    CKeyPool();
    CKeyPool(const CPubKey& vchPubKeyIn, bool internalIn);

    ADD_SERIALIZE_METHODS;

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        int nVersion = s.GetVersion();
        if (!(s.GetType() & SER_GETHASH))
            READWRITE(nVersion);
        READWRITE(nTime);
        READWRITE(vchPubKey);
        if (ser_action.ForRead()) {
            try {
                READWRITE(fInternal);
            }
            catch (std::ios_base::failure&) {
                /* flag as external address if we can't read the internal boolean
                   (this will be the case for any wallet before the HD chain split version) */
                fInternal = false;
            }
        }
        else {
            READWRITE(fInternal);
        }
    }
};

/** Address book data */
class CAddressBookData
{
public:
    std::string name;
    std::string purpose;

    CAddressBookData() : purpose("unknown") {}

    typedef std::map<std::string, std::string> StringMap;
    StringMap destdata;
};

struct CRecipient
{
    CScript scriptPubKey;
    CAmount nAmount;
    bool fSubtractFeeFromAmount;
};

typedef std::map<std::string, std::string> mapValue_t;


static inline void ReadOrderPos(int64_t& nOrderPos, mapValue_t& mapValue)
{
    if (!mapValue.count("n"))
    {
        nOrderPos = -1; // TODO: calculate elsewhere
        return;
    }
    nOrderPos = atoi64(mapValue["n"].c_str());
}


static inline void WriteOrderPos(const int64_t& nOrderPos, mapValue_t& mapValue)
{
    if (nOrderPos == -1)
        return;
    mapValue["n"] = i64tostr(nOrderPos);
}

struct COutputEntry
{
    CTxDestination destination;
    CAmount amount;
    int vout;
};

/** A transaction with a merkle branch linking it to the block chain. */
class CMerkleTx
{
private:
  /** Constant used in hashBlock to indicate tx has been abandoned */
    static const uint256 ABANDON_HASH;

public:
    CTransactionRef tx;
    uint256 hashBlock;

    /* An nIndex == -1 means that hashBlock (in nonzero) refers to the earliest
     * block in the chain we know this or any in-wallet dependency conflicts
     * with. Older clients interpret nIndex == -1 as unconfirmed for backward
     * compatibility.
     */
    int nIndex;

    CMerkleTx()
    {
        SetTx(MakeTransactionRef());
        Init();
    }

    explicit CMerkleTx(CTransactionRef arg)
    {
        SetTx(std::move(arg));
        Init();
    }

    void Init()
    {
        hashBlock = uint256();
        nIndex = -1;
    }

    void SetTx(CTransactionRef arg)
    {
        tx = std::move(arg);
    }

    ADD_SERIALIZE_METHODS;

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        std::vector<uint256> vMerkleBranch; // For compatibility with older versions.
        READWRITE(tx);
        READWRITE(hashBlock);
        READWRITE(vMerkleBranch);
        READWRITE(nIndex);
    }

    void SetMerkleBranch(const CBlockIndex* pIndex, int posInBlock);

    /**
     * Return depth of transaction in blockchain:
     * <0  : conflicts with a transaction this deep in the blockchain
     *  0  : in memory pool, waiting to be included in a block
     * >=1 : this many blocks deep in the main chain
     */
    int GetDepthInMainChain(const CBlockIndex* &pindexRet) const;
    int GetDepthInMainChain() const { const CBlockIndex *pindexRet; return GetDepthInMainChain(pindexRet); }
    bool IsInMainChain() const { const CBlockIndex *pindexRet; return GetDepthInMainChain(pindexRet) > 0; }
    int GetBlocksToMaturity() const;
    bool hashUnset() const { return (hashBlock.IsNull() || hashBlock == ABANDON_HASH); }
    bool isAbandoned() const { return (hashBlock == ABANDON_HASH); }
    void setAbandoned() { hashBlock = ABANDON_HASH; }

    const uint256& GetHash() const { return tx->GetHash(); }
    bool IsCoinBase() const { return tx->IsCoinBase(); }
};

/**
 * A transaction with a bunch of additional info that only the owner cares about.
 * It includes any unrecorded transactions needed to link it back to the block chain.
 */
class CWalletTx : public CMerkleTx
{
private:
    const CWallet* pwallet;

public:
    /**
     * Key/value map with information about the transaction.
     *
     * The following keys can be read and written through the map and are
     * serialized in the wallet database:
     *
     *     "comment", "to"   - comment strings provided to sendtoaddress,
     *                         sendfrom, sendmany wallet RPCs
     *     "replaces_txid"   - txid (as HexStr) of transaction replaced by
     *                         bumpfee on transaction created by bumpfee
     *     "replaced_by_txid" - txid (as HexStr) of transaction created by
     *                         bumpfee on transaction replaced by bumpfee
     *     "from", "message" - obsolete fields that could be set in UI prior to
     *                         2011 (removed in commit 4d9b223)
     *
     * The following keys are serialized in the wallet database, but shouldn't
     * be read or written through the map (they will be temporarily added and
     * removed from the map during serialization):
     *
     *     "fromaccount"     - serialized strFromAccount value
     *     "n"               - serialized nOrderPos value
     *     "timesmart"       - serialized nTimeSmart value
     *     "spent"           - serialized vfSpent value that existed prior to
     *                         2014 (removed in commit 93a18a3)
     */
    mapValue_t mapValue;
    std::vector<std::pair<std::string, std::string> > vOrderForm;
    unsigned int fTimeReceivedIsTxTime;
    unsigned int nTimeReceived; //!< time received by this node
    /**
     * Stable timestamp that never changes, and reflects the order a transaction
     * was added to the wallet. Timestamp is based on the block time for a
     * transaction added as part of a block, or else the time when the
     * transaction was received if it wasn't part of a block, with the timestamp
     * adjusted in both cases so timestamp order matches the order transactions
     * were added to the wallet. More details can be found in
     * CWallet::ComputeTimeSmart().
     */
    unsigned int nTimeSmart;
    /**
     * From me flag is set to 1 for transactions that were created by the wallet
     * on this bitcoin node, and set to 0 for transactions that were created
     * externally and came in through the network or sendrawtransaction RPC.
     */
    char fFromMe;
    std::string strFromAccount;
    int64_t nOrderPos; //!< position in ordered transaction list

    CAmount amountAssetIn;
    int nControlN;
    uint32_t nAssetID;

    // memory only
    mutable bool fDebitCached;
    mutable bool fCreditCached;
    mutable bool fImmatureCreditCached;
    mutable bool fAvailableCreditCached;
    mutable bool fWatchDebitCached;
    mutable bool fWatchCreditCached;
    mutable bool fImmatureWatchCreditCached;
    mutable bool fAvailableWatchCreditCached;
    mutable bool fChangeCached;
    mutable bool fInMempool;
    mutable CAmount nDebitCached;
    mutable CAmount nCreditCached;
    mutable CAmount nImmatureCreditCached;
    mutable CAmount nAvailableCreditCached;
    mutable CAmount nWatchDebitCached;
    mutable CAmount nWatchCreditCached;
    mutable CAmount nImmatureWatchCreditCached;
    mutable CAmount nAvailableWatchCreditCached;
    mutable CAmount nChangeCached;

    CWalletTx()
    {
        Init(nullptr);
    }

    CWalletTx(const CWallet* pwalletIn, CTransactionRef arg) : CMerkleTx(std::move(arg))
    {
        Init(pwalletIn);
    }

    void Init(const CWallet* pwalletIn)
    {
        pwallet = pwalletIn;
        mapValue.clear();
        vOrderForm.clear();
        fTimeReceivedIsTxTime = false;
        nTimeReceived = 0;
        nTimeSmart = 0;
        fFromMe = false;
        strFromAccount.clear();
        fDebitCached = false;
        fCreditCached = false;
        fImmatureCreditCached = false;
        fAvailableCreditCached = false;
        fWatchDebitCached = false;
        fWatchCreditCached = false;
        fImmatureWatchCreditCached = false;
        fAvailableWatchCreditCached = false;
        fChangeCached = false;
        fInMempool = false;
        nDebitCached = 0;
        nCreditCached = 0;
        nImmatureCreditCached = 0;
        nAvailableCreditCached = 0;
        nWatchDebitCached = 0;
        nWatchCreditCached = 0;
        nAvailableWatchCreditCached = 0;
        nImmatureWatchCreditCached = 0;
        nChangeCached = 0;
        nOrderPos = -1;
        amountAssetIn = CAmount(0);
        nControlN = -1;
        nAssetID = 0;
    }

    ADD_SERIALIZE_METHODS;

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        if (ser_action.ForRead())
            Init(nullptr);
        char fSpent = false;

        if (!ser_action.ForRead())
        {
            mapValue["fromaccount"] = strFromAccount;

            WriteOrderPos(nOrderPos, mapValue);

            if (nTimeSmart)
                mapValue["timesmart"] = strprintf("%u", nTimeSmart);
        }

        READWRITE(*static_cast<CMerkleTx*>(this));
        std::vector<CMerkleTx> vUnused; //!< Used to be vtxPrev
        READWRITE(vUnused);
        READWRITE(mapValue);
        READWRITE(vOrderForm);
        READWRITE(fTimeReceivedIsTxTime);
        READWRITE(nTimeReceived);
        READWRITE(fFromMe);
        READWRITE(fSpent);
        READWRITE(amountAssetIn);
        READWRITE(nControlN);
        READWRITE(nAssetID);

        if (ser_action.ForRead())
        {
            strFromAccount = mapValue["fromaccount"];

            ReadOrderPos(nOrderPos, mapValue);

            nTimeSmart = mapValue.count("timesmart") ? (unsigned int)atoi64(mapValue["timesmart"]) : 0;
        }

        mapValue.erase("fromaccount");
        mapValue.erase("spent");
        mapValue.erase("n");
        mapValue.erase("timesmart");
    }

    //! make sure balances are recalculated
    void MarkDirty()
    {
        fCreditCached = false;
        fAvailableCreditCached = false;
        fImmatureCreditCached = false;
        fWatchDebitCached = false;
        fWatchCreditCached = false;
        fAvailableWatchCreditCached = false;
        fImmatureWatchCreditCached = false;
        fDebitCached = false;
        fChangeCached = false;
    }

    void BindWallet(CWallet *pwalletIn)
    {
        pwallet = pwalletIn;
        MarkDirty();
    }

    //! filter decides which addresses will count towards the debit
    CAmount GetDebit(const isminefilter& filter) const;
    CAmount GetCredit(const isminefilter& filter) const;
    CAmount GetImmatureCredit(bool fUseCache=true) const;
    CAmount GetAvailableCredit(bool fUseCache=true) const;
    CAmount GetImmatureWatchOnlyCredit(const bool fUseCache=true) const;
    CAmount GetAvailableWatchOnlyCredit(const bool fUseCache=true) const;
    CAmount GetChange() const;

    void GetAmounts(std::list<COutputEntry>& listReceived,
                    std::list<COutputEntry>& listSent, CAmount& nFee, std::string& strSentAccount, const isminefilter& filter) const;

    bool IsFromMe(const isminefilter& filter) const
    {
        return (GetDebit(filter) > 0);
    }

    // True if only scriptSigs are different
    bool IsEquivalentTo(const CWalletTx& tx) const;

    bool InMempool() const;
    bool IsTrusted() const;

    int64_t GetTxTime() const;

    // RelayWalletTransaction may only be called if fBroadcastTransactions!
    bool RelayWalletTransaction(CConnman* connman, std::string* pstrRefusal = nullptr);

    /** Pass this transaction to the mempool. Fails if absolute fee exceeds absurd fee. */
    bool AcceptToMemoryPool(const CAmount& nAbsurdFee, CValidationState& state);

    std::set<uint256> GetConflicts() const;
};


class CInputCoin {
public:
    CInputCoin(const CWalletTx* walletTx, unsigned int i)
    {
        if (!walletTx)
            throw std::invalid_argument("walletTx should not be null");
        if (i >= walletTx->tx->vout.size())
            throw std::out_of_range("The output index is out of range");

        outpoint = COutPoint(walletTx->GetHash(), i);
        txout = walletTx->tx->vout[i];
    }

    COutPoint outpoint;
    CTxOut txout;

    bool operator<(const CInputCoin& rhs) const {
        return outpoint < rhs.outpoint;
    }

    bool operator!=(const CInputCoin& rhs) const {
        return outpoint != rhs.outpoint;
    }

    bool operator==(const CInputCoin& rhs) const {
        return outpoint == rhs.outpoint;
    }
};

class COutput
{
public:
    const CWalletTx *tx;
    int i;
    int nDepth;

    /** Whether we have the private keys to spend this output */
    bool fSpendable;

    /** Whether we know how to spend this output, ignoring the lack of keys */
    bool fSolvable;

    /**
     * Whether this output is considered safe to spend. Unconfirmed transactions
     * from outside keys and unconfirmed replacement transactions are considered
     * unsafe and will not be used to fund new spending transactions.
     */
    bool fSafe;

    COutput(const CWalletTx *txIn, int iIn, int nDepthIn, bool fSpendableIn, bool fSolvableIn, bool fSafeIn)
    {
        tx = txIn; i = iIn; nDepth = nDepthIn; fSpendable = fSpendableIn; fSolvable = fSolvableIn; fSafe = fSafeIn;
    }

    std::string ToString() const;
};




/** Private key that includes an expiration date in case it never gets used. */
class CWalletKey
{
public:
    CPrivKey vchPrivKey;
    int64_t nTimeCreated;
    int64_t nTimeExpires;
    std::string strComment;
    //! todo: add something to note what created it (user, getnewaddress, change)
    //!   maybe should have a map<string, string> property map

    explicit CWalletKey(int64_t nExpires=0);

    ADD_SERIALIZE_METHODS;

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        int nVersion = s.GetVersion();
        if (!(s.GetType() & SER_GETHASH))
            READWRITE(nVersion);
        READWRITE(vchPrivKey);
        READWRITE(nTimeCreated);
        READWRITE(nTimeExpires);
        READWRITE(LIMITED_STRING(strComment, 65536));
    }
};

/**
 * Internal transfers.
 * Database key is acentry<account><counter>.
 */
class CAccountingEntry
{
public:
    std::string strAccount;
    CAmount nCreditDebit;
    int64_t nTime;
    std::string strOtherAccount;
    std::string strComment;
    mapValue_t mapValue;
    int64_t nOrderPos; //!< position in ordered transaction list
    uint64_t nEntryNo;

    CAccountingEntry()
    {
        SetNull();
    }

    void SetNull()
    {
        nCreditDebit = 0;
        nTime = 0;
        strAccount.clear();
        strOtherAccount.clear();
        strComment.clear();
        nOrderPos = -1;
        nEntryNo = 0;
    }

    ADD_SERIALIZE_METHODS;

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        int nVersion = s.GetVersion();
        if (!(s.GetType() & SER_GETHASH))
            READWRITE(nVersion);
        //! Note: strAccount is serialized as part of the key, not here.
        READWRITE(nCreditDebit);
        READWRITE(nTime);
        READWRITE(LIMITED_STRING(strOtherAccount, 65536));

        if (!ser_action.ForRead())
        {
            WriteOrderPos(nOrderPos, mapValue);

            if (!(mapValue.empty() && _ssExtra.empty()))
            {
                CDataStream ss(s.GetType(), s.GetVersion());
                ss.insert(ss.begin(), '\0');
                ss << mapValue;
                ss.insert(ss.end(), _ssExtra.begin(), _ssExtra.end());
                strComment.append(ss.str());
            }
        }

        READWRITE(LIMITED_STRING(strComment, 65536));

        size_t nSepPos = strComment.find("\0", 0, 1);
        if (ser_action.ForRead())
        {
            mapValue.clear();
            if (std::string::npos != nSepPos)
            {
                CDataStream ss(std::vector<char>(strComment.begin() + nSepPos + 1, strComment.end()), s.GetType(), s.GetVersion());
                ss >> mapValue;
                _ssExtra = std::vector<char>(ss.begin(), ss.end());
            }
            ReadOrderPos(nOrderPos, mapValue);
        }
        if (std::string::npos != nSepPos)
            strComment.erase(nSepPos);

        mapValue.erase("n");
    }

private:
    std::vector<char> _ssExtra;
};


class WalletRescanReserver; //forward declarations for ScanForWalletTransactions/RescanFromTime
struct IssuedCreate;

/** One of the wallet's issued-token coins (issued.h). */
/** SEC-12-10-4: drop vCoins' unconfirmed coins when an op holding vFixedIn (or a SETKEY of nRateSetKeyHouse, if not 0)
 *  would take a free yield in the mempool, which refuses such an op with an in-pool parent (wallet.cpp). */
bool DropUnconfirmedIfFreeYield(std::vector<COutput>& vCoins, const std::vector<COutPoint>& vFixedIn, uint32_t nRateSetKeyHouse);

struct CIssuedWalletCoin
{
    COutPoint outpoint;
    uint256 tokenID;
    uint64_t nUnits = 0;
    uint64_t nFrozen = 0;   // a FREEZE / UNFREEZE record if any, else the annex's
    CTxOut txout;
    int nDepth = 0;
};

/** Pick coins of one token from vCoins, in order, until their unfrozen units cover nUnits (issued_wallet.cpp). */
bool PickTokenCoins(const std::vector<CIssuedWalletCoin>& vCoins, uint64_t nUnits, std::vector<CIssuedWalletCoin>& vPick,
                    uint64_t& nUnitsIn, uint64_t& nFrozenIn);

/** One entry of a discharge this wallet built (dischargedemands, dischargedeposit): the gold or USD tokens it delivers at
 *  the entry's payout output, if any (draft 4 B, D-2026-12-23-3), and whether consensus will count the entry in the
 *  house's public count of token-choice demands paid short, judged at the next block. */
struct CDischargeEntryResult
{
    uint256 id;               // the note demand's id, or the deposit receipt's custody txid
    uint32_t nOut = 0;        // the entry's payout output
    uint256 tokenID;          // null: no tokens delivered
    uint64_t nUnits = 0;      // the token units delivered (mg for gold, cents for USD)
    uint64_t nMg = 0;         // their value in mg, as consensus counts it (DischargeTokenValueForChecks)
    bool fPaidShort = false;
};

/**
 * A CWallet is an extension of a keystore, which also maintains a set of transactions and balances,
 * and provides the ability to create new transactions.
 */
/** The margin a bill repayment names over the payer's ask, in basis points (retirebill, recoursebill: margin_bps).
 *  0 names the ask exactly. */
static const uint32_t DEFAULT_BILL_RATE_MARGIN_BPS = 50;
static const uint32_t MAX_BILL_RATE_MARGIN_BPS = 2500;
/** nPrice x (1 + nMarginBps / 10000), rounded up. */
inline uint64_t WalletRateWithMargin(uint64_t nPrice, uint32_t nMarginBps)
{
    const unsigned __int128 n = (unsigned __int128)nPrice * (10000u + nMarginBps) + 9999u;
    const unsigned __int128 q = n / 10000u;
    return q > (unsigned __int128)UINT64_MAX ? UINT64_MAX : (uint64_t)q;
}

/** What a buying house takes on in a discount, as SignDiscount works it out before it signs (signdiscount's result).
 *  The face repays at the bill's reference house's 30-day highest ask (D-2026-11-20-1), but the price is paid in the
 *  buying house's own notes, so it is worth what those notes are counted at: the buying house's own 30-day highest ask.
 *  A rate of 0 means none, and the figure that uses it is unknown. */
struct DiscountFigures {
    uint64_t nFaceMg;              // what the drawee owes at maturity
    uint64_t nPriceMg;             // the buying house's new notes to the seller
    CAmount amountBond;            // the seller's bond in escrow, sats
    uint32_t nRefHouseID;          // the bill's reference house
    uint64_t nRepayRate;           // sats per gram the face repays at: the reference house's 30-day highest ask
    uint64_t nPriceRate;           // sats per gram the price is worth: the buying house's own 30-day highest ask
    CAmount amountMaxDeficiency;   // face at nRepayRate not covered by the bond (when nRepayRate is known)
    CAmount amountMaxLoss;         // price at nPriceRate less the bond (when nPriceRate is known)
    std::string strWarning;        // DiscountPriceWarning's text, or "" when there is nothing to warn about

    DiscountFigures() : nFaceMg(0), nPriceMg(0), amountBond(0), nRefHouseID(0), nRepayRate(0), nPriceRate(0),
                        amountMaxDeficiency(0), amountMaxLoss(0) {}
};
/** The warning signdiscount shows when the face at the reference house's rate is below the price at the buying house's
 *  rate (the bill can't return what its notes cost even when paid in full), or when either rate is missing; "" else. */
std::string DiscountPriceWarning(uint64_t nFaceMg, uint64_t nPriceMg, uint32_t nRefHouseID, uint64_t nRepayRate,
                                 uint32_t nHouseID, uint64_t nPriceRate);

struct SettleNetRoundPart;
struct WalletClaimBurn;   // a coin a claim registration burns (wallet.cpp)
/** A house's own part of a netting round as its wallet built it (wallet.cpp, "fbnetpart"): the round's terms
 *  (NettingRoundTerms) and the part, versioned. Decode is false for anything else (another version, trailing bytes). */
std::string NettingPartRecordEncode(const std::string& strTerms, const SettleNetRoundPart& part);
bool NettingPartRecordDecode(const std::string& strRecord, std::string& strTermsOut, SettleNetRoundPart& partOut);
/** What differs between our recorded part and the one a round blob carries: "" if nothing, else the first of "house",
 *  "presentment key", "bundles", and with fFunding also "funding coins" (the funded flag or the outpoints) and "change
 *  address". */
std::string NettingPartDiff(const SettleNetRoundPart& recorded, const SettleNetRoundPart& blob, bool fFunding);

/** A gold or USD token coin of this wallet that may count in a house's till: its units and its value in mg as the till
 *  counts it (gold at its units, USD at floor(cents x 1000 / the house's 30-day highest USD ask); HouseTokenTillValues). */
struct WalletTokenProofCand { COutPoint outpoint; CKeyID keyid; uint256 tokenID; uint64_t nUnits; uint64_t nValueMg; };
/** The ATTEST's split of its MAX_ATTEST_PROOFS slots between sECX coins (vSecxSats, largest first) and token coins
 *  (vTokenCands, most counted mg first; at most MAX_ATTEST_PROOFS / 2, as consensus allows): returns how many token
 *  coins to prove, the sECX taking the rest. The sECX come first; a token coin takes a slot from an sECX coin only when
 *  it counts for more mg than that coin (at the house's 30-day highest ask, nAskMax) and the till it shows
 *  (S + min(K, S), draft 4 F) grows. So coins anyone can send a house's public keys, token dust or sECX dust, never
 *  push out coins that count for more. */
size_t AttestTokenSlots(const std::vector<CAmount>& vSecxSats, const std::vector<WalletTokenProofCand>& vTokenCands,
                        uint64_t nAskMax);

class CWallet final : public CCryptoKeyStore, public CValidationInterface
{
private:
    static std::atomic<bool> fFlushScheduled;
    std::atomic<bool> fAbortRescan;
    std::atomic<bool> fScanningWallet; //controlled by WalletRescanReserver
    std::mutex mutexScanning;
    friend class WalletRescanReserver;


    /**
     * Select a set of coins such that nValueRet >= nTargetValue and at least
     * all coins from coinControl are selected; Never select unconfirmed coins
     * if they are not ours
     */
    bool SelectCoins(const std::vector<COutput>& vAvailableCoins, const CAmount& nTargetValue, std::set<CInputCoin>& setCoinsRet, CAmount& nValueRet, const CCoinControl *coinControl = nullptr) const;

    CWalletDB *pwalletdbEncryption;

    //! the current wallet version: clients below this version are not able to load the wallet
    int nWalletVersion;

    //! the maximum wallet format version: memory-only variable that specifies to what version this wallet may be upgraded
    int nWalletMaxVersion;

    int64_t nNextResend;
    int64_t nLastResend;
    bool fBroadcastTransactions;

    /**
     * Used to keep track of spent outpoints, and
     * detect and report conflicts (double-spends or
     * mutated transactions where the mutant gets mined).
     */
    typedef std::multimap<COutPoint, uint256> TxSpends;
    TxSpends mapTxSpends;
    void AddToSpends(const COutPoint& outpoint, const uint256& wtxid);
    void AddToSpends(const uint256& wtxid);

    /* Mark a transaction (and its in-wallet descendants) as conflicting with a particular block. */
    void MarkConflicted(const uint256& hashBlock, const uint256& hashTx);

    void SyncMetaData(std::pair<TxSpends::iterator, TxSpends::iterator>);

    /* Used by TransactionAddedToMemorypool/BlockConnected/Disconnected.
     * Should be called with pindexBlock and posInBlock if this is for a transaction that is included in a block. */
    void SyncTransaction(const CTransactionRef& tx, const CBlockIndex *pindex = nullptr, int posInBlock = 0, CAmount amountAssetIn = CAmount(0), int nControlN = -1, uint32_t nAssetID = 0);

    /* the HD chain data model (external chain counters) */
    CHDChain hdChain;

    /* HD derive new child key (on internal or external chain) */
    void DeriveNewChildKey(CWalletDB &walletdb, CKeyMetadata& metadata, CKey& secret, bool internal = false);

    std::set<int64_t> setInternalKeyPool;
    std::set<int64_t> setExternalKeyPool;
    int64_t m_max_keypool_index;
    std::map<CKeyID, int64_t> m_pool_key_to_index;

    int64_t nTimeFirstKey;

    /**
     * Private version of AddWatchOnly method which does not accept a
     * timestamp, and which will reset the wallet's nTimeFirstKey value to 1 if
     * the watch key did not previously have a timestamp associated with it.
     * Because this is an inherited virtual method, it is accessible despite
     * being marked private, but it is marked private anyway to encourage use
     * of the other AddWatchOnly which accepts a timestamp and sets
     * nTimeFirstKey more intelligently for more efficient rescans.
     */
    bool AddWatchOnly(const CScript& dest) override;

    std::unique_ptr<CWalletDBWrapper> dbw;

    /**
     * The following is used to keep track of how far behind the wallet is
     * from the chain sync, and to allow clients to block on us being caught up.
     *
     * Note that this is *not* how far we've processed, we may need some rescan
     * to have seen all transactions in the chain, but is only used to track
     * live BlockConnected callbacks.
     *
     * Protected by cs_main (see BlockUntilSyncedToCurrentChain)
     */
    const CBlockIndex* m_last_block_processed;

public:
    /*
     * Main wallet lock.
     * This lock protects all the fields added by CWallet.
     */
    mutable CCriticalSection cs_wallet;

    /** Get database handle used by this wallet. Ideally this function would
     * not be necessary.
     */
    CWalletDBWrapper& GetDBHandle()
    {
        return *dbw;
    }

    /** Get a name for this wallet for logging/debugging purposes.
     */
    std::string GetName() const
    {
        if (dbw) {
            return dbw->GetName();
        } else {
            return "dummy";
        }
    }

    void LoadKeyPool(int64_t nIndex, const CKeyPool &keypool);

    // Map from Key ID to key metadata.
    std::map<CKeyID, CKeyMetadata> mapKeyMetadata;

    // Map from Script ID to key metadata (for watch-only keys).
    std::map<CScriptID, CKeyMetadata> m_script_metadata;

    typedef std::map<unsigned int, CMasterKey> MasterKeyMap;
    MasterKeyMap mapMasterKeys;
    unsigned int nMasterKeyMaxID;

    // Create wallet with dummy database handle
    CWallet(): dbw(new CWalletDBWrapper())
    {
        SetNull();
    }

    // Create wallet with passed-in database handle
    explicit CWallet(std::unique_ptr<CWalletDBWrapper> dbw_in) : dbw(std::move(dbw_in))
    {
        SetNull();
    }

    ~CWallet()
    {
        delete pwalletdbEncryption;
        pwalletdbEncryption = nullptr;
    }

    void SetNull()
    {
        nWalletVersion = FEATURE_BASE;
        nWalletMaxVersion = FEATURE_BASE;
        nMasterKeyMaxID = 0;
        pwalletdbEncryption = nullptr;
        nOrderPosNext = 0;
        nAccountingEntryNumber = 0;
        nNextResend = 0;
        nLastResend = 0;
        m_max_keypool_index = 0;
        nTimeFirstKey = 0;
        fBroadcastTransactions = false;
        nRelockTime = 0;
        fAbortRescan = false;
        fScanningWallet = false;
    }

    std::map<uint256, CWalletTx> mapWallet;
    std::list<CAccountingEntry> laccentries;

    typedef std::pair<CWalletTx*, CAccountingEntry*> TxPair;
    typedef std::multimap<int64_t, TxPair > TxItems;
    TxItems wtxOrdered;

    int64_t nOrderPosNext;
    uint64_t nAccountingEntryNumber;

    std::map<CTxDestination, CAddressBookData> mapAddressBook;

    std::set<COutPoint> setLockedCoins;

    const CWalletTx* GetWalletTx(const uint256& hash) const;

    //! check whether we are allowed to upgrade (or already support) to the named feature
    bool CanSupportFeature(enum WalletFeature wf) const { AssertLockHeld(cs_wallet); return nWalletMaxVersion >= wf; }

    /** An output consensus locks to a credit operation: not ECX for coin selection or the balance. A loop over one tx's
     *  outputs passes one cache (wallet.cpp), so the tx's payload is decoded once. */
    bool IsCreditTaggedOutput(const CWalletTx& wtx, unsigned int i, CreditTagCache* pCache = nullptr) const;
    /** IsCreditTaggedOutput for each of wtx's outputs, with one cache (tests). */
    std::vector<bool> CreditTaggedOutputsForTest(const CWalletTx& wtx) const;

    /**
     * populate vCoins with vector of available COutputs.
     */
    void AvailableCoins(std::vector<COutput>& vCoins, bool fOnlySafe=true, const CCoinControl *coinControl = nullptr, const CAmount& nMinimumAmount = 1, const CAmount& nMaximumAmount = MAX_MONEY, const CAmount& nMinimumSumAmount = MAX_MONEY, const uint64_t nMaximumCount = 0, const int nMinDepth = 0, const int nMaxDepth = 9999999) const;

    /** Confirmed, unspent asset coins (units or control) this wallet can spend,
     *  optionally of one asset; colour read from the UTXO set. */
    void AvailableAssets(std::vector<std::pair<COutPoint, Coin>>& vOut, const uint256& assetID = uint256()) const;
    /** An unconfirmed asset tx (v10, or one spending a coloured coin): none of
     *  its outputs is ECX until it confirms. cs_main held. */
    bool IsUnconfirmedAssetTx(const CWalletTx& wtx) const;
    /** Output n of wtx is an asset coin (units or control). nDepth: wtx's depth. */
    bool IsOutputAssetColoured(const CWalletTx& wtx, unsigned int n, int nDepth) const;

    /**
     * Return list of available coins and locked coins grouped by non-change output address.
     */
    std::map<CTxDestination, std::vector<COutput>> ListCoins() const;

    /**
     * Find non-change parent output.
     */
    const CTxOut& FindNonChangeParentOutput(const CTransaction& tx, int output) const;

    /**
     * Shuffle and select coins until nTargetValue is reached while avoiding
     * small change; This method is stochastic for some inputs and upon
     * completion the coin set and corresponding actual target value is
     * assembled
     */
    bool SelectCoinsMinConf(const CAmount& nTargetValue, int nConfMine, int nConfTheirs, uint64_t nMaxAncestors, std::vector<COutput> vCoins, std::set<CInputCoin>& setCoinsRet, CAmount& nValueRet) const;

    bool IsSpent(const uint256& hash, unsigned int n) const;

    bool IsLockedCoin(uint256 hash, unsigned int n) const;
    void LockCoin(const COutPoint& output);
    void UnlockCoin(const COutPoint& output);
    void UnlockAllCoins();
    void ListLockedCoins(std::vector<COutPoint>& vOutpts) const;

    /*
     * Rescan abort properties
     */
    void AbortRescan() { fAbortRescan = true; }
    bool IsAbortingRescan() { return fAbortRescan; }
    bool IsScanning() { return fScanningWallet; }

    /**
     * keystore implementation
     * Generate a new key
     */
    CPubKey GenerateNewKey(CWalletDB& walletdb, bool internal = false);
    //! Adds a key to the store, and saves it to disk.
    bool AddKeyPubKey(const CKey& key, const CPubKey &pubkey) override;
    bool AddKeyPubKeyWithDB(CWalletDB &walletdb,const CKey& key, const CPubKey &pubkey);
    //! Adds a key to the store, without saving it to disk (used by LoadWallet)
    bool LoadKey(const CKey& key, const CPubKey &pubkey) { return CCryptoKeyStore::AddKeyPubKey(key, pubkey); }
    //! Load metadata (used by LoadWallet)
    bool LoadKeyMetadata(const CKeyID& keyID, const CKeyMetadata &metadata);
    bool LoadScriptMetadata(const CScriptID& script_id, const CKeyMetadata &metadata);

    bool LoadMinVersion(int nVersion) { AssertLockHeld(cs_wallet); nWalletVersion = nVersion; nWalletMaxVersion = std::max(nWalletMaxVersion, nVersion); return true; }
    void UpdateTimeFirstKey(int64_t nCreateTime);

    //! Adds an encrypted key to the store, and saves it to disk.
    bool AddCryptedKey(const CPubKey &vchPubKey, const std::vector<unsigned char> &vchCryptedSecret) override;
    //! Adds an encrypted key to the store, without saving it to disk (used by LoadWallet)
    bool LoadCryptedKey(const CPubKey &vchPubKey, const std::vector<unsigned char> &vchCryptedSecret);
    bool AddCScript(const CScript& redeemScript) override;
    bool LoadCScript(const CScript& redeemScript);

    //! Adds a destination data tuple to the store, and saves it to disk
    bool AddDestData(const CTxDestination &dest, const std::string &key, const std::string &value);
    //! Erases a destination data tuple in the store and on disk
    bool EraseDestData(const CTxDestination &dest, const std::string &key);
    //! Adds a destination data tuple to the store, without saving it to disk
    bool LoadDestData(const CTxDestination &dest, const std::string &key, const std::string &value);
    //! Look up a destination data tuple in the store, return true if found false otherwise
    bool GetDestData(const CTxDestination &dest, const std::string &key, std::string *value) const;
    //! Get all destination values matching a prefix.
    std::vector<std::string> GetDestValues(const std::string& prefix) const;

    //! Adds a watch-only address to the store, and saves it to disk.
    bool AddWatchOnly(const CScript& dest, int64_t nCreateTime);
    bool RemoveWatchOnly(const CScript &dest) override;
    //! Adds a watch-only address to the store, without saving it to disk (used by LoadWallet)
    bool LoadWatchOnly(const CScript &dest);

    //! Holds a timestamp at which point the wallet is scheduled (externally) to be relocked. Caller must arrange for actual relocking to occur via Lock().
    int64_t nRelockTime;

    bool Unlock(const SecureString& strWalletPassphrase);
    bool ChangeWalletPassphrase(const SecureString& strOldWalletPassphrase, const SecureString& strNewWalletPassphrase);
    bool EncryptWallet(const SecureString& strWalletPassphrase);

    void GetKeyBirthTimes(std::map<CTxDestination, int64_t> &mapKeyBirth) const;
    unsigned int ComputeTimeSmart(const CWalletTx& wtx) const;

    /**
     * Increment the next transaction order id
     * @return next transaction order id
     */
    int64_t IncOrderPosNext(CWalletDB *pwalletdb = nullptr);
    DBErrors ReorderTransactions();
    bool AccountMove(std::string strFrom, std::string strTo, CAmount nAmount, std::string strComment = "");
    bool GetAccountDestination(CTxDestination &dest, std::string strAccount, bool bForceNew = false);

    void MarkDirty();
    bool AddToWallet(const CWalletTx& wtxIn, bool fFlushOnClose=true);
    bool LoadToWallet(const CWalletTx& wtxIn);
    void TransactionAddedToMempool(const CTransactionRef& tx) override;
    void BlockConnected(const std::map<uint256, BitAssetTransactionData>& mapAssetData, const std::shared_ptr<const CBlock>& pblock, const CBlockIndex *pindex, const std::vector<CTransactionRef>& vtxConflicted) override;
    /** BlockConnected inside its Wallet DamageScope (damage.h) */
    void BlockConnectedReads(const std::map<uint256, BitAssetTransactionData>& mapAssetData, const std::shared_ptr<const CBlock>& pblock, const CBlockIndex *pindex, const std::vector<CTransactionRef>& vtxConflicted);
    void BlockDisconnected(const std::shared_ptr<const CBlock>& pblock) override;
    bool AddToWalletIfInvolvingMe(const CTransactionRef& tx, const CBlockIndex* pIndex, int posInBlock, bool fUpdate, CAmount amountAssetIn = CAmount(0), int nControlN = -1, uint32_t nAssetID = 0);
    int64_t RescanFromTime(int64_t startTime, const WalletRescanReserver& reserver, bool update);
    CBlockIndex* ScanForWalletTransactions(CBlockIndex* pindexStart, CBlockIndex* pindexStop, const WalletRescanReserver& reserver, bool fUpdate = false);
    void TransactionRemovedFromMempool(const CTransactionRef &ptx) override;
    void ReacceptWalletTransactions();
    void ResendWalletTransactions(int64_t nBestBlockTime, CConnman* connman) override;
    // ResendWalletTransactionsBefore may only be called if fBroadcastTransactions!
    std::vector<uint256> ResendWalletTransactionsBefore(int64_t nTime, CConnman* connman);
    CAmount GetBalance() const;
    CAmount GetUnconfirmedBalance() const;
    CAmount GetImmatureBalance() const;
    CAmount GetWatchOnlyBalance() const;
    CAmount GetUnconfirmedWatchOnlyBalance() const;
    CAmount GetImmatureWatchOnlyBalance() const;
    CAmount GetLegacyBalance(const isminefilter& filter, int minDepth, const std::string* account) const;
    CAmount GetAvailableBalance(const CCoinControl* coinControl = nullptr) const;
    //! "" unless this wallet is unencrypted and holds funds (confirmed + unconfirmed + immature balance, plus its
    //! unspent credit-tagged coins, > 0); see WalletEncryptionWarning.
    std::string GetEncryptionWarning() const;

    OutputType TransactionChangeType(OutputType change_type, const std::vector<CRecipient>& vecSend);

    /**
     * Insert additional inputs into the transaction by
     * calling CreateTransaction();
     */
    bool FundTransaction(CMutableTransaction& tx, CAmount& nFeeRet, int& nChangePosInOut, std::string& strFailReason, bool lockUnspents, const std::set<int>& setSubtractFeeFromOutputs, CCoinControl);
    bool SignTransaction(CMutableTransaction& tx);

    /**
     * Create a new transaction paying the recipients with a set of coins
     * selected by SelectCoins(); Also create the change output, when needed
     * @note passing nChangePosInOut as -1 will result in setting a random position
     */
    bool CreateTransaction(const std::vector<CRecipient>& vecSend, CWalletTx& wtxNew, CReserveKey& reservekey, CAmount& nFeeRet, int& nChangePosInOut,
                           std::string& strFailReason, const CCoinControl& coin_control, bool sign = true);
    /** Asset ops (D-2026-10-03-1). Each funds from plain coins only,
     *  puts change last, and fails (abandoning the tx) when the mempool refuses. */
    bool CreateAsset(std::string& strFail, uint256& txidOut, const std::string& strTicker, const std::string& strHeadline,
                     const uint256& payload, uint8_t nDecimals, CAmount nSupply,
                     const CTxDestination& destControl, const CTxDestination& destSupply, const CAmount& nFee);
    bool CommitTransaction(CWalletTx& wtxNew, CReserveKey& reservekey, CConnman* connman, CValidationState& state);

    bool TransferAsset(std::string& strFail, uint256& txidOut, const uint256& assetID, const CTxDestination& dest,
                       CAmount nUnits, const CAmount& nFee);
    bool TransferAssetControl(std::string& strFail, uint256& txidOut, const uint256& assetID, const CTxDestination& dest,
                              const CAmount& nFee);
    bool FundSignCommitAssetTx(CMutableTransaction& mtx, const std::vector<std::pair<COutPoint, CTxOut>>& vAssetIn,
                               const CAmount& nFee, std::string& strFail, uint256& txidOut);

    bool IssueBill(CTransactionRef& tx, std::string& strFail, const std::vector<unsigned char>& vchBody, const CAmount& nAmount, const CAmount& nAmountEscrow, uint32_t nMaturityHeight, uint32_t nGraceBlocks, const CAmount& nFee, uint32_t nRefHouseID);
    bool EndorseBill(std::string& strFail, uint256& txidOut, const uint32_t nBillID, const std::vector<unsigned char>& vchToPubKey, const CAmount& nFee);
    /** RETIRE / CLAIM auto-dispatch to their HOUSE-HELD twins (ops 7/8) when the
     * bill sits in a loan book. The drawee retiring its own acceptance should not
     * have to know who bought the paper, and ops 3/4 hard-reject a house-held
     * bill, so a separate RPC would be a dead end the caller discovers only as a
     * consensus reject string. The AUTHORITY differs, though: op 3 and op 7 are
     * both the acceptor's, but op 4 is the holder's while op 8 is the owning
     * HOUSE's quorum - so a house-held claim runs from the house's wallet. */
    /** nNoteUnits > 0 on a house-held bill pays up to that many units of the owning house's own notes
     *  (op 9, burned at par) and the rest in sECX; *pnUnitsBurned gets the units actually burned (whole coins). */
    /** Every repayment names the payer's ask times (1 + nMarginBps / 10000), rounded up (default 50 = 0.5%), so
     *  an ask raised before it confirms doesn't strand it; consensus takes any ask at or above the bound. */
    bool RetireBill(std::string& strFail, uint256& txidOut, const uint32_t nBillID, const CAmount& nFee,
                    uint64_t nNoteUnits = 0, uint64_t* pnUnitsBurned = nullptr,
                    uint32_t nMarginBps = DEFAULT_BILL_RATE_MARGIN_BPS);
    bool ClaimBillEscrow(std::string& strFail, uint256& txidOut, const uint32_t nBillID, const CAmount& nFee);

    /** Discount ceremony. Three messages, because a discount
     * carries TWO authorities over ONE digest that binds both hashPrevouts and
     * hashOutputs: the seller's title and the buying house's issue. Neither side
     * can sign until the transaction is complete, and the house is the only side
     * that can complete it (it funds, it mints, it proves its reserves).
     *
     * ProposeDiscount (SELLER): the offer - bill, house, price, expiry. Unsigned
     * and advisory, exactly like the settle round-1 blob; the seller's protection
     * is that round 3 re-verifies every term before signing anything.
     * SignDiscount (HOUSE): assembles + funds the whole transaction, mints the
     * note leg to the seller, proves rho-at-mint live reserves, signs its quorum
     * and its own inputs; pFigures, if given, gets what the house takes on (its
     * loss figures and any warning, worked out before signing). CompleteDiscount
     * (SELLER): re-verifies the terms, signs the endorsement link + the shared
     * digest + the title input, and broadcasts. */
    bool ProposeDiscount(std::string& strFail, std::string& strHexOut, uint32_t nBillID,
                         uint32_t nHouseID, const CAmount& amountPrice, uint32_t nExpiryBlocks);
    bool SignDiscount(std::string& strFail, std::string& strHexTxOut,
                      const std::string& strHexProposal, const CAmount& nFee, DiscountFigures* pFigures = nullptr);
    bool CompleteDiscount(std::string& strFail, uint256& txidOut, const std::string& strHexTx);
    /** RECOURSE (op 6): a liable party (drawer, or any endorser up to and
     * including the one that delivered the bill to the holder) pays the holder at
     * or above its best alternative and takes the position by subrogation. Single
     * authority, no title spend, no holder cooperation - which is the whole point.
     * The payer key is chosen automatically: the first key of the liable set this
     * wallet holds. */
    /** Release the title coin of a bill that has ended (op 12) to a new key of this wallet; the fee comes out
     *  of the title's own value. */
    bool ReleaseBillTitle(std::string& strFail, uint256& txidOut, const uint32_t nBillID, const CAmount& nFee);
    bool RecourseBill(std::string& strFail, uint256& txidOut, const uint32_t nBillID, const CAmount& nFee,
                      uint32_t nMarginBps = DEFAULT_BILL_RATE_MARGIN_BPS);
    /** Ops 7/8 themselves. Not on the RPC surface - RetireBill/ClaimBillEscrow
     * dispatch here - but members rather than file statics because they need
     * the private SelectCoins. */
    bool HouseHeldRetireBill(std::string& strFail, uint256& txidOut, const CBill& bill, const CAmount& nFee,
                             uint32_t nMarginBps = DEFAULT_BILL_RATE_MARGIN_BPS);
    bool FundSignCommitDepositOp(std::string& strFail, uint256& txidOut, CMutableTransaction& mtx,
                                 const CAmount& amountReceiptIn, const CAmount& amountOutPinned, const CAmount& nFee,
                                 bool fSignReceipt, const CScript& scriptReceipt,
                                 const std::function<bool(CMutableTransaction&)>& fnFinish = nullptr,
                                 const std::vector<CIssuedWalletCoin>& vTokenIn = std::vector<CIssuedWalletCoin>());
    bool HouseHeldRetireBillInNotes(std::string& strFail, uint256& txidOut, uint64_t& nUnitsBurnedOut,
                                    const CBill& bill, const CAmount& nFee, uint64_t nNoteUnits, bool fIntoEscrow = false,
                                    uint32_t nMarginBps = DEFAULT_BILL_RATE_MARGIN_BPS);
    bool ClaimBillIntoHouseEscrow(std::string& strFail, uint256& txidOut, const CBill& bill, const CHouse& house,
                                  const CAmount& nFee);
    bool HouseHeldClaimBillEscrow(std::string& strFail, uint256& txidOut, const CBill& bill, const CAmount& nFee);

    // Discount houses: the single-wallet handshake (this wallet plays every
    // partner), as for bills; multi-party coordination is not built here.
    // Notes. Single-wallet: this wallet plays the house (partner keys) and the
    // holders. MINT to a fresh holder key by default; TRANSFER / REDEEM spend a
    // single holder's note coins.
    bool MintNote(std::string& strFail, uint256& txidOut, uint32_t nHouseID, uint64_t nUnits, const CAmount& nFee, const CScript& scriptRecipient = CScript());
    /** Transfer nUnits of a house's notes. scriptRecipient empty => self
     * (a fresh own key, the default); otherwise pay the note to the supplied
     * P2PKH script (a note is a plain P2PKH coin, so any standard address
     * works as the payee — note-ness comes from the tx payload tagging). */
    /** pFrom: spend only that holder's notes (change back to it). */
    bool TransferNote(std::string& strFail, uint256& txidOut, uint32_t nHouseID, uint64_t nUnits, const CAmount& nFee, const CScript& scriptRecipient = CScript(),
                      const CKeyID* pFrom = nullptr);
    /** Token MINT RECORD (NOTE_OP_LOCK): lock nUnits of this wallet's undemanded notes of the house as the
     *  backing of its Chaumian tokens; change returns to the same holder. The wallet must hold the notes' key AND
     *  the house's approver keys (both sign).
     *  One-step lock, the customer's half: with pmtxUnsent set, the house's approvals are left out and nothing
     *  is sent; the holder-signed lock is returned in *pmtxUnsent for the house to approve (ApproveNoteLock). */
    bool LockNotes(std::string& strFail, uint256& txidOut, uint32_t nHouseID, uint64_t nUnits, const CAmount& nFee,
                   CMutableTransaction* pmtxUnsent = nullptr, const CKeyID* pFrom = nullptr);
    /** This wallet's spendable note coins, one row each (nHouseID 0: every house). */
    struct NoteCoinRow { uint32_t nHouseID; COutPoint outpoint; uint64_t units; CScript script; std::vector<unsigned char> vchHolderPubKey; uint32_t nDemandHeight; int nDepth; };
    void ListNoteCoins(uint32_t nHouseID, std::vector<NoteCoinRow>& vOut);
    /** One-step lock, the house's half: check a customer's holder-signed lock of this house's notes and add
     *  the partners' signatures from this wallet. Inputs' signatures don't cover the note payload, so the customer's
     *  input signatures stay valid. Returns the lock's payload in lockOut; nothing is sent. */
    bool ApproveNoteLock(std::string& strFail, CMutableTransaction& mtx, NoteLock& lockOut);
    /** Token holders' claim at a failed house (token.h). Each funds its own fee from this wallet. */
    bool RegisterTokenKeyset(std::string& strFail, uint256& txidOut, uint64_t& nKeysetIDOut, uint32_t nHouseID,
                             const std::vector<TokenKey>& vKey, const CPubKey& pubPosting, const CAmount& nFee);
    bool PostTokens(std::string& strFail, uint256& txidOut, uint32_t nHouseID, uint64_t nKeysetID,
                    const std::vector<TokenIssued>& vIssued, const std::vector<uint256>& vSpent, const CAmount& nFee);
    bool ClaimTokens(std::string& strFail, uint256& txidOut, uint32_t nHouseID, const std::vector<TokenProofIn>& vProof,
                     const CScript& scriptPayout, uint16_t nFeeBps, const CScript& scriptRelayer, const CAmount& nFee,
                     std::vector<uint256>* pvTxid = nullptr);
    /** A holder's half (what a phone does itself): each proof signed with its r over the payout terms. No funds. */
    bool SignTokenClaims(std::string& strFail, uint32_t nHouseID, const std::vector<TokenProofIn>& vProof,
                         const CScript& scriptPayout, uint16_t nFeeBps, const CScript& scriptRelayer,
                         std::vector<TokenClaimEntry>& vEntryOut);
    /** A relayer's half: send signed entries (from any holders) as claims relays take - at most 32 entries each,
     *  within the hash-to-curve try budget (token.h) - paying the fee for each. txidOut is the first; pvTxid gets every
     *  one. */
    bool RelayTokenClaims(std::string& strFail, uint256& txidOut, uint32_t nHouseID,
                          const std::vector<TokenClaimEntry>& vEntry, const CAmount& nFee, std::vector<uint256>* pvTxid = nullptr);
    bool CollectTokens(std::string& strFail, uint256& txidOut, uint32_t nHouseID, std::vector<uint256>& vY,
                       const CAmount& nFee, bool fClearBills = true);
    /** Fund and send a v13 note op whose outputs (and any extra inputs, unsigned: escrow) are already set: add this
     *  wallet's coins for the outputs not covered and the fee, plain change last, then fnPayload fills the payload
     *  (the inputs are fixed by then, so it can sign over them). */
    bool SendFundedNoteOp(std::string& strFail, uint256& txidOut, CMutableTransaction& mtx, const CAmount& amountExtraIn,
                          const CAmount& nFee, const std::function<bool(CMutableTransaction&, std::string&)>& fnPayload);
    /** Token BURN RECORD (NOTE_OP_UNLOCK): release nUnits of the house's token backing as new notes to the
     *  recipient (a P2PKH; default a fresh key of this wallet). House M-of-N approved; nUnits <= the backing. */
    bool UnlockNotes(std::string& strFail, uint256& txidOut, uint32_t nHouseID, uint64_t nUnits, const CAmount& nFee, const CScript& scriptRecipient = CScript());
    /** True if this wallet holds the key of one of the house's ACTIVE partners. A redeem and a matured deposit's
     *  withdrawal pay from the house's own reserves (this wallet's coins, single-wallet), so a wallet
     *  without the house's keys would burn its paper and pay itself. */
    bool HoldsHouseKey(const CHouse& house) const;
    bool RedeemNote(std::string& strFail, uint256& txidOut, uint32_t nHouseID, uint64_t nUnits, const CAmount& nFee);
    /** GOLD_B.md §4: demand nUnits of the house's notes in a charter token by hash lock (NOTE_OP_SWAP). One
     *  holder's plain coins that sum to exactly nUnits are handed in; the payout script receives an sECX payment if the
     *  swap is paid instead of delivered. */
    /** Only the holder may know a swap's secret s. NewSwapLock derives s from a fresh keypool key's private key
     *  (HMAC-SHA256, so it is as safe as the wallet's keys) and records only that key's address -> the hash lock
     *  (address-book data, not secret); GetSwapSecret re-derives s for a hash lock this wallet made (false otherwise). */
    bool NewSwapLock(std::string& strFail, uint256& hashLockOut);
    bool GetSwapSecret(const uint256& hashLock, std::vector<unsigned char>& vchSecretOut);
    bool SwapNotesInKind(std::string& strFail, uint256& txidOut, uint32_t nHouseID, uint64_t nUnits, uint64_t nChainID,
                         const std::vector<unsigned char>& vchContract, const std::vector<unsigned char>& vchEthAddress,
                         const uint256& hashLock, const CScript& scriptPayout, const CAmount& nFee);
    /** The swap's later ops, anyone's: DONE (the preimage), PAY (the sECX owed, from this wallet), PROTEST, EXPIRE. */
    bool SwapDone(std::string& strFail, uint256& txidOut, const uint256& hashLock, const std::vector<unsigned char>& vchPreimage,
                  const CAmount& nFee, bool fClaimed = false);
    bool SwapPay(std::string& strFail, uint256& txidOut, const uint256& hashLock, const CAmount& nFee, CAmount& amountPaidOut);
    bool SwapProtest(std::string& strFail, uint256& txidOut, const uint256& hashLock, const CAmount& nFee);
    bool SwapExpire(std::string& strFail, uint256& txidOut, const uint256& hashLock, const CAmount& nFee);
    /** The waterfall (GOLD_B §6): claim a failed house's pending swap or live shortfall - its exact entitlement from the
     *  escrow pot to the swap's payout script. Anyone may; this wallet pays the fee. */
    bool SwapClaimFromEscrow(std::string& strFail, uint256& txidOut, const uint256& hashLock, const CAmount& nFee,
                             CAmount& amountPaidOut, bool fClearBills = true);
    /** DEMAND, one op whose mode is keyed on house status:
     * - Deferred: the option clause's queue - by default a pre-auth queue
     *   demand (the house can pay it alone and so end the interest), or plain
     *   with fPlain (interest from demand; only the holder can redeem).
     *   fUpgrade turns a plain demand into a pre-auth queue demand, keeping its
     *   height.
     * - Open/Stressed: the formal demand - coins move onto the consensus-
     *   custody script and carry a standing pre-authorisation so the house can
     *   discharge alone. scriptPayout empty => the holder's own P2PKH.
     * pChoice (draft 4 A, D-2026-12-23-3), from the gold and USD switch: the holder's token choice, which makes it mode 3
     * (or 4 where it would be 2); never with fPlain or fUpgrade. A kind with no ids is filled from the house's charter
     * (WalletDemandChoice); on success *pChoice holds what was signed.
     * pnBidHeight (D-2026-12-23-9), from the switch: in, the S to sign (0: tip + 1), which must be within the last 12
     * blocks; out, the S signed (0 before the switch, where a requested one is refused).
     */
    bool DemandNote(std::string& strFail, uint256& txidOut, uint32_t nHouseID, uint64_t nUnits, const CAmount& nFee, const CScript& scriptPayout = CScript(), bool fPlain = false, bool fUpgrade = false, DemandTokenChoice* pChoice = nullptr, uint32_t* pnBidHeight = nullptr);
    /** Abandon each of this wallet's demands that is in no block of the active chain and that consensus refuses from the
     *  next block on for a reason no one can cure: past its window (D-2026-12-23-9), or a token its choice names gone from
     *  the house's charter or young again (draft 4 A). The notes or receipt it spends come back. Run at each connected
     *  block. Caller holds cs_main and cs_wallet. */
    void AbandonUnconfirmableDemands();
    /** PROTEST: mark the wallet's OLDEST lapsed (window-expired) unprotested
     * pre-auth demand against the house - starts or joins its protest
     * episode, whose insolvency clock only a real recovery resets. */
    bool ProtestNote(std::string& strFail, uint256& txidOut, uint32_t nHouseID, const CAmount& nFee);
    /** Discharge (house side): find the OLDEST fully-collectable pre-auth
     * demands against this house in the UTXO set and discharge them unilaterally
     * (pay each pre-authorised script the consensus floor): the oldest, up to
     * nMax (0 = MAX_NOTE_DISCHARGE_ENTRIES) and the standard weight, in one tx -
     * a discharge takes the house slot, so one tx per block.
     * nDischargedOut = demands this tx pays; nRemainingOut = further
     * dischargeable demands found. A demand that names gold or USD tokens is
     * paid in one of them while it is in the token window, when this wallet
     * holds enough (draft 4 B); *pvEntriesOut, if given, gets each entry's
     * tokens and whether it is counted paid short, in payload order. */
    bool DischargeDemands(std::string& strFail, uint256& txidOut, uint32_t& nRemainingOut, uint32_t& nDischargedOut,
                          uint32_t nHouseID, const CAmount& nFee,
                          bool fFromCapital = false, uint32_t nMax = 0, bool* pfProtectiveOut = nullptr,
                          std::vector<CDischargeEntryResult>* pvEntriesOut = nullptr);
    /** Insolvency waterfall: burn nUnits and take the pro-rata
     * entitlement from the house's escrow pot. */
    bool ClaimNote(std::string& strFail, uint256& txidOut, uint32_t nHouseID, uint64_t nUnits, const CAmount& nFee,
                   bool fClearBills = true);
    /** D-2026-12-24-4 (from the family switch): register a note claim at a failed house. Burns one holder's note coins
     *  summing exactly to nUnits (that holder pkeyFrom, if given) and names the payout (scriptPayout; empty = a new
     *  address of this wallet) and the relayer's terms a COLLECT pays. The burn and the fee come from the burned coins'
     *  dust first, this wallet's coins for the rest. outKeyOut is the claim's key (the first burned coin). */
    bool RegisterNoteClaim(std::string& strFail, uint256& txidOut, COutPoint& outKeyOut, CScript& scriptPayout,
                           uint32_t nHouseID, uint64_t nUnits, const CAmount& nFee, uint16_t nFeeBps,
                           const CScript& scriptRelayer, const CKeyID* pkeyFrom);
    /** The same for one receipt of principal nPrincipal (pkeyFrom's, if given), demanded ones included. */
    bool RegisterDepositClaim(std::string& strFail, uint256& txidOut, COutPoint& outKeyOut, CScript& scriptPayout,
                              uint32_t nHouseID, uint64_t nPrincipal, const CAmount& nFee, uint16_t nFeeBps,
                              const CScript& scriptRelayer, const CKeyID* pkeyFrom);
    /** Their common part: the burn, the funding, the holder's and the inputs' signatures, the commit. A member for the
     *  private SelectCoins. */
    bool SendClaimRegistration(std::string& strFail, uint256& txidOut, CMutableTransaction& mtx,
                               const std::vector<WalletClaimBurn>& vBurn, const CKey& keyHolder, FailedClaimRegister& reg,
                               const CAmount& nFee);
    /** Pay up to 100 of a failed house's unpaid registered claims from its escrow (vKey, or oldest first when empty;
     *  vKey ends as the claims paid), anyone's: this wallet pays the fee. amountPaidOut is what the escrow paid. */
    bool CollectFailedClaims(std::string& strFail, uint256& txidOut, CAmount& amountPaidOut, uint32_t nHouseID,
                             std::vector<COutPoint>& vKey, const CAmount& nFee, bool fClearBills = true);

    /** A wallet's note position in one house (drives listmynotes / the GUI hold view). */
    struct WalletNoteHolding {
        uint64_t units = 0;         // total note units this wallet holds for the house
        uint64_t demandedUnits = 0; // subset stamped with a demand (any mode)
        uint64_t preauthUnits = 0;  // subset on consensus custody (formal demand)
        uint64_t protestedUnits = 0;// subset carrying the PROTESTED marker
        uint32_t oldestDemandHeight = 0; // earliest pre-auth demand height (0 = none)
        uint32_t coins = 0;         // number of note UTXOs
        uint64_t pendingUnits = 0;  // subset in coins whose tx is still in the mempool (depth 0)
        uint64_t demandedGoldUnits = 0;  // of demandedUnits, those whose demand names gold tokens (draft 4 A)
        uint64_t demandedUsdUnits = 0;   // of demandedUnits, those whose demand names USD tokens; the rest are ECX
    };
    /** Aggregate this wallet's note holdings across every house (houses with units>0 only). */
    void CollectNoteHoldings(std::map<uint32_t, WalletNoteHolding>& out);
    /** The demand behind wallet tx txid's coins: the note or deposit DEMAND itself, or the one a PROTEST re-issues
     *  (followed back through first inputs). False if txid is neither, or that DEMAND isn't in this wallet. pChoice: the
     *  token choice it signed (draft 4 A; unset: none). Read from the transactions alone, so a wallet restored from its
     *  keys answers the same after a rescan. Caller holds cs_wallet. */
    bool DemandBehind(const uint256& txid, uint256& demandTxid, DemandTokenChoice* pChoice = nullptr) const;

    /** A wallet's LP-share position in one pool (drives listmylp / the GUI hold view). */
    struct WalletLpHolding {
        uint64_t units = 0;         // total LP units this wallet holds for the pool
        uint64_t coins = 0;         // number of LP-share UTXOs
    };
    /** Aggregate this wallet's LP holdings across every pool (pools with units>0 only). */
    void CollectLpHoldings(std::map<uint32_t, WalletLpHolding>& out);

    // Term deposits. Single-wallet: this wallet plays the house
    // (partner keys) AND the savers/holders. ORIGINATE mints one receipt to a
    // fresh holder key (house M-of-N); TRANSFER/WITHDRAW/CLAIM each spend ONE
    // WHOLE receipt (atomic - no partial), selected by (house, principal).
    /** House issues one term-deposit receipt: nPrincipal locked at nRateBps/yr
     * until nMaturityHeight, to a fresh holder key. Cap: N + D + principal <=
     * the house's capital cap (WalletGoldCap: the ramped escrow capacity in mg,
     * less what the house owes outside its notes); no till reserve proof. */
    bool OriginateDeposit(std::string& strFail, uint256& txidOut, uint32_t nHouseID, uint64_t nPrincipal, uint32_t nRateBps, uint32_t nMaturityHeight, const CAmount& nFee, const CScript& scriptRecipient = CScript());
    /** Reassign a whole receipt (house, nPrincipal) to a fresh holder key. */
    /** outReceipt (optional) names the receipt; without it, a house and principal that match receipts of different
     *  terms are refused, since a transfer of the wrong one can't be undone. */
    bool TransferDeposit(std::string& strFail, uint256& txidOut, uint32_t nHouseID, uint64_t nPrincipal, const CAmount& nFee, const CScript& scriptRecipient = CScript(), const COutPoint& outReceipt = COutPoint());
    /** At/after maturity and while the house is Open, burn a matured receipt
     * (house, nPrincipal) for principal + accrued interest (consensus floor). */
    bool WithdrawDeposit(std::string& strFail, uint256& txidOut, uint32_t nHouseID, uint64_t nPrincipal, const CAmount& nFee);
    /** FAILED_HOUSE_DESIGN.md D: a saver forces payment at maturity. DEMAND moves a matured receipt into
     *  custody with a pre-authorized payout (default: the holder's own key); PROTEST, from the holder after the window;
     *  DISCHARGE, from anyone (the house, normally) - txidCustody is the tx whose vout 0 is the custody receipt. */
    bool DemandDeposit(std::string& strFail, uint256& txidOut, uint32_t nHouseID, uint64_t nPrincipal,
                       const CScript& scriptPayout, const CAmount& nFee, DemandTokenChoice* pChoice = nullptr,
                       uint32_t* pnBidHeight = nullptr);
    bool ProtestDeposit(std::string& strFail, uint256& txidOut, const uint256& txidCustody, const CAmount& nFee);
    /** *pfProtectiveOut: the discharge carries the house's authorisation (this wallet holds the house's rate key), so
     *  it is protective in the mempool. *pamountSpreadOut: what it pays into the escrow pot (the spread a note pays at
     *  a house that isn't Open and whose till is below the floor), 0 if none; amountPaidOut is net of it, and counts
     *  the payout outputs' sECX (a token payout's carries a token coin's value). A receipt whose demand names gold or USD tokens is paid in one of them while it is in the token
     *  window, when this wallet holds enough (draft 4 B); *pvEntriesOut, if given, gets each entry's tokens and whether
     *  it is counted paid short, in entry order. */
    bool DischargeDeposit(std::string& strFail, uint256& txidOut, CAmount& amountPaidOut,
                          const std::vector<uint256>& vTxidCustody, const CAmount& nFee,
                          bool* pfProtectiveOut = nullptr, CAmount* pamountSpreadOut = nullptr,
                          std::vector<CDischargeEntryResult>* pvEntriesOut = nullptr);
    /** At insolvency, burn a receipt (house, nPrincipal) for the subordinated
     * pro-rata from the escrow pot (junior to notes). */
    bool ClaimDeposit(std::string& strFail, uint256& txidOut, uint32_t nHouseID, uint64_t nPrincipal, const CAmount& nFee,
                      bool fClearBills = true);

    // AMM pools. One pool per house (nPoolID == nHouseID); every
    // op binds the pool's live priors, so a builder racing another pool op
    // loses at ATMP and must simply be re-run (fresh priors, fresh sigs).
    /** Charter the house's pool (M-of-N approved, effective-Open) and seed
     * both sides from this wallet's undemanded notes + plain coins. */
    bool CreatePool(std::string& strFail, uint256& txidOut, uint32_t nPoolID, uint32_t nFeeBps, uint64_t nInitNoteUnits, const CAmount& amountInitBtx, const CAmount& nFee);
    /** Add liquidity (min-rule shares; unbalanced adds donate the excess). */
    bool AddPoolLiquidity(std::string& strFail, uint256& txidOut, uint32_t nPoolID, uint64_t nAddNoteUnits, const CAmount& amountAddBtx, const CAmount& nFee);
    /** Burn LP shares for the pro-rata of both sides. */
    bool RemovePoolLiquidity(std::string& strFail, uint256& txidOut, uint32_t nPoolID, uint64_t nBurnLp, const CAmount& nFee);
    /** Swap at x*y=k: fNoteToBtx ? notes in, sats out : sats in, notes out.
     * nMinOut is the consensus slippage guard. */
    bool SwapNote(std::string& strFail, uint256& txidOut, uint32_t nPoolID, bool fNoteToBtx, uint64_t nAmountIn, uint64_t nMinOut, const CAmount& nFee);

    /** Settlement ceremony. ProposeSettle: export the
     * round-1 blob presenting this wallet's counterparty-issued paper (largest
     * single-key holding; if fragmented, fires ONE consolidating TransferNote
     * toward the largest key and reports it via txidConsolidate - re-run once
     * confirmed; iterated calls converge). SignSettle: the responder (must be
     * the debtor, or a pure swap) assembles + part-signs the full tx.
     * CompleteSettle: the initiator counter-signs and broadcasts. */
    bool ProposeSettle(std::string& strFail, std::string& strHexOut, uint256& txidConsolidate,
                       uint32_t nOwnHouseID, uint32_t nCounterpartyHouseID,
                       uint64_t nMaxUnits, uint32_t nExpiryBlocks, const CAmount& nFee);
    bool SignSettle(std::string& strFail, std::string& strHexTxOut,
                    const std::string& strHexProposal, const CAmount& nFee);
    bool CompleteSettle(std::string& strFail, uint256& txidOut, const std::string& strHexTx);
    /** Netting rounds (gateway/docs/freebank/NETTING_DESIGN.md s6), the round blob in settle.h.
     * CreateNetting starts a round among vHouseID and joins it. JoinNetting adds this house's bundles: the other
     * houses' undemanded notes it holds, on one presentment key; if they sit on several keys it sends consolidating
     * transfers (vConsolidate) and fails - re-run once they confirm. Both record the part they build, and FundNetting
     * records its funding too ("fbnetpart"); FundNetting and SignNetting refuse when this house's part in the blob
     * differs from that record. FundNetting adds the coins paying this house's
     * net debt (and the fee, for the starter). SignNetting signs this house's part; the last signature broadcasts
     * (txidOut set), or with fSend false returns the finished transaction (strHexOut). nNetOut is this house's net
     * position, nPaysOut what it pays (funding less change). */
    bool CreateNetting(std::string& strFail, std::string& strRoundOut, std::vector<uint256>& vConsolidate,
                       uint32_t nOwnHouseID, const std::vector<uint32_t>& vHouseID, uint32_t nExpiryBlocks,
                       const CAmount& nFee);
    bool JoinNetting(std::string& strFail, std::string& strRoundOut, std::vector<uint256>& vConsolidate,
                     uint32_t nOwnHouseID, const std::string& strRound, const CAmount& nFee);
    bool FundNetting(std::string& strFail, std::string& strRoundOut, uint32_t nOwnHouseID, const std::string& strRound);
    bool SignNetting(std::string& strFail, std::string& strRoundOut, uint256& txidOut, std::string& strHexOut,
                     int64_t& nNetOut, CAmount& nPaysOut, uint32_t nOwnHouseID, const std::string& strRound,
                     bool fSend);
    struct PresentableGroup {
        std::vector<unsigned char> vchHolderPubKey;
        uint64_t nUnits;
        size_t nCoins;
    };
    void ListPresentableNotes(uint32_t nIssuerHouseID, std::vector<PresentableGroup>& vOut);
    /** Terminal teardown of a floored pool (S == MIN_LIQUIDITY): burns the
     * residual note-units from the house and force-pays the floor BTX to the
     * house redemption key, deleting the record. Single-partner trigger at
     * effective-Insolvent, else charter M-of-N. */
    bool RetirePool(std::string& strFail, uint256& txidOut, uint32_t nPoolID, const CAmount& nFee);

    bool RegisterHouse(std::string& strFail, uint256& txidOut, uint8_t nTier, uint32_t nThresholdM, const std::string& strClassID, uint64_t nDenomMgGold, const std::vector<CAmount>& vPledge, const CAmount& nFee, uint8_t nFlags = 0);
    /** MEMBER_ADD / MEMBER_REMOVE / MEMBER_PURGE (nHouseOp) of a members-only house, approved with this
     *  wallet's partner keys; priors read from the confirmed records and checked here first. */
    bool HouseMembersOp(std::string& strFail, uint256& txidOut, uint8_t nHouseOp, uint32_t nHouseID, const std::vector<uint160>& vKeyID, const CAmount& nFee);
    bool TopupHouse(std::string& strFail, uint256& txidOut, const uint32_t nHouseID, const uint32_t nPartnerIndex, const CAmount& nAmount, const CAmount& nFee);
    bool AdmitPartner(std::string& strFail, uint256& txidOut, const uint32_t nHouseID, const CAmount& nPledge, const CAmount& nFee);
    bool ExitPartner(std::string& strFail, uint256& txidOut, const uint32_t nHouseID, const uint32_t nPartnerIndex, const CAmount& nFee);
    bool WinddownHouse(std::string& strFail, uint256& txidOut, const uint32_t nHouseID, const CAmount& nFee);
    bool ReclaimPledge(std::string& strFail, uint256& txidOut, const uint32_t nHouseID, const uint32_t nPartnerIndex, const CAmount& nFee,
                       bool fClearBills = true);
    /** CLOSE: anyone closes a failed house once its claim window has closed (FAILED_HOUSE_DESIGN.md E). Spends
     *  every live escrow coin; pays the partners' residual shares and the rest to the mutual fund; the fee and change
     *  come from this wallet's plain coins. */
    bool CloseHouse(std::string& strFail, uint256& txidOut, CAmount& amountFundOut, const uint32_t nHouseID,
                    const CAmount& nFee, bool fClearBills = true);
    /** Publish a reserve attestation: proves the wallet's plain
     * confirmed coins as the house's liquid till (up to MAX_ATTEST_PROOFS,
     * largest first; fee funded from coins OUTSIDE the proof set). */
    bool AttestHouse(std::string& strFail, uint256& txidOut, const uint32_t nHouseID, const CAmount& nFee,
                     bool fAllowZero = false);
    /** Option clause: invoke the deferral. RenewDeferral is retired (always
     * fails: a suspension has no end date). */
    bool DeferHouse(std::string& strFail, uint256& txidOut, const uint32_t nHouseID, const CAmount& nFee);
    bool RenewDeferral(std::string& strFail, uint256& txidOut, const uint32_t nHouseID, const CAmount& nFee);
    bool BuildDeferOrRenew(std::string& strFail, uint256& txidOut, const uint32_t nHouseID, const CAmount& nFee, bool fRenew);
    /** Take the locked till back out of consensus custody, once the clause has
     * been lifted. */
    bool ReleaseReserves(std::string& strFail, uint256& txidOut, const uint32_t nHouseID, const CAmount& nFee);
    /** Merge up to MAX_HOUSE_ESCROW_MERGE_INPUTS coins of one of a house's escrow lists into one (anyone may;
     *  the fee comes from this wallet's plain coins). nMergedOut = the coins merged. HOUSE_ESCROW_LIST_PLEDGE (from the
     *  family rules' switch): every live pledge coin of partner nPartner, which the rule requires. */
    bool MergeHouseEscrow(std::string& strFail, uint256& txidOut, size_t& nMergedOut, const uint32_t nHouseID, uint8_t nList,
                          const CAmount& nFee, uint32_t nPartner = 0);

    /** Issued tokens (wallet/issued_wallet.cpp). CreateIssuedToken takes a new issuer key (and a
     *  freeze key if asked) from the keypool and fills them into `create`. Each op funds its outputs and fee from
     *  plain ECX, puts plain change after the annex's outputs, signs the token key's payload signature once inputs and
     *  outputs are final, then the inputs. */
    void ListIssuedCoins(const uint256& tokenID, std::vector<CIssuedWalletCoin>& vOut) const;
    bool CreateIssuedToken(std::string& strFail, uint256& tokenIDOut, IssuedCreate& create, bool fFreezeKey, const CAmount& nFee);
    bool MintIssued(std::string& strFail, uint256& txidOut, const uint256& tokenID, uint64_t nUnits,
                    const CTxDestination& dest, const CAmount& nFee);
    bool SendIssued(std::string& strFail, uint256& txidOut, const uint256& tokenID, uint64_t nUnits,
                    const CTxDestination& dest, const CAmount& nFee);
    bool BurnIssued(std::string& strFail, uint256& txidOut, const uint256& tokenID, uint64_t nUnits,
                    const std::vector<unsigned char>& vchEthDest, const CAmount& nFee);
    bool FreezeIssued(std::string& strFail, uint256& txidOut, const uint256& tokenID,
                      const std::vector<COutPoint>& vOutpoint, const std::vector<uint64_t>& vFrozen, bool fFreeze,
                      const CAmount& nFee);
    bool CommitIssuedTx(std::string& strFail, uint256& txidOut, CMutableTransaction& mtx,
                        const std::vector<CIssuedWalletCoin>& vTokenIn, const CAmount& nFee,
                        const std::function<bool(const CTransaction&)>& fnPayload,
                        const std::vector<std::pair<COutPoint, CTxOut>>& vEscrowIn = {}, uint32_t nRateSetKeyHouse = 0,
                        CMutableTransaction* pmtxUnsigned = nullptr);
    /** Token pools: create, add or remove liquidity, swap ("sell" token units for sats, or buy). Each builds on
     *  the pool's current custody pair, chaining on a pending pool op in the mempool. */
    bool CreateTokenPool(std::string& strFail, uint256& txidOut, const uint256& tokenID, uint64_t nUnits,
                         const CAmount& nSats, uint32_t nFeeBps, const CAmount& nFee);
    bool AddTokenLiquidity(std::string& strFail, uint256& txidOut, const uint256& tokenID, uint64_t nUnits,
                           const CAmount& nFee, const CAmount& nMaxSats = 0);
    bool RemoveTokenLiquidity(std::string& strFail, uint256& txidOut, const uint256& tokenID, uint64_t nLp,
                              const CAmount& nFee);
    bool SwapToken(std::string& strFail, uint256& txidOut, const uint256& tokenID, bool fSell, uint64_t nAmountIn,
                   const CAmount& nFee, uint64_t nMinOut = 0);

    void ListAccountCreditDebit(const std::string& strAccount, std::list<CAccountingEntry>& entries);
    bool AddAccountingEntry(const CAccountingEntry&);
    bool AddAccountingEntry(const CAccountingEntry&, CWalletDB *pwalletdb);
    template <typename ContainerType>
    bool DummySignTx(CMutableTransaction &txNew, const ContainerType &coins) const;

    static CFeeRate minTxFee;
    static CFeeRate fallbackFee;
    static CFeeRate m_discard_rate;

    bool NewKeyPool();
    size_t KeypoolCountExternalKeys();
    bool TopUpKeyPool(unsigned int kpSize = 0);
    void ReserveKeyFromKeyPool(int64_t& nIndex, CKeyPool& keypool, bool fRequestedInternal);
    void KeepKey(int64_t nIndex);
    void ReturnKey(int64_t nIndex, bool fInternal, const CPubKey& pubkey);
    bool GetKeyFromPool(CPubKey &key, bool internal = false);
    int64_t GetOldestKeyPoolTime();
    /**
     * Marks all keys in the keypool up to and including reserve_key as used.
     */
    void MarkReserveKeysAsUsed(int64_t keypool_id);
    const std::map<CKeyID, int64_t>& GetAllReserveKeys() const { return m_pool_key_to_index; }

    std::set< std::set<CTxDestination> > GetAddressGroupings();
    std::map<CTxDestination, CAmount> GetAddressBalances();

    std::set<CTxDestination> GetAccountAddresses(const std::string& strAccount) const;

    isminetype IsMine(const CTxIn& txin) const;
    /**
     * Returns amount of debit if the input matches the
     * filter, otherwise returns 0
     */
    CAmount GetDebit(const CTxIn& txin, const isminefilter& filter) const;
    isminetype IsMine(const CTxOut& txout) const;
    CAmount GetCredit(const CTxOut& txout, const isminefilter& filter) const;
    bool IsChange(const CTxOut& txout) const;
    CAmount GetChange(const CTxOut& txout) const;
    bool IsMine(const CTransaction& tx) const;
    /** should probably be renamed to IsRelevantToMe */
    bool IsFromMe(const CTransaction& tx) const;
    CAmount GetDebit(const CTransaction& tx, const isminefilter& filter) const;
    /** Returns whether all of the inputs match the filter */
    bool IsAllFromMe(const CTransaction& tx, const isminefilter& filter) const;
    CAmount GetCredit(const CTransaction& tx, const isminefilter& filter) const;
    CAmount GetChange(const CTransaction& tx) const;
    void SetBestChain(const CBlockLocator& loc) override;

    DBErrors LoadWallet(bool& fFirstRunRet);
    DBErrors ZapWalletTx(std::vector<CWalletTx>& vWtx);
    DBErrors ZapSelectTx(std::vector<uint256>& vHashIn, std::vector<uint256>& vHashOut);

    bool SetAddressBook(const CTxDestination& address, const std::string& strName, const std::string& purpose);

    bool DelAddressBook(const CTxDestination& address);

    const std::string& GetAccountName(const CScript& scriptPubKey) const;

    void GetScriptForMining(std::shared_ptr<CReserveScript> &script);

    unsigned int GetKeyPoolSize()
    {
        AssertLockHeld(cs_wallet); // set{Ex,In}ternalKeyPool
        return setInternalKeyPool.size() + setExternalKeyPool.size();
    }

    //! signify that a particular wallet feature is now used. this may change nWalletVersion and nWalletMaxVersion if those are lower
    bool SetMinVersion(enum WalletFeature, CWalletDB* pwalletdbIn = nullptr, bool fExplicit = false);

    //! change which version we're allowed to upgrade to (note that this does not immediately imply upgrading to that format)
    bool SetMaxVersion(int nVersion);

    //! get the current wallet format (the oldest client version guaranteed to understand this wallet)
    int GetVersion() { LOCK(cs_wallet); return nWalletVersion; }

    //! Get wallet transactions that conflict with given transaction (spend same outputs)
    std::set<uint256> GetConflicts(const uint256& txid) const;

    //! Check if a given transaction has any of its outputs spent by another transaction in the wallet
    bool HasWalletSpend(const uint256& txid) const;

    //! Flush wallet (bitdb flush)
    void Flush(bool shutdown=false);

    /**
     * Address book entry changed.
     * @note called with lock cs_wallet held.
     */
    boost::signals2::signal<void (CWallet *wallet, const CTxDestination
            &address, const std::string &label, bool isMine,
            const std::string &purpose,
            ChangeType status)> NotifyAddressBookChanged;

    /**
     * Wallet transaction added, removed or updated.
     * @note called with lock cs_wallet held.
     */
    boost::signals2::signal<void (CWallet *wallet, const uint256 &hashTx,
            ChangeType status)> NotifyTransactionChanged;

    /** Show progress e.g. for rescan */
    boost::signals2::signal<void (const std::string &title, int nProgress)> ShowProgress;

    /** Watch-only address added */
    boost::signals2::signal<void (bool fHaveWatchOnly)> NotifyWatchonlyChanged;

    /** Inquire whether this wallet broadcasts transactions. */
    bool GetBroadcastTransactions() const { return fBroadcastTransactions; }
    /** Set whether this wallet broadcasts transactions. */
    void SetBroadcastTransactions(bool broadcast) { fBroadcastTransactions = broadcast; }

    /** Return whether transaction can be abandoned */
    bool TransactionCanBeAbandoned(const uint256& hashTx) const;

    /* Mark a transaction (and it in-wallet descendants) as abandoned so its inputs may be respent. */
    bool AbandonTransaction(const uint256& hashTx);

    /** Mark a transaction as replaced by another transaction (e.g., BIP 125). */
    bool MarkReplaced(const uint256& originalHash, const uint256& newHash);

    /* Initializes the wallet, returns a new CWallet instance or a null pointer in case of an error */
    static CWallet* CreateWalletFromFile(const std::string walletFile);

    /**
     * Wallet post-init setup
     * Gives the wallet a chance to register repetitive tasks and complete post-init tasks
     */
    void postInitProcess(CScheduler& scheduler);

    bool BackupWallet(const std::string& strDest);

    /* Set the HD chain model (chain child index counters) */
    bool SetHDChain(const CHDChain& chain, bool memonly);
    const CHDChain& GetHDChain() const { return hdChain; }

    /* Returns true if HD is enabled */
    bool IsHDEnabled() const;

    /* Generates a new HD master key (will not be activated) */
    CPubKey GenerateNewHDMasterKey();

    /* Derives a new HD master key from a supplied key, storing it in the wallet
       (will not be activated). Used by GenerateNewHDMasterKey and by sethdseed to
       adopt an externally-supplied seed. */
    CPubKey DeriveNewSeed(const CKey& key);

    /* Set the current HD master key (will reset the chain child index counters)
       Sets the master key's version based on the current wallet version (so the
       caller must ensure the current wallet version is correct before calling
       this function). */
    bool SetHDMasterKey(const CPubKey& key);

    /**
     * Blocks until the wallet state is up-to-date to /at least/ the current
     * chain at the time this function is entered
     * Obviously holding cs_main/cs_wallet when going into this call may cause
     * deadlock
     */
    void BlockUntilSyncedToCurrentChain();

    /**
     * Explicitly make the wallet learn the related scripts for outputs to the
     * given key. This is purely to make the wallet file compatible with older
     * software, as CBasicKeyStore automatically does this implicitly for all
     * keys now.
     */
    void LearnRelatedScripts(const CPubKey& key, OutputType);

    /**
     * Same as LearnRelatedScripts, but when the OutputType is not known (and could
     * be anything).
     */
    void LearnAllRelatedScripts(const CPubKey& key);

    /**
     * Get a destination of the requested type (if possible) to the specified script.
     * This function will automatically add the necessary scripts to the wallet.
     */
    CTxDestination AddAndGetDestinationForScript(const CScript& script, OutputType);

    /* Create a sidechain withdrawal to parent chain */
    bool CreateWithdrawal(const CAmount& nAmount, const CAmount& nFee, const CAmount& nMainchainFee, const std::string& strDestination, const std::string& strRefundDestination, std::string& strFail, uint256& txid, uint256& wtid);

    bool CreateWithdrawalRefundRequest(const uint256& id, const std::vector<unsigned char>& vch, std::string& strFail, uint256& txid);
};

/** A key allocated from the key pool. */
class CReserveKey final : public CReserveScript
{
protected:
    CWallet* pwallet;
    int64_t nIndex;
    CPubKey vchPubKey;
    bool fInternal;
public:
    explicit CReserveKey(CWallet* pwalletIn)
    {
        nIndex = -1;
        pwallet = pwalletIn;
        fInternal = false;
    }

    CReserveKey() = default;
    CReserveKey(const CReserveKey&) = delete;
    CReserveKey& operator=(const CReserveKey&) = delete;

    ~CReserveKey()
    {
        ReturnKey();
    }

    void ReturnKey();
    bool GetReservedKey(CPubKey &pubkey, bool internal = false);
    void KeepKey();
    void KeepScript() override { KeepKey(); }
};


/**
 * Account information.
 * Stored in wallet with key "acc"+string account name.
 */
class CAccount
{
public:
    CPubKey vchPubKey;

    CAccount()
    {
        SetNull();
    }

    void SetNull()
    {
        vchPubKey = CPubKey();
    }

    ADD_SERIALIZE_METHODS;

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        int nVersion = s.GetVersion();
        if (!(s.GetType() & SER_GETHASH))
            READWRITE(nVersion);
        READWRITE(vchPubKey);
    }
};

// Helper for producing a bunch of max-sized low-S signatures (eg 72 bytes)
// ContainerType is meant to hold pair<CWalletTx *, int>, and be iterable
// so that each entry corresponds to each vIn, in order.
template <typename ContainerType>
bool CWallet::DummySignTx(CMutableTransaction &txNew, const ContainerType &coins) const
{
    // Fill in dummy signatures for fee calculation.
    int nIn = 0;
    for (const auto& coin : coins)
    {
        const CScript& scriptPubKey = coin.txout.scriptPubKey;
        SignatureData sigdata;

        if (!ProduceSignature(DummySignatureCreator(this), scriptPubKey, sigdata))
        {
            return false;
        } else {
            UpdateTransaction(txNew, nIn, sigdata);
        }

        nIn++;
    }
    return true;
}

OutputType ParseOutputType(const std::string& str, OutputType default_type = OUTPUT_TYPE_DEFAULT);
const std::string& FormatOutputType(OutputType type);

/**
 * Get a destination of the requested type (if possible) to the specified key.
 * The caller must make sure LearnRelatedScripts has been called beforehand.
 */
CTxDestination GetDestinationForKey(const CPubKey& key, OutputType);

/** Get all destinations (potentially) supported by the wallet for the given key. */
std::vector<CTxDestination> GetAllDestinationsForKey(const CPubKey& key);

/** RAII object to check and reserve a wallet rescan */
class WalletRescanReserver
{
private:
    CWalletRef m_wallet;
    bool m_could_reserve;
public:
    explicit WalletRescanReserver(CWalletRef w) : m_wallet(w), m_could_reserve(false) {}

    bool reserve()
    {
        assert(!m_could_reserve);
        std::lock_guard<std::mutex> lock(m_wallet->mutexScanning);
        if (m_wallet->fScanningWallet) {
            return false;
        }
        m_wallet->fScanningWallet = true;
        m_could_reserve = true;
        return true;
    }

    bool isReserved() const
    {
        return (m_could_reserve && m_wallet->fScanningWallet);
    }

    ~WalletRescanReserver()
    {
        std::lock_guard<std::mutex> lock(m_wallet->mutexScanning);
        if (m_could_reserve) {
            m_wallet->fScanningWallet = false;
        }
    }
};

/** Right after a credit or token op's CommitTransaction: true (the op abandoned, strFail saying why) if the pool refused
 *  it or, with broadcasting on, didn't take it (missing inputs leave the state valid). */
bool RefusedByPool(CWallet* pwallet, const CWalletTx& wtx, const CValidationState& state, std::string& strFail);
/** collectclaims' default pick (D-2026-12-24-4): of a house's claim records in key order, the unpaid ones, oldest
 *  registration first (key order within a height), at most nMax. */
std::vector<std::pair<COutPoint, CFailedClaim>> PickFailedClaimsToCollect(std::vector<std::pair<COutPoint, CFailedClaim>> vAll,
                                                                         size_t nMax);

/** The mapValue key under which a token pool op built on another wallet's pending pool op keeps the custody chain it
 *  builds on ("<txid>:<n>" of the confirmed custody coin, then ",<txid>" per pending op followed, oldest first).
 *  Kept out of the RPC results (WalletTxToJSON). */
static const char* const POOL_CUSTODY_CHAIN_KEY = "pool_custody_chain";

/** Right after a token pool op's commit: when the custody chain it was built on (from outBase, the pool record's
 *  confirmed custody coin, along vChain) holds an op that isn't in this wallet, keep the chain with the op, so a
 *  confirmed op that takes a custody coin from under that chain marks it conflicted (wallet.cpp). cs_wallet held. */
void RecordPoolCustodyChain(CWallet* pwallet, const uint256& txid, const COutPoint& outBase, const std::vector<uint256>& vChain);

/** True if the node's refusal of a pending FreeBank op (strReason) means it can never confirm, so a resend abandons it
 *  (wallet.cpp's table of lasting and curable reasons; a FREEZE's "bad-issued-freeze-coin" lasts only for a target
 *  that is gone, a choice discharge's "-token-frozen" only once an entry carrying tokens is past its token window, an
 *  issuer op's "-sig" refusal only while no pooled op holds the token's issuer slot). cs_main and cs_wallet held. */
bool IsFreeBankProofGoneRefusal(const CWallet* pwallet, const CTransaction& tx, const std::string& strReason);

/** The note and deposit payload decodes IsCreditTaggedOutput has made (tests; the bill and pool taggers count theirs). */
uint64_t WalletTagDecodesForTest();

class CHouse;
/** From the family rules' switch (at nNextHeight): would tx's add to its house's CHANGE or RESERVE list be refused
 *  "bad-escrow-list-full" (ApplyEscrowLists on a copy of house, the record at the tip, so the op's own prune counts)?
 *  strWhy: the list, and the merge that makes room. CommitTransaction refuses such an op before it stores it, so no
 *  builder sends one. cs_main held. */
bool WalletEscrowListFull(const CTransaction& tx, const CHouse& house, int nNextHeight, std::string& strWhy);
/** A claim-type op (note CLAIM, SWAP_CLAIM, TOKEN_COLLECT, deposit CLAIM, failed-house COLLECT) sends its escrow
 *  change to its house's CHANGE list, and may spend coins on that list. From the switch, when amountChange > 0, the
 *  list is full (HOUSE_ESCROW_LIST_MAX) and none of vPicked is on it, extra is one more escrow coin to spend: the
 *  smallest coin of vEscrowAll (the op's spendable escrow, largest first) that is on the list. The op's prune comes
 *  before its add (ApplyEscrowLists), so its change is then taken at the cap, with no merge first. False when none is
 *  needed or none is listed. cs_main held. */
bool WalletChangeListCure(const CHouse& house, int nNextHeight, CAmount amountChange,
                          const std::vector<std::pair<COutPoint, CAmount>>& vEscrowAll,
                          const std::vector<COutPoint>& vPicked, std::pair<COutPoint, CAmount>& extra);

#endif // BITCOIN_WALLET_WALLET_H
