// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2017 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <crypto/common.h>   // ReadLE32
#include <crypto/hmac_sha256.h>
#include <wallet/wallet.h>

#include <houserate.h>
#include <crypto/sha256.h>

#include <asset.h>

#include <bill.h>
#include <deposit.h>
#include <issued.h>
#include <units.h>
#include <pool.h>
#include <settle.h>
#include <house.h>
#include <note.h>
#include <token.h>
#include <cashu.h>
#include <support/cleanse.h>
#include <txdb.h>
#include <undo.h>

#include <base58.h>
#include <checkpoints.h>
#include <core_io.h>
#include <chain.h>
#include <wallet/coincontrol.h>
#include <consensus/consensus.h>
#include <consensus/validation.h>
#include <creditbind.h>
#include <damage.h>
#include <fs.h>
#include <wallet/init.h>
#include <key.h>
#include <keystore.h>
#include <mainchainaddress.h>
#include <validation.h>
#include <consensus_ops.h>      // GetOpRule, the escrow column
#include <validation_credit.h>  // ApplyEscrowLists
#include <net.h>
#include <policy/corepolicy.h>
#include <policy/fees.h>
#include <policy/policy.h>
#include <policy/rbf.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <script/script.h>
#include <scheduler.h>
#include <timedata.h>
#include <txmempool.h>
#include <util.h>
#include <utilmoneystr.h>
#include <wallet/fees.h>

#include <assert.h>
#include <future>

#include <boost/algorithm/string/replace.hpp>

CCriticalSection cs_wallets;
std::vector<CWalletRef> vpwallets;

std::vector<CWalletRef> GetWallets()
{
    LOCK(cs_wallets);
    return vpwallets;
}

bool HasWallets()
{
    LOCK(cs_wallets);
    return !vpwallets.empty();
}

void AddWallet(CWalletRef pwallet)
{
    LOCK(cs_wallets);
    vpwallets.push_back(pwallet);
}
/** Transaction fee set by the user */
CFeeRate payTxFee(DEFAULT_TRANSACTION_FEE);
unsigned int nTxConfirmTarget = DEFAULT_TX_CONFIRM_TARGET;
bool bSpendZeroConfChange = DEFAULT_SPEND_ZEROCONF_CHANGE;
bool fWalletRbf = DEFAULT_WALLET_RBF;
OutputType g_address_type = OUTPUT_TYPE_NONE;
OutputType g_change_type = OUTPUT_TYPE_NONE;

const char * DEFAULT_WALLET_DAT = "wallet.dat";
const uint32_t BIP32_HARDENED_KEY_LIMIT = 0x80000000;

/**
 * Fees smaller than this (in satoshi) are considered zero fee (for transaction creation)
 * Override with -mintxfee
 */
CFeeRate CWallet::minTxFee = CFeeRate(DEFAULT_TRANSACTION_MINFEE);
/**
 * If fee estimation does not have enough data to provide estimates, use this fee instead.
 * Has no effect if not using fee estimation
 * Override with -fallbackfee
 */
CFeeRate CWallet::fallbackFee = CFeeRate(DEFAULT_FALLBACK_FEE);

CFeeRate CWallet::m_discard_rate = CFeeRate(DEFAULT_DISCARD_FEE);

const uint256 CMerkleTx::ABANDON_HASH(uint256S("0000000000000000000000000000000000000000000000000000000000000001"));

/** @defgroup mapWallet
 *
 * @{
 */

struct CompareValueOnly
{
    bool operator()(const CInputCoin& t1,
                    const CInputCoin& t2) const
    {
        return t1.txout.nValue < t2.txout.nValue;
    }
};

std::string COutput::ToString() const
{
    return strprintf("COutput(%s, %d, %d) [%s]", tx->GetHash().ToString(), i, nDepth, FormatMoney(tx->tx->vout[i].nValue));
}

class CAffectedKeysVisitor : public boost::static_visitor<void> {
private:
    const CKeyStore &keystore;
    std::vector<CKeyID> &vKeys;

public:
    CAffectedKeysVisitor(const CKeyStore &keystoreIn, std::vector<CKeyID> &vKeysIn) : keystore(keystoreIn), vKeys(vKeysIn) {}

    void Process(const CScript &script) {
        txnouttype type;
        std::vector<CTxDestination> vDest;
        int nRequired;
        if (ExtractDestinations(script, type, vDest, nRequired)) {
            for (const CTxDestination &dest : vDest)
                boost::apply_visitor(*this, dest);
        }
    }

    void operator()(const CKeyID &keyId) {
        if (keystore.HaveKey(keyId))
            vKeys.push_back(keyId);
    }

    void operator()(const CScriptID &scriptId) {
        CScript script;
        if (keystore.GetCScript(scriptId, script))
            Process(script);
    }

    void operator()(const WitnessV0ScriptHash& scriptID)
    {
        CScriptID id;
        CRIPEMD160().Write(scriptID.begin(), 32).Finalize(id.begin());
        CScript script;
        if (keystore.GetCScript(id, script)) {
            Process(script);
        }
    }

    void operator()(const WitnessV0KeyHash& keyid)
    {
        CKeyID id(keyid);
        if (keystore.HaveKey(id)) {
            vKeys.push_back(id);
        }
    }

    template<typename X>
    void operator()(const X &none) {}
};

const CWalletTx* CWallet::GetWalletTx(const uint256& hash) const
{
    LOCK(cs_wallet);
    std::map<uint256, CWalletTx>::const_iterator it = mapWallet.find(hash);
    if (it == mapWallet.end())
        return nullptr;
    return &(it->second);
}

CPubKey CWallet::GenerateNewKey(CWalletDB &walletdb, bool internal)
{
    AssertLockHeld(cs_wallet); // mapKeyMetadata
    bool fCompressed = CanSupportFeature(FEATURE_COMPRPUBKEY); // default to compressed public keys if we want 0.6.0 wallets

    CKey secret;

    // Create new metadata
    int64_t nCreationTime = GetTime();
    CKeyMetadata metadata(nCreationTime);

    // use HD key derivation if HD was enabled during wallet creation
    if (IsHDEnabled()) {
        DeriveNewChildKey(walletdb, metadata, secret, (CanSupportFeature(FEATURE_HD_SPLIT) ? internal : false));
    } else {
        secret.MakeNewKey(fCompressed);
    }

    // Compressed public keys were introduced in version 0.6.0
    if (fCompressed) {
        SetMinVersion(FEATURE_COMPRPUBKEY);
    }

    CPubKey pubkey = secret.GetPubKey();
    assert(secret.VerifyPubKey(pubkey));

    mapKeyMetadata[pubkey.GetID()] = metadata;
    UpdateTimeFirstKey(nCreationTime);

    if (!AddKeyPubKeyWithDB(walletdb, secret, pubkey)) {
        throw std::runtime_error(std::string(__func__) + ": AddKey failed");
    }
    return pubkey;
}

void CWallet::DeriveNewChildKey(CWalletDB &walletdb, CKeyMetadata& metadata, CKey& secret, bool internal)
{
    // for now we use a fixed keypath scheme of m/0'/0'/k
    CKey key;                      //master key seed (256bit)
    CExtKey masterKey;             //hd master key
    CExtKey accountKey;            //key at m/0'
    CExtKey chainChildKey;         //key at m/0'/0' (external) or m/0'/1' (internal)
    CExtKey childKey;              //key at m/0'/0'/<n>'

    // try to get the master key
    if (!GetKey(hdChain.masterKeyID, key))
        throw std::runtime_error(std::string(__func__) + ": Master key not found");

    masterKey.SetMaster(key.begin(), key.size());

    // derive m/0'
    // use hardened derivation (child keys >= 0x80000000 are hardened after bip32)
    masterKey.Derive(accountKey, BIP32_HARDENED_KEY_LIMIT);

    // derive m/0'/0' (external chain) OR m/0'/1' (internal chain)
    assert(internal ? CanSupportFeature(FEATURE_HD_SPLIT) : true);
    accountKey.Derive(chainChildKey, BIP32_HARDENED_KEY_LIMIT+(internal ? 1 : 0));

    // derive child key at next index, skip keys already known to the wallet
    do {
        // always derive hardened keys
        // childIndex | BIP32_HARDENED_KEY_LIMIT = derive childIndex in hardened child-index-range
        // example: 1 | BIP32_HARDENED_KEY_LIMIT == 0x80000001 == 2147483649
        if (internal) {
            chainChildKey.Derive(childKey, hdChain.nInternalChainCounter | BIP32_HARDENED_KEY_LIMIT);
            metadata.hdKeypath = "m/0'/1'/" + std::to_string(hdChain.nInternalChainCounter) + "'";
            hdChain.nInternalChainCounter++;
        }
        else {
            chainChildKey.Derive(childKey, hdChain.nExternalChainCounter | BIP32_HARDENED_KEY_LIMIT);
            metadata.hdKeypath = "m/0'/0'/" + std::to_string(hdChain.nExternalChainCounter) + "'";
            hdChain.nExternalChainCounter++;
        }
    } while (HaveKey(childKey.key.GetPubKey().GetID()));
    secret = childKey.key;
    metadata.hdMasterKeyID = hdChain.masterKeyID;
    // update the chain model in the database
    if (!walletdb.WriteHDChain(hdChain))
        throw std::runtime_error(std::string(__func__) + ": Writing HD chain model failed");
}

/** Write a payload into the transaction. The signer signs the whole tx (the digest strips the payload's signature
 *  fields anyway), so call it once every input, output and nLockTime is in place; then put the signatures into the
 *  payload and serialize it again (WriteC1Payload). */
template <typename P>
static void WriteC1Payload(std::vector<unsigned char>& vchField, const P& payload)
{
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << payload;
    vchField.assign(ss.begin(), ss.end());
}

/** The house rate a payload names for the next block (D-2026-11-07-1): the house's bid in effect (notes, deposits), or
 *  its highest ask of the last nAskDays days, 30 by default (bills, fAsk30). */
static bool WalletHouseRate(uint32_t nHouseID, bool fAsk30, uint64_t& nRate, std::string& strFail, uint32_t nAskDays = 30,
                            int nAnchor = 0, uint32_t nDemandHeight = 0)
{
    // nAnchor: the house failed at that height, so its windows end there (consensus BoundHouseRate). nDemandHeight: a
    // house-alone discharge pays at least the bid recorded at the demand (consensus BoundDischargeRate).
    const int nNext = chainActive.Height() + 1;
    uint64_t nBid = 0, nAsk = 0;
    const bool fHave = fAsk30 ? (nAnchor > 0 ? HouseRateMaxAtForChecks(ReadView::SoFar, nHouseID, nAnchor, nAskDays, nBid, nAsk).ValueOr(false)
                                             : HouseRateMaxForChecks(ReadView::SoFar, nHouseID, nNext, nAskDays, nBid, nAsk))
                              : HouseRateForChecks(ReadView::SoFar, nHouseID, nNext, nBid, nAsk);
    if (!fAsk30 && nDemandHeight != 0)
        nBid = std::max(nBid, DemandBidForChecks(ReadView::SoFar, nHouseID, nDemandHeight));
    nRate = fAsk30 ? nAsk : nBid;
    if (!fHave || nRate == 0) {
        strFail = strprintf("House %u has no rate in effect yet (it posts one with HOUSE_OP_RATE)", nHouseID);
        return false;
    }
    return true;
}
/** A bill's reference house's failure height if it has failed (its windows end there), else 0 - consensus's anchor. */
static int WalletRefAnchor(uint32_t nRefHouseID)
{
    CHouse ref;
    const int nNext = chainActive.Height() + 1;
    if (nRefHouseID == 0 || !phousetree->GetHouse(nRefHouseID, ref) || HouseEffectiveStatus(ref, nNext) != HOUSE_STATUS_INSOLVENT)
        return 0;
    return (int)HouseInsolventSince(ref, nNext);
}
/** D-2026-11-20-1 (switch-on): what the sECX part of a repayment owes, as consensus's BillRepaymentOwed prices it for
 *  ops 3, 7, 9 and 10 alike: amountRestMg at the bill's reference house's 30-day highest ask (raised by the caller's
 *  nMarginBps), and at least that part's share of the bond, ceil(bond x rest / face). nPriceOut is the rate the payload
 *  names. The owner house's ask counts nowhere. */
static CAmount WalletMgToSats(uint64_t nMg, uint64_t nPrice);
static bool WalletBillRepayment(const CBill& bill, CAmount amountRestMg, uint32_t nMarginBps, uint64_t& nPriceOut,
                                CAmount& amountOut, std::string& strFail)
{
    nPriceOut = 0;
    amountOut = 0;
    if (amountRestMg <= 0)
        return true;
    if (!WalletHouseRate(bill.nRefHouseID, true, nPriceOut, strFail, 30, WalletRefAnchor(bill.nRefHouseID)))
        return false;
    nPriceOut = WalletRateWithMargin(nPriceOut, nMarginBps);
    CAmount amountBondShare = std::max<CAmount>(bill.amountEscrow, 0);
    if (bill.amount > 0 && amountRestMg < bill.amount)
        amountBondShare = (CAmount)(((unsigned __int128)(uint64_t)amountBondShare * (uint64_t)amountRestMg +
                                     (uint64_t)bill.amount - 1) / (uint64_t)bill.amount);
    amountOut = std::max(WalletMgToSats((uint64_t)amountRestMg, nPriceOut), amountBondShare);
    return true;
}

/** The settlement band of houses for the next block (lowest bid, highest ask) and its midpoint, the rate the wallet
 *  settles at (GOLD_B.md §3; both edges stay valid if a house moves its rate a little before it is mined). */
static bool WalletSettleRate(const std::vector<uint32_t>& vHouseID, uint64_t& nRate, std::string& strFail)
{
    const int nNext = chainActive.Height() + 1;
    uint64_t nLo = 0, nHi = 0;
    uint32_t nLoHouse = 0, nHiHouse = 0;
    for (const uint32_t nID : vHouseID) {
        uint64_t nBid = 0, nAsk = 0;
        if (!HouseRateForChecks(ReadView::SoFar, nID, nNext, nBid, nAsk) || nBid == 0) {
            strFail = strprintf("House %u has no rate in effect yet (it posts one with HOUSE_OP_RATE)", nID);
            return false;
        }
        if (nLo == 0 || nBid < nLo) { nLo = nBid; nLoHouse = nID; }
        if (nAsk > nHi) { nHi = nAsk; nHiHouse = nID; }
    }
    // D-2026-11-11-2: consensus refuses a settlement whose band is more than 5% wide; say which houses.
    if ((unsigned __int128)nHi * 10000 > (unsigned __int128)nLo * (10000 + SETTLE_MAX_BAND_BPS)) {
        strFail = strprintf("The settlement band is too wide: house %u bids %u and house %u asks %u sats/g, more than %u.%02u%% "
                            "apart, so the settlement would be invalid. The house whose rate is out of line should post a fresh "
                            "one (posthouserate)", nLoHouse, nLo, nHiHouse, nHi, SETTLE_MAX_BAND_BPS / 100, SETTLE_MAX_BAND_BPS % 100);
        return false;
    }
    nRate = nLo + (nHi - nLo) / 2;
    return nRate != 0;
}
/** An output the house owes a holder (a discharge's payout, its brassage spread) of at least the dust threshold for
 *  its script. Consensus takes any payout >= what is due, and relay refuses a dust output, so a holder
 *  who demanded a sub-dust amount (1 mg of notes) could otherwise never be paid by stock software and could then protest.
 *  The house pays at most the dust threshold more. */
static CAmount WalletPayAtLeastDust(CAmount amount, const CScript& script)
{
    // The higher of this node's -dustrelayfee and the default, so a house node run with a lowered -dustrelayfee still
    // builds what default peers relay.
    const CFeeRate feeDust = std::max(::dustRelayFee, CFeeRate(DUST_RELAY_TX_FEE));
    return std::max(amount, GetDustThreshold(CTxOut(amount, script), feeDust));
}

/** mg -> sats at a rate in sats per gram, rounded up as consensus does (MgToSats). */
static CAmount WalletMgToSats(uint64_t nMg, uint64_t nPrice)
{
    return (CAmount)std::min<unsigned __int128>(((unsigned __int128)nMg * nPrice + 999) / 1000, (unsigned __int128)MAX_MONEY);
}
/** A failed house's insolvency snapshot price and gold: the stored ones, or what the next block's first waterfall op
 *  will take (the house's highest bid over the 90 days ending at its failure; the gold is always 0, as consensus
 *  records it). False when there would be no price. */
static bool WalletClaimSnapshot(const CHouse& house, uint64_t& nSatsPerGram, uint64_t& nGoldMg, std::string& strFail)
{
    nSatsPerGram = 0;
    nGoldMg = 0;
    uint64_t nAskUnused = 0;
    if (house.status == HOUSE_STATUS_INSOLVENT) {
        nSatsPerGram = house.nInsolventSatsPerGram;
        nGoldMg = house.nInsolventGoldMg;
    } else {
        // The 90 days end at the failure E (consensus MaterializeInsolvency).
        const int nNext = chainActive.Height() + 1;
        const uint32_t nE = HouseInsolventSince(house, nNext);
        if (!HouseRateMaxAtForChecks(ReadView::SoFar, house.nHouseID, nE ? (int)nE : nNext, 90, nSatsPerGram, nAskUnused).ValueOr(false))
            nSatsPerGram = 0;   // no rate, or a missing clock record (a false read leaves the price 0 either way)
    }
    if (nSatsPerGram == 0) {
        strFail = "The house never posted a rate - its claims can't be valued (the snapshot uses its 90-day highest bid)!";
        return false;
    }
    return true;
}

/** A payment's confirmation margin in clock blocks for nBlocks of delay: where the clock is the height (regtest) a
 *  block adds exactly one; elsewhere one block can add up to six (a gap counts up to 1 h). The next block's clock
 *  itself is known exactly (it is the tip's), so the margin only covers a delayed inclusion. */
static uint32_t WalletClockMargin(uint32_t nBlocks)
{
    return Params().GetConsensus().fClockIsHeight ? nBlocks : nBlocks * 6;
}

/** The noteholders' rank a failed house's next waterfall op will snapshot (mirrors MaterializeInsolvency, GOLD_B §6):
 *  notes + pending swaps + shortfalls paid within the lapse before it failed; the stored figure once materialized. */
static uint64_t WalletSnapshotUnits(const CHouse& house)
{
    if (house.status == HOUSE_STATUS_INSOLVENT)
        return house.nInsolventUnits;
    const int nNext = chainActive.Height() + 1;
    const uint32_t nE = HouseInsolventSince(house, nNext);
    const Consensus::GramParams& gp = Params().GetConsensus().GramAt(nNext);
    const unsigned __int128 n = (unsigned __int128)house.nMintedUnits + HousePendingSwapUnitsForChecks(ReadView::BlockStart, house.nHouseID) +
                                HouseLiveShortfallMgForChecks(ReadView::BlockStart, house.nHouseID, ClockAtHeight(nE ? (int)nE : nNext)
                                        .ValueOr(CLOCK_IF_UNKNOWN),
                                                              (int64_t)gp.nShortfallLapseSecs / 600);
    return (uint64_t)std::min<unsigned __int128>(n, (unsigned __int128)MAX_MONEY);
}

bool CWallet::AddKeyPubKeyWithDB(CWalletDB &walletdb, const CKey& secret, const CPubKey &pubkey)
{
    AssertLockHeld(cs_wallet); // mapKeyMetadata

    // CCryptoKeyStore has no concept of wallet databases, but calls AddCryptedKey
    // which is overridden below.  To avoid flushes, the database handle is
    // tunneled through to it.
    bool needsDB = !pwalletdbEncryption;
    if (needsDB) {
        pwalletdbEncryption = &walletdb;
    }
    if (!CCryptoKeyStore::AddKeyPubKey(secret, pubkey)) {
        if (needsDB) pwalletdbEncryption = nullptr;
        return false;
    }
    if (needsDB) pwalletdbEncryption = nullptr;

    // check if we need to remove from watch-only
    CScript script;
    script = GetScriptForDestination(pubkey.GetID());
    if (HaveWatchOnly(script)) {
        RemoveWatchOnly(script);
    }
    script = GetScriptForRawPubKey(pubkey);
    if (HaveWatchOnly(script)) {
        RemoveWatchOnly(script);
    }

    if (!IsCrypted()) {
        return walletdb.WriteKey(pubkey,
                                                 secret.GetPrivKey(),
                                                 mapKeyMetadata[pubkey.GetID()]);
    }
    return true;
}

bool CWallet::AddKeyPubKey(const CKey& secret, const CPubKey &pubkey)
{
    CWalletDB walletdb(*dbw);
    return CWallet::AddKeyPubKeyWithDB(walletdb, secret, pubkey);
}

bool CWallet::AddCryptedKey(const CPubKey &vchPubKey,
                            const std::vector<unsigned char> &vchCryptedSecret)
{
    if (!CCryptoKeyStore::AddCryptedKey(vchPubKey, vchCryptedSecret))
        return false;
    {
        LOCK(cs_wallet);
        if (pwalletdbEncryption)
            return pwalletdbEncryption->WriteCryptedKey(vchPubKey,
                                                        vchCryptedSecret,
                                                        mapKeyMetadata[vchPubKey.GetID()]);
        else
            return CWalletDB(*dbw).WriteCryptedKey(vchPubKey,
                                                            vchCryptedSecret,
                                                            mapKeyMetadata[vchPubKey.GetID()]);
    }
}

bool CWallet::LoadKeyMetadata(const CKeyID& keyID, const CKeyMetadata &meta)
{
    AssertLockHeld(cs_wallet); // mapKeyMetadata
    UpdateTimeFirstKey(meta.nCreateTime);
    mapKeyMetadata[keyID] = meta;
    return true;
}

bool CWallet::LoadScriptMetadata(const CScriptID& script_id, const CKeyMetadata &meta)
{
    AssertLockHeld(cs_wallet); // m_script_metadata
    UpdateTimeFirstKey(meta.nCreateTime);
    m_script_metadata[script_id] = meta;
    return true;
}

bool CWallet::LoadCryptedKey(const CPubKey &vchPubKey, const std::vector<unsigned char> &vchCryptedSecret)
{
    return CCryptoKeyStore::AddCryptedKey(vchPubKey, vchCryptedSecret);
}

/**
 * Update wallet first key creation time. This should be called whenever keys
 * are added to the wallet, with the oldest key creation time.
 */
void CWallet::UpdateTimeFirstKey(int64_t nCreateTime)
{
    AssertLockHeld(cs_wallet);
    if (nCreateTime <= 1) {
        // Cannot determine birthday information, so set the wallet birthday to
        // the beginning of time.
        nTimeFirstKey = 1;
    } else if (!nTimeFirstKey || nCreateTime < nTimeFirstKey) {
        nTimeFirstKey = nCreateTime;
    }
}

bool CWallet::AddCScript(const CScript& redeemScript)
{
    if (!CCryptoKeyStore::AddCScript(redeemScript))
        return false;
    return CWalletDB(*dbw).WriteCScript(Hash160(redeemScript), redeemScript);
}

bool CWallet::LoadCScript(const CScript& redeemScript)
{
    /* A sanity check was added in pull #3843 to avoid adding redeemScripts
     * that never can be redeemed. However, old wallets may still contain
     * these. Do not add them to the wallet and warn. */
    if (redeemScript.size() > MAX_SCRIPT_ELEMENT_SIZE)
    {
        std::string strAddr = EncodeDestination(CScriptID(redeemScript));
        LogPrintf("%s: Warning: This wallet contains a redeemScript of size %i which exceeds maximum size %i thus can never be redeemed. Do not use address %s.\n",
            __func__, redeemScript.size(), MAX_SCRIPT_ELEMENT_SIZE, strAddr);
        return true;
    }

    return CCryptoKeyStore::AddCScript(redeemScript);
}

bool CWallet::AddWatchOnly(const CScript& dest)
{
    if (!CCryptoKeyStore::AddWatchOnly(dest))
        return false;
    const CKeyMetadata& meta = m_script_metadata[CScriptID(dest)];
    UpdateTimeFirstKey(meta.nCreateTime);
    NotifyWatchonlyChanged(true);
    return CWalletDB(*dbw).WriteWatchOnly(dest, meta);
}

bool CWallet::AddWatchOnly(const CScript& dest, int64_t nCreateTime)
{
    m_script_metadata[CScriptID(dest)].nCreateTime = nCreateTime;
    return AddWatchOnly(dest);
}

bool CWallet::RemoveWatchOnly(const CScript &dest)
{
    AssertLockHeld(cs_wallet);
    if (!CCryptoKeyStore::RemoveWatchOnly(dest))
        return false;
    if (!HaveWatchOnly())
        NotifyWatchonlyChanged(false);
    if (!CWalletDB(*dbw).EraseWatchOnly(dest))
        return false;

    return true;
}

bool CWallet::LoadWatchOnly(const CScript &dest)
{
    return CCryptoKeyStore::AddWatchOnly(dest);
}

bool CWallet::Unlock(const SecureString& strWalletPassphrase)
{
    CCrypter crypter;
    CKeyingMaterial _vMasterKey;

    {
        LOCK(cs_wallet);
        for (const MasterKeyMap::value_type& pMasterKey : mapMasterKeys)
        {
            if(!crypter.SetKeyFromPassphrase(strWalletPassphrase, pMasterKey.second.vchSalt, pMasterKey.second.nDeriveIterations, pMasterKey.second.nDerivationMethod))
                return false;
            if (!crypter.Decrypt(pMasterKey.second.vchCryptedKey, _vMasterKey))
                continue; // try another master key
            if (CCryptoKeyStore::Unlock(_vMasterKey))
                return true;
        }
    }
    return false;
}

bool CWallet::ChangeWalletPassphrase(const SecureString& strOldWalletPassphrase, const SecureString& strNewWalletPassphrase)
{
    bool fWasLocked = IsLocked();

    {
        LOCK(cs_wallet);
        Lock();

        CCrypter crypter;
        CKeyingMaterial _vMasterKey;
        for (MasterKeyMap::value_type& pMasterKey : mapMasterKeys)
        {
            if(!crypter.SetKeyFromPassphrase(strOldWalletPassphrase, pMasterKey.second.vchSalt, pMasterKey.second.nDeriveIterations, pMasterKey.second.nDerivationMethod))
                return false;
            if (!crypter.Decrypt(pMasterKey.second.vchCryptedKey, _vMasterKey))
                return false;
            if (CCryptoKeyStore::Unlock(_vMasterKey))
            {
                int64_t nStartTime = GetTimeMillis();
                crypter.SetKeyFromPassphrase(strNewWalletPassphrase, pMasterKey.second.vchSalt, pMasterKey.second.nDeriveIterations, pMasterKey.second.nDerivationMethod);
                pMasterKey.second.nDeriveIterations = static_cast<unsigned int>(pMasterKey.second.nDeriveIterations * (100 / ((double)(GetTimeMillis() - nStartTime))));

                nStartTime = GetTimeMillis();
                crypter.SetKeyFromPassphrase(strNewWalletPassphrase, pMasterKey.second.vchSalt, pMasterKey.second.nDeriveIterations, pMasterKey.second.nDerivationMethod);
                pMasterKey.second.nDeriveIterations = (pMasterKey.second.nDeriveIterations + static_cast<unsigned int>(pMasterKey.second.nDeriveIterations * 100 / ((double)(GetTimeMillis() - nStartTime)))) / 2;

                if (pMasterKey.second.nDeriveIterations < 25000)
                    pMasterKey.second.nDeriveIterations = 25000;

                LogPrintf("Wallet passphrase changed to an nDeriveIterations of %i\n", pMasterKey.second.nDeriveIterations);

                if (!crypter.SetKeyFromPassphrase(strNewWalletPassphrase, pMasterKey.second.vchSalt, pMasterKey.second.nDeriveIterations, pMasterKey.second.nDerivationMethod))
                    return false;
                if (!crypter.Encrypt(_vMasterKey, pMasterKey.second.vchCryptedKey))
                    return false;
                CWalletDB(*dbw).WriteMasterKey(pMasterKey.first, pMasterKey.second);
                if (fWasLocked)
                    Lock();
                return true;
            }
        }
    }

    return false;
}

void CWallet::SetBestChain(const CBlockLocator& loc)
{
    CWalletDB walletdb(*dbw);
    walletdb.WriteBestBlock(loc);
}

bool CWallet::SetMinVersion(enum WalletFeature nVersion, CWalletDB* pwalletdbIn, bool fExplicit)
{
    LOCK(cs_wallet); // nWalletVersion
    if (nWalletVersion >= nVersion)
        return true;

    // when doing an explicit upgrade, if we pass the max version permitted, upgrade all the way
    if (fExplicit && nVersion > nWalletMaxVersion)
            nVersion = FEATURE_LATEST;

    nWalletVersion = nVersion;

    if (nVersion > nWalletMaxVersion)
        nWalletMaxVersion = nVersion;

    {
        CWalletDB* pwalletdb = pwalletdbIn ? pwalletdbIn : new CWalletDB(*dbw);
        if (nWalletVersion > 40000)
            pwalletdb->WriteMinVersion(nWalletVersion);
        if (!pwalletdbIn)
            delete pwalletdb;
    }

    return true;
}

bool CWallet::SetMaxVersion(int nVersion)
{
    LOCK(cs_wallet); // nWalletVersion, nWalletMaxVersion
    // cannot downgrade below current version
    if (nWalletVersion > nVersion)
        return false;

    nWalletMaxVersion = nVersion;

    return true;
}

std::set<uint256> CWallet::GetConflicts(const uint256& txid) const
{
    std::set<uint256> result;
    AssertLockHeld(cs_wallet);

    std::map<uint256, CWalletTx>::const_iterator it = mapWallet.find(txid);
    if (it == mapWallet.end())
        return result;
    const CWalletTx& wtx = it->second;

    std::pair<TxSpends::const_iterator, TxSpends::const_iterator> range;

    for (const CTxIn& txin : wtx.tx->vin)
    {
        if (mapTxSpends.count(txin.prevout) <= 1)
            continue;  // No conflict if zero or one spends
        range = mapTxSpends.equal_range(txin.prevout);
        for (TxSpends::const_iterator _it = range.first; _it != range.second; ++_it)
            result.insert(_it->second);
    }
    return result;
}

bool CWallet::HasWalletSpend(const uint256& txid) const
{
    AssertLockHeld(cs_wallet);
    auto iter = mapTxSpends.lower_bound(COutPoint(txid, 0));
    return (iter != mapTxSpends.end() && iter->first.hash == txid);
}

void CWallet::Flush(bool shutdown)
{
    dbw->Flush(shutdown);
}

void CWallet::SyncMetaData(std::pair<TxSpends::iterator, TxSpends::iterator> range)
{
    // We want all the wallet transactions in range to have the same metadata as
    // the oldest (smallest nOrderPos).
    // So: find smallest nOrderPos:

    int nMinOrderPos = std::numeric_limits<int>::max();
    const CWalletTx* copyFrom = nullptr;
    for (TxSpends::iterator it = range.first; it != range.second; ++it) {
        const CWalletTx* wtx = &mapWallet[it->second];
        if (wtx->nOrderPos < nMinOrderPos) {
            nMinOrderPos = wtx->nOrderPos;;
            copyFrom = wtx;
        }
    }

    assert(copyFrom);

    // Now copy data from copyFrom to rest:
    for (TxSpends::iterator it = range.first; it != range.second; ++it)
    {
        const uint256& hash = it->second;
        CWalletTx* copyTo = &mapWallet[hash];
        if (copyFrom == copyTo) continue;
        assert(copyFrom && "Oldest wallet transaction in range assumed to have been found.");
        if (!copyFrom->IsEquivalentTo(*copyTo)) continue;
        copyTo->mapValue = copyFrom->mapValue;
        copyTo->vOrderForm = copyFrom->vOrderForm;
        // fTimeReceivedIsTxTime not copied on purpose
        // nTimeReceived not copied on purpose
        copyTo->nTimeSmart = copyFrom->nTimeSmart;
        copyTo->fFromMe = copyFrom->fFromMe;
        copyTo->strFromAccount = copyFrom->strFromAccount;
        // nOrderPos not copied on purpose
        // cached members not copied on purpose
    }
}

/**
 * Outpoint is spent if any non-conflicted transaction
 * spends it:
 */
bool CWallet::IsSpent(const uint256& hash, unsigned int n) const
{
    const COutPoint outpoint(hash, n);
    std::pair<TxSpends::const_iterator, TxSpends::const_iterator> range;
    range = mapTxSpends.equal_range(outpoint);

    for (TxSpends::const_iterator it = range.first; it != range.second; ++it)
    {
        const uint256& wtxid = it->second;
        std::map<uint256, CWalletTx>::const_iterator mit = mapWallet.find(wtxid);
        if (mit != mapWallet.end()) {
            int depth = mit->second.GetDepthInMainChain();
            if (depth > 0  || (depth == 0 && !mit->second.isAbandoned()))
                return true; // Spent
        }
    }
    return false;
}

void CWallet::AddToSpends(const COutPoint& outpoint, const uint256& wtxid)
{
    mapTxSpends.insert(std::make_pair(outpoint, wtxid));

    std::pair<TxSpends::iterator, TxSpends::iterator> range;
    range = mapTxSpends.equal_range(outpoint);
    SyncMetaData(range);
}


void CWallet::AddToSpends(const uint256& wtxid)
{
    auto it = mapWallet.find(wtxid);
    assert(it != mapWallet.end());
    CWalletTx& thisTx = it->second;
    if (thisTx.IsCoinBase()) // Coinbases don't spend anything!
        return;

    for (const CTxIn& txin : thisTx.tx->vin)
        AddToSpends(txin.prevout, wtxid);
}

bool CWallet::EncryptWallet(const SecureString& strWalletPassphrase)
{
    if (IsCrypted())
        return false;

    CKeyingMaterial _vMasterKey;

    _vMasterKey.resize(WALLET_CRYPTO_KEY_SIZE);
    GetStrongRandBytes(&_vMasterKey[0], WALLET_CRYPTO_KEY_SIZE);

    CMasterKey kMasterKey;

    kMasterKey.vchSalt.resize(WALLET_CRYPTO_SALT_SIZE);
    GetStrongRandBytes(&kMasterKey.vchSalt[0], WALLET_CRYPTO_SALT_SIZE);

    CCrypter crypter;
    int64_t nStartTime = GetTimeMillis();
    crypter.SetKeyFromPassphrase(strWalletPassphrase, kMasterKey.vchSalt, 25000, kMasterKey.nDerivationMethod);
    kMasterKey.nDeriveIterations = static_cast<unsigned int>(2500000 / ((double)(GetTimeMillis() - nStartTime)));

    nStartTime = GetTimeMillis();
    crypter.SetKeyFromPassphrase(strWalletPassphrase, kMasterKey.vchSalt, kMasterKey.nDeriveIterations, kMasterKey.nDerivationMethod);
    kMasterKey.nDeriveIterations = (kMasterKey.nDeriveIterations + static_cast<unsigned int>(kMasterKey.nDeriveIterations * 100 / ((double)(GetTimeMillis() - nStartTime)))) / 2;

    if (kMasterKey.nDeriveIterations < 25000)
        kMasterKey.nDeriveIterations = 25000;

    LogPrintf("Encrypting Wallet with an nDeriveIterations of %i\n", kMasterKey.nDeriveIterations);

    if (!crypter.SetKeyFromPassphrase(strWalletPassphrase, kMasterKey.vchSalt, kMasterKey.nDeriveIterations, kMasterKey.nDerivationMethod))
        return false;
    if (!crypter.Encrypt(_vMasterKey, kMasterKey.vchCryptedKey))
        return false;

    {
        LOCK(cs_wallet);
        mapMasterKeys[++nMasterKeyMaxID] = kMasterKey;
        assert(!pwalletdbEncryption);
        pwalletdbEncryption = new CWalletDB(*dbw);
        if (!pwalletdbEncryption->TxnBegin()) {
            delete pwalletdbEncryption;
            pwalletdbEncryption = nullptr;
            return false;
        }
        pwalletdbEncryption->WriteMasterKey(nMasterKeyMaxID, kMasterKey);

        if (!EncryptKeys(_vMasterKey))
        {
            pwalletdbEncryption->TxnAbort();
            delete pwalletdbEncryption;
            // We now probably have half of our keys encrypted in memory, and half not...
            // die and let the user reload the unencrypted wallet.
            assert(false);
        }

        // Encryption was introduced in version 0.4.0
        SetMinVersion(FEATURE_WALLETCRYPT, pwalletdbEncryption, true);

        if (!pwalletdbEncryption->TxnCommit()) {
            delete pwalletdbEncryption;
            // We now have keys encrypted in memory, but not on disk...
            // die to avoid confusion and let the user reload the unencrypted wallet.
            assert(false);
        }

        delete pwalletdbEncryption;
        pwalletdbEncryption = nullptr;

        Lock();
        Unlock(strWalletPassphrase);

        // if we are using HD, replace the HD master key (seed) with a new one
        if (IsHDEnabled()) {
            if (!SetHDMasterKey(GenerateNewHDMasterKey())) {
                return false;
            }
        }

        NewKeyPool();
        Lock();

        // Need to completely rewrite the wallet file; if we don't, bdb might keep
        // bits of the unencrypted private key in slack space in the database file.
        dbw->Rewrite();

    }
    NotifyStatusChanged(this);

    return true;
}

DBErrors CWallet::ReorderTransactions()
{
    LOCK(cs_wallet);
    CWalletDB walletdb(*dbw);

    // Old wallets didn't have any defined order for transactions
    // Probably a bad idea to change the output of this

    // First: get all CWalletTx and CAccountingEntry into a sorted-by-time multimap.
    typedef std::pair<CWalletTx*, CAccountingEntry*> TxPair;
    typedef std::multimap<int64_t, TxPair > TxItems;
    TxItems txByTime;

    for (auto& entry : mapWallet)
    {
        CWalletTx* wtx = &entry.second;
        txByTime.insert(std::make_pair(wtx->nTimeReceived, TxPair(wtx, nullptr)));
    }
    std::list<CAccountingEntry> acentries;
    walletdb.ListAccountCreditDebit("", acentries);
    for (CAccountingEntry& entry : acentries)
    {
        txByTime.insert(std::make_pair(entry.nTime, TxPair(nullptr, &entry)));
    }

    nOrderPosNext = 0;
    std::vector<int64_t> nOrderPosOffsets;
    for (TxItems::iterator it = txByTime.begin(); it != txByTime.end(); ++it)
    {
        CWalletTx *const pwtx = (*it).second.first;
        CAccountingEntry *const pacentry = (*it).second.second;
        int64_t& nOrderPos = (pwtx != nullptr) ? pwtx->nOrderPos : pacentry->nOrderPos;

        if (nOrderPos == -1)
        {
            nOrderPos = nOrderPosNext++;
            nOrderPosOffsets.push_back(nOrderPos);

            if (pwtx)
            {
                if (!walletdb.WriteTx(*pwtx))
                    return DB_LOAD_FAIL;
            }
            else
                if (!walletdb.WriteAccountingEntry(pacentry->nEntryNo, *pacentry))
                    return DB_LOAD_FAIL;
        }
        else
        {
            int64_t nOrderPosOff = 0;
            for (const int64_t& nOffsetStart : nOrderPosOffsets)
            {
                if (nOrderPos >= nOffsetStart)
                    ++nOrderPosOff;
            }
            nOrderPos += nOrderPosOff;
            nOrderPosNext = std::max(nOrderPosNext, nOrderPos + 1);

            if (!nOrderPosOff)
                continue;

            // Since we're changing the order, write it back
            if (pwtx)
            {
                if (!walletdb.WriteTx(*pwtx))
                    return DB_LOAD_FAIL;
            }
            else
                if (!walletdb.WriteAccountingEntry(pacentry->nEntryNo, *pacentry))
                    return DB_LOAD_FAIL;
        }
    }
    walletdb.WriteOrderPosNext(nOrderPosNext);

    return DB_LOAD_OK;
}

int64_t CWallet::IncOrderPosNext(CWalletDB *pwalletdb)
{
    AssertLockHeld(cs_wallet); // nOrderPosNext
    int64_t nRet = nOrderPosNext++;
    if (pwalletdb) {
        pwalletdb->WriteOrderPosNext(nOrderPosNext);
    } else {
        CWalletDB(*dbw).WriteOrderPosNext(nOrderPosNext);
    }
    return nRet;
}

bool CWallet::AccountMove(std::string strFrom, std::string strTo, CAmount nAmount, std::string strComment)
{
    CWalletDB walletdb(*dbw);
    if (!walletdb.TxnBegin())
        return false;

    int64_t nNow = GetAdjustedTime();

    // Debit
    CAccountingEntry debit;
    debit.nOrderPos = IncOrderPosNext(&walletdb);
    debit.strAccount = strFrom;
    debit.nCreditDebit = -nAmount;
    debit.nTime = nNow;
    debit.strOtherAccount = strTo;
    debit.strComment = strComment;
    AddAccountingEntry(debit, &walletdb);

    // Credit
    CAccountingEntry credit;
    credit.nOrderPos = IncOrderPosNext(&walletdb);
    credit.strAccount = strTo;
    credit.nCreditDebit = nAmount;
    credit.nTime = nNow;
    credit.strOtherAccount = strFrom;
    credit.strComment = strComment;
    AddAccountingEntry(credit, &walletdb);

    if (!walletdb.TxnCommit())
        return false;

    return true;
}

bool CWallet::GetAccountDestination(CTxDestination &dest, std::string strAccount, bool bForceNew)
{
    CWalletDB walletdb(*dbw);

    CAccount account;
    walletdb.ReadAccount(strAccount, account);

    if (!bForceNew) {
        if (!account.vchPubKey.IsValid())
            bForceNew = true;
        else {
            // Check if the current key has been used (TODO: check other addresses with the same key)
            CScript scriptPubKey = GetScriptForDestination(GetDestinationForKey(account.vchPubKey, g_address_type));
            for (std::map<uint256, CWalletTx>::iterator it = mapWallet.begin();
                 it != mapWallet.end() && account.vchPubKey.IsValid();
                 ++it)
                for (const CTxOut& txout : (*it).second.tx->vout)
                    if (txout.scriptPubKey == scriptPubKey) {
                        bForceNew = true;
                        break;
                    }
        }
    }

    // Generate a new key
    if (bForceNew) {
        if (!GetKeyFromPool(account.vchPubKey, false))
            return false;

        LearnRelatedScripts(account.vchPubKey, g_address_type);
        dest = GetDestinationForKey(account.vchPubKey, g_address_type);
        SetAddressBook(dest, strAccount, "receive");
        walletdb.WriteAccount(strAccount, account);
    } else {
        dest = GetDestinationForKey(account.vchPubKey, g_address_type);
    }

    return true;
}

void CWallet::MarkDirty()
{
    {
        LOCK(cs_wallet);
        for (std::pair<const uint256, CWalletTx>& item : mapWallet)
            item.second.MarkDirty();
    }
}

bool CWallet::MarkReplaced(const uint256& originalHash, const uint256& newHash)
{
    LOCK(cs_wallet);

    auto mi = mapWallet.find(originalHash);

    // There is a bug if MarkReplaced is not called on an existing wallet transaction.
    assert(mi != mapWallet.end());

    CWalletTx& wtx = (*mi).second;

    // Ensure for now that we're not overwriting data
    assert(wtx.mapValue.count("replaced_by_txid") == 0);

    wtx.mapValue["replaced_by_txid"] = newHash.ToString();

    CWalletDB walletdb(*dbw, "r+");

    bool success = true;
    if (!walletdb.WriteTx(wtx)) {
        LogPrintf("%s: Updating walletdb tx %s failed", __func__, wtx.GetHash().ToString());
        success = false;
    }

    NotifyTransactionChanged(this, originalHash, CT_UPDATED);

    return success;
}

bool CWallet::AddToWallet(const CWalletTx& wtxIn, bool fFlushOnClose)
{
    LOCK(cs_wallet);

    CWalletDB walletdb(*dbw, "r+", fFlushOnClose);

    uint256 hash = wtxIn.GetHash();

    // Inserts only if not already there, returns tx inserted or tx found
    std::pair<std::map<uint256, CWalletTx>::iterator, bool> ret = mapWallet.insert(std::make_pair(hash, wtxIn));
    CWalletTx& wtx = (*ret.first).second;
    wtx.BindWallet(this);
    bool fInsertedNew = ret.second;
    if (fInsertedNew)
    {
        wtx.nTimeReceived = GetAdjustedTime();
        wtx.nOrderPos = IncOrderPosNext(&walletdb);
        wtxOrdered.insert(std::make_pair(wtx.nOrderPos, TxPair(&wtx, nullptr)));
        wtx.nTimeSmart = ComputeTimeSmart(wtx);
        AddToSpends(hash);
    }

    bool fUpdated = false;
    if (!fInsertedNew)
    {
        // Merge
        if (!wtxIn.hashUnset() && wtxIn.hashBlock != wtx.hashBlock)
        {
            wtx.hashBlock = wtxIn.hashBlock;
            fUpdated = true;
        }
        // If no longer abandoned, update
        if (wtxIn.hashBlock.IsNull() && wtx.isAbandoned())
        {
            wtx.hashBlock = wtxIn.hashBlock;
            fUpdated = true;
        }
        if (wtxIn.nIndex != -1 && (wtxIn.nIndex != wtx.nIndex))
        {
            wtx.nIndex = wtxIn.nIndex;
            fUpdated = true;
        }
        if (wtxIn.fFromMe && wtxIn.fFromMe != wtx.fFromMe)
        {
            wtx.fFromMe = wtxIn.fFromMe;
            fUpdated = true;
        }
        // If we have a witness-stripped version of this transaction, and we
        // see a new version with a witness, then we must be upgrading a pre-segwit
        // wallet.  Store the new version of the transaction with the witness,
        // as the stripped-version must be invalid.
        // TODO: Store all versions of the transaction, instead of just one.
        if (wtxIn.tx->HasWitness() && !wtx.tx->HasWitness()) {
            wtx.SetTx(wtxIn.tx);
            fUpdated = true;
        }

        // No asset fields are merged: the wallet reads colour from the UTXO
        // set (IsOutputAssetColoured), so a mempool sync, a disconnect or a
        // rescan can't wipe it.
    }

    //// debug print
    LogPrintf("AddToWallet %s  %s%s\n", wtxIn.GetHash().ToString(), (fInsertedNew ? "new" : ""), (fUpdated ? "update" : ""));

    // Write to disk
    if (fInsertedNew || fUpdated)
        if (!walletdb.WriteTx(wtx))
            return false;

    // Break debit/credit balance caches:
    wtx.MarkDirty();

    // Notify UI of new or updated transaction
    NotifyTransactionChanged(this, hash, fInsertedNew ? CT_NEW : CT_UPDATED);

    // notify an external script when a wallet transaction comes in or is updated
    std::string strCmd = gArgs.GetArg("-walletnotify", "");

    if (!strCmd.empty())
    {
        boost::replace_all(strCmd, "%s", wtxIn.GetHash().GetHex());
        std::thread t(runCommand, strCmd);
        t.detach(); // thread runs free
    }

    return true;
}

bool CWallet::LoadToWallet(const CWalletTx& wtxIn)
{
    uint256 hash = wtxIn.GetHash();
    CWalletTx& wtx = mapWallet.emplace(hash, wtxIn).first->second;
    wtx.BindWallet(this);
    wtxOrdered.insert(std::make_pair(wtx.nOrderPos, TxPair(&wtx, nullptr)));
    AddToSpends(hash);
    for (const CTxIn& txin : wtx.tx->vin) {
        auto it = mapWallet.find(txin.prevout.hash);
        if (it != mapWallet.end()) {
            CWalletTx& prevtx = it->second;
            if (prevtx.nIndex == -1 && !prevtx.hashUnset()) {
                MarkConflicted(prevtx.hashBlock, wtx.GetHash());
            }
        }
    }

    return true;
}

/** A token pool op of ours may be built on another wallet's pending pool op (PoolCustodyTip follows the custody pair
 *  along the mempool). If a confirmed op then takes a custody coin from under that parent, our op shares no input with
 *  it, and the parent isn't in this wallet to be marked conflicted and pass it on to its spenders, so nothing would
 *  ever free the coins our op spends. The op keeps the chain it was built on (RecordPoolCustodyChain), and a confirmed
 *  pool op that spends a custody coin of that chain, while being neither the op nor one it builds on, conflicts it. */
void RecordPoolCustodyChain(CWallet* pwallet, const uint256& txid, const COutPoint& outBase, const std::vector<uint256>& vChain)
{
    AssertLockHeld(pwallet->cs_wallet);
    // Our own pending ops need no record: each is in mapWallet, so a block op that takes its custody input marks it
    // conflicted and, through mapTxSpends, every spender of its outputs (ours chained on it) too.
    bool fForeign = false;
    for (const uint256& h : vChain)
        fForeign = fForeign || !pwallet->mapWallet.count(h);
    std::map<uint256, CWalletTx>::iterator it = pwallet->mapWallet.find(txid);
    if (!fForeign || it == pwallet->mapWallet.end())
        return;
    std::string strChain = outBase.hash.GetHex() + ":" + std::to_string(outBase.n);
    for (const uint256& h : vChain)
        strChain += "," + h.GetHex();
    it->second.mapValue[POOL_CUSTODY_CHAIN_KEY] = strChain;
    CWalletDB(pwallet->GetDBHandle()).WriteTx(it->second);
}

/** The custody coins a recorded chain needs (the confirmed one it starts from, then each pending op's token custody
 *  output) and the ops it builds on. False on a malformed record. */
static bool DecodePoolCustodyChain(const std::string& str, std::vector<COutPoint>& vCoin, std::set<uint256>& setChain)
{
    vCoin.clear();
    setChain.clear();
    size_t nPos = 0;
    while (nPos <= str.size()) {
        size_t nEnd = str.find(',', nPos);
        if (nEnd == std::string::npos)
            nEnd = str.size();
        const std::string strPart = str.substr(nPos, nEnd - nPos);
        if (strPart.size() < 64 || !IsHex(strPart.substr(0, 64)))
            return false;
        const uint256 h = uint256S(strPart.substr(0, 64));
        if (vCoin.empty()) {   // the confirmed custody coin: "<txid>:<n>"
            int32_t n = 0;
            if (strPart.size() < 66 || strPart[64] != ':' || !ParseInt32(strPart.substr(65), &n) || n < 0)
                return false;
            vCoin.push_back(COutPoint(h, (uint32_t)n));
        } else {
            if (strPart.size() != 64)
                return false;
            vCoin.push_back(COutPoint(h, 0));   // a pool op's token custody output is its vout 0
            setChain.insert(h);
        }
        nPos = nEnd + 1;
    }
    return !vCoin.empty();
}

/** The wallet's unconfirmed token pool ops that the confirmed tx conflicts through a recorded custody chain. Consensus
 *  lets only a pool's ADD, REMOVE or SWAP spend its custody pair, the token coin at vin[0] (tx_verify's custody guard),
 *  so no other tx can take one. cs_main and cs_wallet held. */
static std::vector<uint256> PoolCustodyConflicts(const CWallet& wallet, const CTransaction& tx)
{
    std::vector<uint256> vOut;
    if (tx.nVersion != TRANSACTION_TOKEN_VERSION || !IsIssuedPoolOp(tx.nIssuedOp) || tx.nIssuedOp == ISSUED_OP_POOL_CREATE ||
            tx.vin.empty())
        return vOut;
    const COutPoint& outTaken = tx.vin[0].prevout;
    const uint256 hashTx = tx.GetHash();
    std::vector<COutPoint> vCoin;
    std::set<uint256> setChain;
    for (const std::pair<const uint256, CWalletTx>& item : wallet.mapWallet) {
        const CWalletTx& wtx = item.second;
        if (wtx.tx->nVersion != TRANSACTION_TOKEN_VERSION || !IsIssuedPoolOp(wtx.tx->nIssuedOp) || item.first == hashTx)
            continue;
        const mapValue_t::const_iterator itChain = wtx.mapValue.find(POOL_CUSTODY_CHAIN_KEY);
        if (itChain == wtx.mapValue.end() || !DecodePoolCustodyChain(itChain->second, vCoin, setChain))
            continue;
        if (setChain.count(hashTx) || std::find(vCoin.begin(), vCoin.end(), outTaken) == vCoin.end())
            continue;   // tx is one of the ops this one builds on, or takes no coin its chain needs
        if (wtx.GetDepthInMainChain() > 0)
            continue;   // confirmed: its chain confirmed with it, so no valid block can take a coin of it
        vOut.push_back(item.first);
    }
    return vOut;
}

/**
 * Add a transaction to the wallet, or update it.  pIndex and posInBlock should
 * be set when the transaction was known to be included in a block.  When
 * pIndex == nullptr, then wallet state is not updated in AddToWallet, but
 * notifications happen and cached balances are marked dirty.
 *
 * If fUpdate is true, existing transactions will be updated.
 * TODO: One exception to this is that the abandoned state is cleared under the
 * assumption that any further notification of a transaction that was considered
 * abandoned is an indication that it is not safe to be considered abandoned.
 * Abandoned state should probably be more carefully tracked via different
 * posInBlock signals or by checking mempool presence when necessary.
 */
bool CWallet::AddToWalletIfInvolvingMe(const CTransactionRef& ptx, const CBlockIndex* pIndex, int posInBlock, bool fUpdate, CAmount amountAssetIn, int nControlN, uint32_t nAssetID)
{
    const CTransaction& tx = *ptx;
    {
        AssertLockHeld(cs_wallet);

        if (pIndex != nullptr) {
            for (const CTxIn& txin : tx.vin) {
                std::pair<TxSpends::const_iterator, TxSpends::const_iterator> range = mapTxSpends.equal_range(txin.prevout);
                while (range.first != range.second) {
                    if (range.first->second != tx.GetHash()) {
                        LogPrintf("Transaction %s (in block %s) conflicts with wallet transaction %s (both spend %s:%i)\n", tx.GetHash().ToString(), pIndex->GetBlockHash().ToString(), range.first->second.ToString(), range.first->first.hash.ToString(), range.first->first.n);
                        MarkConflicted(pIndex->GetBlockHash(), range.first->second);
                    }
                    range.first++;
                }
            }
            // A pool op of ours built on another wallet's pending pool op shares no input with a block op that takes a
            // custody coin from under that parent (PoolCustodyConflicts)
            for (const uint256& hashConflict : PoolCustodyConflicts(*this, tx)) {
                LogPrintf("Transaction %s (in block %s) takes custody coin %s:%i of the token pool chain wallet transaction "
                          "%s was built on: conflicted\n", tx.GetHash().ToString(), pIndex->GetBlockHash().ToString(),
                          tx.vin[0].prevout.hash.ToString(), tx.vin[0].prevout.n, hashConflict.ToString());
                MarkConflicted(pIndex->GetBlockHash(), hashConflict);
            }
        }

        bool fExisted = mapWallet.count(tx.GetHash()) != 0;
        if (fExisted && !fUpdate) return false;
        if (fExisted || IsMine(tx) || IsFromMe(tx))
        {
            /* Check if any keys in the wallet keypool that were supposed to be unused
             * have appeared in a new transaction. If so, remove those keys from the keypool.
             * This can happen when restoring an old wallet backup that does not contain
             * the mostly recently created transactions from newer versions of the wallet.
             */

            // loop though all outputs
            for (const CTxOut& txout: tx.vout) {
                // extract addresses and check if they match with an unused keypool key
                std::vector<CKeyID> vAffected;
                CAffectedKeysVisitor(*this, vAffected).Process(txout.scriptPubKey);
                for (const CKeyID &keyid : vAffected) {
                    std::map<CKeyID, int64_t>::const_iterator mi = m_pool_key_to_index.find(keyid);
                    if (mi != m_pool_key_to_index.end()) {
                        LogPrintf("%s: Detected a used keypool key, mark all keypool key up to this key as used\n", __func__);
                        MarkReserveKeysAsUsed(mi->second);

                        if (!TopUpKeyPool()) {
                            LogPrintf("%s: Topping up keypool failed (locked wallet)\n", __func__);
                        }
                    }
                }
            }

            CWalletTx wtx(this, ptx);

            // Get merkle branch if transaction was found in a block
            if (pIndex != nullptr)
                wtx.SetMerkleBranch(pIndex, posInBlock);

            return AddToWallet(wtx, false);
        }
    }
    return false;
}

bool CWallet::TransactionCanBeAbandoned(const uint256& hashTx) const
{
    LOCK2(cs_main, cs_wallet);
    const CWalletTx* wtx = GetWalletTx(hashTx);
    return wtx && !wtx->isAbandoned() && wtx->GetDepthInMainChain() == 0 && !wtx->InMempool();
}

bool CWallet::AbandonTransaction(const uint256& hashTx)
{
    LOCK2(cs_main, cs_wallet);

    CWalletDB walletdb(*dbw, "r+");

    std::set<uint256> todo;
    std::set<uint256> done;

    // Can't mark abandoned if confirmed or in mempool
    auto it = mapWallet.find(hashTx);
    assert(it != mapWallet.end());
    CWalletTx& origtx = it->second;
    if (origtx.GetDepthInMainChain() != 0 || origtx.InMempool()) {
        return false;
    }

    todo.insert(hashTx);

    while (!todo.empty()) {
        uint256 now = *todo.begin();
        todo.erase(now);
        done.insert(now);
        auto it = mapWallet.find(now);
        assert(it != mapWallet.end());
        CWalletTx& wtx = it->second;
        int currentconfirm = wtx.GetDepthInMainChain();
        // If the orig tx was not in block, none of its spends can be
        assert(currentconfirm <= 0);
        // if (currentconfirm < 0) {Tx and spends are already conflicted, no need to abandon}
        if (currentconfirm == 0 && !wtx.isAbandoned()) {
            // If the orig tx was not in block/mempool, none of its spends can be in mempool
            assert(!wtx.InMempool());
            wtx.nIndex = -1;
            wtx.setAbandoned();
            wtx.MarkDirty();
            walletdb.WriteTx(wtx);
            NotifyTransactionChanged(this, wtx.GetHash(), CT_UPDATED);
            // Iterate over all its outputs, and mark transactions in the wallet that spend them abandoned too
            TxSpends::const_iterator iter = mapTxSpends.lower_bound(COutPoint(now, 0));   // now, not hashTx: every generation (Core #13652)
            while (iter != mapTxSpends.end() && iter->first.hash == now) {
                if (!done.count(iter->second)) {
                    todo.insert(iter->second);
                }
                iter++;
            }
            // If a transaction changes 'conflicted' state, that changes the balance
            // available of the outputs it spends. So force those to be recomputed
            for (const CTxIn& txin : wtx.tx->vin)
            {
                auto it = mapWallet.find(txin.prevout.hash);
                if (it != mapWallet.end()) {
                    it->second.MarkDirty();
                }
            }
        }
    }

    return true;
}

void CWallet::MarkConflicted(const uint256& hashBlock, const uint256& hashTx)
{
    LOCK2(cs_main, cs_wallet);

    int conflictconfirms = 0;
    if (mapBlockIndex.count(hashBlock)) {
        CBlockIndex* pindex = mapBlockIndex[hashBlock];
        if (chainActive.Contains(pindex)) {
            conflictconfirms = -(chainActive.Height() - pindex->nHeight + 1);
        }
    }
    // If number of conflict confirms cannot be determined, this means
    // that the block is still unknown or not yet part of the main chain,
    // for example when loading the wallet during a reindex. Do nothing in that
    // case.
    if (conflictconfirms >= 0)
        return;

    // Do not flush the wallet here for performance reasons
    CWalletDB walletdb(*dbw, "r+", false);

    std::set<uint256> todo;
    std::set<uint256> done;

    todo.insert(hashTx);

    while (!todo.empty()) {
        uint256 now = *todo.begin();
        todo.erase(now);
        done.insert(now);
        auto it = mapWallet.find(now);
        assert(it != mapWallet.end());
        CWalletTx& wtx = it->second;
        int currentconfirm = wtx.GetDepthInMainChain();
        if (conflictconfirms < currentconfirm) {
            // Block is 'more conflicted' than current confirm; update.
            // Mark transaction as conflicted with this block.
            wtx.nIndex = -1;
            wtx.hashBlock = hashBlock;
            wtx.MarkDirty();
            walletdb.WriteTx(wtx);
            // Iterate over all its outputs, and mark transactions in the wallet that spend them conflicted too
            TxSpends::const_iterator iter = mapTxSpends.lower_bound(COutPoint(now, 0));
            while (iter != mapTxSpends.end() && iter->first.hash == now) {
                 if (!done.count(iter->second)) {
                     todo.insert(iter->second);
                 }
                 iter++;
            }
            // If a transaction changes 'conflicted' state, that changes the balance
            // available of the outputs it spends. So force those to be recomputed
            for (const CTxIn& txin : wtx.tx->vin) {
                auto it = mapWallet.find(txin.prevout.hash);
                if (it != mapWallet.end()) {
                    it->second.MarkDirty();
                }
            }
        }
    }
}

void CWallet::SyncTransaction(const CTransactionRef& ptx, const CBlockIndex *pindex, int posInBlock, CAmount amountAssetIn, int nControlN, uint32_t nAssetID) {
    const CTransaction& tx = *ptx;

    if (!AddToWalletIfInvolvingMe(ptx, pindex, posInBlock, true, amountAssetIn, nControlN, nAssetID))
        return; // Not one of ours

    // If a transaction changes 'conflicted' state, that changes the balance
    // available of the outputs it spends. So force those to be
    // recomputed, also:
    for (const CTxIn& txin : tx.vin) {
        auto it = mapWallet.find(txin.prevout.hash);
        if (it != mapWallet.end()) {
            it->second.MarkDirty();
        }
    }
}

/** The wallet's own entries (the validation interface's, and the rescan) run outside any RPC: each owns its reads
 *  (damage.h). The wallet's helpers read a damaged record as "not refused" / "not passed", so this only logs. */
static void NoteWalletDamage(DamageScope& scope, const char* pszWhere)
{
    scope.LogIfDamaged(pszWhere);
}

void CWallet::TransactionAddedToMempool(const CTransactionRef& ptx) {
    DamageScope scope(DamagePath::Wallet);
    {
        LOCK2(cs_main, cs_wallet);
        SyncTransaction(ptx);

        auto it = mapWallet.find(ptx->GetHash());
        if (it != mapWallet.end()) {
            it->second.fInMempool = true;
        }
    }
    NoteWalletDamage(scope, __func__);
}

static bool WalletTokenDischargeRefusedReads(const CTransaction& tx, int nNext, std::string& strWhy);

/** Draft 4 B (D-2026-12-23-3): will the next block refuse tx, a discharge that delivers gold or USD tokens, for good? A
 *  delivery past its demand's token window (token-late: the clock only moves on), or a token input a FREEZE has frozen
 *  since (token-frozen; an UNFREEZE could clear it, but the house pays sooner by rebuilding). The mempool's stale sweep
 *  evicts such a discharge. strWhy: which. */
static bool WalletTokenDischargeRefused(const CTransaction& tx, int nNext, std::string& strWhy)
{
    // Its own scope: a damaged read is not "token-late", so the discharge isn't abandoned (it is retried later).
    DamageScope scope(DamagePath::Wallet);
    const bool fRefused = WalletTokenDischargeRefusedReads(tx, nNext, strWhy);
    if (scope.Damaged()) {
        NoteWalletDamage(scope, __func__);
        return false;
    }
    return fRefused;
}

static bool WalletTokenDischargeRefusedReads(const CTransaction& tx, int nNext, std::string& strWhy)
{
    AssertLockHeld(cs_main);
    if (tx.vIssuedOut.empty())
        return false;
    const auto fnGetCoin = [](const COutPoint& out, Coin& c) { return pcoinsTip->GetCoin(out, c); };
    // Each delivering entry's payout output, choice and demand height, read from its custody coin as consensus reads
    // it (validation_note.cpp, validation_deposit.cpp).
    struct Entry { uint32_t nOut; const DemandTokenChoice* pChoice; uint32_t nDemandHeight; };
    std::vector<Entry> vEntry;
    uint32_t nHouseID = 0;
    NoteRedeem redeem;
    DepositDischarge dc;
    if (tx.nVersion == TRANSACTION_NOTE_VERSION && tx.nNoteOp == NOTE_OP_REDEEM) {
        if (!DecodeNotePayload(tx.vchNotePayload, redeem) || redeem.fPreAuthDischarge != NOTE_DISCHARGE_CHOICE ||
                redeem.vDischargeChoice.size() != redeem.vDischarge.size())
            return false;
        nHouseID = redeem.nHouseID;
        std::map<uint256, uint32_t> mapDemandHeight;   // a custody coin's demand id: its demand's height
        for (const CTxIn& in : tx.vin) {
            Coin coin;
            uint256 id;
            if (fnGetCoin(in.prevout, coin) && coin.fNote && NoteCustodyDemandId(coin.out.scriptPubKey, id))
                mapDemandHeight[id] = NoteDemandHeightOf(coin.nDemandHeight);
        }
        for (size_t k = 0; k < redeem.vDischarge.size(); k++) {
            const auto it = mapDemandHeight.find(redeem.vDischarge[k].demandId);
            const uint32_t nOut = (uint32_t)NoteDischargePayoutVout(k, redeem.fBrassage != 0);
            if (it != mapDemandHeight.end() && FindIssuedOut(tx, nOut))
                vEntry.push_back(Entry{nOut, &redeem.vDischargeChoice[k], it->second});
        }
    } else if (tx.nVersion == TRANSACTION_DEPOSIT_VERSION && tx.nDepositOp == DEPOSIT_OP_DISCHARGE) {
        if (!DecodeDepositPayload(tx.vchDepositPayload, dc) || dc.vChoice.size() != dc.vEntries.size() ||
                dc.vEntries.size() > tx.vin.size())
            return false;
        nHouseID = dc.nHouseID;
        for (size_t i = 0; i < dc.vEntries.size(); i++) {
            Coin coin;
            const uint32_t nOut = (uint32_t)DepositDischargePayoutVout(i, dc.fBrassage != 0);
            if (fnGetCoin(tx.vin[i].prevout, coin) && coin.fDeposit && FindIssuedOut(tx, nOut))
                vEntry.push_back(Entry{nOut, &dc.vChoice[i], NoteDemandHeightOf(coin.nDemandHeight)});
        }
    } else {
        return false;
    }
    for (const Entry& e : vEntry) {
        uint64_t nMg = 0;
        std::string strReject;
        if (!DischargeTokenValueForChecks(tx, e.nOut, nHouseID, *e.pChoice, e.nDemandHeight, nNext, nMg, strReject) &&
                strReject == "token-late") {
            strWhy = strReject;
            return true;
        }
    }
    if (!vEntry.empty() && !DischargeTokenInputsUnfrozenForChecks(tx, fnGetCoin)) {
        strWhy = "token-frozen";
        return true;
    }
    return false;
}

/** Draft 4 B (D-2026-12-23-3): abandon wtx, a discharge this wallet built that delivers tokens, once the next block
 *  refuses it for good (WalletTokenDischargeRefused) and neither it nor an in-wallet descendant is pooled or confirmed:
 *  its token and funding coins are spendable again, and the house's next discharge pays the entry in sECX. */
static void AbandonRefusedTokenDischarge(CWallet* pwallet, const CWalletTx& wtx)
{
    AssertLockHeld(cs_main);
    AssertLockHeld(pwallet->cs_wallet);
    if (!wtx.fFromMe || wtx.isAbandoned() || wtx.tx->vIssuedOut.empty() || wtx.GetDepthInMainChain() != 0 ||
            wtx.InMempool() || mempool.exists(wtx.GetHash()))
        return;
    std::string strWhy;
    if (!WalletTokenDischargeRefused(*wtx.tx, chainActive.Height() + 1, strWhy))
        return;
    // AbandonTransaction's walk: it and every in-wallet descendant, none pooled or confirmed (it asserts so; a
    // descendant's own eviction notice may still be queued). Rare, so a scan of the wallet per generation.
    std::set<uint256> setTodo = {wtx.GetHash()}, setDone;
    while (!setTodo.empty()) {
        const uint256 hash = *setTodo.begin();
        setTodo.erase(setTodo.begin());
        setDone.insert(hash);
        const auto it = pwallet->mapWallet.find(hash);
        if (it == pwallet->mapWallet.end())
            continue;
        if (it->second.GetDepthInMainChain() > 0 || it->second.InMempool() || mempool.exists(hash))
            return;
        for (const std::pair<const uint256, CWalletTx>& item : pwallet->mapWallet) {
            if (setDone.count(item.first))
                continue;
            for (const CTxIn& in : item.second.tx->vin) {
                if (in.prevout.hash == hash) {
                    setTodo.insert(item.first);
                    break;
                }
            }
        }
    }
    if (pwallet->AbandonTransaction(wtx.GetHash()))
        LogPrintf("%s: abandoned token discharge %s (%s at block %d): its coins are spendable again, and the house's next "
                  "discharge pays the entry in sECX\n", __func__, wtx.GetHash().ToString(), strWhy,
                  chainActive.Height() + 1);
}

void CWallet::TransactionRemovedFromMempool(const CTransactionRef &ptx) {
    {
        LOCK(cs_wallet);
        auto it = mapWallet.find(ptx->GetHash());
        if (it == mapWallet.end())
            return;
        it->second.fInMempool = false;
    }
    // Draft 4 B: the stale sweep evicts a token discharge the next block refuses for good; abandon it (the house rebuilds
    // paying sECX) rather than leave its coins spent.
    if (ptx->vIssuedOut.empty())
        return;
    LOCK2(cs_main, cs_wallet);
    auto it = mapWallet.find(ptx->GetHash());
    if (it != mapWallet.end())
        AbandonRefusedTokenDischarge(this, it->second);
}

void CWallet::BlockConnected(const std::map<uint256, BitAssetTransactionData>& mapAssetData, const std::shared_ptr<const CBlock>& pblock, const CBlockIndex *pindex, const std::vector<CTransactionRef>& vtxConflicted) {
    DamageScope scope(DamagePath::Wallet);
    BlockConnectedReads(mapAssetData, pblock, pindex, vtxConflicted);
    NoteWalletDamage(scope, __func__);
}

void CWallet::BlockConnectedReads(const std::map<uint256, BitAssetTransactionData>& mapAssetData, const std::shared_ptr<const CBlock>& pblock, const CBlockIndex *pindex, const std::vector<CTransactionRef>& vtxConflicted) {
    LOCK2(cs_main, cs_wallet);
    // TODO: Temporarily ensure that mempool removals are notified before
    // connected transactions.  This shouldn't matter, but the abandoned
    // state of transactions in our wallet is currently cleared when we
    // receive another notification and there is a race condition where
    // notification of a connected conflict might cause an outside process
    // to abandon a transaction and then have it inadvertently cleared by
    // the notification that the conflicted transaction was evicted.

    for (const CTransactionRef& ptx : vtxConflicted) {
        SyncTransaction(ptx);
        TransactionRemovedFromMempool(ptx);
    }
    for (size_t i = 0; i < pblock->vtx.size(); i++) {
        SyncTransaction(pblock->vtx[i], pindex, i);
        TransactionRemovedFromMempool(pblock->vtx[i]);
    }
    // Only once caught up: notifications are queued, and behind the tip a demand or a discharge in a block not yet
    // processed here looks unconfirmed. The tip's own notification follows and runs these.
    if (pindex == chainActive.Tip()) {
        AbandonUnconfirmableDemands();
        // Draft 4 B: a token discharge the next block refuses for good that is in no mempool (a restart, a resend
        // refused): abandoned as the stale sweep's eviction abandons one (TransactionRemovedFromMempool).
        std::vector<uint256> vDischarge;
        for (const std::pair<const uint256, CWalletTx>& item : mapWallet) {
            const CTransaction& tx = *item.second.tx;
            if (!tx.vIssuedOut.empty() && item.second.fFromMe && !item.second.isAbandoned() &&
                    ((tx.nVersion == TRANSACTION_NOTE_VERSION && tx.nNoteOp == NOTE_OP_REDEEM) ||
                     (tx.nVersion == TRANSACTION_DEPOSIT_VERSION && tx.nDepositOp == DEPOSIT_OP_DISCHARGE)))
                vDischarge.push_back(item.first);
        }
        for (const uint256& hash : vDischarge) {
            const auto it = mapWallet.find(hash);
            if (it != mapWallet.end())
                AbandonRefusedTokenDischarge(this, it->second);
        }
    }

    m_last_block_processed = pindex;
}

/** Why demand tx (a note or deposit DEMAND) can never confirm from block nNext on, or "" if it may, as consensus's refusal:
 *  "...-expired", past its window (D-2026-12-23-9); or "...-choice-token" / "...-choice-young", a token its choice names
 *  left the house's charter or came back to it young (draft 4 A), which no one can cure within any demand's window (a
 *  re-added entry is young for 30 days). Not "no-usd-rate": the house can post a USD bid again. */
static std::string DemandUnconfirmableReason(const CTransaction& tx, int nNext)
{
    uint32_t nHouse = 0, nBid = 0;
    DemandTokenChoice choice;
    std::string strPrefix;
    if (tx.nVersion == TRANSACTION_NOTE_VERSION && tx.nNoteOp == NOTE_OP_DEMAND) {
        NoteDemand d;
        if (!DecodeNotePayload(tx.vchNotePayload, d))
            return "";
        nHouse = d.nHouseID;
        nBid = d.nBidHeight;
        if (NoteDemandModeHasChoice(d.fPreAuth))
            choice = d.choice;
        strPrefix = "bad-note-demand-";
    } else if (tx.nVersion == TRANSACTION_DEPOSIT_VERSION && tx.nDepositOp == DEPOSIT_OP_DEMAND) {
        DepositDemand d;
        if (!DecodeDepositPayload(tx.vchDepositPayload, d))
            return "";
        nHouse = d.nHouseID;
        nBid = d.nBidHeight;
        choice = d.choice;
        strPrefix = "bad-deposit-demand-";
    } else {
        return "";
    }
    if (DemandBidWindowPassed(nBid, nNext))
        return strPrefix + "expired";
    std::string strReject;
    if (choice.IsSet() && NativeTokensOn(nNext) && !DemandChoiceAllowedForChecks(ReadView::BlockStart, nHouse, choice, nNext, strReject) &&
            (strReject == "token" || strReject == "young"))
        return strPrefix + "choice-" + strReject;
    return "";
}

void CWallet::AbandonUnconfirmableDemands()
{
    // A demand in no block of the active chain that consensus would refuse at the next block for a reason no one can cure
    // (DemandUnconfirmableReason: past its window, D-2026-12-23-9, or a token its choice names gone from the charter or
    // young again, draft 4 A) is a lasting refusal: abandon it, and the notes or the receipt it spends are spendable
    // again. That covers a demand a reorg took out of a block onto a chain where it can't confirm. If a block holding it
    // comes back, AddToWallet takes it back. Left alone while it or any in-wallet descendant is pooled or confirmed
    // (AbandonTransaction asserts none is; the stale sweep evicts such a demand before its block's notification, so this
    // is a lag at most), for the resend's refusal list or the next block.
    AssertLockHeld(cs_main);
    AssertLockHeld(cs_wallet);
    const int nNext = chainActive.Height() + 1;
    std::vector<std::pair<uint256, std::string>> vDead;
    for (const std::pair<const uint256, CWalletTx>& item : mapWallet) {
        const CWalletTx& wtx = item.second;
        const CTransaction& tx = *wtx.tx;
        if (!((tx.nVersion == TRANSACTION_NOTE_VERSION && tx.nNoteOp == NOTE_OP_DEMAND) ||
              (tx.nVersion == TRANSACTION_DEPOSIT_VERSION && tx.nDepositOp == DEPOSIT_OP_DEMAND)))
            continue;
        if (wtx.isAbandoned() || wtx.GetDepthInMainChain() != 0)
            continue;
        const std::string strReason = DemandUnconfirmableReason(tx, nNext);
        if (strReason.empty())
            continue;
        // It and every in-wallet descendant: none pooled or confirmed (AbandonTransaction's walk)
        bool fBusy = false;
        std::set<uint256> setTodo = {item.first}, setDone;
        while (!setTodo.empty() && !fBusy) {
            const uint256 hash = *setTodo.begin();
            setTodo.erase(setTodo.begin());
            setDone.insert(hash);
            const auto it = mapWallet.find(hash);
            if (it == mapWallet.end())
                continue;
            if (it->second.GetDepthInMainChain() > 0 || it->second.InMempool() || mempool.exists(hash)) {
                fBusy = true;
                break;
            }
            for (auto iter = mapTxSpends.lower_bound(COutPoint(hash, 0)); iter != mapTxSpends.end() && iter->first.hash == hash; ++iter)
                if (!setDone.count(iter->second))
                    setTodo.insert(iter->second);
        }
        if (!fBusy)
            vDead.emplace_back(item.first, strReason);
    }
    for (const auto& e : vDead) {
        if (AbandonTransaction(e.first))
            LogPrintf("%s: abandoned demand %s and its in-wallet descendants: consensus refuses it from block %d on (%s); "
                      "the notes or receipt it spent are spendable again\n", __func__, e.first.ToString(), nNext, e.second);
    }
}

void CWallet::BlockDisconnected(const std::shared_ptr<const CBlock>& pblock) {
    DamageScope scope(DamagePath::Wallet);
    {
        LOCK2(cs_main, cs_wallet);

        for (const CTransactionRef& ptx : pblock->vtx) {
            SyncTransaction(ptx);
        }
    }
    NoteWalletDamage(scope, __func__);
}

// Called once per command, by the RPC before it takes LOCK2(cs_main, cs_wallet), never by the builders it calls: a
// builder runs under its RPC's LOCK2 (or under another builder's), and waiting on the validation queue with cs_main
// held freezes the node, since the queued BlockConnected needs that lock. A command whose RPC takes no lock still
// syncs at its entry.
void CWallet::BlockUntilSyncedToCurrentChain() {
    AssertLockNotHeld(cs_main);
    AssertLockNotHeld(cs_wallet);

    {
        // Skip the queue-draining stuff if we know we're caught up with
        // chainActive.Tip()...
        // We could also take cs_wallet here, and call m_last_block_processed
        // protected by cs_wallet instead of cs_main, but as long as we need
        // cs_main here anyway, its easier to just call it cs_main-protected.
        LOCK(cs_main);
        const CBlockIndex* initialChainTip = chainActive.Tip();

        if (m_last_block_processed->GetAncestor(initialChainTip->nHeight) == initialChainTip) {
            return;
        }
    }

    // ...otherwise put a callback in the validation interface queue and wait
    // for the queue to drain enough to execute it (indicating we are caught up
    // at least with the time we entered this function).
    SyncWithValidationInterfaceQueue();
}


isminetype CWallet::IsMine(const CTxIn &txin) const
{
    {
        LOCK(cs_wallet);
        std::map<uint256, CWalletTx>::const_iterator mi = mapWallet.find(txin.prevout.hash);
        if (mi != mapWallet.end())
        {
            const CWalletTx& prev = (*mi).second;
            if (txin.prevout.n < prev.tx->vout.size())
                return IsMine(prev.tx->vout[txin.prevout.n]);
        }
    }
    return ISMINE_NO;
}

// Note that this function doesn't distinguish between a 0-valued input,
// and a not-"is mine" (according to the filter) input.
CAmount CWallet::GetDebit(const CTxIn &txin, const isminefilter& filter) const
{
    {
        LOCK(cs_wallet);
        std::map<uint256, CWalletTx>::const_iterator mi = mapWallet.find(txin.prevout.hash);
        if (mi != mapWallet.end())
        {
            const CWalletTx& prev = (*mi).second;
            if (txin.prevout.n < prev.tx->vout.size())
                if (IsMine(prev.tx->vout[txin.prevout.n]) & filter)
                    return prev.tx->vout[txin.prevout.n].nValue;
        }
    }
    return 0;
}

isminetype CWallet::IsMine(const CTxOut& txout) const
{
    return ::IsMine(*this, txout.scriptPubKey);
}

CAmount CWallet::GetCredit(const CTxOut& txout, const isminefilter& filter) const
{
    // No wallet output can be out of range: consensus rejects BitAssets' v10
    // supply outputs above MAX_MONEY, and CheckTransaction holds every output
    // to MoneyRange.
    if (!MoneyRange(txout.nValue))
        throw std::runtime_error(std::string(__func__) + ": value out of range");
    return ((IsMine(txout) & filter) ? txout.nValue : 0);
}

bool CWallet::IsChange(const CTxOut& txout) const
{
    // TODO: fix handling of 'change' outputs. The assumption is that any
    // payment to a script that is ours, but is not in the address book
    // is change. That assumption is likely to break when we implement multisignature
    // wallets that return change back into a multi-signature-protected address;
    // a better way of identifying which outputs are 'the send' and which are
    // 'the change' will need to be implemented (maybe extend CWalletTx to remember
    // which output, if any, was change).
    if (::IsMine(*this, txout.scriptPubKey))
    {
        CTxDestination address;
        if (!ExtractDestination(txout.scriptPubKey, address))
            return true;

        LOCK(cs_wallet);
        if (!mapAddressBook.count(address))
            return true;
    }
    return false;
}

CAmount CWallet::GetChange(const CTxOut& txout) const
{
    if (!MoneyRange(txout.nValue))
        throw std::runtime_error(std::string(__func__) + ": value out of range");
    return (IsChange(txout) ? txout.nValue : 0);
}

bool CWallet::IsMine(const CTransaction& tx) const
{
    for (const CTxOut& txout : tx.vout)
        if (IsMine(txout))
            return true;
    return false;
}

bool CWallet::IsFromMe(const CTransaction& tx) const
{
    return (GetDebit(tx, ISMINE_ALL) > 0);
}

CAmount CWallet::GetDebit(const CTransaction& tx, const isminefilter& filter) const
{
    CAmount nDebit = 0;
    for (const CTxIn& txin : tx.vin)
    {
        nDebit += GetDebit(txin, filter);
        if (!MoneyRange(nDebit))
            throw std::runtime_error(std::string(__func__) + ": value out of range");
    }
    return nDebit;
}

bool CWallet::IsAllFromMe(const CTransaction& tx, const isminefilter& filter) const
{
    LOCK(cs_wallet);

    for (const CTxIn& txin : tx.vin)
    {
        auto mi = mapWallet.find(txin.prevout.hash);
        if (mi == mapWallet.end())
            return false; // any unknown inputs can't be from us

        const CWalletTx& prev = (*mi).second;

        if (txin.prevout.n >= prev.tx->vout.size())
            return false; // invalid input!

        if (!(IsMine(prev.tx->vout[txin.prevout.n]) & filter))
            return false;
    }
    return true;
}

CAmount CWallet::GetCredit(const CTransaction& tx, const isminefilter& filter) const
{
    CAmount nCredit = 0;
    for (const CTxOut& txout : tx.vout)
    {
        nCredit += GetCredit(txout, filter);
        if (!MoneyRange(nCredit))
            throw std::runtime_error(std::string(__func__) + ": value out of range");
    }
    return nCredit;
}

CAmount CWallet::GetChange(const CTransaction& tx) const
{
    CAmount nChange = 0;
    for (const CTxOut& txout : tx.vout)
    {
        nChange += GetChange(txout);
        if (!MoneyRange(nChange))
            throw std::runtime_error(std::string(__func__) + ": value out of range");
    }
    return nChange;
}

CPubKey CWallet::GenerateNewHDMasterKey()
{
    CKey key;
    key.MakeNewKey(true);
    return DeriveNewSeed(key);
}

CPubKey CWallet::DeriveNewSeed(const CKey& key)
{
    int64_t nCreationTime = GetTime();
    CKeyMetadata metadata(nCreationTime);

    // calculate the pubkey
    CPubKey pubkey = key.GetPubKey();
    assert(key.VerifyPubKey(pubkey));

    // set the hd keypath to "m" -> Master, refers the masterkeyid to itself
    metadata.hdKeypath     = "m";
    metadata.hdMasterKeyID = pubkey.GetID();

    {
        LOCK(cs_wallet);

        // mem store the metadata
        mapKeyMetadata[pubkey.GetID()] = metadata;

        // write the key&metadata to the database
        if (!AddKeyPubKey(key, pubkey))
            throw std::runtime_error(std::string(__func__) + ": AddKeyPubKey failed");
    }

    return pubkey;
}

bool CWallet::SetHDMasterKey(const CPubKey& pubkey)
{
    LOCK(cs_wallet);
    // store the keyid (hash160) together with
    // the child index counter in the database
    // as a hdchain object
    CHDChain newHdChain;
    newHdChain.nVersion = CanSupportFeature(FEATURE_HD_SPLIT) ? CHDChain::VERSION_HD_CHAIN_SPLIT : CHDChain::VERSION_HD_BASE;
    newHdChain.masterKeyID = pubkey.GetID();
    SetHDChain(newHdChain, false);

    return true;
}

bool CWallet::SetHDChain(const CHDChain& chain, bool memonly)
{
    LOCK(cs_wallet);
    if (!memonly && !CWalletDB(*dbw).WriteHDChain(chain))
        throw std::runtime_error(std::string(__func__) + ": writing chain failed");

    hdChain = chain;
    return true;
}

bool CWallet::IsHDEnabled() const
{
    return !hdChain.masterKeyID.IsNull();
}

int64_t CWalletTx::GetTxTime() const
{
    int64_t n = nTimeSmart;
    return n ? n : nTimeReceived;
}

void CWalletTx::GetAmounts(std::list<COutputEntry>& listReceived,
                           std::list<COutputEntry>& listSent, CAmount& nFee, std::string& strSentAccount, const isminefilter& filter) const
{
    nFee = 0;
    listReceived.clear();
    listSent.clear();
    strSentAccount = strFromAccount;

    // Compute fee:
    CAmount nDebit = GetDebit(filter);
    if (nDebit > 0) // debit>0 means we signed/sent this transaction
    {
        CAmount nValueOut = tx->GetValueOut();
        nFee = nDebit - nValueOut;
    }

    // Sent/received.
    for (unsigned int i = 0; i < tx->vout.size(); ++i)
    {
        const CTxOut& txout = tx->vout[i];
        isminetype fIsMine = pwallet->IsMine(txout);
        // Only need to handle txouts if AT LEAST one of these is true:
        //   1) they debit from us (sent)
        //   2) the output is to us (received)
        if (nDebit > 0)
        {
            // Don't report 'change' txouts
            if (pwallet->IsChange(txout))
                continue;
        }
        else if (!(fIsMine & filter))
            continue;

        // In either case, we need to get the destination address
        CTxDestination address;

        if (!ExtractDestination(txout.scriptPubKey, address) && !txout.scriptPubKey.IsUnspendable())
        {
            LogPrintf("CWalletTx::GetAmounts: Unknown transaction type found, txid %s\n",
                     this->GetHash().ToString());
            address = CNoDestination();
        }

        COutputEntry output = {address, txout.nValue, (int)i};

        // If we are debited by the transaction, add the output as a "sent" entry
        if (nDebit > 0)
            listSent.push_back(output);

        // If we are receiving the output, add it as a "received" entry
        if (fIsMine & filter)
            listReceived.push_back(output);
    }

}

/**
 * Scan active chain for relevant transactions after importing keys. This should
 * be called whenever new keys are added to the wallet, with the oldest key
 * creation time.
 *
 * @return Earliest timestamp that could be successfully scanned from. Timestamp
 * returned will be higher than startTime if relevant blocks could not be read.
 */
int64_t CWallet::RescanFromTime(int64_t startTime, const WalletRescanReserver& reserver, bool update)
{
    // Find starting block. May be null if nCreateTime is greater than the
    // highest blockchain timestamp, in which case there is nothing that needs
    // to be scanned.
    CBlockIndex* startBlock = nullptr;
    {
        LOCK(cs_main);
        startBlock = chainActive.FindEarliestAtLeast(startTime - TIMESTAMP_WINDOW);
        LogPrintf("%s: Rescanning last %i blocks\n", __func__, startBlock ? chainActive.Height() - startBlock->nHeight + 1 : 0);
    }

    if (startBlock) {
        const CBlockIndex* const failedBlock = ScanForWalletTransactions(startBlock, nullptr, reserver, update);
        if (failedBlock) {
            return failedBlock->GetBlockTimeMax() + TIMESTAMP_WINDOW + 1;
        }
    }
    return startTime;
}

/**
 * Scan the block chain (starting in pindexStart) for transactions
 * from or to us. If fUpdate is true, found transactions that already
 * exist in the wallet will be updated.
 *
 * Returns null if scan was successful. Otherwise, if a complete rescan was not
 * possible (due to pruning or corruption), returns pointer to the most recent
 * block that could not be scanned.
 *
 * If pindexStop is not a nullptr, the scan will stop at the block-index
 * defined by pindexStop
 *
 * Caller needs to make sure pindexStop (and the optional pindexStart) are on
 * the main chain after to the addition of any new keys you want to detect
 * transactions for.
 */
CBlockIndex* CWallet::ScanForWalletTransactions(CBlockIndex* pindexStart, CBlockIndex* pindexStop, const WalletRescanReserver &reserver, bool fUpdate)
{
    DamageScope scope(DamagePath::Wallet);   // the rescan's reads, at load or from an RPC: kept, as the wallet's entries
    int64_t nNow = GetTime();
    const CChainParams& chainParams = Params();

    assert(reserver.isReserved());
    if (pindexStop) {
        assert(pindexStop->nHeight >= pindexStart->nHeight);
    }

    CBlockIndex* pindex = pindexStart;
    CBlockIndex* ret = nullptr;
    {
        fAbortRescan = false;
        ShowProgress(_("Rescanning..."), 0); // show rescan progress in GUI as dialog or on splashscreen, if -rescan on startup
        CBlockIndex* tip = nullptr;
        double dProgressStart;
        double dProgressTip;
        {
            LOCK(cs_main);
            tip = chainActive.Tip();
            dProgressStart = GuessVerificationProgress(chainParams.TxData(), pindex);
            dProgressTip = GuessVerificationProgress(chainParams.TxData(), tip);
        }
        double gvp = dProgressStart;
        while (pindex && !fAbortRescan)
        {
            if (pindex->nHeight % 100 == 0 && dProgressTip - dProgressStart > 0.0) {
                ShowProgress(_("Rescanning..."), std::max(1, std::min(99, (int)((gvp - dProgressStart) / (dProgressTip - dProgressStart) * 100))));
            }
            if (GetTime() >= nNow + 60) {
                nNow = GetTime();
                LogPrintf("Still rescanning. At block %d. Progress=%f\n", pindex->nHeight, gvp);
            }

            CBlock block;
            if (ReadBlockFromDisk(block, pindex, Params().GetConsensus())) {
                LOCK2(cs_main, cs_wallet);
                if (pindex && !chainActive.Contains(pindex)) {
                    // Abort scan if current block is no longer active, to prevent
                    // marking transactions as coming from the wrong block.
                    ret = pindex;
                    break;
                }
                for (size_t posInBlock = 0; posInBlock < block.vtx.size(); ++posInBlock) {
                    AddToWalletIfInvolvingMe(block.vtx[posInBlock], pindex, posInBlock, fUpdate);
                }
            } else {
                ret = pindex;
            }
            if (pindex == pindexStop) {
                break;
            }
            {
                LOCK(cs_main);
                pindex = chainActive.Next(pindex);
                gvp = GuessVerificationProgress(chainParams.TxData(), pindex);
                if (tip != chainActive.Tip()) {
                    tip = chainActive.Tip();
                    // in case the tip has changed, update progress max
                    dProgressTip = GuessVerificationProgress(chainParams.TxData(), tip);
                }
            }
        }
        if (pindex && fAbortRescan) {
            LogPrintf("Rescan aborted at block %d. Progress=%f\n", pindex->nHeight, gvp);
        }
        ShowProgress(_("Rescanning..."), 100); // hide progress dialog in GUI
    }
    NoteWalletDamage(scope, __func__);
    return ret;
}

/** The wallet's table of the reasons the node gives when it refuses a tx: every reason literal in src/, consensus/
 *  and policy/ (validation*.cpp, tx_verify.cpp, issued*.cpp, house.cpp, note.cpp, bill.cpp, policy.cpp and the rest),
 *  each classed for a pending FreeBank op as lasting (it can never confirm on this branch) or curable (keep it pending
 *  and resend). One table, so a reason can't fall between two lists: test/refactor/refusal_table_check.py reads the
 *  sources and fails while a reason is in neither list, in both, or listed but no longer in the sources (it reads
 *  these two arrays as written: keep each a plain list of literals). Composed reasons are listed whole:
 *  VerifyReserveProofs' "<prefix>-<suffix>" (HouseTokenCoinCountable's suffixes too), BoundHouseRate's and
 *  BoundDischargeRate's "<prefix>-no-rate" and "<prefix>-rate", "bad-bill-<op>-<suffix>", "bad-house-close-",
 *  "bad-house-settle-" or "bad-house-winddown-" with HouseTxSpendsEveryLiveEscrow's reason, "bad-note-demand-" or
 *  "bad-deposit-demand-" with DemandBidHeightRefusal's, "bad-note-demand-choice-" or "bad-deposit-demand-choice-" with
 *  DemandChoiceAllowedForChecks', "bad-note-redeem-discharge-" or "bad-deposit-discharge-" with
 *  DischargeTokenValueForChecks', and UsdRateReject's "bad-house-rate-usd-<suffix>" for each of ApplyHouseRatePost's.
 *  A reason built with strprintf (the script-verify-flag failures, which carry the script error) is in neither: a
 *  reason the table doesn't know keeps the op.
 *  Lasting includes a state only a reorg undoes, and a prior a later op can move back (ABA, a settle's priors: MINT
 *  then REDEEM). Abandoning is still right: it cancels nothing on chain, the op still needs its inputs unspent (and a
 *  round every signature), and an abandoned tx that confirms anyway is taken back into the wallet. A participant who
 *  wants it dead for certain spends one of its inputs (for a round, one presented note). */
static const char* const LASTING_REFUSALS[] = {
    // ---- The op's own bytes, or the coins it spends, which no block, clock or mempool changes: CheckTransaction
    // and the payload decoders; CheckTxInputs' checks of the spent coins' tags, values and scripts (a coin never
    // changes, and the mempool refuses a spend of a pooled credit output before these: unconfirmed-credit-parent,
    // unconfirmed-stamp-parent); signatures over the op. The wallet checked the op when it made it, so one of these
    // means a rule changed under it (a version retired, a fork height passed) or a wallet fault: it never passes.
    // txns
    "bad-txns-coin-form", "bad-txns-family-output-fund", "bad-txns-family-output-untagged", "bad-txns-fee-outofrange",
    "bad-txns-in-belowout", "bad-txns-inputs-duplicate", "bad-txns-inputvalues-outofrange", "bad-txns-optrue-scriptsig",
    "bad-txns-oversize", "bad-txns-prevout-null", "bad-txns-spend-bill-coin",
    "bad-txns-spend-custody",
    "bad-txns-spend-deposit-coin", "bad-txns-spend-house-coin", "bad-txns-spend-lp-coin", "bad-txns-spend-mutual-fund",
    "bad-txns-spend-note-coin", "bad-txns-spend-pool-coin", "bad-txns-spend-pool-custody",
    "bad-txns-txouttotal-toolarge", "bad-txns-version-retired", "bad-txns-vin-empty", "bad-txns-vout-empty",
    "bad-txns-vout-negative", "bad-txns-vout-toolarge",
    // house
    "bad-house-admit-approvers", "bad-house-admit-escrow", "bad-house-admit-new-sig", "bad-house-admit-payload",
    "bad-house-admit-pubkey", "bad-house-admit-vout", "bad-house-attest-amount", "bad-house-attest-approvers",
    "bad-house-attest-dup-outpoint", "bad-house-attest-outpoint", "bad-house-attest-payload",
    "bad-house-attest-proof-count", "bad-house-attest-proof-pubkey", "bad-house-attest-schema",
    "bad-house-attest-spends-reserve", "bad-house-attest-sum", "bad-house-charter-add", "bad-house-charter-approvers",
    "bad-house-charter-index-op", "bad-house-charter-kind", "bad-house-charter-payload", "bad-house-charter-units",
    "bad-house-close-payload", "bad-house-colored-input", "bad-house-defer-approvers", "bad-house-defer-lock-script",
    "bad-house-defer-payload", "bad-house-defer-stray-escrow", "bad-house-defer-vout", "bad-house-exit-approvers",
    "bad-house-exit-noauth", "bad-house-exit-payload", "bad-house-exit-sig", "bad-house-exit-twoauth",
    "bad-house-input-id-mismatch", "bad-house-inputs-mixed", "bad-house-member-already", "bad-house-member-approvers",
    "bad-house-member-cap", "bad-house-member-count", "bad-house-member-dup-key", "bad-house-member-house",
    "bad-house-member-not-active", "bad-house-member-op", "bad-house-member-op-route", "bad-house-member-payload",
    "bad-house-members-only-script", "bad-house-merge-annex", "bad-house-merge-inputs", "bad-house-merge-output",
    "bad-house-merge-payload", "bad-house-merge-stray-escrow", "bad-house-merge-sum", "bad-house-merge-tagged-input",
    "bad-house-merge-vout", "bad-house-op", "bad-house-op-retired", "bad-house-op-spends-escrow",
    "bad-house-payload-oversize", "bad-house-rate-approvers", "bad-house-rate-kind", "bad-house-rate-payload",
    "bad-house-rate-post", "bad-house-rate-setkey", "bad-house-rate-spread", "bad-house-rate-units",
    "bad-house-reclaim-inputs", "bad-house-reclaim-payload", "bad-house-reclaim-sig", "bad-house-redeem-only",
    "bad-house-register-classid", "bad-house-register-denom", "bad-house-register-dup-key",
    "bad-house-register-escrow", "bad-house-register-flags", "bad-house-register-multi-size",
    "bad-house-register-multi-threshold", "bad-house-register-parallel-arrays", "bad-house-register-partner-count",
    "bad-house-register-payload", "bad-house-register-pledge", "bad-house-register-pubkey",
    "bad-house-register-redemptionpk", "bad-house-register-sig", "bad-house-register-solo-shape",
    "bad-house-register-threshold", "bad-house-register-threshold-too-high", "bad-house-register-tier",
    "bad-house-register-vout-size", "bad-house-release-approvers", "bad-house-release-inputs",
    "bad-house-release-payload", "bad-house-release-stray-escrow", "bad-house-renew-retired", "bad-house-topup-escrow",
    "bad-house-topup-payload", "bad-house-topup-sig", "bad-house-topup-vout", "bad-house-winddown-approvers",
    "bad-house-winddown-payload",
    // D-2026-12-23-3: the vault op's shape; a USD POST's spread; a proof set's distinct tokens past the charter's
    // maximum (fixed by the coins it names; unreachable, as each must be a live charter entry)
    "bad-house-attest-token-count", "bad-house-rate-usd-spread", "bad-house-vault-add", "bad-house-vault-approvers",
    "bad-house-vault-kind", "bad-house-vault-payload", "bad-house-vault-remove", "bad-house-vault-units",
    // note
    "bad-note-claim-auth", "bad-note-claim-escrow-inflation", "bad-note-claim-escrow-mismatch",
    "bad-note-claim-escrow-script", "bad-note-claim-flag", "bad-note-claim-inputs", "bad-note-claim-payload",
    "bad-note-claim-sig", "bad-note-claim-stray-escrow", "bad-note-claim-vout", "bad-note-colored-input",
    // D-2026-12-24-4, a failed-house claim registration: its payload, burn and outputs, the coins it burns, its fee
    // floor and its signature
    "bad-claim-register-auth", "bad-claim-register-burn", "bad-claim-register-fee", "bad-claim-register-fee-floor",
    "bad-claim-register-inputs", "bad-claim-register-output", "bad-claim-register-payload", "bad-claim-register-payout",
    "bad-claim-register-relayer-script", "bad-claim-register-sig", "bad-claim-register-units",
    // D-2026-12-24-4, a failed-house COLLECT: its payload and entries, the escrow it spends and returns
    "bad-note-collect-duplicate", "bad-note-collect-escrow-inflation", "bad-note-collect-escrow-mismatch",
    "bad-note-collect-escrow-script", "bad-note-collect-other-escrow", "bad-note-collect-payload",
    "bad-note-collect-shape", "bad-note-collect-spends-note", "bad-note-collect-stray-escrow",
    "bad-note-demand-already-demanded", "bad-note-demand-auth", "bad-note-demand-conservation",
    "bad-note-demand-custody-script", "bad-note-demand-flag", "bad-note-demand-inputs", "bad-note-demand-payload",
    "bad-note-demand-preauth-script", "bad-note-demand-preauth-script-escrow",
    "bad-note-demand-preauth-script-unpayable", "bad-note-demand-preauth-sig", "bad-note-demand-preauth-sig-invalid",
    "bad-note-demand-preauth-unexpected", "bad-note-demand-prior-unexpected", "bad-note-demand-sig",
    "bad-note-demand-units", "bad-note-demand-upgrade-height", "bad-note-demand-upgrade-mode",
    "bad-note-demand-upgrade-prior", "bad-note-input-house-mismatch", "bad-note-input-not-holder",
    // D-2026-12-23-9: a demand past its window S + 11 (heights only grow), and one without S once the switch is on (signed
    // before it, unconfirmed when it came). AbandonUnconfirmableDemands usually frees the notes first.
    "bad-note-demand-expired", "bad-deposit-demand-expired", "bad-note-demand-no-bid-height",
    "bad-deposit-demand-no-bid-height",
    "bad-note-inputs-mixed-demand", "bad-note-inputs-mixed-house", "bad-note-lock-approvers", "bad-note-lock-auth",
    "bad-note-lock-change-not-holder", "bad-note-lock-change-units", "bad-note-lock-conservation",
    "bad-note-lock-demanded", "bad-note-lock-inputs", "bad-note-lock-payload", "bad-note-lock-sig",
    "bad-note-lock-units", "bad-note-mint-approvers", "bad-note-mint-payload", "bad-note-mint-reserve-count",
    "bad-note-mint-reserve-dup", "bad-note-mint-reserve-dup-outpoint", "bad-note-mint-reserve-pubkey",
    "bad-note-mint-reserve-sig", "bad-note-mint-reserve-spends-reserve", "bad-note-mint-spends-note",
    "bad-note-mint-units", "bad-note-op", "bad-note-op-spends-escrow", "bad-note-output-script",
    "bad-note-output-value", "bad-note-payload-oversize", "bad-note-protest-already", "bad-note-protest-auth",
    "bad-note-protest-conservation", "bad-note-protest-custody-script", "bad-note-protest-inputs",
    "bad-note-protest-mixed-demand", "bad-note-protest-not-preauth", "bad-note-protest-payload",
    "bad-note-protest-sig", "bad-note-protest-tag", "bad-note-protest-tag-mismatch", "bad-note-protest-units",
    "bad-note-redeem-auth", "bad-note-redeem-brassage-script", "bad-note-redeem-discharge-count",
    "bad-note-redeem-discharge-custody", "bad-note-redeem-discharge-entry-unused", "bad-note-redeem-discharge-flag",
    "bad-note-redeem-discharge-house-auth", "bad-note-redeem-discharge-mixed-demand",
    "bad-note-redeem-discharge-not-preauth", "bad-note-redeem-discharge-order",
    "bad-note-redeem-discharge-payout-script", "bad-note-redeem-discharge-script", "bad-note-redeem-discharge-sig",
    "bad-note-redeem-discharge-sig-invalid", "bad-note-redeem-discharge-sum", "bad-note-redeem-discharge-unexpected",
    "bad-note-redeem-discharge-units", "bad-note-redeem-flag", "bad-note-redeem-inputs", "bad-note-redeem-payload",
    "bad-note-redeem-sig", "bad-note-redeem-spends-escrow", "bad-note-redeem-stray-escrow", "bad-note-redeem-vout",
    "bad-note-swap-claim-escrow-script", "bad-note-swap-claim-inputs", "bad-note-swap-claim-payload",
    "bad-note-swap-claim-stray-escrow", "bad-note-swap-demanded", "bad-note-swap-done-payload",
    "bad-note-swap-expire-payload", "bad-note-swap-inputs", "bad-note-swap-pay-payload", "bad-note-swap-payload",
    "bad-note-swap-payout-script", "bad-note-swap-preimage", "bad-note-swap-protest-payload", "bad-note-swap-sig",
    "bad-note-swap-spends-escrow", "bad-note-swap-stray-escrow", "bad-note-transfer-auth",
    "bad-note-transfer-conservation", "bad-note-transfer-demand-mismatch", "bad-note-transfer-inputs",
    "bad-note-transfer-payload", "bad-note-transfer-preauth", "bad-note-transfer-sig", "bad-note-transfer-units",
    "bad-note-units-count", "bad-note-units-overflow", "bad-note-unlock-approvers", "bad-note-unlock-payload",
    "bad-note-unlock-spends-note", "bad-note-unlock-units", "bad-note-vout-size",
    // D-2026-12-23-3: a token choice's shape and the 10 g minimum; as the house's -token-count
    "bad-note-demand-choice", "bad-note-demand-choice-small", "bad-note-mint-reserve-token-count",
    "bad-note-redeem-discharge-choice",
    // bill
    "bad-bill-asset-input", "bad-bill-claim-inputs", "bad-bill-claim-payload", "bad-bill-discount-approver-shape",
    "bad-bill-discount-custody-shape", "bad-bill-discount-fee", "bad-bill-discount-ids", "bad-bill-discount-inputs",
    "bad-bill-discount-link-shape", "bad-bill-discount-maturity", "bad-bill-discount-no-expiry",
    "bad-bill-discount-note-out", "bad-bill-discount-payload", "bad-bill-discount-price-range",
    "bad-bill-discount-proofs-shape", "bad-bill-discount-reserve-dup-outpoint",
    "bad-bill-discount-reserve-spends-reserve", "bad-bill-discount-self-purchase",
    "bad-bill-discount-seller-side-payment", "bad-bill-discount-seller-sig", "bad-bill-discount-sig-encoding",
    "bad-bill-discount-title-out", "bad-bill-discount-units", "bad-bill-discount-vout-size", "bad-bill-endorse-fee",
    "bad-bill-endorse-inputs", "bad-bill-endorse-payload", "bad-bill-endorse-pubkey", "bad-bill-endorse-title",
    "bad-bill-endorse-vout-size", "bad-bill-hclaim-approver-shape", "bad-bill-hclaim-fields", "bad-bill-hclaim-inputs",
    "bad-bill-hclaim-payload", "bad-bill-hclaim-sig-encoding", "bad-bill-hclaimescrow-fields",
    "bad-bill-hclaimescrow-inputs", "bad-bill-hclaimescrow-payload", "bad-bill-hclaimescrow-payment",
    "bad-bill-hclaimescrow-stray-escrow", "bad-bill-hclaimescrow-vout", "bad-bill-hretire-fields",
    "bad-bill-hretire-inputs", "bad-bill-hretire-payload", "bad-bill-hretire-payment", "bad-bill-hretire-sig",
    "bad-bill-hretire-sig-encoding", "bad-bill-hretireescrow-burn-mismatch", "bad-bill-hretireescrow-fields",
    "bad-bill-hretireescrow-inputs", "bad-bill-hretireescrow-payload", "bad-bill-hretireescrow-payment",
    "bad-bill-hretireescrow-sig", "bad-bill-hretireescrow-sig-encoding", "bad-bill-hretireescrow-stray-escrow",
    "bad-bill-hretireescrow-units", "bad-bill-hretireescrow-vout", "bad-bill-hretirenotes-burn-mismatch",
    "bad-bill-hretirenotes-demanded", "bad-bill-hretirenotes-fields", "bad-bill-hretirenotes-inputs",
    "bad-bill-hretirenotes-issuer", "bad-bill-hretirenotes-payload", "bad-bill-hretirenotes-payment",
    "bad-bill-hretirenotes-sig", "bad-bill-hretirenotes-sig-encoding", "bad-bill-hretirenotes-tagged-input",
    "bad-bill-hretirenotes-units", "bad-bill-hretirenotes-units-overflow", "bad-bill-input-id-mismatch",
    "bad-bill-inputs-mixed", "bad-bill-issue-acceptor-sig", "bad-bill-issue-amount", "bad-bill-issue-body",
    "bad-bill-issue-drawer-sig", "bad-bill-issue-escrow", "bad-bill-issue-grace", "bad-bill-issue-inputs",
    "bad-bill-issue-maturity", "bad-bill-issue-payload", "bad-bill-issue-pubkey", "bad-bill-issue-title",
    "bad-bill-issue-vout-size", "bad-bill-op", "bad-bill-payload-oversize", "bad-bill-recourse-fields",
    "bad-bill-recourse-inputs", "bad-bill-recourse-no-deficiency", "bad-bill-recourse-payer-sig",
    "bad-bill-recourse-payload", "bad-bill-recourse-self", "bad-bill-recourse-sig-encoding", "bad-bill-retire-inputs",
    "bad-bill-retire-payload", "bad-bill-retire-sig", "bad-bill-titlerelease-inputs", "bad-bill-titlerelease-payload",
    "bad-bill-titlerelease-stray-escrow", "bad-bill-titlerelease-vout",
    "bad-bill-discount-reserve-token-count", // D-2026-12-23-3: as bad-house-attest-token-count
    // deposit
    "bad-deposit-claim-register-auth", "bad-deposit-claim-register-burn", "bad-deposit-claim-register-fee",
    "bad-deposit-claim-register-fee-floor", "bad-deposit-claim-register-inputs", "bad-deposit-claim-register-output",
    "bad-deposit-claim-register-payload", "bad-deposit-claim-register-payout",
    "bad-deposit-claim-register-relayer-script", "bad-deposit-claim-register-sig", "bad-deposit-claim-register-units",
    "bad-deposit-claim-escrow-inflation", "bad-deposit-claim-escrow-mismatch", "bad-deposit-claim-escrow-script",
    "bad-deposit-claim-flag", // from the family rules' switch: the escrow-change byte above 1
    "bad-deposit-claim-inputs", "bad-deposit-claim-payload", "bad-deposit-claim-sig", "bad-deposit-claim-sig-shape",
    "bad-deposit-claim-stray-escrow", "bad-deposit-claim-vout", "bad-deposit-coinbase", "bad-deposit-colored-input",
    "bad-deposit-demand-custody-script", "bad-deposit-demand-fields", "bad-deposit-demand-inputs",
    "bad-deposit-demand-payload", "bad-deposit-demand-payout-script", "bad-deposit-demand-preauth-sig",
    "bad-deposit-demand-sig-shape", "bad-deposit-demand-terms-mismatch", "bad-deposit-demand-vout",
    "bad-deposit-demanded", "bad-deposit-discharge-brassage-flag", "bad-deposit-discharge-brassage-script",
    "bad-deposit-discharge-count", "bad-deposit-discharge-custody", "bad-deposit-discharge-fields",
    "bad-deposit-discharge-house-auth", "bad-deposit-discharge-payload", "bad-deposit-discharge-payout-script",
    "bad-deposit-discharge-preauth-sig", "bad-deposit-discharge-stray-escrow", "bad-deposit-discharge-vout",
    "bad-deposit-input-house-mismatch", "bad-deposit-input-not-holder", "bad-deposit-inputs-mixed-house",
    "bad-deposit-not-demanded", "bad-deposit-op", "bad-deposit-op-spends-escrow", "bad-deposit-originate-approvers",
    "bad-deposit-originate-arrays", "bad-deposit-originate-payload", "bad-deposit-originate-principal",
    "bad-deposit-originate-rate", "bad-deposit-originate-spends-receipt", "bad-deposit-output-script",
    "bad-deposit-output-value", "bad-deposit-payload", "bad-deposit-payload-oversize",
    "bad-deposit-protest-custody-script", "bad-deposit-protest-fields", "bad-deposit-protest-no-demand-height",
    "bad-deposit-protest-payload", "bad-deposit-protest-payout-script", "bad-deposit-protest-preauth-sig",
    "bad-deposit-protest-sig", "bad-deposit-protest-terms-mismatch", "bad-deposit-receipt-count",
    "bad-deposit-transfer-inputs", "bad-deposit-transfer-payload", "bad-deposit-transfer-principal",
    "bad-deposit-transfer-sig", "bad-deposit-transfer-sig-shape", "bad-deposit-vout-size",
    "bad-deposit-withdraw-inputs", "bad-deposit-withdraw-payload", "bad-deposit-withdraw-sig",
    "bad-deposit-withdraw-sig-shape", "bad-deposit-withdraw-vout",
    // D-2026-12-23-3: a token choice's shape and the 10 g minimum
    "bad-deposit-demand-choice", "bad-deposit-demand-choice-small", "bad-deposit-discharge-choice",
    "bad-deposit-protest-choice",
    // pool
    "bad-pool-add-amounts", "bad-pool-add-conservation", "bad-pool-add-payload", "bad-pool-add-sig",
    "bad-pool-add-sig-shape", "bad-pool-add-spends-lp", "bad-pool-btx-escrow-output", "bad-pool-btx-payout",
    "bad-pool-coinbase", "bad-pool-colored-input", "bad-pool-create-approvers", "bad-pool-create-conservation",
    "bad-pool-create-creator-sig", "bad-pool-create-fee", "bad-pool-create-payload", "bad-pool-create-seed",
    "bad-pool-create-sig-shape", "bad-pool-create-spends-escrow", "bad-pool-create-spends-lp",
    "bad-pool-demanded-note", "bad-pool-escrow-inputs", "bad-pool-escrow-position", "bad-pool-escrow-value",
    "bad-pool-id", "bad-pool-input-id-mismatch", "bad-pool-inputs-mixed", "bad-pool-lp-change",
    "bad-pool-lp-change-output", "bad-pool-lp-id-mismatch", "bad-pool-lp-input-not-provider",
    "bad-pool-lp-inputs-count", "bad-pool-lp-inputs-mixed", "bad-pool-lp-output", "bad-pool-lp-units-overflow",
    "bad-pool-note-change", "bad-pool-note-change-output", "bad-pool-note-escrow-output",
    "bad-pool-note-house-mismatch", "bad-pool-note-input-not-owner", "bad-pool-note-payout", "bad-pool-op",
    "bad-pool-payload-oversize", "bad-pool-prior-mismatch", "bad-pool-remove-amounts",
    "bad-pool-remove-lp-conservation", "bad-pool-remove-lp-inputs", "bad-pool-remove-note-inputs",
    "bad-pool-remove-payload", "bad-pool-remove-sig", "bad-pool-remove-sig-shape", "bad-pool-retire-amounts",
    "bad-pool-retire-approvers", "bad-pool-retire-auth-shape", "bad-pool-retire-fee", "bad-pool-retire-not-floor",
    "bad-pool-retire-note-inputs", "bad-pool-retire-payload", "bad-pool-retire-payout", "bad-pool-retire-spends-lp",
    "bad-pool-retire-stray-escrow", "bad-pool-retire-trigger-sig", "bad-pool-swap-amounts", "bad-pool-swap-change",
    "bad-pool-swap-conservation", "bad-pool-swap-direction", "bad-pool-swap-formula", "bad-pool-swap-min-out",
    "bad-pool-swap-note-inputs", "bad-pool-swap-payload", "bad-pool-swap-sig", "bad-pool-swap-sig-shape",
    "bad-pool-swap-spends-lp", "bad-pool-vin-size", "bad-pool-vout-size",
    // settle
    "bad-settle-approvers", "bad-settle-bundle-count", "bad-settle-bundle-issuer", "bad-settle-bundle-sum",
    "bad-settle-demanded-note", "bad-settle-house-order", "bad-settle-input-not-presenter", "bad-settle-mode",
    "bad-settle-net-bundle-order", "bad-settle-net-bundles", "bad-settle-net-houses", "bad-settle-net-idle-house",
    "bad-settle-net-receive", "bad-settle-net-shape", "bad-settle-op", "bad-settle-payload", "bad-settle-payload-size",
    "bad-settle-presenter-key", "bad-settle-presenter-sig", "bad-settle-presenter-sig-invalid",
    "bad-settle-residual-dest", "bad-settle-residual-out", "bad-settle-tagged-input", "bad-settle-units-exceed-minted",
    "bad-settle-units-overflow", "bad-settle-units-range", "bad-settle-vin-size",
    // issued
    "bad-issued-annex-op", "bad-issued-annex-order", "bad-issued-annex-out", "bad-issued-annex-size",
    "bad-issued-annex-tagged-output", "bad-issued-annex-tokens", "bad-issued-annex-units",
    "bad-issued-annex-unspendable", "bad-issued-burn-dest", "bad-issued-burn-dest-zero", "bad-issued-burn-flow",
    "bad-issued-burn-payload", "bad-issued-burn-small", "bad-issued-burn-units", "bad-issued-create-backing",
    "bad-issued-create-fee", "bad-issued-create-freeze-key", "bad-issued-create-freeze-sig", "bad-issued-create-house",
    "bad-issued-create-issuer-key",
    "bad-issued-create-kind", "bad-issued-create-payload", "bad-issued-create-sidechain-obj", "bad-issued-create-sig",
    "bad-issued-create-ticker", "bad-issued-create-upstream", "bad-issued-flow", "bad-issued-freeze-duplicate",
    "bad-issued-freeze-payload", "bad-issued-freeze-shape", "bad-issued-freeze-spent", "bad-issued-input-op",
    "bad-issued-input-units", "bad-issued-mint-flow", "bad-issued-mint-payload", "bad-issued-mint-units",
    "bad-issued-op", "bad-issued-payload-size", "bad-issued-pool-amounts", "bad-issued-pool-custody",
    "bad-issued-pool-custody-amount", "bad-issued-pool-custody-in", "bad-issued-pool-custody-position",
    "bad-issued-pool-custody-value", // from the family rules' switch: the token custody's sats other than the coin value
    "bad-issued-pool-lp-amount", "bad-issued-pool-lp-out", "bad-issued-pool-payload", "bad-issued-pool-reserves",
    "bad-issued-pool-stray", "bad-issued-pool-swap-amount", "bad-issued-transfer-empty", "bad-issued-transfer-payload",
    // D-2026-12-23-3 and -4: CREATE_V2's, BURN_V2's and the rotations' shapes; frozen units in a non-token op's
    // annex; a BURN_V2 in a form its token refuses (its burn forms are fixed at CREATE_V2, as its minimum: burn-small)
    "bad-issued-annex-frozen", "bad-issued-burn-form", "bad-issued-burn-form-refused", "bad-issued-create-backing-form",
    "bad-issued-create-burn-forms", "bad-issued-create-burn-min", "bad-issued-create-unit", "bad-issued-create-version",
    "bad-issued-rotate-key", "bad-issued-rotate-payload",
    // token
    "bad-token-claim-condition", "bad-token-claim-duplicate", "bad-token-claim-fee", "bad-token-claim-payload",
    "bad-token-claim-payout", "bad-token-claim-proof", "bad-token-claim-relayer-script", "bad-token-claim-secret",
    "bad-token-claim-sig", "bad-token-claim-size", "bad-token-collect-duplicate", "bad-token-collect-empty",
    "bad-token-collect-escrow-inflation", "bad-token-collect-escrow-mismatch", "bad-token-collect-escrow-script",
    "bad-token-collect-other-escrow", "bad-token-collect-payload", "bad-token-collect-shape",
    "bad-token-collect-stray-escrow", "bad-token-keyset-amounts", "bad-token-keyset-approvers", "bad-token-keyset-key",
    "bad-token-keyset-payload", "bad-token-keyset-posting-key", "bad-token-keyset-size", "bad-token-op",
    "bad-token-op-spends-note", "bad-token-post-issued", "bad-token-post-payload", "bad-token-post-size",
    "bad-token-post-spent",
    // asset
    "bad-asset-control-dest", "bad-asset-control-multiple", "bad-asset-genesis-coloured-input",
    "bad-asset-genesis-control-dest", "bad-asset-genesis-decimals", "bad-asset-genesis-headline",
    "bad-asset-genesis-headline-table", // from the family rules' switch: a code point of asset_headline_table.h
    "bad-asset-genesis-supply", "bad-asset-genesis-supply-dest", "bad-asset-genesis-ticker",
    "bad-asset-genesis-vout-count", "bad-asset-input-op", "bad-asset-input-tag", "bad-asset-input-withdrawal",
    "bad-asset-inputs-mixed", "bad-asset-units-not-conserved", "bad-asset-units-range", "bad-asset-units-zero-output",
    // other
    "bad-escrow-change-zero", "bad-escrow-reserve-zero", "bad-sidechain-obj-not-coinbase",
    "bad-withdrawal-address-encoding", // from the family rules' switch: an address string not in its own encoding
    "bad-withdrawal-burn", "bad-withdrawal-refund-sentinel", "bad-withdrawal-unpayable", "coinbase", "invalid-sidechain-obj-script",
    "invalid-withdrawal-burn-already-claimed", "invalid-withdrawal-missing-or-invalid-burn",
    "invalid-withdrawal-unpayable", "sidechain-obj-coinbase-only", "verify-withdrawal-refund-no-script",
    // ---- Chain state that has moved past the op on this branch: heights only grow, a counter or prior it names was
    // moved by a confirmed op, a record is in a terminal state, a one-time id is taken, a coin it needs is spent.
    // house
    "bad-house-admit-already-partner", // key already in the partner list (any status); entries are never removed
    "bad-house-admit-expired", // height passed the approval expiry; heights only grow
    // The family rules' approval expiry (ApprovalExpiryRefusal): an approval past its height, or one with none from the
    // switch (heights only grow); an expulsion its subject approves stays so.
    "bad-house-exit-expired", "bad-house-winddown-expired", "bad-house-defer-expired", "bad-house-release-expired",
    "bad-house-exit-no-expiry", "bad-house-winddown-no-expiry", "bad-house-defer-no-expiry",
    "bad-house-release-no-expiry", "bad-house-exit-self-approver", "bad-bill-issue-expired",
    "bad-bill-issue-no-expiry",
    // A token claim without its keyset txids from the family rules' switch (heights only grow).
    "bad-token-claim-keyset-txids",
    // A token claim whose secrets take more hash-to-curve tries than its budget, from the family rules' switch.
    "bad-token-claim-tries",
    // More signature checks than any block takes (block cost, part 3): from its bytes and the coins it spends.
    "bad-txns-too-many-sigchecks",
    // A pre-authorised demand under 1 g in more than one coin, from the family rules' switch (the wallet builds one).
    "bad-note-demand-preauth-coins",
    "bad-house-admit-full", // house already has 64 partners; the partner list never shrinks
    "bad-house-admit-tier", // house tier is not multi-partner; tier is fixed at registration
    "bad-house-attest-closed", // house effectively insolvent or wound down; both are terminal
    "bad-house-attest-coin-fresh",
        // a reorg re-mined the proof coin above the as-of height; lasts while the branch stands
    "bad-house-attest-coin-missing", // a proof coin is spent on chain (read from the confirmed UTXO set)
    "bad-house-attest-coin-script", // a proof coin is not on the declared key; a coin never changes
    "bad-house-attest-coin-token-kind", // a proof coin is of a general or LP token; a token's kind is fixed at CREATE
    "bad-house-attest-monotone",
        // a newer confirmed ATTEST moved the last attest height to or past as-of; it only rises
    "bad-house-attest-priors", // named house fields moved by a confirmed DEFER or ATTEST; each move is permanent
    "bad-house-attest-proof-sig", // the proof signature fails over the as-of block hash; lasts while the branch stands
    "bad-house-attest-stale", // as-of height more than HOUSE_ATTEST_STALENESS back; heights only grow
    "bad-house-charter-closed", // house effectively insolvent or wound down; both are terminal
    "bad-house-charter-house",
        // the dense id holds another house than the one signed for (a reorg); fixed on this branch
    "bad-house-charter-index",
        // index past the list or entry removal took effect (one-way); list changes only by ops that stale it
    "bad-house-charter-last",
        // removing the last staying gold entry (Ethereum, or a native gold token; D-2026-12-23-3); the count grows
        // only by ADD, which stales this op, and a native token's kind is fixed at CREATE
    "bad-house-charter-mismatch",
        // entry at index is another token; the list changes only by charter ops, which stale this op
    "bad-house-charter-native-burnmin", // the token's burn minimum is above the cap; it is fixed at CREATE_V2
    "bad-house-charter-native-kind", // the named token is no gold or USD token; a token's kind is fixed at CREATE
    "bad-house-charter-removing", // the token already has a removal pending; removal is one-way
    "bad-house-charter-stale",
        // named charter-op count is behind the house's, and it only rises (one ahead is bad-house-charter-ahead)
    "bad-house-classid-taken", // a confirmed house already holds this class id; the one-time slot is taken
    "bad-house-close-closed", // house already closed (insolvent, every partner settled); terminal
    "bad-house-close-fund", // mutual fund output differs from the fixed remainder of spent escrow over the shares
    "bad-house-close-no-price",
        // house never posted a rate before failing; an insolvent house cannot post, so no snapshot price ever
    "bad-house-close-payout",
        // a pinned partner payout differs from the share the fixed snapshot and spent escrow determine
    "bad-house-close-stray", // an output past the fixed pinned layout carries an escrow or fund script
    "bad-house-close-underfunded",
        // live escrow below the floor shares, both fixed by the tx inputs and the snapshot; unreachable guard
    "bad-house-close-unlisted-escrow", // spends a confirmed house-escrow coin on no list; lists only gain new coins
    "bad-house-close-vout",
        // fewer outputs than the pinned payouts, which the fixed snapshot and spent escrow determine
    "bad-house-defer-priors",
        // named activation/episode fields moved by a confirmed DEFER or recovery ATTEST; the activation height only
        // rises
    "bad-house-duplicate", // a confirmed house already has this declaration id; the one-time id is taken
    "bad-house-exit-partner-tail", // partner is tail or settled; a partner never returns to active
    "bad-house-exit-tier", // house tier is not multi-partner; tier is fixed at registration
    "bad-house-member-open-house", // the house at that id is open, not members-only; flags are fixed at registration
    "bad-house-member-own-key",
        // ADD names the house redemption key, fixed at registration and always an implicit member
    "bad-house-merge-not-listed", // escrow input not on the named list; lists only add new outputs, so it never joins
    "bad-house-merge-parts-full",
        // the merged coin's parts would pass the cap; the heights its inputs carry are fixed by the inputs and their
        // records
    "bad-house-rate-closed", // house effectively insolvent or wound down; both are terminal
    "bad-house-rate-house", // the dense id holds another house than the one signed for (a reorg); fixed on this branch
    "bad-house-rate-nokey", // no rate key at the named count; the SETKEY that sets one also makes this POST stale
    "bad-house-rate-sig", // not signed by the rate key at the named count; every key change bumps that count
    "bad-house-rate-stale",
        // named post or key count is behind the house's, and counts only rise (one ahead is bad-house-rate-ahead)
    "bad-house-reclaim-not-own-pledge",
        // spends a live house-escrow coin outside own pledges; a tail partner own list never grows
    "bad-house-reclaim-wrong-partner", // spends another partner pledge outpoint; pledge lists only gain new outputs
    "bad-house-release-wrong-escrow",
        // spends a live house-escrow coin not on the reserve list; lists only add new outputs
    "bad-house-settle-already", // trigger partner already settled at an insolvent house; settlement is terminal
    "bad-house-settle-fund", // mutual fund output differs from the fixed remainder of spent escrow over the partners
    "bad-house-settle-no-price",
        // house never posted a rate before failing; an insolvent house cannot post, so no snapshot price ever
    "bad-house-settle-no-residual",
        // snapshot leaves no partner residual or no positive share; snapshot and frozen weights are fixed
    "bad-house-settle-payout",
        // a pinned partner payout differs from the share the fixed snapshot and spent escrow determine
    "bad-house-settle-stray-escrow",
        // an output carries an escrow script, or a fund script past the fixed pinned layout
    "bad-house-settle-underfunded",
        // live escrow below the floor shares, both fixed by the tx inputs and the snapshot; unreachable guard
    "bad-house-settle-unlisted-escrow", // spends a confirmed house-escrow coin on no list; lists only gain new coins
    "bad-house-settle-vout",
        // fewer outputs than the pinned payouts, which the fixed snapshot and spent escrow determine
    "bad-house-topup-closed", // house effectively insolvent or wound down; both are terminal
    "bad-house-topup-merge-not-young",
        // names a merge but the newest tranche is past its first ramp period; tranches only age
    "bad-house-topup-merge-prior",
        // named tranche amount/start moved by a confirmed TOPUP (never returns), or merge prior out of range
    "bad-house-topup-outpoint-cap",
        // active partner already has 64 pledge outpoints; only a tail partner RECLAIM ever prunes the list
    "bad-house-topup-partner-tail", // partner is tail or settled; a partner never returns to active
    "bad-house-vault-closed", // house effectively insolvent or wound down; both are terminal
    "bad-house-vault-duplicate",
        // the list at the named vault-op count holds this chain id and address; only vault ops change it, and they
        // stale this op (no entry leaves by time, unlike the charter's)
    "bad-house-vault-full", // the list at the named count is full; only vault ops change it, and they stale this op
    "bad-house-vault-house", // the dense id holds another house than the one signed for (a reorg); fixed on this branch
    "bad-house-vault-index", // index past the list at the named count; only vault ops change it, and they stale this op
    "bad-house-vault-mismatch",
        // entry at index is another chain id or address; only vault ops change the list, and they stale this op
    "bad-house-vault-stale",
        // named vault-op count is behind the house's, and it only rises (one ahead is bad-house-vault-ahead)
    "bad-house-winddown-change-payout",
        // a pinned partner payout differs from the share of the spent CHANGE by live pledge; a confirmed TOPUP or
        // RECLAIM moved the pledges, so the approvers sign again
    "bad-house-winddown-pledge",
        // spends a partner's pledge or an escrow coin on neither list; pledge lists keep their coins and lists only
        // add new outputs
    "bad-house-winddown-unlisted-escrow", // spends a confirmed house-escrow coin on no list; lists only gain new coins
    // note
    "bad-note-claim-house-closed", // house closed: materialized Insolvent with every partner settled; terminal
    "bad-note-claim-two-step", // the family rules are on (they stay on): a failed house's claims are registered
    "bad-claim-register-house-closed", // as bad-note-claim-house-closed
    "bad-claim-register-window-closed", // the claim window from E has run out; the chain clock only moves forward
    "bad-note-collect-collected", // claim already paid by a confirmed COLLECT
    "bad-note-collect-house-closed", // as bad-note-claim-house-closed
    "bad-note-demand-choice-token",
        // a named token isn't a live native charter entry of the house of the choice's kind: kinds are fixed, and an
        // entry added now stays young (30 days) past S + 11, the last height the demand can confirm at
    "bad-note-demand-choice-young",
        // a named entry is under 30 days old. The wallet builds no demand naming one young at the next block, so the
        // entry was removed and added again since, and it stays young past S + 11
    "bad-note-demand-house-closed", // house Insolvent or wound down; terminal, nothing to demand
    "bad-note-lock-members-only", // house is members-only; house flags are immutable after REGISTER
    "bad-note-mint-reserve-coin-fresh",
        // a reorg re-mined the proof coin above the as-of height; lasts while the branch stands
    "bad-note-mint-reserve-coin-missing", // a proof coin is spent on chain (read from the confirmed UTXO set)
    "bad-note-mint-reserve-coin-script", // a proof coin is not on the declared key; a coin never changes
    "bad-note-mint-reserve-coin-token-kind", // as bad-house-attest-coin-token-kind
    "bad-note-mint-reserve-proof-sig",
        // the proof signature fails over the as-of block hash; lasts while the branch stands
    "bad-note-mint-reserve-stale", // as-of height more than HOUSE_ATTEST_STALENESS back; heights only grow
    "bad-note-redeem-discharge-token-late",
        // tokens delivered past the demand's first hour (6 clock blocks); the chain clock only moves forward
    "bad-note-redeem-discharge-token-not-chosen",
        // a delivered token is not one the holder named (its pre-auth signed them) or of that kind (fixed at CREATE)
    "bad-note-redeem-discharge-token-own",
        // the delivered token is the house's own; a token's issuer house is fixed at CREATE (and none is a house today)
    "bad-note-redeem-house-closed",
        // house effectively Insolvent or wound down; terminal, the waterfall replaces redemption
    "bad-note-swap-claim-house-closed", // house closed: materialized Insolvent with every partner settled; terminal
    "bad-note-swap-claim-lapsed", // paid shortfall settled outside the lapse before failure E; both clocks are fixed
    "bad-note-swap-claim-payout",
        // vout[0] not the record's immutable payout script, or below the escrow it releases; can never pass
    "bad-note-swap-claim-settled", // swap DONE, CLAIMED, or PAID with no shortfall; nothing left to claim, terminal
    "bad-note-swap-expired", // swap settled, or its deadline bid already fixed by a confirmed op; neither reverts
    "bad-note-swap-hash-used",
        // a confirmed swap record holds this hash lock; records are never erased (pooled ones fail earlier: swap-op-
        // pending)
    "bad-note-swap-house-closed",
        // house effectively Insolvent or wound down; both terminal, so no swap can open there again
    "bad-note-swap-late", // chain active time has reached the swap deadline; active time never goes back
    "bad-note-swap-not-pending", // swap already protested or settled; its status never returns to PENDING
    "bad-note-swap-pay-insolvent",
        // house Insolvent at block start; insolvency is absorbing, its swaps go to SWAP_CLAIM instead
    "bad-note-swap-settled", // swap record already DONE, PAID or CLAIMED; those statuses are terminal
    // bill
    "bad-bill-claim-house-held", // bill in a house book; it leaves only retired/defaulted, so plain CLAIM never passes
    "bad-bill-claim-inactive", // bill retired or defaulted; terminal on this branch
    "bad-bill-claim-sig",
        // holder sig over the whole tx fails: bad sig, or a confirmed op moved the holder (back only by ABA)
    "bad-bill-discount-already-held", // bill already in a house book; it leaves only retired/defaulted
    "bad-bill-discount-bill-mismatch", // payload face/maturity differ from the bill record, whose fields are immutable
    "bad-bill-discount-book-overflow",
        // book would pass LOAN_BOOK_MAX_FACE; book face is pinned by priors, so payload-fixed or stale
    "bad-bill-discount-chain-full", // as bad-bill-endorse-chain-full, for the DISCOUNT's link
    "bad-bill-discount-custody-key", // custody key differs from the house redemption key, set once at registration
    "bad-bill-discount-own-acceptance",
        // from the family rules' switch: the bill's acceptor (fixed at issue) is the house's custody key (fixed) or a
        // partner's in its record, which only a confirmed op changes
    "bad-bill-discount-expired", // next height past the discount expiry; heights only grow
    "bad-bill-discount-height",
        // the link is older than BILL_ENDORSE_HEIGHT_SLACK; a link above the height only a shortening reorg makes
    "bad-bill-discount-inactive", // bill retired or defaulted; terminal on this branch
    "bad-bill-discount-link-sig",
        // link sig binds the link index; a confirmed endorsement moved it (only grows), or sig bad
    "bad-bill-discount-matured", // bill matured in clock time; the clock never goes backwards
    "bad-bill-discount-not-holder", // link endorser no longer the holder; a confirmed op moved the bill
    "bad-bill-discount-payment",
        // note leg not exactly the price to the current holder: tx-fixed, or a confirmed op moved the holder
    "bad-bill-discount-priors",
        // house minted/book/weight priors moved by a confirmed op (exact ABA return possible, rare)
    "bad-bill-discount-reserve-coin-fresh",
        // a reorg re-mined the proof coin above the as-of height; lasts while the branch stands
    "bad-bill-discount-reserve-coin-missing", // a proof coin is spent on chain (read from the confirmed UTXO set)
    "bad-bill-discount-reserve-coin-script", // a proof coin is not on the declared key; a coin never changes
    "bad-bill-discount-reserve-coin-token-kind", // as bad-house-attest-coin-token-kind
    "bad-bill-discount-reserve-proof-sig",
        // the proof signature fails over the as-of block hash; lasts while the branch stands
    "bad-bill-discount-reserve-stale", // as-of height more than HOUSE_ATTEST_STALENESS back; heights only grow
    "bad-bill-duplicate",
        // a confirmed bill already has this body id (e.g. a re-wrapped copy confirmed); ids are taken once
    "bad-bill-endorse-chain-full",
        // from the family rules' switch, the chain already holds BILL_ENDORSE_MAX_LINKS links; a chain only grows
    "bad-bill-endorse-height", // as bad-bill-discount-height, for an ENDORSE link
    "bad-bill-endorse-house-held",
        // bill is in a house book; it leaves only retired or defaulted, never endorsable again
    "bad-bill-endorse-inactive", // bill retired or defaulted; status never returns to active on this branch
    "bad-bill-endorse-not-holder",
        // a confirmed op moved the holder; endorse-back changes the signed link index; only own recourse-back (rare)
        // restores
    "bad-bill-endorse-sig",
        // sig binds link index vEndorsement.size(); a confirmed endorsement moved it (only grows), or sig bad
    "bad-bill-hclaim-book-underflow",
        // book below the bill face/weight; pinned by priors checked first, so fixed (defensive)
    "bad-bill-hclaim-inactive", // bill retired or defaulted; terminal on this branch
    "bad-bill-hclaim-priors", // house book/weight priors moved by a confirmed op (exact ABA return possible, rare)
    "bad-bill-hclaimescrow-book-underflow",
        // book below the bill face/weight; pinned by priors checked first, so fixed (defensive)
    "bad-bill-hclaimescrow-house-closed",
        // owner house closed (insolvent, all partners settled); terminal (practically unreachable with a bill in book)
    "bad-bill-hclaimescrow-inactive", // bill retired or defaulted; terminal on this branch
    "bad-bill-hclaimescrow-priors",
        // house book/weight (and minted for op 10) priors moved by a confirmed op (ABA rare)
    "bad-bill-hretire-book-underflow",
        // book below the bill face/weight; pinned by priors checked first, so fixed (defensive)
    "bad-bill-hretire-inactive", // bill retired or defaulted; terminal on this branch
    "bad-bill-hretire-priors", // house book/weight priors moved by a confirmed op (exact ABA return possible, rare)
    "bad-bill-hretireescrow-book-underflow",
        // book below the bill face/weight; pinned by priors checked first, so fixed (defensive)
    "bad-bill-hretireescrow-house-closed",
        // owner house closed (insolvent, all partners settled); terminal (practically unreachable with a bill in book)
    "bad-bill-hretireescrow-inactive", // bill retired or defaulted; terminal on this branch
    "bad-bill-hretireescrow-notes-insolvent",
        // notes burned at an Insolvent owner house; insolvency is absorbing, flips only towards refusal
    "bad-bill-hretireescrow-priors",
        // house book/weight (and minted for op 10) priors moved by a confirmed op (ABA rare)
    "bad-bill-hretireescrow-units-exceed-minted",
        // burn exceeds house minted units, which the priors pin; payload-fixed or stale (defensive)
    "bad-bill-hretirenotes-book-underflow",
        // book below the bill face/weight; pinned by priors checked first, so fixed (defensive)
    "bad-bill-hretirenotes-inactive", // bill retired or defaulted; terminal on this branch
    "bad-bill-hretirenotes-priors",
        // house book/weight/minted priors moved by a confirmed op (exact ABA return possible, rare)
    "bad-bill-hretirenotes-units-exceed-minted",
        // burn exceeds minted units, pinned by priors checked first; fixed (defensive)
    "bad-bill-issue-maturity-past", // maturity at or below the next block height; heights only grow
    "bad-bill-recourse-escrow-house",
        // named escrow house mismatches the bill hclaim state (fixed, recourse count only grows) or dense id
    "bad-bill-recourse-escrowed", // a failed house escrow took the bill (op 10/11); nEscrowHouseID is permanent
    "bad-bill-recourse-house-closed", // op-8 house closed (insolvent, all partners settled); terminal
    "bad-bill-recourse-not-liable",
        // payer outside the liable set for the pinned holder; set grows only if the bill circulates back
    "bad-bill-recourse-priors", // holder/status/bond priors moved by a confirmed op (another recourse, claim, endorse)
    "bad-bill-recourse-status", // bill retired; terminal on this branch
    "bad-bill-retire-house-held",
        // bill moved into a house book; it leaves only retired/defaulted, so plain RETIRE never passes
    "bad-bill-retire-inactive", // bill retired or defaulted; terminal on this branch
    "bad-bill-retire-payment",
        // underpays at its own named rate (fixed), or a confirmed op moved the holder; back only if endorsed back
    "bad-bill-titlerelease-escrowed", // a failed house escrow took the bill (op 10/11); nEscrowHouseID is permanent
    "bad-bill-titlerelease-house", // named op-8 house mismatches the ended bill hclaim house, fixed once the bill ended
    // deposit
    "bad-deposit-claim-house-closed", // house insolvent with every partner settled (closed); both states are terminal
    "bad-deposit-claim-two-step", // as bad-note-claim-two-step
    "bad-deposit-claim-register-house-closed", // as bad-note-claim-house-closed
    "bad-deposit-claim-register-window-closed", // as bad-claim-register-window-closed
    "bad-deposit-claim-underflow",
        // invariant guard: deposit total below principal; an insolvent house's deposit total can never grow
    "bad-deposit-claim-book-underflow", // the same guard on the book's weight, the same reason it lasts
    "bad-deposit-demand-choice-token", // as bad-note-demand-choice-token
    "bad-deposit-demand-choice-young", // as bad-note-demand-choice-young
    "bad-deposit-discharge-token-late", // as bad-note-redeem-discharge-token-late
    "bad-deposit-discharge-token-not-chosen", // as bad-note-redeem-discharge-token-not-chosen
    "bad-deposit-discharge-token-own", // as bad-note-redeem-discharge-token-own
    "bad-deposit-originate-not-future",
        // a receipt's maturity height is at or below the next block height; heights only rise
    "bad-deposit-transfer-terms-mismatch",
        // payload terms differ from the confirmed receipt's tags; both are fixed on this branch
    "bad-deposit-withdraw-underpaid",
        // holder outputs below principal plus interest at the pinned bid; interest only grows, the gap never closes
    // pool
    "bad-pool-members-only-house", // house is members-only; house flags are immutable from registration
    "bad-pool-retire-no-dest", // house has no redemption key; set at registration and immutable
    "bad-pool-retire-trigger-partner",
        // trigger index past the partner list of an insolvent house; ADMIT needs Open, so it never grows
    "bad-pool-retire-trigger-settled", // trigger partner already settled; a terminal partner state
    "bad-pool-wrong-escrow-outpoint",
        // escrow inputs are not the pool's live pair though priors match; the pair moves only by being spent
    // settle
    "bad-settle-expired", // tip+1 above the payload's expiry height; height only grows. Checked last, so often masked
    "bad-settle-priors-mismatch",
        // a confirmed op moved the priors the round names (ABA possible, abandoning still safe)
    // issued
    "bad-issued-burn-lp", // token is a pool's LP share (kind fixed); LP shares leave only through REMOVE
    "bad-issued-create-exists", // token id (this txid) already recorded; happens only if this very tx confirmed
    "bad-issued-freeze-no-key",
        // no freeze key: none declared at CREATE, or a ROTATE_FREEZE (D-2026-12-23-4) removed it; one is never added
    "bad-issued-freeze-units", // frozen amount above the target coin's units, which its txid fixes
    "bad-issued-op-replaced",
        // CREATE or BURN from the gold and USD switch, where CREATE_V2 and BURN_V2 replace them; heights only grow
    "bad-issued-pool-exists",
        // the token's pool already created by a confirmed POOL_CREATE; pool records are never removed
    "bad-issued-pool-lp-prior",
        // named LP supply isn't the confirmed one bound to the custody pair spent; only a reorg can cure
    "bad-issued-rotate-lp", // token is a pool's LP share (kind fixed), which has no keys
    "bad-issued-rotate-no-freeze-key", // as bad-issued-freeze-no-key
    "bad-issued-rotate-new-sig",
        // the new key's own signature (D-2026-12-24-1): checked against the key the payload names, so bytes only
    "bad-issued-rotate-same",
        // the new key is the current one, which its own signature was checked against; a key change fails that first
    // token
    "bad-token-claim-amount", // the keyset has no key for the amount; keyset records never change
    "bad-token-claim-claimed", // token already claimed by a confirmed CLAIM
    "bad-token-claim-dleq", // DLEQ proof fails against the confirmed keyset's amount key, which never changes
    "bad-token-claim-keyset", // keyset missing or registered at/after failure E; no keyset can confirm below E any more
    "bad-token-claim-not-issued",
        // b not posted before failure E, or terms differ; posts are refused once insolvent, marks never change
    "bad-token-claim-spent", // token marked spent by a confirmed POST; marks are permanent
    "bad-token-claim-total",
        // house's confirmed claim total past the cap; the total only rises (practically unreachable)
    "bad-token-claim-window-closed",
        // claim window from the insolvency height has run out; the chain clock only moves forward
    "bad-token-collect-collected", // claim already collected by a confirmed COLLECT
    "bad-token-collect-fee", // relayer fee output wrong; relayer script, fee rate and entitlement are all fixed
    "bad-token-collect-house-closed", // failed house closed (every partner settled); terminal
    "bad-token-collect-over-entitlement",
        // takes more escrow than the claims' entitlement, which is fixed by records and the snapshot
    "bad-token-collect-payout",
        // payout misses the claim's script or entitlement; both fixed (claim record, failure snapshot)
    "bad-token-collect-unknown", // no such confirmed claim; claims close with the window, which COLLECT requires closed
    "bad-token-keyset-exists", // keyset id already registered by a confirmed KEYSET; keyset records are never removed
    "bad-token-keyset-house-status", // house insolvent or wound down; both terminal (insolvency is absorbing)
    "bad-token-keyset-members-only",
        // members-only house can't register bearer tokens; the flag is fixed at house registration
    "bad-token-post-amount", // the confirmed keyset has no key for that amount; keyset records never change
    "bad-token-post-house-status", // house insolvent or wound down; both terminal
    "bad-token-post-sig",
        // not signed by the confirmed keyset's posting key (fixed once recorded), or signature misshaped
};

static const char* const CURABLE_REFUSALS[] = {
    // ---- Relay policy, a node setting rather than the chain: the op passed it when the wallet committed it.
    "bad-txns-nonstandard-too-many-sigops", "bad-txns-too-many-sigops", "bare-multisig", "dust",
    "early-input-no-signature",
        // an op its spent coins authorize, whose first sigop-bearing input passed no signature check (or none has one)
    "freebank-too-many-outputs", "freebank-untagged-family-output", "multi-op-return", "scriptpubkey",
    "scriptsig-not-pushonly", "scriptsig-size", "settle-net-too-many-houses", "sidechain-object",
    "token-claim-too-many-entries", "token-claim-try-budget", "tx-size", "version", "withdrawal-multiple",
    "withdrawal-refund-multiple", "withdrawal-refund-not-plain",
    // ---- Mempool guards and Core's mempool reasons: another op holds the slot or the coin, fees, limits. A block
    // clears them.
    "absurdly-high-fee", "asset-unconfirmed-parent", "bill-op-in-mempool", "block-validation-failed", "chain-dormant",
    "credit-binding-not-active", "free-yield-incomer-replaceable", "freeze-target-pending",
    "freeze-target-spent-in-mempool", "house-member-op-in-mempool", "house-op-in-mempool",
    "house-op-settle-in-mempool", "house-rate-op-in-mempool", "house-rate-setkey-in-mempool",
    "house-slot-op-in-mempool", "insufficient fee", "invalid-deposit-amount", "invalid-deposit-missing-output",
    "issued-mint-supply-pending", "issued-pool-lp-op-pending", "mempool full", "mempool min fee not met",
    "min relay fee not met", "no-prev-commit", "no-version-commit", "no-withdrawal-bundle-commit", "no-witness-yet",
    "non-BIP68-final", "non-final", "pool-op-in-mempool", "refund-already-in-mempool", "replacement-adds-unconfirmed",
    "settle-house-op-in-mempool", "spends-coin-pending-freeze", "swap-op-pending", "time-too-new", "time-too-old",
    "token-claim-pending", "token-slot-pending", "too many potential replacements", "too-long-mempool-chain",
    "txn-already-in-mempool", "txn-already-known", "txn-mempool-conflict", "txn-mempool-conflict-merge-yields",
    "unconfirmed-credit-parent", "unconfirmed-stamp-parent", "unexpected-witness",
    "verify-withdrawal-refund-duplicate", "verify-withdrawal-refund-missing-payout",
    // ---- Lasting for one cause and curable for another under the one string. The wallet can't tell which from the
    // reason alone, so it keeps the op; bad-issued-freeze-coin (FreezeTargetGone), the discharges' -token-frozen
    // (DischargeTokenWindowPassed) and the issuer ops' -sig reasons (IssuerSlotPooled) it reads again.
    // house
    "bad-house-admit-approver",
        // approver not active, wrong count or bad sig lasts; an index past the partner list cures if an ADMIT confirms
    "bad-house-admit-closed",
        // not effectively Open: stressed/deferred can clear (curable); insolvent or wound down is terminal (lasting)
    "bad-house-attest-approver",
        // approver not active, wrong count or bad sig lasts; an index past the partner list cures if an ADMIT confirms
    "bad-house-attest-coin-tagged",
        // a proof coin carries a consensus tag (lasts: a coin never changes), or is a gold or USD token coin before the
        // gold and USD switch (D-2026-12-23-3), which cures as heights grow. The wallet offers token coins only from
        // the switch, so the second comes only from a reorg back across it
    "bad-house-charter-ahead",
        // named charter-op count is ahead of the house's: the op it follows isn't on this branch (a reorg took it
        // back, or it is still pooled); it cures when that op confirms
    "bad-house-charter-approver",
        // approver not active, wrong count or bad sig lasts; an index past the partner list cures if an ADMIT confirms
    "bad-house-charter-duplicate",
        // token already live: lasting unless that entry is pending removal (time cures). Other changes stale the op
    "bad-house-charter-full",
        // charter full: curable only if a live entry is pending removal (time); otherwise lasting, any op stales it
    "bad-house-close-not-insolvent",
        // open/stressed/deferred house may still fail (curable); a wound-down house never turns insolvent (lasting)
    "bad-house-defer-approver",
        // approver not active, wrong count or bad sig lasts; an index past the partner list cures if an ADMIT confirms
    "bad-house-defer-not-stressed",
        // open can turn stressed, a deferral can lift (curable); insolvent or wound down is terminal (lasting)
    "bad-house-exit-approver",
        // approver not active, wrong count or bad sig lasts; an index past the partner list cures if an ADMIT confirms
    "bad-house-exit-below-threshold",
        // fewer than M active would remain; an ADMIT can add one (curable) unless the house has 64 partners (lasting)
    "bad-house-exit-closed",
        // not effectively Open: stressed/deferred can clear (curable); insolvent or wound down is terminal (lasting)
    "bad-house-exit-partner",
        // index past the partner list: an ADMIT can extend it (curable) unless the list is full (lasting)
    "bad-house-member-approver",
        // approver not active, wrong count or bad sig lasts; an index past the partner list cures if an ADMIT confirms
    "bad-house-member-not-final", // prior absent or not removed lasts; removal height not yet reached cures with time
    "bad-house-member-prior",
        // shape fPresent>1 lasts; a stale key record can return (re-ADD restores it, purge re-empties: ABA)
    "bad-house-rate-ahead",
        // named post or key count is ahead of the house's: the op it follows isn't on this branch (a reorg took it
        // back, or it is still pooled); it cures when that op confirms
    "bad-house-rate-approver",
        // approver not active, wrong count or bad sig lasts; an index past the partner list cures if an ADMIT confirms
    "bad-house-rate-rise",
        // curable if bid is within (1+rise) x the current bid (window base rises with time); lasting above that
    "bad-house-rate-usd-rise", // as bad-house-rate-rise, for the USD bid of a POST_USD (D-2026-12-23-3)
    "bad-house-reclaim-partner",
        // index past the partner list: an ADMIT can extend a non-full multi-partner house (curable); solo or terminal
        // house lasts
    "bad-house-release-approver",
        // approver not active, wrong count or bad sig lasts; an index past the partner list cures if an ADMIT confirms
    "bad-house-release-not-open",
        // not effectively Open: stressed/deferred can clear (curable); insolvent or wound down is terminal (lasting)
    "bad-house-topup-partner",
        // index past the partner list: an ADMIT can extend a non-full multi-partner house (curable); solo or terminal
        // house lasts
    "bad-house-vault-ahead",
        // named vault-op count is ahead of the house's: the op it follows isn't on this branch (a reorg took it back,
        // or it is still pooled); it cures when that op confirms
    "bad-house-vault-approver",
        // approver not active, wrong count or bad sig lasts; an index past the partner list cures if an ADMIT confirms
    "bad-house-winddown-approver",
        // approver not active, wrong count or bad sig lasts; an index past the partner list cures if an ADMIT confirms
    "bad-house-winddown-closed",
        // not effectively Open: stressed/deferred can clear (curable); insolvent or wound down is terminal (lasting)
    // note
    "bad-note-claim-over-entitlement",
        // takes more than the entitlement. Snapshot materialized: fixed, lasting. Not yet: pot or units may move,
        // curable
    "bad-note-collect-fee", "bad-note-collect-over-entitlement", "bad-note-collect-payout",
        // as bad-note-claim-over-entitlement: the records fix the scripts and fee rates, the snapshot the entitlements
    "bad-note-collect-not-insolvent", // as bad-token-collect-not-insolvent
    "bad-note-collect-unknown",
        // no confirmed record: curable while its registration is pooled or in the block (it confirms); lasting if
        // none was made or a reorg dropped it and its burned coins are back
    "bad-note-lock-approver",
        // wrong count, bad sig or exited signer: lasting. Index past the tip's partner set (pending ADMIT): curable
    "bad-note-lock-house-status",
        // house Deferred (can recover: curable) or Insolvent (absorbing: lasting); check the effective status
    "bad-note-mint-approver",
        // wrong count, bad sig or exited signer: lasting. Index past the tip's partner set (pending ADMIT): curable
    "bad-note-mint-house-not-open",
        // stressed or Deferred (can reopen: curable); Insolvent or wound down (terminal: lasting); check the effective
        // status
    "bad-note-mint-reserve-coin-tagged", // as bad-house-attest-coin-tagged
    "bad-note-protest-prior",
        // stale protest priors. Named heights overwritten: lasting. Only the counter moved (heights match): it can
        // return, curable
    "bad-note-protest-status",
        // house Deferred (can recover: curable) or Insolvent (absorbing: lasting); check the effective status
    "bad-note-redeem-discharge-token-frozen",
        // a delivered token coin has frozen units: an UNFREEZE cures in the demand's first hour; past it the discharge
        // can't pass (token-late, checked after this one), which DischargeTokenWindowPassed reads
    "bad-note-swap-claim-amount",
        // escrow taken differs from entitlement. Snapshot materialized: fixed, lasting. Not yet: pot or units may move,
        // curable
    "bad-note-swap-pay-amount",
        // paid below owed. Before the deadline owed is bid0 and later drops (curable); past it owed only rises
        // (lasting)
    "bad-note-swap-pay-protest-flag",
        // flag 0 but swap now PROTESTED (never reverts: lasting); flag 1 but still PENDING (protest may confirm:
        // curable)
    "bad-note-swap-protest-priors",
        // stale protest priors. Named heights overwritten: lasting. Only the counter moved (heights match): it can
        // return, curable
    "bad-note-swap-protest-status",
        // house Deferred (can recover: curable) or Insolvent (absorbing: lasting); check the effective status
    "bad-note-swap-units",
        // note.cpp: swap has issued outputs (lasting). validation: tip's minted total below swap units, notes from
        // pooled MINT/DISCOUNT (curable)
    "bad-note-swap-unknown",
        // no record (SWAP unconfirmed: curable) or the record is another house's (immutable: lasting); look up the hash
        // lock
    "bad-note-unlock-approver",
        // wrong count, bad sig or exited signer: lasting. Index past the tip's partner set (pending ADMIT): curable
    "bad-note-unlock-house-status",
        // house Deferred (can recover: curable) or Insolvent (absorbing: lasting); check the effective status
    // bill
    "bad-bill-discount-approvers",
        // index beyond current partners curable (pending ADMIT); wrong count, exited partner, bad sig lasting (M, keys
        // immutable)
    "bad-bill-discount-house-status",
        // house not effective Open: Stressed/Deferred can recover (curable); Insolvent or wound down never reopens
        // (lasting)
    "bad-bill-discount-reserve-coin-tagged", // as bad-house-attest-coin-tagged
    "bad-bill-discount-tenor",
        // term+grace beyond nCollectWindow: waiting cures, unless grace >= window (matures first) or discount expiry
        // comes first
    "bad-bill-hclaim-approvers",
        // index beyond current partners curable (pending ADMIT); wrong count, exited partner, bad sig lasting (M, keys
        // immutable)
    "bad-bill-hclaim-bill-mismatch",
        // owner/face/maturity differ: lasting, except bill active with owner 0 (discount reorged out), which a discount
        // cures
    "bad-bill-hclaim-house-failed",
        // owner house Deferred (curable on recovery) or Insolvent (lasting, absorbing; use op 11)
    "bad-bill-hclaimescrow-bill-mismatch",
        // owner/face/maturity differ: lasting, except bill active with owner 0 (discount reorged out), which a discount
        // cures
    "bad-bill-hretire-bill-mismatch",
        // owner/face/maturity differ: lasting, except bill active with owner 0 (discount reorged out), which a discount
        // cures
    "bad-bill-hretire-house-failed",
        // owner house Deferred (curable on recovery) or Insolvent (lasting, absorbing; use op 10)
    "bad-bill-hretireescrow-bill-mismatch",
        // owner/face/maturity differ: lasting, except bill active with owner 0 (discount reorged out), which a discount
        // cures
    "bad-bill-hretirenotes-bill-mismatch",
        // owner/face/maturity differ: lasting, except bill active with owner 0 (discount reorged out), which a discount
        // cures
    "bad-bill-hretirenotes-house-failed",
        // owner house Deferred (curable on recovery) or Insolvent (lasting, absorbing; use op 10)
    "bad-bill-issue-ref-house",
        // ref house id 0 (payload, lasting) or unknown at tip (curable: a pending or reorged REGISTER may confirm)
    "bad-bill-issue-ref-no-rate",
        // ref house never posted: curable when it posts; lasting if Insolvent or wound down (cannot post)
    "bad-bill-recourse-escrow-payment",
        // plain-form tx at a now-Deferred op-8 house curable (recovery); at Insolvent, or underpaid escrow form,
        // lasting
    "bad-bill-recourse-house-held",
        // usually lasting (book exits change holder/status); curable if payload priors already name the post-op-8 state
        // (op 8 reorged out)
    "bad-bill-recourse-payment",
        // plain form underpays the pinned holder (lasting); escrow-form tx after the op-8 house recovered (curable: may
        // defer again)
    "bad-bill-recourse-stray-escrow",
        // escrow-shaped vout[1+] lasting; vout[0] at a recovered named house curable (rarely reached, -payment fires
        // first)
    "bad-bill-titlerelease-house-failed",
        // op-8 house Deferred (curable on recovery) or Insolvent/closed (lasting, absorbing)
    // deposit
    "bad-deposit-claim-over-entitlement",
        // takes more than its share: lasting once the snapshot is frozen; before the first claim the pot can move
    "bad-deposit-demand-house-status",
        // not Open/Stressed: Deferred house can recover (curable); Insolvent is absorbing, claim instead (lasting)
    "bad-deposit-discharge-house-status",
        // not Open/Stressed: Deferred house can recover (curable); Insolvent is absorbing (lasting)
    "bad-deposit-discharge-token-frozen", // as bad-note-redeem-discharge-token-frozen
    "bad-deposit-discharge-underpaid",
        // wrong payout script is lasting; short value: floor rises each block, only a bigger spread (paid with flag)
        // cures
    "bad-deposit-originate-approver",
        // m-of-N: bad sig, count or exited partner is lasting; index past partner list cures if pending ADMIT confirms
    "bad-deposit-originate-house-not-open",
        // house not effectively Open: Stressed/Deferred can recover (curable); Insolvent or WoundDown are terminal
        // (lasting)
    "bad-deposit-protest-house-status",
        // not Open/Stressed: Deferred house can recover (curable); Insolvent is absorbing (lasting)
    "bad-deposit-protest-prior",
        // stale protest priors: a moved nProtestHeight never returns (lasting); open count or demand height alone can
        // return
    "bad-deposit-withdraw-house-not-open",
        // stressed/Deferred house can reopen (curable); Insolvent is absorbing, the receipt must CLAIM instead
        // (lasting)
    // pool
    "bad-pool-create-approver",
        // m-of-N: bad sig, count or exited partner is lasting; index past partner list cures if pending ADMIT confirms
    "bad-pool-create-house-not-open",
        // house not effectively Open: Stressed/Deferred can recover (curable); Insolvent or WoundDown are terminal
        // (lasting)
    "bad-pool-priors-mismatch",
        // priors differ from tip record: escrow inputs from a pooled pool op cure on confirm; confirmed escrow inputs,
        // lasting
    "bad-pool-retire-approver",
        // m-of-N: bad sig, count or exited partner is lasting; index past partner list cures if pending ADMIT confirms
    "bad-pool-retire-priors-mismatch",
        // priors differ from tip record: escrow inputs from a pooled pool op cure on confirm; confirmed escrow inputs,
        // lasting
    // settle
    "bad-settle-approver",
        // lasting: count vs fixed M, bad sig, partner exited (one-way). Curable: index past partner list (an ADMIT may
        // add it)
    "bad-settle-band",
        // lasting in settle.cpp shape (mode/min residual, DoS 100); curable in validation_settle (residual vs current
        // rates, DoS 0)
    "bad-settle-house-ineligible",
        // curable: stressed/deferred or till below floor (an attest cures). Lasting: house insolvent or wound down
    // issued
    "bad-issued-freeze-coin",
        // a target spent on chain, or not a coin of the token, lasts; an unconfirmed one cures when it confirms
    "bad-issued-freeze-sig",
        // not signed by the token's confirmed freeze key: a bad sig, or a confirmed ROTATE_FREEZE moved it (back only
        // by a rotation to the old key: ABA), lasts; signed with the key a pooled rotation moves to, it cures when
        // that confirms (IssuerSlotPooled)
    "bad-issued-mint-sig", // as bad-issued-freeze-sig, for the issuer key and a ROTATE_ISSUER
    "bad-issued-pool-kind",
        // LP or general token: lasting; dollar token before nDollarPoolTime (main 2027-10-31, regtest never), gold
        // token before the gold and USD switch (D-2026-12-23-3): curable when the rule switches on
    "bad-issued-rotate-freeze-sig", // as bad-issued-freeze-sig, for a ROTATE_FREEZE
    "bad-issued-rotate-sig", // as bad-issued-mint-sig, for a rotation
    "bad-issued-rotate-token",
        // null token id (payload) lasts; a token unknown at the tip (its CREATE reorged out) cures when that confirms
    // token
    "bad-token-claim-not-insolvent",
        // curable while the house is not yet insolvent; lasting if it is WOUNDDOWN (terminal, never insolvent)
    "bad-token-collect-not-insolvent",
        // not insolvent: curable while open, stressed or deferred (may still fail); lasting when the house is wound
        // down
    "bad-token-keyset-approver",
        // bad count, order, signature or exited partner: lasting; index past the partner list (pending ADMIT): curable
    // other
    "bad-withdrawal-not-new",
        // block-only (ConnectBlock/CheckBlock): id already in the DB (lasting) or a twin earlier in the same block
        // (block composition)
    "verify-withdrawal-refund-invalid",
        // lasting: bad sig, destination mismatch, row SPENT. Curable: row unknown yet, or IN_BUNDLE (bundle may fail)
    "withdrawal-not-new",
        // lasting: id twice in tx or already in withdrawal DB (debug "already exists"). Curable: a pooled tx creates it
    // ---- Waiting on chain state that can still arrive or come back: a parent or input to confirm, a height or
    // time to come, a house to recover or attest, a rate, cap, balance or record to change; and checks only a
    // block reaches.
    // txns
    "bad-txns-BIP30", "bad-txns-accumulated-fee-outofrange", "bad-txns-asset-colour", "bad-txns-duplicate",
    "bad-txns-inputs-missingorspent", "bad-txns-nonfinal", "bad-txns-nonstandard-inputs",
    "bad-txns-premature-spend-of-coinbase", "bad-txns-spends-conflicting-tx",
    // house
    "bad-house-admit-expiry-far",
    // The family rules' approval expiry: too far ahead (the chain catches up), or carried below the switch (after a
    // reorg; valid again at the switch).
    "bad-house-exit-expiry-far", "bad-house-winddown-expiry-far", "bad-house-defer-expiry-far",
    "bad-house-release-expiry-far", "bad-house-exit-trailer-early", "bad-house-winddown-trailer-early",
    "bad-house-defer-trailer-early", "bad-house-release-trailer-early", "bad-bill-issue-expiry-far",
    "bad-bill-issue-trailer-early",
    // A token claim's keyset txids carried below the family rules' switch (after a reorg; valid again at the switch).
    "bad-token-claim-trailer-early",
    "bad-house-attest-asof-unknown", "bad-house-attest-coin-immature",
    "bad-house-attest-future", "bad-house-charter-noclock", "bad-house-close-book-open", "bad-house-close-claims-unpaid",
    "bad-house-close-collecting",
    "bad-house-close-incomplete", "bad-house-close-swaps-pending", "bad-house-close-token-claims-unpaid",
    "bad-house-close-window-open", "bad-house-coinbase",
    "bad-house-defer-attest-stale", "bad-house-defer-episode-cap", "bad-house-defer-lock-short", "bad-house-exit-cap",
    "bad-house-member-multiple-ops", "bad-house-member-prior-count", "bad-house-merge-input-unseen",
    "bad-house-merge-parts-damaged", "bad-house-merge-pledge-left", "bad-house-merge-pledge-not-yet",
    "bad-house-multiple-ops", "bad-house-not-member", "bad-house-rate-multiple-ops", "bad-house-rate-noclock",
    "bad-house-rate-same-block", "bad-house-reclaim-cap", "bad-house-reclaim-early", "bad-house-reclaim-not-tail",
    "bad-house-reclaim-stressed", "bad-house-release-nothing-locked", "bad-house-settle-book-open",
    "bad-house-settle-claims-unpaid", "bad-house-settle-collecting", "bad-house-settle-incomplete",
    "bad-house-settle-notes-outstanding", "bad-house-settle-swaps-outstanding", "bad-house-settle-swaps-pending",
    "bad-house-settle-token-claims-unpaid", "bad-house-stale-base",
    "bad-house-topup-merge-required", "bad-house-unknown", "bad-house-winddown-book-open",
    "bad-house-winddown-escrow-input", "bad-house-winddown-incomplete", "bad-house-winddown-liabilities",
    "bad-house-winddown-shortfall",
    // From the family rules' switch, the house's CHANGE or RESERVE list is full (HOUSE_ESCROW_LIST_MAX): an
    // ESCROW_MERGE, or an op spending listed coins, makes room
    "bad-escrow-list-full",
    // D-2026-12-23-3: an op of the gold and USD switch before its height; a native charter entry whose token's
    // CREATE_V2 hasn't confirmed; a proof token coin the house's charter doesn't name (its charter ADD cures, -stale
    // ends it)
    "bad-house-attest-coin-token-charter", "bad-house-charter-native-token", "bad-house-charter-not-yet",
    "bad-house-rate-not-yet", "bad-house-rate-usd-same-block", "bad-house-vault-not-yet",
    "bad-house-attest-token-proofs-not-active",
    // note
    "bad-claim-register-not-active", "bad-claim-register-not-insolvent", "bad-claim-register-total",
    "bad-note-collect-book-underflow", "bad-note-collect-collecting", "bad-note-collect-no-price",
    "bad-note-collect-not-active", "bad-note-collect-swaps-pending", "bad-note-collect-underflow",
    "bad-note-claim-collecting", "bad-note-claim-no-price", "bad-note-claim-not-insolvent",
    "bad-note-claim-swaps-pending", "bad-note-claim-underflow", "bad-note-coinbase",
    "bad-note-demand-preauth-queue-required", "bad-note-demand-preauth-required", "bad-note-demand-queue-not-deferred",
    "bad-note-lock-over-outstanding", "bad-note-mint-over-cap", "bad-note-mint-rate-stale",
    "bad-note-mint-reserve-asof-unknown", "bad-note-mint-reserve-coin-immature", "bad-note-mint-under-reserved",
    "bad-note-protest-early", "bad-note-redeem-brassage-missing",
    "bad-note-redeem-brassage-no-price", "bad-note-redeem-brassage-short", "bad-note-redeem-brassage-unexpected",
    "bad-note-redeem-deferred", "bad-note-redeem-discharge-house-key", "bad-note-redeem-interest-short",
    "bad-note-redeem-no-rate", "bad-note-redeem-rate", "bad-note-redeem-underflow", "bad-note-swap-claim-collecting",
    "bad-note-swap-claim-early", "bad-note-swap-claim-no-price", "bad-note-swap-claim-not-insolvent",
    "bad-note-swap-claim-swaps-pending", "bad-note-swap-expire-early", "bad-note-swap-expire-no-rate",
    "bad-note-swap-expire-rate", "bad-note-swap-no-rate", "bad-note-swap-noclock", "bad-note-swap-pay-house",
    "bad-note-swap-pay-no-rate", "bad-note-swap-pay-rate", "bad-note-swap-protest-clock",
    "bad-note-swap-protest-early", "bad-note-swap-rate", "bad-note-swap-spread-owed", "bad-note-swap-token",
    "bad-note-unknown-house", "bad-note-unlock-over-locked",
    // D-2026-12-23-3: before the switch; a USD choice at a house with no USD bid (its POST_USD cures); as
    // bad-house-attest-coin-token-charter. S + 11 passing ends each (demand-expired)
    "bad-note-demand-choice-no-usd-rate", "bad-note-demand-choice-not-yet",
    "bad-note-mint-reserve-coin-token-charter", "bad-note-redeem-discharge-choice-not-yet",
    // bill
    "bad-bill-claim-early", "bad-bill-coinbase", "bad-bill-discount-capital-cap", "bad-bill-discount-expiry-far",
    "bad-bill-discount-match-funding", "bad-bill-discount-no-house", "bad-bill-discount-rate-stale",
    "bad-bill-discount-reserve-asof-unknown", "bad-bill-discount-reserve-cap",
    "bad-bill-discount-reserve-coin-immature", "bad-bill-hclaim-early", "bad-bill-hclaim-no-house",
    "bad-bill-hclaimescrow-early", "bad-bill-hclaimescrow-house-not-failed", "bad-bill-hclaimescrow-no-house",
    "bad-bill-hretire-no-house", "bad-bill-hretire-no-rate", "bad-bill-hretire-rate",
    "bad-bill-hretireescrow-house-not-failed", "bad-bill-hretireescrow-no-house", "bad-bill-hretireescrow-no-rate",
    "bad-bill-hretireescrow-rate", "bad-bill-hretirenotes-no-house", "bad-bill-hretirenotes-no-rate",
    "bad-bill-hretirenotes-rate", "bad-bill-issue-tenor", "bad-bill-recourse-early", "bad-bill-recourse-no-rate",
    "bad-bill-recourse-rate", "bad-bill-retire-no-rate", "bad-bill-retire-rate", "bad-bill-titlerelease-active",
    "bad-bill-unknown",
    "bad-bill-discount-reserve-coin-token-charter", // D-2026-12-23-3: as bad-house-attest-coin-token-charter
    // deposit
    "bad-deposit-claim-register-not-active", "bad-deposit-claim-register-not-insolvent",
    "bad-deposit-claim-register-total",
    "bad-deposit-amount-range", "bad-deposit-claim-collecting", "bad-deposit-claim-no-price",
    "bad-deposit-claim-no-receipt", "bad-deposit-claim-not-insolvent", "bad-deposit-claim-swaps-pending",
    // D-2026-12-23-9: a demand signed for a bid height above the next block (h < S), or carrying S before the switch:
    // the chain reaches S, and the switch's height, in time.
    "bad-note-demand-bid-height", "bad-deposit-demand-bid-height", "bad-note-demand-bid-height-not-yet",
    "bad-deposit-demand-bid-height-not-yet",
    "bad-deposit-demand-early", "bad-deposit-demand-no-receipt", "bad-deposit-discharge-accounting",
    "bad-deposit-discharge-brassage-missing", "bad-deposit-discharge-brassage-short",
    "bad-deposit-discharge-brassage-unexpected", "bad-deposit-discharge-house-key", "bad-deposit-discharge-no-rate",
    "bad-deposit-discharge-no-receipt", "bad-deposit-discharge-prior", "bad-deposit-discharge-rate",
    "bad-deposit-duplicate", "bad-deposit-l1", "bad-deposit-not-matured", "bad-deposit-originate-match-funding",
    "bad-deposit-originate-over-cap", "bad-deposit-originate-rate-stale", "bad-deposit-originate-term-too-long",
    "bad-deposit-protest-custody", "bad-deposit-protest-early", "bad-deposit-transfer-no-receipt",
    "bad-deposit-unknown-house", "bad-deposit-withdraw-accounting", "bad-deposit-withdraw-no-rate",
    // invariant guards on the book's weight, curable as the -accounting ones beside them (a later ORIGINATE grows it)
    "bad-deposit-withdraw-book-underflow", "bad-deposit-discharge-book-underflow",
    "bad-deposit-withdraw-no-receipt", "bad-deposit-withdraw-rate",
    // D-2026-12-23-3: as the note demand's and discharge's
    "bad-deposit-demand-choice-no-usd-rate", "bad-deposit-demand-choice-not-yet",
    "bad-deposit-discharge-choice-not-yet", "bad-deposit-protest-choice-not-yet",
    // pool
    "bad-pool-already-exists", "bad-pool-closed", "bad-pool-multiple-ops", "bad-pool-retire-trigger-not-insolvent",
    "bad-pool-retire-underflow", "bad-pool-unknown-house", "bad-pool-unknown-pool",
    // settle
    "bad-settle-band-too-wide", "bad-settle-cadence", "bad-settle-net-band-too-wide", "bad-settle-net-no-rate",
    "bad-settle-net-not-attested", "bad-settle-no-rate", "bad-settle-unknown-house",
    // issued
    "bad-issued-burn-supply", "bad-issued-burn-token", "bad-issued-coinbase", "bad-issued-freeze-direction",
    "bad-issued-freeze-token", "bad-issued-frozen-flow", "bad-issued-internal-inputs", "bad-issued-mint-supply",
    "bad-issued-mint-token", "bad-issued-pool-token", "bad-issued-pool-unknown",
    // D-2026-12-23-3 and -4: a second-form op or a rotation before the switch; a freeze-key removal while units are
    // frozen (an UNFREEZE cures); a token with a freeze key, which a ROTATE_FREEZE can remove, pooled; the frozen
    // total's guard (unreachable: it covers each coin; a FREEZE raises it)
    "bad-issued-freeze-total", "bad-issued-op-not-yet", "bad-issued-pool-freeze-key", "bad-issued-rotate-frozen",
    // token
    "bad-token-collect-collecting", "bad-token-collect-no-price", "bad-token-collect-swaps-pending",
    "bad-token-collect-underflow", "bad-token-collect-window-open", "bad-token-post-keyset",
    // asset
    "bad-asset-genesis-coinbase", "bad-asset-internal-inputs",
    // other
    "bad-blk-bill-slot", "bad-blk-freeze-spend", "bad-blk-length", "bad-blk-sigops", "bad-blk-swap-lock-slot",
    "bad-blk-token-lp-slot", "bad-blk-token-slot", "bad-blk-weight", "bad-bmm", "bad-bmm-time",
    "bad-bundle-block-mark", "bad-bundle-block-refund", "bad-bundle-hash-null", "bad-bundle-invalid",
    "bad-bundle-mark-duplicate", "bad-bundle-mark-l1", "bad-bundle-mark-not-pending", "bad-bundle-not-new",
    "bad-bundle-still-pending",
    "bad-cb-amount", "bad-cb-height", "bad-cb-length", "bad-cb-missing", "bad-cb-multiple", "bad-clock-record-missing",
    "bad-fork-prior-to-checkpoint", "bad-header-withdrawal-bundle-commit", "bad-header-withdrawal-bundle-nonnull",
    "bad-mc-order", "bad-mc-prev", "bad-mc-prev-orphaned", "bad-op-table-apply", "bad-prevblk",
    "bad-prevblk-l1-orphaned", "bad-prevblk-selfcheck", "bad-sc-prev",
    "bad-shortfall-below-start", "bad-shortfall-duplicate", "bad-shortfall-expected", "bad-shortfall-l1",
    "bad-shortfall-l1-order", "bad-shortfall-l1-unlisted", "bad-txnmrklroot", "bad-version-commit",
    "bad-withdrawal-bundle-commit", "bad-witness-merkle-match", "bad-witness-nonce-size", "bad-witness-nonstandard",
    "bad-blk-legacy-sigops", "bad-txns-legacy-sigops",   // from the family rules' switch: the per-block budgets
    "bad-blk-sigchecks", "bad-txns-sigchecks",           // the same (block cost, part 3)
    "bad-blk-walk-units",
    // Core's two block refusals with no reject code (a known-invalid block's header again; a parent we don't have)
    "duplicate", "prev-blk-not-found",
};

/** bad-issued-freeze-coin names no cause. A FREEZE or UNFREEZE target that is spent on chain, or is a confirmed coin
 *  that isn't one of the token's, lasts; a target that is only unconfirmed cures when it confirms (the check refuses
 *  a coin at MEMPOOL_HEIGHT, issued_connect.cpp). True if some target is gone: it is not in the confirmed UTXO set,
 *  and the tx that makes it is neither in the mempool nor a pending tx of this wallet. Caller holds cs_main and
 *  cs_wallet. */
static bool FreezeTargetGone(const CWallet* pwallet, const CTransaction& tx)
{
    AssertLockHeld(cs_main);
    IssuedFreeze x;
    if ((tx.nIssuedOp != ISSUED_OP_FREEZE && tx.nIssuedOp != ISSUED_OP_UNFREEZE) ||
        !DecodeIssuedPayload(tx.vchIssuedPayload, x))
        return false;
    for (const COutPoint& o : x.vOutpoint) {
        const Coin& coin = pcoinsTip->AccessCoin(o);
        if (!coin.IsSpent()) {
            if (!coin.fIssued || coin.assetID != x.tokenID)
                return true;
            continue;
        }
        if (mempool.exists(o.hash))
            continue;
        std::map<uint256, CWalletTx>::const_iterator it = pwallet->mapWallet.find(o.hash);
        if (it != pwallet->mapWallet.end() && !it->second.isAbandoned() && it->second.GetDepthInMainChain() == 0)
            continue;
        return true;
    }
    return false;
}

/** The house ops' reasons that come before the house's status, which a house op checks only after its authorizer (RULE-A:
 *  no status or clock read before the authorizer): a TOPUP's partner index, an ATTEST's as-of height and approvers, a
 *  CHARTER's, VAULT's or rate SETKEY's approvers. Each cures, but a house that closed while the op was pending
 *  (insolvent or wound down: both last, and each of these ops is refused at both for good, its -closed) can sit behind
 *  one of them. */
static const char* const HOUSE_REASONS_BEFORE_STATUS[] = {
    "bad-house-topup-partner", "bad-house-attest-future", "bad-house-attest-approver", "bad-house-charter-approver",
    "bad-house-vault-approver", "bad-house-rate-approver",
};

/** True if the house a TOPUP, ATTEST, CHARTER, VAULT or RATE names is closed (insolvent or wound down) at the next
 *  block. Caller holds cs_main. */
static bool HouseOpHouseClosed(const CTransaction& tx)
{
    AssertLockHeld(cs_main);
    uint32_t nHouseID = 0;
    bool fDecoded = false;
    if (tx.nHouseOp == HOUSE_OP_TOPUP) {
        HouseTopup p;
        fDecoded = DecodeHousePayload(tx.vchHousePayload, p);
        nHouseID = p.nHouseID;
    } else if (tx.nHouseOp == HOUSE_OP_ATTEST) {
        HouseAttest p;
        fDecoded = DecodeHousePayload(tx.vchHousePayload, p);
        nHouseID = p.nHouseID;
    } else if (tx.nHouseOp == HOUSE_OP_CHARTER) {
        HouseCharter p;
        fDecoded = DecodeHousePayload(tx.vchHousePayload, p);
        nHouseID = p.nHouseID;
    } else if (tx.nHouseOp == HOUSE_OP_VAULT) {
        HouseVault p;
        fDecoded = DecodeHousePayload(tx.vchHousePayload, p);
        nHouseID = p.nHouseID;
    } else if (tx.nHouseOp == HOUSE_OP_RATE) {
        HouseRate p;
        fDecoded = DecodeHousePayload(tx.vchHousePayload, p);
        nHouseID = p.nHouseID;
    }
    CHouse house;
    if (!fDecoded || !phousetree->GetHouse(nHouseID, house))
        return false;
    const char chEff = HouseEffectiveStatus(house, chainActive.Height() + 1);
    return chEff == HOUSE_STATUS_INSOLVENT || chEff == HOUSE_STATUS_WOUNDDOWN;
}

/** bad-note-redeem-discharge-token-frozen and bad-deposit-discharge-token-frozen name no window. Consensus checks that
 *  the token coins a choice discharge spends are unfrozen (DischargeTokenInputsUnfrozenForChecks) before it checks each
 *  entry's token window (DischargeTokenValueForChecks: token-late), so an UNFREEZE cures the refusal only while every
 *  entry that carries tokens is inside its window. True if one is past it at the next block, measured as consensus
 *  measures it (ClockSince from its demand's height): once the freeze is gone that entry is token-late, which lasts.
 *  An entry's demand height comes from the coins it retires as the confirmed UTXO set holds them (a note's by the
 *  demand id its custody script carries; a deposit's receipts in vin order, so an input not there decides nothing);
 *  one not found, or a clock record missing, decides nothing. Caller holds cs_main. */
static bool DischargeTokenWindowPassedReads(const CTransaction& tx);

/** Its own scope: a damaged read is "not passed" (the discharge is kept). */
static bool DischargeTokenWindowPassed(const CTransaction& tx)
{
    DamageScope scope(DamagePath::Wallet);
    const bool fPassed = DischargeTokenWindowPassedReads(tx);
    if (scope.Damaged()) {
        NoteWalletDamage(scope, __func__);
        return false;
    }
    return fPassed;
}

static bool DischargeTokenWindowPassedReads(const CTransaction& tx)
{
    AssertLockHeld(cs_main);
    std::vector<std::pair<size_t, uint32_t>> vEntry;   // each entry's payout output and demand height (0: unknown)
    if (tx.nVersion == TRANSACTION_NOTE_VERSION && tx.nNoteOp == NOTE_OP_REDEEM) {
        NoteRedeem redeem;
        if (!DecodeNotePayload(tx.vchNotePayload, redeem) || redeem.fPreAuthDischarge != NOTE_DISCHARGE_CHOICE)
            return false;
        std::vector<uint32_t> vHeight(redeem.vDischarge.size(), 0);
        for (const CTxIn& in : tx.vin) {
            const Coin& coin = pcoinsTip->AccessCoin(in.prevout);
            uint256 id;
            if (coin.IsSpent() || !coin.fNote || !NoteCustodyDemandId(coin.out.scriptPubKey, id))
                continue;
            for (size_t k = 0; k < redeem.vDischarge.size(); k++)
                if (redeem.vDischarge[k].demandId == id)
                    vHeight[k] = NoteDemandHeightOf(coin.nDemandHeight);
        }
        for (size_t k = 0; k < vHeight.size(); k++)
            vEntry.emplace_back(NoteDischargePayoutVout(k, redeem.fBrassage != 0), vHeight[k]);
    } else if (tx.nVersion == TRANSACTION_DEPOSIT_VERSION && tx.nDepositOp == DEPOSIT_OP_DISCHARGE) {
        DepositDischarge dc;
        if (!DecodeDepositPayload(tx.vchDepositPayload, dc) || dc.vChoice.empty())
            return false;
        for (const CTxIn& in : tx.vin) {
            const Coin& coin = pcoinsTip->AccessCoin(in.prevout);
            if (coin.IsSpent())
                return false;
            if (coin.fDeposit)
                vEntry.emplace_back(DepositDischargePayoutVout(vEntry.size(), dc.fBrassage != 0),
                                    NoteDemandHeightOf(coin.nDemandHeight));
        }
    }
    const int nNextHeight = chainActive.Height() + 1;
    for (const std::pair<size_t, uint32_t>& e : vEntry) {
        if (e.second == 0 || !FindIssuedOut(tx, (uint32_t)e.first))
            continue;
        if (ClockSince(e.second, nNextHeight).ValueOr(CLOCK_IF_UNKNOWN) > DEMAND_CHOICE_TOKEN_CLOCK_BLOCKS)
            return true;
    }
    return false;
}

/** bad-issued-mint-sig, -freeze-sig, -rotate-sig and -rotate-freeze-sig name no cause either. A bad signature, or a key
 *  a confirmed rotation moved (back only by a rotation to the old key: ABA), lasts. But the mempool checks the
 *  signature against the confirmed key (ConnectIssuedTx) before the token-slot guard, so an op signed with the key a
 *  pooled rotation moves to (a reorg put the confirmed rotation back in the pool after the op was signed) is refused
 *  for its signature, and cures when that rotation confirms. Every issuer op on a token, rotations included, takes the
 *  token's one issuer slot (TokenSlotKeys, the keys the guard reads): true while the mempool holds that slot, and the
 *  refusal is kept; with the slot free no pending rotation can cure it, and it lasts. A slot held by some other issuer
 *  op of the token only puts the call off until that op confirms. Caller holds cs_main. */
static bool IssuerSlotPooled(const CTransaction& tx)
{
    AssertLockHeld(cs_main);
    std::vector<uint256> vSlotKeys;
    TokenSlotKeys(tx, vSlotKeys);
    return !vSlotKeys.empty() && mempool.HaveIdentityKey(vSlotKeys);
}

/** A discharge's bad-note-redeem-discharge-house-key, a POST's bad-token-post-keyset and a KEYSET's
 *  bad-token-keyset-approver are checked before the op's authorizer verifies, and its house's status only after it (RULE-A:
 *  no status or clock read before the authorizer). So a house that closed while the op was pending (insolvent or wound
 *  down: both last) can sit behind one of them. True if the op's house is closed at the next block, where its own status
 *  check refuses it for good (-house-closed, -house-status). Caller holds cs_main. */
static bool NoteOpHouseClosed(const CTransaction& tx)
{
    AssertLockHeld(cs_main);
    uint32_t nHouseID = 0;
    if (tx.nNoteOp == NOTE_OP_REDEEM) {
        NoteRedeem r;
        if (!DecodeNotePayload(tx.vchNotePayload, r))
            return false;
        nHouseID = r.nHouseID;
    } else if (tx.nNoteOp == NOTE_OP_TOKEN_POST) {
        NoteTokenPost p;
        if (!DecodeNotePayload(tx.vchNotePayload, p))
            return false;
        nHouseID = p.nHouseID;
    } else if (tx.nNoteOp == NOTE_OP_TOKEN_KEYSET) {
        NoteTokenKeyset k;
        if (!DecodeNotePayload(tx.vchNotePayload, k))
            return false;
        nHouseID = k.nHouseID;
    } else {
        return false;
    }
    CHouse house;
    if (!phousetree->GetHouse(nHouseID, house))
        return false;
    const char chEff = HouseEffectiveStatus(house, chainActive.Height() + 1);
    return chEff == HOUSE_STATUS_INSOLVENT || chEff == HOUSE_STATUS_WOUNDDOWN;
}

/** Consensus's maturity test for a DISCOUNT at nHeight (CheckBillOperation: the bill's term in clock time). */
static bool DiscountBillMaturedAt(const CBill& bill, int nHeight)
{
    return (uint32_t)nHeight >= TermDeadlineHeight(bill.nIssuedHeight, bill.nMaturityHeight, 0, nHeight)
            .ValueOr(DEADLINE_IF_UNKNOWN);
}

/** Is a DISCOUNT's bill matured at the next block, in clock time, as consensus judges it (bad-bill-discount-matured,
 *  which lasts: the chain clock only moves forward)? A DISCOUNT's -no-house and -approvers (both CURABLE) are checked
 *  before its maturity (RULE-A: no clock read before the authorizers), so a pending discount whose bill matured can sit
 *  behind one of them. The wallet's own builders check this too (DiscountBillMaturedAt) before they sign. Caller holds
 *  cs_main. */
static bool DiscountBillMatured(const CTransaction& tx)
{
    AssertLockHeld(cs_main);
    BillDiscount d;
    if (tx.nBillOp != BILL_OP_DISCOUNT || !DecodeBillPayload(tx.vchBillPayload, d) || !pbilltree)
        return false;
    // Its own scope (the resend and reaccept paths run outside any RPC): a damaged read is "not matured", so the
    // discount is kept and its refusal stays curable.
    DamageScope scope(DamagePath::Wallet);
    CBill bill;
    const bool fMatured = pbilltree->GetBill(d.nBillID, bill) && DiscountBillMaturedAt(bill, chainActive.Height() + 1);
    if (scope.Damaged()) {
        NoteWalletDamage(scope, __func__);
        return false;
    }
    return fMatured;
}

/** A pending FreeBank op the node refuses for a lasting reason can never confirm (the table above). Until abandoned
 *  it keeps its children pending too, and the coins they spend (a holder's notes) vanish from the wallet's views and
 *  coin selection though they are unspent on chain. Only ops (versions TRANSACTION_BILL_VERSION to
 *  TRANSACTION_TOKEN_VERSION): a plain tx is Core's to judge. Missing inputs (no reason), a full mempool, a slot held
 *  and fees are never lasting.
 *  A pool op that spends the contested custody or escrow coin itself needs no entry: a stale one is a conflict
 *  ("Missing inputs"), and the block op that took the coin marks it conflicted (gate pool_stale_op_roundtrip). That is
 *  every note pool op (built on the record's escrow, refused while another op of the pool is pending) and a token pool
 *  op built on the confirmed custody or on our own pending op; one built on another wallet's pending op shares no coin
 *  with the winner, and PoolCustodyConflicts conflicts it. Caller holds cs_main and cs_wallet. */
bool IsFreeBankProofGoneRefusal(const CWallet* pwallet, const CTransaction& tx, const std::string& strReason)
{
    static const std::set<std::string> setLasting(std::begin(LASTING_REFUSALS), std::end(LASTING_REFUSALS));
    if (tx.nVersion < TRANSACTION_BILL_VERSION || tx.nVersion > TRANSACTION_TOKEN_VERSION)
        return false;
    static const std::set<std::string> setBeforeStatus(std::begin(HOUSE_REASONS_BEFORE_STATUS),
                                                       std::end(HOUSE_REASONS_BEFORE_STATUS));
    if (tx.nVersion == TRANSACTION_HOUSE_VERSION && setBeforeStatus.count(strReason))
        return HouseOpHouseClosed(tx);
    if (strReason == "bad-issued-freeze-coin")
        return FreezeTargetGone(pwallet, tx);
    if (strReason == "bad-note-redeem-discharge-token-frozen" || strReason == "bad-deposit-discharge-token-frozen")
        return DischargeTokenWindowPassed(tx);
    if (strReason == "bad-issued-mint-sig" || strReason == "bad-issued-freeze-sig" ||
            strReason == "bad-issued-rotate-sig" || strReason == "bad-issued-rotate-freeze-sig")
        return !IssuerSlotPooled(tx);
    if (tx.nVersion == TRANSACTION_NOTE_VERSION &&
            (strReason == "bad-note-redeem-discharge-house-key" || strReason == "bad-token-post-keyset" ||
             strReason == "bad-token-keyset-approver"))
        return NoteOpHouseClosed(tx);
    if (tx.nVersion == TRANSACTION_BILL_VERSION &&
            (strReason == "bad-bill-discount-no-house" || strReason == "bad-bill-discount-approvers"))
        return DiscountBillMatured(tx);
    return setLasting.count(strReason) > 0;
}

/** A wallet tx that spends an output of one of this wallet's own coinbases which a reorg has taken off the active
 *  chain can never confirm while that block stays off it
 *  (a deposit is credited in a coinbase, and a BMM reorg deeper than COINBASE_MATURITY blocks can drop its block after
 *  the coinbase is spendable). No conflicting tx exists, so the wallet never marks it conflicted, and the coins it spends
 *  (a holder's notes) stay hidden. Returns the orphaned coinbase's txid, or null. Abandoning it is safe if the block
 *  returns: an abandoned tx that confirms is taken back into the wallet. Caller holds cs_main and cs_wallet. */
static uint256 OrphanedCoinbaseInput(const CWallet* pwallet, const CWalletTx& wtx)
{
    for (const CTxIn& in : wtx.tx->vin) {
        std::map<uint256, CWalletTx>::const_iterator it = pwallet->mapWallet.find(in.prevout.hash);
        if (it != pwallet->mapWallet.end() && it->second.IsCoinBase() && it->second.GetDepthInMainChain() <= 0)
            return in.prevout.hash;
    }
    return uint256();
}

/** The count series a house op follows, and the count it names: a charter op its house's charter-op count, a vault op
 *  the vault-op count, a SETKEY the rate-key count, a POST the post count (houserate.h). False for any other tx. */
enum class HouseOpSeries { CHARTER, VAULT, RATE_KEY, RATE_POST };
static bool HouseOpCount(const CTransaction& tx, uint32_t& nHouseID, HouseOpSeries& series, uint64_t& nCount)
{
    if (tx.nVersion != TRANSACTION_HOUSE_VERSION)
        return false;
    if (tx.nHouseOp == HOUSE_OP_RATE) {
        HouseRate rate;
        if (!DecodeHousePayload(tx.vchHousePayload, rate))
            return false;
        if (rate.nKind != HOUSE_RATE_SETKEY && !IsHouseRatePostKind(rate.nKind))
            return false;
        nHouseID = rate.nHouseID;
        series = rate.nKind == HOUSE_RATE_SETKEY ? HouseOpSeries::RATE_KEY : HouseOpSeries::RATE_POST;
        nCount = rate.nPrevSeq;
        return true;
    }
    if (tx.nHouseOp == HOUSE_OP_CHARTER) {
        HouseCharter ch;
        if (!DecodeHousePayload(tx.vchHousePayload, ch))
            return false;
        nHouseID = ch.nHouseID;
        series = HouseOpSeries::CHARTER;
        nCount = ch.nPrevSeq;
        return true;
    }
    if (tx.nHouseOp == HOUSE_OP_VAULT) {
        HouseVault v;
        if (!DecodeHousePayload(tx.vchHousePayload, v))
            return false;
        nHouseID = v.nHouseID;
        series = HouseOpSeries::VAULT;
        nCount = v.nPrevSeq;
        return true;
    }
    return false;
}

/** The house's count in the series at the tip (what an op built now names). Caller holds cs_main. */
static uint64_t HouseOpCountAtTip(uint32_t nHouseID, HouseOpSeries series)
{
    switch (series) {
    case HouseOpSeries::CHARTER: return HouseCharterSeqForChecks(ReadView::SoFar, nHouseID);
    case HouseOpSeries::VAULT: return HouseVaultSeqForChecks(ReadView::SoFar, nHouseID);
    case HouseOpSeries::RATE_KEY: return HouseRateKeySeqForChecks(ReadView::SoFar, nHouseID);
    case HouseOpSeries::RATE_POST: return HouseRatePostSeqForChecks(ReadView::SoFar, nHouseID);
    }
    return 0;
}

/** The pending ops that follow an abandoned charter, vault or rate op: the same house's ops in the same series that
 *  name a count above both the abandoned op's and the tip's. Such an op was built after the abandoned one counted (a
 *  reorg took it back); kept, it would connect after whatever op next takes the abandoned one's count, over it. A
 *  SETKEY also moves the post count, so an abandoned SETKEY takes with it the house's POSTs that name a post count
 *  above the tip's. An op at or below the tip's count is left to its own verdict (it may confirm now). Caller holds
 *  cs_main and cs_wallet. */
static std::vector<uint256> HouseOpsFollowing(const CWallet* pwallet, const CTransaction& txGone)
{
    std::vector<uint256> vFollow;
    uint32_t nHouseID = 0;
    HouseOpSeries series;
    uint64_t nCount = 0;
    if (!HouseOpCount(txGone, nHouseID, series, nCount))
        return vFollow;
    // Its own scope (the resend and reaccept paths run outside any RPC): a damaged count read follows nothing, so no
    // op is abandoned on it (each keeps its own verdict).
    DamageScope scope(DamagePath::Wallet);
    const uint64_t nTip = HouseOpCountAtTip(nHouseID, series);
    const uint64_t nPostTip = HouseOpCountAtTip(nHouseID, HouseOpSeries::RATE_POST);
    if (scope.Damaged()) {
        NoteWalletDamage(scope, __func__);
        return vFollow;
    }
    for (const std::pair<const uint256, CWalletTx>& item : pwallet->mapWallet) {
        const CWalletTx& wtx = item.second;
        if (item.first == txGone.GetHash() || wtx.isAbandoned() || wtx.GetDepthInMainChain() != 0 || wtx.InMempool())
            continue;
        uint32_t nHouseX = 0;
        HouseOpSeries seriesX;
        uint64_t nCountX = 0;
        if (!HouseOpCount(*wtx.tx, nHouseX, seriesX, nCountX) || nHouseX != nHouseID)
            continue;
        if ((seriesX == series && nCountX > nCount && nCountX > nTip) ||
                (series == HouseOpSeries::RATE_KEY && seriesX == HouseOpSeries::RATE_POST && nCountX > nPostTip))
            vFollow.push_back(item.first);
    }
    return vFollow;
}

/** Abandon each FreeBank op whose resend found its proof gone (and, through AbandonTransaction, its in-wallet
 *  descendants), so the coins they held come back; and with a charter, vault or rate op, the pending ops that follow
 *  it (HouseOpsFollowing). AbandonTransaction takes cs_main then cs_wallet: callers either hold neither
 *  (ResendWalletTransactionsBefore, after its wallet-only loop) or both in that order (ReacceptWalletTransactions). */
static void AbandonProofGoneOps(CWallet* pwallet, const std::vector<std::pair<uint256, std::string>>& vGone)
{
    for (const auto& g : vGone) {
        if (!pwallet->AbandonTransaction(g.first))
            continue;
        LogPrintf("%s: abandoned pending FreeBank op %s and its in-wallet descendants: it can't confirm (%s); "
                  "the coins it held are spendable again\n", __func__, g.first.ToString(), g.second);
        LOCK2(cs_main, pwallet->cs_wallet);
        for (const uint256& hash : HouseOpsFollowing(pwallet, *pwallet->mapWallet.at(g.first).tx)) {
            if (pwallet->AbandonTransaction(hash))
                LogPrintf("%s: abandoned pending FreeBank op %s too: it names a later count of the same house's op "
                          "series than %s, which can't confirm\n", __func__, hash.ToString(), g.first.ToString());
        }
    }
}

void CWallet::ReacceptWalletTransactions()
{
    LOCK2(cs_main, cs_wallet);
    // W-8: a pending tx the pool holds is marked in the mempool. A wallet that loadwallet brings in after the node
    // reloaded its mempool got no added-to-mempool notification for its pending txs, and the ATMP below refuses them as
    // already in the pool, so fInMempool stayed false: IsTrusted() failed and their coins left getbalance and listunspent
    // until a block. Only set, never cleared here (security 12-04): a tx just mined whose BlockConnected is still queued
    // reads depth 0 and out of the pool, and clearing it would open abandontransaction on it (and its assert on a pooled
    // child); removals clear the flag through their notifications, and a freshly loaded wallet starts at false. Done
    // before the broadcast check: the flag is a fact about the pool whether or not this wallet relays.
    {
        LOCK(mempool.cs);
        for (std::pair<const uint256, CWalletTx>& item : mapWallet) {
            CWalletTx& wtx = item.second;
            if (!wtx.IsCoinBase() && wtx.GetDepthInMainChain() == 0 && mempool.exists(item.first))
                wtx.fInMempool = true;
        }
    }
    // If transactions aren't being broadcasted, don't let them into local mempool either
    if (!fBroadcastTransactions)
        return;
    std::map<int64_t, CWalletTx*> mapSorted;

    // Sort pending wallet transactions based on their initial wallet insertion order
    for (std::pair<const uint256, CWalletTx>& item : mapWallet)
    {
        const uint256& wtxid = item.first;
        CWalletTx& wtx = item.second;
        assert(wtx.GetHash() == wtxid);

        int nDepth = wtx.GetDepthInMainChain();

        if (!wtx.IsCoinBase() && (nDepth == 0 && !wtx.isAbandoned())) {
            mapSorted.insert(std::make_pair(wtx.nOrderPos, &wtx));
        }
    }

    // Try to add wallet transactions to memory pool
    std::vector<std::pair<uint256, std::string>> vGone;   // ops that can't confirm, abandoned after the loop
    // While blocks are still being connected (a -reindex or an import, or a best header above the tip, as under
    // -reindex-chainstate; headers are ranked by height here) a refusal may be for state not yet built: abandon nothing;
    // the periodic resend, which net_processing runs only after sync, judges the op. An ordinary restart checks against
    // its own tip and abandons.
    const bool fChainBuilding = fReindex || fImporting ||
        (pindexBestHeader && pindexBestHeader->nHeight > chainActive.Height());
    for (std::pair<const int64_t, CWalletTx*>& item : mapSorted) {
        CWalletTx& wtx = *(item.second);
        CValidationState state;
        if (wtx.AcceptToMemoryPool(maxTxFee, state) || fChainBuilding)
            continue;
        if (IsFreeBankProofGoneRefusal(this, *wtx.tx, state.GetRejectReason())) {
            vGone.emplace_back(wtx.GetHash(), state.GetRejectReason());
        } else {
            const uint256 hashCoinbase = OrphanedCoinbaseInput(this, wtx);
            if (!hashCoinbase.IsNull())
                vGone.emplace_back(wtx.GetHash(), "spends an output of coinbase " + hashCoinbase.ToString() +
                                                  ", whose block is off the active chain (TW-7)");
        }
    }
    AbandonProofGoneOps(this, vGone);   // cs_main then cs_wallet, as held here
}

bool CWalletTx::RelayWalletTransaction(CConnman* connman, std::string* pstrRefusal)
{
    assert(pwallet->GetBroadcastTransactions());
    if (!IsCoinBase() && !isAbandoned() && GetDepthInMainChain() == 0)
    {
        CValidationState state;
        /* GetDepthInMainChain already catches known conflicts. */
        const bool fInPool = InMempool() || AcceptToMemoryPool(maxTxFee, state);
        if (!fInPool && pstrRefusal)
            *pstrRefusal = state.GetRejectReason();
        if (fInPool) {
            LogPrintf("Relaying wtx %s\n", GetHash().ToString());
            if (connman) {
                CInv inv(MSG_TX, GetHash());
                connman->ForEachNode([&inv](CNode* pnode)
                {
                    pnode->PushInventory(inv);
                });
                return true;
            }
        }
    }
    return false;
}

std::set<uint256> CWalletTx::GetConflicts() const
{
    std::set<uint256> result;
    if (pwallet != nullptr)
    {
        uint256 myHash = GetHash();
        result = pwallet->GetConflicts(myHash);
        result.erase(myHash);
    }
    return result;
}

CAmount CWalletTx::GetDebit(const isminefilter& filter) const
{
    if (tx->vin.empty())
        return 0;

    CAmount debit = 0;
    if(filter & ISMINE_SPENDABLE)
    {
        if (fDebitCached)
            debit += nDebitCached;
        else
        {
            nDebitCached = pwallet->GetDebit(*tx, ISMINE_SPENDABLE);
            fDebitCached = true;
            debit += nDebitCached;
        }
    }
    if(filter & ISMINE_WATCH_ONLY)
    {
        if(fWatchDebitCached)
            debit += nWatchDebitCached;
        else
        {
            nWatchDebitCached = pwallet->GetDebit(*tx, ISMINE_WATCH_ONLY);
            fWatchDebitCached = true;
            debit += nWatchDebitCached;
        }
    }
    return debit;
}

CAmount CWalletTx::GetCredit(const isminefilter& filter) const
{
    // Must wait until coinbase is safely deep enough in the chain before valuing it
    if (IsCoinBase() && GetBlocksToMaturity() > 0)
        return 0;

    CAmount credit = 0;
    if (filter & ISMINE_SPENDABLE)
    {
        // GetBalance can assume transactions in mapWallet won't change
        if (fCreditCached)
            credit += nCreditCached;
        else
        {
            nCreditCached = pwallet->GetCredit(*tx, ISMINE_SPENDABLE);
            fCreditCached = true;
            credit += nCreditCached;
        }
    }
    if (filter & ISMINE_WATCH_ONLY)
    {
        if (fWatchCreditCached)
            credit += nWatchCreditCached;
        else
        {
            nWatchCreditCached = pwallet->GetCredit(*tx, ISMINE_WATCH_ONLY);
            fWatchCreditCached = true;
            credit += nWatchCreditCached;
        }
    }
    return credit;
}

CAmount CWalletTx::GetImmatureCredit(bool fUseCache) const
{
    if (IsCoinBase() && GetBlocksToMaturity() > 0 && IsInMainChain())
    {
        if (fUseCache && fImmatureCreditCached)
            return nImmatureCreditCached;
        nImmatureCreditCached = pwallet->GetCredit(*tx, ISMINE_SPENDABLE);
        fImmatureCreditCached = true;
        return nImmatureCreditCached;
    }

    return 0;
}

/** One wallet tx's decoded payloads, for IsCreditTaggedOutput asked of each of its outputs in turn: decoded on the first
 *  output and reused, the same answers as a fresh decode. One cache, one transaction. */
struct CreditTagCache {
    BillTagCache bill;
    PoolTagCache pool;
    int64_t nNoteTagged = -1;      // a note op's leading note outputs; -1 until decoded
    int64_t nDepositTagged = -1;   // an ORIGINATE's receipts; -1 until decoded
};

CAmount CWalletTx::GetAvailableCredit(bool fUseCache) const
{
    if (pwallet == nullptr)
        return 0;

    // Must wait until coinbase is safely deep enough in the chain before valuing it
    if (IsCoinBase() && GetBlocksToMaturity() > 0)
        return 0;

    if (fUseCache && fAvailableCreditCached)
        return nAvailableCreditCached;

    CAmount nCredit = 0;
    uint256 hashTx = GetHash();
    // Asset coins (units or control) are not ECX.
    const int nDepth = GetDepthInMainChain();
    const bool fUnconfirmedAssetTx = nDepth <= 0 && pwallet->IsUnconfirmedAssetTx(*this);
    CreditTagCache tagCache;
    for (unsigned int i = 0; i < tx->vout.size(); i++)
    {
        if (!pwallet->IsSpent(hashTx, i))
        {
            if (fUnconfirmedAssetTx || pwallet->IsOutputAssetColoured(*this, i, nDepth))
                continue;
            // Nor are credit-tagged coins, which listunspent hides
            if (pwallet->IsCreditTaggedOutput(*this, i, &tagCache))
                continue;
            const CTxOut &txout = tx->vout[i];
            nCredit += pwallet->GetCredit(txout, ISMINE_SPENDABLE);
            if (!MoneyRange(nCredit))
                throw std::runtime_error(std::string(__func__) + " : value out of range");
        }
    }

    nAvailableCreditCached = nCredit;
    fAvailableCreditCached = true;
    return nCredit;
}

CAmount CWalletTx::GetImmatureWatchOnlyCredit(const bool fUseCache) const
{
    if (IsCoinBase() && GetBlocksToMaturity() > 0 && IsInMainChain())
    {
        if (fUseCache && fImmatureWatchCreditCached)
            return nImmatureWatchCreditCached;
        nImmatureWatchCreditCached = pwallet->GetCredit(*tx, ISMINE_WATCH_ONLY);
        fImmatureWatchCreditCached = true;
        return nImmatureWatchCreditCached;
    }

    return 0;
}

CAmount CWalletTx::GetAvailableWatchOnlyCredit(const bool fUseCache) const
{
    if (pwallet == nullptr)
        return 0;

    // Must wait until coinbase is safely deep enough in the chain before valuing it
    if (IsCoinBase() && GetBlocksToMaturity() > 0)
        return 0;

    if (fUseCache && fAvailableWatchCreditCached)
        return nAvailableWatchCreditCached;

    CAmount nCredit = 0;
    const int nDepth = GetDepthInMainChain();
    const bool fUnconfirmedAssetTx = nDepth <= 0 && pwallet->IsUnconfirmedAssetTx(*this);
    CreditTagCache tagCache;
    for (unsigned int i = 0; i < tx->vout.size(); i++)
    {
        if (!pwallet->IsSpent(GetHash(), i))
        {
            if (fUnconfirmedAssetTx || pwallet->IsOutputAssetColoured(*this, i, nDepth))
                continue;    // asset coins are not ECX
            if (pwallet->IsCreditTaggedOutput(*this, i, &tagCache))
                continue;    // nor are credit-tagged coins
            const CTxOut &txout = tx->vout[i];
            nCredit += pwallet->GetCredit(txout, ISMINE_WATCH_ONLY);
            if (!MoneyRange(nCredit))
                throw std::runtime_error(std::string(__func__) + ": value out of range");
        }
    }

    nAvailableWatchCreditCached = nCredit;
    fAvailableWatchCreditCached = true;
    return nCredit;
}

CAmount CWalletTx::GetChange() const
{
    if (fChangeCached)
        return nChangeCached;
    nChangeCached = pwallet->GetChange(*tx);
    fChangeCached = true;
    return nChangeCached;
}

bool CWalletTx::InMempool() const
{
    return fInMempool;
}

bool CWalletTx::IsTrusted() const
{
    // Quick answer in most cases
    if (!CheckFinalTx(*tx))
        return false;
    int nDepth = GetDepthInMainChain();
    if (nDepth >= 1)
        return true;
    if (nDepth < 0)
        return false;
    if (!bSpendZeroConfChange || !IsFromMe(ISMINE_ALL)) // using wtx's cached debit
        return false;

    // Don't trust unconfirmed transactions from us unless they are in the mempool.
    if (!InMempool())
        return false;

    // Trusted if all inputs are from us and are in the mempool:
    for (const CTxIn& txin : tx->vin)
    {
        // Transactions not sent by us: not trusted
        const CWalletTx* parent = pwallet->GetWalletTx(txin.prevout.hash);
        if (parent == nullptr)
            return false;
        // Bounds-check the parent output before indexing it: indexed blind, a
        // wallet entry whose input references a missing/short parent vout is
        // an out-of-bounds READ - the CScript handed to Solver() is garbage
        // and IsPayToScriptHash() faults, a SIGSEGV inside getbalance ->
        // IsTrusted -> IsMine -> Solver that crashloops the node because the
        // wallet is polled constantly. An unresolvable parent output cannot be
        // proven ours, so the honest answer is "not trusted" - never a crash.
        if (!parent->tx || txin.prevout.n >= parent->tx->vout.size())
            return false;
        const CTxOut& parentOut = parent->tx->vout[txin.prevout.n];
        if (pwallet->IsMine(parentOut) != ISMINE_SPENDABLE)
            return false;
    }
    return true;
}

bool CWalletTx::IsEquivalentTo(const CWalletTx& _tx) const
{
        CMutableTransaction tx1 = *this->tx;
        CMutableTransaction tx2 = *_tx.tx;
        for (auto& txin : tx1.vin) txin.scriptSig = CScript();
        for (auto& txin : tx2.vin) txin.scriptSig = CScript();
        return CTransaction(tx1) == CTransaction(tx2);
}

std::vector<uint256> CWallet::ResendWalletTransactionsBefore(int64_t nTime, CConnman* connman)
{
    std::vector<uint256> result;
    std::vector<std::pair<uint256, std::string>> vGone;   // abandoned after the wallet lock is released
    {
    LOCK2(cs_main, cs_wallet);   // cs_main too: OrphanedCoinbaseInput reads the active chain (GetDepthInMainChain)

    // Sort them in chronological order; within one second, in wallet order (nOrderPos), so a parent made in the same
    // second as its child is resent first (else the child misses its parent and waits for the next resend)
    std::map<std::pair<unsigned int, int64_t>, CWalletTx*> mapSorted;
    for (std::pair<const uint256, CWalletTx>& item : mapWallet)
    {
        CWalletTx& wtx = item.second;
        // Don't rebroadcast if newer than nTime:
        if (wtx.nTimeReceived > nTime)
            continue;
        mapSorted.insert(std::make_pair(std::make_pair(wtx.nTimeReceived, wtx.nOrderPos), &wtx));
    }
    for (auto& item : mapSorted)
    {
        CWalletTx& wtx = *item.second;
        std::string strRefusal;
        if (wtx.RelayWalletTransaction(connman, &strRefusal))
            result.push_back(wtx.GetHash());
        else if (IsFreeBankProofGoneRefusal(this, *wtx.tx, strRefusal))
            vGone.emplace_back(wtx.GetHash(), strRefusal);
        else if (!wtx.IsCoinBase() && !wtx.isAbandoned() && wtx.GetDepthInMainChain() == 0) {
            const uint256 hashCoinbase = OrphanedCoinbaseInput(this, wtx);
            if (!hashCoinbase.IsNull())
                vGone.emplace_back(wtx.GetHash(), "spends an output of coinbase " + hashCoinbase.ToString() +
                                                  ", whose block is off the active chain (TW-7)");
        }
    }
    }
    AbandonProofGoneOps(this, vGone);
    return result;
}

void CWallet::ResendWalletTransactions(int64_t nBestBlockTime, CConnman* connman)
{
    // Do this infrequently and randomly to avoid giving away
    // that these are our transactions.
    if (GetTime() < nNextResend || !fBroadcastTransactions)
        return;
    bool fFirst = (nNextResend == 0);
    nNextResend = GetTime() + GetRand(30 * 60);
    if (fFirst)
        return;

    // Only do it if there's been a new block since last time
    if (nBestBlockTime < nLastResend)
        return;
    nLastResend = GetTime();

    // Rebroadcast unconfirmed txes older than 5 minutes before the last
    // block was found:
    std::vector<uint256> relayed = ResendWalletTransactionsBefore(nBestBlockTime-5*60, connman);
    if (!relayed.empty())
        LogPrintf("%s: rebroadcast %u unconfirmed transactions\n", __func__, relayed.size());
}

/** @} */ // end of mapWallet




/** @defgroup Actions
 *
 * @{
 */


CAmount CWallet::GetBalance() const
{
    CAmount nTotal = 0;
    {
        LOCK2(cs_main, cs_wallet);
        for (const auto& entry : mapWallet)
        {
            const CWalletTx* pcoin = &entry.second;
            if (pcoin->IsTrusted())
                nTotal += pcoin->GetAvailableCredit();
        }
    }

    return nTotal;
}

CAmount CWallet::GetUnconfirmedBalance() const
{
    CAmount nTotal = 0;
    {
        LOCK2(cs_main, cs_wallet);
        for (const auto& entry : mapWallet)
        {
            const CWalletTx* pcoin = &entry.second;
            if (!pcoin->IsTrusted() && pcoin->GetDepthInMainChain() == 0 && pcoin->InMempool())
                nTotal += pcoin->GetAvailableCredit();
        }
    }
    return nTotal;
}

std::string WalletEncryptionWarning(bool fCrypted, CAmount nHeld)
{
    if (fCrypted || nHeld <= 0)
        return "";
    return strprintf("This wallet is NOT encrypted and holds %s %s. Anyone who can read wallet.dat can spend it. "
                     "Encrypt it with encryptwallet \"passphrase\" (the node shuts down; restart it and use "
                     "walletpassphrase \"passphrase\" <seconds> to sign), or keep only a small hot balance in an "
                     "unencrypted wallet that must sign unattended.",
                     FormatMoney(nHeld), CURRENCY_UNIT);
}

std::string CWallet::GetEncryptionWarning() const
{
    if (IsCrypted())
        return "";
    // The balances leave out credit-tagged coins (notes, receipts, pool coins), but those are value an unencrypted
    // wallet puts at risk too
    CAmount nTagged = 0;
    {
        LOCK2(cs_main, cs_wallet);
        for (const auto& entry : mapWallet) {
            const CWalletTx& wtx = entry.second;
            if (wtx.GetDepthInMainChain() < 0)
                continue;
            CreditTagCache tagCache;
            for (unsigned int i = 0; i < wtx.tx->vout.size(); i++)
                if (!IsSpent(entry.first, i) && (IsMine(wtx.tx->vout[i]) & ISMINE_SPENDABLE) &&
                        IsCreditTaggedOutput(wtx, i, &tagCache))
                    nTagged += wtx.tx->vout[i].nValue;
        }
    }
    return WalletEncryptionWarning(false, GetBalance() + GetUnconfirmedBalance() + GetImmatureBalance() + nTagged);
}

CAmount CWallet::GetImmatureBalance() const
{
    CAmount nTotal = 0;
    {
        LOCK2(cs_main, cs_wallet);
        for (const auto& entry : mapWallet)
        {
            const CWalletTx* pcoin = &entry.second;
            nTotal += pcoin->GetImmatureCredit();
        }
    }
    return nTotal;
}

CAmount CWallet::GetWatchOnlyBalance() const
{
    CAmount nTotal = 0;
    {
        LOCK2(cs_main, cs_wallet);
        for (const auto& entry : mapWallet)
        {
            const CWalletTx* pcoin = &entry.second;
            if (pcoin->IsTrusted())
                nTotal += pcoin->GetAvailableWatchOnlyCredit();
        }
    }

    return nTotal;
}

CAmount CWallet::GetUnconfirmedWatchOnlyBalance() const
{
    CAmount nTotal = 0;
    {
        LOCK2(cs_main, cs_wallet);
        for (const auto& entry : mapWallet)
        {
            const CWalletTx* pcoin = &entry.second;
            if (!pcoin->IsTrusted() && pcoin->GetDepthInMainChain() == 0 && pcoin->InMempool())
                nTotal += pcoin->GetAvailableWatchOnlyCredit();
        }
    }
    return nTotal;
}

CAmount CWallet::GetImmatureWatchOnlyBalance() const
{
    CAmount nTotal = 0;
    {
        LOCK2(cs_main, cs_wallet);
        for (const auto& entry : mapWallet)
        {
            const CWalletTx* pcoin = &entry.second;
            nTotal += pcoin->GetImmatureWatchOnlyCredit();
        }
    }
    return nTotal;
}

// Calculate total balance in a different way from GetBalance. The biggest
// difference is that GetBalance sums up all unspent TxOuts paying to the
// wallet, while this sums up both spent and unspent TxOuts paying to the
// wallet, and then subtracts the values of TxIns spending from the wallet. This
// also has fewer restrictions on which unconfirmed transactions are considered
// trusted.
CAmount CWallet::GetLegacyBalance(const isminefilter& filter, int minDepth, const std::string* account) const
{
    LOCK2(cs_main, cs_wallet);

    // Credit-tagged and asset coins are not ECX, on both sides: an output is not added, and an input spending one is
    // not debited (dropping the output alone would still debit the coin when it is spent). getbalance without "*"
    // leaves them out too.
    const auto fnNotECX = [this](const CWalletTx& w, unsigned int n, CreditTagCache* pCache) {
        const int d = w.GetDepthInMainChain();
        return IsCreditTaggedOutput(w, n, pCache) || (d <= 0 && IsUnconfirmedAssetTx(w)) || IsOutputAssetColoured(w, n, d);
    };
    CAmount balance = 0;
    for (const auto& entry : mapWallet) {
        const CWalletTx& wtx = entry.second;
        const int depth = wtx.GetDepthInMainChain();
        if (depth < 0 || !CheckFinalTx(*wtx.tx) || wtx.GetBlocksToMaturity() > 0) {
            continue;
        }

        // Loop through tx outputs and add incoming payments. For outgoing txs,
        // treat change outputs specially, as part of the amount debited.
        CAmount debit = 0;
        for (const CTxIn& txin : wtx.tx->vin) {
            const auto mi = mapWallet.find(txin.prevout.hash);
            if (mi == mapWallet.end() || txin.prevout.n >= mi->second.tx->vout.size())
                continue;
            if ((IsMine(mi->second.tx->vout[txin.prevout.n]) & filter) && !fnNotECX(mi->second, txin.prevout.n, nullptr))
                debit += mi->second.tx->vout[txin.prevout.n].nValue;
        }
        const bool outgoing = debit > 0;
        CreditTagCache tagCache;
        for (unsigned int i = 0; i < wtx.tx->vout.size(); i++) {
            const CTxOut& out = wtx.tx->vout[i];
            if (fnNotECX(wtx, i, &tagCache)) {
                continue;
            }
            if (outgoing && IsChange(out)) {
                debit -= out.nValue;
            } else if (IsMine(out) & filter && depth >= minDepth && (!account || *account == GetAccountName(out.scriptPubKey))) {
                balance += out.nValue;
            }
        }

        // For outgoing txs, subtract amount debited.
        if (outgoing && (!account || *account == wtx.strFromAccount)) {
            balance -= debit;
        }
    }

    if (account) {
        balance += CWalletDB(*dbw).GetAccountCreditDebit(*account);
    }

    return balance;
}

CAmount CWallet::GetAvailableBalance(const CCoinControl* coinControl) const
{
    LOCK2(cs_main, cs_wallet);

    CAmount balance = 0;
    std::vector<COutput> vCoins;
    AvailableCoins(vCoins, true, coinControl);
    for (const COutput& out : vCoins) {
        if (out.fSpendable) {
            balance += out.tx->tx->vout[out.i].nValue;
        }
    }
    return balance;
}

static std::atomic<uint64_t> g_nWalletTagDecodes{0};

uint64_t WalletTagDecodesForTest() { return g_nWalletTagDecodes; }

/** How many leading outputs a v13 op leaves as notes, by its payload (0 when it does not decode or re-issues none). */
static size_t WalletNoteTaggedOutputs(const CTransaction& tx)
{
    if (tx.nNoteOp == NOTE_OP_MINT) {
        g_nWalletTagDecodes++;
        NoteMint m;
        if (DecodeNotePayload(tx.vchNotePayload, m))
            return m.vUnits.size();
    } else if (tx.nNoteOp == NOTE_OP_TRANSFER) {
        g_nWalletTagDecodes++;
        NoteTransfer x;
        if (DecodeNotePayload(tx.vchNotePayload, x))
            return x.vUnits.size();
    } else if (tx.nNoteOp == NOTE_OP_DEMAND) {
        // A DEMAND RE-ISSUES its notes and AddCoins tags them fNote
        // (coins.cpp, the nNoteDemandHeight arm). A demanded note
        // carries an interest clock, so losing it to an unminable
        // spend would strand principal AND accrued deferral interest.
        // TODO: the enumerations here should follow the pool/bill arms
        // onto a shared payload-pure tagger.
        g_nWalletTagDecodes++;
        NoteDemand dm;
        if (DecodeNotePayload(tx.vchNotePayload, dm))
            return dm.vUnits.size();
    } else if (tx.nNoteOp == NOTE_OP_LOCK) {
        // A lock's change notes come back to the holder
        g_nWalletTagDecodes++;
        NoteLock lk;
        if (DecodeNotePayload(tx.vchNotePayload, lk))
            return lk.vChangeUnits.size();
    } else if (tx.nNoteOp == NOTE_OP_UNLOCK) {
        // Released backing is new note coins
        g_nWalletTagDecodes++;
        NoteUnlock ul;
        if (DecodeNotePayload(tx.vchNotePayload, ul))
            return ul.vUnits.size();
    }
    return 0;
}

/** An ORIGINATE's receipt count, by its payload (0 when it does not decode). */
static size_t WalletOriginateReceipts(const CTransaction& tx)
{
    g_nWalletTagDecodes++;
    DepositOriginate o;
    return DecodeDepositPayload(tx.vchDepositPayload, o) ? o.vPrincipal.size() : 0;
}

/** An output consensus locks to a credit operation (bill title or escrow, notes, term-deposit receipts, pool coins,
 *  issued token units). Not ECX: coin selection never offers one (AvailableCoins) and the balance does not count it
 *  (GetAvailableCredit), as listunspent hides it. Asset coins are checked apart. A loop over one tx's outputs passes
 *  one cache, so the tx's payload is decoded once. */
bool CWallet::IsCreditTaggedOutput(const CWalletTx& wtx, unsigned int i, CreditTagCache* pCache) const
{
    // An output the issued-units annex names carries token units (the same payload-pure rule AddCoins tags with);
    // spent as a fee coin it would lose them, so CheckIssuedFlow refuses that spend.
    if (HasIssuedAnnex(wtx.tx->nVersion) && FindIssuedOut(*wtx.tx, i))
        return true;

    // Skip bill title & escrow outputs - locked to bill operations
    // Skip consensus-tagged v11 outputs. Decided by the SAME
    // payload-pure tagger consensus uses, so this skip cannot drift: it
    // covers every op, a DISCOUNT's title AND its minted note leg too
    // (the seller's whole payment sits in those note outputs).
    if (wtx.tx->nVersion == TRANSACTION_BILL_VERSION) {
        Coin coinProbe;
        ApplyBillCoinTags(*wtx.tx, i, coinProbe, pCache ? &pCache->bill : nullptr);
        if (coinProbe.fBill || coinProbe.fBillEscrow || coinProbe.fNote)
            return true;
    }

    // Skip note outputs - they are P2PKH (IsMine) but consensus locks
    // them to v13 TRANSFER/REDEEM; spending one as a base fee coin would
    // build a tx the note guard rejects. MINT, TRANSFER, DEMAND, LOCK
    // (its change) and UNLOCK leave their leading outputs as notes.
    if (wtx.tx->nVersion == TRANSACTION_NOTE_VERSION) {
        if (pCache && pCache->nNoteTagged < 0)
            pCache->nNoteTagged = (int64_t)WalletNoteTaggedOutputs(*wtx.tx);
        if (i < (pCache ? (size_t)pCache->nNoteTagged : WalletNoteTaggedOutputs(*wtx.tx)))
            return true;
    }

    // Skip term-deposit RECEIPT outputs (same reason as notes): P2PKH and
    // IsMine, but consensus locks a receipt coin to its house's v14
    // TRANSFER/WITHDRAW/CLAIM. Offering one as a base fee coin lets a later
    // funding SelectCoins grab it - the wallet then records the receipt as
    // spent by a tx the deposit guard rejects, silently STRANDING the
    // deposit (its liability D stays on the house books but the holder can
    // no longer find the receipt to withdraw/claim). ORIGINATE receipts are
    // vout[0..n-1]; a TRANSFER receipt is vout[0]. WITHDRAW/CLAIM outputs
    // are plain base-coin payouts and stay spendable.
    if (wtx.tx->nVersion == TRANSACTION_DEPOSIT_VERSION) {
        if (wtx.tx->nDepositOp == DEPOSIT_OP_ORIGINATE) {
            if (pCache && pCache->nDepositTagged < 0)
                pCache->nDepositTagged = (int64_t)WalletOriginateReceipts(*wtx.tx);
            if (i < (pCache ? (size_t)pCache->nDepositTagged : WalletOriginateReceipts(*wtx.tx)))
                return true;
        } else if (wtx.tx->nDepositOp == DEPOSIT_OP_TRANSFER && i == 0) {
            return true;
        }
    }

    // Skip pool-tagged outputs - LP coins, note payouts and note/LP
    // change are P2PKH and IsMine, but consensus locks them to v15 ops;
    // offering one as a base fee coin strands it. Decided by the SAME
    // payload-pure tagger consensus uses, so this skip cannot drift.
    // Untagged pool outputs (the plain BTX payouts) stay spendable.
    if (wtx.tx->nVersion == TRANSACTION_POOL_VERSION) {
        Coin coinProbe;
        ApplyPoolCoinTags(*wtx.tx, i, coinProbe, pCache ? &pCache->pool : nullptr);
        if (coinProbe.fNote || coinProbe.fLpShare || coinProbe.fPoolEscrow)
            return true;
    }
    return false;
}

std::vector<bool> CWallet::CreditTaggedOutputsForTest(const CWalletTx& wtx) const
{
    CreditTagCache cache;
    std::vector<bool> v;
    for (unsigned int i = 0; i < wtx.tx->vout.size(); i++)
        v.push_back(IsCreditTaggedOutput(wtx, i, &cache));
    return v;
}

void CWallet::AvailableCoins(std::vector<COutput> &vCoins, bool fOnlySafe, const CCoinControl *coinControl, const CAmount &nMinimumAmount, const CAmount &nMaximumAmount, const CAmount &nMinimumSumAmount, const uint64_t nMaximumCount, const int nMinDepth, const int nMaxDepth) const
{
    AssertLockHeld(cs_main);
    AssertLockHeld(cs_wallet);

    vCoins.clear();
    CAmount nTotal = 0;

    for (const auto& entry : mapWallet)
    {
        const uint256& wtxid = entry.first;
        const CWalletTx* pcoin = &entry.second;

        if (!CheckFinalTx(*pcoin->tx))
            continue;

        if (pcoin->IsCoinBase() && pcoin->GetBlocksToMaturity() > 0)
            continue;

        int nDepth = pcoin->GetDepthInMainChain();
        if (nDepth < 0)
            continue;

        // We should not consider coins which aren't at least in our mempool
        // It's possible for these to be conflicted via ancestors which we may never be able to detect
        if (nDepth == 0 && !pcoin->InMempool())
            continue;

        bool safeTx = pcoin->IsTrusted();

        // We should not consider coins from transactions that are replacing
        // other transactions.
        //
        // Example: There is a transaction A which is replaced by bumpfee
        // transaction B. In this case, we want to prevent creation of
        // a transaction B' which spends an output of B.
        //
        // Reason: If transaction A were initially confirmed, transactions B
        // and B' would no longer be valid, so the user would have to create
        // a new transaction C to replace B'. However, in the case of a
        // one-block reorg, transactions B' and C might BOTH be accepted,
        // when the user only wanted one of them. Specifically, there could
        // be a 1-block reorg away from the chain where transactions A and C
        // were accepted to another chain where B, B', and C were all
        // accepted.
        if (nDepth == 0 && pcoin->mapValue.count("replaces_txid")) {
            safeTx = false;
        }

        // Similarly, we should not consider coins from transactions that
        // have been replaced. In the example above, we would want to prevent
        // creation of a transaction A' spending an output of A, because if
        // transaction B were initially confirmed, conflicting with A and
        // A', we wouldn't want to the user to create a transaction D
        // intending to replace A', but potentially resulting in a scenario
        // where A, A', and D could all be accepted (instead of just B and
        // D, or just A and A' like the user would want).
        if (nDepth == 0 && pcoin->mapValue.count("replaced_by_txid")) {
            safeTx = false;
        }

        if (fOnlySafe && !safeTx) {
            continue;
        }

        if (nDepth < nMinDepth || nDepth > nMaxDepth)
            continue;

        // An unconfirmed asset tx's outputs are never offered as ECX (its
        // colours are not knowable before it confirms, and mempool
        // acceptance refuses spending them anyway).
        const bool fUnconfirmedAssetTx = nDepth <= 0 && IsUnconfirmedAssetTx(*pcoin);

        CreditTagCache tagCache;
        for (unsigned int i = 0; i < pcoin->tx->vout.size(); i++) {
            // Skip asset outputs (units or control) - colour from the UTXO set,
            // the same coins consensus reads, never a per-wallet-tx record.
            if (fUnconfirmedAssetTx || IsOutputAssetColoured(*pcoin, i, nDepth))
                continue;

            // Skip outputs consensus locks to credit operations (see IsCreditTaggedOutput)
            if (IsCreditTaggedOutput(*pcoin, i, &tagCache))
                continue;

            if (pcoin->tx->vout[i].nValue < nMinimumAmount || pcoin->tx->vout[i].nValue > nMaximumAmount)
                continue;

            if (coinControl && coinControl->HasSelected() && !coinControl->fAllowOtherInputs && !coinControl->IsSelected(COutPoint(entry.first, i)))
                continue;

            if (IsLockedCoin(entry.first, i))
                continue;

            if (IsSpent(wtxid, i))
                continue;

            isminetype mine = IsMine(pcoin->tx->vout[i]);

            if (mine == ISMINE_NO) {
                continue;
            }

            bool fSpendableIn = ((mine & ISMINE_SPENDABLE) != ISMINE_NO) || (coinControl && coinControl->fAllowWatchOnly && (mine & ISMINE_WATCH_SOLVABLE) != ISMINE_NO);
            bool fSolvableIn = (mine & (ISMINE_SPENDABLE | ISMINE_WATCH_SOLVABLE)) != ISMINE_NO;

            vCoins.push_back(COutput(pcoin, i, nDepth, fSpendableIn, fSolvableIn, safeTx));

            // Checks the sum amount of all UTXO's.
            if (nMinimumSumAmount != MAX_MONEY) {
                nTotal += pcoin->tx->vout[i].nValue;

                if (nTotal >= nMinimumSumAmount) {
                    return;
                }
            }

            // Checks the maximum number of UTXO's.
            if (nMaximumCount > 0 && vCoins.size() >= nMaximumCount) {
                return;
            }
        }
    }
}

// TODO
// For basic testing this will take in an optional txid
// A better version might take in an asset ID to filter outputs

std::map<CTxDestination, std::vector<COutput>> CWallet::ListCoins() const
{
    // TODO: Add AssertLockHeld(cs_wallet) here.
    //
    // Because the return value from this function contains pointers to
    // CWalletTx objects, callers to this function really should acquire the
    // cs_wallet lock before calling it. However, the current caller doesn't
    // acquire this lock yet. There was an attempt to add the missing lock in
    // https://github.com/bitcoin/bitcoin/pull/10340, but that change has been
    // postponed until after https://github.com/bitcoin/bitcoin/pull/10244 to
    // avoid adding some extra complexity to the Qt code.

    std::map<CTxDestination, std::vector<COutput>> result;
    std::vector<COutput> availableCoins;

    LOCK2(cs_main, cs_wallet);
    AvailableCoins(availableCoins);

    for (auto& coin : availableCoins) {
        CTxDestination address;
        if (coin.fSpendable &&
            ExtractDestination(FindNonChangeParentOutput(*coin.tx->tx, coin.i).scriptPubKey, address)) {
            result[address].emplace_back(std::move(coin));
        }
    }

    std::vector<COutPoint> lockedCoins;
    ListLockedCoins(lockedCoins);
    for (const auto& output : lockedCoins) {
        auto it = mapWallet.find(output.hash);
        if (it != mapWallet.end()) {
            int depth = it->second.GetDepthInMainChain();
            if (depth >= 0 && output.n < it->second.tx->vout.size() &&
                IsMine(it->second.tx->vout[output.n]) == ISMINE_SPENDABLE) {
                CTxDestination address;
                if (ExtractDestination(FindNonChangeParentOutput(*it->second.tx, output.n).scriptPubKey, address)) {
                    result[address].emplace_back(
                        &it->second, output.n, depth, true /* spendable */, true /* solvable */, false /* safe */);
                }
            }
        }
    }

    return result;
}

const CTxOut& CWallet::FindNonChangeParentOutput(const CTransaction& tx, int output) const
{
    const CTransaction* ptx = &tx;
    int n = output;
    while (IsChange(ptx->vout[n]) && ptx->vin.size() > 0) {
        const COutPoint& prevout = ptx->vin[0].prevout;
        auto it = mapWallet.find(prevout.hash);
        if (it == mapWallet.end() || it->second.tx->vout.size() <= prevout.n ||
            !IsMine(it->second.tx->vout[prevout.n])) {
            break;
        }
        ptx = it->second.tx.get();
        n = prevout.n;
    }
    return ptx->vout[n];
}

static void ApproximateBestSubset(const std::vector<CInputCoin>& vValue, const CAmount& nTotalLower, const CAmount& nTargetValue,
                                  std::vector<char>& vfBest, CAmount& nBest, int iterations = 1000)
{
    std::vector<char> vfIncluded;

    vfBest.assign(vValue.size(), true);
    nBest = nTotalLower;

    FastRandomContext insecure_rand;

    for (int nRep = 0; nRep < iterations && nBest != nTargetValue; nRep++)
    {
        vfIncluded.assign(vValue.size(), false);
        CAmount nTotal = 0;
        bool fReachedTarget = false;
        for (int nPass = 0; nPass < 2 && !fReachedTarget; nPass++)
        {
            for (unsigned int i = 0; i < vValue.size(); i++)
            {
                //The solver here uses a randomized algorithm,
                //the randomness serves no real security purpose but is just
                //needed to prevent degenerate behavior and it is important
                //that the rng is fast. We do not use a constant random sequence,
                //because there may be some privacy improvement by making
                //the selection random.
                if (nPass == 0 ? insecure_rand.randbool() : !vfIncluded[i])
                {
                    nTotal += vValue[i].txout.nValue;
                    vfIncluded[i] = true;
                    if (nTotal >= nTargetValue)
                    {
                        fReachedTarget = true;
                        if (nTotal < nBest)
                        {
                            nBest = nTotal;
                            vfBest = vfIncluded;
                        }
                        nTotal -= vValue[i].txout.nValue;
                        vfIncluded[i] = false;
                    }
                }
            }
        }
    }
}

bool CWallet::SelectCoinsMinConf(const CAmount& nTargetValue, const int nConfMine, const int nConfTheirs, const uint64_t nMaxAncestors, std::vector<COutput> vCoins,
                                 std::set<CInputCoin>& setCoinsRet, CAmount& nValueRet) const
{
    setCoinsRet.clear();
    nValueRet = 0;

    // List of values less than target
    boost::optional<CInputCoin> coinLowestLarger;
    std::vector<CInputCoin> vValue;
    CAmount nTotalLower = 0;

    random_shuffle(vCoins.begin(), vCoins.end(), GetRandInt);

    for (const COutput &output : vCoins)
    {
        if (!output.fSpendable)
            continue;

        const CWalletTx *pcoin = output.tx;

        if (output.nDepth < (pcoin->IsFromMe(ISMINE_ALL) ? nConfMine : nConfTheirs))
            continue;

        if (!mempool.TransactionWithinChainLimit(pcoin->GetHash(), nMaxAncestors))
            continue;

        int i = output.i;

        CInputCoin coin = CInputCoin(pcoin, i);

        if (coin.txout.nValue == nTargetValue)
        {
            setCoinsRet.insert(coin);
            nValueRet += coin.txout.nValue;
            return true;
        }
        else if (coin.txout.nValue < nTargetValue + MIN_CHANGE)
        {
            vValue.push_back(coin);
            nTotalLower += coin.txout.nValue;
        }
        else if (!coinLowestLarger || coin.txout.nValue < coinLowestLarger->txout.nValue)
        {
            coinLowestLarger = coin;
        }
    }

    if (nTotalLower == nTargetValue)
    {
        for (const auto& input : vValue)
        {
            setCoinsRet.insert(input);
            nValueRet += input.txout.nValue;
        }
        return true;
    }

    if (nTotalLower < nTargetValue)
    {
        if (!coinLowestLarger)
            return false;
        setCoinsRet.insert(coinLowestLarger.get());
        nValueRet += coinLowestLarger->txout.nValue;
        return true;
    }

    // Solve subset sum by stochastic approximation
    std::sort(vValue.begin(), vValue.end(), CompareValueOnly());
    std::reverse(vValue.begin(), vValue.end());
    std::vector<char> vfBest;
    CAmount nBest;

    ApproximateBestSubset(vValue, nTotalLower, nTargetValue, vfBest, nBest);
    if (nBest != nTargetValue && nTotalLower >= nTargetValue + MIN_CHANGE)
        ApproximateBestSubset(vValue, nTotalLower, nTargetValue + MIN_CHANGE, vfBest, nBest);

    // If we have a bigger coin and (either the stochastic approximation didn't find a good solution,
    //                                   or the next bigger coin is closer), return the bigger coin
    if (coinLowestLarger &&
        ((nBest != nTargetValue && nBest < nTargetValue + MIN_CHANGE) || coinLowestLarger->txout.nValue <= nBest))
    {
        setCoinsRet.insert(coinLowestLarger.get());
        nValueRet += coinLowestLarger->txout.nValue;
    }
    else {
        for (unsigned int i = 0; i < vValue.size(); i++)
            if (vfBest[i])
            {
                setCoinsRet.insert(vValue[i]);
                nValueRet += vValue[i].txout.nValue;
            }

        if (LogAcceptCategory(BCLog::SELECTCOINS)) {
            LogPrint(BCLog::SELECTCOINS, "SelectCoins() best subset: ");
            for (unsigned int i = 0; i < vValue.size(); i++) {
                if (vfBest[i]) {
                    LogPrint(BCLog::SELECTCOINS, "%s ", FormatMoney(vValue[i].txout.nValue));
                }
            }
            LogPrint(BCLog::SELECTCOINS, "total %s\n", FormatMoney(nBest));
        }
    }

    return true;
}

bool CWallet::SelectCoins(const std::vector<COutput>& vAvailableCoins, const CAmount& nTargetValue, std::set<CInputCoin>& setCoinsRet, CAmount& nValueRet, const CCoinControl* coinControl) const
{
    std::vector<COutput> vCoins(vAvailableCoins);

    // coin control -> return all selected outputs (we want all selected to go into the transaction for sure)
    if (coinControl && coinControl->HasSelected() && !coinControl->fAllowOtherInputs)
    {
        for (const COutput& out : vCoins)
        {
            if (!out.fSpendable)
                 continue;
            nValueRet += out.tx->tx->vout[out.i].nValue;
            setCoinsRet.insert(CInputCoin(out.tx, out.i));
        }
        return (nValueRet >= nTargetValue);
    }

    // calculate value from preset inputs and store them
    std::set<CInputCoin> setPresetCoins;
    CAmount nValueFromPresetInputs = 0;

    std::vector<COutPoint> vPresetInputs;
    if (coinControl)
        coinControl->ListSelected(vPresetInputs);
    for (const COutPoint& outpoint : vPresetInputs)
    {
        std::map<uint256, CWalletTx>::const_iterator it = mapWallet.find(outpoint.hash);
        if (it != mapWallet.end())
        {
            const CWalletTx* pcoin = &it->second;
            // Clearly invalid input, fail
            if (pcoin->tx->vout.size() <= outpoint.n)
                return false;
            // A preset input skips AvailableCoins' filters, so refuse an asset
            // coin here - spent as plain ECX it would either break the asset
            // rules or carry units to the payee.
            const int nDepth = pcoin->GetDepthInMainChain();
            if ((nDepth <= 0 && IsUnconfirmedAssetTx(*pcoin)) || IsOutputAssetColoured(*pcoin, outpoint.n, nDepth))
                return false;
            nValueFromPresetInputs += pcoin->tx->vout[outpoint.n].nValue;
            setPresetCoins.insert(CInputCoin(pcoin, outpoint.n));
        } else
            return false; // TODO: Allow non-wallet inputs
    }

    // remove preset inputs from vCoins
    for (std::vector<COutput>::iterator it = vCoins.begin(); it != vCoins.end() && coinControl && coinControl->HasSelected();)
    {
        if (setPresetCoins.count(CInputCoin(it->tx, it->i)))
            it = vCoins.erase(it);
        else
            ++it;
    }

    size_t nMaxChainLength = std::min(gArgs.GetArg("-limitancestorcount", DEFAULT_ANCESTOR_LIMIT), gArgs.GetArg("-limitdescendantcount", DEFAULT_DESCENDANT_LIMIT));
    bool fRejectLongChains = gArgs.GetBoolArg("-walletrejectlongchains", DEFAULT_WALLET_REJECT_LONG_CHAINS);

    bool res = nTargetValue <= nValueFromPresetInputs ||
        SelectCoinsMinConf(nTargetValue - nValueFromPresetInputs, 1, 6, 0, vCoins, setCoinsRet, nValueRet) ||
        SelectCoinsMinConf(nTargetValue - nValueFromPresetInputs, 1, 1, 0, vCoins, setCoinsRet, nValueRet) ||
        (bSpendZeroConfChange && SelectCoinsMinConf(nTargetValue - nValueFromPresetInputs, 0, 1, 2, vCoins, setCoinsRet, nValueRet)) ||
        (bSpendZeroConfChange && SelectCoinsMinConf(nTargetValue - nValueFromPresetInputs, 0, 1, std::min((size_t)4, nMaxChainLength/3), vCoins, setCoinsRet, nValueRet)) ||
        (bSpendZeroConfChange && SelectCoinsMinConf(nTargetValue - nValueFromPresetInputs, 0, 1, nMaxChainLength/2, vCoins, setCoinsRet, nValueRet)) ||
        (bSpendZeroConfChange && SelectCoinsMinConf(nTargetValue - nValueFromPresetInputs, 0, 1, nMaxChainLength, vCoins, setCoinsRet, nValueRet)) ||
        (bSpendZeroConfChange && !fRejectLongChains && SelectCoinsMinConf(nTargetValue - nValueFromPresetInputs, 0, 1, std::numeric_limits<uint64_t>::max(), vCoins, setCoinsRet, nValueRet));

    // because SelectCoinsMinConf clears the setCoinsRet, we now add the possible inputs to the coinset
    setCoinsRet.insert(setPresetCoins.begin(), setPresetCoins.end());

    // add preset inputs to the total value selected
    nValueRet += nValueFromPresetInputs;

    return res;
}

bool CWallet::SignTransaction(CMutableTransaction &tx)
{
    AssertLockHeld(cs_wallet); // mapWallet

    // sign the new tx
    CTransaction txNewConst(tx);
    int nIn = 0;
    for (const auto& input : tx.vin) {
        std::map<uint256, CWalletTx>::const_iterator mi = mapWallet.find(input.prevout.hash);
        if(mi == mapWallet.end() || input.prevout.n >= mi->second.tx->vout.size()) {
            return false;
        }
        const CScript& scriptPubKey = mi->second.tx->vout[input.prevout.n].scriptPubKey;
        const CAmount& amount = mi->second.tx->vout[input.prevout.n].nValue;
        SignatureData sigdata;
        if (!ProduceSignature(TransactionSignatureCreator(this, &txNewConst, nIn, amount, SIGHASH_ALL), scriptPubKey, sigdata)) {
            return false;
        }
        UpdateTransaction(tx, nIn, sigdata);
        nIn++;
    }
    return true;
}

bool CWallet::FundTransaction(CMutableTransaction& tx, CAmount& nFeeRet, int& nChangePosInOut, std::string& strFailReason, bool lockUnspents, const std::set<int>& setSubtractFeeFromOutputs, CCoinControl coinControl)
{
    std::vector<CRecipient> vecSend;

    // Turn the txout set into a CRecipient vector.
    for (size_t idx = 0; idx < tx.vout.size(); idx++) {
        const CTxOut& txOut = tx.vout[idx];
        CRecipient recipient = {txOut.scriptPubKey, txOut.nValue, setSubtractFeeFromOutputs.count(idx) == 1};
        vecSend.push_back(recipient);
    }

    coinControl.fAllowOtherInputs = true;

    for (const CTxIn& txin : tx.vin) {
        coinControl.Select(txin.prevout);
    }

    // Acquire the locks to prevent races to the new locked unspents between the
    // CreateTransaction call and LockCoin calls (when lockUnspents is true).
    LOCK2(cs_main, cs_wallet);

    CReserveKey reservekey(this);
    CWalletTx wtx;
    if (!CreateTransaction(vecSend, wtx, reservekey, nFeeRet, nChangePosInOut, strFailReason, coinControl, false)) {
        return false;
    }

    if (nChangePosInOut != -1) {
        tx.vout.insert(tx.vout.begin() + nChangePosInOut, wtx.tx->vout[nChangePosInOut]);
        // We don't have the normal Create/Commit cycle, and don't want to risk
        // reusing change, so just remove the key from the keypool here.
        reservekey.KeepKey();
    }

    // Copy output sizes from new transaction; they may have had the fee
    // subtracted from them.
    for (unsigned int idx = 0; idx < tx.vout.size(); idx++) {
        tx.vout[idx].nValue = wtx.tx->vout[idx].nValue;
    }

    // Add new txins while keeping original txin scriptSig/order.
    for (const CTxIn& txin : wtx.tx->vin) {
        if (!coinControl.IsSelected(txin.prevout)) {
            tx.vin.push_back(txin);

            if (lockUnspents) {
                LockCoin(txin.prevout);
            }
        }
    }

    return true;
}

OutputType CWallet::TransactionChangeType(OutputType change_type, const std::vector<CRecipient>& vecSend)
{
    // If -changetype is specified, always use that change type.
    if (change_type != OUTPUT_TYPE_NONE) {
        return change_type;
    }

    for (const auto& recipient : vecSend) {
        int witnessversion = 0;
        std::vector<unsigned char> witnessprogram;
        if (recipient.scriptPubKey.IsWitnessProgram(witnessversion, witnessprogram)) {
            return OUTPUT_TYPE_BECH32;
        }
    }

    return OUTPUT_TYPE_LEGACY;
}

bool CWallet::CreateTransaction(const std::vector<CRecipient>& vecSend, CWalletTx& wtxNew, CReserveKey& reservekey, CAmount& nFeeRet,
                                int& nChangePosInOut, std::string& strFailReason, const CCoinControl& coin_control, bool sign)
{
    CAmount nValue = 0;
    int nChangePosRequest = nChangePosInOut;
    unsigned int nSubtractFeeFromAmount = 0;
    for (const auto& recipient : vecSend)
    {
        if (nValue < 0 || recipient.nAmount < 0)
        {
            strFailReason = _("Transaction amounts must not be negative");
            return false;
        }
        nValue += recipient.nAmount;

        if (recipient.fSubtractFeeFromAmount)
            nSubtractFeeFromAmount++;
    }
    if (vecSend.empty())
    {
        strFailReason = _("Transaction must have at least one recipient");
        return false;
    }

    wtxNew.fTimeReceivedIsTxTime = true;
    wtxNew.BindWallet(this);
    CMutableTransaction txNew;

    // Discourage fee sniping.
    //
    // For a large miner the value of the transactions in the best block and
    // the mempool can exceed the cost of deliberately attempting to mine two
    // blocks to orphan the current best block. By setting nLockTime such that
    // only the next block can include the transaction, we discourage this
    // practice as the height restricted and limited blocksize gives miners
    // considering fee sniping fewer options for pulling off this attack.
    //
    // A simple way to think about this is from the wallet's point of view we
    // always want the blockchain to move forward. By setting nLockTime this
    // way we're basically making the statement that we only want this
    // transaction to appear in the next block; we don't want to potentially
    // encourage reorgs by allowing transactions to appear at lower heights
    // than the next block in forks of the best chain.
    //
    // Of course, the subsidy is high enough, and transaction volume low
    // enough, that fee sniping isn't a problem yet, but by implementing a fix
    // now we ensure code won't be written that makes assumptions about
    // nLockTime that preclude a fix later.
    txNew.nLockTime = chainActive.Height();

    // Secondly occasionally randomly pick a nLockTime even further back, so
    // that transactions that are delayed after signing for whatever reason,
    // e.g. high-latency mix networks and some CoinJoin implementations, have
    // better privacy.
    if (GetRandInt(10) == 0)
        txNew.nLockTime = std::max(0, (int)txNew.nLockTime - GetRandInt(100));

    assert(txNew.nLockTime <= (unsigned int)chainActive.Height());
    assert(txNew.nLockTime < LOCKTIME_THRESHOLD);
    FeeCalculation feeCalc;
    CAmount nFeeNeeded;
    unsigned int nBytes;
    {
        std::set<CInputCoin> setCoins;
        LOCK2(cs_main, cs_wallet);
        {
            std::vector<COutput> vAvailableCoins;
            AvailableCoins(vAvailableCoins, true, &coin_control);

            // Create change script that will be used if we need change
            // TODO: pass in scriptChange instead of reservekey so
            // change transaction isn't always pay-to-bitcoin-address
            CScript scriptChange;

            // coin control: send change to custom address
            if (!boost::get<CNoDestination>(&coin_control.destChange)) {
                scriptChange = GetScriptForDestination(coin_control.destChange);
            } else { // no coin control: send change to newly generated address
                // Note: We use a new key here to keep it from being obvious which side is the change.
                //  The drawback is that by not reusing a previous key, the change may be lost if a
                //  backup is restored, if the backup doesn't have the new private key for the change.
                //  If we reused the old key, it would be possible to add code to look for and
                //  rediscover unknown transactions that were written with keys of ours to recover
                //  post-backup change.

                // Reserve a new key pair from key pool
                CPubKey vchPubKey;
                bool ret;
                ret = reservekey.GetReservedKey(vchPubKey, true);
                if (!ret)
                {
                    strFailReason = _("Keypool ran out, please call keypoolrefill first");
                    return false;
                }

                const OutputType change_type = TransactionChangeType(coin_control.change_type, vecSend);

                LearnRelatedScripts(vchPubKey, change_type);
                scriptChange = GetScriptForDestination(GetDestinationForKey(vchPubKey, change_type));
            }
            CTxOut change_prototype_txout(0, scriptChange);
            size_t change_prototype_size = GetSerializeSize(change_prototype_txout, SER_DISK, 0);

            CFeeRate discard_rate = GetDiscardRate(::feeEstimator);
            nFeeRet = 0;
            bool pick_new_inputs = true;
            CAmount nValueIn = 0;
            // Start with no fee and loop until there is enough fee
            while (true)
            {
                nChangePosInOut = nChangePosRequest;
                txNew.vin.clear();
                txNew.vout.clear();
                wtxNew.fFromMe = true;
                bool fFirst = true;

                CAmount nValueToSelect = nValue;
                if (nSubtractFeeFromAmount == 0)
                    nValueToSelect += nFeeRet;
                // vouts to the payees
                for (const auto& recipient : vecSend)
                {
                    CTxOut txout(recipient.nAmount, recipient.scriptPubKey);

                    if (recipient.fSubtractFeeFromAmount)
                    {
                        assert(nSubtractFeeFromAmount != 0);
                        txout.nValue -= nFeeRet / nSubtractFeeFromAmount; // Subtract fee equally from each selected recipient

                        if (fFirst) // first receiver pays the remainder not divisible by output count
                        {
                            fFirst = false;
                            txout.nValue -= nFeeRet % nSubtractFeeFromAmount;
                        }
                    }

                    if (IsDust(txout, ::dustRelayFee))
                    {
                        if (recipient.fSubtractFeeFromAmount && nFeeRet > 0)
                        {
                            if (txout.nValue < 0)
                                strFailReason = _("The transaction amount is too small to pay the fee");
                            else
                                strFailReason = _("The transaction amount is too small to send after the fee has been deducted");
                        }
                        else
                            strFailReason = _("Transaction amount too small");
                        return false;
                    }
                    txNew.vout.push_back(txout);
                }

                // Choose coins to use
                if (pick_new_inputs) {
                    nValueIn = 0;
                    setCoins.clear();
                    if (!SelectCoins(vAvailableCoins, nValueToSelect, setCoins, nValueIn, &coin_control))
                    {
                        strFailReason = _("Insufficient funds");
                        return false;
                    }
                }

                const CAmount nChange = nValueIn - nValueToSelect;

                if (nChange > 0)
                {
                    // Fill a vout to ourself
                    CTxOut newTxOut(nChange, scriptChange);

                    // Never create dust outputs; if we would, just
                    // add the dust to the fee.
                    if (IsDust(newTxOut, discard_rate))
                    {
                        nChangePosInOut = -1;
                        nFeeRet += nChange;
                    }
                    else
                    {
                        if (nChangePosInOut == -1)
                        {
                            // Insert change txn at random position:
                            nChangePosInOut = GetRandInt(txNew.vout.size()+1);
                        }
                        else if ((unsigned int)nChangePosInOut > txNew.vout.size())
                        {
                            strFailReason = _("Change index out of range");
                            return false;
                        }

                        std::vector<CTxOut>::iterator position = txNew.vout.begin()+nChangePosInOut;
                        txNew.vout.insert(position, newTxOut);
                    }
                } else {
                    nChangePosInOut = -1;
                }

                // Fill vin
                //
                // Note how the sequence number is set to non-maxint so that
                // the nLockTime set above actually works.
                //
                // BIP125 defines opt-in RBF as any nSequence < maxint-1, so
                // we use the highest possible value in that range (maxint-2)
                // to avoid conflicting with other possible uses of nSequence,
                // and in the spirit of "smallest possible change from prior
                // behavior."
                const uint32_t nSequence = coin_control.signalRbf ? MAX_BIP125_RBF_SEQUENCE : (CTxIn::SEQUENCE_FINAL - 1);
                for (const auto& coin : setCoins)
                    txNew.vin.push_back(CTxIn(coin.outpoint,CScript(),
                                              nSequence));

                // Fill in dummy signatures for fee calculation.
                if (!DummySignTx(txNew, setCoins)) {
                    strFailReason = _("Signing transaction failed");
                    return false;
                }

                nBytes = GetVirtualTransactionSize(txNew);

                // Remove scriptSigs to eliminate the fee calculation dummy signatures
                for (auto& vin : txNew.vin) {
                    vin.scriptSig = CScript();
                    vin.scriptWitness.SetNull();
                }

                nFeeNeeded = GetMinimumFee(nBytes, coin_control, ::mempool, ::feeEstimator, &feeCalc);

                // If we made it here and we aren't even able to meet the relay fee on the next pass, give up
                // because we must be at the maximum allowed fee.
                if (nFeeNeeded < ::minRelayTxFee.GetFee(nBytes))
                {
                    strFailReason = _("Transaction too large for fee policy");
                    return false;
                }

                if (nFeeRet >= nFeeNeeded) {
                    // Reduce fee to only the needed amount if possible. This
                    // prevents potential overpayment in fees if the coins
                    // selected to meet nFeeNeeded result in a transaction that
                    // requires less fee than the prior iteration.

                    // If we have no change and a big enough excess fee, then
                    // try to construct transaction again only without picking
                    // new inputs. We now know we only need the smaller fee
                    // (because of reduced tx size) and so we should add a
                    // change output. Only try this once.
                    if (nChangePosInOut == -1 && nSubtractFeeFromAmount == 0 && pick_new_inputs) {
                        unsigned int tx_size_with_change = nBytes + change_prototype_size + 2; // Add 2 as a buffer in case increasing # of outputs changes compact size
                        CAmount fee_needed_with_change = GetMinimumFee(tx_size_with_change, coin_control, ::mempool, ::feeEstimator, nullptr);
                        CAmount minimum_value_for_change = GetDustThreshold(change_prototype_txout, discard_rate);
                        if (nFeeRet >= fee_needed_with_change + minimum_value_for_change) {
                            pick_new_inputs = false;
                            nFeeRet = fee_needed_with_change;
                            continue;
                        }
                    }

                    // If we have change output already, just increase it
                    if (nFeeRet > nFeeNeeded && nChangePosInOut != -1 && nSubtractFeeFromAmount == 0) {
                        CAmount extraFeePaid = nFeeRet - nFeeNeeded;
                        std::vector<CTxOut>::iterator change_position = txNew.vout.begin()+nChangePosInOut;
                        change_position->nValue += extraFeePaid;
                        nFeeRet -= extraFeePaid;
                    }
                    break; // Done, enough fee included.
                }
                else if (!pick_new_inputs) {
                    // This shouldn't happen, we should have had enough excess
                    // fee to pay for the new output and still meet nFeeNeeded
                    // Or we should have just subtracted fee from recipients and
                    // nFeeNeeded should not have changed
                    strFailReason = _("Transaction fee and change calculation failed");
                    return false;
                }

                // Try to reduce change to include necessary fee
                if (nChangePosInOut != -1 && nSubtractFeeFromAmount == 0) {
                    CAmount additionalFeeNeeded = nFeeNeeded - nFeeRet;
                    std::vector<CTxOut>::iterator change_position = txNew.vout.begin()+nChangePosInOut;
                    // Only reduce change if remaining amount is still a large enough output.
                    if (change_position->nValue >= MIN_FINAL_CHANGE + additionalFeeNeeded) {
                        change_position->nValue -= additionalFeeNeeded;
                        nFeeRet += additionalFeeNeeded;
                        break; // Done, able to increase fee from change
                    }
                }

                // If subtracting fee from recipients, we now know what fee we
                // need to subtract, we have no reason to reselect inputs
                if (nSubtractFeeFromAmount > 0) {
                    pick_new_inputs = false;
                }

                // Include more fee and try again.
                nFeeRet = nFeeNeeded;
                continue;
            }
        }

        if (nChangePosInOut == -1) reservekey.ReturnKey(); // Return any reserved key if we don't have change

        if (sign)
        {
            CTransaction txNewConst(txNew);
            int nIn = 0;
            for (const auto& coin : setCoins)
            {
                const CScript& scriptPubKey = coin.txout.scriptPubKey;
                SignatureData sigdata;

                if (!ProduceSignature(TransactionSignatureCreator(this, &txNewConst, nIn, coin.txout.nValue, SIGHASH_ALL), scriptPubKey, sigdata))
                {
                    strFailReason = _("Signing transaction failed");
                    return false;
                } else {
                    UpdateTransaction(txNew, nIn, sigdata);
                }

                nIn++;
            }
        }

        // Embed the constructed transaction data in wtxNew.
        wtxNew.SetTx(MakeTransactionRef(std::move(txNew)));

        // Limit size
        if (GetTransactionWeight(*wtxNew.tx) >= MAX_STANDARD_TX_WEIGHT)
        {
            strFailReason = _("Transaction too large");
            return false;
        }
    }

    if (gArgs.GetBoolArg("-walletrejectlongchains", DEFAULT_WALLET_REJECT_LONG_CHAINS)) {
        // Lastly, ensure this tx will pass the mempool's chain limits
        LockPoints lp;
        CTxMemPoolEntry entry(wtxNew.tx, 0, 0, 0, false, false, uint256(), 0, lp);
        CTxMemPool::setEntries setAncestors;
        size_t nLimitAncestors = gArgs.GetArg("-limitancestorcount", DEFAULT_ANCESTOR_LIMIT);
        size_t nLimitAncestorSize = gArgs.GetArg("-limitancestorsize", DEFAULT_ANCESTOR_SIZE_LIMIT)*1000;
        size_t nLimitDescendants = gArgs.GetArg("-limitdescendantcount", DEFAULT_DESCENDANT_LIMIT);
        size_t nLimitDescendantSize = gArgs.GetArg("-limitdescendantsize", DEFAULT_DESCENDANT_SIZE_LIMIT)*1000;
        std::string errString;
        if (!mempool.CalculateMemPoolAncestors(entry, setAncestors, nLimitAncestors, nLimitAncestorSize, nLimitDescendants, nLimitDescendantSize, errString)) {
            strFailReason = _("Transaction has too long of a mempool chain");
            return false;
        }
    }

    LogPrintf("Fee Calculation: Fee:%d Bytes:%u Needed:%d Tgt:%d (requested %d) Reason:\"%s\" Decay %.5f: Estimation: (%g - %g) %.2f%% %.1f/(%.1f %d mem %.1f out) Fail: (%g - %g) %.2f%% %.1f/(%.1f %d mem %.1f out)\n",
              nFeeRet, nBytes, nFeeNeeded, feeCalc.returnedTarget, feeCalc.desiredTarget, StringForFeeReason(feeCalc.reason), feeCalc.est.decay,
              feeCalc.est.pass.start, feeCalc.est.pass.end,
              100 * feeCalc.est.pass.withinTarget / (feeCalc.est.pass.totalConfirmed + feeCalc.est.pass.inMempool + feeCalc.est.pass.leftMempool),
              feeCalc.est.pass.withinTarget, feeCalc.est.pass.totalConfirmed, feeCalc.est.pass.inMempool, feeCalc.est.pass.leftMempool,
              feeCalc.est.fail.start, feeCalc.est.fail.end,
              100 * feeCalc.est.fail.withinTarget / (feeCalc.est.fail.totalConfirmed + feeCalc.est.fail.inMempool + feeCalc.est.fail.leftMempool),
              feeCalc.est.fail.withinTarget, feeCalc.est.fail.totalConfirmed, feeCalc.est.fail.inMempool, feeCalc.est.fail.leftMempool);
    return true;
}


/** CommitTransaction keeps a transaction the mempool refused (to resend it later) and returns true, so a credit op
 *  refused for its house's one op per block, a stale rate or any other pool rule would come back with a txid that is in
 *  no mempool, its coins locked until a resend went through. Called right after each credit op's commit: if the pool
 *  refused it, abandon it (freeing its coins) and say why, as MintNote does. The caller resends once the cause clears
 *  (usually the next block). */
bool RefusedByPool(CWallet* pwallet, const CWalletTx& wtx, const CValidationState& state, std::string& strFail)
{
    if (state.IsValid()) {
        // ATMP returns false on missing inputs without marking the state invalid ("don't set state.Invalid()"), so a
        // valid state alone doesn't mean the pool took it: a counterparty may have spent a coin a part-signed op relies
        // on. With broadcasting off (-walletbroadcast=0, -blocksonly) CommitTransaction never offers it to the pool, and
        // it stays the wallet's to send, as before.
        if (!pwallet->GetBroadcastTransactions() || mempool.exists(wtx.GetHash()))
            return false;
        pwallet->AbandonTransaction(wtx.GetHash());
        strFail = "Refused: an input is missing or already spent (the pool did not take it); rebuild once the coins it "
                  "spends are confirmed and unspent";
        return true;
    }
    pwallet->AbandonTransaction(wtx.GetHash());
    strFail = "Refused: " + FormatStateMessage(state);
    return true;
}

/** From the family rules' switch, the approvals an op's signers give (a WINDDOWN, DEFER, RELEASE, a bill ISSUE) name
 *  their last valid height: this many blocks past the next block, about a day. */
static const uint32_t WALLET_APPROVAL_EXPIRY_BLOCKS = 144;
/** The expiry the wallet writes into such a payload, judged at the next block: none before the switch, where a
 *  present one is refused. cs_main held. */
static uint32_t WalletApprovalExpiry()
{
    AssertLockHeld(cs_main);
    const int nNext = chainActive.Height() + 1;
    return FamilyRulesOn(nNext) ? (uint32_t)nNext + WALLET_APPROVAL_EXPIRY_BLOCKS : 0;
}

bool CWallet::IssueBill(CTransactionRef& tx, std::string& strFail, const std::vector<unsigned char>& vchBody, const CAmount& nAmount, const CAmount& nAmountEscrow, uint32_t nMaturityHeight, uint32_t nGraceBlocks, const CAmount& nFee, uint32_t nRefHouseID)
{
    strFail = "Unknown error!";

    if (!HasWallets()) {
        strFail = "No active wallet!";
        return false;
    }
    if (vchBody.empty() || vchBody.size() > MAX_BILL_BODY_BYTES) {
        strFail = "Invalid encrypted body size!";
        return false;
    }
    if (nAmount <= 0 || nAmountEscrow <= 0) {
        strFail = "Invalid bill amount / escrow amount!";
        return false;
    }


    LOCK2(cs_main, cs_wallet);

    if (nMaturityHeight <= (uint32_t)chainActive.Height()) {
        strFail = "Maturity height must be in the future!";
        return false;
    }

    // Fresh keys per bill (a privacy default). This is the single-wallet
    // issuance handshake: this wallet plays drawer, acceptor and holder.
    CPubKey pubDrawer, pubAcceptor, pubHolder;
    if (!GetKeyFromPool(pubDrawer) || !GetKeyFromPool(pubAcceptor) || !GetKeyFromPool(pubHolder)) {
        strFail = "Keypool ran out, please call keypoolrefill first!";
        return false;
    }

    CKey keyDrawer, keyAcceptor;
    if (!GetKey(pubDrawer.GetID(), keyDrawer) || !GetKey(pubAcceptor.GetID(), keyAcceptor)) {
        strFail = "Failed to load bill signing keys!";
        return false;
    }

    BillIssue issue;
    issue.vchEncryptedBody = vchBody;
    issue.amount = nAmount;
    issue.nMaturityHeight = nMaturityHeight;
    issue.nGraceBlocks = nGraceBlocks;
    issue.vchDrawerPubKey = std::vector<unsigned char>(pubDrawer.begin(), pubDrawer.end());
    issue.vchAcceptorPubKey = std::vector<unsigned char>(pubAcceptor.begin(), pubAcceptor.end());
    issue.vchHolderPubKey = std::vector<unsigned char>(pubHolder.begin(), pubHolder.end());
    issue.nRefHouseID = nRefHouseID;
    issue.nExpiryHeight = WalletApprovalExpiry();   // from the family rules' switch; none before it

    const uint256 billID = BillIDFromBody(vchBody);
    CHouse houseRef;   // the signatures bind the reference house's permanent id
    {
        LOCK(cs_main);
        if (!phousetree->GetHouse(nRefHouseID, houseRef)) { strFail = "Unknown reference house!"; return false; }
    }
    const uint256 sighash = BillIssueDigest(issue, billID, nAmountEscrow, houseRef.houseID);   // V2 with an expiry

    if (!keyDrawer.Sign(sighash, issue.vchDrawerSig) || !keyAcceptor.Sign(sighash, issue.vchAcceptorSig)) {
        strFail = "Failed to sign bill issue!";
        return false;
    }

    CMutableTransaction mtx;
    mtx.nVersion = TRANSACTION_BILL_VERSION;
    mtx.nBillOp = BILL_OP_ISSUE;

    CDataStream ssPayload(SER_NETWORK, PROTOCOL_VERSION);
    ssPayload << issue;
    mtx.vchBillPayload = std::vector<unsigned char>(ssPayload.begin(), ssPayload.end());

    // vout[0] title to the holder, vout[1] the escrow bond
    mtx.vout.push_back(CTxOut(BILL_TITLE_VALUE, GetScriptForDestination(pubHolder.GetID())));
    mtx.vout.push_back(CTxOut(nAmountEscrow, BillEscrowScript(billID)));

    // Fund escrow + title + fee
    const CAmount nTarget = nAmountEscrow + BILL_TITLE_VALUE + nFee;
    std::vector<COutput> vCoins;
    AvailableCoins(vCoins, true /* fOnlySafe */);
    std::set<CInputCoin> setCoins;
    CAmount nAmountRet = CAmount(0);
    if (!SelectCoins(vCoins, nTarget, setCoins, nAmountRet)) {
        strFail = "Could not collect enough coins to fund the bill escrow + fee!";
        return false;
    }

    CReserveKey reserveKey(this);
    const CAmount nChange = nAmountRet - nTarget;
    if (nChange > 0) {
        CPubKey vchPubKey;
        if (!reserveKey.GetReservedKey(vchPubKey)) {
            strFail = "Keypool ran out, please call keypoolrefill first!";
            return false;
        }
        CTxOut out(nChange, GetScriptForDestination(vchPubKey.GetID()));
        if (!IsDust(out, ::dustRelayFee))
            mtx.vout.push_back(out);
    }

    for (const auto& coin : setCoins)
        mtx.vin.push_back(CTxIn(coin.outpoint.hash, coin.outpoint.n, CScript()));

    // Sign the funding inputs
    const CTransaction txToSign = mtx;
    int nIn = 0;
    for (const auto& coin : setCoins) {
        SignatureData sigdata;
        if (!ProduceSignature(TransactionSignatureCreator(this, &txToSign, nIn, coin.txout.nValue, SIGHASH_ALL), coin.txout.scriptPubKey, sigdata)) {
            strFail = "Signing bill issue inputs failed!";
            return false;
        }
        UpdateTransaction(mtx, nIn, sigdata);
        nIn++;
    }

    CWalletTx walletTx;
    walletTx.fTimeReceivedIsTxTime = true;
    walletTx.fFromMe = true;
    walletTx.BindWallet(this);
    walletTx.SetTx(MakeTransactionRef(std::move(mtx)));

    CValidationState state;
    if (!CommitTransaction(walletTx, reserveKey, g_connman.get(), state)) {
        strFail = "Failed to commit bill issue transaction! Reject reason: " + FormatStateMessage(state);
        return false;
    }
    if (RefusedByPool(this, walletTx, state, strFail))
        return false;
    tx = walletTx.tx;

    return true;
}

/** From the family rules' switch a bill's chain holds at most BILL_ENDORSE_MAX_LINKS links: consensus refuses the next
 *  link, by ENDORSE or by DISCOUNT ("-chain-full", which lasts: a chain only grows). The builders check it first. */
static bool BillChainFull(const CBill& bill, int nNextHeight, std::string& strFail)
{
    if (!FamilyRulesOn(nNextHeight) || bill.vEndorsement.size() + 1 <= BILL_ENDORSE_MAX_LINKS)
        return false;
    strFail = strprintf("Bill %u's endorsement chain is full: it holds %u links, the most a chain may hold!",
                        bill.nBillID, (unsigned)bill.vEndorsement.size());
    return true;
}

bool CWallet::EndorseBill(std::string& strFail, uint256& txidOut, const uint32_t nBillID, const std::vector<unsigned char>& vchToPubKey, const CAmount& nFee)
{
    strFail = "Unknown error!";

    if (!HasWallets()) {
        strFail = "No active wallet!";
        return false;
    }

    CPubKey pubTo(vchToPubKey);
    if (!pubTo.IsFullyValid() || vchToPubKey.size() != CPubKey::COMPRESSED_PUBLIC_KEY_SIZE) {
        strFail = "Invalid endorsee pubkey (need 33-byte compressed hex)!";
        return false;
    }


    LOCK2(cs_main, cs_wallet);

    CBill bill;
    if (!pbilltree->GetBill(nBillID, bill)) {
        strFail = "Unknown bill!";
        return false;
    }
    if (bill.status != BILL_STATUS_ACTIVE) {
        strFail = "Bill is not active!";
        return false;
    }
    if (BillChainFull(bill, chainActive.Height() + 1, strFail))
        return false;

    CPubKey pubHolder(bill.vchHolderPubKey);
    CKey keyHolder;
    if (!GetKey(pubHolder.GetID(), keyHolder)) {
        strFail = "This wallet does not hold the bill (holder key missing)!";
        return false;
    }

    const uint32_t nAtHeight = (uint32_t)chainActive.Height();

    BillEndorse endorse;
    endorse.nBillID = nBillID;
    endorse.endorsement.vchFrom = bill.vchHolderPubKey;
    endorse.endorsement.vchTo = vchToPubKey;
    endorse.endorsement.nAtHeight = nAtHeight;

    const uint256 sighash = BillEndorseSigHash(bill.billID, bill.vchHolderPubKey, vchToPubKey, nAtHeight,
                                               (uint32_t)bill.vEndorsement.size());   // the link's index: no replay
    if (!keyHolder.Sign(sighash, endorse.endorsement.vchSig)) {
        strFail = "Failed to sign endorsement!";
        return false;
    }

    CMutableTransaction mtx;
    mtx.nVersion = TRANSACTION_BILL_VERSION;
    mtx.nBillOp = BILL_OP_ENDORSE;

    CDataStream ssPayload(SER_NETWORK, PROTOCOL_VERSION);
    ssPayload << endorse;
    mtx.vchBillPayload = std::vector<unsigned char>(ssPayload.begin(), ssPayload.end());

    // vin[0] = the title, vout[0] = the title moving to the endorsee
    mtx.vin.push_back(CTxIn(bill.outTitle.hash, bill.outTitle.n, CScript()));
    mtx.vout.push_back(CTxOut(BILL_TITLE_VALUE, GetScriptForDestination(pubTo.GetID())));

    // Fund the fee (the title value passes through)
    std::vector<COutput> vCoins;
    AvailableCoins(vCoins, true /* fOnlySafe */);
    std::set<CInputCoin> setCoins;
    CAmount nAmountRet = CAmount(0);
    if (!SelectCoins(vCoins, nFee, setCoins, nAmountRet)) {
        strFail = "Could not collect enough coins to cover the fee!";
        return false;
    }

    CReserveKey reserveKey(this);
    const CAmount nChange = nAmountRet - nFee;
    if (nChange > 0) {
        CPubKey vchPubKey;
        if (!reserveKey.GetReservedKey(vchPubKey)) {
            strFail = "Keypool ran out, please call keypoolrefill first!";
            return false;
        }
        CTxOut out(nChange, GetScriptForDestination(vchPubKey.GetID()));
        if (!IsDust(out, ::dustRelayFee))
            mtx.vout.push_back(out);
    }

    for (const auto& coin : setCoins)
        mtx.vin.push_back(CTxIn(coin.outpoint.hash, coin.outpoint.n, CScript()));

    // Sign: vin[0] against the title's P2PKH(holder), the rest against the
    // selected funding coins
    const CTransaction txToSign = mtx;
    {
        SignatureData sigdata;
        if (!ProduceSignature(TransactionSignatureCreator(this, &txToSign, 0, BILL_TITLE_VALUE, SIGHASH_ALL), GetScriptForDestination(pubHolder.GetID()), sigdata)) {
            strFail = "Signing the title input failed!";
            return false;
        }
        UpdateTransaction(mtx, 0, sigdata);
    }
    int nIn = 1;
    for (const auto& coin : setCoins) {
        SignatureData sigdata;
        if (!ProduceSignature(TransactionSignatureCreator(this, &txToSign, nIn, coin.txout.nValue, SIGHASH_ALL), coin.txout.scriptPubKey, sigdata)) {
            strFail = "Signing endorsement inputs failed!";
            return false;
        }
        UpdateTransaction(mtx, nIn, sigdata);
        nIn++;
    }

    CWalletTx walletTx;
    walletTx.fTimeReceivedIsTxTime = true;
    walletTx.fFromMe = true;
    walletTx.BindWallet(this);
    walletTx.SetTx(MakeTransactionRef(std::move(mtx)));

    CValidationState state;
    if (!CommitTransaction(walletTx, reserveKey, g_connman.get(), state)) {
        strFail = "Failed to commit endorsement transaction! Reject reason: " + FormatStateMessage(state);
        return false;
    }
    if (RefusedByPool(this, walletTx, state, strFail))
        return false;
    txidOut = walletTx.tx->GetHash();

    return true;
}

static bool WalletHouseByCanonical(const uint256& id, CHouse& houseOut);   // defined below

bool CWallet::ReleaseBillTitle(std::string& strFail, uint256& txidOut, const uint32_t nBillID, const CAmount& nFee)
{
    strFail = "Unknown error!";
    if (!HasWallets()) { strFail = "No active wallet!"; return false; }
    LOCK2(cs_main, cs_wallet);

    CBill bill;
    if (!pbilltree->GetBill(nBillID, bill)) { strFail = "Unknown bill!"; return false; }
    if (bill.status == BILL_STATUS_ACTIVE) { strFail = "The bill is still active - its title is live"; return false; }
    // With the family rules on at the next block, an escrowed bill's title is released once its escrow house has
    // recovered (consensus names that house); before the switch it never is.
    const bool fFamily = FamilyRulesOn(chainActive.Height() + 1);
    if (bill.nEscrowHouseID != 0 && !fFamily) {
        strFail = strprintf("Bill %u went into failed house %u's escrow - its title stays where it is", nBillID, bill.nEscrowHouseID);
        return false;
    }
    // The title sits where its last ENDORSE/DISCOUNT put it (a RECOURSE leaves it with the old holder): sign with the
    // coin's own script.
    Coin coin;
    if (bill.outTitle.IsNull() || !pcoinsTip->GetCoin(bill.outTitle, coin) || coin.IsSpent() || !coin.fBill) {
        strFail = "The bill's title coin is not in the UTXO set (already released?)";
        return false;
    }
    if (IsMine(coin.out) == ISMINE_NO) { strFail = "This wallet does not hold the bill's title"; return false; }
    if (nFee < 0 || coin.out.nValue - nFee <= 0) { strFail = "The fee is more than the title's value"; return false; }

    CReserveKey reserveKey(this);
    CPubKey vchPubKey;
    if (!reserveKey.GetReservedKey(vchPubKey)) { strFail = "Keypool ran out, please call keypoolrefill first!"; return false; }
    CTxOut out(coin.out.nValue - nFee, GetScriptForDestination(vchPubKey.GetID()));
    if (IsDust(out, ::dustRelayFee)) { strFail = "The released value after the fee would be dust"; return false; }

    BillTitleRelease rel;
    rel.nBillID = nBillID;
    // Name the house whose custody key holds the title (the escrow house after ops 10/11; else op 8's, and ops 7 and
    // 9's from the switch); refused while it is failed or closed.
    if (bill.nEscrowHouseID != 0 || !bill.hclaimHouseID.IsNull()) {
        CHouse houseHC;
        if (bill.nEscrowHouseID != 0 ? !phousetree->GetHouse(bill.nEscrowHouseID, houseHC)
                                     : !WalletHouseByCanonical(bill.hclaimHouseID, houseHC)) {
            strFail = "The house holding the bill's title is unknown";
            return false;
        }
        const char chHC = HouseEffectiveStatus(houseHC, chainActive.Height() + 1);
        if (HouseClosed(houseHC) || chHC == HOUSE_STATUS_DEFERRED || chHC == HOUSE_STATUS_INSOLVENT) {
            strFail = strprintf("House %u, whose custody key holds this bill's title, has failed: its title stays where "
                                "it is", houseHC.nHouseID);
            return false;
        }
        rel.nHClaimHouseID = houseHC.nHouseID;
    }
    CMutableTransaction mtx;
    mtx.nVersion = TRANSACTION_BILL_VERSION;
    mtx.nBillOp = BILL_OP_TITLE_RELEASE;
    CDataStream ssPayload(SER_NETWORK, PROTOCOL_VERSION);
    ssPayload << rel;
    mtx.vchBillPayload = std::vector<unsigned char>(ssPayload.begin(), ssPayload.end());
    mtx.vin.push_back(CTxIn(bill.outTitle.hash, bill.outTitle.n, CScript()));
    mtx.vout.push_back(out);

    const CTransaction txToSign = mtx;
    SignatureData sigdata;
    if (!ProduceSignature(TransactionSignatureCreator(this, &txToSign, 0, coin.out.nValue, SIGHASH_ALL),
                          coin.out.scriptPubKey, sigdata)) {
        strFail = "Signing the title input failed!";
        return false;
    }
    UpdateTransaction(mtx, 0, sigdata);

    CWalletTx walletTx;
    walletTx.fTimeReceivedIsTxTime = true;
    walletTx.fFromMe = true;
    walletTx.BindWallet(this);
    walletTx.SetTx(MakeTransactionRef(std::move(mtx)));
    CValidationState state;
    if (!CommitTransaction(walletTx, reserveKey, g_connman.get(), state)) {
        strFail = "Failed to commit the title release! Reject reason: " + FormatStateMessage(state);
        return false;
    }
    if (RefusedByPool(this, walletTx, state, strFail))
        return false;
    txidOut = walletTx.tx->GetHash();
    return true;
}

bool CWallet::RetireBill(std::string& strFail, uint256& txidOut, const uint32_t nBillID, const CAmount& nFee,
                         uint64_t nNoteUnits, uint64_t* pnUnitsBurned, uint32_t nMarginBps)
{
    if (pnUnitsBurned)
        *pnUnitsBurned = 0;
    strFail = "Unknown error!";

    if (!HasWallets()) {
        strFail = "No active wallet!";
        return false;
    }


    LOCK2(cs_main, cs_wallet);

    CBill bill;
    if (!pbilltree->GetBill(nBillID, bill)) {
        strFail = "Unknown bill!";
        return false;
    }
    if (bill.status != BILL_STATUS_ACTIVE) {
        strFail = "Bill is not active!";
        return false;
    }
    // A discount house bought this paper: op 3 hard-rejects it
    // (bad-bill-retire-house-held), so retire it as op 7 instead. Same
    // authority (the acceptor), same money (face to the current holder, which
    // is now the house's pinned custody key) - only the book exit differs.
    // Asked to pay part or all in the house's own notes, it is op 9. At a Deferred or Insolvent house it is op 10 -
    // the sECX goes into the house's escrow, notes optional.
    if (bill.nOwnerHouseID != 0) {
        bool fFailed = false;
        CHouse house;
        if (phousetree->GetHouse(bill.nOwnerHouseID, house)) {
            const char chEff = HouseEffectiveStatus(house, chainActive.Height() + 1);
            fFailed = chEff == HOUSE_STATUS_DEFERRED || chEff == HOUSE_STATUS_INSOLVENT;
        }
        if (fFailed || nNoteUnits > 0) {
            uint64_t nBurned = 0;
            if (!HouseHeldRetireBillInNotes(strFail, txidOut, nBurned, bill, nFee, nNoteUnits, fFailed, nMarginBps))
                return false;
            if (pnUnitsBurned)
                *pnUnitsBurned = nBurned;
            return true;
        }
    }
    if (bill.nOwnerHouseID != 0)
        return HouseHeldRetireBill(strFail, txidOut, bill, nFee, nMarginBps);
    if (nNoteUnits > 0) {
        strFail = "Only a bill a discount house holds can be repaid in notes (its own notes)!";
        return false;
    }

    CPubKey pubAcceptor(bill.vchAcceptorPubKey);
    CKey keyAcceptor;
    if (!GetKey(pubAcceptor.GetID(), keyAcceptor)) {
        strFail = "This wallet is not the bill's acceptor (drawee key missing)!";
        return false;
    }

    // Fund face + fee; the escrow input contributes its bond value
    // The face is mg, paid in sECX at the reference house's 30-day highest ask, raised by nMarginBps.
    uint64_t nPrice = 0;
    if (!WalletHouseRate(bill.nRefHouseID, true, nPrice, strFail, 30, WalletRefAnchor(bill.nRefHouseID)))
        return false;
    nPrice = WalletRateWithMargin(nPrice, nMarginBps);
    // D-2026-11-11-2: a retirement (op 3) pays the holder at least the bond (the escrow it takes back).
    const CAmount amountFaceSats = std::max(WalletMgToSats((uint64_t)bill.amount, nPrice), bill.amountEscrow);
    const CAmount nNeeded = amountFaceSats + nFee;
    const CAmount nTargetFunding = nNeeded > bill.amountEscrow ? nNeeded - bill.amountEscrow : CAmount(0);

    std::set<CInputCoin> setCoins;
    CAmount nAmountRet = CAmount(0);
    if (nTargetFunding > 0) {
        std::vector<COutput> vCoins;
        AvailableCoins(vCoins, true /* fOnlySafe */);
        if (!SelectCoins(vCoins, nTargetFunding, setCoins, nAmountRet)) {
            strFail = "Could not collect enough coins to pay the bill face + fee!";
            return false;
        }
    }

    CMutableTransaction mtx;
    mtx.nVersion = TRANSACTION_BILL_VERSION;
    mtx.nBillOp = BILL_OP_RETIRE;

    // vout[0] = face payment to the current holder; change back to us
    mtx.vout.push_back(CTxOut(amountFaceSats, BillScriptForPubKey(bill.vchHolderPubKey)));

    CReserveKey reserveKey(this);
    const CAmount nChange = bill.amountEscrow + nAmountRet - amountFaceSats - nFee;
    if (nChange > 0) {
        CPubKey vchPubKey;
        if (!reserveKey.GetReservedKey(vchPubKey)) {
            strFail = "Keypool ran out, please call keypoolrefill first!";
            return false;
        }
        CTxOut out(nChange, GetScriptForDestination(vchPubKey.GetID()));
        if (!IsDust(out, ::dustRelayFee))
            mtx.vout.push_back(out);
    }
    else if (nChange < 0) {
        strFail = "Escrow + funding does not cover face + fee!";
        return false;
    }

    // vin[0] = the escrow (empty scriptSig - consensus rules govern it)
    mtx.vin.push_back(CTxIn(bill.outEscrow.hash, bill.outEscrow.n, CScript()));
    for (const auto& coin : setCoins)
        mtx.vin.push_back(CTxIn(coin.outpoint.hash, coin.outpoint.n, CScript()));

    // The retire signature binds the exact output set
    BillRetire retire;
    retire.nBillID = nBillID;
    retire.nRateNamed = nPrice;
    WriteC1Payload(mtx.vchBillPayload, retire);   // signed over the finished transaction
    const uint256 sighash = BillRetireSigHash(CTransaction(mtx), bill.billID, false);
    if (!keyAcceptor.Sign(sighash, retire.vchAcceptorSig)) {
        strFail = "Failed to sign bill retirement!";
        return false;
    }

    CDataStream ssPayload(SER_NETWORK, PROTOCOL_VERSION);
    ssPayload << retire;
    mtx.vchBillPayload = std::vector<unsigned char>(ssPayload.begin(), ssPayload.end());

    // Sign the funding inputs (vin[0] escrow stays unsigned)
    const CTransaction txToSign = mtx;
    int nIn = 1;
    for (const auto& coin : setCoins) {
        SignatureData sigdata;
        if (!ProduceSignature(TransactionSignatureCreator(this, &txToSign, nIn, coin.txout.nValue, SIGHASH_ALL), coin.txout.scriptPubKey, sigdata)) {
            strFail = "Signing retirement inputs failed!";
            return false;
        }
        UpdateTransaction(mtx, nIn, sigdata);
        nIn++;
    }

    CWalletTx walletTx;
    walletTx.fTimeReceivedIsTxTime = true;
    walletTx.fFromMe = true;
    walletTx.BindWallet(this);
    walletTx.SetTx(MakeTransactionRef(std::move(mtx)));

    CValidationState state;
    if (!CommitTransaction(walletTx, reserveKey, g_connman.get(), state)) {
        strFail = "Failed to commit retirement transaction! Reject reason: " + FormatStateMessage(state);
        return false;
    }
    if (RefusedByPool(this, walletTx, state, strFail))
        return false;
    txidOut = walletTx.tx->GetHash();

    return true;
}

bool CWallet::ClaimBillEscrow(std::string& strFail, uint256& txidOut, const uint32_t nBillID, const CAmount& nFee)
{
    strFail = "Unknown error!";

    if (!HasWallets()) {
        strFail = "No active wallet!";
        return false;
    }


    LOCK2(cs_main, cs_wallet);

    CBill bill;
    if (!pbilltree->GetBill(nBillID, bill)) {
        strFail = "Unknown bill!";
        return false;
    }
    if (bill.status != BILL_STATUS_ACTIVE) {
        strFail = "Bill is not active!";
        return false;
    }
    // House-held paper defaults into op 8, whose authority is the owning house's
    // QUORUM rather than the single holder key - so this runs from the house's
    // wallet, not the custody-key holder's. That difference is the point: a
    // custody key alone must never be able to direct the escrow payout.
    if (bill.nOwnerHouseID != 0) {
        // At a Deferred or Insolvent house, op 11 - anyone moves the bond into the house's escrow.
        CHouse house;
        if (phousetree->GetHouse(bill.nOwnerHouseID, house)) {
            const char chEff = HouseEffectiveStatus(house, chainActive.Height() + 1);
            if (chEff == HOUSE_STATUS_DEFERRED || chEff == HOUSE_STATUS_INSOLVENT)
                return ClaimBillIntoHouseEscrow(strFail, txidOut, bill, house, nFee);
        }
        return HouseHeldClaimBillEscrow(strFail, txidOut, bill, nFee);
    }
    if ((uint32_t)chainActive.Height() + 1 < TermDeadlineHeight(bill.nIssuedHeight, bill.nMaturityHeight, (uint64_t)bill.nGraceBlocks + 1, chainActive.Height() + 1)
            .ValueOr(DEADLINE_IF_UNKNOWN)) {
        strFail = "Bill has not passed maturity + grace yet!";
        return false;
    }

    CPubKey pubHolder(bill.vchHolderPubKey);
    CKey keyHolder;
    if (!GetKey(pubHolder.GetID(), keyHolder)) {
        strFail = "This wallet does not hold the bill (holder key missing)!";
        return false;
    }

    if (nFee <= 0 || nFee >= bill.amountEscrow) {
        strFail = "Fee must be positive and below the escrow value!";
        return false;
    }

    // Pay the escrow (minus fee) to a fresh key of ours
    CPubKey pubPayout;
    if (!GetKeyFromPool(pubPayout)) {
        strFail = "Keypool ran out, please call keypoolrefill first!";
        return false;
    }

    CMutableTransaction mtx;
    mtx.nVersion = TRANSACTION_BILL_VERSION;
    mtx.nBillOp = BILL_OP_CLAIM;

    mtx.vin.push_back(CTxIn(bill.outEscrow.hash, bill.outEscrow.n, CScript()));
    mtx.vout.push_back(CTxOut(bill.amountEscrow - nFee, GetScriptForDestination(pubPayout.GetID())));

    // The claim signature binds the exact output set
    BillClaim claim;
    claim.nBillID = nBillID;
    WriteC1Payload(mtx.vchBillPayload, claim);   // signed over the finished tx
    const uint256 sighash = BillClaimSigHash(CTransaction(mtx), bill.billID, false);
    if (!keyHolder.Sign(sighash, claim.vchHolderSig)) {
        strFail = "Failed to sign escrow claim!";
        return false;
    }

    CDataStream ssPayload(SER_NETWORK, PROTOCOL_VERSION);
    ssPayload << claim;
    mtx.vchBillPayload = std::vector<unsigned char>(ssPayload.begin(), ssPayload.end());

    CWalletTx walletTx;
    walletTx.fTimeReceivedIsTxTime = true;
    walletTx.fFromMe = true;
    walletTx.BindWallet(this);
    walletTx.SetTx(MakeTransactionRef(std::move(mtx)));

    CReserveKey reserveKey(this);
    CValidationState state;
    if (!CommitTransaction(walletTx, reserveKey, g_connman.get(), state)) {
        strFail = "Failed to commit escrow claim transaction! Reject reason: " + FormatStateMessage(state);
        return false;
    }
    if (RefusedByPool(this, walletTx, state, strFail))
        return false;
    txidOut = walletTx.tx->GetHash();

    return true;
}


// Members-only houses: the wallet's mirror of the consensus rule (CheckMembersOnlyOutputs in validation_credit.cpp),
// checked before signing, so a payment the mempool would refuse never sits in the wallet holding its coins.
// fPassOn: a transfer (not an issue); pSpender: the spent coins' script (the spender's own key is always allowed).
static bool MembersOnlyRecipientOK(const CHouse& house, const CScript& script, bool fPassOn, const CScript* pSpender,
                                   std::string& strFail)
{
    if (!house.IsMembersOnly())
        return true;
    CTxDestination dest;
    const CKeyID* pKey = ExtractDestination(script, dest) ? boost::get<CKeyID>(&dest) : nullptr;
    if (!pKey || script != GetScriptForDestination(*pKey)) {
        strFail = "A members-only house's notes and receipts go to P2PKH addresses only!";
        return false;
    }
    if (pSpender && script == *pSpender)
        return true;
    const std::vector<uint160> vOwn = HouseOwnKeyIDs(house);
    if (std::find(vOwn.begin(), vOwn.end(), uint160(*pKey)) != vOwn.end())
        return true;
    if (house.IsRedeemOnly() && fPassOn) {
        strFail = "A redeem-only house's notes pass only back to the house or to the holder's own key!";
        return false;
    }
    CHouseMember rec;
    if (phousetree->GetHouseMember(house.nHouseID, *pKey, rec) && rec.IsActiveAt((uint32_t)chainActive.Height() + 1))
        return true;
    strFail = "This house's notes can only go to its members!";
    return false;
}

// House helper: gather exactly nRequired approver (index, sig) pairs from
// ACTIVE partners whose keys this wallet holds.
static bool SignHouseApprovers(CWallet* pwallet, const CHouse& house, const uint256& sighash,
                               std::vector<uint32_t>& vIndex,
                               std::vector<std::vector<unsigned char>>& vSig,
                               std::string& strFail)
{
    vIndex.clear();
    vSig.clear();
    for (size_t i = 0; i < house.vPartner.size() && vIndex.size() < house.nThresholdM; i++) {
        const HousePartner& partner = house.vPartner[i];
        if (partner.status != HOUSE_PARTNER_ACTIVE)
            continue;
        CKey key;
        if (!pwallet->GetKey(CPubKey(partner.vchPubKey).GetID(), key))
            continue;
        std::vector<unsigned char> vchSig;
        if (!key.Sign(sighash, vchSig))
            continue;
        vIndex.push_back(i);
        vSig.push_back(vchSig);
    }
    if (vIndex.size() < house.nThresholdM) {
        strFail = "This wallet does not hold enough active partner keys to reach the house threshold!";
        return false;
    }
    return true;
}

// One of this wallet's spendable note coins of a house.
struct WalletNoteCoin {
    COutPoint outpoint;
    uint64_t units;
    std::vector<unsigned char> vchHolderPubKey;
    CScript script;
    uint32_t nDemandHeight;   // 0 = not demanded
    bool fPending = false;    // its tx is in the mempool, not yet in a block (depth 0)
};

// Collect this wallet's unspent note coins of nHouseID, grouped by holder key
// (a TRANSFER/REDEEM spends a SINGLE holder's coins).
// Grouped by (holder, demand height): consensus forbids mixing demand heights
// inside one note op (the interest owed would be ambiguous), so the wallet must
// never assemble such a spend.
static bool HouseStateChangePendingExceptRatePosts(uint32_t nHouseID, std::vector<uint256>& vRatePost, CAmount* pnSlotFees,
                                                   bool fSlotOp, int nProtective = -1, bool* pfProtectiveHolder = nullptr);

/** fIncludePending (the holdings views only, never a builder): also list a pending DEMAND/PROTEST's outputs, so the
 *  holder's notes don't vanish from view while the op waits for a block.
 *  fConfirmedNotesOnly (the REDEEM and PROTEST builders): offer confirmed note coins only - the node refuses a REDEEM or
 *  PROTEST of a pooled tx's notes (unconfirmed-credit-parent), so the wallet says "not enough notes" instead. */
/** Whether a confirmed wallet output still exists in the tip's coin set. The wallet's own spend record (IsSpent) misses a
 *  spend it never stored, so the note collector also asks the coin set. Caller holds cs_main. */
static bool NoteCoinInTipSet(const COutPoint& out)
{
    AssertLockHeld(cs_main);
    Coin coin;
    return pcoinsTip->GetCoin(out, coin) && !coin.IsSpent();
}

static void CollectWalletNoteCoins(CWallet* pwallet, uint32_t nHouseID,
                                   std::map<std::pair<CKeyID, uint32_t>, std::vector<WalletNoteCoin>>& mapByHolder,
                                   bool fIncludePending = false, bool fSlotOp = false, bool fConfirmedNotesOnly = false)
{
    // While another op holds the house's slot, an op on it can only get in by displacing that op, and a displacing tx
    // may not spend unconfirmed coins (BIP125 rule 2). Then offer confirmed note coins only, so the wallet says "not
    // enough notes" instead of the node refusing after the fee hint. A note received unconfirmed clears in one block.
    std::vector<uint256> vPendingPosts;
    CAmount nSlotFees = 0;
    const bool fConfirmedOnly = fConfirmedNotesOnly ||
            HouseStateChangePendingExceptRatePosts(nHouseID, vPendingPosts, &nSlotFees, fSlotOp);
    for (const auto& entry : pwallet->mapWallet) {
        const uint256& wtxid = entry.first;
        const CWalletTx* pcoin = &entry.second;
        if (pcoin->tx->nVersion != TRANSACTION_NOTE_VERSION &&
                pcoin->tx->nVersion != TRANSACTION_POOL_VERSION &&
                pcoin->tx->nVersion != TRANSACTION_BILL_VERSION)
            continue;
        // Only coins that really exist in the UTXO set (or are on their way
        // there) may be offered. depth<0 is conflicted; an ABANDONED tx and an
        // unconfirmed tx that has been EVICTED from the mempool both sit at
        // depth 0 and would otherwise be offered as spendable - building a note
        // op on one produces a missing-inputs tx that ATMP silently drops, and
        // CommitTransaction does NOT surface that, so the RPC would hand the
        // caller a txid for a transaction that can never confirm.
        const int nDepth = pcoin->GetDepthInMainChain();
        if (nDepth < 0)
            continue;
        if (pcoin->isAbandoned())
            continue;
        if (nDepth == 0 && (fConfirmedOnly || !pcoin->InMempool()))
            continue;

        // A v11 DISCOUNT MINTS note coins too - it is how the seller is paid.
        // Without this arm the seller's entire proceeds would be invisible to
        // the wallet's note machinery: listmynotes, transfernote, redeemnote and
        // settle presentment would all miss them, and the seller would not walk
        // away with working capital at the wallet layer.
        // Same shared payload-pure tagger, same undemanded-note shape as a pool
        // payout, so this cannot drift from consensus either.
        if (pcoin->tx->nVersion == TRANSACTION_BILL_VERSION ||
                pcoin->tx->nVersion == TRANSACTION_POOL_VERSION) {
            const bool fBillTx = pcoin->tx->nVersion == TRANSACTION_BILL_VERSION;
            BillTagCache billCache;   // the payload decoded once for the tx's outputs
            PoolTagCache poolCache;
            for (unsigned int i = 0; i < pcoin->tx->vout.size(); i++) {
                Coin probe;
                if (fBillTx)
                    ApplyBillCoinTags(*pcoin->tx, i, probe, &billCache);
                else
                    ApplyPoolCoinTags(*pcoin->tx, i, probe, &poolCache);
                if (!probe.fNote || probe.fPoolEscrow || probe.nHouseID != nHouseID)
                    continue;
                if (pwallet->IsSpent(wtxid, i))
                    continue;
                if (nDepth > 0 && !NoteCoinInTipSet(COutPoint(wtxid, i)))
                    continue;   // spent in a block by a tx this wallet never stored
                if (pwallet->IsMine(pcoin->tx->vout[i]) == ISMINE_NO)
                    continue;
                CTxDestination dest;
                if (!ExtractDestination(pcoin->tx->vout[i].scriptPubKey, dest))
                    continue;
                const CKeyID* keyid = boost::get<CKeyID>(&dest);
                if (!keyid)
                    continue;
                CPubKey pub;
                if (!pwallet->GetPubKey(*keyid, pub))
                    continue;

                WalletNoteCoin nc;
                nc.outpoint = COutPoint(wtxid, i);
                nc.units = probe.nNoteUnits;
                nc.vchHolderPubKey = std::vector<unsigned char>(pub.begin(), pub.end());
                nc.script = pcoin->tx->vout[i].scriptPubKey;
                nc.nDemandHeight = 0;
                nc.fPending = nDepth == 0;
                mapByHolder[std::make_pair(*keyid, (uint32_t)0)].push_back(nc);
            }
            continue;
        }

        std::vector<uint64_t> vUnits;
        uint32_t nHouse = 0;
        if (pcoin->tx->nNoteOp == NOTE_OP_MINT) {
            NoteMint m;
            if (DecodeNotePayload(pcoin->tx->vchNotePayload, m)) { nHouse = m.nHouseID; vUnits = m.vUnits; }
        } else if (pcoin->tx->nNoteOp == NOTE_OP_TRANSFER) {
            NoteTransfer x;
            if (DecodeNotePayload(pcoin->tx->vchNotePayload, x)) { nHouse = x.nHouseID; vUnits = x.vUnits; }
        } else if (pcoin->tx->nNoteOp == NOTE_OP_DEMAND) {
            // A DEMAND re-issues the notes (stamped with the demand height) -
            // its outputs are live note coins like any other, and if we did not
            // decode them here the holder could lodge a demand and then never
            // find their own note again.
            NoteDemand d;
            if (DecodeNotePayload(pcoin->tx->vchNotePayload, d)) { nHouse = d.nHouseID; vUnits = d.vUnits; }
        } else if (pcoin->tx->nNoteOp == NOTE_OP_PROTEST) {
            // A PROTEST re-issues the marked coins custody-shaped.
            // The holder's wallet committed the protest itself, so the tx is
            // tracked here even though custody outputs are never IsMine.
            NoteProtest p;
            if (DecodeNotePayload(pcoin->tx->vchNotePayload, p)) { nHouse = p.nHouseID; vUnits = p.vUnits; }
        } else if (pcoin->tx->nNoteOp == NOTE_OP_LOCK) {
            // A lock's change notes (vout[0..]) are live notes of the holder
            NoteLock lk;
            if (DecodeNotePayload(pcoin->tx->vchNotePayload, lk)) { nHouse = lk.nHouseID; vUnits = lk.vChangeUnits; }
        } else if (pcoin->tx->nNoteOp == NOTE_OP_UNLOCK) {
            // Released backing - whoever redeemed tokens holds these notes
            NoteUnlock ul;
            if (DecodeNotePayload(pcoin->tx->vchNotePayload, ul)) { nHouse = ul.nHouseID; vUnits = ul.vUnits; }
        } else {
            continue;
        }
        if (nHouse != nHouseID)
            continue;

        for (size_t i = 0; i < vUnits.size(); i++) {
            if (pwallet->IsSpent(wtxid, i))
                continue;
            const CScript& script = pcoin->tx->vout[i].scriptPubKey;
            // Two shapes: the holder's own P2PKH, or the consensus-
            // custody script <holder-keyid> OP_DROP OP_TRUE that a pre-auth
            // demand re-issues onto. Custody coins are NOT IsMine - the wallet
            // knows about them because it committed the demand/protest tx
            // itself - so the ownership test there is key POSSESSION.
            CKeyID keyid;
            if (IsNotePreAuthScript(script)) {
                keyid = CKeyID(uint160(std::vector<unsigned char>(script.begin() + 1, script.begin() + 21)));
            } else {
                if (pwallet->IsMine(pcoin->tx->vout[i]) == ISMINE_NO)
                    continue;
                CTxDestination dest;
                if (!ExtractDestination(script, dest))
                    continue;
                const CKeyID* pkeyid = boost::get<CKeyID>(&dest);
                if (!pkeyid)
                    continue;
                keyid = *pkeyid;
            }
            CPubKey pub;
            if (!pwallet->GetPubKey(keyid, pub))
                continue;
            // The demand stamp lives on the COIN, so read it from the UTXO set
            // (a wallet tx alone cannot tell us the height it confirmed at).
            // For pre-auth coins this is the raw TAG (height + marker bits) - the
            // grouping key stays the exact tag so a group is always uniform.
            Coin coinUtxo;
            uint32_t nDemandHeight = 0;
            if (pcoinsTip->GetCoin(COutPoint(wtxid, i), coinUtxo) && !coinUtxo.IsSpent())
                nDemandHeight = coinUtxo.nDemandHeight;
            else if (nDepth > 0)
                continue;   // confirmed but gone from the coin set: spent in a block by a tx this wallet never stored. The
                            // house's discharge of a demand's custody coins is one: it pays the demand's payout address,
                            // which may belong to another wallet, so the holder's wallet never sees the spend.
            else if (!fIncludePending && (pcoin->tx->nNoteOp == NOTE_OP_DEMAND || pcoin->tx->nNoteOp == NOTE_OP_PROTEST))
                continue;   // a pending DEMAND/PROTEST's outputs get their demand tag only when it confirms; offered
                            // as tag 0 they would look undemanded, and a second demandnote could pick a custody coin it
                            // can't sign. Neither demand nor transfer may use them until then.

            WalletNoteCoin nc;
            nc.outpoint = COutPoint(wtxid, i);
            nc.units = vUnits[i];
            nc.vchHolderPubKey = std::vector<unsigned char>(pub.begin(), pub.end());
            nc.script = script;
            nc.nDemandHeight = nDemandHeight;
            nc.fPending = nDepth == 0;
            mapByHolder[std::make_pair(keyid, nDemandHeight)].push_back(nc);
        }
    }
}

// Defined below: settle-aware and fee-aware; rate ops take their own slot (D-2026-11-11-3).
static bool HouseStateChangePending(const CWallet* pwalletOwn, uint32_t nHouseID, CAmount nFee = -1, bool fSlotOp = true,
                                    bool fProtective = false);
static std::string HouseSlotFeeHint();   // defined below: the fee the last fail-fast saw, for its message
static bool HouseStateChangePendingExceptRatePosts(uint32_t nHouseID, std::vector<uint256>& vRatePost, CAmount* pnSlotFees,
                                                   bool fSlotOp, int nProtective, bool* pfProtectiveHolder);

/** While another op holds nHouseID's slot, an op on that house can only get in by displacing it, and a displacing tx
 *  may not spend unconfirmed coins (BIP125 rule 2). So drop the 0-conf coins from vCoins then: the op funds from
 *  confirmed coins or fails in the wallet, instead of being refused by the node after the fail-fast's fee hint said it
 *  would get in. A pooled rate op takes its own slot (D-2026-11-11-3), so it doesn't count. Returns whether coins were
 *  dropped for that reason. */
static bool DropUnconfirmedIfSlotHeld(std::vector<COutput>& vCoins, uint32_t nHouseID, bool fSlotOp = true)
{
    std::vector<uint256> vPosts;
    CAmount nSlotFees = 0;
    if (nHouseID == 0 || !HouseStateChangePendingExceptRatePosts(nHouseID, vPosts, &nSlotFees, fSlotOp))
        return false;
    vCoins.erase(std::remove_if(vCoins.begin(), vCoins.end(), [](const COutput& out) { return out.nDepth < 1; }),
                 vCoins.end());
    return true;
}

/** SEC-12-10-4: an op that takes a free yield (the node evicts a pooled op for it without the BIP125 fee checks) is
 *  refused while it has an in-pool parent, so fund it from confirmed coins then. Two free yields an honest wallet meets
 *  are caught here: a pooled MERGE at an input the op already holds (an escrow coin), and a pooled rate POST of the
 *  house under a SETKEY (nRateSetKeyHouse; a POST pools nearly every block). The house slot guard is
 *  DropUnconfirmedIfSlotHeld's. A bill or swap guard is not caught: such an op funded from unconfirmed change waits
 *  in the wallet for its parent to confirm and is resent. Returns whether coins were dropped. */
bool DropUnconfirmedIfFreeYield(std::vector<COutput>& vCoins, const std::vector<COutPoint>& vFixedIn, uint32_t nRateSetKeyHouse)
{
    bool fYield = false;
    {
        LOCK(mempool.cs);
        for (const COutPoint& out : vFixedIn) {
            const auto it = mempool.mapNextTx.find(out);
            if (it != mempool.mapNextTx.end() && IsHouseEscrowMergeTx(*it->second)) {
                fYield = true;
                break;
            }
        }
        if (!fYield && nRateSetKeyHouse != 0) {
            for (const CTxMemPoolEntry& e : mempool.mapTx) {
                uint32_t nRateHouse = 0;
                bool fSetKey = false;
                if (HouseRateOpOf(e.GetTx(), nRateHouse, fSetKey) && !fSetKey && nRateHouse == nRateSetKeyHouse) {
                    fYield = true;
                    break;
                }
            }
        }
    }
    if (!fYield)
        return false;
    vCoins.erase(std::remove_if(vCoins.begin(), vCoins.end(), [](const COutput& out) { return out.nDepth < 1; }),
                 vCoins.end());
    return true;
}

static std::vector<COutPoint> InputsOf(const CMutableTransaction& mtx)
{
    std::vector<COutPoint> v;
    for (const CTxIn& in : mtx.vin)
        v.push_back(in.prevout);
    return v;
}

/** The house whose slot a wallet-built op takes, by the payload layouts GetHouseSlotIDs reads: the house id leads a
 *  note, deposit, pool or house payload; a bill payload leads with the bill id, the house id follows. */
static uint32_t WalletOpHouseID(const CMutableTransaction& mtx)
{
    uint32_t nHouseID = 0;
    const std::vector<unsigned char>* pv = nullptr;
    size_t nOffset = 0;
    if (mtx.nVersion == TRANSACTION_NOTE_VERSION) pv = &mtx.vchNotePayload;
    else if (mtx.nVersion == TRANSACTION_DEPOSIT_VERSION) pv = &mtx.vchDepositPayload;
    else if (mtx.nVersion == TRANSACTION_POOL_VERSION) pv = &mtx.vchPoolPayload;
    else if (mtx.nVersion == TRANSACTION_HOUSE_VERSION) pv = &mtx.vchHousePayload;
    else if (mtx.nVersion == TRANSACTION_BILL_VERSION) { pv = &mtx.vchBillPayload; nOffset = 4; }
    if (pv && pv->size() >= nOffset + 4)
        nHouseID = ReadLE32(pv->data() + nOffset);
    return nHouseID;
}
/** The house with permanent id `id` (the op-8 house a bill records), through the hash index - wallet only;
 *  consensus reads it from the payload's dense id. cs_main held. */
static bool WalletHouseByCanonical(const uint256& id, CHouse& houseOut)
{
    uint32_t nID = 0;
    return phousetree->GetHouseIDByHash(id, nID) && phousetree->GetHouse(nID, houseOut);
}

static bool HouseFailFastEnabled();                       // defined below (a regtest-only escape)

/** D-2026-11-27-1: whether a failed house's payouts can be built now, else why not. Consensus holds every payout while
 *  a bill is still in the house's loan book, up to the backstop (HouseCollectionDone). So that stock software can pay
 *  out, the payout RPCs clear a ready bill first - op 11 from this wallet, anyone may run it once the bill is past
 *  maturity + grace - and wait for it to confirm before building the payout, since op 11 and a payout take the same
 *  house slot. Past the backstop too, so a ready bill's bond still joins the pot before a payout snapshots it.
 *  Otherwise the refusal names the bills and when op 11 opens for each. cs_main and cs_wallet held.
 *  INTERFACE: the FreeBank app (errors.ts) matches these substrings - keep them stable, or change the app first: "was
 *  still in the failed house's loan book", "is waiting for a block: run the payout again", "The failed house is still
 *  collecting its loan book", and (clearbills=false) "is ready to clear from the failed house's loan book;
 *  clearbills=false, so nothing was sent". */
static bool HousePayoutReady(CWallet* pwallet, const CHouse& house, int nNext, const CAmount& nFee, std::string& strFail,
                             bool fClearBills)
{
    {
        LOCK(mempool.cs);
        for (const uint256& h : mempool.HouseStateConflictTxs(std::vector<uint32_t>{house.nHouseID}, 0)) {
            const CTransactionRef ptx = mempool.get(h);
            if (ptx && ptx->nVersion == TRANSACTION_BILL_VERSION &&
                    (ptx->nBillOp == BILL_OP_HRETIRE_ESCROW || ptx->nBillOp == BILL_OP_HCLAIM_ESCROW)) {
                strFail = strprintf("A bill leaving this house's loan book (%s) is waiting for a block: run the payout again "
                                    "after it confirms, so it counts that money!", h.ToString());
                return false;
            }
        }
    }
    std::vector<std::string> vBill;
    size_t nMore = 0;
    bool fReady = false;
    CBill billReady;
    for (const CBill& b : pbilltree->GetBills()) {
        if (b.nOwnerHouseID != house.nHouseID || b.status != BILL_STATUS_ACTIVE)
            continue;
        const uint32_t nOpen = TermDeadlineHeight(b.nIssuedHeight, b.nMaturityHeight, (uint64_t)b.nGraceBlocks + 1, nNext)
                .ValueOr(DEADLINE_IF_UNKNOWN);
        if ((uint32_t)nNext >= nOpen && !fReady) {
            fReady = true;
            billReady = b;
        }
        if (vBill.size() >= 10) { nMore++; continue; }
        vBill.push_back(strprintf("%u (%s)", b.nBillID, (uint32_t)nNext >= nOpen ? std::string("ready now")
                                                                                  : strprintf("from block %u", nOpen)));
    }
    if (fReady && !fClearBills) {
        // clearbills=false: send nothing; the caller approves the op 11 itself.
        strFail = strprintf("Bill %u is ready to clear from the failed house's loan book; clearbills=false, so nothing was "
                            "sent. Clear it with claimbillescrow %u, then run the payout again after that confirms!",
                            billReady.nBillID, billReady.nBillID);
        return false;
    }
    if (fReady && pwallet) {
        uint256 txidClear;
        std::string strWhy;
        if (pwallet->ClaimBillIntoHouseEscrow(strWhy, txidClear, billReady, house, nFee))
            strFail = strprintf("Bill %u was still in the failed house's loan book: this wallet moved its bond into the "
                                "house's escrow first (claimbillescrow, %s). Run the payout again after that confirms, so "
                                "it counts the bond!", billReady.nBillID, txidClear.ToString());
        else
            strFail = strprintf("Bill %u is still in the failed house's loan book and ready to clear, but clearing it here "
                                "failed (%s). Clear it with claimbillescrow %u, then run the payout again!",
                                billReady.nBillID, strWhy, billReady.nBillID);
        return false;
    }
    if (HouseCollectionDone(house, nNext))
        return true;
    std::string strBills;
    for (size_t i = 0; i < vBill.size(); i++)
        strBills += (i ? ", " : "") + vBill[i];
    if (nMore)
        strBills += strprintf(" and %u more", (unsigned)nMore);
    strFail = "The failed house is still collecting its loan book: payouts open once every bill has left it (or at the "
              "backstop, gethouse: collection_done). Anyone may clear a bill with claimbillescrow once it is ready" +
              (strBills.empty() ? std::string("") : ": bills " + strBills) + "!";
    return false;
}

/** The issuing caps the wallet's fail-fasts check (consensus's CapitalCapUnits / TillCapUnits in
 *  validation_credit.cpp): the house's sECX escrow, or the till amountTillSats, in mg at its 30-day highest ask. */
static uint64_t WalletGoldCap(const CHouse& house, int nHeight, bool fTill, CAmount amountTillSats = 0,
                              const HouseTillTokens* pvTokens = nullptr)
{
    CHouseCapital cap;
    if (!HouseCapitalForChecks(house, nHeight, amountTillSats, cap))
        return 0;
    // With proven gold and USD tokens, the till as consensus counts it (TillCapUnits: S + min(K, S), D-2026-12-23-3).
    if (fTill && pvTokens && !pvTokens->empty() &&
            !HouseTillMgForChecks(house, nHeight, amountTillSats, cap.nTillMg, pvTokens))
        return 0;
    const Consensus::GramParams& gp = Params().GetConsensus().GramAt(nHeight);
    // As consensus counts it (CapitalCapUnits / TillCapUnits): the ramped capacity, less what the house owes outside its
    // notes: the pending swaps AND the live shortfalls (HouseOwedOutsideNotesMg). With the pending swaps alone, a house
    // with a live shortfall would build and sign issues consensus refuses.
    const uint64_t nCap = fTill ? (uint64_t)((unsigned __int128)cap.nTillMg * 10000 / gp.nTillMinBps) : cap.nCapacityMg;
    const unsigned __int128 nOwed = HouseOwedOutsideNotesMg(house, nHeight);
    return (unsigned __int128)nCap > nOwed ? nCap - (uint64_t)nOwed : 0;
}

/** From the gold and USD switch (D-2026-12-23-3, draft 4 F and I): this wallet's gold and USD token coins the house's
 *  charter names, with the tests consensus applies (HouseTokenCoinCountable, owned as of nAsOfHeight, a P2PKH / P2WPKH
 *  script of a key this wallet holds), ranked by the value the till gives each (most mg first), so a coin's raw units
 *  never outrank another token's counted value. A coin the till values at 0 (USD with no USD ask) is left out. */
static void WalletTokenProofCands(CWallet* pwallet, const CHouse& house, uint32_t nAsOfHeight, int nNextH,
                                  std::vector<WalletTokenProofCand>& vCandOut)
{
    AssertLockHeld(cs_main);
    vCandOut.clear();
    if (!NativeTokensOn(nNextH))
        return;
    std::vector<CIssuedWalletCoin> vCoins;
    pwallet->ListIssuedCoins(uint256(), vCoins);
    HouseTokenCountMemo memoTokens;   // one house, one height: the reads consensus shares across a proof set
    for (const CIssuedWalletCoin& t : vCoins) {
        if (t.nDepth < 1)
            continue;
        Coin coin;
        if (!pcoinsTip->GetCoin(t.outpoint, coin) || coin.IsSpent() || coin.nHeight > nAsOfHeight)
            continue;
        uint64_t nUnits = 0;
        std::string strWhy;
        if (!HouseTokenCoinCountable(house.nHouseID, t.outpoint, coin, nNextH, nUnits, strWhy, &memoTokens) ||
                nUnits == 0)
            continue;
        CTxDestination dest;
        if (!ExtractDestination(t.txout.scriptPubKey, dest))
            continue;
        CKeyID keyid;
        if (const CKeyID* id = boost::get<CKeyID>(&dest))
            keyid = *id;
        else if (const WitnessV0KeyHash* wid = boost::get<WitnessV0KeyHash>(&dest))
            keyid = CKeyID(*wid);
        else
            continue;
        if (t.txout.scriptPubKey != GetScriptForDestination(keyid) &&
                t.txout.scriptPubKey != GetScriptForDestination(WitnessV0KeyHash(keyid)))
            continue;
        CKey probe;
        if (!pwallet->GetKey(keyid, probe))
            continue;
        vCandOut.push_back(WalletTokenProofCand{t.outpoint, keyid, t.tokenID, nUnits, 0});
    }
    // Each coin's value as the till counts its token (one call: the charter, the clock and the USD ask read once)
    HouseTillTokens vEach;
    vEach.reserve(vCandOut.size());
    for (const WalletTokenProofCand& c : vCandOut)
        vEach.emplace_back(c.tokenID, c.nUnits);
    const std::vector<uint64_t> vValue = HouseTokenTillValues(house, nNextH, vEach);
    for (size_t i = 0; i < vCandOut.size() && i < vValue.size(); i++)
        vCandOut[i].nValueMg = vValue[i];
    vCandOut.erase(std::remove_if(vCandOut.begin(), vCandOut.end(),
                                  [](const WalletTokenProofCand& c) { return c.nValueMg == 0; }), vCandOut.end());
    std::sort(vCandOut.begin(), vCandOut.end(), [](const WalletTokenProofCand& a, const WalletTokenProofCand& b) {
        if (a.nValueMg != b.nValueMg) return a.nValueMg > b.nValueMg;
        if (a.nUnits != b.nUnits) return a.nUnits > b.nUnits;
        return a.outpoint < b.outpoint;
    });
}

/** Signs a reserve proof for each of vCand, appended to vProofsOut; their unfrozen units per token go to vTokensOut. Token
 *  coins never fund a tx, so the caller's fee pool is untouched. */
static bool WalletSignTokenProofs(CWallet* pwallet, const CHouse& house, uint32_t nAsOfHeight, const uint256& hashAsOf,
                                  const std::vector<WalletTokenProofCand>& vCand, std::vector<AttestProof>& vProofsOut,
                                  HouseTillTokens& vTokensOut, std::string& strFail)
{
    vTokensOut.clear();
    std::map<uint256, unsigned __int128> mapUnits;
    for (const WalletTokenProofCand& c : vCand) {
        CKey key;
        if (!pwallet->GetKey(c.keyid, key)) { strFail = "Lost a reserve key mid-build!"; return false; }
        AttestProof proof;
        proof.outpoint = c.outpoint;
        const CPubKey pub = key.GetPubKey();
        proof.vchPubKey = std::vector<unsigned char>(pub.begin(), pub.end());
        if (!key.Sign(HouseAttestChallenge(house.houseID, nAsOfHeight, hashAsOf, c.outpoint), proof.vchSig)) {
            strFail = "Failed to sign a reserve proof!";
            return false;
        }
        vProofsOut.push_back(proof);
        mapUnits[c.tokenID] += c.nUnits;
    }
    for (const auto& u : mapUnits)
        vTokensOut.emplace_back(u.first, (uint64_t)std::min<unsigned __int128>(u.second, (unsigned __int128)MAX_MONEY));
    return true;
}

/** Reserve proofs for the nMax most valuable of this wallet's gold and USD token coins the house's charter names
 *  (WalletTokenProofCands' order), appended to vProofsOut; their unfrozen units per token go to vTokensOut. */
static bool WalletTokenReserveProofs(CWallet* pwallet, const CHouse& house, uint32_t nAsOfHeight, const uint256& hashAsOf,
                                     int nNextH, size_t nMax, std::vector<AttestProof>& vProofsOut,
                                     HouseTillTokens& vTokensOut, std::string& strFail)
{
    AssertLockHeld(cs_main);
    vTokensOut.clear();
    if (!NativeTokensOn(nNextH) || nMax == 0)
        return true;
    std::vector<WalletTokenProofCand> vCand;
    WalletTokenProofCands(pwallet, house, nAsOfHeight, nNextH, vCand);
    if (vCand.size() > nMax)
        vCand.resize(nMax);
    return WalletSignTokenProofs(pwallet, house, nAsOfHeight, hashAsOf, vCand, vProofsOut, vTokensOut, strFail);
}

/** wallet.h */
size_t AttestTokenSlots(const std::vector<CAmount>& vSecxSats, const std::vector<WalletTokenProofCand>& vTokenCands,
                               uint64_t nAskMax)
{
    const size_t nTokMax = std::min(vTokenCands.size(), (size_t)(MAX_ATTEST_PROOFS / 2));
    size_t nSecx = std::min(vSecxSats.size(), (size_t)MAX_ATTEST_PROOFS);
    size_t nTok = std::min(nTokMax, (size_t)MAX_ATTEST_PROOFS - nSecx);
    if (nAskMax == 0)
        return nTok;   // no ask: no till to weigh (the caller's own checks refuse what consensus would)
    auto fnMg = [nAskMax](unsigned __int128 nSats) {
        const unsigned __int128 n = nSats * 1000 / nAskMax;   // rounded down, as consensus values the till
        return n > (unsigned __int128)MAX_MONEY ? (uint64_t)MAX_MONEY : (uint64_t)n;
    };
    auto fnTill = [&](size_t nS, size_t nT) {
        unsigned __int128 nSats = 0;
        for (size_t i = 0; i < nS; i++)
            nSats += (uint64_t)std::max<CAmount>(vSecxSats[i], 0);
        std::map<uint256, unsigned __int128> mapTok;   // K's half rule is per token, so sum each token's coins first
        for (size_t i = 0; i < nT; i++)
            mapTok[vTokenCands[i].tokenID] += vTokenCands[i].nValueMg;
        std::vector<uint64_t> vPerToken;
        for (const auto& t : mapTok)
            vPerToken.push_back((uint64_t)std::min<unsigned __int128>(t.second, (unsigned __int128)MAX_MONEY));
        return TillWithTokensMg(fnMg(nSats), TillTokenHalfSum(vPerToken));
    };
    uint64_t nTill = fnTill(nSecx, nTok);
    while (nTok < nTokMax && nSecx > 0) {
        if (vTokenCands[nTok].nValueMg <= fnMg((uint64_t)std::max<CAmount>(vSecxSats[nSecx - 1], 0)))
            break;   // the next token counts for no more than the smallest sECX coin it would push out
        const uint64_t nTillNext = fnTill(nSecx - 1, nTok + 1);
        if (nTillNext <= nTill)
            break;
        nSecx--; nTok++; nTill = nTillNext;
    }
    return nTok;
}

bool CWallet::MintNote(std::string& strFail, uint256& txidOut, uint32_t nHouseID, uint64_t nUnits, const CAmount& nFee, const CScript& scriptRecipient)
{
    strFail = "Unknown error!";
    if (!HasWallets()) { strFail = "No active wallet!"; return false; }
    // Fail fast if the mempool already holds a house-state-changing op for this
    // house - incl. a v16 SETTLE, which takes BOTH its houses' slots. Without
    // this the pool still refuses it unless the fee outbids (RefusedByPool says
    // why); failing here saves the build and names the fee that would displace.
    if (HouseStateChangePending(this, nHouseID, nFee)) {
        strFail = "A house-state-changing op (or a pending settle) for this house is already in the mempool - retry next block!" + HouseSlotFeeHint();
        return false;
    }
    if (nUnits == 0 || nUnits > (uint64_t)MAX_MONEY) { strFail = "Invalid note units!"; return false; }

    LOCK2(cs_main, cs_wallet);

    CHouse house;
    if (!phousetree->GetHouse(nHouseID, house)) { strFail = "Unknown house!"; return false; }
    if (HouseEffectiveStatus(house, chainActive.Height() + 1) != HOUSE_STATUS_OPEN) { strFail = "House is not effectively open (stressed/insolvent/wounddown) - minting blocked!"; return false; }

    // Fail-fast cap check (consensus enforces this too; checking first gives a
    // plain message before the reserve proofs are built).
    {
        // The capital cap from the house's sECX escrow at its 30-day highest ask (the till cap is checked once the
        // reserve proofs are built, below).
        const int nNextHeight = chainActive.Height() + 1;
        if (house.nMintedUnits > (uint64_t)MAX_MONEY - nUnits ||
                house.nMintedUnits + nUnits + house.nDepositUnits > WalletGoldCap(house, nNextHeight, false)) {
            strFail = "Mint would exceed the capital cap (notes + deposits <= the ramped sECX escrow capacity less the notes owed by open swaps: gethousecapital capital_cap_mg, pending_swaps_mg; a house with no rate posted can't issue)!";
            return false;
        }
    }

    // Holder: the given P2PKH (mintnote "address"), else a fresh key. A members-only house with no address mints to
    // its own redemption key (an implicit member) and passes notes on with transfernote; a redeem-only house can only
    // reach a member by minting to them.
    CScript scriptHolder = scriptRecipient;
    if (!scriptHolder.empty() && !MembersOnlyRecipientOK(house, scriptHolder, false, nullptr, strFail))
        return false;
    if (scriptHolder.empty()) {
        CPubKey pubHolder;
        if (house.IsMembersOnly()) {
            pubHolder = CPubKey(house.vchRedemptionDestPK);
            if (!HaveKey(pubHolder.GetID())) { strFail = "This wallet does not hold the house's redemption key - a members-only house mints to it (or name a member address)!"; return false; }
        } else if (!GetKeyFromPool(pubHolder)) { strFail = "Keypool ran out, please call keypoolrefill first!"; return false; }
        scriptHolder = NoteScriptForPubKey(std::vector<unsigned char>(pubHolder.begin(), pubHolder.end()));
    }

    CMutableTransaction mtx;
    mtx.nVersion = TRANSACTION_NOTE_VERSION;
    mtx.nNoteOp = NOTE_OP_MINT;
    // vout[0] = the note (dust base, nUnits claim) to the holder. Built before
    // the M-of-N signature, which binds hashOutputs.
    mtx.vout.push_back(CTxOut(NOTE_DUST_VALUE, scriptHolder));

    // Reserve proof at mint: the mint proves the house's LIVE
    // liquid reserves in this very transaction, and funds its dust+fee from
    // OUTSIDE the proof set (consensus rejects a mint that spends the coins it
    // proves). Same partition as AttestHouse: gather PLAIN single-key candidates,
    // fund from the non-proof pool, and release the smallest candidates to
    // funding only if that pool can't cover the tiny dust+fee.
    const uint32_t nAsOfHeight = (uint32_t)chainActive.Height();
    const uint256 hashAsOf = chainActive.Tip()->GetBlockHash();
    const int nNextH = chainActive.Height() + 1;
    std::vector<COutput> vCoins;
    AvailableCoins(vCoins, true);

    struct MintReserveCand { COutPoint outpoint; CTxOut txout; CKeyID keyid; };
    std::vector<MintReserveCand> vCand;
    std::vector<COutput> vFeePool;
    for (const COutput& out : vCoins) {
        const COutPoint outpoint(out.tx->GetHash(), out.i);
        const CTxOut& txout = out.tx->tx->vout[out.i];
        Coin coin;
        bool fReserve = out.nDepth >= 1 && out.fSpendable &&
                pcoinsTip->GetCoin(outpoint, coin) && !coin.IsSpent() &&
                coin.nHeight <= nAsOfHeight &&
                !(coin.fBitAsset || coin.fBitAssetControl || coin.fBill ||
                  coin.fBillEscrow || coin.fHouseEscrow || coin.fNote) &&
                !(coin.IsCoinBase() && nNextH - (int)coin.nHeight < COINBASE_MATURITY);
        CKeyID keyid;
        if (fReserve) {
            CTxDestination dest;
            fReserve = ExtractDestination(txout.scriptPubKey, dest);
            if (fReserve) {
                if (const CKeyID* id = boost::get<CKeyID>(&dest)) keyid = *id;
                else if (const WitnessV0KeyHash* wid = boost::get<WitnessV0KeyHash>(&dest)) keyid = CKeyID(*wid);
                else fReserve = false;
            }
            CKey probe;
            if (fReserve) fReserve = GetKey(keyid, probe);
            if (fReserve)
                fReserve = txout.scriptPubKey == GetScriptForDestination(keyid) ||
                           txout.scriptPubKey == GetScriptForDestination(WitnessV0KeyHash(keyid));
        }
        if (fReserve) { MintReserveCand c; c.outpoint = outpoint; c.txout = txout; c.keyid = keyid; vCand.push_back(c); }
        else vFeePool.push_back(out);
    }
    std::sort(vCand.begin(), vCand.end(),
        [](const MintReserveCand& a, const MintReserveCand& b) { return a.txout.nValue > b.txout.nValue; });

    // Prove the FEWEST LARGEST candidates that cover the reserve cap - not the
    // whole balance. Proving everything would sweep the small coins into the
    // proof and starve the tx of anything to fund the dust+fee from; the house
    // only has to demonstrate it holds ENOUGH liquid reserve, not all of it. The
    // unproven (smaller) candidates then fund the mint.
    // The till floor reads the sECX this mint proves unspent (GOLD_B.md §5), so prove the fewest largest candidates
    // that cover it.
    const uint64_t needUnits = house.nMintedUnits + nUnits;
    CAmount amountProven = 0;
    std::vector<AttestProof> vReserveProofs;
    size_t nProven = 0;
    for (; nProven < vCand.size() && nProven < MAX_ATTEST_PROOFS; nProven++) {
        if (WalletGoldCap(house, nNextH, true, amountProven) >= needUnits)
            break;
        const MintReserveCand& c = vCand[nProven];
        CKey key;
        if (!GetKey(c.keyid, key)) { strFail = "Lost a reserve key mid-build!"; return false; }
        AttestProof proof;
        proof.outpoint = c.outpoint;
        const CPubKey pub = key.GetPubKey();
        proof.vchPubKey = std::vector<unsigned char>(pub.begin(), pub.end());
        const uint256 challenge = HouseAttestChallenge(house.houseID, nAsOfHeight, hashAsOf, c.outpoint);
        if (!key.Sign(challenge, proof.vchSig)) { strFail = "Failed to sign a reserve proof!"; return false; }
        vReserveProofs.push_back(proof);
        amountProven += c.txout.nValue;
    }
    // From the gold and USD switch the house's gold and USD token coins may cover the rest (D-2026-12-23-3, draft 4 F),
    // proved only when the sECX alone falls short; they count for at most as much as the sECX proved.
    HouseTillTokens vTillTokens;
    if (needUnits > WalletGoldCap(house, nNextH, true, amountProven) &&
            !WalletTokenReserveProofs(this, house, nAsOfHeight, hashAsOf, nNextH, MAX_ATTEST_PROOFS - vReserveProofs.size(),
                                      vReserveProofs, vTillTokens, strFail))
        return false;
    if (needUnits > WalletGoldCap(house, nNextH, true, amountProven, &vTillTokens)) {
        strFail = "Mint would exceed the till cap (notes <= sECX this wallet can prove / 2%, at the house's 30-day highest ask) - "
                  "hold more plain sECX in this wallet before minting!";
        return false;
    }

    // The unproven candidates (smaller coins) join the fee pool for funding.
    std::set<COutPoint> setProven;
    for (const AttestProof& pr : vReserveProofs) setProven.insert(pr.outpoint);
    for (const COutput& out : vCoins) {
        const COutPoint op(out.tx->GetHash(), out.i);
        bool fCand = false;
        for (const MintReserveCand& c : vCand) if (c.outpoint == op) { fCand = true; break; }
        if (fCand && !setProven.count(op))
            vFeePool.push_back(out);
    }

    // Fund the note dust + fee from OUTSIDE the proof set.
    const CAmount nTarget = NOTE_DUST_VALUE + nFee;
    std::set<CInputCoin> setCoins;
    CAmount nAmountRet = 0;
    if (!SelectCoins(vFeePool, nTarget, setCoins, nAmountRet)) {
        strFail = "Could not fund the note dust + fee separately from the reserve proof - "
                  "the wallet needs a spare liquid coin the mint is not proving as reserve!";
        return false;
    }

    CReserveKey reserveKey(this);
    const CAmount nChange = nAmountRet - nTarget;
    if (nChange > 0) {
        CPubKey vchPubKey;
        if (!reserveKey.GetReservedKey(vchPubKey)) { strFail = "Keypool ran out!"; return false; }
        CTxOut out(nChange, GetScriptForDestination(vchPubKey.GetID()));
        if (!IsDust(out, ::dustRelayFee)) mtx.vout.push_back(out);
    }
    // Inputs added BEFORE the approver signature - the mint sighash binds
    // hashPrevouts (the tx-unique input set) to defeat mint replay.
    for (const auto& coin : setCoins)
        mtx.vin.push_back(CTxIn(coin.outpoint.hash, coin.outpoint.n, CScript()));

    NoteMint mint;
    mint.nHouseID = nHouseID;
    mint.vUnits.push_back(nUnits);
    mint.nAsOfHeight = nAsOfHeight;
    mint.vReserveProofs = vReserveProofs;
    WriteC1Payload(mtx.vchNotePayload, mint);   // the approvers sign the finished tx
    if (!SignHouseApprovers(this, house, NoteMintSigHash(CTransaction(mtx), house.houseID),
            mint.vApproverIndex, mint.vApproverSig, strFail))
        return false;

    CDataStream ssPayload(SER_NETWORK, PROTOCOL_VERSION);
    ssPayload << mint;
    mtx.vchNotePayload = std::vector<unsigned char>(ssPayload.begin(), ssPayload.end());

    const CTransaction txToSign = mtx;
    int nIn = 0;
    for (const auto& coin : setCoins) {
        SignatureData sigdata;
        if (!ProduceSignature(TransactionSignatureCreator(this, &txToSign, nIn, coin.txout.nValue, SIGHASH_ALL), coin.txout.scriptPubKey, sigdata)) {
            strFail = "Signing note mint inputs failed!"; return false;
        }
        UpdateTransaction(mtx, nIn, sigdata);
        nIn++;
    }

    CWalletTx walletTx;
    walletTx.fTimeReceivedIsTxTime = true;
    walletTx.fFromMe = true;
    walletTx.BindWallet(this);
    walletTx.SetTx(MakeTransactionRef(std::move(mtx)));
    CValidationState state;
    if (!CommitTransaction(walletTx, reserveKey, g_connman.get(), state)) {
        strFail = "Failed to commit note mint! Reject reason: " + FormatStateMessage(state); return false;
    }
    // CommitTransaction keeps a mint the pool refused and returns true; say so and abandon it.
    if (RefusedByPool(this, walletTx, state, strFail))
        return false;
    txidOut = walletTx.tx->GetHash();
    return true;
}

bool CWallet::TransferNote(std::string& strFail, uint256& txidOut, uint32_t nHouseID, uint64_t nUnits, const CAmount& nFee, const CScript& scriptRecipient,
                           const CKeyID* pFrom)
{
    strFail = "Unknown error!";
    if (!HasWallets()) { strFail = "No active wallet!"; return false; }
    if (nUnits == 0) { strFail = "Invalid note units!"; return false; }

    LOCK2(cs_main, cs_wallet);

    // Pick a single holder whose note coins sum to >= nUnits (a TRANSFER has a single sender).
    std::map<std::pair<CKeyID, uint32_t>, std::vector<WalletNoteCoin>> mapByHolder;
    CollectWalletNoteCoins(this, nHouseID, mapByHolder);
    std::vector<WalletNoteCoin> chosen;
    uint64_t have = 0;
    for (const auto& kv : mapByHolder) {
        // Pre-auth demanded coins CANNOT transfer (the standing
        // authorisation binds a payout script; a moved coin would have the
        // house discharge to a stale script). Consensus rejects it - skip the
        // group so the wallet never builds the doomed tx.
        if (NoteDemandIsPreAuth(kv.first.second))
            continue;
        if (pFrom && kv.first.first != *pFrom)
            continue;   // only the named holder
        uint64_t sum = 0;
        for (const WalletNoteCoin& nc : kv.second) sum += nc.units;
        if (sum >= nUnits) { chosen = kv.second; have = sum; break; }
    }
    if (chosen.empty()) {
        strFail = pFrom ? "That address does not hold enough transferable note units of this house!"
                        : "No single holder has enough transferable note units (pre-auth demanded coins cannot transfer)!";
        return false;
    }

    CKey keySender;
    if (!GetKey(CPubKey(chosen[0].vchHolderPubKey).GetID(), keySender)) { strFail = "Sender key missing!"; return false; }

    // Spend the smallest set of the holder's coins covering nUnits.
    std::sort(chosen.begin(), chosen.end(), [](const WalletNoteCoin& a, const WalletNoteCoin& b){ return a.units > b.units; });
    std::vector<WalletNoteCoin> spend;
    uint64_t spent = 0;
    for (const WalletNoteCoin& nc : chosen) { spend.push_back(nc); spent += nc.units; if (spent >= nUnits) break; }

    // Recipient script for vout[0]: an external payee's P2PKH (scriptRecipient)
    // when supplied, else a fresh own key (self-transfer, the default). A note
    // is a plain P2PKH coin, so paying an external address just works — the
    // recipient's wallet tags it from the tx payload on connect.
    // A members-only house's notes split back to the sender's own key by default (a fresh key is not a member), and
    // a named recipient is checked against the member list before signing.
    CHouse houseNote;
    const bool fMembersOnly = phousetree->GetHouse(nHouseID, houseNote) && houseNote.IsMembersOnly();
    CScript scriptRecipientOut;
    if (!scriptRecipient.empty()) {
        scriptRecipientOut = scriptRecipient;
    } else if (fMembersOnly) {
        scriptRecipientOut = chosen[0].script;
    } else {
        CPubKey pubRecipient;
        if (!GetKeyFromPool(pubRecipient)) { strFail = "Keypool ran out!"; return false; }
        scriptRecipientOut = NoteScriptForPubKey(std::vector<unsigned char>(pubRecipient.begin(), pubRecipient.end()));
    }
    if (fMembersOnly && !MembersOnlyRecipientOK(houseNote, scriptRecipientOut, true, &chosen[0].script, strFail))
        return false;

    CMutableTransaction mtx;
    mtx.nVersion = TRANSACTION_NOTE_VERSION;
    mtx.nNoteOp = NOTE_OP_TRANSFER;

    NoteTransfer xfer;
    xfer.nHouseID = nHouseID;
    // Carry the demand clock forward: a demanded note stays transferable and
    // keeps accruing from its original demand date (consensus requires the
    // payload value to equal the spent notes' height).
    xfer.nDemandHeight = spend[0].nDemandHeight;
    // vout[0] = nUnits to the recipient; vout[1] = change note back to the sender
    mtx.vout.push_back(CTxOut(NOTE_DUST_VALUE, scriptRecipientOut));
    xfer.vUnits.push_back(nUnits);
    const uint64_t changeUnits = spent - nUnits;
    if (changeUnits > 0) {
        mtx.vout.push_back(CTxOut(NOTE_DUST_VALUE, chosen[0].script)); // back to sender
        xfer.vUnits.push_back(changeUnits);
    }

    // Fund the note-output dust (spend note dust does not cover the new dust;
    // the burned note coins' dust becomes fee) + fee.
    const CAmount nDustNeeded = (CAmount)xfer.vUnits.size() * NOTE_DUST_VALUE;
    const CAmount nTarget = nDustNeeded + nFee;
    std::vector<COutput> vCoins;
    AvailableCoins(vCoins, true);
    std::set<CInputCoin> setCoins;
    CAmount nAmountRet = 0;
    if (!SelectCoins(vCoins, nTarget, setCoins, nAmountRet)) { strFail = "Could not fund the transfer dust + fee!"; return false; }

    CReserveKey reserveKey(this);
    const CAmount nChange = nAmountRet - nTarget;
    if (nChange > 0) {
        CPubKey vchPubKey;
        if (!reserveKey.GetReservedKey(vchPubKey)) { strFail = "Keypool ran out!"; return false; }
        CTxOut out(nChange, GetScriptForDestination(vchPubKey.GetID()));
        if (!IsDust(out, ::dustRelayFee)) mtx.vout.push_back(out);
    }

    xfer.vchSenderPubKey = chosen[0].vchHolderPubKey;

    // Inputs: the spent note coins (holder-signed) + the funding coins.
    for (const WalletNoteCoin& nc : spend)
        mtx.vin.push_back(CTxIn(nc.outpoint.hash, nc.outpoint.n, CScript()));
    for (const auto& coin : setCoins)
        mtx.vin.push_back(CTxIn(coin.outpoint.hash, coin.outpoint.n, CScript()));
    // The sender signs the finished transaction.
    WriteC1Payload(mtx.vchNotePayload, xfer);
    if (!keySender.Sign(NoteTransferSigHash(CTransaction(mtx)), xfer.vchSenderSig)) {
        strFail = "Failed to sign note transfer!"; return false;
    }
    WriteC1Payload(mtx.vchNotePayload, xfer);

    const CTransaction txToSign = mtx;
    int nIn = 0;
    for (const WalletNoteCoin& nc : spend) {
        SignatureData sigdata;
        CTxOut noteOut(NOTE_DUST_VALUE, nc.script);
        if (!ProduceSignature(TransactionSignatureCreator(this, &txToSign, nIn, noteOut.nValue, SIGHASH_ALL), nc.script, sigdata)) {
            strFail = "Signing note inputs failed!"; return false;
        }
        UpdateTransaction(mtx, nIn, sigdata);
        nIn++;
    }
    for (const auto& coin : setCoins) {
        SignatureData sigdata;
        if (!ProduceSignature(TransactionSignatureCreator(this, &txToSign, nIn, coin.txout.nValue, SIGHASH_ALL), coin.txout.scriptPubKey, sigdata)) {
            strFail = "Signing transfer funding inputs failed!"; return false;
        }
        UpdateTransaction(mtx, nIn, sigdata);
        nIn++;
    }

    CWalletTx walletTx;
    walletTx.fTimeReceivedIsTxTime = true;
    walletTx.fFromMe = true;
    walletTx.BindWallet(this);
    walletTx.SetTx(MakeTransactionRef(std::move(mtx)));
    CValidationState state;
    if (!CommitTransaction(walletTx, reserveKey, g_connman.get(), state)) {
        strFail = "Failed to commit note transfer! Reject reason: " + FormatStateMessage(state); return false;
    }
    if (RefusedByPool(this, walletTx, state, strFail))
        return false;
    txidOut = walletTx.tx->GetHash();
    return true;
}

bool CWallet::LockNotes(std::string& strFail, uint256& txidOut, uint32_t nHouseID, uint64_t nUnits, const CAmount& nFee,
                        CMutableTransaction* pmtxUnsent, const CKeyID* pFrom)
{
    strFail = "Unknown error!";
    if (!HasWallets()) { strFail = "No active wallet!"; return false; }
    // A lock takes the house's one-per-block slot (it writes nTokenUnits): fail fast like MintNote. The customer's
    // half of a one-step lock is not sent here; the house checks the slot when it approves.
    if (!pmtxUnsent && HouseStateChangePending(this, nHouseID, nFee)) {
        strFail = "A house-state-changing op (or a pending settle) for this house is already in the mempool - retry next block!" + HouseSlotFeeHint();
        return false;
    }
    if (nUnits == 0 || nUnits > (uint64_t)MAX_MONEY) { strFail = "Invalid note units!"; return false; }

    LOCK2(cs_main, cs_wallet);

    CHouse house;
    if (!phousetree->GetHouse(nHouseID, house)) { strFail = "Unknown house!"; return false; }
    if (house.IsMembersOnly()) { strFail = "A members-only house can't issue tokens (they are bearer)!"; return false; }
    const char status = HouseEffectiveStatus(house, chainActive.Height() + 1);
    if (status != HOUSE_STATUS_OPEN && status != HOUSE_STATUS_STRESSED) {
        strFail = "The house is suspended, insolvent or wound down - no new tokens!"; return false;
    }

    // One holder's UNDEMANDED notes (consensus refuses demanded or pre-auth coins), as TransferNote picks.
    std::map<std::pair<CKeyID, uint32_t>, std::vector<WalletNoteCoin>> mapByHolder;
    CollectWalletNoteCoins(this, nHouseID, mapByHolder, false, true);   // a slot op
    // Only CONFIRMED coins on the holder's plain P2PKH: the grouping tag is read from the UTXO set, so an unconfirmed
    // demand or protest re-issue would group as tag 0 here and build a lock consensus refuses.
    std::vector<WalletNoteCoin> chosen;
    for (const auto& kv : mapByHolder) {
        if (kv.first.second != 0)
            continue;
        if (pFrom && kv.first.first != *pFrom)
            continue;   // only the named holder
        std::vector<WalletNoteCoin> vOK;
        uint64_t sum = 0;
        for (const WalletNoteCoin& nc : kv.second) {
            Coin coinUtxo;
            if (IsNotePreAuthScript(nc.script) || !pcoinsTip->GetCoin(nc.outpoint, coinUtxo) || coinUtxo.IsSpent() ||
                    coinUtxo.nDemandHeight != 0)
                continue;
            vOK.push_back(nc);
            sum += nc.units;
        }
        if (sum >= nUnits) { chosen = vOK; break; }
    }
    if (chosen.empty()) {
        strFail = pFrom ? "That address does not hold enough confirmed, undemanded notes of this house!"
                        : "No single holder in this wallet has enough confirmed, undemanded notes of this house!";
        return false;
    }
    CKey keyHolder;
    if (!GetKey(CPubKey(chosen[0].vchHolderPubKey).GetID(), keyHolder)) { strFail = "Holder key missing!"; return false; }

    std::sort(chosen.begin(), chosen.end(), [](const WalletNoteCoin& a, const WalletNoteCoin& b){ return a.units > b.units; });
    std::vector<WalletNoteCoin> spend;
    uint64_t spent = 0;
    for (const WalletNoteCoin& nc : chosen) { spend.push_back(nc); spent += nc.units; if (spent >= nUnits) break; }

    CMutableTransaction mtx;
    mtx.nVersion = TRANSACTION_NOTE_VERSION;
    mtx.nNoteOp = NOTE_OP_LOCK;
    NoteLock lock;
    lock.nHouseID = nHouseID;
    lock.nUnits = nUnits;
    // vout[0] = change note back to the holder's own P2PKH (consensus requires exactly that script)
    const uint64_t changeUnits = spent - nUnits;
    if (changeUnits > 0) {
        mtx.vout.push_back(CTxOut(NOTE_DUST_VALUE, chosen[0].script));
        lock.vChangeUnits.push_back(changeUnits);
    }

    // Fund the change note's dust + fee (the locked notes' dust becomes fee). A lock of whole coins has no change
    // note, so it keeps a plain change output instead (a tx needs one output): fund that much more.
    const bool fNeedPlainOut = lock.vChangeUnits.empty();
    const CAmount nMinPlain = fNeedPlainOut ? 10 * NOTE_DUST_VALUE : 0;
    const CAmount nTarget = (CAmount)lock.vChangeUnits.size() * NOTE_DUST_VALUE + nFee;
    std::vector<COutput> vCoins;
    AvailableCoins(vCoins, true);
    std::set<CInputCoin> setCoins;
    CAmount nAmountRet = 0;
    if (!SelectCoins(vCoins, nTarget + nMinPlain, setCoins, nAmountRet)) { strFail = "Could not fund the lock's dust + fee!"; return false; }
    CReserveKey reserveKey(this);
    const CAmount nChange = nAmountRet - nTarget;
    if (nChange > 0) {
        CPubKey vchPubKey;
        if (!reserveKey.GetReservedKey(vchPubKey)) { strFail = "Keypool ran out!"; return false; }
        CTxOut out(nChange, GetScriptForDestination(vchPubKey.GetID()));
        if (fNeedPlainOut || !IsDust(out, ::dustRelayFee)) mtx.vout.push_back(out);
    }
    if (mtx.vout.empty()) { strFail = "The lock has no output!"; return false; }

    // Inputs before the signatures: the digest binds hashPrevouts (replay).
    for (const WalletNoteCoin& nc : spend)
        mtx.vin.push_back(CTxIn(nc.outpoint.hash, nc.outpoint.n, CScript()));
    for (const auto& coin : setCoins)
        mtx.vin.push_back(CTxIn(coin.outpoint.hash, coin.outpoint.n, CScript()));

    lock.vchHolderPubKey = chosen[0].vchHolderPubKey;
    WriteC1Payload(mtx.vchNotePayload, lock);   // the holder and approvers sign the finished tx
    const uint256 sighash = NoteLockSigHash(CTransaction(mtx), house.houseID);
    if (!keyHolder.Sign(sighash, lock.vchHolderSig)) { strFail = "Failed to sign the lock as holder!"; return false; }
    if (!pmtxUnsent && !SignHouseApprovers(this, house, sighash, lock.vApproverIndex, lock.vApproverSig, strFail))
        return false;
    CDataStream ssPayload(SER_NETWORK, PROTOCOL_VERSION);
    ssPayload << lock;
    mtx.vchNotePayload = std::vector<unsigned char>(ssPayload.begin(), ssPayload.end());

    const CTransaction txToSign = mtx;
    int nIn = 0;
    for (const WalletNoteCoin& nc : spend) {
        SignatureData sigdata;
        if (!ProduceSignature(TransactionSignatureCreator(this, &txToSign, nIn, NOTE_DUST_VALUE, SIGHASH_ALL), nc.script, sigdata)) {
            strFail = "Signing the locked note inputs failed!"; return false;
        }
        UpdateTransaction(mtx, nIn, sigdata);
        nIn++;
    }
    for (const auto& coin : setCoins) {
        SignatureData sigdata;
        if (!ProduceSignature(TransactionSignatureCreator(this, &txToSign, nIn, coin.txout.nValue, SIGHASH_ALL), coin.txout.scriptPubKey, sigdata)) {
            strFail = "Signing the lock's funding inputs failed!"; return false;
        }
        UpdateTransaction(mtx, nIn, sigdata);
        nIn++;
    }

    if (pmtxUnsent) {
        // The customer's half: keep the change key out of the pool (the house sends this later) and hold the funding
        // coins back from this wallet's other spends until a restart. The note coins need no hold: a later note op
        // spending them makes the house's send fail, which is safe.
        reserveKey.KeepKey();
        for (const auto& coin : setCoins)
            LockCoin(coin.outpoint);
        *pmtxUnsent = mtx;
        txidOut = mtx.GetHash();
        return true;
    }

    CWalletTx walletTx;
    walletTx.fTimeReceivedIsTxTime = true;
    walletTx.fFromMe = true;
    walletTx.BindWallet(this);
    walletTx.SetTx(MakeTransactionRef(std::move(mtx)));
    CValidationState state;
    if (!CommitTransaction(walletTx, reserveKey, g_connman.get(), state)) {
        strFail = "Failed to commit the lock! Reject reason: " + FormatStateMessage(state); return false;
    }
    if (RefusedByPool(this, walletTx, state, strFail))
        return false;
    txidOut = walletTx.tx->GetHash();
    return true;
}

bool CWallet::ApproveNoteLock(std::string& strFail, CMutableTransaction& mtx, NoteLock& lockOut)
{
    strFail = "Unknown error!";
    if (!HasWallets()) { strFail = "No active wallet!"; return false; }
    if (mtx.nVersion != TRANSACTION_NOTE_VERSION || mtx.nNoteOp != NOTE_OP_LOCK) { strFail = "Not a note lock!"; return false; }
    NoteLock lock;
    if (!DecodeNotePayload(mtx.vchNotePayload, lock)) { strFail = "The lock's payload does not decode!"; return false; }
    if (lock.nUnits == 0 || lock.nUnits > (uint64_t)MAX_MONEY) { strFail = "Invalid note units!"; return false; }
    if (HouseStateChangePending(this, lock.nHouseID)) {
        strFail = "A house-state-changing op (or a pending settle) for this house is already in the mempool - retry next block!" + HouseSlotFeeHint();
        return false;
    }

    LOCK2(cs_main, cs_wallet);

    CHouse house;
    if (!phousetree->GetHouse(lock.nHouseID, house)) { strFail = "Unknown house!"; return false; }
    if (house.IsMembersOnly()) { strFail = "A members-only house can't issue tokens (they are bearer)!"; return false; }
    const char status = HouseEffectiveStatus(house, chainActive.Height() + 1);
    if (status != HOUSE_STATUS_OPEN && status != HOUSE_STATUS_STRESSED) {
        strFail = "The house is suspended, insolvent or wound down - no new tokens!"; return false;
    }
    // The customer's signature must already hold: the house approves exactly what the holder signed (units, change,
    // inputs, outputs), and a lock the holder did not sign would only be refused when sent.
    const CPubKey pubHolder(lock.vchHolderPubKey);
    if (!pubHolder.IsFullyValid()) { strFail = "The lock's holder key is not valid!"; return false; }
    WriteC1Payload(mtx.vchNotePayload, lock);   // the digest covers the finished tx, its signature fields stripped
    const uint256 sighash = NoteLockSigHash(CTransaction(mtx), house.houseID);
    if (!pubHolder.Verify(sighash, lock.vchHolderSig)) {
        strFail = "The holder's signature does not cover this lock (changed after signing?)!"; return false;
    }
    if (!SignHouseApprovers(this, house, sighash, lock.vApproverIndex, lock.vApproverSig, strFail))
        return false;
    CDataStream ssPayload(SER_NETWORK, PROTOCOL_VERSION);
    ssPayload << lock;
    mtx.vchNotePayload = std::vector<unsigned char>(ssPayload.begin(), ssPayload.end());
    lockOut = lock;
    return true;
}

bool CWallet::UnlockNotes(std::string& strFail, uint256& txidOut, uint32_t nHouseID, uint64_t nUnits, const CAmount& nFee, const CScript& scriptRecipient)
{
    strFail = "Unknown error!";
    if (!HasWallets()) { strFail = "No active wallet!"; return false; }
    if (HouseStateChangePending(this, nHouseID, nFee)) {
        strFail = "A house-state-changing op (or a pending settle) for this house is already in the mempool - retry next block!" + HouseSlotFeeHint();
        return false;
    }
    if (nUnits == 0 || nUnits > (uint64_t)MAX_MONEY) { strFail = "Invalid note units!"; return false; }

    LOCK2(cs_main, cs_wallet);

    CHouse house;
    if (!phousetree->GetHouse(nHouseID, house)) { strFail = "Unknown house!"; return false; }
    // No burns from suspension on (consensus refuses them; this Core's wallet would keep the refused tx).
    const char statusUnlock = HouseEffectiveStatus(house, chainActive.Height() + 1);
    if (statusUnlock == HOUSE_STATUS_DEFERRED || statusUnlock == HOUSE_STATUS_INSOLVENT) {
        strFail = "The house is suspended or insolvent - no burns (bad-note-unlock-house-status)!"; return false;
    }
    if (nUnits > house.nTokenUnits) {
        strFail = strprintf("Only %u units back this house's tokens - a burn can't exceed what was minted!", house.nTokenUnits);
        return false;
    }

    CScript scriptHolder = scriptRecipient;
    if (scriptHolder.empty()) {
        CPubKey pubHolder;
        if (!GetKeyFromPool(pubHolder)) { strFail = "Keypool ran out, please call keypoolrefill first!"; return false; }
        scriptHolder = NoteScriptForPubKey(std::vector<unsigned char>(pubHolder.begin(), pubHolder.end()));
    }

    CMutableTransaction mtx;
    mtx.nVersion = TRANSACTION_NOTE_VERSION;
    mtx.nNoteOp = NOTE_OP_UNLOCK;
    NoteUnlock unlock;
    unlock.nHouseID = nHouseID;
    unlock.vUnits.push_back(nUnits);
    mtx.vout.push_back(CTxOut(NOTE_DUST_VALUE, scriptHolder));

    const CAmount nTarget = NOTE_DUST_VALUE + nFee;
    std::vector<COutput> vCoins;
    AvailableCoins(vCoins, true);
    std::set<CInputCoin> setCoins;
    CAmount nAmountRet = 0;
    if (!SelectCoins(vCoins, nTarget, setCoins, nAmountRet)) { strFail = "Could not fund the unlock's dust + fee!"; return false; }
    CReserveKey reserveKey(this);
    const CAmount nChange = nAmountRet - nTarget;
    if (nChange > 0) {
        CPubKey vchPubKey;
        if (!reserveKey.GetReservedKey(vchPubKey)) { strFail = "Keypool ran out!"; return false; }
        CTxOut out(nChange, GetScriptForDestination(vchPubKey.GetID()));
        if (!IsDust(out, ::dustRelayFee)) mtx.vout.push_back(out);
    }
    for (const auto& coin : setCoins)
        mtx.vin.push_back(CTxIn(coin.outpoint.hash, coin.outpoint.n, CScript()));

    WriteC1Payload(mtx.vchNotePayload, unlock);   // signed over the finished tx
    if (!SignHouseApprovers(this, house, NoteUnlockSigHash(CTransaction(mtx), house.houseID),
            unlock.vApproverIndex, unlock.vApproverSig, strFail))
        return false;
    CDataStream ssPayload(SER_NETWORK, PROTOCOL_VERSION);
    ssPayload << unlock;
    mtx.vchNotePayload = std::vector<unsigned char>(ssPayload.begin(), ssPayload.end());

    const CTransaction txToSign = mtx;
    int nIn = 0;
    for (const auto& coin : setCoins) {
        SignatureData sigdata;
        if (!ProduceSignature(TransactionSignatureCreator(this, &txToSign, nIn, coin.txout.nValue, SIGHASH_ALL), coin.txout.scriptPubKey, sigdata)) {
            strFail = "Signing the unlock's funding inputs failed!"; return false;
        }
        UpdateTransaction(mtx, nIn, sigdata);
        nIn++;
    }

    CWalletTx walletTx;
    walletTx.fTimeReceivedIsTxTime = true;
    walletTx.fFromMe = true;
    walletTx.BindWallet(this);
    walletTx.SetTx(MakeTransactionRef(std::move(mtx)));
    CValidationState state;
    if (!CommitTransaction(walletTx, reserveKey, g_connman.get(), state)) {
        strFail = "Failed to commit the unlock! Reject reason: " + FormatStateMessage(state); return false;
    }
    if (RefusedByPool(this, walletTx, state, strFail))
        return false;
    txidOut = walletTx.tx->GetHash();
    return true;
}

void CWallet::ListNoteCoins(uint32_t nHouseID, std::vector<NoteCoinRow>& vOut)
{
    // Caller holds cs_main + cs_wallet and has synced. The same collector the note builders spend from.
    vOut.clear();
    if (!phousetree) return;
    for (const CHouse& house : phousetree->GetHouses()) {
        if (nHouseID != 0 && house.nHouseID != nHouseID)
            continue;
        std::map<std::pair<CKeyID, uint32_t>, std::vector<WalletNoteCoin>> mapByHolder;
        CollectWalletNoteCoins(this, house.nHouseID, mapByHolder, true);   // a view: pending outputs shown
        for (const auto& kv : mapByHolder) {
            for (const WalletNoteCoin& nc : kv.second) {
                NoteCoinRow r;
                r.nHouseID = house.nHouseID;
                r.outpoint = nc.outpoint;
                r.units = nc.units;
                r.script = nc.script;
                r.vchHolderPubKey = nc.vchHolderPubKey;
                r.nDemandHeight = nc.nDemandHeight;
                std::map<uint256, CWalletTx>::const_iterator it = mapWallet.find(nc.outpoint.hash);
                r.nDepth = it == mapWallet.end() ? 0 : it->second.GetDepthInMainChain();
                vOut.push_back(r);
            }
        }
    }
}

void CWallet::CollectNoteHoldings(std::map<uint32_t, WalletNoteHolding>& out)
{
    // Caller holds cs_main + cs_wallet and has synced (CollectWalletNoteCoins'
    // contract). Reuses the exact same per-house collector the note builders use,
    // so the hold view can never drift from what TransferNote/RedeemNote will spend.
    out.clear();
    if (!phousetree) return;
    for (const CHouse& house : phousetree->GetHouses()) {
        std::map<std::pair<CKeyID, uint32_t>, std::vector<WalletNoteCoin>> mapByHolder;
        CollectWalletNoteCoins(this, house.nHouseID, mapByHolder, true);   // a view: pending outputs shown
        WalletNoteHolding h;
        for (const auto& kv : mapByHolder) {
            for (const WalletNoteCoin& nc : kv.second) {
                h.units += nc.units;
                if (nc.nDemandHeight > 0) h.demandedUnits += nc.units;
                if (NoteDemandIsPreAuth(nc.nDemandHeight)) {
                    h.preauthUnits += nc.units;
                    const uint32_t nDH = NoteDemandHeightOf(nc.nDemandHeight);
                    if (h.oldestDemandHeight == 0 || nDH < h.oldestDemandHeight)
                        h.oldestDemandHeight = nDH;
                }
                if (nc.nDemandHeight & NOTE_DEMAND_PROTESTED_BIT)
                    h.protestedUnits += nc.units;
                if (nc.fPending)
                    h.pendingUnits += nc.units;   // received, waiting for a block
                if (nc.nDemandHeight > 0) {
                    // By the choice its demand signed. Only a pre-auth demand carries one, and its coins stay on
                    // custody (DEMAND or PROTEST outputs), so a demanded coin with no DEMAND behind it is ECX.
                    uint256 demandTxid;
                    DemandTokenChoice choice;
                    DemandBehind(nc.outpoint.hash, demandTxid, &choice);   // the choice stays unset without one
                    if (choice.nKind == ISSUED_KIND_GOLD_MG)
                        h.demandedGoldUnits += nc.units;
                    else if (choice.nKind == ISSUED_KIND_USD_CENTS)
                        h.demandedUsdUnits += nc.units;
                }
                h.coins++;
            }
        }
        if (h.units > 0) out[house.nHouseID] = h;
    }
}

bool CWallet::DemandBehind(const uint256& txid, uint256& demandTxid, DemandTokenChoice* pChoice) const
{
    AssertLockHeld(cs_wallet);
    if (pChoice)
        *pChoice = DemandTokenChoice();
    uint256 hash = txid;
    for (int nStep = 0; nStep < 64; nStep++) {   // a PROTEST re-issues a demand's coins; bounded all the same
        const auto it = mapWallet.find(hash);
        if (it == mapWallet.end())
            return false;
        const CTransaction& tx = *it->second.tx;
        if (tx.nVersion == TRANSACTION_NOTE_VERSION && tx.nNoteOp == NOTE_OP_DEMAND) {
            NoteDemand d;
            if (!DecodeNotePayload(tx.vchNotePayload, d))
                return false;
            if (pChoice && NoteDemandModeHasChoice(d.fPreAuth))
                *pChoice = d.choice;
            demandTxid = hash;
            return true;
        }
        if (tx.nVersion == TRANSACTION_DEPOSIT_VERSION && tx.nDepositOp == DEPOSIT_OP_DEMAND) {
            DepositDemand d;
            if (!DecodeDepositPayload(tx.vchDepositPayload, d))
                return false;
            if (pChoice)
                *pChoice = d.choice;
            demandTxid = hash;
            return true;
        }
        const bool fProtest = (tx.nVersion == TRANSACTION_NOTE_VERSION && tx.nNoteOp == NOTE_OP_PROTEST) ||
                              (tx.nVersion == TRANSACTION_DEPOSIT_VERSION && tx.nDepositOp == DEPOSIT_OP_PROTEST);
        if (!fProtest || tx.vin.empty())
            return false;
        hash = tx.vin[0].prevout.hash;
    }
    return false;
}

bool CWallet::SendFundedNoteOp(std::string& strFail, uint256& txidOut, CMutableTransaction& mtx, const CAmount& amountExtraIn,
                               const CAmount& nFee, const std::function<bool(CMutableTransaction&, std::string&)>& fnPayload)
{
    CAmount amountOut = 0;
    for (const CTxOut& out : mtx.vout)
        amountOut += out.nValue;
    CAmount nTarget = amountOut + nFee - amountExtraIn;
    if (nTarget < nFee)
        nTarget = nFee;   // the extra inputs only ever cover the outputs; the fee is this wallet's
    // A plain change output always closes the tx (and is its only output when nothing else is paid).
    const CAmount nMinPlain = 10 * NOTE_DUST_VALUE;
    std::vector<COutput> vCoins;
    AvailableCoins(vCoins, true);
    // A displacing op spends confirmed coins only.
    DropUnconfirmedIfSlotHeld(vCoins, WalletOpHouseID(mtx), !GetHouseStateKeys(CTransaction(mtx)).vSlot.empty());
    DropUnconfirmedIfFreeYield(vCoins, InputsOf(mtx), 0);
    std::set<CInputCoin> setCoins;
    CAmount nAmountRet = 0;
    if (!SelectCoins(vCoins, nTarget + nMinPlain, setCoins, nAmountRet)) { strFail = "Could not fund the fee!"; return false; }
    CReserveKey reserveKey(this);
    CPubKey vchPubKey;
    if (!reserveKey.GetReservedKey(vchPubKey)) { strFail = "Keypool ran out!"; return false; }
    mtx.vout.push_back(CTxOut(nAmountRet - nTarget, GetScriptForDestination(vchPubKey.GetID())));
    const size_t nExtra = mtx.vin.size();
    for (const auto& coin : setCoins)
        mtx.vin.push_back(CTxIn(coin.outpoint.hash, coin.outpoint.n, CScript()));
    if (!fnPayload(mtx, strFail))
        return false;
    // This Core's CommitTransaction keeps a tx the mempool refuses: check it as the mempool will, first.
    {
        CValidationState stateCheck;
        if (IsTokenClaimOp(mtx.nNoteOp) && !CheckTokenOperationAtTip(CTransaction(mtx), stateCheck)) {
            strFail = "Refused: " + FormatStateMessage(stateCheck); return false;
        }
        if (mtx.nNoteOp == NOTE_OP_TOKEN_CLAIM && TokenClaimConflictsMempool(CTransaction(mtx))) {
            strFail = "Refused: a token in it is already in a pending claim (token-claim-pending)"; return false;
        }
        // One op per token slot in the pool (a POST's (house, B) and (house, Y), a KEYSET's id)
        std::vector<uint256> vSlotKeys;
        TokenSlotKeys(CTransaction(mtx), vSlotKeys);
        if (!vSlotKeys.empty() && mempool.HaveIdentityKey(vSlotKeys)) {
            strFail = "Refused: a pooled transaction already takes one of its token slots (token-slot-pending); try again "
                      "after the next block"; return false;
        }
    }
    const CTransaction txToSign = mtx;
    size_t nIn = nExtra;
    for (const auto& coin : setCoins) {
        SignatureData sigdata;
        if (!ProduceSignature(TransactionSignatureCreator(this, &txToSign, nIn, coin.txout.nValue, SIGHASH_ALL), coin.txout.scriptPubKey, sigdata)) {
            strFail = "Signing the fee inputs failed!"; return false;
        }
        UpdateTransaction(mtx, nIn, sigdata);
        nIn++;
    }
    CWalletTx walletTx;
    walletTx.fTimeReceivedIsTxTime = true;
    walletTx.fFromMe = true;
    walletTx.BindWallet(this);
    walletTx.SetTx(MakeTransactionRef(std::move(mtx)));
    CValidationState state;
    if (!CommitTransaction(walletTx, reserveKey, g_connman.get(), state)) {
        strFail = "Failed to commit! Reject reason: " + FormatStateMessage(state); return false;
    }
    // CommitTransaction keeps a transaction the pool refused and still returns true: a note op the pool refuses is a
    // rule failure, not a relay delay - say so and abandon it (as CommitIssuedTx does).
    if (RefusedByPool(this, walletTx, state, strFail))
        return false;
    txidOut = walletTx.tx->GetHash();
    return true;
}

bool CWallet::RegisterTokenKeyset(std::string& strFail, uint256& txidOut, uint64_t& nKeysetIDOut, uint32_t nHouseID,
                                  const std::vector<TokenKey>& vKey, const CPubKey& pubPosting, const CAmount& nFee)
{
    strFail = "Unknown error!";
    if (!HasWallets()) { strFail = "No active wallet!"; return false; }
    LOCK2(cs_main, cs_wallet);
    CHouse house;
    if (!phousetree->GetHouse(nHouseID, house)) { strFail = "Unknown house!"; return false; }
    NoteTokenKeyset ks;
    ks.nHouseID = nHouseID;
    ks.vchPostingPubKey = std::vector<unsigned char>(pubPosting.begin(), pubPosting.end());
    ks.vKey = vKey;
    nKeysetIDOut = TokenKeysetID(vKey);
    CTokenKeyset existing;
    if (phousetree->GetTokenKeyset(nHouseID, nKeysetIDOut, existing)) { strFail = "This keyset is already recorded!"; return false; }
    CMutableTransaction mtx;
    mtx.nVersion = TRANSACTION_NOTE_VERSION;
    mtx.nNoteOp = NOTE_OP_TOKEN_KEYSET;
    return SendFundedNoteOp(strFail, txidOut, mtx, 0, nFee, [&](CMutableTransaction& m, std::string& strErr) {
        WriteC1Payload(m.vchNotePayload, ks);   // the approvers sign the finished tx
        if (!SignHouseApprovers(this, house, TokenKeysetSigHash(CTransaction(m), house.houseID),
                ks.vApproverIndex, ks.vApproverSig, strErr))
            return false;
        CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
        ss << ks;
        m.vchNotePayload.assign(ss.begin(), ss.end());
        return true;
    });
}

bool CWallet::PostTokens(std::string& strFail, uint256& txidOut, uint32_t nHouseID, uint64_t nKeysetID,
                         const std::vector<TokenIssued>& vIssued, const std::vector<uint256>& vSpent, const CAmount& nFee)
{
    strFail = "Unknown error!";
    if (!HasWallets()) { strFail = "No active wallet!"; return false; }
    LOCK2(cs_main, cs_wallet);
    CTokenKeyset ks;
    if (!phousetree->GetTokenKeyset(nHouseID, nKeysetID, ks)) { strFail = "Unknown keyset for this house!"; return false; }
    CKey keyPosting;
    if (!GetKey(CPubKey(ks.vchPostingPubKey).GetID(), keyPosting)) { strFail = "This wallet does not hold the keyset's posting key!"; return false; }
    NoteTokenPost post;
    post.nHouseID = nHouseID;
    post.nKeysetID = nKeysetID;
    post.vIssued = vIssued;
    post.vSpent = vSpent;
    CMutableTransaction mtx;
    mtx.nVersion = TRANSACTION_NOTE_VERSION;
    mtx.nNoteOp = NOTE_OP_TOKEN_POST;
    return SendFundedNoteOp(strFail, txidOut, mtx, 0, nFee, [&](CMutableTransaction& m, std::string& strErr) {
        WriteC1Payload(m.vchNotePayload, post);   // signed over the finished tx
        if (!keyPosting.Sign(TokenPostSigHash(CTransaction(m)), post.vchSig)) {
            strErr = "Failed to sign the post!"; return false;
        }
        CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
        ss << post;
        m.vchNotePayload.assign(ss.begin(), ss.end());
        return true;
    });
}

bool CWallet::SignTokenClaims(std::string& strFail, uint32_t nHouseID, const std::vector<TokenProofIn>& vProof,
                              const CScript& scriptPayout, uint16_t nFeeBps, const CScript& scriptRelayer,
                              std::vector<TokenClaimEntry>& vEntryOut)
{
    strFail = "Unknown error!";
    if (vProof.empty() || vProof.size() > MAX_TOKEN_CLAIM_ENTRIES) { strFail = "Claim 1 to 64 tokens per transaction!"; return false; }
    LOCK(cs_main);
    vEntryOut.clear();
    for (const TokenProofIn& p0 : vProof) {
        TokenProofIn p = p0;
        // This copy of r is wiped when the entry is done, on every path out of it.
        struct WipeR {
            CashuScalar& r;
            ~WipeR() { memory_cleanse(r.data(), r.size()); }
        } wipeR{p.r};
        CTokenKeyset ks;
        CPubKey A, Y, B, C;
        if (!CashuHashToCurve(p.vchSecret, Y)) { strFail = "A token's secret does not hash to the curve!"; return false; }
        // The chain names a keyset by its own id (the NUT-02 v1 formula over the recorded keys). A proof that names
        // the mint's own id - a v2 id (CDK's default), or a v1 id over more keys than were recorded - is matched to
        // the recorded keyset whose key for its amount makes its proof check out.
        bool fFound = p.nKeysetID != 0 && phousetree->GetTokenKeyset(nHouseID, p.nKeysetID, ks) && ks.KeyFor(p.nAmount, A) &&
                      CashuReblind(A, Y, p.C, p.r, B, C);
        if (!fFound) {
            for (const auto& kv : phousetree->ListTokenKeysets(nHouseID)) {
                CPubKey A2, B2, C2;
                if (kv.second.KeyFor(p.nAmount, A2) && CashuReblind(A2, Y, p.C, p.r, B2, C2) &&
                        CashuVerifyDLEQ(A2, B2, C2, p.e, p.s)) {
                    p.nKeysetID = kv.first;
                    A = A2; B = B2; C = C2;
                    fFound = true;
                    break;
                }
            }
        }
        if (!fFound) { strFail = "No keyset recorded for this house signed a token (amount or keys)!"; return false; }
        // The holder's key is r (P = B_ - Y): sign the payout terms with it.
        CKey keyR;
        keyR.Set(p.r.begin(), p.r.end(), true);
        CPubKey P;
        if (!keyR.IsValid() || !CashuPointSub(B, Y, P) || keyR.GetPubKey() != P) { strFail = "A token's blinding factor does not match!"; return false; }
        TokenClaimEntry e;
        e.nKeysetID = p.nKeysetID;
        e.nAmount = p.nAmount;
        e.vchSecret = p.vchSecret;
        e.vchB = std::vector<unsigned char>(B.begin(), B.end());
        e.vchC = std::vector<unsigned char>(C.begin(), C.end());
        e.vchE.assign(p.e.begin(), p.e.end());
        e.vchS.assign(p.s.begin(), p.s.end());
        e.vchPayoutScript = std::vector<unsigned char>(scriptPayout.begin(), scriptPayout.end());
        e.nFeeBps = nFeeBps;
        e.vchRelayerScript = std::vector<unsigned char>(scriptRelayer.begin(), scriptRelayer.end());
        if (!keyR.Sign(TokenClaimSigHash(nHouseID, TokenYID(Y), e.vchPayoutScript, e.nFeeBps, e.vchRelayerScript), e.vchSig)) {
            strFail = "Failed to sign a token claim!"; return false;
        }
        vEntryOut.push_back(e);
    }
    return true;
}

bool CWallet::RelayTokenClaims(std::string& strFail, uint256& txidOut, uint32_t nHouseID,
                               const std::vector<TokenClaimEntry>& vEntry, const CAmount& nFee, std::vector<uint256>* pvTxid)
{
    strFail = "Unknown error!";
    if (!HasWallets()) { strFail = "No active wallet!"; return false; }
    if (vEntry.empty() || vEntry.size() > MAX_TOKEN_CLAIM_ENTRIES) { strFail = "Claim 1 to 64 tokens at a time!"; return false; }
    LOCK2(cs_main, cs_wallet);
    // Relays take at most 32 entries per claim, hashed within 2 x entries + 32 tries (a relay's work stays bounded).
    // Pack the parts by tries: a fixed split at 32 could draw a part needing more than its 96 (an honest part
    // needs 64 +/- 8) and refuse the whole claim. Each entry joins the current part while the part stays within 32
    // entries and its budget, else starts the next; one secret alone has 34 tries (2^-34 to exceed).
    std::vector<std::vector<TokenClaimEntry>> vPart;
    {
        std::vector<TokenClaimEntry> vCur;
        uint32_t nCurTries = 0;
        for (const TokenClaimEntry& e : vEntry) {
            const uint32_t nOne = TokenClaimRelayTryBudget(1);
            uint32_t nLeft = nOne;
            CPubKey Y;
            if (!CashuHashToCurveBudget(e.vchSecret, Y, nLeft)) {
                strFail = strprintf("A token's secret needs more than the %u hash-to-curve tries relays take for one token; "
                                    "no relay takes it.", nOne);
                return false;
            }
            const uint32_t nTries = nOne - nLeft;
            if (!vCur.empty() && (vCur.size() >= MAX_TOKEN_CLAIM_ENTRIES_RELAY ||
                                  nCurTries + nTries > TokenClaimRelayTryBudget(vCur.size() + 1))) {
                vPart.push_back(vCur);
                vCur.clear();
                nCurTries = 0;
            }
            vCur.push_back(e);
            nCurTries += nTries;
        }
        if (!vCur.empty())
            vPart.push_back(vCur);
    }
    for (size_t n = 0; n < vPart.size(); n++) {
        NoteTokenClaim claim;
        claim.nHouseID = nHouseID;
        claim.vEntry = vPart[n];
        // From the family rules' switch (at the next block) each entry names its keyset record's txid.
        if (FamilyRulesOn(chainActive.Height() + 1)) {
            for (const TokenClaimEntry& e : claim.vEntry) {
                CTokenKeyset ks;
                if (!phousetree->GetTokenKeyset(nHouseID, e.nKeysetID, ks)) {
                    strFail = "Unknown keyset for a token in the claim!";
                    return false;
                }
                claim.vKeysetTxid.push_back(ks.txid);
            }
        }
        CMutableTransaction mtx;
        mtx.nVersion = TRANSACTION_NOTE_VERSION;
        mtx.nNoteOp = NOTE_OP_TOKEN_CLAIM;
        uint256 txid;
        if (!SendFundedNoteOp(strFail, txid, mtx, 0, nFee, [&](CMutableTransaction& m, std::string&) {
                CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
                ss << claim;
                m.vchNotePayload.assign(ss.begin(), ss.end());
                return true;
            })) {
            if (n > 0)
                strFail = strprintf("Part %u of %u of the claim was not sent (%s); the earlier parts were.", (unsigned)(n + 1),
                                    (unsigned)vPart.size(), strFail);
            return false;
        }
        if (n == 0)
            txidOut = txid;
        if (pvTxid)
            pvTxid->push_back(txid);
    }
    return true;
}

bool CWallet::ClaimTokens(std::string& strFail, uint256& txidOut, uint32_t nHouseID, const std::vector<TokenProofIn>& vProof,
                          const CScript& scriptPayout, uint16_t nFeeBps, const CScript& scriptRelayer, const CAmount& nFee,
                          std::vector<uint256>* pvTxid)
{
    std::vector<TokenClaimEntry> vEntry;
    if (!SignTokenClaims(strFail, nHouseID, vProof, scriptPayout, nFeeBps, scriptRelayer, vEntry))
        return false;
    return RelayTokenClaims(strFail, txidOut, nHouseID, vEntry, nFee, pvTxid);   // split into relayable parts
}

bool CWallet::CollectTokens(std::string& strFail, uint256& txidOut, uint32_t nHouseID, std::vector<uint256>& vY,
                            const CAmount& nFee, bool fClearBills)
{
    strFail = "Unknown error!";
    if (!HasWallets()) { strFail = "No active wallet!"; return false; }
    if (HouseStateChangePending(this, nHouseID, nFee, true, true)) {
        strFail = "A house-state-changing op for this house is already in the mempool - retry next block!" + HouseSlotFeeHint(); return false;
    }
    LOCK2(cs_main, cs_wallet);
    CHouse house;
    if (!phousetree->GetHouse(nHouseID, house)) { strFail = "Unknown house!"; return false; }
    // A token COLLECT is a waterfall op and can take the snapshot (MaterializeInsolvency), so clear a ready bill first
    // and wait for it, as the other payouts do (past the backstop too).
    if (!HousePayoutReady(this, house, chainActive.Height() + 1, nFee, strFail, fClearBills))
        return false;
    const bool fNamed = !vY.empty();   // the caller named these claims: each is paid
    if (vY.empty()) {
        // Every uncollected claim as a candidate; the loop below takes the first MAX_TOKEN_COLLECT_ENTRIES
        for (const auto& kv : phousetree->ListTokenClaims(nHouseID, uint256(), 100000)) {
            if (kv.second.nCollectHeight == 0)
                vY.push_back(kv.first);
        }
    }
    // The snapshot this collect pays from: the stored one, or exactly what it will materialize (consensus
    // HouseEscrowOutpoints + HouseLiveEscrowPot).
    LOCK(mempool.cs);
    CCoinsViewMemPool viewMempool(pcoinsTip.get(), mempool);
    std::vector<COutPoint> vEscrowOutpoints;
    for (const HousePartner& p : house.vPartner)
        vEscrowOutpoints.insert(vEscrowOutpoints.end(), p.vOutPledge.begin(), p.vOutPledge.end());
    { const std::vector<COutPoint> vList = house.EscrowListLoad(HOUSE_ESCROW_LIST_CHANGE); vEscrowOutpoints.insert(vEscrowOutpoints.end(), vList.begin(), vList.end()); }
    { const std::vector<COutPoint> vList = house.EscrowListLoad(HOUSE_ESCROW_LIST_RESERVE); vEscrowOutpoints.insert(vEscrowOutpoints.end(), vList.begin(), vList.end()); }
    std::vector<std::pair<COutPoint, CAmount>> vEscrowAll;
    CAmount amountLive = 0;
    for (const COutPoint& out : vEscrowOutpoints) {
        Coin coin;
        if (viewMempool.GetCoin(out, coin) && !coin.IsSpent() && coin.fHouseEscrow && coin.nHouseID == nHouseID) {
            vEscrowAll.push_back(std::make_pair(out, coin.out.nValue));
            amountLive += coin.out.nValue;
        }
    }
    const bool fMaterialized = house.status == HOUSE_STATUS_INSOLVENT;
    const CAmount amountPot = fMaterialized ? house.amountInsolventPot : amountLive;
    const uint64_t nSnapshotUnits = fMaterialized ? house.nInsolventUnits : WalletSnapshotUnits(house);
    const uint64_t nBase = house.nTokenBaseHeight ? house.nTokenBase : house.nTokenUnits;
    uint64_t nSnapPrice = 0, nSnapGold = 0;
    if (!WalletClaimSnapshot(house, nSnapPrice, nSnapGold, strFail))
        return false;

    CMutableTransaction mtx;
    mtx.nVersion = TRANSACTION_NOTE_VERSION;
    mtx.nNoteOp = NOTE_OP_TOKEN_COLLECT;
    std::vector<std::pair<CTxOut, CIssuedOut>> vPay;   // an annex entry with a null token = a plain ECX output
    CAmount amountDue = 0;
    std::vector<uint256> vYKept;
    for (const uint256& y : vY) {
        if (!fNamed && vYKept.size() >= MAX_TOKEN_COLLECT_ENTRIES)
            break;   // the per-tx limit
        CTokenClaim c;
        if (!phousetree->GetTokenClaim(nHouseID, y, c) || c.nCollectHeight != 0) { strFail = "A claim is unknown or already collected!"; return false; }
        const uint64_t u = TokenClaimUnits(c.nAmount, nBase, house.nTokenClaimed);
        const CAmount amountEnt = ClaimSatsEntitlement(u, 0, amountPot, nSnapshotUnits, nSnapPrice);
        CAmount amountPay = 0, amountFee = 0;   // a sub-dust relayer fee folds into the payout (S1X-51)
        TokenCollectSplit(amountEnt, c.nFeeBps, CScript(c.vchRelayerScript.begin(), c.vchRelayerScript.end()),
                          amountPay, amountFee);
        const CScript scriptPay(c.vchPayoutScript.begin(), c.vchPayoutScript.end());
        // What is owed exactly, under dust too: policy waives the dust rule for a collect's pinned payouts and fees
        // (AreFreeBankOutputsStandard), so no claim costs the collector a top-up
        if (amountPay > 0)
            vPay.push_back(std::make_pair(CTxOut(amountPay, scriptPay), CIssuedOut()));
        if (amountFee > 0)
            vPay.push_back(std::make_pair(CTxOut(amountFee, CScript(c.vchRelayerScript.begin(), c.vchRelayerScript.end())), CIssuedOut()));
        amountDue += amountEnt;
        vYKept.push_back(y);
    }
    vY = vYKept;
    // Escrow coins, largest first, until the payouts are covered; change back to escrow at vout[0].
    std::sort(vEscrowAll.begin(), vEscrowAll.end(),
              [](const std::pair<COutPoint, CAmount>& a, const std::pair<COutPoint, CAmount>& b) { return a.second > b.second; });
    CAmount amountEscrowIn = 0;
    std::vector<COutPoint> vEscrowSpend;
    for (const auto& e : vEscrowAll) {
        if (amountEscrowIn >= amountDue)
            break;
        mtx.vin.push_back(CTxIn(e.first.hash, e.first.n, CScript()));
        vEscrowSpend.push_back(e.first);
        amountEscrowIn += e.second;
    }
    if (amountEscrowIn < amountDue) { strFail = "The escrow pot no longer covers these claims!"; return false; }
    {   // at a full change list, one listed coin among the inputs makes room for the change
        std::pair<COutPoint, CAmount> extra;
        if (WalletChangeListCure(house, chainActive.Height() + 1, amountEscrowIn - amountDue, vEscrowAll, vEscrowSpend,
                                 extra)) {
            mtx.vin.push_back(CTxIn(extra.first.hash, extra.first.n, CScript()));
            amountEscrowIn += extra.second;
        }
    }
    NoteTokenCollect col;
    col.nHouseID = nHouseID;
    col.vY = vY;
    col.fEscrowChange = amountEscrowIn > amountDue ? 1 : 0;
    if (col.fEscrowChange)
        mtx.vout.push_back(CTxOut(amountEscrowIn - amountDue, HouseEscrowScript(house.houseID)));
    for (const std::pair<CTxOut, CIssuedOut>& p : vPay) {
        if (!p.second.tokenID.IsNull()) {
            CIssuedOut a = p.second;
            a.nOut = (uint32_t)mtx.vout.size();
            mtx.vIssuedOut.push_back(a);
        }
        mtx.vout.push_back(p.first);
    }

    return SendFundedNoteOp(strFail, txidOut, mtx, amountEscrowIn, nFee, [&](CMutableTransaction& m, std::string&) {
        CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
        ss << col;
        m.vchNotePayload.assign(ss.begin(), ss.end());
        return true;
    });
}

/** D-2026-12-23-9: the S a demand built for block nNext signs. From the switch: the caller's (pnBidHeight non-zero) or
 *  nNext, within [nNext - 11, nNext], consensus's window at nNext. Before it: none, and a requested one is refused. */
static bool WalletDemandBidHeight(int nNext, const uint32_t* pnBidHeight, uint32_t& nBidHeight, std::string& strFail)
{
    const uint32_t nWant = pnBidHeight ? *pnBidHeight : 0;
    nBidHeight = 0;
    if (!NativeTokensOn(nNext)) {
        if (nWant != 0) {
            strFail = "A bid height rides a demand only from the gold and USD switch, which is not on at the next block on "
                      "this network";
            return false;
        }
        return true;
    }
    nBidHeight = nWant != 0 ? nWant : (uint32_t)nNext;
    if (DemandBidHeightRefusal(nBidHeight, nNext, true) != nullptr) {
        strFail = "bid_height must be within the last 12 blocks";
        return false;
    }
    return true;
}

/** The margin the "gold" / "usd" shorthand leaves on a charter entry's age and its removal time: the 12 blocks a demand
 *  may wait for confirmation (D-2026-12-23-9) at the 10-minute target. An entry it names is in the charter for at least
 *  30 days and this long at the chain clock now, and not due to leave it within this long, so a demand signed now still
 *  names only entries consensus takes at any block up to S + 11. */
static const int64_t DEMAND_CHOICE_FILL_MARGIN_SECS = 2 * 3600;

/** Draft 4 A (D-2026-12-23-3): the holder's token choice for a demand of nMg at house nHouseID, checked before signing by
 *  consensus's own rules (DemandChoiceAllowedForChecks, one id at a time so the error names the id). A kind with no ids
 *  is filled from the house's charter: every native token of that kind a demand may name at the next block and through
 *  the demand's window (DEMAND_CHOICE_FILL_MARGIN_SECS), up to the most a choice holds. An id the caller names is held to
 *  consensus's rule at the next block only. The ids end sorted, as consensus requires; a duplicate is refused. */
static bool WalletDemandChoice(uint32_t nHouseID, uint64_t nMg, int nNext, DemandTokenChoice& choice, std::string& strFail)
{
    if (choice.nKind != ISSUED_KIND_GOLD_MG && choice.nKind != ISSUED_KIND_USD_CENTS) {
        strFail = "A token choice is of gold or usd";
        return false;
    }
    const std::string strKind = choice.nKind == ISSUED_KIND_GOLD_MG ? "gold" : "USD";
    if (!NativeTokensOn(nNext)) {
        strFail = "A token choice needs the gold and USD switch, which is not on at the next block on this network";
        return false;
    }
    if (nMg < NOTE_SWAP_MIN_MG) {   // consensus: bad-note-demand-choice-small, bad-deposit-demand-choice-small
        strFail = strprintf("A demand with a token choice is at least %u mg (10 g); this one is %u mg",
                            (unsigned)NOTE_SWAP_MIN_MG, (unsigned)std::min<uint64_t>(nMg, 0xffffffffu));
        return false;
    }
    const auto Allowed = [&](const uint256& id, std::string& strReject) {
        DemandTokenChoice one;
        one.nKind = choice.nKind;
        one.vTokenID.push_back(id);
        return DemandChoiceAllowedForChecks(ReadView::BlockStart, nHouseID, one, nNext, strReject);
    };
    const std::string strNoUsdBid = strprintf("House %u has no USD bid in effect: a USD choice needs one (the house posts "
                                              "it with posthouserate)", nHouseID);
    if (choice.vTokenID.empty()) {
        CHouseCharter charter;
        CChainClock clock;
        {
            CUnitsView view(punitsdb.get());
            view.Get(HouseCharterKey(nHouseID), charter);
            GetChainClock(view, clock);
        }
        const int64_t nNow = clock.nMonoTime;
        CChainClock clockMargin = clock;   // the clock at the margin's end, on both counts (active never runs ahead)
        clockMargin.nMonoTime += DEMAND_CHOICE_FILL_MARGIN_SECS;
        clockMargin.nActiveTime += DEMAND_CHOICE_FILL_MARGIN_SECS;
        bool fNoUsdBid = false;
        for (size_t i = 0; i < charter.vToken.size(); i++) {
            const CCharterToken& t = charter.vToken[i];
            if (t.nChainID != CHARTER_CHAIN_NATIVE || t.vchContract.size() != 32)
                continue;
            // Through the window: old enough with the margin, and not leaving within it
            if (nNow - t.nAddedTime < DEMAND_CHOICE_CHARTER_AGE_SECS + DEMAND_CHOICE_FILL_MARGIN_SECS ||
                    !charter.Live(i, clockMargin))
                continue;
            const uint256 id(t.vchContract);
            std::string strReject;
            if (std::find(choice.vTokenID.begin(), choice.vTokenID.end(), id) == choice.vTokenID.end()) {
                if (Allowed(id, strReject))
                    choice.vTokenID.push_back(id);
                else if (strReject == "no-usd-rate")
                    fNoUsdBid = true;
            }
        }
        if (choice.vTokenID.empty()) {
            strFail = fNoUsdBid ? strNoUsdBid
                                : strprintf("House %u's charter has no native %s token a demand can name now (an entry "
                                            "must be live, of that kind, and in the charter for at least 30 days; "
                                            "\"%s\" also leaves out one within 2 hours of either limit, so it still "
                                            "qualifies when the demand confirms)",
                                            nHouseID, strKind, choice.nKind == ISSUED_KIND_GOLD_MG ? "gold" : "usd");
            return false;
        }
        std::sort(choice.vTokenID.begin(), choice.vTokenID.end());
        if (choice.vTokenID.size() > MAX_DEMAND_CHOICE_TOKENS)
            choice.vTokenID.resize(MAX_DEMAND_CHOICE_TOKENS);
    }
    if (choice.vTokenID.size() > MAX_DEMAND_CHOICE_TOKENS) {
        strFail = strprintf("A token choice names 1 to %u tokens", (unsigned)MAX_DEMAND_CHOICE_TOKENS);
        return false;
    }
    std::sort(choice.vTokenID.begin(), choice.vTokenID.end());
    for (size_t i = 0; i < choice.vTokenID.size(); i++) {
        if (choice.vTokenID[i].IsNull()) {
            strFail = "A token id in the choice is zero";
            return false;
        }
        if (i > 0 && choice.vTokenID[i] == choice.vTokenID[i - 1]) {
            strFail = "Token " + choice.vTokenID[i].GetHex() + " is listed twice in the choice";
            return false;
        }
    }
    for (const uint256& id : choice.vTokenID) {
        std::string strReject;
        if (Allowed(id, strReject))
            continue;
        if (strReject == "no-usd-rate")
            strFail = strNoUsdBid;
        else if (strReject == "young")
            strFail = strprintf("Token %s has been in house %u's charter for less than 30 days: a demand can name it 30 "
                                "days after it was added", id.GetHex(), nHouseID);
        else
            strFail = strprintf("Token %s is not a native %s token in house %u's charter", id.GetHex(), strKind, nHouseID);
        return false;
    }
    if (!DemandTokenChoiceShapeOK(choice)) {   // unreachable after the checks above
        strFail = "The token choice is malformed";
        return false;
    }
    return true;
}

bool CWallet::DemandNote(std::string& strFail, uint256& txidOut, uint32_t nHouseID, uint64_t nUnits, const CAmount& nFee, const CScript& scriptPayout, bool fPlain, bool fUpgrade, DemandTokenChoice* pChoice, uint32_t* pnBidHeight)
{
    strFail = "Unknown error!";
    if (!HasWallets()) { strFail = "No active wallet!"; return false; }
    if (nUnits == 0) { strFail = "Invalid note units!"; return false; }

    LOCK2(cs_main, cs_wallet);

    // Modes keyed on house status - the consensus matrix mirrored
    // (D-2026-10-02-1): Deferred => the option clause's queue, by default
    // PRE-AUTH QUEUE (mode 2: the house can pay alone, so it can always end the
    // interest), or plain on request (mode 0: stays transferable, only the
    // holder can redeem); Open/Stressed => the formal demand, pre-auth
    // REQUIRED (mode 1; the house MUST discharge within the window or face
    // protest).
    bool fPreAuth = false;
    uint8_t nMode = NOTE_DEMAND_MODE_PLAIN;
    uint256 houseID256;
    {
        CHouse house;
        if (!phousetree->GetHouse(nHouseID, house)) { strFail = "Unknown house!"; return false; }
        houseID256 = house.houseID;
        const char chEff = HouseEffectiveStatus(house, chainActive.Height() + 1);
        if (fUpgrade) {
            // The upgrade: a PLAIN demand becomes a pre-auth
            // QUEUE demand, keeping its original height (consensus requires
            // mode 2), so the house can pay it alone and end the interest.
            // Legal in every live state.
            if (chEff != HOUSE_STATUS_DEFERRED && chEff != HOUSE_STATUS_OPEN && chEff != HOUSE_STATUS_STRESSED) {
                strFail = "House is insolvent or wound down - the waterfall (claimnote) has replaced redemption!";
                return false;
            }
            fPreAuth = true;
            nMode = NOTE_DEMAND_MODE_PREAUTH_QUEUE;
        } else if (chEff == HOUSE_STATUS_DEFERRED) {
            fPreAuth = !fPlain;
            nMode = fPlain ? NOTE_DEMAND_MODE_PLAIN : NOTE_DEMAND_MODE_PREAUTH_QUEUE;
        } else if (chEff == HOUSE_STATUS_OPEN || chEff == HOUSE_STATUS_STRESSED) {
            if (fPlain) { strFail = "A plain demand is only possible while the house is suspended!"; return false; }
            fPreAuth = true;
            nMode = NOTE_DEMAND_MODE_PREAUTH;
        } else {
            strFail = "House is insolvent or wound down - the waterfall (claimnote) has replaced redemption!";
            return false;
        }
    }
    // The holder's token choice (draft 4 A, D-2026-12-23-3): mode 3, or 4 where it would be the queue's mode 2. It rides
    // only a fresh pre-authorised demand (tx_verify: an upgrade is mode 2 exactly).
    const bool fChoice = pChoice && pChoice->nKind != 0;
    if (fChoice) {
        if (fUpgrade) {
            strFail = "A choice can't ride an upgrade: consensus keeps an upgraded demand in the queue's mode 2, with no choice";
            return false;
        }
        if (fPlain) {
            strFail = "A token choice rides only a pre-authorised demand, so it can't be plain";
            return false;
        }
        if (!WalletDemandChoice(nHouseID, nUnits, chainActive.Height() + 1, *pChoice, strFail))
            return false;
        nMode = nMode == NOTE_DEMAND_MODE_PREAUTH_QUEUE ? NOTE_DEMAND_MODE_PREAUTH_QUEUE_CHOICE
                                                        : NOTE_DEMAND_MODE_PREAUTH_CHOICE;
    }
    const DemandTokenChoice choiceSigned = fChoice ? *pChoice : DemandTokenChoice();
    // S, every mode (D-2026-12-23-9)
    uint32_t nBidHeight = 0;
    if (!WalletDemandBidHeight(chainActive.Height() + 1, pnBidHeight, nBidHeight, strFail))
        return false;

    // An UNdemanded holding of exactly nUnits (mixing demand heights in one op
    // is a consensus error, and re-demanding would reset an existing clock).
    std::map<std::pair<CKeyID, uint32_t>, std::vector<WalletNoteCoin>> mapByHolder;
    CollectWalletNoteCoins(this, nHouseID, mapByHolder);
    std::vector<WalletNoteCoin> spend;
    uint64_t U = 0;
    uint32_t nPriorTag = 0;
    for (const auto& kv : mapByHolder) {
        const uint32_t tag = kv.first.second;
        if (fUpgrade) {
            // Only a PLAIN demand (demanded, not pre-auth) can be upgraded.
            if (tag == 0 || NoteDemandIsPreAuth(tag))
                continue;
        } else if (tag != 0) {
            continue;   // already demanded
        }
        uint64_t sum = 0;
        for (const WalletNoteCoin& nc : kv.second) sum += nc.units;
        if (sum == nUnits) { spend = kv.second; U = sum; nPriorTag = tag; break; }
    }
    if (spend.empty()) {
        strFail = fUpgrade ? "No plain demand of this wallet sums exactly to that amount (one demand at a time; see listmynotes)!"
                           : "No undemanded holder's note coins sum exactly to that amount (transfer to consolidate first)!";
        return false;
    }

    CKey keyHolder;
    if (!GetKey(CPubKey(spend[0].vchHolderPubKey).GetID(), keyHolder)) { strFail = "Holder key missing!"; return false; }

    // The notes are RE-ISSUED, stamped with the demand height by consensus -
    // nothing is surrendered. Plain mode re-issues to the holder's own P2PKH;
    // pre-auth mode moves them onto the consensus-custody script so the house
    // can spend them in a unilateral discharge.
    CMutableTransaction mtx;
    mtx.nVersion = TRANSACTION_NOTE_VERSION;
    mtx.nNoteOp = NOTE_OP_DEMAND;

    NoteDemand dem;
    dem.nHouseID = nHouseID;
    dem.vchHolderPubKey = spend[0].vchHolderPubKey;
    // Pre-auth: a placeholder until the inputs are known; the custody script carries the demand id.
    mtx.vout.push_back(CTxOut(NOTE_DUST_VALUE, spend[0].script));
    dem.vUnits.push_back(U);

    if (fUpgrade)
        dem.nPriorDemandHeight = NoteDemandHeightOf(nPriorTag);   // the clock is preserved

    const CAmount nBurnedDust = (CAmount)spend.size() * NOTE_DUST_VALUE;
    const CAmount nTarget = NOTE_DUST_VALUE + nFee;
    const CAmount nRaise = nTarget > nBurnedDust ? nTarget - nBurnedDust : 0;
    std::vector<COutput> vCoins;
    AvailableCoins(vCoins, true);
    DropUnconfirmedIfSlotHeld(vCoins, nHouseID, false);   // a DEMAND reads the status, so only pooled slot ops hold it
    std::set<CInputCoin> setCoins;
    CAmount nAmountRet = 0;
    if (nRaise > 0 && !SelectCoins(vCoins, nRaise, setCoins, nAmountRet)) { strFail = "Could not fund the demand fee!"; return false; }

    CReserveKey reserveKey(this);
    const CAmount nChange = (nBurnedDust + nAmountRet) - nTarget;
    if (nChange > 0) {
        CPubKey vchPubKey;
        if (!reserveKey.GetReservedKey(vchPubKey)) { strFail = "Keypool ran out!"; return false; }
        CTxOut out(nChange, GetScriptForDestination(vchPubKey.GetID()));
        if (!IsDust(out, ::dustRelayFee)) mtx.vout.push_back(out);
    }

    for (const WalletNoteCoin& nc : spend)
        mtx.vin.push_back(CTxIn(nc.outpoint.hash, nc.outpoint.n, CScript()));
    for (const auto& coin : setCoins)
        mtx.vin.push_back(CTxIn(coin.outpoint.hash, coin.outpoint.n, CScript()));

    dem.nBidHeight = nBidHeight;   // the trailer, from the switch
    if (fPreAuth) {
        dem.fPreAuth = nMode;
        dem.choice = choiceSigned;   // written only for modes 3 and 4
        // The script the discharge must pay: the caller's, or the holder's own
        // P2PKH by default. The house's escrow script is poison (consensus
        // rejects it at the door - the discharge would be unbuildable and the
        // protest teeth would fire unjustly); fail fast with the reason.
        const CScript scriptPay = scriptPayout.empty()
            ? NoteScriptForPubKey(spend[0].vchHolderPubKey) : scriptPayout;
        if (scriptPay == HouseEscrowScript(houseID256)) {
            strFail = "The payout script must not be the house's own escrow script!";
            return false;
        }
        dem.vchPayoutScript = std::vector<unsigned char>(scriptPay.begin(), scriptPay.end());
        // The demand id is this tx's (its inputs are all in by now; with the payout script and the vector,
        // NoteDemandId); the custody output carries it and the standing authorisation signs it, so it can discharge
        // only this demand.
        const uint256 demandId = NoteDemandId(CTransaction(mtx), dem.vUnits, dem.vchPayoutScript, choiceSigned, nBidHeight);
        mtx.vout[0].scriptPubKey = NoteDemandCustodyScript(spend[0].vchHolderPubKey, demandId);
        CKey keyPre;
        if (!GetKey(CPubKey(spend[0].vchHolderPubKey).GetID(), keyPre) ||
                !keyPre.Sign(NotePreAuthSigHash(nHouseID, dem.vUnits, dem.vchPayoutScript, demandId, choiceSigned),
                             dem.vchPreAuthSig)) {
            strFail = "Failed to sign the standing authorisation!"; return false;
        }
    }


    // The holder signs the finished transaction (its inputs are all in: the demand id read them).
    WriteC1Payload(mtx.vchNotePayload, dem);
    if (!keyHolder.Sign(NoteDemandSigHash(CTransaction(mtx)), dem.vchHolderSig)) {
        strFail = "Failed to sign the demand!"; return false;
    }
    WriteC1Payload(mtx.vchNotePayload, dem);

    const CTransaction txToSign = mtx;
    int nIn = 0;
    for (const WalletNoteCoin& nc : spend) {
        SignatureData sigdata;
        if (!ProduceSignature(TransactionSignatureCreator(this, &txToSign, nIn, NOTE_DUST_VALUE, SIGHASH_ALL), nc.script, sigdata)) {
            strFail = "Signing demanded note inputs failed!"; return false;
        }
        UpdateTransaction(mtx, nIn, sigdata);
        nIn++;
    }
    for (const auto& coin : setCoins) {
        SignatureData sigdata;
        if (!ProduceSignature(TransactionSignatureCreator(this, &txToSign, nIn, coin.txout.nValue, SIGHASH_ALL), coin.txout.scriptPubKey, sigdata)) {
            strFail = "Signing demand fee inputs failed!"; return false;
        }
        UpdateTransaction(mtx, nIn, sigdata);
        nIn++;
    }

    CWalletTx walletTx;
    walletTx.fTimeReceivedIsTxTime = true;
    walletTx.fFromMe = true;
    walletTx.BindWallet(this);
    walletTx.SetTx(MakeTransactionRef(std::move(mtx)));
    CValidationState state;
    if (!CommitTransaction(walletTx, reserveKey, g_connman.get(), state)) {
        strFail = "Failed to commit the demand! Reject reason: " + FormatStateMessage(state); return false;
    }
    if (RefusedByPool(this, walletTx, state, strFail))
        return false;
    txidOut = walletTx.tx->GetHash();
    if (pnBidHeight)
        *pnBidHeight = nBidHeight;
    return true;
}

bool CWallet::ProtestNote(std::string& strFail, uint256& txidOut, uint32_t nHouseID, const CAmount& nFee)
{
    strFail = "Unknown error!";
    if (!HasWallets()) { strFail = "No active wallet!"; return false; }
    // PROTEST takes the house slot - fail fast on a pending house-state op
    // (ATMP would refuse anyway, but CommitTransaction does not
    // surface that, and the refused tx would pin its fee inputs).
    if (HouseFailFastEnabled() && HouseStateChangePending(this, nHouseID, nFee, true, true)) {
        strFail = "A house-state-changing op for this house is already in the mempool - retry next block!" + HouseSlotFeeHint();
        return false;
    }

    LOCK2(cs_main, cs_wallet);

    const int nNextHeight = chainActive.Height() + 1;
    CHouse house;
    if (!phousetree->GetHouse(nHouseID, house)) { strFail = "Unknown house!"; return false; }
    {
        const char chEff = HouseEffectiveStatus(house, nNextHeight);
        if (chEff == HOUSE_STATUS_DEFERRED) {
            strFail = "House is deferred - the option clause already governs this grievance (its queue pays with interest)!";
            return false;
        }
        if (chEff != HOUSE_STATUS_OPEN && chEff != HOUSE_STATUS_STRESSED) {
            strFail = "House is insolvent or wound down - use the claim path!";
            return false;
        }
    }

    // The OLDEST lapsed, unprotested pre-auth demand this wallet holds against
    // the house. Groups are exact-tag, so a protest never mixes demands.
    const uint32_t W = Params().GetConsensus().nDemandWindow;
    std::map<std::pair<CKeyID, uint32_t>, std::vector<WalletNoteCoin>> mapByHolder;
    CollectWalletNoteCoins(this, nHouseID, mapByHolder, false, true, true);   // a slot op; confirmed notes only
    std::vector<WalletNoteCoin> spend;
    uint32_t nTag = 0;
    for (const auto& kv : mapByHolder) {
        const uint32_t tag = kv.first.second;
        if (!NoteDemandIsPreAuth(tag))
            continue;                                  // plain holding or plain demand
        if (tag & NOTE_DEMAND_PROTESTED_BIT)
            continue;                                  // already marked (idempotence)
        const uint32_t nDH = NoteDemandHeightOf(tag);
        // Mirrors consensus: every demand's week starts again at a recovery from suspension.
        const uint32_t nWindowStart = std::max(nDH, house.nDeferEndedHeight);
        if ((uint32_t)nNextHeight < ClockDeadlineHeight(nWindowStart, W, nNextHeight)
                .ValueOr(DEADLINE_IF_UNKNOWN))   // clock time (GOLD_B §6)
            continue;                                  // window still running
        if (spend.empty() || nDH < NoteDemandHeightOf(nTag)) { spend = kv.second; nTag = tag; }
    }
    if (spend.empty()) { strFail = "No lapsed unprotested pre-auth demand to protest (the window must fully expire first)!"; return false; }

    CKey keyHolder;
    if (!GetKey(CPubKey(spend[0].vchHolderPubKey).GetID(), keyHolder)) { strFail = "Holder key missing!"; return false; }

    // Re-issue every coin custody-shaped to the same holder, marker added.
    CMutableTransaction mtx;
    mtx.nVersion = TRANSACTION_NOTE_VERSION;
    mtx.nNoteOp = NOTE_OP_PROTEST;

    NoteProtest pro;
    pro.nHouseID = nHouseID;
    pro.vchHolderPubKey = spend[0].vchHolderPubKey;
    pro.nDemandTag = nTag | NOTE_DEMAND_PROTESTED_BIT;
    pro.nPrevProtestOpen = house.nProtestOpen;
    pro.nPrevProtestHeight = house.nProtestHeight;
    pro.nPrevProtestDemandHeight = house.nProtestDemandHeight;
    // One demand per protest. Coins of one holder and tag can still belong to two demands (same height); keep
    // the first demand's coins (its custody script carries its id) and re-issue onto that same script.
    const CScript scriptCustody = spend[0].script;
    spend.erase(std::remove_if(spend.begin(), spend.end(),
                               [&](const WalletNoteCoin& nc) { return nc.script != scriptCustody; }), spend.end());
    for (const WalletNoteCoin& nc : spend) {
        pro.vUnits.push_back(nc.units);
        mtx.vout.push_back(CTxOut(NOTE_DUST_VALUE, scriptCustody));
    }

    const CAmount nBurnedDust = (CAmount)spend.size() * NOTE_DUST_VALUE;
    const CAmount nTarget = (CAmount)spend.size() * NOTE_DUST_VALUE + nFee;
    const CAmount nRaise = nTarget > nBurnedDust ? nTarget - nBurnedDust : 0;
    std::vector<COutput> vCoins;
    AvailableCoins(vCoins, true);
    DropUnconfirmedIfSlotHeld(vCoins, nHouseID);   // a displacing op spends confirmed coins only
    std::set<CInputCoin> setCoins;
    CAmount nAmountRet = 0;
    if (nRaise > 0 && !SelectCoins(vCoins, nRaise, setCoins, nAmountRet)) { strFail = "Could not fund the protest fee!"; return false; }

    CReserveKey reserveKey(this);
    const CAmount nChange = (nBurnedDust + nAmountRet) - nTarget;
    if (nChange > 0) {
        CPubKey vchPubKey;
        if (!reserveKey.GetReservedKey(vchPubKey)) { strFail = "Keypool ran out!"; return false; }
        CTxOut out(nChange, GetScriptForDestination(vchPubKey.GetID()));
        if (!IsDust(out, ::dustRelayFee)) mtx.vout.push_back(out);
    }

    // Custody inputs spend with an EMPTY scriptSig - the payload signature
    // against the embedded keyid is the authority. Only funding inputs sign.
    for (const WalletNoteCoin& nc : spend)
        mtx.vin.push_back(CTxIn(nc.outpoint.hash, nc.outpoint.n, CScript()));
    for (const auto& coin : setCoins)
        mtx.vin.push_back(CTxIn(coin.outpoint.hash, coin.outpoint.n, CScript()));
    // The protest signs the finished transaction, its custody inputs included, so it protests only these coins.
    WriteC1Payload(mtx.vchNotePayload, pro);
    if (!keyHolder.Sign(NoteProtestSigHash(CTransaction(mtx)), pro.vchHolderSig)) {
        strFail = "Failed to sign the protest!"; return false;
    }
    WriteC1Payload(mtx.vchNotePayload, pro);

    const CTransaction txToSign = mtx;
    int nIn = (int)spend.size();
    for (const auto& coin : setCoins) {
        SignatureData sigdata;
        if (!ProduceSignature(TransactionSignatureCreator(this, &txToSign, nIn, coin.txout.nValue, SIGHASH_ALL), coin.txout.scriptPubKey, sigdata)) {
            strFail = "Signing protest fee inputs failed!"; return false;
        }
        UpdateTransaction(mtx, nIn, sigdata);
        nIn++;
    }

    CWalletTx walletTx;
    walletTx.fTimeReceivedIsTxTime = true;
    walletTx.fFromMe = true;
    walletTx.BindWallet(this);
    walletTx.SetTx(MakeTransactionRef(std::move(mtx)));
    CValidationState state;
    if (!CommitTransaction(walletTx, reserveKey, g_connman.get(), state)) {
        strFail = "Failed to commit the protest! Reject reason: " + FormatStateMessage(state); return false;
    }
    if (RefusedByPool(this, walletTx, state, strFail))
        return false;
    txidOut = walletTx.tx->GetHash();
    return true;
}

/** The house's rate key, when this wallet holds it: a discharge it builds then carries the house's authorisation and is
 *  protective in the mempool. Without it the discharge is still valid, but meets the house's other ops by fee. */
static bool WalletHouseDischargeKey(const CWallet* pwallet, uint32_t nHouseID, std::vector<unsigned char>& vchKey, CKey& key)
{
    LOCK2(cs_main, pwallet->cs_wallet);
    return HouseRateKeyForChecks(ReadView::BlockStart, nHouseID, vchKey) && pwallet->GetKey(CPubKey(vchKey).GetID(), key);
}

/** A clock block's seconds (GOLD_B §6; houserate.cpp's CLOCK_BLOCK_SECS). */
static const int64_t WALLET_CLOCK_BLOCK_SECS = 600;

/** Draft 4 B (D-2026-12-23-3): the most clock blocks, as ClockAtHeight counts them, the block nAhead blocks after the next
 *  (the tip + 1 + nAhead, nAhead >= 1) can have, or -1 when the tip's clock record is missing. A token delivery is
 *  planned against the block after next (nAhead 1), so that it still clears its window if it lands a block late: a token
 *  payment that misses the window is refused as token-late. Where the clock is the height it is exactly the tip + 1 +
 *  nAhead. Elsewhere a block is judged on its parent's clock record, which steps by the parent's median time past, made
 *  monotone and capped at nActiveGapCapSecs a block (AdvanceChainClock): one step can add up to six clock blocks, so a
 *  fixed margin is too thin. Of the eleven times the median of the tip + nAhead takes, 11 - nAhead are known (the tip
 *  and the blocks before it) and the unknown ones can at most sort last, so the median is at most the known one at its
 *  index (for the next block, the sixth smallest of ten); the median time past never falls, so the monotone time rises
 *  by at most that over the tip's, and the active time by no more, nor by more than the cap per block. */
static int64_t WalletClockBound(int nAhead)
{
    AssertLockHeld(cs_main);
    const CBlockIndex* pTip = chainActive.Tip();
    if (!pTip || nAhead < 1 || nAhead > 10)
        return -1;
    if (g_fClockIsHeightForTests || Params().GetConsensus().fClockIsHeight)
        return pTip->nHeight + 1 + nAhead;
    if (!punitsdb)
        return -1;
    CClockAt at;
    {
        CUnitsView view(punitsdb.get());
        if (!view.Get(ClockAtKey((uint32_t)pTip->nHeight), at))
            return -1;
    }
    std::vector<int64_t> vTime;   // the known times of the median of the tip + nAhead
    for (const CBlockIndex* p = pTip; p && (int)vTime.size() < 11 - nAhead; p = p->pprev)
        vTime.push_back(p->GetBlockTime());
    std::sort(vTime.begin(), vTime.end());
    int64_t nCapSum = 0;
    for (int i = 1; i <= nAhead; i++)
        nCapSum += (int64_t)Params().GetConsensus().GramAt(pTip->nHeight + i).nActiveGapCapSecs;
    // GetMedianTimePast takes index n / 2 of its n times sorted (n = 11, or fewer near genesis), the unknown ones last.
    const size_t nMedian = (vTime.size() + nAhead) / 2;
    int64_t nRise = nCapSum;   // the median among the unknown times: only the caps bound the rise
    if (nMedian < vTime.size())
        nRise = std::min(nCapSum, std::max<int64_t>(0, vTime[nMedian] - at.nMono));
    return (at.nActive + nRise) / WALLET_CLOCK_BLOCK_SECS;
}

/** The most token coins one discharge's deliveries spend: a signed P2PKH input weighs about 592, so 50 stay under 8% of
 *  MAX_STANDARD_TX_WEIGHT, and a discharge too heavy for its entries sheds entries (deferred a block), never tokens. An
 *  entry whose tokens need more coins than this alone is paid in sECX (a house consolidates to deliver); one that finds
 *  the budget used by older entries is deferred to the next discharge, as for a full annex. */
static const size_t MAX_DELIVERY_COINS = 50;

/** Draft 4 B (D-2026-12-23-3): the gold or USD tokens a house's wallet delivers in a discharge that restates its demands'
 *  token choices. A choice entry whose demand is inside the token window at the block after next, by
 *  WalletClockBound (and so at the next block too; ClockSince, as DischargeTokenValueForChecks measures it),
 *  gets, at its payout output, units of one token its holder named that cover all it is owed, valued as consensus values them (draft 4 H): gold at its units in mg; USD at
 *  floor(cents x 1000 / the USD bid recorded at the demand), read through DemandUsdBidForChecks, never recomputed. Only
 *  a token of the kind named, its record read as of the block's start, never the house's own, from this wallet's
 *  confirmed coins with no frozen units and no pooled FREEZE or UNFREEZE targeting them: consensus refuses a discharge
 *  that spends any frozen unit (DischargeTokenInputsUnfrozenForChecks), relay one that spends a coin a pooled FREEZE
 *  targets, and a discharge takes the house slot, where a displacing op can't spend an unconfirmed coin. The largest
 *  coins first, at most MAX_DELIVERY_COINS of them in all.
 *  An entry the wallet can't cover in full with one token is paid in sECX as before (and counted short, as it would be
 *  with part of it in tokens): the annex carries one token per output, a part delivery would leave the sECX rest on a
 *  token coin that moves only by a token transfer, and the units kept may cover another entry in full. The caller plans
 *  the oldest demand first, so when the tokens run short the demand nearest the end of its window has them. The annex's
 *  bounds hold: at most MAX_ISSUED_TOKENS_PER_TX tokens and MAX_ISSUED_OUTS outputs, counting a change output per token. */
class WalletTokenDeliveries
{
public:
    struct Delivery {
        uint256 tokenID;      // null: none, the entry is paid in sECX
        uint64_t nUnits = 0;
        uint64_t nMg = 0;     // the units' value as DischargeTokenValueForChecks counts it
        // None, only because the older entries fill the discharge (the annex's MAX_ISSUED_TOKENS_PER_TX or
        // MAX_ISSUED_OUTS, or the MAX_DELIVERY_COINS budget), while the next discharge could still deliver it: the batch
        // ends before this entry (draft 4 G's split is not built).
        bool fDeferrable = false;
    };

    WalletTokenDeliveries(const CWallet& wallet, uint32_t nHouseID, int nNextHeight)
        : m_nHouseID(nHouseID), m_nNextHeight(nNextHeight)
    {
        // The most the clock of the block after next, and of the one after that, can be past the next block's (-1:
        // unknown, no delivery).
        const int64_t nNext = ClockAtHeight(nNextHeight).ValueOr(CLOCK_IF_UNKNOWN);
        const int64_t nAfterNext = WalletClockBound(1), nAfterAfterNext = WalletClockBound(2);
        m_nClockStepMax = nAfterNext >= 0 && nNext >= 0 && nAfterNext >= nNext ? nAfterNext - nNext : -1;
        m_nClockStep2Max = nAfterAfterNext >= 0 && nNext >= 0 && nAfterAfterNext >= nNext ? nAfterAfterNext - nNext : -1;
        std::vector<CIssuedWalletCoin> vCoins;
        wallet.ListIssuedCoins(uint256(), vCoins);
        for (const CIssuedWalletCoin& c : vCoins) {
            // Not a coin a pooled FREEZE or UNFREEZE targets: relay refuses a spend of one (spends-coin-pending-freeze),
            // and the whole discharge with it.
            if (c.nDepth < 1 || c.nFrozen != 0 || mempool.HaveFreezeTarget(c.outpoint))
                continue;
            m_mapCoins[c.tokenID].push_back(c);
            uint64_t& nHeld = m_mapHeld[c.tokenID];
            nHeld = std::min<uint64_t>(nHeld + c.nUnits, (uint64_t)MAX_MONEY);   // each coin's units are at most MAX_MONEY
        }
        // Largest coins first (then by outpoint, so a rebuild picks the same): the fewest inputs for what is delivered.
        // In the wallet's order, anyone's many small coins of a named token could make the discharge too heavy to relay.
        for (std::pair<const uint256, std::vector<CIssuedWalletCoin>>& p : m_mapCoins)
            std::sort(p.second.begin(), p.second.end(), [](const CIssuedWalletCoin& a, const CIssuedWalletCoin& b) {
                return a.nUnits != b.nUnits ? a.nUnits > b.nUnits : a.outpoint < b.outpoint;
            });
    }

    /** A new plan: each build of the discharge makes one. */
    void Reset()
    {
        m_mapTaken.clear();
        m_mapCoinsUsed.clear();
        m_nCoinsUsed = 0;
        m_nDeliveries = 0;
    }

    /** What the entry owed nOwedMg gets, whose demand at nDemandHeight named `choice` and is paid at scriptPayout. */
    Delivery Plan(const DemandTokenChoice& choice, uint32_t nDemandHeight, uint64_t nOwedMg, const CScript& scriptPayout)
    {
        Delivery d;
        if (!choice.IsSet() || nOwedMg == 0 || nOwedMg > (uint64_t)MAX_MONEY || IsGoldUnpayableScript(scriptPayout))
            return d;
        // Inside the window at the block after next as well as the next: a block late still clears it. Past that the
        // house pays sECX at the demand's recorded bid.
        const int64_t nClock = ClockSince(nDemandHeight, m_nNextHeight).ValueOr(CLOCK_IF_UNKNOWN);
        if (nClock < 0 || m_nClockStepMax < 0 || nClock + m_nClockStepMax > DEMAND_CHOICE_TOKEN_CLOCK_BLOCKS)
            return d;
        bool fNoRoom = false;   // a token kept out only by what the older entries use
        for (const uint256& tokenID : choice.vTokenID) {
            CIssuedToken token;
            if (!IssuedTokenForChecks(ReadView::BlockStart, tokenID, token) || token.nKind != choice.nKind)
                continue;
            if (token.nIssuerHouseID != 0 && token.nIssuerHouseID == m_nHouseID)
                continue;
            uint64_t nUnits = nOwedMg, nMg = nOwedMg;   // gold: a unit is a mg
            if (choice.nKind == ISSUED_KIND_USD_CENTS) {
                const uint64_t nUsdBid = DemandUsdBidForChecks(ReadView::SoFar, m_nHouseID, nDemandHeight);   // cents per gram
                if (nUsdBid == 0)
                    return d;   // none recorded: USD tokens count nothing
                // The fewest cents whose floor(cents x 1000 / bid) reaches what is owed.
                const unsigned __int128 nCents = ((unsigned __int128)nOwedMg * nUsdBid + 999) / 1000;
                if (nCents > (unsigned __int128)MAX_MONEY)
                    continue;
                nUnits = (uint64_t)nCents;
                nMg = (uint64_t)((unsigned __int128)nUnits * 1000 / nUsdBid);
            }
            const auto itTaken = m_mapTaken.find(tokenID);
            const uint64_t nTaken = itTaken == m_mapTaken.end() ? 0 : itTaken->second;
            const auto itHeld = m_mapHeld.find(tokenID);
            if (itHeld == m_mapHeld.end() || itHeld->second - nTaken < nUnits)
                continue;
            // The coins it takes, largest first; at most MAX_DELIVERY_COINS in all, so the token inputs stay a small part
            // of the standard weight however finely the wallet's units are split. More than that for this entry alone:
            // not in tokens (a house consolidates to deliver). Within it alone but past what the older entries left:
            // the next discharge, where they are gone.
            if (CoinsToCover(tokenID, nUnits) > MAX_DELIVERY_COINS)
                continue;
            const size_t nCoinsNow = m_mapCoinsUsed.count(tokenID) ? m_mapCoinsUsed[tokenID] : 0;   // <= m_nCoinsUsed
            const size_t nCoins = CoinsToCover(tokenID, nTaken + nUnits);
            if (nCoins > MAX_DELIVERY_COINS || m_nCoinsUsed - nCoinsNow > MAX_DELIVERY_COINS - nCoins) {
                fNoRoom = true;
                continue;
            }
            const size_t nTokens = m_mapTaken.size() + (itTaken == m_mapTaken.end() ? 1 : 0);
            if (nTokens > MAX_ISSUED_TOKENS_PER_TX || m_nDeliveries + 1 + nTokens > MAX_ISSUED_OUTS) {
                fNoRoom = true;
                continue;
            }
            m_nCoinsUsed = m_nCoinsUsed - nCoinsNow + nCoins;
            m_mapCoinsUsed[tokenID] = nCoins;
            m_mapTaken[tokenID] = nTaken + nUnits;
            m_nDeliveries++;
            d.tokenID = tokenID;
            d.nUnits = nUnits;
            d.nMg = nMg;
            return d;
        }
        // The next discharge, a block later at the earliest, plans against the block after its own next.
        d.fDeferrable = fNoRoom && m_nClockStep2Max >= 0 && nClock + m_nClockStep2Max <= DEMAND_CHOICE_TOKEN_CLOCK_BLOCKS;
        return d;
    }

    bool Any() const { return m_nDeliveries > 0; }

    /** The token coins the plan spends (PickTokenCoins, as sendissued picks them), and each token's change back to this
     *  wallet appended to mtx with its annex entry, after every output already there. One change key per token, kept
     *  across rebuilds. */
    bool AddTokenInputsAndChange(CWallet& wallet, CMutableTransaction& mtx, std::vector<CIssuedWalletCoin>& vTokenIn,
                                 CAmount& amountTokenInOut, CAmount& amountChangeOut, std::string& strFail)
    {
        vTokenIn.clear();
        amountTokenInOut = amountChangeOut = 0;
        size_t nChange = 0;
        for (const std::pair<const uint256, uint64_t>& taken : m_mapTaken) {
            std::vector<CIssuedWalletCoin> vPick;
            uint64_t nUnitsIn = 0, nFrozenIn = 0;
            if (!PickTokenCoins(m_mapCoins[taken.first], taken.second, vPick, nUnitsIn, nFrozenIn) || nFrozenIn != 0 ||
                    nUnitsIn < taken.second) {
                strFail = "Internal error: the token coins of a delivery!";
                return false;
            }
            for (const CIssuedWalletCoin& c : vPick) {
                vTokenIn.push_back(c);
                amountTokenInOut += c.txout.nValue;
            }
            if (nUnitsIn == taken.second)
                continue;
            if (nChange == m_vChangeScript.size()) {
                CPubKey pub;
                if (!wallet.GetKeyFromPool(pub, true)) { strFail = "Keypool ran out!"; return false; }
                m_vChangeScript.push_back(GetScriptForDestination(pub.GetID()));
            }
            CIssuedOut o;
            o.nOut = (uint32_t)mtx.vout.size();
            o.tokenID = taken.first;
            o.nUnits = nUnitsIn - taken.second;
            mtx.vout.push_back(CTxOut(ISSUED_COIN_VALUE, m_vChangeScript[nChange++]));
            mtx.vIssuedOut.push_back(o);
            amountChangeOut += ISSUED_COIN_VALUE;
        }
        return true;
    }

    /** The tokens at the entry's payout output nOut, valued by consensus's own DischargeTokenValueForChecks at the next
     *  block, are the plan's: otherwise the wallet sends nothing (an internal error, never a discharge consensus
     *  refuses or counts otherwise). */
    bool Verify(const CTransaction& tx, uint32_t nOut, const DemandTokenChoice& choice, uint32_t nDemandHeight,
                const Delivery& d, std::string& strFail) const
    {
        uint64_t nMg = 0;
        std::string strReject;
        const CIssuedOut* p = FindIssuedOut(tx, nOut);
        if (!DischargeTokenValueForChecks(tx, nOut, m_nHouseID, choice, nDemandHeight, m_nNextHeight, nMg, strReject) ||
                nMg != d.nMg || (p ? (p->tokenID != d.tokenID || p->nUnits != d.nUnits) : !d.tokenID.IsNull())) {
            strFail = "Internal error: consensus would value a token delivery otherwise" +
                      (strReject.empty() ? std::string() : " (" + strReject + ")") + "!";
            return false;
        }
        return true;
    }

private:
    /** How many of the token's coins, largest first, cover nUnits (as PickTokenCoins takes them), counted no further than
     *  MAX_DELIVERY_COINS + 1: that many if it takes more, or they can't. */
    size_t CoinsToCover(const uint256& tokenID, uint64_t nUnits) const
    {
        const auto it = m_mapCoins.find(tokenID);
        if (it == m_mapCoins.end())
            return MAX_DELIVERY_COINS + 1;
        uint64_t nSum = 0;   // at most MAX_DELIVERY_COINS + 1 coins of at most MAX_MONEY units each: no overflow
        for (size_t i = 0; i < it->second.size() && i <= MAX_DELIVERY_COINS; i++) {
            nSum += it->second[i].nUnits;
            if (nSum >= nUnits)
                return i + 1;
        }
        return MAX_DELIVERY_COINS + 1;
    }

    const uint32_t m_nHouseID;
    const int m_nNextHeight;
    int64_t m_nClockStepMax = -1;
    int64_t m_nClockStep2Max = -1;
    std::map<uint256, std::vector<CIssuedWalletCoin>> m_mapCoins;   // per token: the coins it may spend
    std::map<uint256, uint64_t> m_mapHeld;                          // per token: their units
    std::map<uint256, uint64_t> m_mapTaken;                         // per token: the units the plan delivers
    std::map<uint256, size_t> m_mapCoinsUsed;                       // per token: the coins they take
    size_t m_nCoinsUsed = 0;
    size_t m_nDeliveries = 0;
    std::vector<CScript> m_vChangeScript;
};

/** A delivery's annex entry at output nOut. */
static CIssuedOut DeliveryAnnexOut(uint32_t nOut, const WalletTokenDeliveries::Delivery& d)
{
    CIssuedOut o;
    o.nOut = nOut;
    o.tokenID = d.tokenID;
    o.nUnits = d.nUnits;
    return o;
}

/** An entry's payout: the sECX for what the delivered tokens leave of nOwedMg (all of it with none) at its price, never
 *  dust; a token output carries at least a token coin's value. */
static CAmount DischargePayoutSats(uint64_t nOwedMg, uint64_t nPrice, const WalletTokenDeliveries::Delivery& d,
                                   const CScript& scriptPayout)
{
    const uint64_t nRestMg = nOwedMg > d.nMg ? nOwedMg - d.nMg : 0;
    const CAmount amount = WalletPayAtLeastDust(WalletMgToSats(nRestMg, nPrice), scriptPayout);
    return d.tokenID.IsNull() ? amount : std::max<CAmount>(amount, ISSUED_COIN_VALUE);
}

bool CWallet::DischargeDemands(std::string& strFail, uint256& txidOut, uint32_t& nRemainingOut, uint32_t& nDischargedOut,
                               uint32_t nHouseID, const CAmount& nFee,
                               bool fFromCapital, uint32_t nMax, bool* pfProtectiveOut,
                               std::vector<CDischargeEntryResult>* pvEntriesOut)
{
    strFail = "Unknown error!";
    nRemainingOut = 0;
    nDischargedOut = 0;
    if (pfProtectiveOut) *pfProtectiveOut = false;
    if (pvEntriesOut) pvEntriesOut->clear();
    if (!HasWallets()) { strFail = "No active wallet!"; return false; }
    std::vector<unsigned char> vchAuthKey;
    CKey keyAuth;
    const bool fAuth = WalletHouseDischargeKey(this, nHouseID, vchAuthKey, keyAuth);
    // A discharge is a REDEEM - it takes the house slot (fail fast); protective only with the house's authorisation.
    if (HouseFailFastEnabled() && HouseStateChangePending(this, nHouseID, nFee, true, fAuth)) {
        strFail = "A house-state-changing op for this house is already in the mempool - retry next block!" + HouseSlotFeeHint();
        return false;
    }

    LOCK2(cs_main, cs_wallet);

    const int nNextHeight = chainActive.Height() + 1;
    CHouse house;
    if (!phousetree->GetHouse(nHouseID, house)) { strFail = "Unknown house!"; return false; }
    {
        // A suspended (Deferred) house may discharge too - a
        // discharge burns only pre-auth DEMANDED coins, and consensus lets a
        // suspended house pay demanded notes at the floor.
        const char chEff = HouseEffectiveStatus(house, nNextHeight);
        if (chEff != HOUSE_STATUS_OPEN && chEff != HOUSE_STATUS_STRESSED && chEff != HOUSE_STATUS_DEFERRED) {
            strFail = "House is insolvent or wound down - nothing can be discharged!";
            return false;
        }
    }

    // The demands live in the UTXO set, not in this wallet (the HOLDER's
    // wallet built them) - sweep the set for this house's custody coins. The
    // demand's standing authorisation (unit vector, payout script, pre-auth
    // sig) lives in the DEMAND tx's payload. Each demand's coins carry its own
    // custody script (the holder's keyid and the demand id), so the
    // coins group by script, one group per demand.
    FlushStateToDisk();
    struct CustodyCoin { COutPoint out; uint64_t units; uint32_t tag; CScript script; uint32_t nCoinHeight; CAmount nValue; };
    std::map<CScript, std::vector<CustodyCoin>> mapGroups;
    {
        std::unique_ptr<CCoinsViewCursor> pcursor(pcoinsdbview->Cursor());
        while (pcursor && pcursor->Valid()) {
            COutPoint key;
            Coin coin;
            if (pcursor->GetKey(key) && pcursor->GetValue(coin) && !coin.IsSpent() &&
                    coin.fNote && coin.nHouseID == nHouseID &&
                    NoteDemandIsPreAuth(coin.nDemandHeight) &&
                    IsNoteDemandCustodyScript(coin.out.scriptPubKey) &&
                    !mempool.isSpent(key)) {
                CustodyCoin cc;
                cc.out = key;
                cc.units = coin.nNoteUnits;
                cc.tag = coin.nDemandHeight;
                cc.script = coin.out.scriptPubKey;
                cc.nCoinHeight = coin.nHeight;
                cc.nValue = coin.out.nValue;
                mapGroups[cc.script].push_back(cc);
            }
            if (pcursor) pcursor->Next();
        }
    }
    if (mapGroups.empty()) { strFail = "No pre-auth demanded coins outstanding against this house!"; return false; }

    // Find each group's DEMAND tx (a fresh demand or an upgrade) by walking
    // back from a coin. The tx that created the coin is the DEMAND, or a
    // PROTEST that re-issued the demand's coins; a protest's spent coin (one
    // carrying the same custody script) is followed back through the block's
    // undo data, which records where that coin was created. No txindex is
    // needed. (Reading only the tag's block and the coin's block would miss a
    // protested upgrade's DEMAND, which is in neither.)
    const Consensus::Params& consensusParams = Params().GetConsensus();
    // A backlog's demands sit in few blocks: read each once (bounded, so a scattered backlog can't hold many).
    std::map<int, std::shared_ptr<const CBlock>> mapBlockCache;
    auto FindDemandTx = [&](const CustodyCoin& cc, CTransactionRef& ptxOut, int& nHeightOut, size_t& nPosOut) -> bool {
        uint256 txid = cc.out.hash;
        int nHeight = (int)cc.nCoinHeight;
        for (int nHop = 0; nHop < 64; nHop++) {   // one hop per protest; bounded against a corrupt index
            if (nHeight < 0 || nHeight > chainActive.Height())
                return false;
            const CBlockIndex* pindex = chainActive[nHeight];
            auto itBlock = mapBlockCache.find(nHeight);
            if (itBlock == mapBlockCache.end()) {
                auto pblockRead = std::make_shared<CBlock>();
                if (!ReadBlockFromDisk(*pblockRead, pindex, consensusParams))
                    return false;
                if (mapBlockCache.size() >= 16)
                    mapBlockCache.clear();
                itBlock = mapBlockCache.emplace(nHeight, std::move(pblockRead)).first;
            }
            const std::shared_ptr<const CBlock> pblock = itBlock->second;
            const CBlock& block = *pblock;
            size_t nPos = 0;
            while (nPos < block.vtx.size() && block.vtx[nPos]->GetHash() != txid)
                nPos++;
            if (nPos == 0 || nPos >= block.vtx.size())
                return false;
            const CTransactionRef& ptx = block.vtx[nPos];
            if (ptx->nVersion != TRANSACTION_NOTE_VERSION)
                return false;
            if (ptx->nNoteOp == NOTE_OP_DEMAND) {
                ptxOut = ptx;
                nHeightOut = nHeight;
                nPosOut = nPos;
                return true;
            }
            if (ptx->nNoteOp != NOTE_OP_PROTEST)
                return false;
            CBlockUndo blockUndo;
            if (!UndoReadFromDisk(blockUndo, pindex) || blockUndo.vtxundo.size() + 1 != block.vtx.size())
                return false;
            const CTxUndo& txundo = blockUndo.vtxundo[nPos - 1];
            if (txundo.vprevout.size() != ptx->vin.size())
                return false;
            bool fStep = false;
            for (size_t i = 0; i < ptx->vin.size(); i++) {
                if (txundo.vprevout[i].out.scriptPubKey == cc.script) {
                    txid = ptx->vin[i].prevout.hash;
                    nHeight = (int)txundo.vprevout[i].nHeight;
                    fStep = true;
                    break;
                }
            }
            if (!fStep)
                return false;
        }
        return false;
    };

    // Each demand whose full unit vector is still collectable is
    // dischargeable; the oldest DEMAND txs (block, then position) go first.
    struct Candidate { int nHeight; size_t nPos; NoteDemand dem; std::vector<CustodyCoin> vGroup; uint32_t nTagHeight; uint256 demandId; };
    std::vector<Candidate> vCandidates;
    for (const auto& group : mapGroups) {
        CTransactionRef ptx;
        int nTxHeight = 0;
        size_t nPos = 0;
        if (!FindDemandTx(group.second.front(), ptx, nTxHeight, nPos))
            continue;
        NoteDemand dem;
        if (!DecodeNotePayload(ptx->vchNotePayload, dem) || dem.nHouseID != nHouseID ||
                NoteDemandBaseMode(dem.fPreAuth) == NOTE_DEMAND_MODE_PLAIN)
            continue;
        // A choice demand (modes 3 and 4; draft 4 A, D-2026-12-23-3) is paid only by the discharge that restates its
        // choice, a form valid from the gold and USD switch. A choice demand exists only once the switch is on, so
        // this skips nothing on a real chain.
        const bool fChoice = NoteDemandModeHasChoice(dem.fPreAuth);
        if (fChoice && !NativeTokensOn(nNextHeight))
            continue;
        // The script binds the coins to THIS tx (its prevouts, vector and payout, and a choice demand's choice:
        // NoteDemandId).
        const uint256 demandId = NoteDemandId(*ptx, dem.vUnits, dem.vchPayoutScript,
                                              fChoice ? dem.choice : DemandTokenChoice(), dem.nBidHeight);
        if (NoteDemandCustodyScript(dem.vchHolderPubKey, demandId) != group.first)
            continue;
        // Its standing authorisation must verify as the discharge restates it. Consensus verifies the pre-auths only
        // after the rate and the token freezes, so a bad one would come back behind a reason that cures; and as the
        // oldest demand it would head every discharge after. A demand whose pre-auth fails is never taken.
        if (!FbVerifyStrict(CPubKey(dem.vchHolderPubKey),
                            NotePreAuthSigHash(nHouseID, dem.vUnits, dem.vchPayoutScript, demandId,
                                               fChoice ? dem.choice : DemandTokenChoice()),
                            dem.vchPreAuthSig))
            continue;
        // The height the coins' tag carries: the DEMAND's block for a fresh
        // demand, the preserved original for an upgrade.
        const uint32_t nTagHeight = dem.nPriorDemandHeight != 0 ? dem.nPriorDemandHeight : (uint32_t)nTxHeight;
        uint64_t nNeeded = 0;
        for (const uint64_t u : dem.vUnits) nNeeded += u;
        uint64_t nTotal = 0;
        std::vector<CustodyCoin> vGroup;
        for (const CustodyCoin& cc : group.second) {
            if (NoteDemandHeightOf(cc.tag) == nTagHeight) {
                vGroup.push_back(cc);
                nTotal += cc.units;
            }
        }
        // What remains of the demand. The digest binds the full vector, but consensus takes any burn up to its
        // sum (the holder may have redeemed part of it itself), so the house discharges the rest. More than the
        // vector can't be this demand's coins alone: skip.
        if (vGroup.empty() || nTotal == 0 || nTotal > nNeeded)
            continue;
        vCandidates.push_back(Candidate{nTxHeight, nPos, dem, vGroup, nTagHeight, demandId});
    }
    if (vCandidates.empty()) { strFail = "No pre-auth demand to discharge!"; return false; }
    std::sort(vCandidates.begin(), vCandidates.end(), [](const Candidate& a, const Candidate& b) {
        return a.nHeight != b.nHeight ? a.nHeight < b.nHeight : a.nPos < b.nPos;
    });

    // No payment from the partners' gold capital: FreeBank has no gold vaults, so the house pays its queue in sECX.
    if (fFromCapital) { strFail = "There is no gold capital to pay from (Gold B): the house pays its queue in sECX"; return false; }

    // ONE discharge retires up to MAX_NOTE_DISCHARGE_ENTRIES of the oldest demands (D-2026-12-18-1), as many as fit
    // the standard transaction weight so it relays: build, weigh, and build again with fewer if it is too heavy.
    //
    // Each entry's consensus floor, through the SAME helpers consensus uses
    // (NoteDemandInterest: accrual from window LAPSE, the reopen rule, the
    // rate schedule), priced at the confirmation margin: the
    // floor never falls as the payment height rises while the house state is
    // unchanged, so pricing at nNextHeight + margin covers every height up to
    // it (overpaying is safe, a shortfall is permanently unconfirmable).
    const uint32_t NOTE_REDEEM_INTEREST_MARGIN_BLOCKS = WalletClockMargin(6);   // clock blocks (GOLD_B §6)
    // The op names the bid in effect; each entry is paid at the higher of it and the bid at its own demand.
    uint64_t nBid = 0;
    if (!WalletHouseRate(house.nHouseID, false, nBid, strFail))
        return false;
    CReserveKey reserveKey(this);
    std::vector<COutput> vCoinsAvail;
    AvailableCoins(vCoinsAvail, true);
    size_t nTake = std::min(vCandidates.size(), nMax > 0 ? std::min<size_t>(nMax, MAX_NOTE_DISCHARGE_ENTRIES)
                                                          : MAX_NOTE_DISCHARGE_ENTRIES);
    // The fee named is a floor: a batch near the standard weight needs more than a flat fee to relay.
    CAmount nFeeUse = nFee;
    CMutableTransaction mtx;
    // Draft 4 B (D-2026-12-23-3): a choice demand inside its token window is paid in a token its holder named, when this
    // wallet holds enough (WalletTokenDeliveries). Only with a choice demand among those taken; without one nothing
    // below changes.
    std::unique_ptr<WalletTokenDeliveries> pTokens;
    for (size_t i = 0; i < nTake && !pTokens; i++) {
        if (NoteDemandModeHasChoice(vCandidates[i].dem.fPreAuth))
            pTokens.reset(new WalletTokenDeliveries(*this, nHouseID, nNextHeight));
    }
    std::vector<CDischargeEntryResult> vEntryResult;
    int nReplans = 0;   // rebuilds for the token deliveries' sake, outside the fee and weight retries' counts
    for (int nTry = 0; ; nTry++) {
        // The chosen demands, in demand-id order (the payload's order; each entry's payout follows it).
        std::vector<const Candidate*> vChosen;
        for (size_t i = 0; i < nTake; i++)
            vChosen.push_back(&vCandidates[i]);
        std::sort(vChosen.begin(), vChosen.end(), [](const Candidate* a, const Candidate* b) { return a->demandId < b->demandId; });
        std::vector<uint64_t> vUnits;
        std::vector<bool> vRoundsUp;   // the family rules' rounding, measured by the demand's signed total as consensus
        for (const Candidate* c : vChosen) {
            uint64_t U = 0;
            for (const CustodyCoin& cc : c->vGroup) U += cc.units;
            vUnits.push_back(U);
            // Not the units burned: they fall below 1 g once the holder has redeemed part of a demand of 1 g or more.
            uint64_t nSigned = 0;
            for (const uint64_t u : c->dem.vUnits) nSigned += u;
            vRoundsUp.push_back(NoteDemandRoundsUp(nSigned));
        }
        // Brassage incidence: each RUNNER bears the spread on its own units - it comes out of its payout, and the
        // house's out-of-pocket stays U + interest. The pot takes it rounded up; a demand of at least 1 g bears it
        // rounded down.
        std::vector<CAmount> vSpreadMg, vSpreadDownMg;
        GoldBrassageAmounts(house, nNextHeight, vUnits, vSpreadMg, &vSpreadDownMg);   // the consensus amounts
        std::vector<uint64_t> vOwedMg(vChosen.size()), vPrice(vChosen.size());
        CAmount amountSpread = 0;
        for (size_t k = 0; k < vChosen.size(); k++) {
            const Candidate& c = *vChosen[k];
            // The burned coins' REAL tag (a queue demand accrues from the demand, a formal one from lapse); the
            // demand group is uniform (tx_verify), and the helper ignores the protested bit. The family rules'
            // rounding at every height: never less than today's, so valid on both sides of the switch.
            const CAmount amountInterest = NoteDemandInterestOwed(house, c.vGroup[0].tag, vUnits[k],
                (uint32_t)nNextHeight + NOTE_REDEEM_INTEREST_MARGIN_BLOCKS, Params().GetConsensus(), vRoundsUp[k]);
            const CAmount amountPayoutMg = (CAmount)vUnits[k] + amountInterest - (vRoundsUp[k] ? vSpreadDownMg[k]
                                                                                               : vSpreadMg[k]);
            // At a non-Open house the spread rounds up, so a 1 mg demand can owe the holder 0 mg.
            vOwedMg[k] = (uint64_t)std::max<CAmount>(amountPayoutMg, 0);
            // What's owed is mg, paid in sECX at this entry's price (GOLD_B §3).
            vPrice[k] = DischargePriceAt(house.nHouseID, nBid, c.nTagHeight);
            if (vSpreadMg[k] > 0)
                amountSpread += WalletMgToSats((uint64_t)vSpreadMg[k], vPrice[k]);
        }
        if (amountSpread > 0)
            amountSpread = WalletPayAtLeastDust(amountSpread, HouseEscrowScript(house.houseID));
        // The tokens each choice entry gets, planned oldest demand first (vCandidates' order) and priced, as its sECX,
        // at the confirmation margin, so a later block in the window still finds them covering what is owed.
        std::vector<WalletTokenDeliveries::Delivery> vDeliver(vChosen.size());
        if (pTokens) {
            pTokens->Reset();
            std::vector<size_t> vAge(vChosen.size());
            for (size_t k = 0; k < vAge.size(); k++)
                vAge[k] = k;
            std::sort(vAge.begin(), vAge.end(), [&](size_t a, size_t b) {
                return vChosen[a]->nHeight != vChosen[b]->nHeight ? vChosen[a]->nHeight < vChosen[b]->nHeight
                                                                  : vChosen[a]->nPos < vChosen[b]->nPos;
            });
            size_t nDefer = nTake;   // the oldest entry with no room left, though the next discharge could pay it in tokens
            for (const size_t k : vAge) {
                const Candidate& c = *vChosen[k];
                if (NoteDemandModeHasChoice(c.dem.fPreAuth))
                    vDeliver[k] = pTokens->Plan(c.dem.choice, c.nTagHeight, vOwedMg[k],
                                                CScript(c.dem.vchPayoutScript.begin(), c.dem.vchPayoutScript.end()));
                if (vDeliver[k].fDeferrable && nDefer == nTake)
                    nDefer = (size_t)(vChosen[k] - &vCandidates[0]);
            }
            // A full annex or coin budget (draft 4 G's split is not built): the batch ends before that entry, which goes in
            // the next discharge ("remaining"), not paid in sECX now. The entries before it plan the same again.
            if (nDefer > 0 && nDefer < nTake) {
                nTake = nDefer;
                nReplans++;
                continue;
            }
        }
        // Never a dust output, or relay refuses the discharge (consensus takes >= due). Each payout also carries the sats
        // of the custody coins its entry burns, on top of what it is owed: from the family rules' switch consensus counts
        // only the rest toward the floor, and below it the extra is valid too, so a discharge built at any height stays
        // valid across the switch.
        std::vector<CAmount> vPayout;
        CAmount nBurnedDust = 0;
        for (size_t k = 0; k < vChosen.size(); k++) {
            CAmount nEntryDust = 0;
            for (const CustodyCoin& cc : vChosen[k]->vGroup)
                nEntryDust += cc.nValue;
            nBurnedDust += nEntryDust;
            vPayout.push_back(DischargePayoutSats(vOwedMg[k], vPrice[k], vDeliver[k],
                CScript(vChosen[k]->dem.vchPayoutScript.begin(), vChosen[k]->dem.vchPayoutScript.end())) + nEntryDust);
        }

        mtx = CMutableTransaction();
        mtx.nVersion = TRANSACTION_NOTE_VERSION;
        mtx.nNoteOp = NOTE_OP_REDEEM;
        // Entry k pays vout[NoteDischargePayoutVout(k)]; the brassage spread sits at vout[1] (AddCoins re-tags it as
        // escrow).
        CAmount amountPayouts = 0;
        for (size_t k = 0; k < vChosen.size(); k++) {
            if (k == 1 && amountSpread > 0)
                mtx.vout.push_back(CTxOut(amountSpread, HouseEscrowScript(house.houseID)));
            mtx.vout.push_back(CTxOut(vPayout[k], CScript(vChosen[k]->dem.vchPayoutScript.begin(), vChosen[k]->dem.vchPayoutScript.end())));
            amountPayouts += vPayout[k];
        }
        if (vChosen.size() == 1 && amountSpread > 0)
            mtx.vout.push_back(CTxOut(amountSpread, HouseEscrowScript(house.houseID)));
        // The tokens at each entry's own output (one token per output, ascending as the outputs), then each token's
        // change back to this wallet; the token coins bring their carrier sats.
        std::vector<CIssuedWalletCoin> vTokenIn;
        CAmount amountTokenIn = 0, amountTokenChange = 0;
        if (pTokens && pTokens->Any()) {
            for (size_t k = 0; k < vChosen.size(); k++) {
                if (!vDeliver[k].tokenID.IsNull())
                    mtx.vIssuedOut.push_back(DeliveryAnnexOut((uint32_t)NoteDischargePayoutVout(k, amountSpread > 0),
                                                              vDeliver[k]));
            }
            if (!pTokens->AddTokenInputsAndChange(*this, mtx, vTokenIn, amountTokenIn, amountTokenChange, strFail))
                return false;
        }

        size_t nBurnCoins = 0;
        for (const Candidate* c : vChosen) nBurnCoins += c->vGroup.size();
        const CAmount nTarget = amountPayouts + amountSpread + amountTokenChange + nFeeUse;
        const CAmount nRaise = nTarget > nBurnedDust + amountTokenIn ? nTarget - nBurnedDust - amountTokenIn : 0;
        std::set<CInputCoin> setCoins;
        CAmount nAmountRet = 0;
        if (nRaise > 0 && !SelectCoins(vCoinsAvail, nRaise, setCoins, nAmountRet)) { strFail = "House could not fund the discharge payout + fee!"; return false; }
        const CAmount nChange = (nBurnedDust + amountTokenIn + nAmountRet) - nTarget;
        if (nChange > 0) {
            CPubKey vchPubKey;
            if (!reserveKey.GetReservedKey(vchPubKey)) { strFail = "Keypool ran out!"; return false; }
            CTxOut out(nChange, GetScriptForDestination(vchPubKey.GetID()));
            if (!IsDust(out, ::dustRelayFee)) mtx.vout.push_back(out);
        }

        // The standing authorisations, re-supplied verbatim; no holder's fresh
        // signature is needed - that is what a discharge is. A choice demand's pre-auth signed its choice (draft 4 A),
        // so with one among the entries the discharge takes form 2 and restates every entry's choice (none for an entry
        // whose demand made none). Without one it stays form 1, the same bytes as before.
        bool fAnyChoice = false;
        for (const Candidate* c : vChosen)
            fAnyChoice |= NoteDemandModeHasChoice(c->dem.fPreAuth);
        NoteRedeem redeem;
        redeem.nHouseID = nHouseID;
        redeem.fBrassage = amountSpread > 0 ? 1 : 0;
        redeem.nRateNamed = nBid;
        redeem.fPreAuthDischarge = fAnyChoice ? NOTE_DISCHARGE_CHOICE : NOTE_DISCHARGE_PREAUTH;
        if (fAuth)
            redeem.vchHolderPubKey = vchAuthKey;   // bound before the inputs sign; its signature is added after them
        for (const Candidate* c : vChosen) {
            NoteDischargeEntry e;
            e.demandId = c->demandId;
            e.vchHolderPubKey = c->dem.vchHolderPubKey;
            e.vPreAuthUnits = c->dem.vUnits;
            e.vchPayoutScript = c->dem.vchPayoutScript;
            e.vchPreAuthSig = c->dem.vchPreAuthSig;
            redeem.vDischarge.push_back(e);
            if (fAnyChoice)
                redeem.vDischargeChoice.push_back(NoteDemandModeHasChoice(c->dem.fPreAuth) ? c->dem.choice
                                                                                            : DemandTokenChoice());
        }
        CDataStream ssPayload(SER_NETWORK, PROTOCOL_VERSION);
        ssPayload << redeem;
        mtx.vchNotePayload = std::vector<unsigned char>(ssPayload.begin(), ssPayload.end());

        // Each entry's tokens as consensus will value them at the next block, and whether it will count the entry
        // paid short: a choice entry whose tokens are worth less than it is owed there (U + interest - spread).
        vEntryResult.assign(vChosen.size(), CDischargeEntryResult());
        std::unique_ptr<const CTransaction> ptxValued;   // the outputs and annex as built (no input is read)
        if (pTokens && fAnyChoice)
            ptxValued.reset(new CTransaction(mtx));
        for (size_t k = 0; k < vChosen.size(); k++) {
            const Candidate& c = *vChosen[k];
            CDischargeEntryResult& er = vEntryResult[k];
            er.id = c.demandId;
            er.nOut = (uint32_t)NoteDischargePayoutVout(k, amountSpread > 0);
            er.tokenID = vDeliver[k].tokenID;
            er.nUnits = vDeliver[k].nUnits;
            er.nMg = vDeliver[k].nMg;
            if (!NoteDemandModeHasChoice(c.dem.fPreAuth))
                continue;
            if (ptxValued && !pTokens->Verify(*ptxValued, er.nOut, c.dem.choice, c.nTagHeight, vDeliver[k], strFail))
                return false;
            // As consensus will count it at the next block: the family rules' rounding only from the switch.
            const bool fRulesNext = FamilyRulesOn(nNextHeight);
            const bool fUpNext = fRulesNext && vRoundsUp[k];
            const CAmount amountInterestNext = fRulesNext
                ? NoteDemandInterestOwed(house, c.vGroup[0].tag, vUnits[k], (uint32_t)nNextHeight,
                                         Params().GetConsensus(), fUpNext)
                : NoteDemandInterest(house, c.vGroup[0].tag, vUnits[k], (uint32_t)nNextHeight, Params().GetConsensus());
            const CAmount amountDueNext = (CAmount)vUnits[k] + amountInterestNext - (fUpNext ? vSpreadDownMg[k]
                                                                                             : vSpreadMg[k]);
            er.fPaidShort = (CAmount)vDeliver[k].nMg < amountDueNext;
        }

        // Custody inputs: empty scriptSig. Token and funding inputs: signed.
        for (const Candidate* c : vChosen)
            for (const CustodyCoin& cc : c->vGroup)
                mtx.vin.push_back(CTxIn(cc.out, CScript()));
        for (const CIssuedWalletCoin& t : vTokenIn)
            mtx.vin.push_back(CTxIn(t.outpoint, CScript()));
        for (const auto& coin : setCoins)
            mtx.vin.push_back(CTxIn(coin.outpoint.hash, coin.outpoint.n, CScript()));
        const CTransaction txToSign = mtx;
        int nIn = (int)nBurnCoins;
        for (const CIssuedWalletCoin& t : vTokenIn) {
            SignatureData sigdata;
            if (!ProduceSignature(TransactionSignatureCreator(this, &txToSign, nIn, t.txout.nValue, SIGHASH_ALL), t.txout.scriptPubKey, sigdata)) {
                strFail = "Signing the discharge's token inputs failed!"; return false;
            }
            UpdateTransaction(mtx, nIn, sigdata);
            nIn++;
        }
        for (const auto& coin : setCoins) {
            SignatureData sigdata;
            if (!ProduceSignature(TransactionSignatureCreator(this, &txToSign, nIn, coin.txout.nValue, SIGHASH_ALL), coin.txout.scriptPubKey, sigdata)) {
                strFail = "Signing discharge funding inputs failed!"; return false;
            }
            UpdateTransaction(mtx, nIn, sigdata);
            nIn++;
        }
        if (fAuth) {
            // The house's authorisation over the whole transaction except the signatures; the binding strips it, so the
            // input signatures above stay valid.
            if (!keyAuth.Sign(NoteDischargeHouseSigHash(CTransaction(mtx), house.houseID), redeem.vchHolderSig)) {
                strFail = "Signing the house's authorisation failed!"; return false;
            }
            CDataStream ssAuth(SER_NETWORK, PROTOCOL_VERSION);
            ssAuth << redeem;
            mtx.vchNotePayload = std::vector<unsigned char>(ssAuth.begin(), ssAuth.end());
        }
        const int64_t nWeight = GetTransactionWeight(CTransaction(mtx));
        if (nWeight <= (int64_t)MAX_STANDARD_TX_WEIGHT) {
            // A margin over the size's minimum, so a funding input added by the rebuild still leaves it covered.
            const CAmount nNeed = GetRequiredFee((unsigned int)GetVirtualTransactionSize(CTransaction(mtx)) + 1000);
            if (nFeeUse >= nNeed)
                break;
            if (nTry - nReplans >= 6) { strFail = "Could not cover the discharge's minimum fee!"; return false; }
            nFeeUse = nNeed;
            continue;
        }
        // The oldest demand alone too heavy with its tokens (MAX_DELIVERY_COINS keeps them light, so this is a backstop):
        // it is paid in sECX rather than blocking every discharge after it.
        if (nTake <= 1 && pTokens && pTokens->Any()) {
            pTokens.reset();
            nReplans++;
            continue;
        }
        if (nTake <= 1 || nTry - nReplans >= 4) {
            strFail = strprintf("The discharge of the oldest demand alone weighs %d, over the standard %u!", nWeight, MAX_STANDARD_TX_WEIGHT);
            return false;
        }
        // Too heavy: shrink in proportion, with a margin, and build again.
        nTake = std::max<size_t>(1, std::min(nTake - 1, (size_t)((int64_t)nTake * (int64_t)MAX_STANDARD_TX_WEIGHT * 95 / 100 / nWeight)));
    }
    nRemainingOut = (uint32_t)(vCandidates.size() - nTake);
    nDischargedOut = (uint32_t)nTake;

    CWalletTx walletTx;
    walletTx.fTimeReceivedIsTxTime = true;
    walletTx.fFromMe = true;
    walletTx.BindWallet(this);
    walletTx.SetTx(MakeTransactionRef(std::move(mtx)));
    CValidationState state;
    if (!CommitTransaction(walletTx, reserveKey, g_connman.get(), state)) {
        strFail = "Failed to commit the discharge! Reject reason: " + FormatStateMessage(state); return false;
    }
    if (RefusedByPool(this, walletTx, state, strFail))
        return false;
    txidOut = walletTx.tx->GetHash();
    if (pfProtectiveOut) *pfProtectiveOut = fAuth;
    if (pvEntriesOut) *pvEntriesOut = vEntryResult;
    return true;
}

// A redeem and a matured deposit's withdrawal pay from the house's own reserves,
// which are the plain coins of the wallet holding the house's keys. Consensus
// checks the payout, not who funds it, so from a wallet without the house's keys
// the op would burn the holder's paper and pay the holder out of the holder's own
// coins. HaveKey works on a locked wallet.
bool CWallet::HoldsHouseKey(const CHouse& house) const
{
    LOCK(cs_wallet);
    for (const HousePartner& p : house.vPartner)
        if (p.status == HOUSE_PARTNER_ACTIVE && HaveKey(CPubKey(p.vchPubKey).GetID()))
            return true;
    return false;
}

bool CWallet::RedeemNote(std::string& strFail, uint256& txidOut, uint32_t nHouseID, uint64_t nUnits, const CAmount& nFee)
{
    strFail = "Unknown error!";
    if (!HasWallets()) { strFail = "No active wallet!"; return false; }
    // Fail fast (knob-gated like TOPUP/ADMIT): this op takes the house
    // slot, so against a pooled house-state op its fee doesn't outbid, the
    // pool refuses it (RefusedByPool would report that); failing here saves
    // the build and names the fee that would displace (HouseSlotFeeHint).
    if (HouseFailFastEnabled() && HouseStateChangePending(this, nHouseID, nFee)) {
        strFail = "A house-state-changing op (or a pending settle) for this house is already in the mempool - retry next block!" + HouseSlotFeeHint();
        return false;
    }
    if (nUnits == 0) { strFail = "Invalid note units!"; return false; }

    LOCK2(cs_main, cs_wallet);

    // Fail-fast mirror of the consensus gate: redemption is open through
    // Stressed, blocked at effective Insolvent (the waterfall replaces it).
    // While the house is suspended (Deferred) only DEMANDED
    // notes may be redeemed (paid at least principal + interest).
    bool fDeferredHouse = false;
    {
        CHouse house;
        if (!phousetree->GetHouse(nHouseID, house)) { strFail = "Unknown house!"; return false; }
        const char chEff = HouseEffectiveStatus(house, chainActive.Height() + 1);
        fDeferredHouse = (chEff == HOUSE_STATUS_DEFERRED);
        if (!fDeferredHouse && chEff != HOUSE_STATUS_OPEN && chEff != HOUSE_STATUS_STRESSED) {
            strFail = "House is insolvent or wound down - use the claim path, not redemption!";
            return false;
        }
        if (!HoldsHouseKey(house)) {
            strFail = "Redeem pays from the house's own wallet, so it needs the house's keys, and this wallet holds "
                      "none: here it would burn your notes and pay you out of your own coins. Lodge a demand instead "
                      "(demandnote; upgradedemand turns a plain demand into one the house can pay alone), and the "
                      "house pays you.";
            return false;
        }
    }

    // A redeem burns a SINGLE holder's coins summing EXACTLY to nUnits (to
    // keep U = burned units clean, the holder must hold coins that sum to
    // nUnits; change is a prior transfer's job). Groups are keyed by demand
    // tag, so each candidate group is uniform (consensus requires it).
    std::map<std::pair<CKeyID, uint32_t>, std::vector<WalletNoteCoin>> mapByHolder;
    CollectWalletNoteCoins(this, nHouseID, mapByHolder, false, true, true);   // a slot op; confirmed notes only
    std::vector<WalletNoteCoin> spend;
    uint64_t U = 0;
    for (const auto& kv : mapByHolder) {
        if (fDeferredHouse && NoteDemandHeightOf(kv.first.second) == 0)
            continue;   // undemanded notes cannot redeem while suspended
        uint64_t sum = 0;
        for (const WalletNoteCoin& nc : kv.second) sum += nc.units;
        if (sum == nUnits) { spend = kv.second; U = sum; break; }
    }
    if (spend.empty() && fDeferredHouse) {
        strFail = "House is suspended (option clause): par redemption is suspended. Only DEMANDED notes can be "
                  "redeemed now (lodge a demand with demandnote; queued notes earn interest from the date of demand), "
                  "and no demanded coins of one holder sum exactly to the redeem amount.";
        return false;
    }
    if (spend.empty()) { strFail = "No holder's note coins sum exactly to the redeem amount (transfer to consolidate first)!"; return false; }

    CKey keyHolder;
    if (!GetKey(CPubKey(spend[0].vchHolderPubKey).GetID(), keyHolder)) { strFail = "Holder key missing!"; return false; }

    // Payout: principal + any DEFERRAL INTEREST accrued since the holder's
    // demand (consensus enforces this as a FLOOR, so the wallet must pay at
    // least it). Funded by the wallet (the house's reserves) + the burned
    // notes' dust rolls in.
    // The coin field is a TAG (height + marker bits) - read it masked, or a
    // pre-auth coin's bit 31 turns the height into ~2^31 and the interest
    // mirror silently computes zero.
    const uint32_t nDemandTag = spend[0].nDemandHeight;
    const uint32_t nDemandHeight = NoteDemandHeightOf(nDemandTag);
    CHouse houseB;
    if (!phousetree->GetHouse(nHouseID, houseB)) { strFail = "Unknown house!"; return false; }
    CAmount amountInterest = 0;
    if (nDemandHeight != 0) {
        const int nNextHeight = chainActive.Height() + 1;
        // Consensus enforces a FLOOR of interest to the height the tx ACTUALLY
        // connects (validation_note.cpp), and the floor only grows with height. We fix
        // the payout at build time, so if the tx dwells in the mempool past the
        // height we priced, the floor overtakes it and the tx becomes PERMANENTLY
        // unconfirmable (every later height makes the shortfall worse). Overpaying
        // is safe - consensus checks only the floor - so carry a generous
        // confirmation margin: NOTE_REDEEM_INTEREST_MARGIN_BLOCKS of slack costs
        // the house a few sats but guarantees the redemption can confirm through a
        // realistic mempool backlog.
        //
        // The window and rate come from the SAME helper consensus uses
        // (NoteDemandInterest: the lapse start for pre-auth coins, the reopen
        // rule, the rate schedule). For a fixed house state the floor
        // never falls as the payment height rises, so pricing at the margin
        // height covers every confirmation height up to it.
        // The family rules' rounding at every height (up on a redemption of at least 1 g): never less than today's,
        // so valid on both sides of the switch.
        const uint32_t NOTE_REDEEM_INTEREST_MARGIN_BLOCKS = WalletClockMargin(6);   // clock blocks (GOLD_B §6)
        amountInterest = NoteDemandInterestOwed(houseB, nDemandTag, U,
            (uint32_t)nNextHeight + NOTE_REDEEM_INTEREST_MARGIN_BLOCKS, Params().GetConsensus(), NoteDemandRoundsUp(U));
    }
    // U + interest is mg, paid in sECX at the house's bid in effect.
    uint64_t nPrice = 0;
    if (!WalletHouseRate(nHouseID, false, nPrice, strFail))
        return false;
    const CAmount amountPayout = WalletMgToSats((uint64_t)U + (uint64_t)amountInterest, nPrice);

    // Dynamic brassage: a redemption while the house is below the floor pays
    // a spread into the escrow pot; demanded notes are NOT exempt.
    // Incidence: this wallet pays the holder U + interest IN FULL and funds the
    // spread on top (the house bears it). Consensus only requires U + interest
    // - spread to the holder on a demanded note (runner bears, the same floor
    // as a discharge), so this overpays the floor by the spread; whether the
    // wallet should deduct it is a separate monetary choice - it would also
    // change ordinary undemanded redemptions.
    const CAmount amountSpreadMg = GoldBrassageAmount(houseB, chainActive.Height() + 1, U);   // the consensus amount
    const CAmount amountSpread = amountSpreadMg > 0 ? WalletMgToSats((uint64_t)amountSpreadMg, nPrice) : 0;

    CMutableTransaction mtx;
    mtx.nVersion = TRANSACTION_NOTE_VERSION;
    mtx.nNoteOp = NOTE_OP_REDEEM;
    mtx.vout.push_back(CTxOut(amountPayout, NoteScriptForPubKey(spend[0].vchHolderPubKey)));
    if (amountSpread > 0)
        mtx.vout.push_back(CTxOut(amountSpread, HouseEscrowScript(houseB.houseID)));

    const CAmount nBurnedDust = (CAmount)spend.size() * NOTE_DUST_VALUE;
    const CAmount nTarget = amountPayout + amountSpread + nFee;   // payout + spread + fee to raise
    const CAmount nRaise = nTarget > nBurnedDust ? nTarget - nBurnedDust : 0; // burned dust helps fund
    std::vector<COutput> vCoins;
    AvailableCoins(vCoins, true);
    std::set<CInputCoin> setCoins;
    CAmount nAmountRet = 0;
    if (nRaise > 0 && !SelectCoins(vCoins, nRaise, setCoins, nAmountRet)) { strFail = "House could not fund the redemption payout + fee!"; return false; }

    CReserveKey reserveKey(this);
    const CAmount nChange = (nBurnedDust + nAmountRet) - nTarget;
    if (nChange > 0) {
        CPubKey vchPubKey;
        if (!reserveKey.GetReservedKey(vchPubKey)) { strFail = "Keypool ran out!"; return false; }
        CTxOut out(nChange, GetScriptForDestination(vchPubKey.GetID()));
        if (!IsDust(out, ::dustRelayFee)) mtx.vout.push_back(out);
    }

    NoteRedeem redeem;
    redeem.nHouseID = nHouseID;
    redeem.fBrassage = amountSpread > 0 ? 1 : 0;
    redeem.vchHolderPubKey = spend[0].vchHolderPubKey;
    redeem.nRateNamed = nPrice;

    for (const WalletNoteCoin& nc : spend)
        mtx.vin.push_back(CTxIn(nc.outpoint.hash, nc.outpoint.n, CScript()));
    for (const auto& coin : setCoins)
        mtx.vin.push_back(CTxIn(coin.outpoint.hash, coin.outpoint.n, CScript()));
    // The holder signs the finished transaction: for a custody coin (empty scriptSig) that binds the redeem.
    WriteC1Payload(mtx.vchNotePayload, redeem);
    if (!keyHolder.Sign(NoteRedeemSigHash(CTransaction(mtx)), redeem.vchHolderSig)) {
        strFail = "Failed to sign note redeem!"; return false;
    }
    WriteC1Payload(mtx.vchNotePayload, redeem);

    const CTransaction txToSign = mtx;
    int nIn = 0;
    for (const WalletNoteCoin& nc : spend) {
        // A custody coin (pre-auth demanded) has no scriptSig to produce:
        // the script is <keyid> OP_DROP OP_TRUE and the holder's authority is
        // the payload signature consensus verifies against that keyid.
        if (IsNotePreAuthScript(nc.script)) { nIn++; continue; }
        SignatureData sigdata;
        if (!ProduceSignature(TransactionSignatureCreator(this, &txToSign, nIn, NOTE_DUST_VALUE, SIGHASH_ALL), nc.script, sigdata)) {
            strFail = "Signing redeemed note inputs failed!"; return false;
        }
        UpdateTransaction(mtx, nIn, sigdata);
        nIn++;
    }
    for (const auto& coin : setCoins) {
        SignatureData sigdata;
        if (!ProduceSignature(TransactionSignatureCreator(this, &txToSign, nIn, coin.txout.nValue, SIGHASH_ALL), coin.txout.scriptPubKey, sigdata)) {
            strFail = "Signing redeem funding inputs failed!"; return false;
        }
        UpdateTransaction(mtx, nIn, sigdata);
        nIn++;
    }

    CWalletTx walletTx;
    walletTx.fTimeReceivedIsTxTime = true;
    walletTx.fFromMe = true;
    walletTx.BindWallet(this);
    walletTx.SetTx(MakeTransactionRef(std::move(mtx)));
    CValidationState state;
    if (!CommitTransaction(walletTx, reserveKey, g_connman.get(), state)) {
        strFail = "Failed to commit note redeem! Reject reason: " + FormatStateMessage(state); return false;
    }
    if (RefusedByPool(this, walletTx, state, strFail))
        return false;
    txidOut = walletTx.tx->GetHash();
    return true;
}

bool CWallet::ClaimNote(std::string& strFail, uint256& txidOut, uint32_t nHouseID, uint64_t nUnits, const CAmount& nFee,
                        bool fClearBills)
{
    strFail = "Unknown error!";
    if (!HasWallets()) { strFail = "No active wallet!"; return false; }
    // Fail fast (knob-gated like TOPUP/ADMIT): this op takes the house
    // slot, so against a pooled house-state op its fee doesn't outbid, the
    // pool refuses it (RefusedByPool would report that); failing here saves
    // the build and names the fee that would displace (HouseSlotFeeHint).
    if (HouseFailFastEnabled() && HouseStateChangePending(this, nHouseID, nFee, true, true)) {
        strFail = "A house-state-changing op (or a pending settle) for this house is already in the mempool - retry next block!" + HouseSlotFeeHint();
        return false;
    }
    if (nUnits == 0) { strFail = "Invalid note units!"; return false; }

    LOCK2(cs_main, cs_wallet);

    CHouse house;
    if (!phousetree->GetHouse(nHouseID, house)) { strFail = "Unknown house!"; return false; }
    if (HouseEffectiveStatus(house, chainActive.Height() + 1) != HOUSE_STATUS_INSOLVENT) {
        strFail = "House is not insolvent - use redeemnote while the window is open!";
        return false;
    }
    // Consensus mirrors: bad-note-claim-house-closed / -collecting
    if (HouseClosed(house)) { strFail = "The house is closed: its claim window has ended and claims are refused!"; return false; }
    if (!HousePayoutReady(this, house, chainActive.Height() + 1, nFee, strFail, fClearBills))
        return false;

    // Exact-sum single-holder burn, like REDEEM (transfer to consolidate first)
    std::map<std::pair<CKeyID, uint32_t>, std::vector<WalletNoteCoin>> mapByHolder;
    CollectWalletNoteCoins(this, nHouseID, mapByHolder, false, true);   // a slot op
    std::vector<WalletNoteCoin> spend;
    uint64_t U = 0;
    for (const auto& kv : mapByHolder) {
        uint64_t sum = 0;
        for (const WalletNoteCoin& nc : kv.second) sum += nc.units;
        if (sum == nUnits) { spend = kv.second; U = sum; break; }
    }
    if (spend.empty()) { strFail = "No holder's note coins sum exactly to the claim amount (transfer to consolidate first)!"; return false; }

    CKey keyHolder;
    if (!GetKey(CPubKey(spend[0].vchHolderPubKey).GetID(), keyHolder)) { strFail = "Holder key missing!"; return false; }

    // The pro-rata denominator: the stored snapshot if insolvency has been
    // materialized, else exactly what the first claim WILL materialize (live
    // escrow coins / current outstanding units).
    LOCK(mempool.cs);
    CCoinsViewMemPool viewMempool(pcoinsTip.get(), mempool);
    uint64_t nSnapshotUnits = house.nInsolventUnits;
    CAmount amountPot = house.amountInsolventPot;
    // All potential escrow outpoints - MUST mirror consensus HouseEscrowOutpoints
    // exactly: partner pledges + waterfall change + the DEFER till (the till
    // goes into the pot). Omitting the till would understate the pot on both
    // the pricing side (silent under-recovery when this claim materializes
    // insolvency) and the spend side (a suspended-then-insolvent house whose
    // till is a material fraction of the pot would fail 'pot no longer covers
    // the entitlement').
    std::vector<COutPoint> vEscrowOutpoints;
    for (const HousePartner& p : house.vPartner)
        vEscrowOutpoints.insert(vEscrowOutpoints.end(), p.vOutPledge.begin(), p.vOutPledge.end());
    { const std::vector<COutPoint> vList = house.EscrowListLoad(HOUSE_ESCROW_LIST_CHANGE); vEscrowOutpoints.insert(vEscrowOutpoints.end(), vList.begin(), vList.end()); }
    { const std::vector<COutPoint> vList = house.EscrowListLoad(HOUSE_ESCROW_LIST_RESERVE); vEscrowOutpoints.insert(vEscrowOutpoints.end(), vList.begin(), vList.end()); }

    if (house.status != HOUSE_STATUS_INSOLVENT) {
        nSnapshotUnits = WalletSnapshotUnits(house);
        amountPot = 0;
        for (const COutPoint& out : vEscrowOutpoints) {
            Coin coin;
            if (viewMempool.GetCoin(out, coin) && !coin.IsSpent() && coin.fHouseEscrow)
                amountPot += coin.out.nValue;
        }
    }
    // sECX up to par at the snapshot rate (the house's 90-day highest bid at failure); no gold on FreeBank.
    uint64_t nSnapPrice = 0, nSnapGold = 0;
    if (!WalletClaimSnapshot(house, nSnapPrice, nSnapGold, strFail))
        return false;
    const CAmount amountEntitlement = ClaimSatsEntitlement(U, 0, amountPot, nSnapshotUnits, nSnapPrice);
    if (amountEntitlement <= 0) { strFail = "Zero entitlement - the escrow pot is empty!"; return false; }

    // Select escrow coins (largest first) until the entitlement is covered
    std::vector<std::pair<COutPoint, CAmount>> vEscrowAll;
    for (const COutPoint& out : vEscrowOutpoints) {
        Coin coin;
        if (viewMempool.GetCoin(out, coin) && !coin.IsSpent() && coin.fHouseEscrow)
            vEscrowAll.push_back(std::make_pair(out, coin.out.nValue));
    }
    std::sort(vEscrowAll.begin(), vEscrowAll.end(),
        [](const std::pair<COutPoint, CAmount>& a, const std::pair<COutPoint, CAmount>& b) { return a.second > b.second; });
    std::vector<COutPoint> vEscrowSpend;
    CAmount amountEscrowIn = 0;
    for (const auto& e : vEscrowAll) {
        if (amountEscrowIn >= amountEntitlement)
            break;
        vEscrowSpend.push_back(e.first);
        amountEscrowIn += e.second;
    }
    if (amountEscrowIn < amountEntitlement) { strFail = "Escrow pot no longer covers the entitlement!"; return false; }
    {   // at a full change list, one listed coin among the inputs makes room for the change
        std::pair<COutPoint, CAmount> extra;
        if (WalletChangeListCure(house, chainActive.Height() + 1, amountEscrowIn - amountEntitlement, vEscrowAll,
                                 vEscrowSpend, extra)) {
            vEscrowSpend.push_back(extra.first);
            amountEscrowIn += extra.second;
        }
    }
    const CAmount amountEscrowChange = amountEscrowIn - amountEntitlement;

    // Outputs: payout at vout[0]; escrow change (if any) at vout[1] with the
    // canonical script; plain change last. Finalized before the holder signs.
    CMutableTransaction mtx;
    mtx.nVersion = TRANSACTION_NOTE_VERSION;
    mtx.nNoteOp = NOTE_OP_CLAIM;
    if (amountEntitlement > 0) {
        mtx.vout.push_back(CTxOut(amountEntitlement, NoteScriptForPubKey(spend[0].vchHolderPubKey)));
        if (amountEscrowChange > 0)
            mtx.vout.push_back(CTxOut(amountEscrowChange, HouseEscrowScript(house.houseID)));
    }

    // Fee: burned note dust first, plain coins for the rest
    const CAmount nBurnedDust = (CAmount)spend.size() * NOTE_DUST_VALUE;
    const CAmount nRaise = nFee > nBurnedDust ? nFee - nBurnedDust : 0;
    std::vector<COutput> vCoins;
    AvailableCoins(vCoins, true);
    DropUnconfirmedIfSlotHeld(vCoins, nHouseID);   // a displacing op spends confirmed coins only
    std::set<CInputCoin> setCoins;
    CAmount nAmountRet = 0;
    if (nRaise > 0 && !SelectCoins(vCoins, nRaise, setCoins, nAmountRet)) { strFail = "Could not fund the claim fee!"; return false; }

    CReserveKey reserveKey(this);
    const CAmount nChange = (nBurnedDust + nAmountRet) - nFee;
    if (nChange > 0) {
        CPubKey vchPubKey;
        if (!reserveKey.GetReservedKey(vchPubKey)) { strFail = "Keypool ran out!"; return false; }
        CTxOut out(nChange, GetScriptForDestination(vchPubKey.GetID()));
        if (!IsDust(out, ::dustRelayFee)) mtx.vout.push_back(out);
    }

    NoteClaim claim;
    claim.nHouseID = nHouseID;
    claim.fEscrowChange = amountEscrowChange > 0 ? 1 : 0;
    claim.vchHolderPubKey = spend[0].vchHolderPubKey;

    // vin: note coins (holder-signed), escrow coins (empty scriptSig - the
    // consensus guard + payload signature authorize), then fee coins
    for (const WalletNoteCoin& nc : spend)
        mtx.vin.push_back(CTxIn(nc.outpoint.hash, nc.outpoint.n, CScript()));
    for (const COutPoint& out : vEscrowSpend)
        mtx.vin.push_back(CTxIn(out, CScript()));
    for (const auto& coin : setCoins)
        mtx.vin.push_back(CTxIn(coin.outpoint.hash, coin.outpoint.n, CScript()));
    // The holder signs the finished transaction: for a custody coin (empty scriptSig) that binds the claim.
    WriteC1Payload(mtx.vchNotePayload, claim);
    if (!keyHolder.Sign(NoteClaimSigHash(CTransaction(mtx)), claim.vchHolderSig)) {
        strFail = "Failed to sign note claim!"; return false;
    }
    WriteC1Payload(mtx.vchNotePayload, claim);

    const CTransaction txToSign = mtx;
    int nIn = 0;
    for (const WalletNoteCoin& nc : spend) {
        // Custody coins: a protested demand that expired into the
        // waterfall is claimed like any note coin, but its scriptSig stays
        // empty - the payload signature is the authority.
        if (IsNotePreAuthScript(nc.script)) { nIn++; continue; }
        SignatureData sigdata;
        if (!ProduceSignature(TransactionSignatureCreator(this, &txToSign, nIn, NOTE_DUST_VALUE, SIGHASH_ALL), nc.script, sigdata)) {
            strFail = "Signing claimed note inputs failed!"; return false;
        }
        UpdateTransaction(mtx, nIn, sigdata);
        nIn++;
    }
    nIn += vEscrowSpend.size();
    for (const auto& coin : setCoins) {
        SignatureData sigdata;
        if (!ProduceSignature(TransactionSignatureCreator(this, &txToSign, nIn, coin.txout.nValue, SIGHASH_ALL), coin.txout.scriptPubKey, sigdata)) {
            strFail = "Signing claim fee inputs failed!"; return false;
        }
        UpdateTransaction(mtx, nIn, sigdata);
        nIn++;
    }

    CWalletTx walletTx;
    walletTx.fTimeReceivedIsTxTime = true;
    walletTx.fFromMe = true;
    walletTx.BindWallet(this);
    walletTx.SetTx(MakeTransactionRef(std::move(mtx)));
    CValidationState state;
    if (!CommitTransaction(walletTx, reserveKey, g_connman.get(), state)) {
        strFail = "Failed to commit note claim! Reject reason: " + FormatStateMessage(state); return false;
    }
    if (RefusedByPool(this, walletTx, state, strFail))
        return false;
    txidOut = walletTx.tx->GetHash();
    return true;
}

// One of this wallet's spendable term-deposit receipt coins of a house. The
// immutable terms live on the COIN TAG (read from the UTXO set), never the
// script - a transfer/withdraw/claim spends ONE whole receipt (atomic).
struct WalletDepositCoin {
    COutPoint outpoint;
    uint64_t principal;
    uint32_t rateBps;
    uint32_t maturityHeight;
    uint32_t originationHeight;
    std::vector<unsigned char> vchHolderPubKey;
    CScript script;
    uint32_t nDemandTag = 0;   // nonzero = demanded (in custody; leaves only by PROTEST/DISCHARGE/CLAIM)
};

// Collect this wallet's unspent deposit receipt coins of nHouseID. Reads the
// terms from the live UTXO set (a wallet tx alone cannot tell us the origination
// height a coin confirmed at). Same depth/abandoned/evicted guard as the note
// collector: an offered coin that is not really in the UTXO set produces a
// missing-inputs tx that ATMP silently drops (CommitTransaction does not surface
// it), handing the caller a txid that can never confirm.
static void CollectWalletDepositCoins(CWallet* pwallet, uint32_t nHouseID,
                                      std::vector<WalletDepositCoin>& vOut)
{
    for (const auto& entry : pwallet->mapWallet) {
        const uint256& wtxid = entry.first;
        const CWalletTx* pcoin = &entry.second;
        if (pcoin->tx->nVersion != TRANSACTION_DEPOSIT_VERSION)
            continue;
        const int nDepth = pcoin->GetDepthInMainChain();
        if (nDepth < 0)
            continue;
        if (pcoin->isAbandoned())
            continue;
        if (nDepth == 0 && !pcoin->InMempool())
            continue;

        for (size_t i = 0; i < pcoin->tx->vout.size(); i++) {
            if (pwallet->IsSpent(wtxid, i))
                continue;
            const CScript& scriptOut = pcoin->tx->vout[i].scriptPubKey;
            // A DEMANDED receipt sits on the custody script (not IsMine); this wallet committed the demand or
            // protest itself, so ownership there is key POSSESSION (the note collector's rule).
            const bool fCustody = IsNotePreAuthScript(scriptOut);
            if (!fCustody && pwallet->IsMine(pcoin->tx->vout[i]) == ISMINE_NO)
                continue;
            Coin coinUtxo;
            if (!pcoinsTip->GetCoin(COutPoint(wtxid, i), coinUtxo) || coinUtxo.IsSpent())
                continue;
            if (!coinUtxo.fDeposit || coinUtxo.nHouseID != nHouseID)
                continue;
            CKeyID keyidHolder;
            if (fCustody) {
                keyidHolder = CKeyID(uint160(std::vector<unsigned char>(scriptOut.begin() + 1, scriptOut.begin() + 21)));
            } else {
                CTxDestination dest;
                if (!ExtractDestination(scriptOut, dest))
                    continue;
                const CKeyID* pkeyid = boost::get<CKeyID>(&dest);
                if (!pkeyid)
                    continue;
                keyidHolder = *pkeyid;
            }
            const CKeyID* keyid = &keyidHolder;
            CPubKey pub;
            if (!pwallet->GetPubKey(*keyid, pub))
                continue;

            WalletDepositCoin dc;
            dc.outpoint = COutPoint(wtxid, i);
            dc.principal = coinUtxo.nDepositPrincipal;
            dc.rateBps = coinUtxo.nDepositRateBps;
            dc.maturityHeight = coinUtxo.nDepositMaturityHeight;
            dc.originationHeight = coinUtxo.nDepositOriginationHeight;
            dc.vchHolderPubKey = std::vector<unsigned char>(pub.begin(), pub.end());
            dc.script = pcoin->tx->vout[i].scriptPubKey;
            dc.nDemandTag = coinUtxo.nDemandHeight;
            vOut.push_back(dc);
        }
    }
}

bool CWallet::OriginateDeposit(std::string& strFail, uint256& txidOut, uint32_t nHouseID, uint64_t nPrincipal, uint32_t nRateBps, uint32_t nMaturityHeight, const CAmount& nFee, const CScript& scriptRecipient)
{
    strFail = "Unknown error!";
    if (!HasWallets()) { strFail = "No active wallet!"; return false; }
    // Fail fast (knob-gated like TOPUP/ADMIT): this op takes the house
    // slot, so against a pooled house-state op its fee doesn't outbid, the
    // pool refuses it (RefusedByPool would report that); failing here saves
    // the build and names the fee that would displace (HouseSlotFeeHint).
    if (HouseFailFastEnabled() && HouseStateChangePending(this, nHouseID, nFee)) {
        strFail = "A house-state-changing op (or a pending settle) for this house is already in the mempool - retry next block!" + HouseSlotFeeHint();
        return false;
    }
    if (nPrincipal == 0 || nPrincipal > (uint64_t)MAX_MONEY) { strFail = "Invalid deposit principal!"; return false; }

    LOCK2(cs_main, cs_wallet);

    const int nNextHeight = chainActive.Height() + 1;
    CHouse house;
    if (!phousetree->GetHouse(nHouseID, house)) { strFail = "Unknown house!"; return false; }
    if (HouseEffectiveStatus(house, nNextHeight) != HOUSE_STATUS_OPEN) { strFail = "House is not effectively open - cannot take on new term liabilities!"; return false; }
    if (nMaturityHeight <= (uint32_t)nNextHeight) { strFail = "Maturity must be in the future!"; return false; }
    if (nMaturityHeight - (uint32_t)nNextHeight > MAX_DEPOSIT_TERM_BLOCKS) { strFail = "Deposit term is too long!"; return false; }

    // Fail-fast capital cap (consensus enforces this too; checking first gives
    // a plain message before the build). Reads
    // LIVE N and D - notes and deposits share the one leverage ceiling. NO rho /
    // reserve proof: deposits are outside the liquidity machinery.
    if (house.nDepositUnits > (uint64_t)MAX_MONEY - nPrincipal ||
            house.nMintedUnits > (uint64_t)MAX_MONEY - (house.nDepositUnits + nPrincipal) ||
            house.nMintedUnits + house.nDepositUnits + nPrincipal > WalletGoldCap(house, chainActive.Height() + 1, false)) {
        strFail = "Origination would exceed the capital cap (notes + deposits + principal <= the ramped sECX escrow capacity less the notes owed by open swaps: gethousecapital capital_cap_mg)!";
        return false;
    }

    // The saver: the given P2PKH (originatedeposit "address"), else a fresh key of this wallet. A members-only house
    // issues receipts only to its members, so it needs the address.
    CScript scriptHolder = scriptRecipient;
    if (!scriptHolder.empty() && !MembersOnlyRecipientOK(house, scriptHolder, false, nullptr, strFail))
        return false;
    if (scriptHolder.empty()) {
        if (house.IsMembersOnly()) { strFail = "A members-only house issues receipts to its members: give the member's address!"; return false; }
        CPubKey pubHolder;
        if (!GetKeyFromPool(pubHolder)) { strFail = "Keypool ran out, please call keypoolrefill first!"; return false; }
        scriptHolder = DepositScriptForPubKey(std::vector<unsigned char>(pubHolder.begin(), pubHolder.end()));
    }

    CMutableTransaction mtx;
    mtx.nVersion = TRANSACTION_DEPOSIT_VERSION;
    mtx.nDepositOp = DEPOSIT_OP_ORIGINATE;
    // vout[0] = the receipt (dust base, terms on the coin tag) to the saver.
    mtx.vout.push_back(CTxOut(DEPOSIT_DUST_VALUE, scriptHolder));

    // Fund the receipt dust + fee from fungible plain inputs, added BEFORE the
    // M-of-N approver signature (the ORIGINATE sighash binds hashPrevouts, so a
    // confirmed origination's approver sigs are not replayable with fresh
    // funding, as at a notes MINT).
    const CAmount nTarget = DEPOSIT_DUST_VALUE + nFee;
    std::vector<COutput> vCoins;
    AvailableCoins(vCoins, true);
    std::set<CInputCoin> setCoins;
    CAmount nAmountRet = 0;
    if (!SelectCoins(vCoins, nTarget, setCoins, nAmountRet)) { strFail = "Could not fund the receipt dust + fee!"; return false; }

    CReserveKey reserveKey(this);
    const CAmount nChange = nAmountRet - nTarget;
    if (nChange > 0) {
        CPubKey vchPubKey;
        if (!reserveKey.GetReservedKey(vchPubKey)) { strFail = "Keypool ran out!"; return false; }
        CTxOut out(nChange, GetScriptForDestination(vchPubKey.GetID()));
        if (!IsDust(out, ::dustRelayFee)) mtx.vout.push_back(out);
    }
    for (const auto& coin : setCoins)
        mtx.vin.push_back(CTxIn(coin.outpoint.hash, coin.outpoint.n, CScript()));

    DepositOriginate org;
    org.nHouseID = nHouseID;
    org.vPrincipal.push_back(nPrincipal);
    org.vRateBps.push_back(nRateBps);
    org.vMaturityHeight.push_back(nMaturityHeight);
    WriteC1Payload(mtx.vchDepositPayload, org);   // the approvers sign the finished transaction
    if (!SignHouseApprovers(this, house, DepositOriginateSigHash(CTransaction(mtx), house.houseID),
            org.vApproverIndex, org.vApproverSig, strFail))
        return false;
    WriteC1Payload(mtx.vchDepositPayload, org);

    const CTransaction txToSign = mtx;
    int nIn = 0;
    for (const auto& coin : setCoins) {
        SignatureData sigdata;
        if (!ProduceSignature(TransactionSignatureCreator(this, &txToSign, nIn, coin.txout.nValue, SIGHASH_ALL), coin.txout.scriptPubKey, sigdata)) {
            strFail = "Signing deposit originate inputs failed!"; return false;
        }
        UpdateTransaction(mtx, nIn, sigdata);
        nIn++;
    }

    CWalletTx walletTx;
    walletTx.fTimeReceivedIsTxTime = true;
    walletTx.fFromMe = true;
    walletTx.BindWallet(this);
    walletTx.SetTx(MakeTransactionRef(std::move(mtx)));
    CValidationState state;
    if (!CommitTransaction(walletTx, reserveKey, g_connman.get(), state)) {
        strFail = "Failed to commit deposit originate! Reject reason: " + FormatStateMessage(state); return false;
    }
    if (RefusedByPool(this, walletTx, state, strFail))
        return false;
    txidOut = walletTx.tx->GetHash();
    return true;
}

// Pick this wallet's first held receipt of (house, principal). fMaturedOnly
// filters to receipts at/after maturity (WITHDRAW). Returns false if none.
static bool SelectDepositReceipt(CWallet* pwallet, uint32_t nHouseID, uint64_t nPrincipal,
                                 bool fMaturedOnly, int nHeight, WalletDepositCoin& out, bool fAllowDemanded = false)
{
    std::vector<WalletDepositCoin> vDep;
    CollectWalletDepositCoins(pwallet, nHouseID, vDep);
    for (const WalletDepositCoin& dc : vDep) {
        if (dc.principal != nPrincipal)
            continue;
        // A demanded receipt is only ever claimed (TRANSFER / WITHDRAW / DEMAND would be refused).
        if (dc.nDemandTag != 0 && !fAllowDemanded)
            continue;
        if (fMaturedOnly && (nHeight < 0 || (uint32_t)nHeight < dc.maturityHeight))
            continue;
        out = dc;
        return true;
    }
    return false;
}

bool CWallet::TransferDeposit(std::string& strFail, uint256& txidOut, uint32_t nHouseID, uint64_t nPrincipal, const CAmount& nFee, const CScript& scriptRecipient, const COutPoint& outReceipt)
{
    strFail = "Unknown error!";
    if (!HasWallets()) { strFail = "No active wallet!"; return false; }

    LOCK2(cs_main, cs_wallet);

    // The receipt: this wallet's own (its key held, so not a watch-only one), undemanded, of this house and principal;
    // the named one if given. A transfer hands the recipient the receipt's terms for good, so when receipts of one house
    // and principal differ in terms (rate, maturity, origination) and none is named, refuse and list them.
    std::vector<WalletDepositCoin> vDep, vMatch;
    CollectWalletDepositCoins(this, nHouseID, vDep);
    for (const WalletDepositCoin& c : vDep) {
        if (c.principal != nPrincipal || c.nDemandTag != 0 || !HaveKey(CPubKey(c.vchHolderPubKey).GetID()))
            continue;
        if (!outReceipt.IsNull() && c.outpoint != outReceipt)
            continue;
        vMatch.push_back(c);
    }
    if (vMatch.empty()) {
        strFail = outReceipt.IsNull() ? "No receipt of that house and principal is held by this wallet!"
                                      : "The named receipt is not an undemanded receipt of that house and principal that "
                                        "this wallet can spend!";
        return false;
    }
    for (const WalletDepositCoin& c : vMatch) {
        if (c.rateBps == vMatch[0].rateBps && c.maturityHeight == vMatch[0].maturityHeight &&
                c.originationHeight == vMatch[0].originationHeight)
            continue;
        std::string strList;
        for (const WalletDepositCoin& m : vMatch)
            strList += strprintf(" %s:%u (rate %u bps, maturity %u, originated %u);", m.outpoint.hash.ToString(),
                                 m.outpoint.n, m.rateBps, m.maturityHeight, m.originationHeight);
        strFail = "This wallet holds receipts of that house and principal with different terms - name the one to transfer "
                  "(receipt txid:vout):" + strList;
        return false;
    }
    const WalletDepositCoin dc = vMatch[0];
    CKey keySender;
    if (!GetKey(CPubKey(dc.vchHolderPubKey).GetID(), keySender)) { strFail = "Sender key missing!"; return false; }

    // The recipient: the given P2PKH (transferdeposit "address"), else a fresh key of this wallet
    CHouse houseDep;
    const bool fMembersOnly = phousetree->GetHouse(nHouseID, houseDep) && houseDep.IsMembersOnly();
    CScript scriptTo = scriptRecipient;
    if (scriptTo.empty() && fMembersOnly)
        scriptTo = dc.script;   // back to the sender's own key by default (a fresh key is not a member)
    if (fMembersOnly && !MembersOnlyRecipientOK(houseDep, scriptTo, true, &dc.script, strFail))
        return false;
    if (scriptTo.empty()) {
        CPubKey pubRecipient;
        if (!GetKeyFromPool(pubRecipient)) { strFail = "Keypool ran out!"; return false; }
        scriptTo = DepositScriptForPubKey(std::vector<unsigned char>(pubRecipient.begin(), pubRecipient.end()));
    }

    CMutableTransaction mtx;
    mtx.nVersion = TRANSACTION_DEPOSIT_VERSION;
    mtx.nDepositOp = DEPOSIT_OP_TRANSFER;
    // vout[0] = the whole receipt to the recipient, re-tagged identically by
    // AddCoins from the payload (which must equal the spent coin tag byte-exact).
    mtx.vout.push_back(CTxOut(DEPOSIT_DUST_VALUE, scriptTo));

    // Fund the new receipt dust (the burned receipt's dust becomes fee) + fee.
    const CAmount nTarget = DEPOSIT_DUST_VALUE + nFee;
    std::vector<COutput> vCoins;
    AvailableCoins(vCoins, true);
    std::set<CInputCoin> setCoins;
    CAmount nAmountRet = 0;
    if (!SelectCoins(vCoins, nTarget, setCoins, nAmountRet)) { strFail = "Could not fund the transfer dust + fee!"; return false; }

    CReserveKey reserveKey(this);
    const CAmount nChange = nAmountRet - nTarget;
    if (nChange > 0) {
        CPubKey vchPubKey;
        if (!reserveKey.GetReservedKey(vchPubKey)) { strFail = "Keypool ran out!"; return false; }
        CTxOut out(nChange, GetScriptForDestination(vchPubKey.GetID()));
        if (!IsDust(out, ::dustRelayFee)) mtx.vout.push_back(out);
    }

    DepositTransfer xfer;
    xfer.nHouseID = nHouseID;
    xfer.nPrincipal = dc.principal;
    xfer.nRateBps = dc.rateBps;
    xfer.nMaturityHeight = dc.maturityHeight;
    xfer.nOriginationHeight = dc.originationHeight;
    xfer.vchSenderPubKey = dc.vchHolderPubKey;

    // Inputs: the burned receipt (holder-signed) + the funding coins.
    mtx.vin.push_back(CTxIn(dc.outpoint.hash, dc.outpoint.n, CScript()));
    for (const auto& coin : setCoins)
        mtx.vin.push_back(CTxIn(coin.outpoint.hash, coin.outpoint.n, CScript()));
    // The sender signs the finished transaction.
    WriteC1Payload(mtx.vchDepositPayload, xfer);
    if (!keySender.Sign(DepositTransferSigHash(CTransaction(mtx)), xfer.vchSenderSig)) {
        strFail = "Failed to sign deposit transfer!"; return false;
    }
    WriteC1Payload(mtx.vchDepositPayload, xfer);

    const CTransaction txToSign = mtx;
    SignatureData sigReceipt;
    if (!ProduceSignature(TransactionSignatureCreator(this, &txToSign, 0, DEPOSIT_DUST_VALUE, SIGHASH_ALL), dc.script, sigReceipt)) {
        strFail = "Signing the transferred receipt failed!"; return false;
    }
    UpdateTransaction(mtx, 0, sigReceipt);
    int nIn = 1;
    for (const auto& coin : setCoins) {
        SignatureData sigdata;
        if (!ProduceSignature(TransactionSignatureCreator(this, &txToSign, nIn, coin.txout.nValue, SIGHASH_ALL), coin.txout.scriptPubKey, sigdata)) {
            strFail = "Signing transfer funding inputs failed!"; return false;
        }
        UpdateTransaction(mtx, nIn, sigdata);
        nIn++;
    }

    CWalletTx walletTx;
    walletTx.fTimeReceivedIsTxTime = true;
    walletTx.fFromMe = true;
    walletTx.BindWallet(this);
    walletTx.SetTx(MakeTransactionRef(std::move(mtx)));
    CValidationState state;
    if (!CommitTransaction(walletTx, reserveKey, g_connman.get(), state)) {
        strFail = "Failed to commit deposit transfer! Reject reason: " + FormatStateMessage(state); return false;
    }
    if (RefusedByPool(this, walletTx, state, strFail))
        return false;
    txidOut = walletTx.tx->GetHash();
    return true;
}

bool CWallet::WithdrawDeposit(std::string& strFail, uint256& txidOut, uint32_t nHouseID, uint64_t nPrincipal, const CAmount& nFee)
{
    strFail = "Unknown error!";
    if (!HasWallets()) { strFail = "No active wallet!"; return false; }
    // Fail fast (knob-gated like TOPUP/ADMIT): this op takes the house
    // slot, so against a pooled house-state op its fee doesn't outbid, the
    // pool refuses it (RefusedByPool would report that); failing here saves
    // the build and names the fee that would displace (HouseSlotFeeHint).
    if (HouseFailFastEnabled() && HouseStateChangePending(this, nHouseID, nFee)) {
        strFail = "A house-state-changing op (or a pending settle) for this house is already in the mempool - retry next block!" + HouseSlotFeeHint();
        return false;
    }

    LOCK2(cs_main, cs_wallet);

    const int nNextHeight = chainActive.Height() + 1;
    CHouse house;
    if (!phousetree->GetHouse(nHouseID, house)) { strFail = "Unknown house!"; return false; }
    if (HouseEffectiveStatus(house, nNextHeight) != HOUSE_STATUS_OPEN) {
        strFail = "House is not effectively open - a matured deposit queues behind notes until recovery (or claim at insolvency)!"; return false;
    }
    if (!HoldsHouseKey(house)) {
        strFail = "Withdrawal pays from the house's own wallet, so it needs the house's keys, and this wallet holds "
                  "none: here it would burn your receipt and pay you out of your own coins. A holder cashes out through "
                  "the house (transferdeposit the receipt to it) or sells the receipt."; return false;
    }

    WalletDepositCoin dc;
    if (!SelectDepositReceipt(this, nHouseID, nPrincipal, true, nNextHeight, dc)) {
        strFail = "No matured receipt of that house and principal is held by this wallet (early withdrawal is not possible - sell the receipt instead)!"; return false;
    }
    CKey keyHolder;
    if (!GetKey(CPubKey(dc.vchHolderPubKey).GetID(), keyHolder)) { strFail = "Holder key missing!"; return false; }

    // Consensus FLOOR: principal + accrued at the receipt's own rate on one
    // continuous clock from origination to the CONNECT height. That floor GROWS
    // every block, but the tx may confirm several blocks after we build it (BMM
    // timing) - so we pay the floor at a height MARGIN blocks in the future, and a
    // delayed confirmation still clears it. Overpay is safe (the guard is only a
    // minimum, funded by the house) - as RedeemNote does, applied to the
    // per-block-growing deposit interest.
    const uint32_t WITHDRAW_CONFIRM_MARGIN = WalletClockMargin(12);   // clock blocks (GOLD_B §6)
    const uint32_t nPayHeight = (uint32_t)nNextHeight + WITHDRAW_CONFIRM_MARGIN;
    const uint32_t nBlocks = (uint32_t)ClockSince(dc.originationHeight, nNextHeight)
            .ValueOr(CLOCK_IF_UNKNOWN) + WITHDRAW_CONFIRM_MARGIN;   // clock blocks
    (void)nPayHeight;
    // Rounded up, as consensus from the family rules' switch: valid on both sides of it.
    const CAmount amountInterest = DepositMaturityInterest(dc.principal, nBlocks, dc.rateBps, /*fUp=*/true);
    // Principal + interest are mg, paid in sECX at the house's bid in effect.
    uint64_t nPrice = 0;
    if (!WalletHouseRate(nHouseID, false, nPrice, strFail))
        return false;
    const CAmount amountDue = WalletMgToSats((uint64_t)dc.principal + (uint64_t)amountInterest, nPrice);

    CMutableTransaction mtx;
    mtx.nVersion = TRANSACTION_DEPOSIT_VERSION;
    mtx.nDepositOp = DEPOSIT_OP_WITHDRAW;
    // vout[0] = principal + accrued to the holder, funded by the house (its own
    // base coins, in the wallet holding its keys). Built before the holder signs.
    mtx.vout.push_back(CTxOut(amountDue, DepositScriptForPubKey(dc.vchHolderPubKey)));

    // Fund the payout + fee; the burned receipt's dust rolls in.
    const CAmount nTarget = amountDue + nFee;
    const CAmount nRaise = nTarget > DEPOSIT_DUST_VALUE ? nTarget - DEPOSIT_DUST_VALUE : 0;
    std::vector<COutput> vCoins;
    AvailableCoins(vCoins, true);
    std::set<CInputCoin> setCoins;
    CAmount nAmountRet = 0;
    if (nRaise > 0 && !SelectCoins(vCoins, nRaise, setCoins, nAmountRet)) { strFail = "Could not fund the maturity payout + fee!"; return false; }

    CReserveKey reserveKey(this);
    const CAmount nChange = (DEPOSIT_DUST_VALUE + nAmountRet) - nTarget;
    if (nChange > 0) {
        CPubKey vchPubKey;
        if (!reserveKey.GetReservedKey(vchPubKey)) { strFail = "Keypool ran out!"; return false; }
        CTxOut out(nChange, GetScriptForDestination(vchPubKey.GetID()));
        if (!IsDust(out, ::dustRelayFee)) mtx.vout.push_back(out);
    }

    DepositWithdraw wd;
    wd.nHouseID = nHouseID;
    wd.vchHolderPubKey = dc.vchHolderPubKey;
    wd.nRateNamed = nPrice;

    mtx.vin.push_back(CTxIn(dc.outpoint.hash, dc.outpoint.n, CScript()));
    for (const auto& coin : setCoins)
        mtx.vin.push_back(CTxIn(coin.outpoint.hash, coin.outpoint.n, CScript()));
    // The holder signs the finished transaction.
    WriteC1Payload(mtx.vchDepositPayload, wd);
    if (!keyHolder.Sign(DepositWithdrawSigHash(CTransaction(mtx)), wd.vchHolderSig)) {
        strFail = "Failed to sign the withdrawal!"; return false;
    }
    WriteC1Payload(mtx.vchDepositPayload, wd);

    const CTransaction txToSign = mtx;
    SignatureData sigReceipt;
    if (!ProduceSignature(TransactionSignatureCreator(this, &txToSign, 0, DEPOSIT_DUST_VALUE, SIGHASH_ALL), dc.script, sigReceipt)) {
        strFail = "Signing the withdrawn receipt failed!"; return false;
    }
    UpdateTransaction(mtx, 0, sigReceipt);
    int nIn = 1;
    for (const auto& coin : setCoins) {
        SignatureData sigdata;
        if (!ProduceSignature(TransactionSignatureCreator(this, &txToSign, nIn, coin.txout.nValue, SIGHASH_ALL), coin.txout.scriptPubKey, sigdata)) {
            strFail = "Signing withdrawal funding inputs failed!"; return false;
        }
        UpdateTransaction(mtx, nIn, sigdata);
        nIn++;
    }

    CWalletTx walletTx;
    walletTx.fTimeReceivedIsTxTime = true;
    walletTx.fFromMe = true;
    walletTx.BindWallet(this);
    walletTx.SetTx(MakeTransactionRef(std::move(mtx)));
    CValidationState state;
    if (!CommitTransaction(walletTx, reserveKey, g_connman.get(), state)) {
        strFail = "Failed to commit the withdrawal! Reject reason: " + FormatStateMessage(state); return false;
    }
    if (RefusedByPool(this, walletTx, state, strFail))
        return false;
    txidOut = walletTx.tx->GetHash();
    return true;
}

// A saver forces payment at maturity (FAILED_HOUSE_DESIGN.md D). Shared: fund nFee from plain coins and
// sign those inputs; vin[0] is the receipt (signed here only when it is still on its P2PKH, i.e. for DEMAND).
// vTokenIn: the token coins a discharge delivers (draft 4 B), spent after the receipts and signed with the funding
// inputs; they bring their carrier sats.
bool CWallet::FundSignCommitDepositOp(std::string& strFail, uint256& txidOut, CMutableTransaction& mtx,
                                      const CAmount& amountReceiptIn, const CAmount& amountOutPinned, const CAmount& nFee,
                                      bool fSignReceipt, const CScript& scriptReceipt,
                                      const std::function<bool(CMutableTransaction&)>& fnFinish,
                                      const std::vector<CIssuedWalletCoin>& vTokenIn)
{
    CWallet* pwallet = this;
    const unsigned int nFirstToken = mtx.vin.size();
    CAmount amountTokenIn = 0;
    for (const CIssuedWalletCoin& t : vTokenIn) {
        mtx.vin.push_back(CTxIn(t.outpoint, CScript()));
        amountTokenIn += t.txout.nValue;
    }
    const CAmount amountIn = amountReceiptIn + amountTokenIn;
    const CAmount nTarget = amountOutPinned + nFee;
    const CAmount nRaise = nTarget > amountIn ? nTarget - amountIn : 0;
    std::vector<COutput> vCoins;
    pwallet->AvailableCoins(vCoins, true);
    // A displacing op spends confirmed coins only.
    DropUnconfirmedIfSlotHeld(vCoins, WalletOpHouseID(mtx), !GetHouseStateKeys(CTransaction(mtx)).vSlot.empty());
    DropUnconfirmedIfFreeYield(vCoins, InputsOf(mtx), 0);
    std::set<CInputCoin> setCoins;
    CAmount nAmountRet = 0;
    if (nRaise > 0 && !pwallet->SelectCoins(vCoins, nRaise, setCoins, nAmountRet)) {
        strFail = "Could not fund the transaction + fee!"; return false;
    }
    CReserveKey reserveKey(pwallet);
    const CAmount nChange = amountIn + nAmountRet - nTarget;
    if (nChange > 0) {
        CPubKey pubChange;
        if (!reserveKey.GetReservedKey(pubChange, true)) { strFail = "Keypool ran out!"; return false; }
        CTxOut out(nChange, GetScriptForDestination(pubChange.GetID()));
        if (!IsDust(out, ::dustRelayFee)) mtx.vout.push_back(out);
    }
    // After the receipt inputs (one, or a discharge's batch) and the token inputs.
    const unsigned int nFirstFunding = mtx.vin.size();
    for (const auto& coin : setCoins)
        mtx.vin.push_back(CTxIn(coin.outpoint.hash, coin.outpoint.n, CScript()));
    const CTransaction txToSign(mtx);
    if (fSignReceipt) {
        SignatureData sigdata;
        if (!ProduceSignature(TransactionSignatureCreator(pwallet, &txToSign, 0, amountReceiptIn, SIGHASH_ALL),
                scriptReceipt, sigdata)) { strFail = "Signing the receipt input failed!"; return false; }
        UpdateTransaction(mtx, 0, sigdata);
    }
    for (unsigned int i = 0; i < vTokenIn.size(); i++) {
        SignatureData sigdata;
        if (!ProduceSignature(TransactionSignatureCreator(pwallet, &txToSign, nFirstToken + i, vTokenIn[i].txout.nValue,
                                                          SIGHASH_ALL),
                vTokenIn[i].txout.scriptPubKey, sigdata)) { strFail = "Signing the token inputs failed!"; return false; }
        UpdateTransaction(mtx, nFirstToken + i, sigdata);
    }
    unsigned int nIn = nFirstFunding;
    for (const auto& coin : setCoins) {
        SignatureData sigdata;
        if (!ProduceSignature(TransactionSignatureCreator(pwallet, &txToSign, nIn, coin.txout.nValue, SIGHASH_ALL),
                coin.txout.scriptPubKey, sigdata)) { strFail = "Signing the funding inputs failed!"; return false; }
        UpdateTransaction(mtx, nIn, sigdata);
        nIn++;
    }
    // A payload signature over the final transaction (a discharge's house authorisation), which the binding strips,
    // so the input signatures above stay valid.
    if (fnFinish && !fnFinish(mtx)) { strFail = "Signing the payload failed!"; return false; }
    CWalletTx walletTx;
    walletTx.fTimeReceivedIsTxTime = true;
    walletTx.fFromMe = true;
    walletTx.BindWallet(pwallet);
    walletTx.SetTx(MakeTransactionRef(std::move(mtx)));
    CValidationState state;
    if (!pwallet->CommitTransaction(walletTx, reserveKey, g_connman.get(), state)) {
        strFail = "Failed to commit! Reject reason: " + FormatStateMessage(state); return false;
    }
    if (RefusedByPool(pwallet, walletTx, state, strFail))
        return false;
    txidOut = walletTx.tx->GetHash();
    return true;
}

// The transaction that created a custody receipt (a DEMAND or a PROTEST), from this wallet or the chain.
static bool GetDepositCustodyTx(CWallet* pwallet, const uint256& txid, CTransactionRef& txOut)
{
    std::map<uint256, CWalletTx>::const_iterator it = pwallet->mapWallet.find(txid);
    if (it != pwallet->mapWallet.end()) { txOut = it->second.tx; return true; }
    uint256 hashBlock;
    return GetTransaction(txid, txOut, Params().GetConsensus(), hashBlock, true);
}

bool CWallet::DemandDeposit(std::string& strFail, uint256& txidOut, uint32_t nHouseID, uint64_t nPrincipal,
                            const CScript& scriptPayoutIn, const CAmount& nFee, DemandTokenChoice* pChoice,
                            uint32_t* pnBidHeight)
{
    strFail = "Unknown error!";
    if (!HasWallets()) { strFail = "No active wallet!"; return false; }
    if (HouseFailFastEnabled() && HouseStateChangePending(this, nHouseID, nFee, false)) {
        strFail = "A house-state-changing op for this house is already in the mempool - retry next block!" + HouseSlotFeeHint(); return false;
    }
    LOCK2(cs_main, cs_wallet);
    const int nNext = chainActive.Height() + 1;
    CHouse house;
    if (!phousetree->GetHouse(nHouseID, house)) { strFail = "Unknown house!"; return false; }
    const char chEff = HouseEffectiveStatus(house, nNext);
    if (chEff != HOUSE_STATUS_OPEN && chEff != HOUSE_STATUS_STRESSED) {
        strFail = "A demand is made while the house is open or stressed (suspended: savers wait; insolvent: claimdeposit)!";
        return false;
    }
    // The saver's token choice (draft 4 A, D-2026-12-23-3), the demand's optional trailer.
    const bool fChoice = pChoice && pChoice->nKind != 0;
    if (fChoice && !WalletDemandChoice(nHouseID, nPrincipal, nNext, *pChoice, strFail))
        return false;
    uint32_t nBidHeight = 0;   // S (D-2026-12-23-9)
    if (!WalletDemandBidHeight(nNext, pnBidHeight, nBidHeight, strFail))
        return false;
    WalletDepositCoin dc;
    if (!SelectDepositReceipt(this, nHouseID, nPrincipal, true, nNext, dc)) {
        strFail = "No matured receipt of that house and principal is held by this wallet!"; return false;
    }
    CKey keyHolder;
    if (!GetKey(CPubKey(dc.vchHolderPubKey).GetID(), keyHolder)) { strFail = "Holder key missing!"; return false; }
    const CScript scriptPayout = scriptPayoutIn.empty() ? DepositScriptForPubKey(dc.vchHolderPubKey) : scriptPayoutIn;

    DepositDemand d;
    d.nHouseID = nHouseID;
    d.nPrincipal = dc.principal;
    d.nRateBps = dc.rateBps;
    d.nMaturityHeight = dc.maturityHeight;
    d.nOriginationHeight = dc.originationHeight;
    d.vchHolderPubKey = dc.vchHolderPubKey;
    d.vchPayoutScript = std::vector<unsigned char>(scriptPayout.begin(), scriptPayout.end());
    if (fChoice)
        d.choice = *pChoice;
    d.nBidHeight = nBidHeight;
    // The demand's id (this receipt, its terms, the payout, a choice, S) goes into the custody script and the standing
    // pre-auth.
    const uint256 demandId = DepositDemandId(dc.outpoint, d);
    if (!keyHolder.Sign(DepositPreAuthSigHash(d.nHouseID, d.nPrincipal, d.nRateBps, d.nMaturityHeight,
            d.nOriginationHeight, d.vchPayoutScript, demandId, d.choice), d.vchPreAuthSig)) { strFail = "Failed to sign the pre-authorization!"; return false; }

    CMutableTransaction mtx;
    mtx.nVersion = TRANSACTION_DEPOSIT_VERSION;
    mtx.nDepositOp = DEPOSIT_OP_DEMAND;
    mtx.vin.push_back(CTxIn(dc.outpoint, CScript()));
    mtx.vout.push_back(CTxOut(DEPOSIT_DUST_VALUE, NoteDemandCustodyScript(dc.vchHolderPubKey, demandId)));
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << d;
    mtx.vchDepositPayload = std::vector<unsigned char>(ss.begin(), ss.end());
    if (!FundSignCommitDepositOp(strFail, txidOut, mtx, DEPOSIT_DUST_VALUE, DEPOSIT_DUST_VALUE, nFee, true, dc.script))
        return false;
    if (pnBidHeight)
        *pnBidHeight = nBidHeight;
    return true;
}

bool CWallet::ProtestDeposit(std::string& strFail, uint256& txidOut, const uint256& txidCustody, const CAmount& nFee)
{
    strFail = "Unknown error!";
    if (!HasWallets()) { strFail = "No active wallet!"; return false; }
    LOCK2(cs_main, cs_wallet);
    const COutPoint out(txidCustody, 0);
    Coin coin;
    if (!pcoinsTip->GetCoin(out, coin) || coin.IsSpent() || !coin.fDeposit || !NoteDemandIsPreAuth(coin.nDemandHeight)) {
        strFail = "That transaction's vout 0 is not a live demanded receipt (confirmed)!"; return false;
    }
    if (NoteDemandIsProtested(coin.nDemandHeight)) { strFail = "This demand has already been protested!"; return false; }
    CTransactionRef txDemand;
    DepositDemand d;
    if (!GetDepositCustodyTx(this, txidCustody, txDemand) || txDemand->nDepositOp != DEPOSIT_OP_DEMAND ||
            !DecodeDepositPayload(txDemand->vchDepositPayload, d)) { strFail = "Could not read the demand!"; return false; }
    CKey keyHolder;
    if (!GetKey(CPubKey(d.vchHolderPubKey).GetID(), keyHolder)) { strFail = "This wallet is not the receipt's holder!"; return false; }
    if (HouseFailFastEnabled() && HouseStateChangePending(this, coin.nHouseID, nFee, true, true)) {
        strFail = "A house-state-changing op for this house is already in the mempool - retry next block!" + HouseSlotFeeHint(); return false;
    }
    CHouse house;
    if (!phousetree->GetHouse(coin.nHouseID, house)) { strFail = "Unknown house!"; return false; }
    const int nNext = chainActive.Height() + 1;
    const uint32_t nOpens = ClockDeadlineHeight(std::max(NoteDemandHeightOf(coin.nDemandHeight), house.nDeferEndedHeight),
                                                Params().GetConsensus().nDemandWindow, nNext)
                                                        .ValueOr(DEADLINE_IF_UNKNOWN);   // clock time (GOLD_B §6)
    if ((uint32_t)nNext < nOpens) { strFail = strprintf("The house has until block %u to pay - protest from then on!", nOpens); return false; }

    DepositProtest pr;
    pr.nHouseID = coin.nHouseID;
    pr.nPrincipal = coin.nDepositPrincipal;
    pr.nRateBps = coin.nDepositRateBps;
    pr.nMaturityHeight = coin.nDepositMaturityHeight;
    pr.nOriginationHeight = coin.nDepositOriginationHeight;
    pr.nDemandTag = coin.nDemandHeight;
    pr.vchHolderPubKey = d.vchHolderPubKey;
    pr.nPrevProtestOpen = house.nProtestOpen;
    pr.nPrevProtestHeight = house.nProtestHeight;
    pr.nPrevProtestDemandHeight = house.nProtestDemandHeight;
    pr.vchPayoutScript = d.vchPayoutScript;
    pr.vchPreAuthSig = d.vchPreAuthSig;
    // A choice demand's pre-auth signed its choice (draft 4 A, D-2026-12-23-3), so the protest re-states it: the
    // pre-auth verifies only with it. That form is valid from the gold and USD switch (a choice demand exists only
    // once the switch is on).
    if (d.choice.IsSet() && !NativeTokensOn(nNext)) {
        strFail = "This demand names a token choice; its protest needs the gold and USD switch, which is not on at the "
                  "next block on this network";
        return false;
    }
    pr.choice = d.choice;

    CMutableTransaction mtx;
    mtx.nVersion = TRANSACTION_DEPOSIT_VERSION;
    mtx.nDepositOp = DEPOSIT_OP_PROTEST;
    mtx.vin.push_back(CTxIn(out, CScript()));   // custody: <keyid> OP_DROP <demand id> OP_DROP OP_TRUE, no scriptSig
    uint256 demandIdPrior;   // the receipt's demand id
    if (!NoteCustodyDemandId(coin.out.scriptPubKey, demandIdPrior)) {
        strFail = "The receipt's custody script carries no demand id!";
        return false;
    }
    // From the family rules' switch (at the next block) the re-issue carries a new id over the payout and choice, and
    // the pre-auth is signed afresh over it; before it the re-issue copies the id and restates the DEMAND's pre-auth.
    uint256 demandIdNew = demandIdPrior;
    if (FamilyRulesOn(nNext)) {
        demandIdNew = DepositProtestDemandId(demandIdPrior, pr.vchPayoutScript, pr.choice);
        pr.vchPreAuthSig.clear();
        if (!keyHolder.Sign(DepositPreAuthSigHash(pr.nHouseID, pr.nPrincipal, pr.nRateBps, pr.nMaturityHeight,
                                                  pr.nOriginationHeight, pr.vchPayoutScript, demandIdNew, pr.choice),
                            pr.vchPreAuthSig)) { strFail = "Failed to sign the pre-authorization!"; return false; }
    }
    mtx.vout.push_back(CTxOut(DEPOSIT_DUST_VALUE, NoteDemandCustodyScript(d.vchHolderPubKey, demandIdNew)));
    // The holder signs the exact output set, so fund first (change included), then sign the payload.
    std::vector<COutput> vCoins;
    AvailableCoins(vCoins, true);
    DropUnconfirmedIfSlotHeld(vCoins, coin.nHouseID);   // a displacing op spends confirmed coins only
    std::set<CInputCoin> setCoins;
    CAmount nAmountRet = 0;
    if (!SelectCoins(vCoins, nFee, setCoins, nAmountRet)) { strFail = "Could not fund the fee!"; return false; }
    CReserveKey reserveKey(this);
    if (nAmountRet - nFee > 0) {
        CPubKey pubChange;
        if (!reserveKey.GetReservedKey(pubChange, true)) { strFail = "Keypool ran out!"; return false; }
        CTxOut outChange(nAmountRet - nFee, GetScriptForDestination(pubChange.GetID()));
        if (!IsDust(outChange, ::dustRelayFee)) mtx.vout.push_back(outChange);
    }
    for (const auto& c : setCoins)
        mtx.vin.push_back(CTxIn(c.outpoint.hash, c.outpoint.n, CScript()));
    // The protest signs the finished transaction.
    WriteC1Payload(mtx.vchDepositPayload, pr);
    if (!keyHolder.Sign(DepositProtestSigHash(CTransaction(mtx)), pr.vchHolderSig)) { strFail = "Failed to sign the protest!"; return false; }
    WriteC1Payload(mtx.vchDepositPayload, pr);
    const CTransaction txToSign(mtx);
    unsigned int nIn = 1;
    for (const auto& c : setCoins) {
        SignatureData sigdata;
        if (!ProduceSignature(TransactionSignatureCreator(this, &txToSign, nIn, c.txout.nValue, SIGHASH_ALL),
                c.txout.scriptPubKey, sigdata)) { strFail = "Signing the funding inputs failed!"; return false; }
        UpdateTransaction(mtx, nIn, sigdata);
        nIn++;
    }
    CWalletTx walletTx;
    walletTx.fTimeReceivedIsTxTime = true;
    walletTx.fFromMe = true;
    walletTx.BindWallet(this);
    walletTx.SetTx(MakeTransactionRef(std::move(mtx)));
    CValidationState state;
    if (!CommitTransaction(walletTx, reserveKey, g_connman.get(), state)) {
        strFail = "Failed to commit the protest! Reject reason: " + FormatStateMessage(state); return false;
    }
    if (RefusedByPool(this, walletTx, state, strFail))
        return false;
    txidOut = walletTx.tx->GetHash();
    return true;
}

bool CWallet::DischargeDeposit(std::string& strFail, uint256& txidOut, CAmount& amountPaidOut,
                               const std::vector<uint256>& vTxidCustody, const CAmount& nFee, bool* pfProtectiveOut,
                               CAmount* pamountSpreadOut, std::vector<CDischargeEntryResult>* pvEntriesOut)
{
    strFail = "Unknown error!";
    amountPaidOut = 0;
    if (pfProtectiveOut) *pfProtectiveOut = false;
    if (pamountSpreadOut) *pamountSpreadOut = 0;
    if (pvEntriesOut) pvEntriesOut->clear();
    if (!HasWallets()) { strFail = "No active wallet!"; return false; }
    if (vTxidCustody.empty() || vTxidCustody.size() > MAX_DEPOSIT_DISCHARGE_ENTRIES) {
        strFail = strprintf("Give 1 to %u demanded receipts (one discharge pays them all)!", (unsigned)MAX_DEPOSIT_DISCHARGE_ENTRIES);
        return false;
    }
    LOCK2(cs_main, cs_wallet);
    // One DISCHARGE pays every receipt given (D-2026-12-18-1): entry i is the i-th receipt input, paid at
    // vout[DepositDischargePayoutVout(i)] (with a spread, vout[1] is the escrow output).
    uint32_t nHouseID = 0;
    std::set<uint256> setSeen;
    std::vector<Coin> vCoin;
    DepositDischarge dc;
    std::vector<DemandTokenChoice> vChoice;   // each receipt's choice, as its DEMAND or PROTEST stated it
    bool fAnyChoice = false;
    for (const uint256& txidCustody : vTxidCustody) {
        if (!setSeen.insert(txidCustody).second) { strFail = "Receipt " + txidCustody.GetHex() + " given twice!"; return false; }
        const COutPoint out(txidCustody, 0);
        Coin coin;
        if (!pcoinsTip->GetCoin(out, coin) || coin.IsSpent() || !coin.fDeposit || !NoteDemandIsPreAuth(coin.nDemandHeight)) {
            strFail = txidCustody.GetHex() + ": that transaction's vout 0 is not a live demanded receipt (confirmed)!"; return false;
        }
        if (nHouseID != 0 && coin.nHouseID != nHouseID) { strFail = "The receipts belong to different houses!"; return false; }
        nHouseID = coin.nHouseID;
        CTransactionRef txC;
        if (!GetDepositCustodyTx(this, txidCustody, txC)) { strFail = "Could not read the demand or protest transaction!"; return false; }
        DepositDischargeEntry e;
        DemandTokenChoice choice;
        if (txC->nDepositOp == DEPOSIT_OP_DEMAND) {
            DepositDemand d;
            if (!DecodeDepositPayload(txC->vchDepositPayload, d)) { strFail = "Undecodable demand!"; return false; }
            e.vchHolderPubKey = d.vchHolderPubKey; e.vchPayoutScript = d.vchPayoutScript; e.vchPreAuthSig = d.vchPreAuthSig;
            choice = d.choice;
        } else if (txC->nDepositOp == DEPOSIT_OP_PROTEST) {
            DepositProtest pr;
            if (!DecodeDepositPayload(txC->vchDepositPayload, pr)) { strFail = "Undecodable protest!"; return false; }
            e.vchHolderPubKey = pr.vchHolderPubKey; e.vchPayoutScript = pr.vchPayoutScript; e.vchPreAuthSig = pr.vchPreAuthSig;
            choice = pr.choice;
        } else { strFail = "That transaction is not a deposit demand or protest!"; return false; }
        // A choice demand's pre-auth signed its choice (draft 4 A, D-2026-12-23-3), so the discharge restates it, a form
        // valid from the gold and USD switch (a choice demand exists only once the switch is on).
        if (choice.IsSet() && !NativeTokensOn(chainActive.Height() + 1)) {
            strFail = txidCustody.GetHex() + ": this receipt's demand names a token choice; its discharge needs the gold "
                      "and USD switch, which is not on at the next block on this network";
            return false;
        }
        // Its standing authorisation must verify as the discharge restates it, against the receipt's own terms and the
        // demand id its custody script carries. Consensus verifies the pre-auths only after the status, the token
        // freezes and the rate, so a bad one (lasting) would come back behind a reason that cures.
        uint256 demandId;
        if (!NoteCustodyDemandId(coin.out.scriptPubKey, demandId) ||
                !FbVerifyStrict(CPubKey(e.vchHolderPubKey),
                                DepositPreAuthSigHash(coin.nHouseID, coin.nDepositPrincipal, coin.nDepositRateBps,
                                                      coin.nDepositMaturityHeight, coin.nDepositOriginationHeight,
                                                      e.vchPayoutScript, demandId, choice),
                                e.vchPreAuthSig)) {
            strFail = txidCustody.GetHex() + ": this receipt's pre-authorisation doesn't verify against its terms, so it "
                      "can't be discharged!";
            return false;
        }
        fAnyChoice |= choice.IsSet();
        vChoice.push_back(choice);
        dc.vEntries.push_back(e);
        vCoin.push_back(coin);
    }
    // A discharge takes the house slot; protective only with the house's authorisation (below).
    std::vector<unsigned char> vchAuthKey;
    CKey keyAuth;
    const bool fAuth = WalletHouseDischargeKey(this, nHouseID, vchAuthKey, keyAuth);
    if (HouseFailFastEnabled() && HouseStateChangePending(this, nHouseID, nFee, true, fAuth)) {
        strFail = "A house-state-changing op for this house is already in the mempool - retry next block!" + HouseSlotFeeHint(); return false;
    }
    CHouse house;
    if (!phousetree->GetHouse(nHouseID, house)) { strFail = "Unknown house!"; return false; }
    const int nNext = chainActive.Height() + 1;
    const char chEff = HouseEffectiveStatus(house, nNext);
    if (chEff != HOUSE_STATUS_OPEN && chEff != HOUSE_STATUS_STRESSED) {
        strFail = "A demanded deposit is paid while the house is open or stressed (suspended: it waits; insolvent: claimdeposit)!";
        return false;
    }
    // WITHDRAW's floor, paid at a height a margin ahead (a later confirmation still clears it - the per-block clock).
    const uint32_t DISCHARGE_CONFIRM_MARGIN = WalletClockMargin(12);   // clock blocks (GOLD_B §6)
    // The op names the bid in effect; each receipt is paid at the higher of it and the bid at its demand.
    uint64_t nBid = 0;
    if (!WalletHouseRate(nHouseID, false, nBid, strFail))
        return false;
    dc.nHouseID = nHouseID;
    dc.nPrevProtestOpen = house.nProtestOpen;
    dc.nRateNamed = nBid;
    // With any receipt's choice, one per entry (none for a receipt without one); without, no trailer: the old bytes.
    if (fAnyChoice)
        dc.vChoice = vChoice;
    CMutableTransaction mtx;
    mtx.nVersion = TRANSACTION_DEPOSIT_VERSION;
    mtx.nDepositOp = DEPOSIT_OP_DISCHARGE;
    // What each is owed (principal + interest, mg) at a height a margin ahead, and its price.
    std::vector<uint64_t> vOwedMg, vSpreadBase, vPrice;
    for (size_t i = 0; i < vCoin.size(); i++) {
        const Coin& coin = vCoin[i];
        const uint32_t nBlocks = (uint32_t)ClockSince(coin.nDepositOriginationHeight, nNext)
                .ValueOr(CLOCK_IF_UNKNOWN) + DISCHARGE_CONFIRM_MARGIN;   // clock blocks
        vPrice.push_back(DischargePriceAt(nHouseID, nBid, NoteDemandHeightOf(coin.nDemandHeight)));
        vOwedMg.push_back((uint64_t)coin.nDepositPrincipal +
            (uint64_t)DepositMaturityInterest(coin.nDepositPrincipal, nBlocks, coin.nDepositRateBps, /*fUp=*/true));
        vSpreadBase.push_back(std::min<uint64_t>(vOwedMg.back(), (uint64_t)MAX_MONEY));
    }
    // The spread a note pays at this house (the consensus amounts): each holder bears it on its own amount, out of its
    // payout, and the house's outlay stays principal + interest. The interest's margin only raises both, so the
    // payout and the escrow output still clear consensus's floors at a later block. The family rules' rounding at
    // every height (valid on both sides of the switch): the interest up (above), the pot the spread rounded up, each
    // payout less the spread rounded down.
    std::vector<CAmount> vSpreadMg, vSpreadDownMg;
    GoldBrassageAmounts(house, nNext, vSpreadBase, vSpreadMg, &vSpreadDownMg);
    bool fSpread = false;
    CAmount amountSpread = 0;
    for (size_t i = 0; i < vCoin.size(); i++) {
        if (vSpreadMg[i] > 0) {
            fSpread = true;
            amountSpread += WalletMgToSats((uint64_t)vSpreadMg[i], vPrice[i]);
        }
    }
    const CScript scriptEscrow = HouseEscrowScript(house.houseID);
    if (fSpread)
        amountSpread = WalletPayAtLeastDust(amountSpread, scriptEscrow);   // never dust, never 0
    dc.fBrassage = fSpread ? 1 : 0;
    std::vector<uint64_t> vDueMg(vCoin.size());
    for (size_t i = 0; i < vCoin.size(); i++)
        vDueMg[i] = vOwedMg[i] > (uint64_t)vSpreadDownMg[i] ? vOwedMg[i] - (uint64_t)vSpreadDownMg[i] : 0;
    // Draft 4 B (D-2026-12-23-3): a choice receipt inside its token window is paid in a token its saver named, when this
    // wallet holds enough (WalletTokenDeliveries), planned oldest demand first and priced, as the sECX, at the margin.
    std::vector<WalletTokenDeliveries::Delivery> vDeliver(vCoin.size());
    std::unique_ptr<WalletTokenDeliveries> pTokens;
    if (fAnyChoice) {
        pTokens.reset(new WalletTokenDeliveries(*this, nHouseID, nNext));
        std::vector<size_t> vAge(vCoin.size());
        for (size_t i = 0; i < vAge.size(); i++)
            vAge[i] = i;
        std::stable_sort(vAge.begin(), vAge.end(), [&](size_t a, size_t b) {
            return NoteDemandHeightOf(vCoin[a].nDemandHeight) < NoteDemandHeightOf(vCoin[b].nDemandHeight);
        });
        for (const size_t i : vAge) {
            if (vChoice[i].IsSet())
                vDeliver[i] = pTokens->Plan(vChoice[i], NoteDemandHeightOf(vCoin[i].nDemandHeight), vDueMg[i],
                    CScript(dc.vEntries[i].vchPayoutScript.begin(), dc.vEntries[i].vchPayoutScript.end()));
        }
        // A full annex or coin budget (draft 4 G's split is not built): the receipts it can't take that a later discharge
        // could still pay in tokens are left to the caller's next call, not paid in sECX now. The caller named the batch,
        // so nothing is sent and the refusal names them.
        std::string strDefer;
        for (size_t i = 0; i < vCoin.size(); i++)
            if (vDeliver[i].fDeferrable)
                strDefer += (strDefer.empty() ? "" : ", ") + vTxidCustody[i].GetHex();
        if (!strDefer.empty()) {
            strFail = "One discharge takes at most " + std::to_string(MAX_ISSUED_TOKENS_PER_TX) + " tokens, " +
                      std::to_string(MAX_ISSUED_OUTS) + " token outputs and " + std::to_string(MAX_DELIVERY_COINS) +
                      " token coins: discharge these receipts in a later call, where they can still be paid in the "
                      "tokens their demands named: " + strDefer;
            return false;
        }
    }
    CAmount amountReceiptsIn = 0;
    for (size_t i = 0; i < vCoin.size(); i++) {
        const Coin& coin = vCoin[i];
        const CScript scriptPayout(dc.vEntries[i].vchPayoutScript.begin(), dc.vEntries[i].vchPayoutScript.end());
        // Not dust, and carrying the receipt's own sats on top of what it is owed: from the family rules' switch consensus
        // counts only the rest toward the floor, and below it the extra is valid too, so a discharge built at any height
        // stays valid across the switch.
        const CAmount amountPaid = DischargePayoutSats(vDueMg[i], vPrice[i], vDeliver[i], scriptPayout) + coin.out.nValue;
        mtx.vin.push_back(CTxIn(COutPoint(vTxidCustody[i], 0), CScript()));   // custody: no scriptSig
        if (i == 1 && fSpread)
            mtx.vout.push_back(CTxOut(amountSpread, scriptEscrow));   // vout[1]: the spread, into the escrow pot
        mtx.vout.push_back(CTxOut(amountPaid, scriptPayout));
        amountPaidOut += amountPaid;
        amountReceiptsIn += coin.out.nValue;
    }
    if (vCoin.size() == 1 && fSpread)
        mtx.vout.push_back(CTxOut(amountSpread, scriptEscrow));
    for (size_t i = 0; i < vCoin.size(); i++) {   // the layout consensus reads (DepositDischargePayoutVout)
        if (mtx.vout[DepositDischargePayoutVout(i, fSpread)].scriptPubKey !=
                CScript(dc.vEntries[i].vchPayoutScript.begin(), dc.vEntries[i].vchPayoutScript.end())) {
            strFail = "Internal error: the discharge's payout layout!"; return false;
        }
    }
    // The tokens at each entry's own output (one token per output, ascending as the outputs), then each token's change
    // back to this wallet; the token coins are spent after the receipts and bring their carrier sats.
    std::vector<CIssuedWalletCoin> vTokenIn;
    CAmount amountTokenIn = 0, amountTokenChange = 0;
    if (pTokens && pTokens->Any()) {
        for (size_t i = 0; i < vCoin.size(); i++) {
            if (!vDeliver[i].tokenID.IsNull())
                mtx.vIssuedOut.push_back(DeliveryAnnexOut((uint32_t)DepositDischargePayoutVout(i, fSpread), vDeliver[i]));
        }
        if (!pTokens->AddTokenInputsAndChange(*this, mtx, vTokenIn, amountTokenIn, amountTokenChange, strFail))
            return false;
    }
    // Each entry's tokens as consensus will value them at the next block, and whether it will count the entry paid
    // short: a choice entry whose tokens are worth less than it is owed there (principal + interest - spread).
    std::vector<CDischargeEntryResult> vEntryResult(vCoin.size());
    std::vector<uint64_t> vDueNextMg(vCoin.size(), 0);
    if (fAnyChoice) {
        // As consensus will count it at the next block: the family rules' rounding only from the switch.
        const bool fRulesNext = FamilyRulesOn(nNext);
        std::vector<uint64_t> vOwedNextMg(vCoin.size()), vBaseNext(vCoin.size());
        for (size_t i = 0; i < vCoin.size(); i++) {
            const Coin& coin = vCoin[i];
            const uint32_t nBlocks = (uint32_t)ClockSince(coin.nDepositOriginationHeight, nNext)
                    .ValueOr(CLOCK_IF_UNKNOWN);   // clock blocks
            vOwedNextMg[i] = (uint64_t)coin.nDepositPrincipal +
                (uint64_t)DepositMaturityInterest(coin.nDepositPrincipal, nBlocks, coin.nDepositRateBps, fRulesNext);
            vBaseNext[i] = std::min<uint64_t>(vOwedNextMg[i], (uint64_t)MAX_MONEY);
        }
        std::vector<CAmount> vSpreadNextMg, vSpreadNextDownMg;
        GoldBrassageAmounts(house, nNext, vBaseNext, vSpreadNextMg, &vSpreadNextDownMg);
        for (size_t i = 0; i < vCoin.size(); i++) {
            const uint64_t nBorne = (uint64_t)(fRulesNext ? vSpreadNextDownMg[i] : vSpreadNextMg[i]);
            vDueNextMg[i] = vOwedNextMg[i] > nBorne ? vOwedNextMg[i] - nBorne : 0;
        }
    }
    std::unique_ptr<const CTransaction> ptxValued;   // the outputs and annex as built (no input is read)
    if (pTokens)
        ptxValued.reset(new CTransaction(mtx));
    for (size_t i = 0; i < vCoin.size(); i++) {
        CDischargeEntryResult& er = vEntryResult[i];
        er.id = vTxidCustody[i];
        er.nOut = (uint32_t)DepositDischargePayoutVout(i, fSpread);
        er.tokenID = vDeliver[i].tokenID;
        er.nUnits = vDeliver[i].nUnits;
        er.nMg = vDeliver[i].nMg;
        if (!vChoice[i].IsSet())
            continue;
        if (ptxValued && !pTokens->Verify(*ptxValued, er.nOut, vChoice[i], NoteDemandHeightOf(vCoin[i].nDemandHeight),
                                          vDeliver[i], strFail))
            return false;
        er.fPaidShort = vDeliver[i].nMg < vDueNextMg[i];
    }
    // The house's authorisation (protective in the mempool) when this wallet holds the house's rate key: the key is
    // bound before the inputs sign, its signature added after them (the binding strips it).
    if (fAuth)
        dc.vchHousePubKey = vchAuthKey;
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << dc;
    mtx.vchDepositPayload = std::vector<unsigned char>(ss.begin(), ss.end());
    std::function<bool(CMutableTransaction&)> fnAuth;
    if (fAuth) {
        const uint256 houseID = house.houseID;
        fnAuth = [&dc, &keyAuth, houseID](CMutableTransaction& m) {
            if (!keyAuth.Sign(DepositDischargeHouseSigHash(CTransaction(m), houseID), dc.vchHouseSig))
                return false;
            CDataStream ssAuth(SER_NETWORK, PROTOCOL_VERSION);
            ssAuth << dc;
            m.vchDepositPayload = std::vector<unsigned char>(ssAuth.begin(), ssAuth.end());
            return true;
        };
    }
    if (!FundSignCommitDepositOp(strFail, txidOut, mtx, amountReceiptsIn, amountPaidOut + amountSpread + amountTokenChange,
                                 nFee, false, CScript(), fnAuth, vTokenIn))
        return false;
    if (pfProtectiveOut) *pfProtectiveOut = fAuth;
    if (pamountSpreadOut) *pamountSpreadOut = amountSpread;
    if (pvEntriesOut) *pvEntriesOut = vEntryResult;
    return true;
}

bool CWallet::ClaimDeposit(std::string& strFail, uint256& txidOut, uint32_t nHouseID, uint64_t nPrincipal, const CAmount& nFee,
                           bool fClearBills)
{
    strFail = "Unknown error!";
    if (!HasWallets()) { strFail = "No active wallet!"; return false; }
    // Fail fast (knob-gated like TOPUP/ADMIT): this op takes the house
    // slot, so against a pooled house-state op its fee doesn't outbid, the
    // pool refuses it (RefusedByPool would report that); failing here saves
    // the build and names the fee that would displace (HouseSlotFeeHint).
    if (HouseFailFastEnabled() && HouseStateChangePending(this, nHouseID, nFee, true, true)) {
        strFail = "A house-state-changing op (or a pending settle) for this house is already in the mempool - retry next block!" + HouseSlotFeeHint();
        return false;
    }

    LOCK2(cs_main, cs_wallet);

    const int nNextHeight = chainActive.Height() + 1;
    CHouse house;
    if (!phousetree->GetHouse(nHouseID, house)) { strFail = "Unknown house!"; return false; }
    if (HouseEffectiveStatus(house, nNextHeight) != HOUSE_STATUS_INSOLVENT) {
        strFail = "House is not insolvent - use withdrawdeposit at maturity while it is open!"; return false;
    }
    // Consensus mirrors: bad-deposit-claim-house-closed / -collecting
    if (HouseClosed(house)) { strFail = "The house is closed: its claim window has ended and claims are refused!"; return false; }
    if (!HousePayoutReady(this, house, nNextHeight, nFee, strFail, fClearBills))
        return false;

    WalletDepositCoin dc;
    if (!SelectDepositReceipt(this, nHouseID, nPrincipal, false, nNextHeight, dc, true /* demanded too */)) {
        strFail = "No receipt of that house and principal is held by this wallet!"; return false;
    }
    CKey keyHolder;
    if (!GetKey(CPubKey(dc.vchHolderPubKey).GetID(), keyHolder)) { strFail = "Holder key missing!"; return false; }

    // The subordinated tranche: what the pot holds AFTER notes take their par
    // (the frozen note snapshot). Denominator = the deposit snapshot. Mirror the
    // note-CLAIM: use the stored snapshot if insolvency is materialized, else
    // exactly what this claim WILL materialize (live escrow / current D). The
    // escrow outpoint set MUST mirror consensus HouseEscrowOutpoints.
    LOCK(mempool.cs);
    CCoinsViewMemPool viewMempool(pcoinsTip.get(), mempool);
    std::vector<COutPoint> vEscrowOutpoints;
    for (const HousePartner& p : house.vPartner)
        vEscrowOutpoints.insert(vEscrowOutpoints.end(), p.vOutPledge.begin(), p.vOutPledge.end());
    { const std::vector<COutPoint> vList = house.EscrowListLoad(HOUSE_ESCROW_LIST_CHANGE); vEscrowOutpoints.insert(vEscrowOutpoints.end(), vList.begin(), vList.end()); }
    { const std::vector<COutPoint> vList = house.EscrowListLoad(HOUSE_ESCROW_LIST_RESERVE); vEscrowOutpoints.insert(vEscrowOutpoints.end(), vList.begin(), vList.end()); }

    uint64_t nNoteSnapshot = house.nInsolventUnits;
    uint64_t nDepositSnapshot = house.nInsolventDepositPrincipal;
    CAmount amountPot = house.amountInsolventPot;
    if (house.status != HOUSE_STATUS_INSOLVENT) {
        nNoteSnapshot = WalletSnapshotUnits(house);
        nDepositSnapshot = house.nDepositUnits;
        amountPot = 0;
        for (const COutPoint& out : vEscrowOutpoints) {
            Coin coin;
            if (viewMempool.GetCoin(out, coin) && !coin.IsSpent() && coin.fHouseEscrow)
                amountPot += coin.out.nValue;
        }
    }
    // Deposits are JUNIOR: the tranche is what remains after notes take par - in value, sECX at the snapshot price
    // (consensus SeniorSatsReserved; the snapshot gold is always 0).
    uint64_t nSnapPrice = 0, nSnapGold = 0;
    if (!WalletClaimSnapshot(house, nSnapPrice, nSnapGold, strFail))
        return false;
    const CAmount amountDepositPot = amountPot - SeniorSatsReserved(nNoteSnapshot, nSnapGold, amountPot, nSnapPrice);

    const CAmount amountEntitlement = ClaimSatsEntitlement(dc.principal, 0, amountDepositPot, nDepositSnapshot, nSnapPrice);
    if (amountEntitlement <= 0) {
        strFail = "Zero entitlement - the subordinated deposit tranche is empty (notes exhaust the pot)!"; return false;
    }

    // Select escrow coins (largest first) until the entitlement is covered.
    std::vector<std::pair<COutPoint, CAmount>> vEscrowAll;
    for (const COutPoint& out : vEscrowOutpoints) {
        Coin coin;
        if (viewMempool.GetCoin(out, coin) && !coin.IsSpent() && coin.fHouseEscrow)
            vEscrowAll.push_back(std::make_pair(out, coin.out.nValue));
    }
    std::sort(vEscrowAll.begin(), vEscrowAll.end(),
        [](const std::pair<COutPoint, CAmount>& a, const std::pair<COutPoint, CAmount>& b) { return a.second > b.second; });
    std::vector<COutPoint> vEscrowSpend;
    CAmount amountEscrowIn = 0;
    for (const auto& e : vEscrowAll) {
        if (amountEscrowIn >= amountEntitlement)
            break;
        vEscrowSpend.push_back(e.first);
        amountEscrowIn += e.second;
    }
    if (amountEscrowIn < amountEntitlement) { strFail = "Escrow pot no longer covers the entitlement!"; return false; }
    {   // at a full change list, one listed coin among the inputs makes room for the change
        std::pair<COutPoint, CAmount> extra;
        if (WalletChangeListCure(house, chainActive.Height() + 1, amountEscrowIn - amountEntitlement, vEscrowAll,
                                 vEscrowSpend, extra)) {
            vEscrowSpend.push_back(extra.first);
            amountEscrowIn += extra.second;
        }
    }
    const CAmount amountEscrowChange = amountEscrowIn - amountEntitlement;

    CMutableTransaction mtx;
    mtx.nVersion = TRANSACTION_DEPOSIT_VERSION;
    mtx.nDepositOp = DEPOSIT_OP_CLAIM;
    if (amountEntitlement > 0) {
        mtx.vout.push_back(CTxOut(amountEntitlement, DepositScriptForPubKey(dc.vchHolderPubKey)));
        if (amountEscrowChange > 0)
            mtx.vout.push_back(CTxOut(amountEscrowChange, HouseEscrowScript(house.houseID)));
    }

    // Fee: the burned receipt's dust first, plain coins for the rest.
    const CAmount nRaise = nFee > DEPOSIT_DUST_VALUE ? nFee - DEPOSIT_DUST_VALUE : 0;
    std::vector<COutput> vCoins;
    AvailableCoins(vCoins, true);
    DropUnconfirmedIfSlotHeld(vCoins, nHouseID);   // a displacing op spends confirmed coins only
    std::set<CInputCoin> setCoins;
    CAmount nAmountRet = 0;
    if (nRaise > 0 && !SelectCoins(vCoins, nRaise, setCoins, nAmountRet)) { strFail = "Could not fund the claim fee!"; return false; }

    CReserveKey reserveKey(this);
    const CAmount nChange = (DEPOSIT_DUST_VALUE + nAmountRet) - nFee;
    if (nChange > 0) {
        CPubKey vchPubKey;
        if (!reserveKey.GetReservedKey(vchPubKey)) { strFail = "Keypool ran out!"; return false; }
        CTxOut out(nChange, GetScriptForDestination(vchPubKey.GetID()));
        if (!IsDust(out, ::dustRelayFee)) mtx.vout.push_back(out);
    }

    DepositClaim clm;
    clm.nHouseID = nHouseID;
    clm.fEscrowChange = (amountEntitlement > 0 && amountEscrowChange > 0) ? 1 : 0;
    clm.vchHolderPubKey = dc.vchHolderPubKey;

    // vin: the burned receipt (holder-signed), the escrow coins (empty scriptSig
    // - the consensus guard + payload sig authorize), then the fee coins.
    mtx.vin.push_back(CTxIn(dc.outpoint.hash, dc.outpoint.n, CScript()));
    for (const COutPoint& out : vEscrowSpend)
        mtx.vin.push_back(CTxIn(out, CScript()));
    for (const auto& coin : setCoins)
        mtx.vin.push_back(CTxIn(coin.outpoint.hash, coin.outpoint.n, CScript()));
    // The holder signs the finished transaction.
    WriteC1Payload(mtx.vchDepositPayload, clm);
    if (!keyHolder.Sign(DepositClaimSigHash(CTransaction(mtx)), clm.vchHolderSig)) {
        strFail = "Failed to sign the deposit claim!"; return false;
    }
    WriteC1Payload(mtx.vchDepositPayload, clm);

    const CTransaction txToSign = mtx;
    // A demanded receipt sits on the custody script: no scriptSig - the payload signature is its authority.
    if (dc.nDemandTag == 0) {
        SignatureData sigReceipt;
        if (!ProduceSignature(TransactionSignatureCreator(this, &txToSign, 0, DEPOSIT_DUST_VALUE, SIGHASH_ALL), dc.script, sigReceipt)) {
            strFail = "Signing the claimed receipt failed!"; return false;
        }
        UpdateTransaction(mtx, 0, sigReceipt);
    }
    int nIn = 1 + (int)vEscrowSpend.size();
    for (const auto& coin : setCoins) {
        SignatureData sigdata;
        if (!ProduceSignature(TransactionSignatureCreator(this, &txToSign, nIn, coin.txout.nValue, SIGHASH_ALL), coin.txout.scriptPubKey, sigdata)) {
            strFail = "Signing claim fee inputs failed!"; return false;
        }
        UpdateTransaction(mtx, nIn, sigdata);
        nIn++;
    }

    CWalletTx walletTx;
    walletTx.fTimeReceivedIsTxTime = true;
    walletTx.fFromMe = true;
    walletTx.BindWallet(this);
    walletTx.SetTx(MakeTransactionRef(std::move(mtx)));
    CValidationState state;
    if (!CommitTransaction(walletTx, reserveKey, g_connman.get(), state)) {
        strFail = "Failed to commit the deposit claim! Reject reason: " + FormatStateMessage(state); return false;
    }
    if (RefusedByPool(this, walletTx, state, strFail))
        return false;
    txidOut = walletTx.tx->GetHash();
    return true;
}

// ---------------------------------------------------------------------------------------------------------------------
// D-2026-12-24-4 (from the family switch): a failed house's note and deposit claims in two steps. The holder registers
// (burns the notes or the receipt and names the payout); anyone later collects up to 100 registered claims in one
// COLLECT. gateway/docs/freebank/FAILED_HOUSE_DESIGN.md.

/** One coin a registration burns: its script (signed by its scriptSig unless a demand's custody coin, whose authority is
 *  the payload signature) and value (signed over, and its dust funds the burn and the fee). */
struct WalletClaimBurn {
    COutPoint outpoint;
    CScript script;
    CAmount nValue = 0;
    bool fCustody = false;
};

/** A registration's tx from its burned coins (input order: the first is the claim's key). vout[0] burns
 *  FAILED_CLAIM_REGISTER_BURN to a bare OP_RETURN; the burn and the fee (at least FAILED_CLAIM_REGISTER_FEE) come from
 *  the burned coins' dust first, this wallet's coins for the rest; change above dust last. The holder signs the
 *  finished tx (the payload's signature), then each input is signed. A registration takes no slot, so it never needs
 *  to displace a pooled op. */
bool CWallet::SendClaimRegistration(std::string& strFail, uint256& txidOut, CMutableTransaction& mtx,
                                    const std::vector<WalletClaimBurn>& vBurn, const CKey& keyHolder,
                                    FailedClaimRegister& reg, const CAmount& nFee)
{
    CWallet* const pwallet = this;
    const bool fNote = mtx.nVersion == TRANSACTION_NOTE_VERSION;
    if (nFee < FAILED_CLAIM_REGISTER_FEE) {   // consensus: bad-claim-register-fee-floor
        strFail = strprintf("A claim registration's fee is at least %s!", FormatMoney(FAILED_CLAIM_REGISTER_FEE));
        return false;
    }
    CAmount amountDust = 0;
    for (const WalletClaimBurn& b : vBurn)
        amountDust += b.nValue;
    const CAmount amountNeed = FAILED_CLAIM_REGISTER_BURN + nFee;
    mtx.vout.push_back(CTxOut(FAILED_CLAIM_REGISTER_BURN, CScript() << OP_RETURN));
    std::set<CInputCoin> setCoins;
    CAmount nAmountRet = 0;
    if (amountNeed > amountDust) {
        std::vector<COutput> vCoins;
        pwallet->AvailableCoins(vCoins, true);
        if (!pwallet->SelectCoins(vCoins, amountNeed - amountDust, setCoins, nAmountRet)) {
            strFail = "Could not fund the registration's fee!";
            return false;
        }
    }
    CReserveKey reserveKey(pwallet);
    const CAmount nChange = amountDust + nAmountRet - amountNeed;
    if (nChange > 0) {
        CPubKey vchPubKey;
        if (!reserveKey.GetReservedKey(vchPubKey)) { strFail = "Keypool ran out!"; return false; }
        CTxOut out(nChange, GetScriptForDestination(vchPubKey.GetID()));
        if (!IsDust(out, ::dustRelayFee))
            mtx.vout.push_back(out);   // else it joins the fee
    }
    for (const WalletClaimBurn& b : vBurn)
        mtx.vin.push_back(CTxIn(b.outpoint, CScript()));
    for (const auto& coin : setCoins)
        mtx.vin.push_back(CTxIn(coin.outpoint, CScript()));
    std::vector<unsigned char>& vchField = fNote ? mtx.vchNotePayload : mtx.vchDepositPayload;
    reg.vchHolderSig.clear();
    WriteC1Payload(vchField, reg);
    const uint256 hash = fNote ? NoteClaimRegisterSigHash(CTransaction(mtx)) : DepositClaimRegisterSigHash(CTransaction(mtx));
    if (!keyHolder.Sign(hash, reg.vchHolderSig)) { strFail = "Failed to sign the claim registration!"; return false; }
    WriteC1Payload(vchField, reg);

    const CTransaction txToSign = mtx;
    int nIn = 0;
    for (const WalletClaimBurn& b : vBurn) {
        if (!b.fCustody) {
            SignatureData sigdata;
            if (!ProduceSignature(TransactionSignatureCreator(pwallet, &txToSign, nIn, b.nValue, SIGHASH_ALL), b.script, sigdata)) {
                strFail = "Signing the burned coins failed!"; return false;
            }
            UpdateTransaction(mtx, nIn, sigdata);
        }
        nIn++;
    }
    for (const auto& coin : setCoins) {
        SignatureData sigdata;
        if (!ProduceSignature(TransactionSignatureCreator(pwallet, &txToSign, nIn, coin.txout.nValue, SIGHASH_ALL), coin.txout.scriptPubKey, sigdata)) {
            strFail = "Signing the fee inputs failed!"; return false;
        }
        UpdateTransaction(mtx, nIn, sigdata);
        nIn++;
    }
    CWalletTx walletTx;
    walletTx.fTimeReceivedIsTxTime = true;
    walletTx.fFromMe = true;
    walletTx.BindWallet(pwallet);
    walletTx.SetTx(MakeTransactionRef(std::move(mtx)));
    CValidationState state;
    if (!pwallet->CommitTransaction(walletTx, reserveKey, g_connman.get(), state)) {
        strFail = "Failed to commit the claim registration! Reject reason: " + FormatStateMessage(state); return false;
    }
    if (RefusedByPool(pwallet, walletTx, state, strFail))
        return false;
    txidOut = walletTx.tx->GetHash();
    return true;
}

/** What a registration checks of the house before building (consensus mirrors: -not-insolvent, -house-closed,
 *  -window-closed), and the payout script: the caller's, or a new address of this wallet. */
static bool WalletClaimRegisterReady(CWallet* pwallet, uint32_t nHouseID, int nNext, CScript& scriptPayout,
                                     uint16_t nFeeBps, const CScript& scriptRelayer, CReserveKey& reservePayout,
                                     std::string& strFail)
{
    if (!FamilyRulesOn(nNext)) {
        strFail = "Two-step claims (the family rules) are not on at the next block on this network!";
        return false;
    }
    CHouse house;
    if (!phousetree->GetHouse(nHouseID, house)) { strFail = "Unknown house!"; return false; }
    if (HouseInsolventSince(house, nNext) == 0) { strFail = "The house is not insolvent!"; return false; }
    if (HouseClosed(house)) { strFail = "The house is closed: its claim window has ended and claims are refused!"; return false; }
    const uint32_t nCloses = HouseClaimWindowCloses(house, nNext);
    if ((uint32_t)nNext >= nCloses) {
        strFail = strprintf("The claim window closed at block %u: registrations are refused from then on!", nCloses);
        return false;
    }
    if (nFeeBps > TOKEN_FEE_BPS_MAX || (nFeeBps == 0) != scriptRelayer.empty()) {
        strFail = "A relayer fee (feebps 1 to 10000) goes with a relayer address, and no address without a fee!";
        return false;
    }
    if (!scriptRelayer.empty() && (scriptRelayer.size() > MAX_TOKEN_RELAYER_SCRIPT || !IsHousePayableScript(scriptRelayer))) {
        strFail = "The relayer address must be one a house can pay!";
        return false;
    }
    if (scriptPayout.empty()) {
        CPubKey pub;
        if (!reservePayout.GetReservedKey(pub)) { strFail = "Keypool ran out!"; return false; }
        scriptPayout = GetScriptForDestination(pub.GetID());
    }
    if (scriptPayout.size() > MAX_TOKEN_PAYOUT_SCRIPT || !IsHousePayableScript(scriptPayout)) {
        strFail = "The payout address must be one a house can pay!";
        return false;
    }
    return true;
}

bool CWallet::RegisterNoteClaim(std::string& strFail, uint256& txidOut, COutPoint& outKeyOut, CScript& scriptPayout,
                                uint32_t nHouseID, uint64_t nUnits, const CAmount& nFee, uint16_t nFeeBps,
                                const CScript& scriptRelayer, const CKeyID* pkeyFrom)
{
    strFail = "Unknown error!";
    if (!HasWallets()) { strFail = "No active wallet!"; return false; }
    if (nUnits == 0) { strFail = "Invalid note units!"; return false; }
    LOCK2(cs_main, cs_wallet);
    CReserveKey reservePayout(this);
    if (!WalletClaimRegisterReady(this, nHouseID, chainActive.Height() + 1, scriptPayout, nFeeBps, scriptRelayer,
                                  reservePayout, strFail))
        return false;
    // One holder's coins (one demand height, as every note op), summing exactly to nUnits: pkeyFrom's if named.
    std::map<std::pair<CKeyID, uint32_t>, std::vector<WalletNoteCoin>> mapByHolder;
    CollectWalletNoteCoins(this, nHouseID, mapByHolder, false, false, true);   // confirmed notes: no credit parent
    std::vector<WalletNoteCoin> spend;
    for (const auto& kv : mapByHolder) {
        if (pkeyFrom && kv.first.first != *pkeyFrom)
            continue;
        uint64_t sum = 0;
        for (const WalletNoteCoin& nc : kv.second)
            sum += nc.units;
        if (sum == nUnits) { spend = kv.second; break; }
    }
    if (spend.empty()) {
        strFail = pkeyFrom ? "That address's confirmed note coins of this house don't sum exactly to the claim amount "
                             "(transfer to consolidate first)!"
                           : "No holder's confirmed note coins sum exactly to the claim amount (transfer to consolidate first)!";
        return false;
    }
    CKey keyHolder;
    if (!GetKey(CPubKey(spend[0].vchHolderPubKey).GetID(), keyHolder)) { strFail = "Holder key missing!"; return false; }
    std::vector<WalletClaimBurn> vBurn;
    for (const WalletNoteCoin& nc : spend) {
        Coin coin;
        if (!pcoinsTip->GetCoin(nc.outpoint, coin) || coin.IsSpent()) { strFail = "A note coin is no longer unspent!"; return false; }
        WalletClaimBurn b;
        b.outpoint = nc.outpoint;
        b.script = nc.script;
        b.nValue = coin.out.nValue;
        b.fCustody = IsNotePreAuthScript(nc.script);
        vBurn.push_back(b);
    }
    FailedClaimRegister reg;
    reg.nHouseID = nHouseID;
    reg.vchHolderPubKey = spend[0].vchHolderPubKey;
    reg.vchPayoutScript.assign(scriptPayout.begin(), scriptPayout.end());
    reg.nFeeBps = nFeeBps;
    reg.vchRelayerScript.assign(scriptRelayer.begin(), scriptRelayer.end());
    CMutableTransaction mtx;
    mtx.nVersion = TRANSACTION_NOTE_VERSION;
    mtx.nNoteOp = NOTE_OP_CLAIM_REGISTER;
    if (!SendClaimRegistration(strFail, txidOut, mtx, vBurn, keyHolder, reg, nFee))
        return false;
    reservePayout.KeepKey();
    outKeyOut = vBurn[0].outpoint;
    return true;
}

bool CWallet::RegisterDepositClaim(std::string& strFail, uint256& txidOut, COutPoint& outKeyOut, CScript& scriptPayout,
                                   uint32_t nHouseID, uint64_t nPrincipal, const CAmount& nFee, uint16_t nFeeBps,
                                   const CScript& scriptRelayer, const CKeyID* pkeyFrom)
{
    strFail = "Unknown error!";
    if (!HasWallets()) { strFail = "No active wallet!"; return false; }
    LOCK2(cs_main, cs_wallet);
    const int nNextHeight = chainActive.Height() + 1;
    CReserveKey reservePayout(this);
    if (!WalletClaimRegisterReady(this, nHouseID, nNextHeight, scriptPayout, nFeeBps, scriptRelayer, reservePayout, strFail))
        return false;
    // One receipt of that principal, demanded ones too (as CLAIM takes): pkeyFrom's if named, its key held.
    std::vector<WalletDepositCoin> vDep;
    CollectWalletDepositCoins(this, nHouseID, vDep);
    const WalletDepositCoin* pdc = nullptr;
    for (const WalletDepositCoin& c : vDep) {
        const CKeyID keyid = CPubKey(c.vchHolderPubKey).GetID();
        if (c.principal != nPrincipal || !HaveKey(keyid) || (pkeyFrom && keyid != *pkeyFrom))
            continue;
        pdc = &c;
        break;
    }
    if (!pdc) {
        strFail = pkeyFrom ? "That address holds no receipt of that house and principal!"
                           : "No receipt of that house and principal is held by this wallet!";
        return false;
    }
    CKey keyHolder;
    if (!GetKey(CPubKey(pdc->vchHolderPubKey).GetID(), keyHolder)) { strFail = "Holder key missing!"; return false; }
    Coin coin;
    if (!pcoinsTip->GetCoin(pdc->outpoint, coin) || coin.IsSpent()) { strFail = "The receipt is no longer unspent!"; return false; }
    WalletClaimBurn b;
    b.outpoint = pdc->outpoint;
    b.script = pdc->script;
    b.nValue = coin.out.nValue;
    b.fCustody = pdc->nDemandTag != 0;   // a demanded receipt sits on the custody script
    FailedClaimRegister reg;
    reg.nHouseID = nHouseID;
    reg.vchHolderPubKey = pdc->vchHolderPubKey;
    reg.vchPayoutScript.assign(scriptPayout.begin(), scriptPayout.end());
    reg.nFeeBps = nFeeBps;
    reg.vchRelayerScript.assign(scriptRelayer.begin(), scriptRelayer.end());
    CMutableTransaction mtx;
    mtx.nVersion = TRANSACTION_DEPOSIT_VERSION;
    mtx.nDepositOp = DEPOSIT_OP_CLAIM_REGISTER;
    if (!SendClaimRegistration(strFail, txidOut, mtx, {b}, keyHolder, reg, nFee))
        return false;
    reservePayout.KeepKey();
    outKeyOut = b.outpoint;
    return true;
}

/** collectclaims' default pick: the unpaid records, oldest registration first (then key order), at most nMax. */
std::vector<std::pair<COutPoint, CFailedClaim>> PickFailedClaimsToCollect(std::vector<std::pair<COutPoint, CFailedClaim>> vAll,
                                                                         size_t nMax)
{
    vAll.erase(std::remove_if(vAll.begin(), vAll.end(),
                              [](const std::pair<COutPoint, CFailedClaim>& kv) { return kv.second.nCollectHeight != 0; }),
               vAll.end());
    std::stable_sort(vAll.begin(), vAll.end(),
                     [](const std::pair<COutPoint, CFailedClaim>& a, const std::pair<COutPoint, CFailedClaim>& b) {
                         return a.second.nHeight < b.second.nHeight;   // key order within a height (the list's)
                     });
    if (vAll.size() > nMax)
        vAll.resize(nMax);
    return vAll;
}

bool CWallet::CollectFailedClaims(std::string& strFail, uint256& txidOut, CAmount& amountPaidOut, uint32_t nHouseID,
                                  std::vector<COutPoint>& vKey, const CAmount& nFee, bool fClearBills)
{
    strFail = "Unknown error!";
    amountPaidOut = 0;
    if (!HasWallets()) { strFail = "No active wallet!"; return false; }
    if (HouseStateChangePending(this, nHouseID, nFee, true, true)) {
        strFail = "A house-state-changing op for this house is already in the mempool - retry next block!" + HouseSlotFeeHint();
        return false;
    }
    LOCK2(cs_main, cs_wallet);
    const int nNext = chainActive.Height() + 1;
    if (!FamilyRulesOn(nNext)) {
        strFail = "Two-step claims (the family rules) are not on at the next block on this network!";
        return false;
    }
    CHouse house;
    if (!phousetree->GetHouse(nHouseID, house)) { strFail = "Unknown house!"; return false; }
    // Consensus mirrors: bad-note-collect-not-insolvent / -house-closed; HousePayoutReady covers -collecting.
    if (HouseInsolventSince(house, nNext) == 0) { strFail = "The house is not insolvent!"; return false; }
    if (HouseClosed(house)) { strFail = "The house is closed!"; return false; }
    if (!HousePayoutReady(this, house, nNext, nFee, strFail, fClearBills))
        return false;

    // The claims: the named ones (each confirmed and unpaid), or the unpaid ones oldest first, up to 100.
    std::vector<std::pair<COutPoint, CFailedClaim>> vPick;
    if (!vKey.empty()) {
        if (vKey.size() > MAX_FAILED_CLAIM_COLLECT_ENTRIES) { strFail = "Collect 1 to 100 claims at a time!"; return false; }
        std::set<COutPoint> setSeen;
        for (const COutPoint& out : vKey) {
            CFailedClaim rec;
            if (!setSeen.insert(out).second) { strFail = "A claim is named twice!"; return false; }
            if (!phousetree->GetFailedClaim(nHouseID, out, rec)) {
                strFail = strprintf("%s:%u is not a confirmed claim of this house (a registration counts from its block)!",
                                    out.hash.ToString(), out.n);
                return false;
            }
            if (rec.nCollectHeight != 0) {
                strFail = strprintf("%s:%u was paid at block %u!", out.hash.ToString(), out.n, rec.nCollectHeight);
                return false;
            }
            vPick.emplace_back(out, rec);
        }
    } else {
        std::vector<std::pair<COutPoint, CFailedClaim>> vAll;
        COutPoint start(uint256(), 0);
        bool fFirst = true;
        for (;;) {
            const size_t nPage = 10000;
            std::vector<std::pair<COutPoint, CFailedClaim>> v = phousetree->ListFailedClaims(nHouseID, start, nPage);
            const size_t nGot = v.size();
            if (!fFirst && !v.empty() && v.front().first == start)
                v.erase(v.begin());   // the page starts at the last key read
            vAll.insert(vAll.end(), v.begin(), v.end());
            if (nGot < nPage)
                break;
            start = vAll.back().first;
            fFirst = false;
        }
        vPick = PickFailedClaimsToCollect(vAll, MAX_FAILED_CLAIM_COLLECT_ENTRIES);
        if (vPick.empty()) { strFail = "No unpaid registered claims at this house!"; return false; }
    }

    // The snapshot this collect pays at: the stored one, or exactly what it will take (consensus HouseEscrowOutpoints,
    // HouseLiveEscrowPot; the units and principal as the one-step claims forecast them).
    LOCK(mempool.cs);
    CCoinsViewMemPool viewMempool(pcoinsTip.get(), mempool);
    std::vector<COutPoint> vEscrowOutpoints;
    for (const HousePartner& p : house.vPartner)
        vEscrowOutpoints.insert(vEscrowOutpoints.end(), p.vOutPledge.begin(), p.vOutPledge.end());
    { const std::vector<COutPoint> vList = house.EscrowListLoad(HOUSE_ESCROW_LIST_CHANGE); vEscrowOutpoints.insert(vEscrowOutpoints.end(), vList.begin(), vList.end()); }
    { const std::vector<COutPoint> vList = house.EscrowListLoad(HOUSE_ESCROW_LIST_RESERVE); vEscrowOutpoints.insert(vEscrowOutpoints.end(), vList.begin(), vList.end()); }
    std::vector<std::pair<COutPoint, CAmount>> vEscrowAll;
    CAmount amountLive = 0;
    for (const COutPoint& out : vEscrowOutpoints) {
        Coin coin;
        if (viewMempool.GetCoin(out, coin) && !coin.IsSpent() && coin.fHouseEscrow && coin.nHouseID == nHouseID) {
            vEscrowAll.push_back(std::make_pair(out, coin.out.nValue));
            amountLive += coin.out.nValue;
        }
    }
    CHouse houseSnap = house;
    if (house.status != HOUSE_STATUS_INSOLVENT) {
        uint64_t nSnapPrice = 0, nSnapGold = 0;
        if (!WalletClaimSnapshot(house, nSnapPrice, nSnapGold, strFail))
            return false;
        houseSnap.amountInsolventPot = amountLive;
        houseSnap.nInsolventUnits = WalletSnapshotUnits(house);
        houseSnap.nInsolventDepositPrincipal = house.nDepositUnits;
        houseSnap.nInsolventSatsPerGram = nSnapPrice;
        houseSnap.nInsolventGoldMg = nSnapGold;
    }

    // The pinned outputs, in entry order (consensus: the payout, at least what is owed, then the fee, exactly). A
    // payout under dust stays as owed: policy waives dust for the outputs a COLLECT pins.
    CMutableTransaction mtx;
    mtx.nVersion = TRANSACTION_NOTE_VERSION;
    mtx.nNoteOp = NOTE_OP_CLAIM_COLLECT;
    std::vector<CTxOut> vPay;
    CAmount amountDue = 0;
    FailedClaimCollect col;
    col.nHouseID = nHouseID;
    for (const auto& kv : vPick) {
        const CAmount amountEnt = FailedClaimEntitlement(houseSnap, kv.second);
        CAmount amountPay = 0, amountFee = 0;
        const CScript scriptRelayer(kv.second.vchRelayerScript.begin(), kv.second.vchRelayerScript.end());
        TokenCollectSplit(amountEnt, kv.second.nFeeBps, scriptRelayer, amountPay, amountFee);
        if (amountPay > 0)
            vPay.push_back(CTxOut(amountPay, CScript(kv.second.vchPayoutScript.begin(), kv.second.vchPayoutScript.end())));
        if (amountFee > 0)
            vPay.push_back(CTxOut(amountFee, scriptRelayer));
        amountDue += amountEnt;
        col.vClaim.push_back(kv.first);
    }
    // Escrow coins, largest first, until the payouts are covered; change back to escrow at vout[0].
    std::sort(vEscrowAll.begin(), vEscrowAll.end(),
              [](const std::pair<COutPoint, CAmount>& a, const std::pair<COutPoint, CAmount>& b) { return a.second > b.second; });
    std::vector<COutPoint> vEscrowSpend;
    CAmount amountEscrowIn = 0;
    for (const auto& e : vEscrowAll) {
        if (amountEscrowIn >= amountDue)
            break;
        vEscrowSpend.push_back(e.first);
        amountEscrowIn += e.second;
    }
    if (amountEscrowIn < amountDue) { strFail = "The escrow pot no longer covers these claims!"; return false; }
    {   // at a full change list, one listed coin among the inputs makes room for the change, as the other claim builders
        std::pair<COutPoint, CAmount> extra;
        if (WalletChangeListCure(house, chainActive.Height() + 1, amountEscrowIn - amountDue, vEscrowAll, vEscrowSpend,
                                 extra)) {
            vEscrowSpend.push_back(extra.first);
            amountEscrowIn += extra.second;
        }
    }
    for (const COutPoint& out : vEscrowSpend)
        mtx.vin.push_back(CTxIn(out, CScript()));
    col.fEscrowChange = amountEscrowIn > amountDue ? 1 : 0;
    if (col.fEscrowChange)
        mtx.vout.push_back(CTxOut(amountEscrowIn - amountDue, HouseEscrowScript(house.houseID)));
    mtx.vout.insert(mtx.vout.end(), vPay.begin(), vPay.end());
    vKey = col.vClaim;
    amountPaidOut = amountDue;
    return SendFundedNoteOp(strFail, txidOut, mtx, amountEscrowIn, nFee, [&](CMutableTransaction& m, std::string&) {
        WriteC1Payload(m.vchNotePayload, col);   // no signature: the records fix every amount and script
        return true;
    });
}

//
// AMM pools
//

struct WalletLpCoin {
    COutPoint outpoint;
    uint64_t units;
    std::vector<unsigned char> vchHolderPubKey;
    CScript script;
};

/** This wallet's live LP-share coins for pool nPoolID, grouped by holder key
 * (a REMOVE_LIQ burns coins of ONE declared provider). Tag decisions come
 * from the SAME payload-pure tagger consensus uses, so this cannot drift. */
static void CollectWalletLpCoins(CWallet* pwallet, uint32_t nPoolID,
                                 std::map<CKeyID, std::vector<WalletLpCoin>>& mapByHolder)
{
    for (const auto& entry : pwallet->mapWallet) {
        const uint256& wtxid = entry.first;
        const CWalletTx* pcoin = &entry.second;
        if (pcoin->tx->nVersion != TRANSACTION_POOL_VERSION)
            continue;
        // Same liveness filters as notes/deposits: conflicted, abandoned and
        // mempool-evicted txs must not offer coins (CommitTransaction hides
        // the resulting missing-inputs rejection).
        const int nDepth = pcoin->GetDepthInMainChain();
        if (nDepth < 0)
            continue;
        if (pcoin->isAbandoned())
            continue;
        if (nDepth == 0 && !pcoin->InMempool())
            continue;

        PoolTagCache poolCache;   // the payload decoded once for the tx's outputs
        for (unsigned int i = 0; i < pcoin->tx->vout.size(); i++) {
            Coin probe;
            ApplyPoolCoinTags(*pcoin->tx, i, probe, &poolCache);
            if (!probe.fLpShare || probe.nHouseID != nPoolID)
                continue;
            if (pwallet->IsSpent(wtxid, i))
                continue;
            if (pwallet->IsMine(pcoin->tx->vout[i]) == ISMINE_NO)
                continue;
            CTxDestination dest;
            if (!ExtractDestination(pcoin->tx->vout[i].scriptPubKey, dest))
                continue;
            const CKeyID* keyid = boost::get<CKeyID>(&dest);
            if (!keyid)
                continue;
            CPubKey pub;
            if (!pwallet->GetPubKey(*keyid, pub))
                continue;

            WalletLpCoin lc;
            lc.outpoint = COutPoint(wtxid, i);
            lc.units = probe.nLpUnits;
            lc.vchHolderPubKey = std::vector<unsigned char>(pub.begin(), pub.end());
            lc.script = pcoin->tx->vout[i].scriptPubKey;
            mapByHolder[*keyid].push_back(lc);
        }
    }
}

void CWallet::CollectLpHoldings(std::map<uint32_t, WalletLpHolding>& out)
{
    // Caller holds cs_main + cs_wallet and has synced (CollectWalletLpCoins'
    // contract). Reuses the exact same per-pool collector the pool builders use,
    // so the hold view can never drift from what REMOVE_LIQ will burn.
    out.clear();
    if (!ppooltree) return;
    for (const CPool& pool : ppooltree->GetPools()) {
        std::map<CKeyID, std::vector<WalletLpCoin>> mapByHolder;
        CollectWalletLpCoins(this, pool.nPoolID, mapByHolder);
        WalletLpHolding h;
        for (const auto& kv : mapByHolder) {
            for (const WalletLpCoin& lc : kv.second) {
                h.units += lc.units;
                h.coins++;
            }
        }
        if (h.units > 0) out[pool.nPoolID] = h;
    }
}

/** True if the mempool already holds a pool op for nPoolID. One op per pool
 * per block: a second would be refused at ATMP ("pool-op-in-mempool" or a
 * custody-outpoint conflict), but CommitTransaction does NOT surface an ATMP
 * rejection - so every pool builder fails fast on this instead of handing the
 * caller a txid that can never confirm. */
static bool PoolOpPending(uint32_t nPoolID)
{
    LOCK(mempool.cs);
    for (CTxMemPool::txiter mi = mempool.mapTx.begin(); mi != mempool.mapTx.end(); mi++) {
        const CTransaction& mtx = mi->GetTx();
        if (mtx.nVersion == TRANSACTION_POOL_VERSION && mtx.vchPoolPayload.size() >= 4) {
            uint32_t nTheirs = 0;
            nTheirs = ReadLE32(mtx.vchPoolPayload.data());   // nPoolID leads every pool payload
            if (nTheirs == nPoolID)
                return true;
        }
    }
    return false;
}

/** The one-op-per-house wallet fail-fast, with its regtest-only escape.
 *
 * WHY AN ESCAPE EXISTS AT ALL. The fail-fast is what stops an operator's op
 * from being built against a house whose slot is already taken by an op its
 * fee doesn't outbid: without it the wallet builds the op, the pool refuses
 * it, and RefusedByPool abandons it with the reason. Failing first saves the
 * build and names the fee that would displace (HouseSlotFeeHint).
 *
 * But the consensus-side mirror guard needs an UNGUARDED op to prosecute it -
 * an incomer the wallet lets through so ATMP is the thing that refuses. The
 * slot-collision gate (slot_matrix_exhaustive_roundtrip) is built on exactly
 * that. So regtest may disable the wallet layer.
 *
 * THIS IS NOT THE -attestcadence PATTERN (a regtest consensus knob) and the
 * difference is worth stating: that knob changes what CONSENSUS accepts, so two
 * nodes set differently disagree about validity. This one changes only WHICH
 * LAYER refuses - never whether the op is refused. Consensus is untouched, so
 * no setting of it can fork anything. Regtest-gated anyway, out of caution.
 *
 * NAMED `-housefailfast` (default on), disabled as `-housefailfast=0`, and NOT
 * `-nohousefailfast`: ArgsManager RESERVES the `-no` prefix (util.cpp:431
 * rewrites `-nofoo` to `-foo` with the value inverted), so a literal
 * `-nohousefailfast` lookup can never match what the parser actually stored,
 * and the flag would silently do nothing. Naming it positively means
 * `-nohousefailfast` ALSO works, for free, as the parser's own alias. */
static bool HouseFailFastEnabled()
{
    static const bool fRegtest =
        Params().NetworkIDString() == CBaseChainParams::REGTEST;
    return !(fRegtest && !gArgs.GetBoolArg("-housefailfast", true));
}

static bool HouseStateChangePendingExceptRatePosts(uint32_t nHouseID, std::vector<uint256>& vRatePost, CAmount* pnSlotFees,
                                                   bool fSlotOp, int nProtective, bool* pfProtectiveHolder);

/** The node settles a house-slot conflict by fee (ATMP's fnSlotYields), so a pending op is not a reason to refuse
 *  outright: an op whose fee beats the pooled ops holding the slot (their fees with descendants, plus relay for ~1 kB)
 *  is built and sent, and the node decides (RefusedByPool surfaces a refusal with its reason). nFee < 0 (a caller with
 *  no fee of its own): any pending op counts. The fees the last call saw stay in g_nSlotFeesSeen for HouseSlotFeeHint,
 *  so a fail-fast can say what fee would displace. */
static thread_local CAmount g_nSlotFeesSeen = 0;

static std::string HouseSlotFeeHint()
{
    if (g_nSlotFeesSeen <= 0)
        return "";
    return strprintf(" To displace it now, send with a fee above %s.",
                     FormatMoney(g_nSlotFeesSeen + ::incrementalRelayFee.GetFee(1000)));
}

/** D-2026-11-11-3: rate ops (POST, SETKEY) take their own slot, not the house slot, so a pooled one never counts
 *  here - the wallet's own POST included (an op may spend its change: they don't conflict).
 *  pwalletOwn is kept for the callers' shape. */
static bool HouseStateChangePending(const CWallet* pwalletOwn, uint32_t nHouseID, CAmount nFee, bool fSlotOp,
                                    bool fProtective)
{
    (void)pwalletOwn;
    std::vector<uint256> vRatePost;
    CAmount nSlotFees = 0;
    g_nSlotFeesSeen = 0;
    bool fProtectiveHolder = false;
    // The node's rule (IsHouseSlotProtective): a protective op doesn't count non-protective holders (it displaces
    // them whatever the fees), and a non-protective op can't displace a protective holder at any fee (no fee hint then).
    if (HouseStateChangePendingExceptRatePosts(nHouseID, vRatePost, &nSlotFees, fSlotOp, fProtective ? 1 : 0,
                                               &fProtectiveHolder)) {
        if (!fProtective && fProtectiveHolder)
            return true;
        g_nSlotFeesSeen = nSlotFees;
        // A fee that beats the slot's holders goes to the node, which decides.
        if (nFee >= 0 && nSlotFees > 0 && nFee > nSlotFees + ::incrementalRelayFee.GetFee(1000))
            return false;
        return true;
    }
    return false;
}

/** fSlotOp: the wallet's op takes nHouseID's slot; false for a reader (DEMAND, CREATE) and for ops that hold nothing
 *  (a TRANSFER). Either way only pooled slot ops count: a reader conflicts with nothing (HouseStateKeysConflict). */
static bool HouseStateChangePendingExceptRatePosts(uint32_t nHouseID, std::vector<uint256>& vRatePost, CAmount* pnSlotFees,
                                                   bool fSlotOp, int nProtective, bool* pfProtectiveHolder)
{
    LOCK2(cs_main, mempool.cs);   // IsHouseSlotProtective reads the tip and a RECLAIM's house
    bool fPending = false;
    HouseStateKeys keysMine;
    if (fSlotOp)
        keysMine.vSlot.push_back(nHouseID);
    else
        keysMine.nStatusReader = nHouseID;
    for (CTxMemPool::txiter mi = mempool.mapTx.begin(); mi != mempool.mapTx.end(); mi++) {
        const CTransaction& mtx = mi->GetTx();
        uint32_t nTheirs = 0;
        // D-2026-11-11-3: a rate op (POST or SETKEY) takes the rate slot, never the house slot. Its POSTs are still
        // listed in vRatePost for callers that want them.
        if (mtx.nVersion == TRANSACTION_HOUSE_VERSION && IsHouseRateOp(mtx.nHouseOp)) {
            if (IsHouseRatePostTx(mtx)) {
                nTheirs = ReadLE32(mtx.vchHousePayload.data());
                if (nTheirs == nHouseID)
                    vRatePost.push_back(mtx.GetHash());
            }
            continue;
        }
        // The node's own list and conflict rule, not a copy: a copy can miss ops (the swap ops, say), and a pooled
        // op it misses slips past every fail-fast, so a netting round would reach the pool to be refused.
        if (nHouseID != 0 && HouseStateKeysConflict(keysMine, GetHouseStateKeys(mtx))) {
            // nProtective 1 (the wallet's op is protective) skips non-protective holders; 0 flags a protective one.
            if (nProtective >= 0) {
                const bool fTheirs = IsHouseSlotProtective(mtx, chainActive.Height() + 1);
                if (nProtective == 1 && !fTheirs)
                    continue;
                if (fTheirs && pfProtectiveHolder)
                    *pfProtectiveHolder = true;
            }
            fPending = true;
            if (!pnSlotFees)
                return true;
            *pnSlotFees += mi->GetModFeesWithDescendants();
        }
    }
    return fPending;
}

/** Pick one holder's UNDEMANDED note coins covering nUnits (pools accept only
 * undemanded notes). Returns the chosen coins + the holder key. */
static bool SelectUndemandedNotes(CWallet* pwallet, uint32_t nHouseID, uint64_t nUnits,
                                  std::vector<WalletNoteCoin>& vSpend, uint64_t& nSpent,
                                  CKey& keyHolder, std::string& strFail)
{
    std::map<std::pair<CKeyID, uint32_t>, std::vector<WalletNoteCoin>> mapByHolder;
    CollectWalletNoteCoins(pwallet, nHouseID, mapByHolder);
    for (const auto& kv : mapByHolder) {
        if (kv.first.second != 0)
            continue;   // demanded notes cannot enter a pool
        uint64_t sum = 0;
        for (const WalletNoteCoin& nc : kv.second) sum += nc.units;
        if (sum < nUnits)
            continue;
        std::vector<WalletNoteCoin> chosen = kv.second;
        std::sort(chosen.begin(), chosen.end(),
            [](const WalletNoteCoin& a, const WalletNoteCoin& b){ return a.units > b.units; });
        vSpend.clear();
        nSpent = 0;
        for (const WalletNoteCoin& nc : chosen) {
            vSpend.push_back(nc);
            nSpent += nc.units;
            if (nSpent >= nUnits) break;
        }
        if (!pwallet->GetKey(CPubKey(vSpend[0].vchHolderPubKey).GetID(), keyHolder)) {
            strFail = "Note holder key missing!";
            return false;
        }
        return true;
    }
    strFail = "No single holder has enough undemanded note units!";
    return false;
}

bool CWallet::CreatePool(std::string& strFail, uint256& txidOut, uint32_t nPoolID, uint32_t nFeeBps, uint64_t nInitNoteUnits, const CAmount& amountInitBtx, const CAmount& nFee)
{
    strFail = "Unknown error!";
    if (!HasWallets()) { strFail = "No active wallet!"; return false; }
    if (nFeeBps < POOL_FEE_BPS_MIN || nFeeBps > POOL_FEE_BPS_MAX) { strFail = "Pool fee out of bounds (1..100 bps)!"; return false; }

    LOCK2(cs_main, cs_wallet);

    // Fail-fast mirrors of the consensus gates (CommitTransaction does not
    // surface an ATMP rejection to the caller).
    if (ppooltree->HavePool(nPoolID)) { strFail = "This house already has its pool (one per house)!"; return false; }
    if (PoolOpPending(nPoolID)) { strFail = "Another pool op for this pool is already pending (one op per pool per block) - retry next block!"; return false; }
    if (HouseStateChangePending(this, nPoolID, nFee, false)) { strFail = "A house/note/deposit op for this house is pending - a status-gated CREATE would brick the template; retry next block!" + HouseSlotFeeHint(); return false; }
    CHouse house;
    if (!phousetree->GetHouse(nPoolID, house)) { strFail = "Unknown house!"; return false; }
    if (HouseEffectiveStatus(house, chainActive.Height() + 1) != HOUSE_STATUS_OPEN) { strFail = "House is not effectively open - cannot charter its pool!"; return false; }
    uint64_t nLpToCreator = 0, nLpSupply0 = 0;
    if (!PoolLpMintInitial(nInitNoteUnits, amountInitBtx, nLpToCreator, nLpSupply0)) {
        strFail = "Seed too small: sqrt(note*btx) must clear the locked liquidity floor!";
        return false;
    }

    // The creator's undemanded notes seed the note side; the creator key
    // receives the LP coin and any note change (the shape pins both outputs
    // to the DECLARED creator pubkey).
    std::vector<WalletNoteCoin> vSpend;
    uint64_t nSpentUnits = 0;
    CKey keyCreator;
    if (!SelectUndemandedNotes(this, nPoolID, nInitNoteUnits, vSpend, nSpentUnits, keyCreator, strFail))
        return false;
    const uint64_t nNoteChange = nSpentUnits - nInitNoteUnits;

    PoolCreate create;
    create.nPoolID = nPoolID;
    create.nFeeBps = nFeeBps;
    create.nInitNoteUnits = nInitNoteUnits;
    create.amountInitBtx = amountInitBtx;
    create.nNoteChangeUnits = nNoteChange;
    create.vchCreatorPubKey = vSpend[0].vchHolderPubKey;

    CMutableTransaction mtx;
    mtx.nVersion = TRANSACTION_POOL_VERSION;
    mtx.nPoolOp = POOL_OP_CREATE;
    mtx.vout.push_back(CTxOut(POOL_DUST_VALUE, PoolEscrowScript(nPoolID)));
    mtx.vout.push_back(CTxOut(amountInitBtx, PoolEscrowScript(nPoolID)));
    mtx.vout.push_back(CTxOut(POOL_DUST_VALUE, PoolScriptForPubKey(create.vchCreatorPubKey)));
    if (nNoteChange > 0)
        mtx.vout.push_back(CTxOut(POOL_DUST_VALUE, PoolScriptForPubKey(create.vchCreatorPubKey)));

    // Fund the BTX side + dusts + fee (the spent note coins' dust becomes fee).
    const CAmount nTarget = amountInitBtx + (CAmount)(2 + (nNoteChange > 0 ? 1 : 0)) * POOL_DUST_VALUE + nFee;
    std::vector<COutput> vCoins;
    AvailableCoins(vCoins, true);
    std::set<CInputCoin> setCoins;
    CAmount nAmountRet = 0;
    if (!SelectCoins(vCoins, nTarget, setCoins, nAmountRet)) { strFail = "Could not fund the pool seed + fee!"; return false; }

    CReserveKey reserveKey(this);
    const CAmount nChange = nAmountRet - nTarget;
    if (nChange > 0) {
        CPubKey vchPubKey;
        if (!reserveKey.GetReservedKey(vchPubKey)) { strFail = "Keypool ran out!"; return false; }
        CTxOut out(nChange, GetScriptForDestination(vchPubKey.GetID()));
        if (!IsDust(out, ::dustRelayFee)) mtx.vout.push_back(out);
    }

    // Finalize ALL inputs BEFORE signing: every pool sighash binds prevouts.
    for (const WalletNoteCoin& nc : vSpend)
        mtx.vin.push_back(CTxIn(nc.outpoint.hash, nc.outpoint.n, CScript()));
    for (const auto& coin : setCoins)
        mtx.vin.push_back(CTxIn(coin.outpoint.hash, coin.outpoint.n, CScript()));

    WriteC1Payload(mtx.vchPoolPayload, create);   // the creator and approvers sign the finished tx
    const uint256 sighash = PoolCreateSigHash(CTransaction(mtx), house.houseID);
    if (!keyCreator.Sign(sighash, create.vchCreatorSig)) { strFail = "Failed to sign as pool creator!"; return false; }
    if (!SignHouseApprovers(this, house, sighash, create.vApproverIndex, create.vApproverSig, strFail))
        return false;

    CDataStream ssPayload(SER_NETWORK, PROTOCOL_VERSION);
    ssPayload << create;
    mtx.vchPoolPayload = std::vector<unsigned char>(ssPayload.begin(), ssPayload.end());

    const CTransaction txToSign = mtx;
    int nIn = 0;
    for (const WalletNoteCoin& nc : vSpend) {
        SignatureData sigdata;
        if (!ProduceSignature(TransactionSignatureCreator(this, &txToSign, nIn, POOL_DUST_VALUE, SIGHASH_ALL), nc.script, sigdata)) {
            strFail = "Signing seed note inputs failed!"; return false;
        }
        UpdateTransaction(mtx, nIn, sigdata);
        nIn++;
    }
    for (const auto& coin : setCoins) {
        SignatureData sigdata;
        if (!ProduceSignature(TransactionSignatureCreator(this, &txToSign, nIn, coin.txout.nValue, SIGHASH_ALL), coin.txout.scriptPubKey, sigdata)) {
            strFail = "Signing pool funding inputs failed!"; return false;
        }
        UpdateTransaction(mtx, nIn, sigdata);
        nIn++;
    }

    CWalletTx walletTx;
    walletTx.fTimeReceivedIsTxTime = true;
    walletTx.fFromMe = true;
    walletTx.BindWallet(this);
    walletTx.SetTx(MakeTransactionRef(std::move(mtx)));
    CValidationState state;
    if (!CommitTransaction(walletTx, reserveKey, g_connman.get(), state)) {
        strFail = "Failed to commit pool create! Reject reason: " + FormatStateMessage(state); return false;
    }
    if (RefusedByPool(this, walletTx, state, strFail))
        return false;
    txidOut = walletTx.tx->GetHash();
    return true;
}

bool CWallet::AddPoolLiquidity(std::string& strFail, uint256& txidOut, uint32_t nPoolID, uint64_t nAddNoteUnits, const CAmount& amountAddBtx, const CAmount& nFee)
{
    strFail = "Unknown error!";
    if (!HasWallets()) { strFail = "No active wallet!"; return false; }

    LOCK2(cs_main, cs_wallet);

    CPool pool;
    if (!ppooltree->GetPool(nPoolID, pool)) { strFail = "Unknown pool!"; return false; }
    if (PoolOpPending(nPoolID)) { strFail = "Another pool op for this pool is already pending (one op per pool per block) - retry next block!"; return false; }
    uint64_t nLpMinted = 0;
    if (!PoolLpMintProportional(nAddNoteUnits, amountAddBtx, pool.nNoteReserve,
            pool.amountBtxReserve, pool.nLpSupply, nLpMinted)) {
        strFail = "Add amounts too small (would mint zero LP units) or out of bounds!";
        return false;
    }

    std::vector<WalletNoteCoin> vSpend;
    uint64_t nSpentUnits = 0;
    CKey keyProvider;
    if (!SelectUndemandedNotes(this, nPoolID, nAddNoteUnits, vSpend, nSpentUnits, keyProvider, strFail))
        return false;
    const uint64_t nNoteChange = nSpentUnits - nAddNoteUnits;

    PoolAddLiq add;
    add.nPoolID = nPoolID;
    add.nPriorNoteReserve = pool.nNoteReserve;
    add.amountPriorBtxReserve = pool.amountBtxReserve;
    add.nPriorLpSupply = pool.nLpSupply;
    add.nAddNoteUnits = nAddNoteUnits;
    add.amountAddBtx = amountAddBtx;
    add.nLpMinted = nLpMinted;
    add.nNoteChangeUnits = nNoteChange;
    add.vchProviderPubKey = vSpend[0].vchHolderPubKey;

    CMutableTransaction mtx;
    mtx.nVersion = TRANSACTION_POOL_VERSION;
    mtx.nPoolOp = POOL_OP_ADD_LIQ;
    mtx.vout.push_back(CTxOut(POOL_DUST_VALUE, PoolEscrowScript(nPoolID)));
    mtx.vout.push_back(CTxOut(pool.amountBtxReserve + amountAddBtx, PoolEscrowScript(nPoolID)));
    mtx.vout.push_back(CTxOut(POOL_DUST_VALUE, PoolScriptForPubKey(add.vchProviderPubKey)));
    if (nNoteChange > 0)
        mtx.vout.push_back(CTxOut(POOL_DUST_VALUE, PoolScriptForPubKey(add.vchProviderPubKey)));

    // The spent custody pair's dust covers the new note-escrow dust; fund the
    // added BTX + LP dust (+ change dust) + fee.
    const CAmount nTarget = amountAddBtx + (CAmount)(1 + (nNoteChange > 0 ? 1 : 0)) * POOL_DUST_VALUE + nFee;
    std::vector<COutput> vCoins;
    AvailableCoins(vCoins, true);
    std::set<CInputCoin> setCoins;
    CAmount nAmountRet = 0;
    if (!SelectCoins(vCoins, nTarget, setCoins, nAmountRet)) { strFail = "Could not fund the liquidity add + fee!"; return false; }

    CReserveKey reserveKey(this);
    const CAmount nChange = nAmountRet - nTarget;
    if (nChange > 0) {
        CPubKey vchPubKey;
        if (!reserveKey.GetReservedKey(vchPubKey)) { strFail = "Keypool ran out!"; return false; }
        CTxOut out(nChange, GetScriptForDestination(vchPubKey.GetID()));
        if (!IsDust(out, ::dustRelayFee)) mtx.vout.push_back(out);
    }

    // vin[0/1] = THE canonical custody pair (no scriptSig - open-at-script,
    // guarded by tags), then the provider's notes, then funding. Inputs are
    // final BEFORE the payload signature (prevouts-bound).
    mtx.vin.push_back(CTxIn(pool.outNote, CScript()));
    mtx.vin.push_back(CTxIn(pool.outBtx, CScript()));
    for (const WalletNoteCoin& nc : vSpend)
        mtx.vin.push_back(CTxIn(nc.outpoint.hash, nc.outpoint.n, CScript()));
    for (const auto& coin : setCoins)
        mtx.vin.push_back(CTxIn(coin.outpoint.hash, coin.outpoint.n, CScript()));

    WriteC1Payload(mtx.vchPoolPayload, add);   // signed over the finished tx
    if (!keyProvider.Sign(PoolAddLiqSigHash(CTransaction(mtx)),
            add.vchProviderSig)) {
        strFail = "Failed to sign liquidity add!"; return false;
    }
    CDataStream ssPayload(SER_NETWORK, PROTOCOL_VERSION);
    ssPayload << add;
    mtx.vchPoolPayload = std::vector<unsigned char>(ssPayload.begin(), ssPayload.end());

    const CTransaction txToSign = mtx;
    int nIn = 2;   // custody pair needs no signatures
    for (const WalletNoteCoin& nc : vSpend) {
        SignatureData sigdata;
        if (!ProduceSignature(TransactionSignatureCreator(this, &txToSign, nIn, POOL_DUST_VALUE, SIGHASH_ALL), nc.script, sigdata)) {
            strFail = "Signing note inputs failed!"; return false;
        }
        UpdateTransaction(mtx, nIn, sigdata);
        nIn++;
    }
    for (const auto& coin : setCoins) {
        SignatureData sigdata;
        if (!ProduceSignature(TransactionSignatureCreator(this, &txToSign, nIn, coin.txout.nValue, SIGHASH_ALL), coin.txout.scriptPubKey, sigdata)) {
            strFail = "Signing funding inputs failed!"; return false;
        }
        UpdateTransaction(mtx, nIn, sigdata);
        nIn++;
    }

    CWalletTx walletTx;
    walletTx.fTimeReceivedIsTxTime = true;
    walletTx.fFromMe = true;
    walletTx.BindWallet(this);
    walletTx.SetTx(MakeTransactionRef(std::move(mtx)));
    CValidationState state;
    if (!CommitTransaction(walletTx, reserveKey, g_connman.get(), state)) {
        strFail = "Failed to commit liquidity add! Reject reason: " + FormatStateMessage(state); return false;
    }
    if (RefusedByPool(this, walletTx, state, strFail))
        return false;
    txidOut = walletTx.tx->GetHash();
    return true;
}

bool CWallet::RemovePoolLiquidity(std::string& strFail, uint256& txidOut, uint32_t nPoolID, uint64_t nBurnLp, const CAmount& nFee)
{
    strFail = "Unknown error!";
    if (!HasWallets()) { strFail = "No active wallet!"; return false; }

    LOCK2(cs_main, cs_wallet);

    CPool pool;
    if (!ppooltree->GetPool(nPoolID, pool)) { strFail = "Unknown pool!"; return false; }
    if (PoolOpPending(nPoolID)) { strFail = "Another pool op for this pool is already pending (one op per pool per block) - retry next block!"; return false; }
    uint64_t nNoteOut = 0;
    CAmount amountBtxOut = 0;
    if (!PoolLpRedeemAmounts(nBurnLp, pool.nNoteReserve, pool.amountBtxReserve, pool.nLpSupply,
            nNoteOut, amountBtxOut)) {
        strFail = "Burn refused: too small (dust payout), or it would breach the locked liquidity floor!";
        return false;
    }

    // One holder's LP coins covering the burn (whole coins; change re-issued).
    std::map<CKeyID, std::vector<WalletLpCoin>> mapByHolder;
    CollectWalletLpCoins(this, nPoolID, mapByHolder);
    std::vector<WalletLpCoin> vSpend;
    uint64_t nSpentLp = 0;
    CKey keyProvider;
    bool fFound = false;
    for (const auto& kv : mapByHolder) {
        uint64_t sum = 0;
        for (const WalletLpCoin& lc : kv.second) sum += lc.units;
        if (sum < nBurnLp)
            continue;
        std::vector<WalletLpCoin> chosen = kv.second;
        std::sort(chosen.begin(), chosen.end(),
            [](const WalletLpCoin& a, const WalletLpCoin& b){ return a.units > b.units; });
        vSpend.clear();
        nSpentLp = 0;
        for (const WalletLpCoin& lc : chosen) {
            vSpend.push_back(lc);
            nSpentLp += lc.units;
            if (nSpentLp >= nBurnLp) break;
        }
        if (vSpend.size() > MAX_POOL_LP_INPUTS) { strFail = "Too many LP coins for one remove!"; return false; }
        if (!GetKey(kv.first, keyProvider)) { strFail = "LP holder key missing!"; return false; }
        fFound = true;
        break;
    }
    if (!fFound) { strFail = "No single holder has enough LP units!"; return false; }
    const uint64_t nLpChange = nSpentLp - nBurnLp;

    PoolRemoveLiq rem;
    rem.nPoolID = nPoolID;
    rem.nPriorNoteReserve = pool.nNoteReserve;
    rem.amountPriorBtxReserve = pool.amountBtxReserve;
    rem.nPriorLpSupply = pool.nLpSupply;
    rem.nBurnLp = nBurnLp;
    rem.nNoteOut = nNoteOut;
    rem.amountBtxOut = amountBtxOut;
    rem.nLpChangeUnits = nLpChange;
    rem.vchProviderPubKey = vSpend[0].vchHolderPubKey;

    CMutableTransaction mtx;
    mtx.nVersion = TRANSACTION_POOL_VERSION;
    mtx.nPoolOp = POOL_OP_REMOVE_LIQ;
    mtx.vout.push_back(CTxOut(POOL_DUST_VALUE, PoolEscrowScript(nPoolID)));
    mtx.vout.push_back(CTxOut(pool.amountBtxReserve - amountBtxOut, PoolEscrowScript(nPoolID)));
    // Zero-side companion: a payout side that floored to 0 is OMITTED (this matches
    // the consensus variable packing [note?, BTX?, LP-change?]). A full-position
    // burn in a swap-skewed pool can zero one side; the forgone dust stays in the
    // reserve for RETIRE to sweep.
    if (nNoteOut > 0)
        mtx.vout.push_back(CTxOut(POOL_DUST_VALUE, PoolScriptForPubKey(rem.vchProviderPubKey)));
    // A sub-dust BTX payout is topped up to dust from this wallet's coins (consensus takes at least the amount;
    // S1X-51's REMOVE_LIQ site), so the remove stays standard
    CAmount amountBtxTopUp = 0;
    if (amountBtxOut > 0) {
        CTxOut outBtx(amountBtxOut, PoolScriptForPubKey(rem.vchProviderPubKey));
        outBtx.nValue = std::max(amountBtxOut, GetDustThreshold(outBtx, ::dustRelayFee));
        amountBtxTopUp = outBtx.nValue - amountBtxOut;
        mtx.vout.push_back(outBtx);
    }
    if (nLpChange > 0)
        mtx.vout.push_back(CTxOut(POOL_DUST_VALUE, PoolScriptForPubKey(rem.vchProviderPubKey)));

    // Fund the payout/change dusts + fee (the burned LP coins' dust helps but
    // is not counted - it becomes extra fee headroom). Only the note payout and
    // LP change are wallet-funded dusts; the BTX payout comes from the custody coin.
    const CAmount nTarget = (CAmount)((nNoteOut > 0 ? 1 : 0) + (nLpChange > 0 ? 1 : 0)) * POOL_DUST_VALUE + amountBtxTopUp + nFee;
    std::vector<COutput> vCoins;
    AvailableCoins(vCoins, true);
    std::set<CInputCoin> setCoins;
    CAmount nAmountRet = 0;
    if (!SelectCoins(vCoins, nTarget, setCoins, nAmountRet)) { strFail = "Could not fund the remove + fee!"; return false; }

    CReserveKey reserveKey(this);
    const CAmount nChange = nAmountRet - nTarget;
    if (nChange > 0) {
        CPubKey vchPubKey;
        if (!reserveKey.GetReservedKey(vchPubKey)) { strFail = "Keypool ran out!"; return false; }
        CTxOut out(nChange, GetScriptForDestination(vchPubKey.GetID()));
        if (!IsDust(out, ::dustRelayFee)) mtx.vout.push_back(out);
    }

    mtx.vin.push_back(CTxIn(pool.outNote, CScript()));
    mtx.vin.push_back(CTxIn(pool.outBtx, CScript()));
    for (const WalletLpCoin& lc : vSpend)
        mtx.vin.push_back(CTxIn(lc.outpoint.hash, lc.outpoint.n, CScript()));
    for (const auto& coin : setCoins)
        mtx.vin.push_back(CTxIn(coin.outpoint.hash, coin.outpoint.n, CScript()));

    WriteC1Payload(mtx.vchPoolPayload, rem);   // signed over the finished tx
    if (!keyProvider.Sign(PoolRemoveLiqSigHash(CTransaction(mtx)),
            rem.vchProviderSig)) {
        strFail = "Failed to sign liquidity remove!"; return false;
    }
    CDataStream ssPayload(SER_NETWORK, PROTOCOL_VERSION);
    ssPayload << rem;
    mtx.vchPoolPayload = std::vector<unsigned char>(ssPayload.begin(), ssPayload.end());

    const CTransaction txToSign = mtx;
    int nIn = 2;
    for (const WalletLpCoin& lc : vSpend) {
        SignatureData sigdata;
        if (!ProduceSignature(TransactionSignatureCreator(this, &txToSign, nIn, POOL_DUST_VALUE, SIGHASH_ALL), lc.script, sigdata)) {
            strFail = "Signing LP inputs failed!"; return false;
        }
        UpdateTransaction(mtx, nIn, sigdata);
        nIn++;
    }
    for (const auto& coin : setCoins) {
        SignatureData sigdata;
        if (!ProduceSignature(TransactionSignatureCreator(this, &txToSign, nIn, coin.txout.nValue, SIGHASH_ALL), coin.txout.scriptPubKey, sigdata)) {
            strFail = "Signing funding inputs failed!"; return false;
        }
        UpdateTransaction(mtx, nIn, sigdata);
        nIn++;
    }

    CWalletTx walletTx;
    walletTx.fTimeReceivedIsTxTime = true;
    walletTx.fFromMe = true;
    walletTx.BindWallet(this);
    walletTx.SetTx(MakeTransactionRef(std::move(mtx)));
    CValidationState state;
    if (!CommitTransaction(walletTx, reserveKey, g_connman.get(), state)) {
        strFail = "Failed to commit liquidity remove! Reject reason: " + FormatStateMessage(state); return false;
    }
    if (RefusedByPool(this, walletTx, state, strFail))
        return false;
    txidOut = walletTx.tx->GetHash();
    return true;
}

bool CWallet::RetirePool(std::string& strFail, uint256& txidOut, uint32_t nPoolID, const CAmount& nFee)
{
    strFail = "Unknown error!";
    if (!HasWallets()) { strFail = "No active wallet!"; return false; }

    LOCK2(cs_main, cs_wallet);

    // Fail-fast mirrors of the consensus gates.
    CPool pool;
    if (!ppooltree->GetPool(nPoolID, pool)) { strFail = "Unknown pool!"; return false; }
    if (PoolOpPending(nPoolID)) { strFail = "Another pool op for this pool is already pending (one op per pool per block) - retry next block!"; return false; }
    if (HouseStateChangePending(this, nPoolID, nFee)) { strFail = "A house/note/deposit op for this house is pending (RETIRE burns units - one house change per block); retry next block!" + HouseSlotFeeHint(); return false; }
    if (pool.nLpSupply != POOL_MIN_LIQUIDITY) { strFail = "Pool is not at the locked floor: remove ALL issued LP first (only the never-issued floor may remain)!"; return false; }
    CHouse house;
    if (!phousetree->GetHouse(nPoolID, house)) { strFail = "Unknown house!"; return false; }
    if (house.nMintedUnits < pool.nNoteReserve) { strFail = "House minted units are below the pool residual - cannot burn!"; return false; }
    if (house.vchRedemptionDestPK.empty()) { strFail = "House has no redemption destination key!"; return false; }

    const int nNextHeight = chainActive.Height() + 1;
    const char chEff = HouseEffectiveStatus(house, nNextHeight);

    PoolRetire ret;
    ret.nPoolID = nPoolID;
    ret.nPriorNoteReserve = pool.nNoteReserve;
    ret.amountPriorBtxReserve = pool.amountBtxReserve;
    ret.nPriorLpSupply = pool.nLpSupply;
    ret.nFeeBps = pool.nFeeBps;
    ret.nCreateHeight = pool.nCreateHeight;

    CMutableTransaction mtx;
    mtx.nVersion = TRANSACTION_POOL_VERSION;
    mtx.nPoolOp = POOL_OP_RETIRE;
    // vout[0]: the forced floor-BTX payout to P2PKH(vchRedemptionDestPK), value ==
    // Y (the custody BTX coin funds it exactly; the note-side dust becomes fee).
    mtx.vout.push_back(CTxOut(pool.amountBtxReserve, PoolScriptForPubKey(house.vchRedemptionDestPK)));

    // vout[0] is value-pinned to the whole custody BTX value, so the fee MUST come
    // from an added plain input (the note-side dust helps but is not counted).
    const CAmount nTarget = nFee;
    std::vector<COutput> vCoins;
    AvailableCoins(vCoins, true);
    std::set<CInputCoin> setCoins;
    CAmount nAmountRet = 0;
    if (!SelectCoins(vCoins, nTarget, setCoins, nAmountRet)) { strFail = "Could not fund the retire fee!"; return false; }

    CReserveKey reserveKey(this);
    const CAmount nChange = nAmountRet - nTarget;
    if (nChange > 0) {
        CPubKey vchPubKey;
        if (!reserveKey.GetReservedKey(vchPubKey)) { strFail = "Keypool ran out!"; return false; }
        CTxOut out(nChange, GetScriptForDestination(vchPubKey.GetID()));
        if (!IsDust(out, ::dustRelayFee)) mtx.vout.push_back(out);
    }

    // vin[0/1] = THE canonical custody pair (open-at-script; guarded by tags),
    // then plain funding. Inputs final BEFORE the payload signature (prevouts-bound).
    mtx.vin.push_back(CTxIn(pool.outNote, CScript()));
    mtx.vin.push_back(CTxIn(pool.outBtx, CScript()));
    for (const auto& coin : setCoins)
        mtx.vin.push_back(CTxIn(coin.outpoint.hash, coin.outpoint.n, CScript()));

    // Auth: a single non-settled partner triggers when the house is effectively
    // Insolvent (the liveness path - no M-of-N assembly required); otherwise the
    // charter M-of-N approves (valid at any status).
    WriteC1Payload(mtx.vchPoolPayload, ret);   // signed over the finished tx
    const uint256 sighash = PoolRetireSigHash(CTransaction(mtx), house.houseID);
    if (chEff == HOUSE_STATUS_INSOLVENT) {
        bool fSigned = false;
        for (size_t j = 0; j < house.vPartner.size(); j++) {
            if (house.vPartner[j].status == HOUSE_PARTNER_SETTLED)
                continue;
            CKey keyPartner;
            if (!GetKey(CPubKey(house.vPartner[j].vchPubKey).GetID(), keyPartner))
                continue;
            if (!keyPartner.Sign(sighash, ret.vchTriggerSig))
                continue;
            ret.nTriggerPartnerIndex = (uint32_t)j;
            fSigned = true;
            break;
        }
        if (!fSigned) { strFail = "No non-settled partner key in this wallet to trigger the insolvency retire!"; return false; }
    } else {
        if (!SignHouseApprovers(this, house, sighash, ret.vApproverIndex, ret.vApproverSig, strFail))
            return false;
    }

    CDataStream ssPayload(SER_NETWORK, PROTOCOL_VERSION);
    ssPayload << ret;
    mtx.vchPoolPayload = std::vector<unsigned char>(ssPayload.begin(), ssPayload.end());

    const CTransaction txToSign = mtx;
    int nIn = 2;   // custody pair needs no signatures
    for (const auto& coin : setCoins) {
        SignatureData sigdata;
        if (!ProduceSignature(TransactionSignatureCreator(this, &txToSign, nIn, coin.txout.nValue, SIGHASH_ALL), coin.txout.scriptPubKey, sigdata)) {
            strFail = "Signing funding inputs failed!"; return false;
        }
        UpdateTransaction(mtx, nIn, sigdata);
        nIn++;
    }

    CWalletTx walletTx;
    walletTx.fTimeReceivedIsTxTime = true;
    walletTx.fFromMe = true;
    walletTx.BindWallet(this);
    walletTx.SetTx(MakeTransactionRef(std::move(mtx)));
    CValidationState state;
    if (!CommitTransaction(walletTx, reserveKey, g_connman.get(), state)) {
        strFail = "Failed to commit pool retire! Reject reason: " + FormatStateMessage(state); return false;
    }
    if (RefusedByPool(this, walletTx, state, strFail))
        return false;
    txidOut = walletTx.tx->GetHash();
    return true;
}

bool CWallet::SwapNote(std::string& strFail, uint256& txidOut, uint32_t nPoolID, bool fNoteToBtx, uint64_t nAmountIn, uint64_t nMinOut, const CAmount& nFee)
{
    strFail = "Unknown error!";
    if (!HasWallets()) { strFail = "No active wallet!"; return false; }

    LOCK2(cs_main, cs_wallet);

    CPool pool;
    if (!ppooltree->GetPool(nPoolID, pool)) { strFail = "Unknown pool!"; return false; }
    if (PoolOpPending(nPoolID)) { strFail = "Another pool op for this pool is already pending (one op per pool per block) - retry next block!"; return false; }
    uint64_t nAmountOut = 0;
    const bool fQuote = fNoteToBtx
        ? PoolSwapOut(nAmountIn, pool.nNoteReserve, (uint64_t)pool.amountBtxReserve, pool.nFeeBps, nAmountOut)
        : PoolSwapOut(nAmountIn, (uint64_t)pool.amountBtxReserve, pool.nNoteReserve, pool.nFeeBps, nAmountOut);
    if (!fQuote) { strFail = "Swap refused: amount too small or would drain the pool!"; return false; }
    if (nAmountOut < nMinOut) { strFail = "Price moved: the quoted out-amount is below your minimum!"; return false; }

    PoolSwap swap;
    swap.nPoolID = nPoolID;
    swap.nPriorNoteReserve = pool.nNoteReserve;
    swap.amountPriorBtxReserve = pool.amountBtxReserve;
    swap.nPriorLpSupply = pool.nLpSupply;
    swap.nDirection = fNoteToBtx ? POOL_SWAP_NOTE_TO_BTX : POOL_SWAP_BTX_TO_NOTE;
    swap.nAmountIn = nAmountIn;
    swap.nMinOut = nMinOut;
    swap.nAmountOut = nAmountOut;
    swap.nNoteChangeUnits = 0;

    std::vector<WalletNoteCoin> vSpendNotes;
    CKey keyTrader;
    CAmount nTarget = 0;

    CMutableTransaction mtx;
    mtx.nVersion = TRANSACTION_POOL_VERSION;
    mtx.nPoolOp = POOL_OP_SWAP;
    mtx.vout.push_back(CTxOut(POOL_DUST_VALUE, PoolEscrowScript(nPoolID)));

    if (fNoteToBtx) {
        uint64_t nSpentUnits = 0;
        if (!SelectUndemandedNotes(this, nPoolID, nAmountIn, vSpendNotes, nSpentUnits, keyTrader, strFail))
            return false;
        swap.nNoteChangeUnits = nSpentUnits - nAmountIn;
        swap.vchTraderPubKey = vSpendNotes[0].vchHolderPubKey;
        mtx.vout.push_back(CTxOut(pool.amountBtxReserve - (CAmount)nAmountOut, PoolEscrowScript(nPoolID)));
        mtx.vout.push_back(CTxOut((CAmount)nAmountOut, PoolScriptForPubKey(swap.vchTraderPubKey)));
        if (swap.nNoteChangeUnits > 0)
            mtx.vout.push_back(CTxOut(POOL_DUST_VALUE, PoolScriptForPubKey(swap.vchTraderPubKey)));
        nTarget = (CAmount)(swap.nNoteChangeUnits > 0 ? 1 : 0) * POOL_DUST_VALUE + nFee;
    } else {
        // Fresh key receives the note payout; the trader funds with plain sats.
        CPubKey pubTrader;
        if (!GetKeyFromPool(pubTrader)) { strFail = "Keypool ran out!"; return false; }
        if (!GetKey(pubTrader.GetID(), keyTrader)) { strFail = "Trader key missing!"; return false; }
        swap.vchTraderPubKey = std::vector<unsigned char>(pubTrader.begin(), pubTrader.end());
        mtx.vout.push_back(CTxOut(pool.amountBtxReserve + (CAmount)nAmountIn, PoolEscrowScript(nPoolID)));
        mtx.vout.push_back(CTxOut(POOL_DUST_VALUE, PoolScriptForPubKey(swap.vchTraderPubKey)));
        nTarget = (CAmount)nAmountIn + POOL_DUST_VALUE + nFee;
    }

    std::vector<COutput> vCoins;
    AvailableCoins(vCoins, true);
    std::set<CInputCoin> setCoins;
    CAmount nAmountRet = 0;
    if (nTarget > 0 && !SelectCoins(vCoins, nTarget, setCoins, nAmountRet)) { strFail = "Could not fund the swap + fee!"; return false; }

    CReserveKey reserveKey(this);
    const CAmount nChange = nAmountRet - nTarget;
    if (nChange > 0) {
        CPubKey vchPubKey;
        if (!reserveKey.GetReservedKey(vchPubKey)) { strFail = "Keypool ran out!"; return false; }
        CTxOut out(nChange, GetScriptForDestination(vchPubKey.GetID()));
        if (!IsDust(out, ::dustRelayFee)) mtx.vout.push_back(out);
    }

    mtx.vin.push_back(CTxIn(pool.outNote, CScript()));
    mtx.vin.push_back(CTxIn(pool.outBtx, CScript()));
    for (const WalletNoteCoin& nc : vSpendNotes)
        mtx.vin.push_back(CTxIn(nc.outpoint.hash, nc.outpoint.n, CScript()));
    for (const auto& coin : setCoins)
        mtx.vin.push_back(CTxIn(coin.outpoint.hash, coin.outpoint.n, CScript()));

    WriteC1Payload(mtx.vchPoolPayload, swap);   // signed over the finished tx
    if (!keyTrader.Sign(PoolSwapSigHash(CTransaction(mtx)),
            swap.vchTraderSig)) {
        strFail = "Failed to sign swap!"; return false;
    }
    CDataStream ssPayload(SER_NETWORK, PROTOCOL_VERSION);
    ssPayload << swap;
    mtx.vchPoolPayload = std::vector<unsigned char>(ssPayload.begin(), ssPayload.end());

    const CTransaction txToSign = mtx;
    int nIn = 2;
    for (const WalletNoteCoin& nc : vSpendNotes) {
        SignatureData sigdata;
        if (!ProduceSignature(TransactionSignatureCreator(this, &txToSign, nIn, POOL_DUST_VALUE, SIGHASH_ALL), nc.script, sigdata)) {
            strFail = "Signing note inputs failed!"; return false;
        }
        UpdateTransaction(mtx, nIn, sigdata);
        nIn++;
    }
    for (const auto& coin : setCoins) {
        SignatureData sigdata;
        if (!ProduceSignature(TransactionSignatureCreator(this, &txToSign, nIn, coin.txout.nValue, SIGHASH_ALL), coin.txout.scriptPubKey, sigdata)) {
            strFail = "Signing funding inputs failed!"; return false;
        }
        UpdateTransaction(mtx, nIn, sigdata);
        nIn++;
    }

    CWalletTx walletTx;
    walletTx.fTimeReceivedIsTxTime = true;
    walletTx.fFromMe = true;
    walletTx.BindWallet(this);
    walletTx.SetTx(MakeTransactionRef(std::move(mtx)));
    CValidationState state;
    if (!CommitTransaction(walletTx, reserveKey, g_connman.get(), state)) {
        strFail = "Failed to commit swap! Reject reason: " + FormatStateMessage(state); return false;
    }
    if (RefusedByPool(this, walletTx, state, strFail))
        return false;
    txidOut = walletTx.tx->GetHash();
    return true;
}

// ---------------------------------------------------------------------------
// Settlement ceremony. Wallet protocol, not consensus.

/** Sign the shared digest with this wallet's ACTIVE approver keys for `house`,
 * ascending indices, stopping at exactly thresholdM (VerifyHouseApprovers
 * demands exactly M). */
static bool SignSettleApprovers(CWallet* pwallet, const CHouse& house, const uint256& sighash,
                                std::vector<uint32_t>& vIdx,
                                std::vector<std::vector<unsigned char>>& vSig, std::string& strFail)
{
    for (size_t i = 0; i < house.vPartner.size() && vIdx.size() < house.nThresholdM; i++) {
        const HousePartner& p = house.vPartner[i];
        if (p.status != HOUSE_PARTNER_ACTIVE)
            continue;
        CKey key;
        if (!pwallet->GetKey(CPubKey(p.vchPubKey).GetID(), key))
            continue;
        std::vector<unsigned char> sig;
        if (!key.Sign(sighash, sig))
            continue;
        vIdx.push_back((uint32_t)i);
        vSig.push_back(sig);
    }
    if (vIdx.size() < house.nThresholdM) {
        strFail = strprintf("This wallet holds only %u of the %u approver keys house %u requires!",
                            (unsigned)vIdx.size(), house.nThresholdM, house.nHouseID);
        return false;
    }
    return true;
}

/** Advisory pre-flight shared by the ceremony steps: both houses exist,
 * par-eligible, cadence-clear, and no pooled house-slot op touches either
 * (the connect-time checks are the real gate; failing fast here beats an
 * opaque CommitTransaction reject). */
static bool SettlePreflight(uint32_t nA, uint32_t nB, CHouse& houseA, CHouse& houseB, std::string& strFail)
{
    if (!phousetree->GetHouse(nA, houseA) || !phousetree->GetHouse(nB, houseB)) {
        strFail = "Unknown house!"; return false;
    }
    const int nHeight = chainActive.Height();
    if (!GoldParEligible(houseA, nHeight) || !GoldParEligible(houseB, nHeight)) {
        strFail = "A house is not par-eligible (must be Open, at/above the reserve floor, and attested within one cadence)!";
        return false;
    }
    const uint32_t nSettleCadence = Params().GetConsensus().nSettleCadence;
    for (const CHouse* h : {&houseA, &houseB}) {
        if (h->nLastSettleHeight != 0 && (uint32_t)nHeight < h->nLastSettleHeight + nSettleCadence) {
            strFail = strprintf("House %u settled at height %u - cadence window (%u blocks) not yet open!",
                                h->nHouseID, h->nLastSettleHeight, nSettleCadence);
            return false;
        }
    }
    if (HouseStateChangePending(nullptr, nA) || HouseStateChangePending(nullptr, nB)) {
        strFail = "A house-state-changing op for one of these houses is already pending - retry next block!" + HouseSlotFeeHint();
        return false;
    }
    return true;
}

/** A displaced/evicted settle (ATTEST-displaces at ATMP, the staleness sweep)
 * is re-signable by design - but the completer's wallet still holds the
 * unbroadcast copy, which encumbers the presented bundle coins until it is
 * abandoned. Free them: abandon any of OUR unconfirmed v16 txs touching either
 * house that is no longer in the mempool. (The responder never commits its
 * half, so only the completer's wallet needs this.) */
static void AbandonDisplacedSettles(CWallet* pwallet, uint32_t nHouseA, uint32_t nHouseB)
{
    std::vector<uint256> vAbandon;
    for (auto& entry : pwallet->mapWallet) {
        CWalletTx& wtx = entry.second;
        if (wtx.tx->nVersion != TRANSACTION_SETTLE_VERSION)
            continue;
        // Resync the cached mempool flag from the POOL ITSELF before trusting
        // it: removal notifications are scheduler-async (and CONFLICT/BLOCK
        // reasons never arrive at all), so a displaced settle can carry a
        // stale fInMempool == true - which would also wedge the
        // AbandonTransaction below via its own InMempool() guard.
        {
            LOCK(mempool.cs);
            wtx.fInMempool = mempool.exists(entry.first);
        }
        if (wtx.GetDepthInMainChain() != 0 || wtx.InMempool() || wtx.isAbandoned())
            continue;
        std::vector<uint32_t> vTheirs;
        SettleSlotHouses(*wtx.tx, vTheirs);
        for (const uint32_t nTheirs : vTheirs) {
            if (nTheirs == nHouseA || nTheirs == nHouseB) {
                vAbandon.push_back(entry.first);
                break;
            }
        }
    }
    for (const uint256& txid : vAbandon) {
        LogPrintf("%s: abandoning displaced settle %s\n", __func__, txid.ToString());
        pwallet->AbandonTransaction(txid);
    }
}

/** The proposal this wallet last issued on a presenting key, kept in the address book under that key, so
 *  completesettle signs only the exchange it proposed. */
static const char* const SETTLE_PROPOSAL_DESTDATA = "fbsettleprop";

bool CWallet::ProposeSettle(std::string& strFail, std::string& strHexOut, uint256& txidConsolidate,
                            uint32_t nOwnHouseID, uint32_t nCounterpartyHouseID,
                            uint64_t nMaxUnits, uint32_t nExpiryBlocks, const CAmount& nFee)
{
    strFail = "Unknown error!";
    strHexOut.clear();
    txidConsolidate.SetNull();
    if (!HasWallets()) { strFail = "No active wallet!"; return false; }
    if (nOwnHouseID == nCounterpartyHouseID) { strFail = "A house cannot settle with itself!"; return false; }
    if (nExpiryBlocks == 0 || nExpiryBlocks > SETTLE_MAX_EXPIRY_BLOCKS) {
        strFail = strprintf("The proposal must expire within 1 to %u blocks!", SETTLE_MAX_EXPIRY_BLOCKS); return false;
    }

    LOCK2(cs_main, cs_wallet);

    CHouse houseOwn, houseCtpy;
    if (!SettlePreflight(nOwnHouseID, nCounterpartyHouseID, houseOwn, houseCtpy, strFail))
        return false;
    AbandonDisplacedSettles(this, nOwnHouseID, nCounterpartyHouseID);

    // What we present: COUNTERPARTY-issued paper this wallet holds, on ONE key
    // (the v16 input rule). Prefer an exact-match key when a cap is given;
    // split/merge via TransferNote otherwise and report the consolidation.
    std::map<std::pair<CKeyID, uint32_t>, std::vector<WalletNoteCoin>> mapByHolder;
    CollectWalletNoteCoins(this, nCounterpartyHouseID, mapByHolder, false, true);   // a slot op
    const std::vector<WalletNoteCoin>* pBest = nullptr;
    uint64_t nBestUnits = 0;
    const std::vector<WalletNoteCoin>* pExact = nullptr;
    for (const auto& kv : mapByHolder) {
        if (kv.first.second != 0)
            continue;   // demanded notes cannot be presented
        uint64_t nTotal = 0;
        for (const WalletNoteCoin& c : kv.second)
            nTotal += c.units;
        if (nTotal == 0)
            continue;
        if (nMaxUnits > 0 && nTotal == nMaxUnits)
            pExact = &kv.second;
        if (nTotal > nBestUnits) { nBestUnits = nTotal; pBest = &kv.second; }
    }
    if (!pBest) { strFail = strprintf("No presentable (undemanded) notes of house %u held!", nCounterpartyHouseID); return false; }

    const std::vector<WalletNoteCoin>* pUse = pBest;
    uint64_t nUseUnits = nBestUnits;
    if (nMaxUnits > 0) {
        if (pExact) {
            pUse = pExact;
            nUseUnits = nMaxUnits;
        } else if (nBestUnits > nMaxUnits) {
            // Exact split: TransferNote sends EXACTLY nMaxUnits to a fresh key
            // (change returns to the source holder). Re-run once confirmed.
            CPubKey pubFresh;
            if (!GetKeyFromPool(pubFresh)) { strFail = "Keypool ran out!"; return false; }
            if (!TransferNote(strFail, txidConsolidate, nCounterpartyHouseID, nMaxUnits, nFee,
                              GetScriptForDestination(pubFresh.GetID())))
                return false;
            strFail = "Consolidating an exact-sum bundle - re-run proposesettle once the split confirms.";
            return false;
        }   // else: best-effort under the cap - present the largest key as-is
    }
    if (pUse->size() > SETTLE_MAX_BUNDLE_INPUTS) {
        // Merge the key's fragments into one coin (self-transfer of the full
        // holding re-issues it as a single note coin). Re-run once confirmed.
        if (!TransferNote(strFail, txidConsolidate, nCounterpartyHouseID, nUseUnits, nFee,
                          (*pUse)[0].script))
            return false;
        strFail = "Merging a fragmented bundle - re-run proposesettle once the merge confirms.";
        return false;
    }

    SettleProposalV1 prop;
    prop.nHouseInitiator = nOwnHouseID;
    prop.nHouseCounterparty = nCounterpartyHouseID;
    prop.nUnitsPresented = nUseUnits;
    prop.vchPresentKey = (*pUse)[0].vchHolderPubKey;
    for (const WalletNoteCoin& c : *pUse)
        prop.vBundle.push_back(c.outpoint);
    prop.nExpiryHeight = (uint32_t)chainActive.Height() + nExpiryBlocks;

    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << prop;
    strHexOut = HexStr(ss.begin(), ss.end());
    // Remembered under the presenting key; completesettle compares the responder's exchange with it. The newest
    // proposal on a key replaces the last (the address book's in-memory insert keeps an existing value, so erase first).
    const CKeyID keyPresent = CPubKey(prop.vchPresentKey).GetID();
    EraseDestData(keyPresent, SETTLE_PROPOSAL_DESTDATA);
    if (!AddDestData(keyPresent, SETTLE_PROPOSAL_DESTDATA, strHexOut)) {
        strFail = "Could not record the proposal in the wallet!";
        strHexOut.clear();
        return false;
    }
    return true;
}

bool CWallet::SignSettle(std::string& strFail, std::string& strHexTxOut,
                         const std::string& strHexProposal, const CAmount& nFee)
{
    strFail = "Unknown error!";
    strHexTxOut.clear();
    if (!HasWallets()) { strFail = "No active wallet!"; return false; }

    SettleProposalV1 prop;
    if (!IsHex(strHexProposal)) { strFail = "Proposal is not hex!"; return false; }
    try {
        std::vector<unsigned char> vch = ParseHex(strHexProposal);
        CDataStream ss(vch, SER_NETWORK, PROTOCOL_VERSION);
        ss >> prop;
        if (!ss.empty()) { strFail = "Trailing bytes in proposal!"; return false; }
    } catch (const std::exception&) { strFail = "Undecodable proposal!"; return false; }
    if (prop.nVersion != 1) { strFail = "Unknown proposal version!"; return false; }
    if (prop.vBundle.empty() || prop.vBundle.size() > SETTLE_MAX_BUNDLE_INPUTS ||
            prop.nUnitsPresented == 0) { strFail = "Malformed proposal!"; return false; }

    LOCK2(cs_main, cs_wallet);

    // We are the responder: prop.nHouseCounterparty is OUR house; the paper the
    // initiator presents is OUR issue, held on the initiator's presentment key.
    const uint32_t nOwn = prop.nHouseCounterparty;
    const uint32_t nCtpy = prop.nHouseInitiator;
    CHouse houseOwn, houseCtpy;
    if (!SettlePreflight(nOwn, nCtpy, houseOwn, houseCtpy, strFail))
        return false;
    AbandonDisplacedSettles(this, nOwn, nCtpy);
    if (prop.nExpiryHeight != 0 && (uint32_t)chainActive.Height() >= prop.nExpiryHeight) {
        strFail = "Proposal expired!"; return false;
    }
    // The proposal passes through the initiator's hands, and consensus takes expiry 0 as none: an open-ended or far
    // expiry would let the initiator broadcast whenever the residual suits it, while both houses' priors hold. The
    // option within the cap is the accepted residual of any last-signer broadcast.
    if (prop.nExpiryHeight == 0 || prop.nExpiryHeight > (uint32_t)chainActive.Height() + SETTLE_MAX_EXPIRY_BLOCKS) {
        strFail = strprintf("The proposal must expire within %u blocks (expiry height %u, tip %u) - ask for a fresh "
                            "proposesettle!", SETTLE_MAX_EXPIRY_BLOCKS, prop.nExpiryHeight, chainActive.Height());
        return false;
    }

    // Verify the initiator's bundle against confirmed state: our issue, pure
    // fNote, undemanded, on the declared key, exact sum.
    const CScript scriptTheirs = NoteScriptForPubKey(prop.vchPresentKey);
    uint64_t nUnitsTheirs = 0;
    for (const COutPoint& out : prop.vBundle) {
        Coin coin;
        if (!pcoinsTip->GetCoin(out, coin) || coin.IsSpent()) { strFail = "A proposed bundle coin is missing/spent!"; return false; }
        if (!coin.fNote || coin.fPoolEscrow || coin.fLpShare || coin.fHouseEscrow ||
                coin.fBill || coin.fBillEscrow || coin.fDeposit || coin.IsAssetColoured() ||
                coin.nHouseID != nOwn || coin.nDemandHeight != 0 ||
                coin.out.scriptPubKey != scriptTheirs) {
            strFail = "A proposed bundle coin is not a clean presentable note of our issue!"; return false;
        }
        nUnitsTheirs += coin.nNoteUnits;
    }
    if (nUnitsTheirs != prop.nUnitsPresented) { strFail = "Proposed bundle sum mismatch!"; return false; }

    // Our side: the largest single-key holding of the INITIATOR's issue.
    std::map<std::pair<CKeyID, uint32_t>, std::vector<WalletNoteCoin>> mapByHolder;
    CollectWalletNoteCoins(this, nCtpy, mapByHolder, false, true);   // a slot op
    const std::vector<WalletNoteCoin>* pMine = nullptr;
    uint64_t nUnitsMine = 0;
    for (const auto& kv : mapByHolder) {
        if (kv.first.second != 0)
            continue;
        uint64_t nTotal = 0;
        for (const WalletNoteCoin& c : kv.second)
            nTotal += c.units;
        if (nTotal > nUnitsMine && kv.second.size() <= SETTLE_MAX_BUNDLE_INPUTS) {
            nUnitsMine = nTotal; pMine = &kv.second;
        }
    }
    if (!pMine) { strFail = strprintf("No presentable notes of house %u held - nothing to exchange!", nCtpy); return false; }

    // Canonical A/B by dense id; each bundle is keyed by its ISSUER, presented
    // by the OTHER side. Direction: dU = unitsA - unitsB; dU > 0 -> A debtor.
    const bool fOwnIsA = nOwn < nCtpy;
    const uint64_t nUnitsA = fOwnIsA ? nUnitsTheirs : nUnitsMine;   // A-issued
    const uint64_t nUnitsB = fOwnIsA ? nUnitsMine : nUnitsTheirs;   // B-issued
    const uint64_t dU = nUnitsA >= nUnitsB ? nUnitsA - nUnitsB : nUnitsB - nUnitsA;
    const uint8_t nMode = dU != 0 ? 1 : 0;
    if (nMode == 1) {
        const uint32_t nDebtor = nUnitsA > nUnitsB ? (fOwnIsA ? nOwn : nCtpy)
                                                   : (fOwnIsA ? nCtpy : nOwn);
        if (nDebtor != nOwn) {
            strFail = "This side would be the CREDITOR - the debtor must respond (initiate the settle from the creditor's wallet)!";
            return false;
        }
    }
    const CHouse& houseA = fOwnIsA ? houseOwn : houseCtpy;
    const CHouse& houseB = fOwnIsA ? houseCtpy : houseOwn;

    SettleExchange x;
    x.nHouseA = houseA.nHouseID;
    x.nHouseB = houseB.nHouseID;
    x.nMode = nMode;
    x.nUnitsANotes = nUnitsA;
    x.nUnitsBNotes = nUnitsB;
    x.nCountANotes = (uint16_t)(fOwnIsA ? prop.vBundle.size() : pMine->size());
    x.nCountBNotes = (uint16_t)(fOwnIsA ? pMine->size() : prop.vBundle.size());
    x.vchPresentKeyOfANotes = fOwnIsA ? prop.vchPresentKey : (*pMine)[0].vchHolderPubKey;
    x.vchPresentKeyOfBNotes = fOwnIsA ? (*pMine)[0].vchHolderPubKey : prop.vchPresentKey;
    // The netted mg is paid in sECX at the midpoint of the two houses' band (GOLD_B.md §3).
    // The band holds in either mode (D-2026-11-11-2), so check it before building.
    uint64_t nPrice = 0;
    if (!WalletSettleRate({houseA.nHouseID, houseB.nHouseID}, nPrice, strFail))
        return false;
    if (nMode == 1) {
        x.amountResidual = (CAmount)(((unsigned __int128)dU * nPrice) / 1000);
        if (x.amountResidual < SETTLE_MIN_RESIDUAL_SATS) {   // D-2026-11-11-2: the payment, in sats
            strFail = strprintf("The residual (%u mg) would pay %d sats, below the %d-sat minimum - adjust the presented "
                                "units toward a pure swap, or present more!", (unsigned)dU, x.amountResidual,
                                (int)SETTLE_MIN_RESIDUAL_SATS);
            return false;
        }
    } else {
        x.amountResidual = 0;
    }
    x.nPrevMintedUnitsA = houseA.nMintedUnits;
    x.nPrevMintedUnitsB = houseB.nMintedUnits;
    x.nPrevLastSettleHeightA = houseA.nLastSettleHeight;
    x.nPrevLastSettleHeightB = houseB.nLastSettleHeight;
    x.nExpiryHeight = prop.nExpiryHeight;

    // Skeleton: A-bundle, B-bundle, then OUR funding (we are debtor-or-swap:
    // residual + fee). vout[0] = residual to the CREDITOR's declared key.
    CMutableTransaction mtx;
    mtx.nVersion = TRANSACTION_SETTLE_VERSION;
    mtx.nSettleOp = SETTLE_OP_EXCHANGE;
    const std::vector<COutPoint>* pFirst;   // the A-issued bundle's outpoints
    std::vector<COutPoint> vMineOut;
    for (const WalletNoteCoin& c : *pMine)
        vMineOut.push_back(c.outpoint);
    pFirst = fOwnIsA ? &prop.vBundle : &vMineOut;
    const std::vector<COutPoint>* pSecond = fOwnIsA ? &vMineOut : &prop.vBundle;
    for (const COutPoint& out : *pFirst)
        mtx.vin.push_back(CTxIn(out, CScript()));
    for (const COutPoint& out : *pSecond)
        mtx.vin.push_back(CTxIn(out, CScript()));

    if (nMode == 1) {
        const CHouse& creditor = nUnitsA > nUnitsB ? houseB : houseA;
        mtx.vout.push_back(CTxOut(x.amountResidual, NoteScriptForPubKey(creditor.vchRedemptionDestPK)));
    }

    const CAmount nTarget = (nMode == 1 ? x.amountResidual : 0) + nFee;
    std::vector<COutput> vCoins;
    AvailableCoins(vCoins, true);
    std::set<CInputCoin> setCoins;
    CAmount nAmountRet = 0;
    if (!SelectCoins(vCoins, nTarget, setCoins, nAmountRet)) { strFail = "Could not fund the residual + fee!"; return false; }
    CReserveKey reserveKey(this);
    const CAmount nChange = nAmountRet - nTarget;
    if (nChange > 0) {
        CPubKey pubChange;
        if (!reserveKey.GetReservedKey(pubChange)) { strFail = "Keypool ran out!"; return false; }
        CTxOut out(nChange, GetScriptForDestination(pubChange.GetID()));
        if (!IsDust(out, ::dustRelayFee)) mtx.vout.push_back(out);
    }
    reserveKey.KeepKey();
    for (const auto& coin : setCoins)
        mtx.vin.push_back(CTxIn(coin.outpoint.hash, coin.outpoint.n, CScript()));

    // Payload signatures: OUR quorum + OUR presenter over the shared digest
    // (the skeleton is final; the initiator's signatures land later - the
    // digest excludes sig fields, and so does the input sighash's payload
    // binding, creditbind.h).
    WriteC1Payload(mtx.vchSettlePayload, x);   // the signers sign the finished tx (sig fields stripped)
    const uint256 sighash = SettleExchangeSigHash(CTransaction(mtx), SettleHousesID({houseA.houseID, houseB.houseID}));
    {
        std::vector<uint32_t>& vIdx = fOwnIsA ? x.vApproverIndexA : x.vApproverIndexB;
        std::vector<std::vector<unsigned char>>& vSig = fOwnIsA ? x.vApproverSigA : x.vApproverSigB;
        if (!SignSettleApprovers(this, houseOwn, sighash, vIdx, vSig, strFail))
            return false;
    }
    {
        CKey keyPresent;
        if (!GetKey(CPubKey((*pMine)[0].vchHolderPubKey).GetID(), keyPresent)) { strFail = "Presenter key missing!"; return false; }
        std::vector<unsigned char>& vchSig = fOwnIsA ? x.vchPresentSigOfBNotes : x.vchPresentSigOfANotes;
        if (!keyPresent.Sign(sighash, vchSig)) { strFail = "Failed to sign as presenter!"; return false; }
        // Placeholder for the initiator's slots so the payload decodes with a
        // well-formed shape downstream (completesettle replaces them).
    }
    CDataStream ssPayload(SER_NETWORK, PROTOCOL_VERSION);
    ssPayload << x;
    mtx.vchSettlePayload = std::vector<unsigned char>(ssPayload.begin(), ssPayload.end());

    // scriptSig-sign OUR bundle inputs + funding inputs on the final skeleton.
    const CTransaction txToSign(mtx);
    const size_t nMineStart = fOwnIsA ? prop.vBundle.size() : 0;
    size_t nIn = nMineStart;
    for (const WalletNoteCoin& c : *pMine) {
        SignatureData sigdata;
        if (!ProduceSignature(TransactionSignatureCreator(this, &txToSign, nIn, NOTE_DUST_VALUE, SIGHASH_ALL), c.script, sigdata)) {
            strFail = "Signing our bundle inputs failed!"; return false;
        }
        UpdateTransaction(mtx, nIn, sigdata);
        nIn++;
    }
    nIn = prop.vBundle.size() + pMine->size();
    for (const auto& coin : setCoins) {
        SignatureData sigdata;
        if (!ProduceSignature(TransactionSignatureCreator(this, &txToSign, nIn, coin.txout.nValue, SIGHASH_ALL), coin.txout.scriptPubKey, sigdata)) {
            strFail = "Signing funding inputs failed!"; return false;
        }
        UpdateTransaction(mtx, nIn, sigdata);
        nIn++;
    }

    strHexTxOut = EncodeHexTx(CTransaction(mtx));
    return true;
}

void CWallet::ListPresentableNotes(uint32_t nIssuerHouseID, std::vector<PresentableGroup>& vOut)
{
    LOCK2(cs_main, cs_wallet);
    std::map<std::pair<CKeyID, uint32_t>, std::vector<WalletNoteCoin>> mapByHolder;
    CollectWalletNoteCoins(this, nIssuerHouseID, mapByHolder, false, true);   // a slot op
    for (const auto& kv : mapByHolder) {
        if (kv.first.second != 0)
            continue;   // demanded notes are not presentable
        PresentableGroup g;
        g.vchHolderPubKey = kv.second[0].vchHolderPubKey;
        g.nCoins = kv.second.size();
        g.nUnits = 0;
        for (const WalletNoteCoin& c : kv.second)
            g.nUnits += c.units;
        if (g.nUnits > 0)
            vOut.push_back(g);
    }
    std::sort(vOut.begin(), vOut.end(),
              [](const PresentableGroup& a, const PresentableGroup& b) { return a.nUnits > b.nUnits; });
}

bool CWallet::CompleteSettle(std::string& strFail, uint256& txidOut, const std::string& strHexTx)
{
    strFail = "Unknown error!";
    if (!HasWallets()) { strFail = "No active wallet!"; return false; }

    CMutableTransaction mtx;
    if (!DecodeHexTx(mtx, strHexTx, true)) { strFail = "Undecodable transaction!"; return false; }
    if (mtx.nVersion != TRANSACTION_SETTLE_VERSION || mtx.nSettleOp != SETTLE_OP_EXCHANGE) {
        strFail = "Not a settle transaction!"; return false;
    }
    SettleExchange x;
    if (!DecodeSettlePayload(mtx.vchSettlePayload, x)) { strFail = "Undecodable settle payload!"; return false; }

    LOCK2(cs_main, cs_wallet);

    // Our side = the one whose approver slots are still empty.
    const bool fSignA = x.vApproverSigA.empty();
    if (!fSignA && !x.vApproverSigB.empty()) { strFail = "Both sides already signed!"; return false; }
    const uint32_t nOwn = fSignA ? x.nHouseA : x.nHouseB;
    CHouse houseOwn, houseCtpy;
    if (!SettlePreflight(nOwn, fSignA ? x.nHouseB : x.nHouseA, houseOwn, houseCtpy, strFail))
        return false;

    // The initiator must be the CREDITOR in a residual settle (the debtor
    // responded and funded); verify the residual lands on OUR declared key.
    if (x.nMode == 1) {
        const bool fAIsCreditor = x.nUnitsBNotes > x.nUnitsANotes;
        if (fAIsCreditor != fSignA) { strFail = "This side is the debtor - the responder should have finalized!"; return false; }
        if (mtx.vout.empty() ||
                mtx.vout[0].scriptPubKey != NoteScriptForPubKey(houseOwn.vchRedemptionDestPK)) {
            strFail = "The residual does not pay this house's redemption key!"; return false;
        }
    }

    // Sign only the exchange this wallet proposed. The responder builds the tx, so without this check it could put far
    // more of our notes in our region than we offered (any coins on any key of ours), at the band's floor and with no
    // expiry, and we would sign every empty input there. Our region must be exactly the proposal's bundle on its key,
    // both houses and the expiry as proposed, and a residual paid to us at least the band's midpoint now (what
    // SignSettle prices at).
    {
        const std::vector<unsigned char>& vchOurKey = fSignA ? x.vchPresentKeyOfBNotes : x.vchPresentKeyOfANotes;
        std::string strProp;
        if (vchOurKey.size() != CPubKey::COMPRESSED_PUBLIC_KEY_SIZE ||
                !GetDestData(CPubKey(vchOurKey).GetID(), SETTLE_PROPOSAL_DESTDATA, &strProp) || !IsHex(strProp)) {
            strFail = "This wallet issued no settle proposal on the presenting key the exchange names!"; return false;
        }
        SettleProposalV1 prop;
        try {
            std::vector<unsigned char> vch = ParseHex(strProp);
            CDataStream ss(vch, SER_NETWORK, PROTOCOL_VERSION);
            ss >> prop;
        } catch (const std::exception&) { strFail = "The recorded proposal is undecodable!"; return false; }
        const uint32_t nCtpy = fSignA ? x.nHouseB : x.nHouseA;
        const uint64_t nOurUnits = fSignA ? x.nUnitsBNotes : x.nUnitsANotes;
        const size_t nOurCount = fSignA ? x.nCountBNotes : x.nCountANotes;
        const size_t nOurStart = fSignA ? x.nCountANotes : 0;
        if (prop.nHouseInitiator != nOwn || prop.nHouseCounterparty != nCtpy || prop.vchPresentKey != vchOurKey ||
                prop.nUnitsPresented != nOurUnits || prop.vBundle.size() != nOurCount) {
            strFail = "The exchange does not present what this wallet proposed (houses, key, units or coins)!"; return false;
        }
        for (size_t k = 0; k < nOurCount; k++) {
            if (nOurStart + k >= mtx.vin.size() || mtx.vin[nOurStart + k].prevout != prop.vBundle[k]) {
                strFail = "The exchange's coins in our region are not the proposed bundle!"; return false;
            }
        }
        if (prop.nExpiryHeight == 0 || x.nExpiryHeight != prop.nExpiryHeight) {
            strFail = "The exchange's expiry is not the proposed one!"; return false;
        }
        if ((uint32_t)chainActive.Height() >= prop.nExpiryHeight) { strFail = "Proposal expired!"; return false; }
        if (x.nMode == 1) {
            const uint64_t dU = x.nUnitsANotes >= x.nUnitsBNotes ? x.nUnitsANotes - x.nUnitsBNotes
                                                                  : x.nUnitsBNotes - x.nUnitsANotes;
            uint64_t nPrice = 0;
            if (!WalletSettleRate({x.nHouseA, x.nHouseB}, nPrice, strFail))
                return false;
            const CAmount amountMid = (CAmount)(((unsigned __int128)dU * nPrice) / 1000);
            if (x.amountResidual < amountMid || mtx.vout[0].nValue < x.amountResidual) {
                strFail = strprintf("The residual (%d sats) is below the band's midpoint now (%d sats)!",
                                    x.amountResidual, amountMid);
                return false;
            }
        }
    }

    // Counter-sign: our quorum + our presenter (we present the OTHER house's
    // issue, so our presenter slot is the ctpy-issued side's key).
    WriteC1Payload(mtx.vchSettlePayload, x);   // the signers sign the finished tx (sig fields stripped)
    const CHouse& houseSigA = fSignA ? houseOwn : houseCtpy;   // the round's houses in payload order (A, B)
    const CHouse& houseSigB = fSignA ? houseCtpy : houseOwn;
    const uint256 sighash = SettleExchangeSigHash(CTransaction(mtx), SettleHousesID({houseSigA.houseID, houseSigB.houseID}));
    {
        std::vector<uint32_t>& vIdx = fSignA ? x.vApproverIndexA : x.vApproverIndexB;
        std::vector<std::vector<unsigned char>>& vSig = fSignA ? x.vApproverSigA : x.vApproverSigB;
        vIdx.clear(); vSig.clear();
        if (!SignSettleApprovers(this, houseOwn, sighash, vIdx, vSig, strFail))
            return false;
    }
    const std::vector<unsigned char>& vchPresentKey = fSignA ? x.vchPresentKeyOfBNotes : x.vchPresentKeyOfANotes;
    std::vector<unsigned char>& vchPresentSig = fSignA ? x.vchPresentSigOfBNotes : x.vchPresentSigOfANotes;
    {
        CKey keyPresent;
        if (!GetKey(CPubKey(vchPresentKey).GetID(), keyPresent)) { strFail = "Presenter key missing from this wallet!"; return false; }
        if (!keyPresent.Sign(sighash, vchPresentSig)) { strFail = "Failed to sign as presenter!"; return false; }
    }
    CDataStream ssPayload(SER_NETWORK, PROTOCOL_VERSION);
    ssPayload << x;
    mtx.vchSettlePayload = std::vector<unsigned char>(ssPayload.begin(), ssPayload.end());

    // scriptSig-sign OUR bundle region (the ctpy-issued side): positions are
    // [0, countA) for the A-issued bundle, [countA, countA+countB) for B's.
    const CTransaction txToSign(mtx);
    const size_t nStart = fSignA ? x.nCountANotes : 0;
    const size_t nCount = fSignA ? x.nCountBNotes : x.nCountANotes;
    const CScript scriptMine = NoteScriptForPubKey(vchPresentKey);
    for (size_t k = 0; k < nCount; k++) {
        const size_t nIn = nStart + k;
        if (nIn >= mtx.vin.size()) { strFail = "Truncated bundle region!"; return false; }
        if (!mtx.vin[nIn].scriptSig.empty())
            continue;
        SignatureData sigdata;
        if (!ProduceSignature(TransactionSignatureCreator(this, &txToSign, (unsigned int)nIn, NOTE_DUST_VALUE, SIGHASH_ALL), scriptMine, sigdata)) {
            strFail = "Signing our bundle inputs failed!"; return false;
        }
        UpdateTransaction(mtx, (unsigned int)nIn, sigdata);
    }

    CWalletTx walletTx;
    walletTx.fTimeReceivedIsTxTime = true;
    walletTx.fFromMe = true;
    walletTx.BindWallet(this);
    walletTx.SetTx(MakeTransactionRef(std::move(mtx)));
    CReserveKey reserveKey(this);
    CValidationState state;
    if (!CommitTransaction(walletTx, reserveKey, g_connman.get(), state)) {
        strFail = "Failed to commit settle! Reject reason: " + FormatStateMessage(state); return false;
    }
    if (RefusedByPool(this, walletTx, state, strFail))
        return false;
    txidOut = walletTx.tx->GetHash();
    return true;
}

// ---------------------------------------------------------------------------
// Netting rounds (gateway/docs/freebank/NETTING_DESIGN.md s6). Wallet protocol, not consensus: the round
// blob (SettleNetRoundV1, settle.h) passes between houses; each builds the same transaction from it and the chain.

// Change below this goes to the fee: every house must build the identical transaction, so no node-local dust rule.
static const CAmount NETTING_MIN_CHANGE = 1000;
// A house signs only a round that expires, and soon: a signed round can be sent again after an attestation displaces
// it, so it must not stay usable for long.
static const uint32_t NETTING_MAX_EXPIRY_BLOCKS = 144;

static bool DecodeNettingRound(const std::string& strHex, SettleNetRoundV1& r, std::string& strFail)
{
    if (!IsHex(strHex)) { strFail = "The round is not hex!"; return false; }
    try {
        std::vector<unsigned char> vch = ParseHex(strHex);
        CDataStream ss(vch, SER_NETWORK, PROTOCOL_VERSION);
        ss >> r;
        if (!ss.empty()) { strFail = "Trailing bytes in the round!"; return false; }
    } catch (const std::exception&) { strFail = "Undecodable round!"; return false; }
    if (r.nVersion != 1) { strFail = "Unknown round version!"; return false; }
    if (r.vHouseID.size() < 2) { strFail = "A round needs at least two houses!"; return false; }
    // The blob comes from a counterparty, and every later step loops over what it names under cs_main and cs_wallet
    // (CollectWalletNoteCoins, NettingPreflight and AbandonDisplacedSettles per house; a GetCoin per coin), so its
    // shape is bounded here, before any of that runs: at most a standard transaction's worth of everything.
    if (r.vHouseID.size() > MAX_SETTLE_NET_HOUSES_POLICY ||
            std::adjacent_find(r.vHouseID.begin(), r.vHouseID.end(), [](uint32_t a, uint32_t b) { return a >= b; }) != r.vHouseID.end() ||
            r.vHouseID[0] == 0) {
        strFail = strprintf("The round's house list must be sorted, unique and at most %u houses!",
                            (unsigned)MAX_SETTLE_NET_HOUSES_POLICY);
        return false;
    }
    if (r.nFee < 0 || r.nFee > MAX_MONEY) { strFail = "The round's fee is out of range!"; return false; }
    if (r.vchTx.size() > MAX_STANDARD_TX_WEIGHT) { strFail = "The round's transaction is larger than a standard transaction!"; return false; }
    for (size_t k = 0; k < r.vPart.size(); k++) {
        const SettleNetRoundPart& part = r.vPart[k];
        if ((k > 0 && part.nHouseID <= r.vPart[k - 1].nHouseID) ||
                !std::binary_search(r.vHouseID.begin(), r.vHouseID.end(), part.nHouseID)) {
            strFail = "The round's part list must be sorted by house, unique, and name only the round's houses!";
            return false;
        }
        if (!part.vchPresentKey.empty() && part.vchPresentKey.size() != CPubKey::COMPRESSED_PUBLIC_KEY_SIZE) {
            strFail = strprintf("House %u's presentment key must be empty or 33 bytes!", part.nHouseID);
            return false;
        }
        if (part.scriptChange.size() > (size_t)MAX_SCRIPT_SIZE) {
            strFail = strprintf("House %u's change script is too large!", part.nHouseID);
            return false;
        }
    }
    // Inputs: each is at least 41 bytes before its signature, so a standard transaction holds at most this many.
    static const size_t NETTING_MAX_INPUTS = MAX_STANDARD_TX_WEIGHT / (WITNESS_SCALE_FACTOR * 41);
    size_t nInputs = 0;
    for (const SettleNetRoundPart& part : r.vPart) {
        if (part.vBundle.size() > r.vHouseID.size()) {
            strFail = strprintf("House %u has more bundles than the round has houses!", part.nHouseID);
            return false;
        }
        nInputs += part.vFunding.size();
        for (const SettleNetRoundBundle& b : part.vBundle)
            nInputs += b.vCoin.size();
        if (nInputs > NETTING_MAX_INPUTS) {
            strFail = strprintf("The round names more than %u inputs, more than a standard transaction holds!",
                                (unsigned)NETTING_MAX_INPUTS);
            return false;
        }
    }
    // The rest of the shape (each part's bundles ascending by issuer and inside the round, each bundle 1 to
    // SETTLE_MAX_BUNDLE_INPUTS coins, keys and bundles agreeing, units in range): the same rules BuildNettingTx applies,
    // run here once, before any per-house work. No DB, no signatures.
    SettleNet n;
    std::vector<int64_t> vNet;
    if (!SettleNetRoundBundles(r, n, vNet, strFail))
        return false;
    return true;
}

static std::string EncodeNettingRound(const SettleNetRoundV1& r)
{
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << r;
    return HexStr(ss.begin(), ss.end());
}

// The round a house started, remembered under its redemption key: houses, starter, expiry, fee and rate.
static const char* const NETTING_START_DESTDATA = "fbnetstart";
static std::string NettingRoundTerms(const SettleNetRoundV1& r)
{
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << r.vHouseID << r.nStarter << r.nExpiryHeight << r.nFee << r.nRoundRate;
    return HexStr(ss.begin(), ss.end());
}

/** The round blob passes through every house, so each checks what it would sign for (S1X-69), not only the starter:
 *  the one rate must be the band's midpoint as this node computes it now (exactly: a house posting a new rate
 *  mid-round makes the next step refuse and the round restart, failing closed, with no tolerance to choose), and a
 *  house the blob names as starter (the starter pays the fee) must have started this very round with createnetting.
 *  The fee's range is checked at decode. Caller holds cs_main and cs_wallet. */
static bool NettingRoundTermsOk(CWallet* pwallet, const SettleNetRoundV1& r, uint32_t nOwnHouseID, std::string& strFail)
{
    uint64_t nRate = 0;
    if (!WalletSettleRate(r.vHouseID, nRate, strFail))
        return false;
    if (r.nRoundRate != nRate) {
        strFail = strprintf("The round's rate %u sats/g is not the band's midpoint at this node now (%u): a house has posted "
                            "a new rate since the round started, or the round was edited - start a new round!",
                            r.nRoundRate, nRate);
        return false;
    }
    if (r.nStarter == nOwnHouseID) {
        CHouse house;
        std::string strRecord;
        if (!phousetree->GetHouse(nOwnHouseID, house) ||
                !pwallet->GetDestData(CPubKey(house.vchRedemptionDestPK).GetID(), NETTING_START_DESTDATA, &strRecord) ||
                strRecord != NettingRoundTerms(r)) {
            strFail = strprintf("The round names house %u as its starter, which pays the fee, but this wallet did not start "
                                "this round (or has started a newer one): only the house's own createnetting makes it the "
                                "starter!", nOwnHouseID);
            return false;
        }
    }
    return true;
}

// Our own part of a round as this wallet built it, remembered under the house's redemption key as the starter's terms
// are (and as CompleteSettle's proposal is): the round's terms and the part, written when the house joins
// (createnetting, joinnetting) and again when it funds. One per house: joining a newer round replaces it. The blob
// passes through every other house, so FundNetting goes on only while our presentment key and bundles in it are the
// recorded ones, and SignNetting only while our whole part is (key, bundles, funding, change): a relaying house could
// otherwise empty our bundle (our net debt grows) or swap other confirmed coins of ours into our funding before we
// sign, and the last signature sends.
static const char* const NETTING_PART_DESTDATA = "fbnetpart";
static const uint8_t NETTING_PART_RECORD_VERSION = 1;

std::string NettingPartRecordEncode(const std::string& strTerms, const SettleNetRoundPart& part)
{
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << NETTING_PART_RECORD_VERSION << strTerms << part;
    return HexStr(ss.begin(), ss.end());
}

bool NettingPartRecordDecode(const std::string& strRecord, std::string& strTermsOut, SettleNetRoundPart& partOut)
{
    if (!IsHex(strRecord))
        return false;
    try {
        std::vector<unsigned char> vch = ParseHex(strRecord);
        CDataStream ss(vch, SER_NETWORK, PROTOCOL_VERSION);
        uint8_t nVersion = 0;
        ss >> nVersion;
        if (nVersion != NETTING_PART_RECORD_VERSION)
            return false;
        ss >> strTermsOut >> partOut;
        return ss.empty();
    } catch (const std::exception&) {
        return false;
    }
}

std::string NettingPartDiff(const SettleNetRoundPart& recorded, const SettleNetRoundPart& blob, bool fFunding)
{
    if (blob.nHouseID != recorded.nHouseID)
        return "house";
    if (blob.vchPresentKey != recorded.vchPresentKey)
        return "presentment key";
    bool fSame = blob.vBundle.size() == recorded.vBundle.size();
    for (size_t i = 0; fSame && i < blob.vBundle.size(); i++)
        fSame = blob.vBundle[i].nIssuer == recorded.vBundle[i].nIssuer && blob.vBundle[i].nUnits == recorded.vBundle[i].nUnits &&
                blob.vBundle[i].vCoin == recorded.vBundle[i].vCoin;
    if (!fSame)
        return "bundles";
    if (fFunding) {
        if (blob.fFunded != recorded.fFunded || blob.vFunding != recorded.vFunding)
            return "funding coins";
        if (blob.scriptChange != recorded.scriptChange)
            return "change address";
    }
    return "";
}

/** Record part (its house's) of round r as this wallet built it. Caller holds cs_main and cs_wallet. */
static bool WriteNettingPart(CWallet* pwallet, const SettleNetRoundV1& r, const SettleNetRoundPart& part, std::string& strFail)
{
    CHouse house;
    if (!phousetree->GetHouse(part.nHouseID, house)) { strFail = strprintf("Unknown house %u!", part.nHouseID); return false; }
    const CKeyID keyRecord = CPubKey(house.vchRedemptionDestPK).GetID();
    pwallet->EraseDestData(keyRecord, NETTING_PART_DESTDATA);   // the address book's in-memory insert keeps an existing value
    if (!pwallet->AddDestData(keyRecord, NETTING_PART_DESTDATA, NettingPartRecordEncode(NettingRoundTerms(r), part))) {
        strFail = "Could not record our part of the round in the wallet!";
        return false;
    }
    return true;
}

/** Our part of round r as this wallet last recorded it. False when it holds none for this round (refused: the house
 *  joined before this wallet kept the record, or has joined a newer round since; a round is short-lived, so the
 *  remedy is a new round, never signing a part nothing vouches for). Caller holds cs_main and cs_wallet. */
static bool ReadNettingPart(const CWallet* pwallet, const SettleNetRoundV1& r, uint32_t nOwn, SettleNetRoundPart& partOut,
                            std::string& strFail)
{
    CHouse house;
    std::string strRecord, strTerms;
    if (!phousetree->GetHouse(nOwn, house) ||
            !pwallet->GetDestData(CPubKey(house.vchRedemptionDestPK).GetID(), NETTING_PART_DESTDATA, &strRecord) ||
            !NettingPartRecordDecode(strRecord, strTerms, partOut) || strTerms != NettingRoundTerms(r) ||
            partOut.nHouseID != nOwn) {
        strFail = strprintf("This wallet holds no record of house %u's part in this round: it joined before this version "
                            "kept one, or has joined a newer round since - start a new round!", nOwn);
        return false;
    }
    return true;
}

/** Our part in the blob against the recorded one (fFunding: its funding and change too, once it has funded). */
static bool NettingOwnPartOk(const SettleNetRoundPart& recorded, const SettleNetRoundPart& blob, bool fFunding,
                             std::string& strFail)
{
    const std::string strWhat = NettingPartDiff(recorded, blob, fFunding);
    if (strWhat.empty())
        return true;
    strFail = strprintf("House %u's part of the round is not the one this wallet built: its %s changed since this wallet "
                        "recorded it (a house the round passed through edited it) - start a new round!",
                        recorded.nHouseID, strWhat);
    return false;
}

static bool IsPlainCoin(const Coin& coin)
{
    return !coin.fNote && !coin.fPoolEscrow && !coin.fLpShare && !coin.fHouseEscrow && !coin.fBill &&
           !coin.fBillEscrow && !coin.fDeposit && !coin.IsAssetColoured() && !coin.fCustody;
}

static bool IsPresentableNoteCoin(const Coin& coin, uint32_t nIssuer)
{
    return coin.fNote && !coin.fPoolEscrow && !coin.fLpShare && !coin.fHouseEscrow && !coin.fBill &&
           !coin.fBillEscrow && !coin.fDeposit && !coin.IsAssetColoured() && !coin.fCustody &&
           coin.nHouseID == nIssuer && coin.nDemandHeight == 0;
}

/** Every bundle in the round is what the chain holds: real undemanded notes of its issuer on its presenter's key,
 *  summing to the units it names. FundNetting runs it before it sizes our debt and locks coins for it (an invented
 *  bundle of our notes would lock coins against a debt that doesn't exist), SignNetting before it signs. */
static bool NettingBundlesOnChain(const SettleNetRoundV1& r, std::string& strFail)
{
    for (const SettleNetRoundPart& part : r.vPart) {
        const CScript scriptPresent = NoteScriptForPubKey(part.vchPresentKey);
        for (const SettleNetRoundBundle& rb : part.vBundle) {
            uint64_t nUnits = 0;
            for (const COutPoint& out : rb.vCoin) {
                Coin coin;
                if (!pcoinsTip->GetCoin(out, coin) || !IsPresentableNoteCoin(coin, rb.nIssuer) ||
                        coin.out.scriptPubKey != scriptPresent) {
                    strFail = strprintf("House %u's bundle of house %u's notes doesn't match the chain!",
                                        part.nHouseID, rb.nIssuer);
                    return false;
                }
                nUnits += coin.nNoteUnits;
            }
            if (nUnits != rb.nUnits) {
                strFail = strprintf("House %u's bundle of house %u's notes sums to %u, not %u!", part.nHouseID,
                                    rb.nIssuer, (unsigned)nUnits, (unsigned)rb.nUnits);
                return false;
            }
        }
    }
    return true;
}

/** Advisory pre-flight at the next block for the given houses (the connect-time checks are the real gate):
 * par-eligible, attested since the last settle, no house-slot op pending. Fills mapHouse. */
static bool NettingPreflight(const std::vector<uint32_t>& vHouseID, std::map<uint32_t, CHouse>& mapHouse,
                             std::string& strFail)
{
    const int nNextHeight = chainActive.Height() + 1;
    for (const uint32_t nID : vHouseID) {
        CHouse h;
        if (!phousetree->GetHouse(nID, h)) { strFail = strprintf("Unknown house %u!", nID); return false; }
        if (!GoldParEligible(h, nNextHeight)) {
            strFail = strprintf("House %u is not par-eligible (it must be Open, at or above the reserve floor, and "
                                "attested within one cadence)!", nID);
            return false;
        }
        if (h.nLastSettleHeight != 0 &&
                (h.nLastAttestHeight <= h.nLastSettleHeight || (uint32_t)nNextHeight <= h.nLastAttestHeight)) {
            strFail = strprintf("House %u settled at height %u and has not attested since - it must attest first!",
                                nID, h.nLastSettleHeight);
            return false;
        }
        if (HouseStateChangePending(nullptr, nID)) {
            strFail = strprintf("A house-state-changing op for house %u is already pending - retry next block!", nID) + HouseSlotFeeHint();
            return false;
        }
        mapHouse[nID] = h;
    }
    return true;
}

/** The round's transaction, exactly as every house builds it: bundle coins (ascending presenter, then issuer), then
 * funding coins (ascending house); creditor payments first in the outputs (ascending house), then change. No
 * signatures. vInputHouse names the house that signs each input. With fFunding false the funding and change are
 * left out (to work out the nets before anyone funds). */
static bool BuildNettingTx(const SettleNetRoundV1& r, const std::map<uint32_t, CHouse>& mapHouse, bool fFunding,
                           CMutableTransaction& mtx, SettleNet& n, std::vector<int64_t>& vNet,
                           std::vector<uint32_t>& vInputHouse, std::string& strFail)
{
    if (r.vPart.size() != r.vHouseID.size()) { strFail = "Not every house has joined the round yet!"; return false; }
    if (!SettleNetRoundBundles(r, n, vNet, strFail))
        return false;
    if (n.vBundle.empty()) { strFail = "Nobody in the round holds any other house's notes!"; return false; }
    const size_t nHouses = r.vHouseID.size();
    auto fnIndex = [&r](uint32_t nID) {
        return (size_t)(std::lower_bound(r.vHouseID.begin(), r.vHouseID.end(), nID) - r.vHouseID.begin());
    };
    std::vector<bool> vActive(nHouses, false);
    for (const SettleNetBundle& b : n.vBundle) {
        vActive[fnIndex(b.nPresenter)] = true;
        vActive[fnIndex(b.nIssuer)] = true;
    }
    for (size_t i = 0; i < nHouses; i++) {
        if (!vActive[i]) {
            strFail = strprintf("House %u neither presents notes nor has its notes presented - start a round "
                                "without it!", r.vHouseID[i]);
            return false;
        }
    }

    mtx = CMutableTransaction();
    mtx.nVersion = TRANSACTION_SETTLE_VERSION;
    mtx.nSettleOp = SETTLE_OP_NET;
    vInputHouse.clear();
    for (const SettleNetRoundPart& part : r.vPart) {
        for (const SettleNetRoundBundle& rb : part.vBundle) {
            for (const COutPoint& out : rb.vCoin) {
                mtx.vin.push_back(CTxIn(out, CScript()));
                vInputHouse.push_back(part.nHouseID);
            }
        }
    }

    n.vReceive.assign(nHouses, 0);
    n.vPrevMintedUnits.assign(nHouses, 0);
    const uint64_t nNetPrice = r.nRoundRate;   // the round's one rate
    if (nNetPrice == 0) {
        strFail = "The round has no rate - start a new round!"; return false;
    }
    n.vPrevLastSettleHeight.assign(nHouses, 0);
    for (size_t i = 0; i < nHouses; i++) {
        const auto it = mapHouse.find(r.vHouseID[i]);
        if (it == mapHouse.end()) { strFail = strprintf("No record for house %u!", r.vHouseID[i]); return false; }
        n.vPrevMintedUnits[i] = it->second.nMintedUnits;
        n.vPrevLastSettleHeight[i] = it->second.nLastSettleHeight;
        if (vNet[i] > 0) {
            // The net is mg, received in sECX at exactly par at the round's price.
            n.vReceive[i] = (CAmount)(((unsigned __int128)(uint64_t)vNet[i] * nNetPrice) / 1000);
            if (n.vReceive[i] < SETTLE_MIN_RESIDUAL_SATS) {   // D-2026-11-11-2: the payment, in sats
                strFail = strprintf("House %u would receive %d sats (%d mg net), below the %d-sat minimum - move some of "
                                    "the notes it presents off its presentment key and join again!",
                                    r.vHouseID[i], n.vReceive[i], vNet[i], (int)SETTLE_MIN_RESIDUAL_SATS);
                return false;
            }
            mtx.vout.push_back(CTxOut(n.vReceive[i], NoteScriptForPubKey(it->second.vchRedemptionDestPK)));
        }
    }

    if (fFunding) {
        for (const SettleNetRoundPart& part : r.vPart) {
            const int64_t nNet = vNet[fnIndex(part.nHouseID)];
            // A debtor owes its net in sECX at the round's price (rounded up; creditors receive it rounded down).
            const CAmount nNeed = (nNet < 0 ? WalletMgToSats((uint64_t)(-nNet), nNetPrice) : 0) +
                                  (part.nHouseID == r.nStarter ? r.nFee : 0);
            if (!part.fFunded) { strFail = strprintf("House %u has not funded its part yet!", part.nHouseID); return false; }
            CAmount nIn = 0;
            for (const COutPoint& out : part.vFunding) {
                Coin coin;
                if (!pcoinsTip->GetCoin(out, coin) || !IsPlainCoin(coin)) {
                    strFail = strprintf("House %u's funding coin %s is spent, unconfirmed or not a plain coin!",
                                        part.nHouseID, out.ToString());
                    return false;
                }
                nIn += coin.out.nValue;
                mtx.vin.push_back(CTxIn(out, CScript()));
                vInputHouse.push_back(part.nHouseID);
            }
            if (nIn < nNeed) {
                strFail = strprintf("House %u's funding (%s) does not cover the %s it owes!", part.nHouseID,
                                    FormatMoney(nIn), FormatMoney(nNeed));
                return false;
            }
            if (nIn - nNeed >= NETTING_MIN_CHANGE) {
                if (part.scriptChange.empty()) { strFail = strprintf("House %u gave no change address!", part.nHouseID); return false; }
                mtx.vout.push_back(CTxOut(nIn - nNeed, part.scriptChange));
            }
        }
        // A round where every net is zero pays no one: the starter's change must then be there (fundnetting
        // funds it), since a transaction needs an output.
        if (mtx.vout.empty()) {
            strFail = "The round would have no outputs - the starter must fund it again (fundnetting)!";
            return false;
        }
    }

    n.nExpiryHeight = r.nExpiryHeight;
    n.vPresentSig.assign(nHouses, std::vector<unsigned char>());
    n.vApproverIndex.assign(nHouses, std::vector<uint32_t>());
    n.vApproverSig.assign(nHouses, std::vector<std::vector<unsigned char>>());
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << n;
    mtx.vchSettlePayload.assign(ss.begin(), ss.end());
    return true;
}

/** This house's part: every other round house's undemanded, confirmed notes it holds, on one presentment key (the
 * key holding the most). Notes on other keys, or a bundle over the input limit, are first moved there by transfers
 * (vConsolidate), and the call fails until they confirm. */
static bool JoinNettingPart(CWallet* pwallet, SettleNetRoundV1& r, uint32_t nOwn, const CAmount& nFee,
                            std::vector<uint256>& vConsolidate, std::string& strFail)
{
    std::map<CKeyID, std::map<uint32_t, std::vector<WalletNoteCoin>>> mapByKey;   // holder -> issuer -> coins
    std::map<CKeyID, uint64_t> mapKeyUnits;
    for (const uint32_t nIssuer : r.vHouseID) {
        if (nIssuer == nOwn)
            continue;
        std::map<std::pair<CKeyID, uint32_t>, std::vector<WalletNoteCoin>> mapByHolder;
        CollectWalletNoteCoins(pwallet, nIssuer, mapByHolder, false, true);   // a slot op
        for (const auto& kv : mapByHolder) {
            if (kv.first.second != 0)
                continue;   // demanded notes can't be presented
            for (const WalletNoteCoin& c : kv.second) {
                Coin coin;
                if (!pcoinsTip->GetCoin(c.outpoint, coin) || !IsPresentableNoteCoin(coin, nIssuer))
                    continue;   // unconfirmed, or not a plain undemanded note
                mapByKey[kv.first.first][nIssuer].push_back(c);
                mapKeyUnits[kv.first.first] += c.units;
            }
        }
    }

    SettleNetRoundPart part;
    part.nHouseID = nOwn;
    if (!mapByKey.empty()) {
        CKeyID keyPresent = mapKeyUnits.begin()->first;
        for (const auto& kv : mapKeyUnits)
            if (kv.second > mapKeyUnits[keyPresent])
                keyPresent = kv.first;
        const CScript scriptPresent = GetScriptForDestination(keyPresent);
        for (const auto& kv : mapByKey) {
            for (const auto& iss : kv.second) {
                if (kv.first == keyPresent && iss.second.size() <= SETTLE_MAX_BUNDLE_INPUTS)
                    continue;
                uint64_t nUnits = 0;
                for (const WalletNoteCoin& c : iss.second)
                    nUnits += c.units;
                uint256 txid;
                if (!pwallet->TransferNote(strFail, txid, iss.first, nUnits, nFee, scriptPresent, &kv.first))
                    return false;
                vConsolidate.push_back(txid);
            }
        }
        if (!vConsolidate.empty()) {
            strFail = "Moving notes onto one presentment key - run this again once the transfers confirm.";
            return false;
        }
        const std::map<uint32_t, std::vector<WalletNoteCoin>>& mapIssuer = mapByKey[keyPresent];
        part.vchPresentKey = mapIssuer.begin()->second[0].vchHolderPubKey;
        for (const auto& iss : mapIssuer) {   // ascending issuer
            SettleNetRoundBundle rb;
            rb.nIssuer = iss.first;
            for (const WalletNoteCoin& c : iss.second) {
                rb.nUnits += c.units;
                rb.vCoin.push_back(c.outpoint);
            }
            part.vBundle.push_back(rb);
        }
    }

    auto it = std::lower_bound(r.vPart.begin(), r.vPart.end(), nOwn,
                               [](const SettleNetRoundPart& p, uint32_t nID) { return p.nHouseID < nID; });
    if (it != r.vPart.end() && it->nHouseID == nOwn)
        *it = part;
    else
        r.vPart.insert(it, part);
    // What FundNetting and SignNetting hold our part in the blob to (the round's terms are final by now).
    return WriteNettingPart(pwallet, r, part, strFail);
}

bool CWallet::CreateNetting(std::string& strFail, std::string& strRoundOut, std::vector<uint256>& vConsolidate,
                            uint32_t nOwnHouseID, const std::vector<uint32_t>& vHouseID, uint32_t nExpiryBlocks,
                            const CAmount& nFee)
{
    strFail = "Unknown error!";
    strRoundOut.clear();
    vConsolidate.clear();
    if (!HasWallets()) { strFail = "No active wallet!"; return false; }
    if (nFee < 0 || nFee > maxTxFee) { strFail = strprintf("The fee must be between 0 and %s (-maxtxfee)!", FormatMoney(maxTxFee)); return false; }
    if (nExpiryBlocks == 0 || nExpiryBlocks > NETTING_MAX_EXPIRY_BLOCKS) {
        strFail = strprintf("The round must expire within 1 to %u blocks!", NETTING_MAX_EXPIRY_BLOCKS); return false;
    }

    SettleNetRoundV1 r;
    std::set<uint32_t> setHouse(vHouseID.begin(), vHouseID.end());
    setHouse.insert(nOwnHouseID);
    if (setHouse.count(0) || setHouse.size() < 2) { strFail = "A round needs at least two houses!"; return false; }
    if (setHouse.size() > MAX_SETTLE_NET_HOUSES_POLICY) {   // every other house's decode refuses a larger one
        strFail = strprintf("A round holds at most %u houses!", (unsigned)MAX_SETTLE_NET_HOUSES_POLICY); return false;
    }
    r.vHouseID.assign(setHouse.begin(), setHouse.end());

    LOCK2(cs_main, cs_wallet);

    std::map<uint32_t, CHouse> mapHouse;
    if (!NettingPreflight(r.vHouseID, mapHouse, strFail))
        return false;
    r.nStarter = nOwnHouseID;
    r.nExpiryHeight = (uint32_t)chainActive.Height() + nExpiryBlocks;
    r.nFee = nFee;
    // One rate for the whole round, the midpoint of its houses' band now. A house that moves its rate out of
    // the band before the round is mined makes the transaction fail (no ban); the round is then started again.
    if (!WalletSettleRate(r.vHouseID, r.nRoundRate, strFail))
        return false;
    if (!JoinNettingPart(this, r, nOwnHouseID, nFee, vConsolidate, strFail))
        return false;
    // Remembered under the house's redemption key: as starter it funds and signs only this round (S1X-69). A newer
    // createnetting for the house replaces the record and so voids the older round (erase first: the address book's
    // in-memory insert keeps an existing value).
    const CKeyID keyStart = CPubKey(mapHouse[nOwnHouseID].vchRedemptionDestPK).GetID();
    EraseDestData(keyStart, NETTING_START_DESTDATA);
    if (!AddDestData(keyStart, NETTING_START_DESTDATA, NettingRoundTerms(r))) {
        strFail = "Could not record the round in the wallet!";
        return false;
    }
    strRoundOut = EncodeNettingRound(r);
    return true;
}

bool CWallet::JoinNetting(std::string& strFail, std::string& strRoundOut, std::vector<uint256>& vConsolidate,
                          uint32_t nOwnHouseID, const std::string& strRound, const CAmount& nFee)
{
    strFail = "Unknown error!";
    strRoundOut.clear();
    vConsolidate.clear();
    if (!HasWallets()) { strFail = "No active wallet!"; return false; }
    SettleNetRoundV1 r;
    if (!DecodeNettingRound(strRound, r, strFail))
        return false;
    if (!std::binary_search(r.vHouseID.begin(), r.vHouseID.end(), nOwnHouseID)) {
        strFail = strprintf("House %u is not in this round!", nOwnHouseID); return false;
    }
    if (!r.vchTx.empty()) { strFail = "Signing has started - start a new round to change the bundles!"; return false; }
    for (const SettleNetRoundPart& part : r.vPart) {
        if (part.fFunded) { strFail = "Funding has started - start a new round to change the bundles!"; return false; }
    }

    LOCK2(cs_main, cs_wallet);

    if (r.nExpiryHeight != 0 && (uint32_t)chainActive.Height() >= r.nExpiryHeight) { strFail = "The round has expired!"; return false; }
    std::map<uint32_t, CHouse> mapHouse;
    if (!NettingPreflight({nOwnHouseID}, mapHouse, strFail))
        return false;
    if (!NettingRoundTermsOk(this, r, nOwnHouseID, strFail))
        return false;
    if (!JoinNettingPart(this, r, nOwnHouseID, nFee, vConsolidate, strFail))
        return false;
    strRoundOut = EncodeNettingRound(r);
    return true;
}

bool CWallet::FundNetting(std::string& strFail, std::string& strRoundOut, uint32_t nOwnHouseID,
                          const std::string& strRound)
{
    strFail = "Unknown error!";
    strRoundOut.clear();
    if (!HasWallets()) { strFail = "No active wallet!"; return false; }
    SettleNetRoundV1 r;
    if (!DecodeNettingRound(strRound, r, strFail))
        return false;
    if (!r.vchTx.empty()) { strFail = "Signing has started - start a new round to change the funding!"; return false; }

    LOCK2(cs_main, cs_wallet);

    if (r.nExpiryHeight != 0 && (uint32_t)chainActive.Height() >= r.nExpiryHeight) { strFail = "The round has expired!"; return false; }
    std::map<uint32_t, CHouse> mapHouse;
    if (!NettingPreflight(r.vHouseID, mapHouse, strFail))
        return false;
    if (!NettingRoundTermsOk(this, r, nOwnHouseID, strFail))
        return false;
    auto it = std::lower_bound(r.vPart.begin(), r.vPart.end(), nOwnHouseID,
                               [](const SettleNetRoundPart& p, uint32_t nID) { return p.nHouseID < nID; });
    if (it == r.vPart.end() || it->nHouseID != nOwnHouseID) { strFail = strprintf("House %u has not joined!", nOwnHouseID); return false; }
    // Our presentment key and bundles must be the ones we joined with, before they size what we pay.
    SettleNetRoundPart recorded;
    if (!ReadNettingPart(this, r, nOwnHouseID, recorded, strFail) || !NettingOwnPartOk(recorded, *it, false, strFail))
        return false;
    CMutableTransaction mtx;
    SettleNet n;
    std::vector<int64_t> vNet;
    std::vector<uint32_t> vInputHouse;
    if (!BuildNettingTx(r, mapHouse, false, mtx, n, vNet, vInputHouse, strFail))
        return false;
    // And every house's bundles must be on the chain before we lock coins against the debt they make.
    if (!NettingBundlesOnChain(r, strFail))
        return false;
    const int64_t nNet = vNet[std::lower_bound(r.vHouseID.begin(), r.vHouseID.end(), nOwnHouseID) - r.vHouseID.begin()];
    const bool fStarter = nOwnHouseID == r.nStarter;
    if (fStarter && (r.nFee < 0 || r.nFee > maxTxFee)) {
        strFail = strprintf("The round's fee %s is above -maxtxfee (%s)!", FormatMoney(r.nFee), FormatMoney(maxTxFee)); return false;
    }
    const uint64_t nFundPrice = r.nRoundRate;   // the round's one rate
    if (nFundPrice == 0) { strFail = "The round has no rate - start a new round!"; return false; }
    const CAmount nNeed = (nNet < 0 ? WalletMgToSats((uint64_t)(-nNet), nFundPrice) : 0) + (fStarter ? r.nFee : 0);
    // A round where every net is zero has no payments: the starter's change is then its one output, so fund enough
    // for change to be kept.
    const bool fNoPayments = std::none_of(vNet.begin(), vNet.end(), [](int64_t v) { return v > 0; });
    const CAmount nTarget = nNeed + (fStarter && fNoPayments ? NETTING_MIN_CHANGE : 0);

    // A second fundnetting frees what this wallet locked for this round (its recorded funding), never the outpoints the
    // blob names: those come from a counterparty, and may be coins locked for another round or by lockunspent. On a
    // failure below they are locked again.
    const std::vector<COutPoint> vPrevLocked = recorded.vFunding;
    for (const COutPoint& out : vPrevLocked)
        UnlockCoin(out);
    auto relockPrev = [this, &vPrevLocked]() {
        for (const COutPoint& out : vPrevLocked)
            LockCoin(out);
    };
    it->vFunding.clear();
    it->scriptChange = CScript();
    if (nTarget > 0) {
        // Confirmed coins only: every house looks the funding up in its own UTXO set.
        std::vector<COutput> vCoins, vConfirmed;
        AvailableCoins(vCoins, true);
        for (const COutput& o : vCoins)
            if (o.nDepth >= 1)
                vConfirmed.push_back(o);
        std::set<CInputCoin> setCoins;
        CAmount nValueRet = 0;
        if (!SelectCoins(vConfirmed, nTarget, setCoins, nValueRet)) {
            relockPrev();
            strFail = strprintf("Could not fund %s from confirmed coins!", FormatMoney(nTarget)); return false;
        }
        CPubKey pubChange;
        if (!GetKeyFromPool(pubChange)) { relockPrev(); strFail = "Keypool ran out!"; return false; }
        it->scriptChange = GetScriptForDestination(pubChange.GetID());
        for (const CInputCoin& c : setCoins)
            it->vFunding.push_back(c.outpoint);
    }
    it->fFunded = true;
    if (!WriteNettingPart(this, r, *it, strFail)) {
        relockPrev();
        return false;
    }
    for (const COutPoint& out : it->vFunding)
        LockCoin(out);   // in memory only: a restart (or lockunspent) frees them if the round is dropped
    strRoundOut = EncodeNettingRound(r);
    return true;
}

bool CWallet::SignNetting(std::string& strFail, std::string& strRoundOut, uint256& txidOut, std::string& strHexOut,
                          int64_t& nNetOut, CAmount& nPaysOut, uint32_t nOwnHouseID, const std::string& strRound,
                          bool fSend)
{
    strFail = "Unknown error!";
    strRoundOut.clear();
    txidOut.SetNull();
    strHexOut.clear();
    nNetOut = 0;
    nPaysOut = 0;
    if (!HasWallets()) { strFail = "No active wallet!"; return false; }
    SettleNetRoundV1 r;
    if (!DecodeNettingRound(strRound, r, strFail))
        return false;
    const auto itOwn = std::lower_bound(r.vHouseID.begin(), r.vHouseID.end(), nOwnHouseID);
    if (itOwn == r.vHouseID.end() || *itOwn != nOwnHouseID) { strFail = strprintf("House %u is not in this round!", nOwnHouseID); return false; }
    const size_t nOwn = itOwn - r.vHouseID.begin();
    if (!std::binary_search(r.vHouseID.begin(), r.vHouseID.end(), r.nStarter)) { strFail = "The round's starter is not in the round!"; return false; }

    LOCK2(cs_main, cs_wallet);

    // The round file passes through other hands, so bound what it can make this house sign: it must expire soon (a
    // signed round can be sent again after an attestation displaces it), and the fee it pays as starter is capped.
    const uint32_t nTip = (uint32_t)chainActive.Height();
    if (r.nExpiryHeight == 0 || r.nExpiryHeight <= nTip || r.nExpiryHeight > nTip + NETTING_MAX_EXPIRY_BLOCKS) {
        strFail = strprintf("The round must expire within %u blocks (expiry height %u, tip %u)!",
                            NETTING_MAX_EXPIRY_BLOCKS, r.nExpiryHeight, nTip);
        return false;
    }
    if (nOwnHouseID == r.nStarter && (r.nFee < 0 || r.nFee > maxTxFee)) {
        strFail = strprintf("The round's fee %s is above -maxtxfee (%s)!", FormatMoney(r.nFee), FormatMoney(maxTxFee));
        return false;
    }
    if (!NettingRoundTermsOk(this, r, nOwnHouseID, strFail))
        return false;
    // Our own part must be exactly what this wallet built when it joined and funded (presentment key, bundles, funding
    // and change), as CompleteSettle signs only the exchange it proposed: a key held, coins ours and change ours is not
    // enough, since a relaying house could empty our bundle or move other coins of ours into our funding.
    {
        const auto itPart = std::lower_bound(r.vPart.begin(), r.vPart.end(), nOwnHouseID,
                                             [](const SettleNetRoundPart& p, uint32_t nID) { return p.nHouseID < nID; });
        if (itPart == r.vPart.end() || itPart->nHouseID != nOwnHouseID) {
            strFail = strprintf("House %u has not joined!", nOwnHouseID); return false;
        }
        SettleNetRoundPart recorded;
        if (!ReadNettingPart(this, r, nOwnHouseID, recorded, strFail) || !NettingOwnPartOk(recorded, *itPart, true, strFail))
            return false;
    }
    for (const uint32_t nID : r.vHouseID)
        AbandonDisplacedSettles(this, nID, nID);
    std::map<uint32_t, CHouse> mapHouse;
    if (!NettingPreflight(r.vHouseID, mapHouse, strFail))
        return false;
    CMutableTransaction mtx;
    SettleNet n;
    std::vector<int64_t> vNet;
    std::vector<uint32_t> vInputHouse;
    if (!BuildNettingTx(r, mapHouse, true, mtx, n, vNet, vInputHouse, strFail))
        return false;
    nNetOut = vNet[nOwn];

    // Every bundle must be what the chain holds: real undemanded notes of its issuer on its presenter's key.
    if (!NettingBundlesOnChain(r, strFail))
        return false;
    // Our own part (recorded above): our presentment key, our funding coins and our change are still ours.
    const SettleNetRoundPart& own = r.vPart[nOwn];
    CKey keyPresent;
    if (!own.vchPresentKey.empty() && !GetKey(CPubKey(own.vchPresentKey).GetID(), keyPresent)) {
        strFail = "This wallet does not hold our presentment key!"; return false;
    }
    CAmount nFundingIn = 0;
    for (const COutPoint& out : own.vFunding) {
        Coin coin;
        if (!pcoinsTip->GetCoin(out, coin) || !(::IsMine(*this, coin.out.scriptPubKey) & ISMINE_SPENDABLE)) {
            strFail = "A funding coin in our part is not ours!"; return false;
        }
        nFundingIn += coin.out.nValue;
    }
    if (!own.scriptChange.empty() && !(::IsMine(*this, own.scriptChange) & ISMINE_SPENDABLE)) {
        strFail = "The change address in our part is not ours!"; return false;
    }
    // What this house pays: its funding less the change it gets back (BuildNettingTx keeps change >= the minimum).
    nPaysOut = nFundingIn;
    for (const CTxOut& out : mtx.vout)
        if (!own.scriptChange.empty() && out.scriptPubKey == own.scriptChange)
            nPaysOut -= out.nValue;

    // Continue on the transaction others have signed, if it is the same one we built.
    if (!r.vchTx.empty()) {
        CMutableTransaction mtxPrev;
        SettleNet prev;
        try {
            CDataStream ss(r.vchTx, SER_NETWORK, PROTOCOL_VERSION);
            ss >> mtxPrev;
        } catch (const std::exception&) { strFail = "Undecodable transaction in the round!"; return false; }
        if (!DecodeSettlePayload(mtxPrev.vchSettlePayload, prev)) { strFail = "Undecodable payload in the round!"; return false; }
        // The signature vectors come from a counterparty and are indexed at nOwn below; the terms comparison replaces
        // them, so check their shape here (a short one would be written past its end, or drop our sigs).
        const size_t nH = n.vHouseID.size();
        if (prev.vHouseID.size() != nH || prev.vApproverIndex.size() != nH || prev.vApproverSig.size() != nH ||
                prev.vPresentSig.size() != nH || prev.vPresentKey.size() != nH) {
            strFail = "The round's transaction has a malformed signature list - start a new round!"; return false;
        }
        bool fSame = mtxPrev.nVersion == mtx.nVersion && mtxPrev.nSettleOp == mtx.nSettleOp &&
                     mtxPrev.nLockTime == mtx.nLockTime && mtxPrev.vin.size() == mtx.vin.size() &&
                     mtxPrev.vout == mtx.vout;
        for (size_t i = 0; fSame && i < mtx.vin.size(); i++)
            fSame = mtxPrev.vin[i].prevout == mtx.vin[i].prevout && mtxPrev.vin[i].nSequence == mtx.vin[i].nSequence;
        SettleNet prevTerms = prev;
        prevTerms.vPresentSig.assign(n.vHouseID.size(), std::vector<unsigned char>());
        prevTerms.vApproverIndex.assign(n.vHouseID.size(), std::vector<uint32_t>());
        prevTerms.vApproverSig.assign(n.vHouseID.size(), std::vector<std::vector<unsigned char>>());
        CDataStream ssA(SER_NETWORK, PROTOCOL_VERSION), ssB(SER_NETWORK, PROTOCOL_VERSION);
        ssA << prevTerms;
        ssB << n;
        if (!fSame || prev.vHouseID.size() != n.vHouseID.size() || ssA.str() != ssB.str()) {
            strFail = "The round's transaction no longer matches the chain (a house's record changed since "
                      "signing began) - start a new round!";
            return false;
        }
        mtx = mtxPrev;
        n = prev;
    }

    WriteC1Payload(mtx.vchSettlePayload, n);   // signed over the finished tx (the signature lists are stripped)
    std::vector<uint256> vNetCanonical;   // every house's permanent id, in payload order
    for (const uint32_t nID : n.vHouseID)
        vNetCanonical.push_back(mapHouse[nID].houseID);
    const uint256 sighash = SettleNetSigHash(CTransaction(mtx), SettleHousesID(vNetCanonical));
    n.vApproverIndex[nOwn].clear();
    n.vApproverSig[nOwn].clear();
    if (!SignSettleApprovers(this, mapHouse[nOwnHouseID], sighash, n.vApproverIndex[nOwn], n.vApproverSig[nOwn], strFail))
        return false;
    if (!own.vchPresentKey.empty() && !keyPresent.Sign(sighash, n.vPresentSig[nOwn])) {
        strFail = "Failed to sign as presenter!"; return false;
    }
    {
        CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
        ss << n;
        mtx.vchSettlePayload.assign(ss.begin(), ss.end());
    }

    // Our inputs (the input sighash binds the payload minus its signature fields, creditbind.h, so the other houses'
    // signatures can land in any order).
    const CTransaction txToSign(mtx);
    for (size_t i = 0; i < mtx.vin.size(); i++) {
        if (vInputHouse[i] != nOwnHouseID)
            continue;
        Coin coin;
        if (!pcoinsTip->GetCoin(mtx.vin[i].prevout, coin)) { strFail = "One of our inputs is spent!"; return false; }
        SignatureData sigdata;
        if (!ProduceSignature(TransactionSignatureCreator(this, &txToSign, (unsigned int)i, coin.out.nValue, SIGHASH_ALL),
                              coin.out.scriptPubKey, sigdata)) {
            strFail = "Signing our inputs failed!"; return false;
        }
        UpdateTransaction(mtx, (unsigned int)i, sigdata);
    }
    {
        CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
        ss << mtx;
        r.vchTx.assign(ss.begin(), ss.end());
    }
    strRoundOut = EncodeNettingRound(r);

    // The last signature sends it.
    bool fComplete = true;
    for (size_t i = 0; i < n.vHouseID.size() && fComplete; i++)
        fComplete = !n.vApproverSig[i].empty() && (n.vPresentKey[i].empty() || !n.vPresentSig[i].empty());
    for (size_t i = 0; i < mtx.vin.size() && fComplete; i++)
        fComplete = !mtx.vin[i].scriptSig.empty();
    if (!fComplete)
        return true;
    if (!fSend) {
        strHexOut = EncodeHexTx(CTransaction(mtx));
        return true;
    }

    CWalletTx walletTx;
    walletTx.fTimeReceivedIsTxTime = true;
    walletTx.fFromMe = true;
    walletTx.BindWallet(this);
    walletTx.SetTx(MakeTransactionRef(std::move(mtx)));
    CReserveKey reserveKey(this);
    CValidationState state;
    if (!CommitTransaction(walletTx, reserveKey, g_connman.get(), state)) {
        strFail = "Failed to send the round! Reject reason: " + FormatStateMessage(state); return false;
    }
    // CommitTransaction keeps a refused tx, so a refused round would stay in this wallet, never confirm once its priors
    // moved, and hide the notes it presents. Abandon it, as every other credit op does (RefusedByPool); the signers
    // build a new round once the cause clears.
    if (RefusedByPool(this, walletTx, state, strFail)) {
        strFail = "The round was refused, and is abandoned here: " + strFail.substr(strFail.find(' ') + 1);
        return false;
    }
    bool fPooled;
    {
        LOCK(mempool.cs);
        fPooled = mempool.exists(walletTx.tx->GetHash());
    }
    if (!fPooled) {
        AbandonTransaction(walletTx.tx->GetHash());
        strFail = "The round was not taken into the mempool, and is abandoned here";
        return false;
    }
    txidOut = walletTx.tx->GetHash();
    return true;
}


//
// The discount ceremony, recourse, and the house-held twins of RETIRE /
// CLAIM. All of it lives here rather than beside the other bill ops
// because all of it needs SignHouseApprovers (the M-of-N gather) and
// HouseStateChangePending (the one-op-per-house fail-fast), both defined above
// this point and below those.
//

/** Gather the reserve proof set (as a mint proves its reserves) and the
 * DISJOINT funding pool it must not spend.
 *
 * Prove the FEWEST LARGEST plain single-key candidates that cover needUnits, and
 * fund from what is left. Both halves are load-bearing: proving everything
 * sweeps the small coins into the proof set and starves the transaction of
 * anything to pay dust + fee with, and VerifyReserveProofs rejects outright a
 * transaction that spends a coin it proves ("-spends-reserve").
 *
 * MintNote and AttestHouse carry their own inline copies of this. Unlike the
 * coin tagger, a drifted copy here fails LOUDLY (at ATMP, on a reject string)
 * because consensus re-verifies every proof itself. */
static bool GatherHouseReserveProofs(CWallet* pwallet, const CHouse& house, uint64_t needUnits,
                                     uint32_t nAsOfHeight, const uint256& hashAsOf, int nNextH,
                                     std::vector<AttestProof>& vProofsOut,
                                     std::vector<COutput>& vFeePoolOut,
                                     CAmount& amountProvenOut, std::string& strFail, HouseTillTokens& vTokensOut)
{
    vProofsOut.clear();
    vFeePoolOut.clear();
    vTokensOut.clear();
    amountProvenOut = 0;

    std::vector<COutput> vCoins;
    pwallet->AvailableCoins(vCoins, true /* fOnlySafe */);

    struct ReserveCand { COutPoint outpoint; CTxOut txout; CKeyID keyid; };
    std::vector<ReserveCand> vCand;
    for (const COutput& out : vCoins) {
        const COutPoint outpoint(out.tx->GetHash(), out.i);
        const CTxOut& txout = out.tx->tx->vout[out.i];
        Coin coin;
        bool fReserve = out.nDepth >= 1 && out.fSpendable &&
                pcoinsTip->GetCoin(outpoint, coin) && !coin.IsSpent() &&
                coin.nHeight <= nAsOfHeight &&
                !(coin.fBitAsset || coin.fBitAssetControl || coin.fBill ||
                  coin.fBillEscrow || coin.fHouseEscrow || coin.fNote) &&
                !(coin.IsCoinBase() && nNextH - (int)coin.nHeight < COINBASE_MATURITY);
        CKeyID keyid;
        if (fReserve) {
            CTxDestination dest;
            fReserve = ExtractDestination(txout.scriptPubKey, dest);
            if (fReserve) {
                if (const CKeyID* id = boost::get<CKeyID>(&dest)) keyid = *id;
                else if (const WitnessV0KeyHash* wid = boost::get<WitnessV0KeyHash>(&dest)) keyid = CKeyID(*wid);
                else fReserve = false;
            }
            CKey probe;
            if (fReserve) fReserve = pwallet->GetKey(keyid, probe);
            if (fReserve)
                fReserve = txout.scriptPubKey == GetScriptForDestination(keyid) ||
                           txout.scriptPubKey == GetScriptForDestination(WitnessV0KeyHash(keyid));
        }
        if (fReserve) { ReserveCand c; c.outpoint = outpoint; c.txout = txout; c.keyid = keyid; vCand.push_back(c); }
        else vFeePoolOut.push_back(out);
    }
    std::sort(vCand.begin(), vCand.end(),
        [](const ReserveCand& a, const ReserveCand& b) { return a.txout.nValue > b.txout.nValue; });

    size_t nProven = 0;
    for (; nProven < vCand.size() && nProven < MAX_ATTEST_PROOFS; nProven++) {
        if (WalletGoldCap(house, nNextH, true, amountProvenOut) >= needUnits)   // the till cap (30-day highest ask)
            break;
        const ReserveCand& c = vCand[nProven];
        CKey key;
        if (!pwallet->GetKey(c.keyid, key)) { strFail = "Lost a reserve key mid-build!"; return false; }
        AttestProof proof;
        proof.outpoint = c.outpoint;
        const CPubKey pub = key.GetPubKey();
        proof.vchPubKey = std::vector<unsigned char>(pub.begin(), pub.end());
        const uint256 challenge = HouseAttestChallenge(house.houseID, nAsOfHeight, hashAsOf, c.outpoint);
        if (!key.Sign(challenge, proof.vchSig)) { strFail = "Failed to sign a reserve proof!"; return false; }
        vProofsOut.push_back(proof);
        amountProvenOut += c.txout.nValue;
    }
    // The unproven (smaller) candidates rejoin the fee pool.
    std::set<COutPoint> setProven;
    for (const AttestProof& pr : vProofsOut) setProven.insert(pr.outpoint);
    for (size_t i = nProven; i < vCand.size(); i++) {
        const COutPoint& op = vCand[i].outpoint;
        if (setProven.count(op))
            continue;
        for (const COutput& out : vCoins) {
            if (COutPoint(out.tx->GetHash(), out.i) == op) { vFeePoolOut.push_back(out); break; }
        }
    }
    if (vProofsOut.empty() && needUnits > 0) {
        strFail = "The house holds no confirmed plain sECX coin to prove - a discount mints, so it needs the till floor!";
        return false;
    }
    // From the gold and USD switch, its gold and USD token coins when the sECX alone falls short (as MintNote).
    if (needUnits > WalletGoldCap(house, nNextH, true, amountProvenOut) &&
            !WalletTokenReserveProofs(pwallet, house, nAsOfHeight, hashAsOf, nNextH, MAX_ATTEST_PROOFS - vProofsOut.size(),
                                      vProofsOut, vTokensOut, strFail))
        return false;
    return true;
}

// The seller's live discount proposal for a bill, remembered under the bill's holder key ("fbdiscount/<bill id>"):
// completediscount checks the house's transaction against it (as completesettle checks against
// SETTLE_PROPOSAL_DESTDATA). One live proposal per bill: a newer one replaces it.
static std::string DiscountProposalDestKey(uint32_t nBillID)
{
    return strprintf("fbdiscount/%u", nBillID);
}

bool CWallet::ProposeDiscount(std::string& strFail, std::string& strHexOut, uint32_t nBillID,
                              uint32_t nHouseID, const CAmount& amountPrice, uint32_t nExpiryBlocks)
{
    strFail = "Unknown error!";
    strHexOut.clear();
    if (!HasWallets()) { strFail = "No active wallet!"; return false; }
    if (nBillID == 0 || nHouseID == 0) { strFail = "Bill id and house id must both be nonzero!"; return false; }
    // 0 = the default (a quarter of the most). The bound makes "no later than the proposal's expiry" mean something at
    // completediscount; signdiscount refuses outside it too.
    if (nExpiryBlocks > BILL_DISCOUNT_MAX_EXPIRY_AHEAD) {
        strFail = strprintf("The offer must expire within 1 to %u blocks!", BILL_DISCOUNT_MAX_EXPIRY_AHEAD); return false;
    }

    LOCK2(cs_main, cs_wallet);

    CBill bill;
    if (!pbilltree->GetBill(nBillID, bill)) { strFail = "Unknown bill!"; return false; }
    if (bill.status != BILL_STATUS_ACTIVE) { strFail = "Bill is not active!"; return false; }
    if (bill.nOwnerHouseID != 0) {
        strFail = strprintf("Bill %u is already in house %u's loan book - it can only leave by HRETIRE or HCLAIM!",
                            nBillID, bill.nOwnerHouseID);
        return false;
    }
    const int nNextHeight = chainActive.Height() + 1;
    // By height, and as consensus judges it (clock time), which reads the maturity only after the authorizers.
    if ((uint32_t)nNextHeight >= bill.nMaturityHeight || DiscountBillMaturedAt(bill, nNextHeight)) {
        strFail = "Bill has matured - a discount buys UNMATURED paper (present it for payment instead)!";
        return false;
    }
    if (BillChainFull(bill, nNextHeight, strFail))
        return false;
    // Consensus mirror (bad-bill-discount-tenor): maturity + grace within the collection window.
    if ((uint64_t)bill.nMaturityHeight + bill.nGraceBlocks >
            (uint64_t)nNextHeight + Params().GetConsensus().nCollectWindow) {
        strFail = strprintf("Bill matures (with grace) %u blocks ahead - a house buys only bills due within %u blocks "
                            "(about 6 months), so a failed house's book always runs off before its holders are paid!",
                            (unsigned)(bill.nMaturityHeight + bill.nGraceBlocks - (uint32_t)nNextHeight),
                            (unsigned)Params().GetConsensus().nCollectWindow);
        return false;
    }

    // We must be the seller: the discount's title spend and both seller
    // signatures come from the holder key.
    CKey keyProbe;
    if (!GetKey(CPubKey(bill.vchHolderPubKey).GetID(), keyProbe)) {
        strFail = "This wallet does not hold the bill (holder key missing) - propose from the SELLER's wallet!";
        return false;
    }

    CHouse house;
    if (!phousetree->GetHouse(nHouseID, house)) { strFail = "Unknown house!"; return false; }
    if (HouseEffectiveStatus(house, nNextHeight) != HOUSE_STATUS_OPEN) {
        strFail = "House is not effectively open - a stressed or deferred house may not expand its book!";
        return false;
    }
    // The shape check: the custody key may not sell to itself.
    if (bill.vchHolderPubKey == house.vchRedemptionDestPK) {
        strFail = "This house's own custody key holds the bill - a house cannot buy paper from itself!";
        return false;
    }
    if (amountPrice <= 0 || amountPrice > bill.amount) {
        strFail = strprintf("Price must be positive and at or below the face (%d mg) - a house may never book a bill above face!",
                            (int64_t)bill.amount);
        return false;
    }

    DiscountProposalV1 prop;
    prop.nBillID = nBillID;
    prop.nHouseID = nHouseID;
    prop.amountPrice = amountPrice;
    prop.vchSellerPubKey = bill.vchHolderPubKey;
    prop.outTitle = bill.outTitle;
    prop.nExpiryHeight = (uint32_t)chainActive.Height() +
            (nExpiryBlocks ? nExpiryBlocks : BILL_DISCOUNT_MAX_EXPIRY_AHEAD / 4);

    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << prop;
    strHexOut = HexStr(ss.begin(), ss.end());
    // Remembered under the holder key, replacing any earlier proposal for this bill (erase first: the address book's
    // in-memory insert keeps an existing value); completediscount signs only against it.
    const CKeyID keyHolder = CPubKey(bill.vchHolderPubKey).GetID();
    EraseDestData(keyHolder, DiscountProposalDestKey(nBillID));
    if (!AddDestData(keyHolder, DiscountProposalDestKey(nBillID), strHexOut)) {
        strFail = "Could not record the proposal in the wallet!";
        strHexOut.clear();
        return false;
    }
    return true;
}

std::string DiscountPriceWarning(uint64_t nFaceMg, uint64_t nPriceMg, uint32_t nRefHouseID, uint64_t nRepayRate,
                                 uint32_t nHouseID, uint64_t nPriceRate)
{
    if (nRepayRate == 0)
        return strprintf("The bill's reference house %u has no rate, so what the bill repays can't be valued: check it "
                         "before handing the signed hex to the seller", nRefHouseID);
    if (nPriceRate == 0)
        return strprintf("House %u has no 30-day ask, so the notes it pays for the bill can't be valued: check it before "
                         "handing the signed hex to the seller", nHouseID);
    const CAmount amountFace = WalletMgToSats(nFaceMg, nRepayRate);
    const CAmount amountPrice = WalletMgToSats(nPriceMg, nPriceRate);
    if (amountFace >= amountPrice)
        return "";
    return strprintf("At today's rates the bill repays %s sECX (its face, %u mg, at reference house %u's 30-day highest ask "
                     "of %u sats/g), less than the %s sECX the notes paid for it are worth (the price, %u mg, at house %u's "
                     "own 30-day highest ask of %u sats/g): even paid in full it returns less than it costs. Check the "
                     "reference house's rate before handing the signed hex to the seller",
                     FormatMoney(amountFace), nFaceMg, nRefHouseID, nRepayRate,
                     FormatMoney(amountPrice), nPriceMg, nHouseID, nPriceRate);
}

bool CWallet::SignDiscount(std::string& strFail, std::string& strHexTxOut,
                           const std::string& strHexProposal, const CAmount& nFee, DiscountFigures* pFigures)
{
    strFail = "Unknown error!";
    strHexTxOut.clear();
    if (pFigures)
        *pFigures = DiscountFigures();
    if (!HasWallets()) { strFail = "No active wallet!"; return false; }

    DiscountProposalV1 prop;
    if (!IsHex(strHexProposal)) { strFail = "Proposal is not hex!"; return false; }
    try {
        std::vector<unsigned char> vch = ParseHex(strHexProposal);
        CDataStream ss(vch, SER_NETWORK, PROTOCOL_VERSION);
        ss >> prop;
        if (!ss.empty()) { strFail = "Trailing bytes in proposal!"; return false; }
    } catch (const std::exception&) { strFail = "Undecodable proposal!"; return false; }
    if (prop.nVersion != 1) { strFail = "Unknown proposal version!"; return false; }
    if (prop.nBillID == 0 || prop.nHouseID == 0 || prop.amountPrice <= 0) {
        strFail = "Malformed proposal!"; return false;
    }

    LOCK2(cs_main, cs_wallet);

    // This fail-fast is the layer that tells the OPERATOR. ATMP carries the
    // slot guard too (the mirror guard keyed on GetHouseSlotIDs both sides),
    // but CommitTransaction returns true unconditionally, so without
    // this check the collision would surface to the caller as a successful
    // txid for a transaction that was never admitted. Both layers are
    // load-bearing: this one for the message, ATMP's for every other
    // implementation and for hostile peers.
    if (HouseStateChangePending(this, prop.nHouseID, nFee)) {
        strFail = "A house-state-changing op for this house is already in the mempool "
                  "(a second one would brick our own BMM template) - retry next block!" + HouseSlotFeeHint();
        return false;
    }

    const int nNextHeight = chainActive.Height() + 1;

    CBill bill;
    if (!pbilltree->GetBill(prop.nBillID, bill)) { strFail = "Unknown bill!"; return false; }
    if (bill.status != BILL_STATUS_ACTIVE) { strFail = "Bill is not active!"; return false; }
    if (bill.nOwnerHouseID != 0) {
        strFail = strprintf("Bill %u is already in house %u's loan book!", prop.nBillID, bill.nOwnerHouseID);
        return false;
    }
    if ((uint32_t)nNextHeight >= bill.nMaturityHeight || DiscountBillMaturedAt(bill, nNextHeight)) {
        strFail = "Bill has matured!";   // by height, or in clock time as consensus judges it
        return false;
    }
    if (BillChainFull(bill, nNextHeight, strFail))
        return false;
    // The proposal is unsigned, so every one of its claims is re-derived from
    // the record here; only the price and the expiry are the seller's to set.
    if (prop.vchSellerPubKey != bill.vchHolderPubKey) {
        strFail = "Proposal's seller key is not the bill's current holder - the offer is stale!";
        return false;
    }
    if (prop.outTitle != bill.outTitle) {
        strFail = "Proposal's title outpoint does not match the record - the offer is stale!";
        return false;
    }
    if (prop.amountPrice > bill.amount) {
        strFail = "Proposed price exceeds the bill's face - a house may never book a bill above face!";
        return false;
    }

    CHouse house;
    if (!phousetree->GetHouse(prop.nHouseID, house)) { strFail = "Unknown house!"; return false; }
    if (HouseEffectiveStatus(house, nNextHeight) != HOUSE_STATUS_OPEN) {
        strFail = "House is not effectively open (stressed/deferred/insolvent/wounddown) - discounting blocked!";
        return false;
    }
    if (bill.vchHolderPubKey == house.vchRedemptionDestPK) {
        strFail = "This house's own custody key holds the bill - a house cannot buy paper from itself!";
        return false;
    }

    // -- consensus fail-fasts, in check order ---------------------------------
    const uint64_t nPrice = (uint64_t)prop.amountPrice;
    if (house.nMintedUnits > (uint64_t)MAX_MONEY - nPrice ||
            house.nMintedUnits + nPrice > (uint64_t)MAX_MONEY - house.nDepositUnits ||
            house.nMintedUnits + nPrice + house.nDepositUnits > WalletGoldCap(house, nNextHeight, false)) {
        strFail = "Discount would exceed the capital cap (notes + deposits + price <= the ramped sECX escrow capacity less the notes owed by open swaps: gethousecapital capital_cap_mg)!";
        return false;
    }
    if (house.nLoanBookFace > LOAN_BOOK_MAX_FACE - (uint64_t)bill.amount) {
        strFail = "Discount would overflow the loan-book envelope!";
        return false;
    }
    // The endorsement fee floor: a discount IS an endorsement.
    const CAmount nFeeFloor = BillEndorseFeeFloor(bill.vEndorsement.size() + 1);
    if (nFee < nFeeFloor) {
        strFail = strprintf("Fee %d is below the endorsement fee floor %d for a chain of %u links!",
                            (int64_t)nFee, (int64_t)nFeeFloor, (unsigned)(bill.vEndorsement.size() + 1));
        return false;
    }

    // -- reserve proofs, and the disjoint funding pool -------------------------
    const uint32_t nAsOfHeight = (uint32_t)chainActive.Height();
    const uint256 hashAsOf = chainActive.Tip()->GetBlockHash();
    std::vector<AttestProof> vReserveProofs;
    std::vector<COutput> vFeePool;
    CAmount amountProven = 0;
    // Prove the sECX the till floor needs (GOLD_B.md §5; the fewest largest coins that cover it).
    HouseTillTokens vTillTokens;
    if (!GatherHouseReserveProofs(this, house, house.nMintedUnits + nPrice, nAsOfHeight, hashAsOf,
                                  nNextHeight, vReserveProofs, vFeePool, amountProven, strFail, vTillTokens))
        return false;
    if (house.nMintedUnits + nPrice > WalletGoldCap(house, nNextHeight, true, amountProven, &vTillTokens)) {
        strFail = "Discount would exceed the till cap (notes + price <= sECX this wallet can prove / 2%, at the house's 30-day highest ask)!";
        return false;
    }

    // -- match funding on the POST state ---------------------------------------
    // Derived and self-curing, but a silent reject otherwise: consensus applies
    // the deltas and then tests, so the fail-fast must do exactly the same.
    {
        CHouse post = house;
        post.nMintedUnits += nPrice;
        post.nLoanBookFace += (uint64_t)bill.amount;
        post.SetLoanWtMaturity(post.LoanWtMaturity() +
                (unsigned __int128)(uint64_t)bill.amount *
                (unsigned __int128)TermClockMaturity(bill.nIssuedHeight, bill.nMaturityHeight)
                        .ValueOr((uint64_t)(bill.nMaturityHeight - bill.nIssuedHeight)));
        if (!HouseMatchFundingOK(post, nNextHeight)) {
            strFail = "Discount would leave the house funding a longer book with shorter money "
                      "(match funding) - lengthen deposits or let the book run off first!";
            return false;
        }
    }

    // -- what the house takes on, worked out before any signature --------------
    // The face repays at the bill's reference house's 30-day highest ask (D-2026-11-20-1: consensus's BillRepaymentOwed),
    // its window ending at that house's failure if it has failed. The price is paid in THIS house's notes, so it is worth
    // what they are counted at: this house's own 30-day highest ask, the rate its capital and till caps count them at
    // (WalletGoldCap). Valuing the price at the reference house's rate let a seller's own reference house, posting
    // 1 sat/g, show a loss of nothing for any price.
    DiscountFigures figures;
    figures.nFaceMg = (uint64_t)bill.amount;
    figures.nPriceMg = nPrice;
    figures.amountBond = bill.amountEscrow;
    figures.nRefHouseID = bill.nRefHouseID;
    {
        std::string strNoRate;
        if (!WalletHouseRate(bill.nRefHouseID, true, figures.nRepayRate, strNoRate, 30, WalletRefAnchor(bill.nRefHouseID)))
            figures.nRepayRate = 0;
        if (!WalletHouseRate(house.nHouseID, true, figures.nPriceRate, strNoRate))   // an open house: no failure anchor
            figures.nPriceRate = 0;
    }
    if (figures.nRepayRate != 0)
        figures.amountMaxDeficiency = std::max<CAmount>(0, WalletMgToSats(figures.nFaceMg, figures.nRepayRate) - bill.amountEscrow);
    if (figures.nPriceRate != 0)
        figures.amountMaxLoss = std::max<CAmount>(0, WalletMgToSats(figures.nPriceMg, figures.nPriceRate) - bill.amountEscrow);
    // A warning, not a refusal: nothing is broadcast here (the signed hex reaches the seller only if the operator hands
    // it over), houses' rates differ and move, and a price may equal the face, so any refusal margin would be a policy
    // figure of its own. The warning and max_loss reach the operator with the hex.
    figures.strWarning = DiscountPriceWarning(figures.nFaceMg, figures.nPriceMg, figures.nRefHouseID, figures.nRepayRate,
                                              house.nHouseID, figures.nPriceRate);

    // -- build the transaction: inputs AND outputs final before ANY signature --
    // The shared digest binds hashPrevouts and hashOutputs, so unlike AttestHouse
    // (whose digest binds outputs only) nothing may be appended after signing.
    BillDiscount d;
    d.nBillID = prop.nBillID;
    d.nHouseID = prop.nHouseID;
    d.amountPrice = prop.amountPrice;
    d.amountFace = bill.amount;
    d.nBillMaturityHeight = bill.nMaturityHeight;
    // One note coin for the whole price. The seller splits it with transfernote
    // if they want to; minting a fixed fan-out here would only guess wrong.
    d.nNoteOutputs = 1;
    d.vUnits.push_back(nPrice);
    d.vchCustodyPubKey = house.vchRedemptionDestPK;
    d.nExpiryHeight = prop.nExpiryHeight;
    if (d.nExpiryHeight == 0 ||
            (uint64_t)d.nExpiryHeight > (uint64_t)nNextHeight + BILL_DISCOUNT_MAX_EXPIRY_AHEAD ||
            (uint32_t)nNextHeight > d.nExpiryHeight) {
        strFail = "Proposal expiry is absent, already passed, or too far ahead - ask for a fresh proposal!";
        return false;
    }
    d.nAsOfHeight = nAsOfHeight;
    d.vReserveProofs = vReserveProofs;
    d.nPrevMintedUnits = house.nMintedUnits;
    d.nPrevLoanBookFace = house.nLoanBookFace;
    d.nPrevLoanWtMatHi = house.nLoanWtMatHi;
    d.nPrevLoanWtMatLo = house.nLoanWtMatLo;
    // The stored link is the CLASSIC endorsement, so the chain stays verifiable
    // from CBill alone. Its height and signature are the SELLER's to set in
    // round 3 (the shared digest excludes the whole endorsement, so patching it
    // later cannot invalidate our quorum signature), which also keeps the
    // BILL_ENDORSE_HEIGHT_SLACK window as fresh as possible.
    d.endorsement.vchFrom = bill.vchHolderPubKey;
    d.endorsement.vchTo = house.vchRedemptionDestPK;

    const CScript scriptSeller = BillScriptForPubKey(bill.vchHolderPubKey);

    CMutableTransaction mtx;
    mtx.nVersion = TRANSACTION_BILL_VERSION;
    mtx.nBillOp = BILL_OP_DISCOUNT;

    // vout[0] = the title into custody, vout[1..n] = the priced note leg to the
    // seller. The layout is PINNED by the shape gate, so change is appended
    // last and explicitly - CreateTransaction's random change position would
    // land inside it and produce a signed transaction that can never confirm.
    mtx.vout.push_back(CTxOut(BILL_TITLE_VALUE, BillScriptForPubKey(house.vchRedemptionDestPK)));
    for (size_t i = 0; i < d.vUnits.size(); i++)
        mtx.vout.push_back(CTxOut(NOTE_DUST_VALUE, scriptSeller));

    // The title passes through at par, so funding covers the note dust + fee.
    const CAmount nTarget = NOTE_DUST_VALUE * (CAmount)d.nNoteOutputs + nFee;
    std::set<CInputCoin> setCoins;
    CAmount nAmountRet = 0;
    if (!SelectCoins(vFeePool, nTarget, setCoins, nAmountRet)) {
        strFail = "Could not fund the note dust + fee separately from the reserve proof - "
                  "the house needs a spare liquid coin the discount is not proving as reserve!";
        return false;
    }
    // Change is drawn with GetKeyFromPool, not CReserveKey, because it may have
    // to be re-keyed: CReserveKey reserves ONCE and hands back the same pubkey on
    // every later call, so a collision loop over it would spin on one key.
    // reserveKey exists only to satisfy CommitTransaction (as in
    // ClaimBillEscrow).
    CReserveKey reserveKey(this);
    const CAmount nChange = nAmountRet - nTarget;
    if (nChange > 0) {
        CPubKey pubChange;
        CTxOut outChange;
        // The no-side-payment rule rejects ANY output past the note leg paying
        // the seller. In a single-wallet setup both keys come out of one
        // keypool, so re-key rather than emit a transaction both parties will
        // sign and consensus will refuse.
        for (int nTry = 0; nTry < 8; nTry++) {
            if (!GetKeyFromPool(pubChange)) { strFail = "Keypool ran out, please call keypoolrefill first!"; return false; }
            outChange = CTxOut(nChange, GetScriptForDestination(pubChange.GetID()));
            if (outChange.scriptPubKey != scriptSeller)
                break;
        }
        if (outChange.scriptPubKey == scriptSeller) {
            strFail = "Could not find a change key distinct from the seller's - keypoolrefill and retry!";
            return false;
        }
        if (!IsDust(outChange, ::dustRelayFee))
            mtx.vout.push_back(outChange);
    }

    // vin[0] = the title (the SELLER signs this one in round 3), then our funding.
    mtx.vin.push_back(CTxIn(bill.outTitle.hash, bill.outTitle.n, CScript()));
    for (const auto& coin : setCoins)
        mtx.vin.push_back(CTxIn(coin.outpoint.hash, coin.outpoint.n, CScript()));

    // -- our authority: the house quorum over the shared digest ----------------
    {
        WriteC1Payload(mtx.vchBillPayload, d);   // signed over the finished tx
        const uint256 sighash = BillDiscountSigHash(CTransaction(mtx), bill.billID, house.houseID);
        if (!SignHouseApprovers(this, house, sighash, d.vApproverIndex, d.vApproverSig, strFail))
            return false;
    }

    CDataStream ssPayload(SER_NETWORK, PROTOCOL_VERSION);
    ssPayload << d;
    mtx.vchBillPayload = std::vector<unsigned char>(ssPayload.begin(), ssPayload.end());

    // scriptSig-sign OUR funding inputs only. The input sighash binds the payload
    // minus its signature fields and the link's height (creditbind.h), and never
    // another input's scriptSig, so round 3 may fill those and sign vin[0]
    // without invalidating any of these.
    const CTransaction txToSign(mtx);
    unsigned int nIn = 1;
    for (const auto& coin : setCoins) {
        SignatureData sigdata;
        if (!ProduceSignature(TransactionSignatureCreator(this, &txToSign, nIn, coin.txout.nValue, SIGHASH_ALL), coin.txout.scriptPubKey, sigdata)) {
            strFail = "Signing the house's funding inputs failed!"; return false;
        }
        UpdateTransaction(mtx, nIn, sigdata);
        nIn++;
    }

    strHexTxOut = EncodeHexTx(CTransaction(mtx));
    if (pFigures)
        *pFigures = figures;
    return true;
}

bool CWallet::CompleteDiscount(std::string& strFail, uint256& txidOut, const std::string& strHexTx)
{
    strFail = "Unknown error!";
    if (!HasWallets()) { strFail = "No active wallet!"; return false; }

    CMutableTransaction mtx;
    if (!DecodeHexTx(mtx, strHexTx, true)) { strFail = "Undecodable transaction!"; return false; }
    if (mtx.nVersion != TRANSACTION_BILL_VERSION || mtx.nBillOp != BILL_OP_DISCOUNT) {
        strFail = "Not a bill discount transaction!"; return false;
    }
    BillDiscount d;
    if (!DecodeBillPayload(mtx.vchBillPayload, d)) { strFail = "Undecodable discount payload!"; return false; }

    LOCK2(cs_main, cs_wallet);

    const int nNextHeight = chainActive.Height() + 1;

    CBill bill;
    if (!pbilltree->GetBill(d.nBillID, bill)) { strFail = "Unknown bill!"; return false; }
    if (bill.status != BILL_STATUS_ACTIVE) { strFail = "Bill is not active!"; return false; }
    if (bill.nOwnerHouseID != 0) {
        strFail = strprintf("Bill %u is already in house %u's loan book!", d.nBillID, bill.nOwnerHouseID);
        return false;
    }
    if ((uint32_t)nNextHeight >= bill.nMaturityHeight || DiscountBillMaturedAt(bill, nNextHeight)) {
        strFail = "Bill has matured!";   // by height, or in clock time as consensus judges it
        return false;
    }
    if (BillChainFull(bill, nNextHeight, strFail))
        return false;

    // We are the seller. Everything below re-derives the house's claims from the
    // chain: this is the ONLY point at which the seller is protected, because
    // the round-1 proposal carried no signature of ours.
    CKey keyHolder;
    if (!GetKey(CPubKey(bill.vchHolderPubKey).GetID(), keyHolder)) {
        strFail = "This wallet does not hold the bill (holder key missing) - complete from the SELLER's wallet!";
        return false;
    }
    if (d.endorsement.vchFrom != bill.vchHolderPubKey) {
        strFail = "The transaction endorses from a key that is not the current holder!"; return false;
    }
    // The terms are the seller's, not the house's: the house's transaction must carry the proposal this wallet made for
    // this bill (proposediscount), at least its price, no later expiry. Without this the house could lower the price
    // (to 1 mg) or swap in another bill this seller holds, and this wallet would sign the bill away.
    DiscountProposalV1 prop;
    {
        std::string strProp;
        if (!GetDestData(CPubKey(bill.vchHolderPubKey).GetID(), DiscountProposalDestKey(d.nBillID), &strProp) ||
                !IsHex(strProp)) {
            strFail = strprintf("This wallet made no discount proposal for bill %u (or it was completed) - run "
                                "proposediscount first; REFUSING to sign!", d.nBillID);
            return false;
        }
        try {
            CDataStream ss(ParseHex(strProp), SER_NETWORK, PROTOCOL_VERSION);
            ss >> prop;
        } catch (const std::exception&) {
            strFail = "The stored discount proposal is unreadable - run proposediscount again!"; return false;
        }
    }
    if (prop.nBillID != d.nBillID || prop.nHouseID != d.nHouseID) {
        strFail = strprintf("This wallet offered bill %u to house %u, but the transaction sells bill %u to house %u - "
                            "REFUSING to sign!", prop.nBillID, prop.nHouseID, d.nBillID, d.nHouseID);
        return false;
    }
    if (d.amountPrice < prop.amountPrice) {
        strFail = strprintf("This wallet offered bill %u for %d mg, but the transaction pays %d mg - REFUSING to sign!",
                            d.nBillID, (int64_t)prop.amountPrice, (int64_t)d.amountPrice);
        return false;
    }
    if (prop.vchSellerPubKey != bill.vchHolderPubKey || prop.outTitle != bill.outTitle) {
        strFail = "The bill has moved since this wallet's proposal (holder key or title coin) - run proposediscount "
                  "again; REFUSING to sign!";
        return false;
    }
    if (d.nExpiryHeight > prop.nExpiryHeight) {
        strFail = strprintf("The transaction's expiry %u is later than this wallet's offer (%u) - REFUSING to sign!",
                            d.nExpiryHeight, prop.nExpiryHeight);
        return false;
    }
    CHouse house;
    if (!phousetree->GetHouse(d.nHouseID, house)) { strFail = "Unknown buying house!"; return false; }
    if (d.vchCustodyPubKey != house.vchRedemptionDestPK ||
            d.endorsement.vchTo != house.vchRedemptionDestPK) {
        strFail = "The title would not land on house's consensus-known custody key - REFUSING to sign!";
        return false;
    }
    if (d.amountFace != bill.amount || d.nBillMaturityHeight != bill.nMaturityHeight) {
        strFail = "The transaction states a face or maturity that is not this bill's - REFUSING to sign!";
        return false;
    }
    if (d.amountPrice <= 0 || d.amountPrice > d.amountFace) {
        strFail = "Price is out of range!"; return false;
    }

    // The money. Consensus requires every unit of the price to reach the seller
    // and nothing else in the transaction to pay them; verifying it here is what
    // keeps "the seller walks away with working capital" true rather than
    // assumed. vout[0] is the title and is exempt by construction.
    const CScript scriptSeller = BillScriptForPubKey(bill.vchHolderPubKey);
    if (mtx.vout.size() < (size_t)1 + d.nNoteOutputs ||
            (size_t)d.nNoteOutputs != d.vUnits.size()) {
        strFail = "Malformed note leg!"; return false;
    }
    uint64_t nUnitsToSeller = 0;
    for (size_t j = 1; j <= (size_t)d.nNoteOutputs; j++) {
        if (mtx.vout[j].nValue != NOTE_DUST_VALUE) { strFail = "A note output is not at the dust base!"; return false; }
        if (mtx.vout[j].scriptPubKey == scriptSeller)
            nUnitsToSeller += d.vUnits[j - 1];
    }
    if (nUnitsToSeller != (uint64_t)d.amountPrice) {
        strFail = strprintf("The note leg pays this wallet %d of the %d units offered - REFUSING to sign!",
                            nUnitsToSeller, (int64_t)d.amountPrice);
        return false;
    }
    for (size_t j = (size_t)d.nNoteOutputs + 1; j < mtx.vout.size(); j++) {
        if (mtx.vout[j].scriptPubKey == scriptSeller) {
            strFail = "An output past the note leg also pays the seller - consensus rejects this as a "
                      "side payment (the house must re-key its change and re-sign)!";
            return false;
        }
    }
    if (mtx.vout[0].nValue != BILL_TITLE_VALUE ||
            mtx.vout[0].scriptPubKey != BillScriptForPubKey(d.vchCustodyPubKey)) {
        strFail = "The title output is malformed!"; return false;
    }
    if (mtx.vin.empty() || mtx.vin[0].prevout != bill.outTitle) {
        strFail = "vin[0] is not this bill's title outpoint!"; return false;
    }

    // Both clocks the house started in round 2 can run out while the proposal
    // sits with us; neither would be surfaced by CommitTransaction.
    if (d.nAsOfHeight >= (uint32_t)nNextHeight ||
            (uint32_t)nNextHeight - d.nAsOfHeight > HOUSE_ATTEST_STALENESS) {
        strFail = "The house's reserve proof is stale - ask for a fresh signdiscount!";
        return false;
    }
    if ((uint32_t)nNextHeight > d.nExpiryHeight) {
        strFail = "This discount has expired - ask for a fresh signdiscount!"; return false;
    }
    for (const AttestProof& p : d.vReserveProofs) {
        Coin coin;
        if (!pcoinsTip->GetCoin(p.outpoint, coin) || coin.IsSpent()) {
            strFail = "A coin the house proves as reserve has been spent - ask for a fresh signdiscount!";
            return false;
        }
    }
    // The house checked this in round 2, but rounds are separated in time and it
    // is US who broadcast. A v11 op co-pooling with another op of the same house
    // bricks that house's own BMM template, and nothing downstream would say so.
    if (HouseStateChangePending(this, d.nHouseID)) {
        strFail = "A house-state-changing op for the buying house is now in the mempool "
                  "(broadcasting would brick its BMM template) - retry next block!" + HouseSlotFeeHint();
        return false;
    }

    // -- our two signatures ---------------------------------------------------
    // The link first: the classic endorse digest, which the shared digest does
    // NOT cover, so its height stays ours to set as late as possible. Our
    // discount signature then covers the link (BillDiscountSellerSigHash).
    d.endorsement.nAtHeight = (uint32_t)chainActive.Height();
    if (!keyHolder.Sign(BillEndorseSigHash(bill.billID, d.endorsement.vchFrom, d.endorsement.vchTo,
                                           d.endorsement.nAtHeight, (uint32_t)bill.vEndorsement.size()),   // no replay
                        d.endorsement.vchSig)) {
        strFail = "Failed to sign the endorsement link!"; return false;
    }
    {
        WriteC1Payload(mtx.vchBillPayload, d);   // signed over the finished tx
        const uint256 sighash = BillDiscountSigHash(CTransaction(mtx), bill.billID, house.houseID);
        if (!keyHolder.Sign(BillDiscountSellerSigHash(sighash, d.endorsement), d.vchSellerSig)) {
            strFail = "Failed to sign the discount!"; return false;
        }
    }

    CDataStream ssPayload(SER_NETWORK, PROTOCOL_VERSION);
    ssPayload << d;
    mtx.vchBillPayload = std::vector<unsigned char>(ssPayload.begin(), ssPayload.end());

    // Finally the title input. The house's funding scriptSigs are untouched:
    // SIGHASH_ALL blanks every other input's scriptSig, and the payload binding
    // leaves out exactly the fields we just filled (creditbind.h).
    {
        const CTransaction txToSign(mtx);
        SignatureData sigdata;
        if (!ProduceSignature(TransactionSignatureCreator(this, &txToSign, 0, BILL_TITLE_VALUE, SIGHASH_ALL), scriptSeller, sigdata)) {
            strFail = "Signing the title input failed!"; return false;
        }
        UpdateTransaction(mtx, 0, sigdata);
    }

    CWalletTx walletTx;
    walletTx.fTimeReceivedIsTxTime = true;
    walletTx.fFromMe = true;
    walletTx.BindWallet(this);
    walletTx.SetTx(MakeTransactionRef(std::move(mtx)));
    CReserveKey reserveKey(this);
    CValidationState state;
    if (!CommitTransaction(walletTx, reserveKey, g_connman.get(), state)) {
        strFail = "Failed to commit the discount! Reject reason: " + FormatStateMessage(state); return false;
    }
    if (RefusedByPool(this, walletTx, state, strFail))
        return false;
    // Used: the proposal is erased, so the same terms can't be signed into a second transaction. RefusedByPool refuses
    // a discount the pool didn't take (missing inputs included), so with broadcasting on the proposal goes only once
    // the pool holds the discount. With broadcasting off (-walletbroadcast=0) the pool never sees it and the proposal
    // goes at commit: if the discount never confirms, the seller proposes again (fails closed).
    EraseDestData(CPubKey(bill.vchHolderPubKey).GetID(), DiscountProposalDestKey(d.nBillID));
    txidOut = walletTx.tx->GetHash();
    return true;
}

bool CWallet::RecourseBill(std::string& strFail, uint256& txidOut, const uint32_t nBillID, const CAmount& nFee,
                           uint32_t nMarginBps)
{
    strFail = "Unknown error!";
    if (!HasWallets()) { strFail = "No active wallet!"; return false; }

    LOCK2(cs_main, cs_wallet);

    CBill bill;
    if (!pbilltree->GetBill(nBillID, bill)) { strFail = "Unknown bill!"; return false; }
    // A bill in a loan book leaves it only through HRETIRE or HCLAIM.
    if (bill.nOwnerHouseID != 0) {
        strFail = strprintf("Bill %u is house-held (house %u) - recourse is never legal on paper in a loan book!",
                            nBillID, bill.nOwnerHouseID);
        return false;
    }
    // Nor on a bill a failed house's escrow took (ops 10/11).
    if (bill.nEscrowHouseID != 0) {
        strFail = strprintf("Bill %u went into failed house %u's escrow - recourse on it can be settled only off chain",
                            nBillID, bill.nEscrowHouseID);
        return false;
    }
    if (bill.status != BILL_STATUS_ACTIVE && bill.status != BILL_STATUS_DEFAULTED) {
        strFail = "Bill is neither active nor defaulted - nothing to take recourse on!"; return false;
    }
    const int nNextHeight = chainActive.Height() + 1;
    if (bill.status == BILL_STATUS_ACTIVE &&
            (uint32_t)nNextHeight < TermDeadlineHeight(bill.nIssuedHeight, bill.nMaturityHeight, (uint64_t)bill.nGraceBlocks + 1, nNextHeight)
                    .ValueOr(DEADLINE_IF_UNKNOWN)) {
        strFail = "Bill has not passed maturity + grace yet - recourse cures a DISHONOURED bill!"; return false;
    }

    // The liable set, computed exactly as consensus does: the drawer,
    // plus every endorser up to and INCLUDING the link that delivered the bill to
    // the current holder. A holder who arrived by an earlier recourse has no
    // delivering link, so the whole chain answers. The acceptor is deliberately
    // out: its escrow bond already answers, and including it would enable a
    // default-then-self-recourse expropriation.
    size_t nLiableEnd = bill.vEndorsement.size();
    for (size_t j = bill.vEndorsement.size(); j-- > 0; ) {
        if (bill.vEndorsement[j].vchTo == bill.vchHolderPubKey) { nLiableEnd = j + 1; break; }
    }
    std::vector<std::vector<unsigned char>> vLiable;
    vLiable.push_back(bill.vchDrawerPubKey);
    for (size_t j = 0; j < nLiableEnd; j++)
        vLiable.push_back(bill.vEndorsement[j].vchFrom);

    std::vector<unsigned char> vchPayer;
    CKey keyPayer;
    for (const std::vector<unsigned char>& vch : vLiable) {
        if (vch == bill.vchHolderPubKey)
            continue;   // one key paying itself is not a cure
        CKey key;
        if (GetKey(CPubKey(vch).GetID(), key)) { vchPayer = vch; keyPayer = key; break; }
    }
    if (vchPayer.empty()) {
        strFail = "This wallet holds no key in the bill's liable set (drawer, or an endorser up to the "
                  "one that delivered it to the holder)!";
        return false;
    }

    // The floor must beat the holder's best alternative under the WHOLE op
    // set, which is why it differs by status.
    // The face is mg (valued at the reference house's 30-day highest ask, raised by nMarginBps); the escrow bond is
    // sats.
    uint64_t nPrice = 0;
    if (!WalletHouseRate(bill.nRefHouseID, true, nPrice, strFail, 30, WalletRefAnchor(bill.nRefHouseID)))
        return false;
    nPrice = WalletRateWithMargin(nPrice, nMarginBps);
    const CAmount amountFaceSats = WalletMgToSats((uint64_t)bill.amount, nPrice);
    CAmount amountFloor = 0;
    if (bill.status == BILL_STATUS_ACTIVE) {
        amountFloor = std::max(amountFaceSats, bill.amountEscrow);
    } else {
        if (amountFaceSats <= bill.amountEscrow) {
            strFail = "The escrow already covered the face - there is no deficiency to buy!"; return false;
        }
        amountFloor = amountFaceSats - bill.amountEscrow;
    }

    const CScript scriptHolder = BillScriptForPubKey(bill.vchHolderPubKey);

    // D-2026-11-27-3: on a bill op 8 defaulted, name the op-8 house; while it is Deferred or Insolvent the cure
    // goes to its escrow (consensus forces it), and once it is closed there is no recourse. A cure paid to the escrow
    // after the insolvency snapshot is outside the frozen pot: it goes to the mutual fund at CLOSE, not to the claims.
    uint32_t nEscrowHouseID = 0;
    CScript scriptPayTo = scriptHolder;
    if (!bill.hclaimHouseID.IsNull() && bill.nHClaimRecourses == 0) {   // the first recourse after op 8 only
        CHouse houseHC;
        if (!WalletHouseByCanonical(bill.hclaimHouseID, houseHC)) { strFail = "The bill's op-8 house is unknown"; return false; }
        if (HouseClosed(houseHC)) {
            strFail = strprintf("House %u, whose quorum defaulted this bill, is closed: no recourse is taken", houseHC.nHouseID);
            return false;
        }
        nEscrowHouseID = houseHC.nHouseID;
        const char chHC = HouseEffectiveStatus(houseHC, chainActive.Height() + 1);
        if (chHC == HOUSE_STATUS_DEFERRED || chHC == HOUSE_STATUS_INSOLVENT)
            scriptPayTo = HouseEscrowScript(houseHC.houseID);
    }

    CMutableTransaction mtx;
    mtx.nVersion = TRANSACTION_BILL_VERSION;
    mtx.nBillOp = BILL_OP_RECOURSE;

    // vout[0] = the cure, paid straight to the holder's key (or the failed op-8 house's escrow). No title spend
    // and no holder signature - that is what makes this work against an uncooperative holder.
    mtx.vout.push_back(CTxOut(amountFloor, scriptPayTo));

    std::vector<COutput> vCoins;
    AvailableCoins(vCoins, true /* fOnlySafe */);
    std::set<CInputCoin> setCoins;
    CAmount nAmountRet = 0;
    if (!SelectCoins(vCoins, amountFloor + nFee, setCoins, nAmountRet)) {
        strFail = "Could not fund the recourse payment + fee!"; return false;
    }
    CReserveKey reserveKey(this);
    const CAmount nChange = nAmountRet - amountFloor - nFee;
    if (nChange > 0) {
        CPubKey pubChange;
        CTxOut outChange;
        // BillValuePaidTo SUMS every output on the holder's script, so change
        // landing there is not rejected - it is simply given away. Re-keying
        // needs GetKeyFromPool: CReserveKey would hand back the same key.
        for (int nTry = 0; nTry < 8; nTry++) {
            if (!GetKeyFromPool(pubChange)) { strFail = "Keypool ran out, please call keypoolrefill first!"; return false; }
            outChange = CTxOut(nChange, GetScriptForDestination(pubChange.GetID()));
            if (outChange.scriptPubKey != scriptHolder)
                break;
        }
        if (outChange.scriptPubKey == scriptHolder) {
            strFail = "Could not find a change key distinct from the holder's - keypoolrefill and retry!";
            return false;
        }
        if (!IsDust(outChange, ::dustRelayFee))
            mtx.vout.push_back(outChange);
    }
    for (const auto& coin : setCoins)
        mtx.vin.push_back(CTxIn(coin.outpoint.hash, coin.outpoint.n, CScript()));

    // The digest binds prevouts AND outputs, so both are final before we sign.
    BillRecourse r;
    r.nBillID = nBillID;
    r.nEscrowHouseID = nEscrowHouseID;
    r.vchPayerPubKey = vchPayer;
    r.vchPrevHolderPubKey = bill.vchHolderPubKey;
    r.nPrevStatus = (uint8_t)bill.status;      // the priors the floor reads: it is paid for the bill as it stands
    r.amountPrevEscrow = bill.amountEscrow;
    r.nRateNamed = nPrice;
    {
        WriteC1Payload(mtx.vchBillPayload, r);   // signed over the finished tx
        if (!keyPayer.Sign(BillRecourseSigHash(CTransaction(mtx), bill.billID), r.vchPayerSig)) {
            strFail = "Failed to sign the recourse!"; return false;
        }
    }
    CDataStream ssPayload(SER_NETWORK, PROTOCOL_VERSION);
    ssPayload << r;
    mtx.vchBillPayload = std::vector<unsigned char>(ssPayload.begin(), ssPayload.end());

    const CTransaction txToSign(mtx);
    unsigned int nIn = 0;
    for (const auto& coin : setCoins) {
        SignatureData sigdata;
        if (!ProduceSignature(TransactionSignatureCreator(this, &txToSign, nIn, coin.txout.nValue, SIGHASH_ALL), coin.txout.scriptPubKey, sigdata)) {
            strFail = "Signing recourse inputs failed!"; return false;
        }
        UpdateTransaction(mtx, nIn, sigdata);
        nIn++;
    }

    CWalletTx walletTx;
    walletTx.fTimeReceivedIsTxTime = true;
    walletTx.fFromMe = true;
    walletTx.BindWallet(this);
    walletTx.SetTx(MakeTransactionRef(std::move(mtx)));
    CValidationState state;
    if (!CommitTransaction(walletTx, reserveKey, g_connman.get(), state)) {
        strFail = "Failed to commit the recourse! Reject reason: " + FormatStateMessage(state); return false;
    }
    if (RefusedByPool(this, walletTx, state, strFail))
        return false;
    txidOut = walletTx.tx->GetHash();
    return true;
}

bool CWallet::HouseHeldRetireBill(std::string& strFail, uint256& txidOut,
                                  const CBill& bill, const CAmount& nFee, uint32_t nMarginBps)
{
    AssertLockHeld(cs_main);
    AssertLockHeld(cs_wallet);

    if (HouseStateChangePending(this, bill.nOwnerHouseID, nFee, true, true)) {
        strFail = "A house-state-changing op for the owning house is already in the mempool - retry next block!" + HouseSlotFeeHint();
        return false;
    }
    CHouse house;
    if (!phousetree->GetHouse(bill.nOwnerHouseID, house)) { strFail = "Unknown owning house!"; return false; }
    // No status gate, deliberately - matching consensus. The drawee must always
    // be able to discharge its debt, even into an insolvent house, and the
    // destination is consensus-pinned to that house's custody key.

    CKey keyAcceptor;
    if (!GetKey(CPubKey(bill.vchAcceptorPubKey).GetID(), keyAcceptor)) {
        strFail = "This wallet is not the bill's acceptor (drawee key missing)!";
        return false;
    }

    // D-2026-11-20-1: the reference house's price, never less than the bond - as op 3 (WalletBillRepayment).
    uint64_t nPrice = 0;
    CAmount amountFaceSats = 0;
    if (!WalletBillRepayment(bill, bill.amount, nMarginBps, nPrice, amountFaceSats, strFail))
        return false;
    const CAmount nNeeded = amountFaceSats + nFee;
    const CAmount nTargetFunding = nNeeded > bill.amountEscrow ? nNeeded - bill.amountEscrow : CAmount(0);
    std::set<CInputCoin> setCoins;
    CAmount nAmountRet = 0;
    if (nTargetFunding > 0) {
        std::vector<COutput> vCoins;
        AvailableCoins(vCoins, true /* fOnlySafe */);
        if (!SelectCoins(vCoins, nTargetFunding, setCoins, nAmountRet)) {
            strFail = "Could not collect enough coins to pay the bill face + fee!"; return false;
        }
    }

    CMutableTransaction mtx;
    mtx.nVersion = TRANSACTION_BILL_VERSION;
    mtx.nBillOp = BILL_OP_HRETIRE;

    // vout[0] = face to the current holder, which the discount pinned to the
    // house's custody key.
    const CScript scriptHolder = BillScriptForPubKey(bill.vchHolderPubKey);
    mtx.vout.push_back(CTxOut(amountFaceSats, scriptHolder));

    CReserveKey reserveKey(this);
    const CAmount nChange = bill.amountEscrow + nAmountRet - amountFaceSats - nFee;
    if (nChange < 0) { strFail = "Escrow + funding does not cover face + fee!"; return false; }
    if (nChange > 0) {
        CPubKey pubChange;
        CTxOut outChange;
        // BillValuePaidTo sums the holder's script, so change landing there is
        // not rejected - it is simply handed to the house. Re-keying needs
        // GetKeyFromPool: CReserveKey would hand back the same key.
        for (int nTry = 0; nTry < 8; nTry++) {
            if (!GetKeyFromPool(pubChange)) { strFail = "Keypool ran out, please call keypoolrefill first!"; return false; }
            outChange = CTxOut(nChange, GetScriptForDestination(pubChange.GetID()));
            if (outChange.scriptPubKey != scriptHolder)
                break;
        }
        if (outChange.scriptPubKey == scriptHolder) {
            strFail = "Could not find a change key distinct from the custody key - keypoolrefill and retry!";
            return false;
        }
        if (!IsDust(outChange, ::dustRelayFee))
            mtx.vout.push_back(outChange);
    }

    mtx.vin.push_back(CTxIn(bill.outEscrow.hash, bill.outEscrow.n, CScript()));
    for (const auto& coin : setCoins)
        mtx.vin.push_back(CTxIn(coin.outpoint.hash, coin.outpoint.n, CScript()));

    BillHRetire h;
    h.nBillID = bill.nBillID;
    h.nOwnerHouseID = bill.nOwnerHouseID;
    h.amountFace = bill.amount;
    h.nBillMaturityHeight = bill.nMaturityHeight;
    h.nPrevLoanBookFace = house.nLoanBookFace;
    h.nPrevLoanWtMatHi = house.nLoanWtMatHi;
    h.nPrevLoanWtMatLo = house.nLoanWtMatLo;
    h.nRateNamed = nPrice;
    // The retire digest (with nRateNamed): cross-op replay is already dead
    // because op 3 rejects house-held bills and op 7 requires them.
    WriteC1Payload(mtx.vchBillPayload, h);   // signed over the finished tx
    if (!keyAcceptor.Sign(BillRetireSigHash(CTransaction(mtx), bill.billID, true), h.vchAcceptorSig)) {
        strFail = "Failed to sign the house-held retirement!"; return false;
    }
    CDataStream ssPayload(SER_NETWORK, PROTOCOL_VERSION);
    ssPayload << h;
    mtx.vchBillPayload = std::vector<unsigned char>(ssPayload.begin(), ssPayload.end());

    const CTransaction txToSign(mtx);
    unsigned int nIn = 1;   // vin[0] is the escrow - empty scriptSig by design
    for (const auto& coin : setCoins) {
        SignatureData sigdata;
        if (!ProduceSignature(TransactionSignatureCreator(this, &txToSign, nIn, coin.txout.nValue, SIGHASH_ALL), coin.txout.scriptPubKey, sigdata)) {
            strFail = "Signing retirement inputs failed!"; return false;
        }
        UpdateTransaction(mtx, nIn, sigdata);
        nIn++;
    }

    CWalletTx walletTx;
    walletTx.fTimeReceivedIsTxTime = true;
    walletTx.fFromMe = true;
    walletTx.BindWallet(this);
    walletTx.SetTx(MakeTransactionRef(std::move(mtx)));
    CValidationState state;
    if (!CommitTransaction(walletTx, reserveKey, g_connman.get(), state)) {
        strFail = "Failed to commit the house-held retirement! Reject reason: " + FormatStateMessage(state);
        return false;
    }
    if (RefusedByPool(this, walletTx, state, strFail))
        return false;
    txidOut = walletTx.tx->GetHash();
    return true;
}

bool CWallet::HouseHeldRetireBillInNotes(std::string& strFail, uint256& txidOut, uint64_t& nUnitsBurnedOut,
                                         const CBill& bill, const CAmount& nFee, uint64_t nNoteUnits, bool fIntoEscrow,
                                         uint32_t nMarginBps)
{
    // fIntoEscrow: op 10 at a Deferred/Insolvent house - the same transaction with the sECX part going into the
    // house's escrow (vout[0], always present) and the notes optional.
    // Repay in kind (bill op 9, REPAY_IN_KIND_DESIGN.md): op 7 with some or all of the face paid in the
    // owning house's own notes, burned at par. A bill transaction makes no note change, so whole coins are burned:
    // the largest plain coins that still fit under min(nNoteUnits, face), the rest paid in sECX as op 7 pays it all.
    AssertLockHeld(cs_main);
    AssertLockHeld(cs_wallet);

    if (HouseStateChangePending(this, bill.nOwnerHouseID, nFee, true, true)) {
        strFail = "A house-state-changing op for the owning house is already in the mempool - retry next block!" + HouseSlotFeeHint();
        return false;
    }
    CHouse house;
    if (!phousetree->GetHouse(bill.nOwnerHouseID, house)) { strFail = "Unknown owning house!"; return false; }
    // No status gate - matching consensus.

    CKey keyAcceptor;
    if (!GetKey(CPubKey(bill.vchAcceptorPubKey).GetID(), keyAcceptor)) {
        strFail = "This wallet is not the bill's acceptor (drawee key missing)!";
        return false;
    }

    // D-2026-11-27-3: at an Insolvent house a bill is repaid in sECX only (consensus
    // bad-bill-hretireescrow-notes-insolvent), never less than the bond.
    const bool fOwnerInsolvent = fIntoEscrow &&
                                 HouseEffectiveStatus(house, chainActive.Height() + 1) == HOUSE_STATUS_INSOLVENT;
    if (fOwnerInsolvent && nNoteUnits > 0) {
        strFail = "The owning house is insolvent: a bill owed to it is repaid in sECX only, not in its notes - run "
                  "retirebill with 0 notes!";
        return false;
    }
    // The notes: plain (undemanded) coins of the owning house only - consensus refuses any other.
    const uint64_t nTarget = std::min<uint64_t>(nNoteUnits, (uint64_t)bill.amount);
    std::map<std::pair<CKeyID, uint32_t>, std::vector<WalletNoteCoin>> mapByHolder;
    CollectWalletNoteCoins(this, bill.nOwnerHouseID, mapByHolder, false, true);   // a slot op
    std::vector<WalletNoteCoin> vPlain;
    for (const auto& kv : mapByHolder)
        for (const WalletNoteCoin& nc : kv.second)
            if (nc.nDemandHeight == 0 && nc.units > 0)
                vPlain.push_back(nc);
    std::sort(vPlain.begin(), vPlain.end(),
              [](const WalletNoteCoin& a, const WalletNoteCoin& b) { return a.units > b.units; });
    std::vector<WalletNoteCoin> vNotes;
    uint64_t nUnitsBurned = 0;
    CAmount nNoteValueIn = 0;   // the dust base value each note coin carries
    for (const WalletNoteCoin& nc : vPlain) {
        if (nc.units > nTarget - nUnitsBurned)
            continue;
        std::map<uint256, CWalletTx>::const_iterator it = mapWallet.find(nc.outpoint.hash);
        if (it == mapWallet.end() || nc.outpoint.n >= it->second.tx->vout.size())
            continue;
        // Confirmed coins only: an unconfirmed note's demand tag is not in pcoinsTip yet, so a pending DEMAND's
        // output would look plain here and the op would die at mempool entry with a txid already handed back.
        if (it->second.GetDepthInMainChain() < 1)
            continue;
        vNotes.push_back(nc);
        nUnitsBurned += nc.units;
        nNoteValueIn += it->second.tx->vout[nc.outpoint.n].nValue;
        if (nUnitsBurned == nTarget)
            break;
    }
    if (nUnitsBurned == 0 && nNoteUnits > 0) {
        strFail = strprintf("This wallet holds no confirmed plain notes of house %u that fit within %d units - wait for "
                            "a confirmation, pay in sECX, or transfer notes to yourself to split a coin!",
                            bill.nOwnerHouseID, (int64_t)nTarget);
        return false;
    }

    // The sECX part: face less the notes, to the custody key. A positive rest below the dust line would make the
    // transaction non-standard, so it is raised to the dust line (paid to the house, never less than owed).
    const CScript scriptHolder = BillScriptForPubKey(bill.vchHolderPubKey);
    const CScript scriptPay = fIntoEscrow ? HouseEscrowScript(house.houseID) : scriptHolder;
    // What the notes don't cover is mg, paid in sECX at the reference house's 30-day highest ask (plus nMarginBps).
    const CAmount amountRestMg = bill.amount - (CAmount)nUnitsBurned;
    // D-2026-11-20-1: the reference house's price with the bond's share as a floor, into an escrow or not (the owner
    // house's ask counts nowhere).
    uint64_t nPrice = 0;
    CAmount amountRest = 0;
    if (!WalletBillRepayment(bill, amountRestMg, nMarginBps, nPrice, amountRest, strFail))
        return false;
    if (fOwnerInsolvent)
        amountRest = std::max(amountRest, bill.amountEscrow);   // never less than the bond
    if (fIntoEscrow && amountRest <= 0)
        amountRest = 1;   // op 10's vout[0] is always the escrow; raised to the dust line below
    if (amountRest > 0) {
        const CTxOut probe(amountRest, scriptPay);
        if (IsDust(probe, ::dustRelayFee))
            amountRest = GetDustThreshold(probe, ::dustRelayFee);
    }

    const CAmount nHave = bill.amountEscrow + nNoteValueIn;
    const CAmount nNeeded = amountRest + nFee;
    const CAmount nTargetFunding = nNeeded > nHave ? nNeeded - nHave : CAmount(0);
    std::set<CInputCoin> setCoins;
    CAmount nAmountRet = 0;
    if (nTargetFunding > 0) {
        std::vector<COutput> vCoins;
        AvailableCoins(vCoins, true /* fOnlySafe */);
        if (!SelectCoins(vCoins, nTargetFunding, setCoins, nAmountRet)) {
            strFail = "Could not collect enough coins to pay the rest of the face + fee!"; return false;
        }
    }

    CMutableTransaction mtx;
    mtx.nVersion = TRANSACTION_BILL_VERSION;
    mtx.nBillOp = fIntoEscrow ? BILL_OP_HRETIRE_ESCROW : BILL_OP_HRETIRE_NOTES;
    if (amountRest > 0)
        mtx.vout.push_back(CTxOut(amountRest, scriptPay));

    CReserveKey reserveKey(this);
    const CAmount nChange = nHave + nAmountRet - amountRest - nFee;
    if (nChange < 0) { strFail = "Escrow + notes + funding does not cover the rest of the face + fee!"; return false; }
    if (nChange > 0) {
        CPubKey pubChange;
        CTxOut outChange;
        // As op 7: change on the custody key would simply be handed to the house.
        for (int nTry = 0; nTry < 8; nTry++) {
            if (!GetKeyFromPool(pubChange)) { strFail = "Keypool ran out, please call keypoolrefill first!"; return false; }
            outChange = CTxOut(nChange, GetScriptForDestination(pubChange.GetID()));
            if (outChange.scriptPubKey != scriptHolder)
                break;
        }
        if (outChange.scriptPubKey == scriptHolder) {
            strFail = "Could not find a change key distinct from the custody key - keypoolrefill and retry!";
            return false;
        }
        if (!IsDust(outChange, ::dustRelayFee))
            mtx.vout.push_back(outChange);
    }
    if (mtx.vout.empty()) {
        strFail = "Nothing to pay and no change above dust - raise the fee or pay part in sECX!"; return false;
    }

    // vin[0] = the escrow (empty scriptSig by design), then the notes, then plain funding.
    mtx.vin.push_back(CTxIn(bill.outEscrow.hash, bill.outEscrow.n, CScript()));
    for (const WalletNoteCoin& nc : vNotes)
        mtx.vin.push_back(CTxIn(nc.outpoint.hash, nc.outpoint.n, CScript()));
    for (const auto& coin : setCoins)
        mtx.vin.push_back(CTxIn(coin.outpoint.hash, coin.outpoint.n, CScript()));

    BillHRetireNotes h;
    h.nBillID = bill.nBillID;
    h.nOwnerHouseID = bill.nOwnerHouseID;
    h.amountFace = bill.amount;
    h.nBillMaturityHeight = bill.nMaturityHeight;
    h.nUnitsBurned = nUnitsBurned;
    h.nPrevMintedUnits = house.nMintedUnits;
    h.nPrevLoanBookFace = house.nLoanBookFace;
    h.nPrevLoanWtMatHi = house.nLoanWtMatHi;
    h.nPrevLoanWtMatLo = house.nLoanWtMatLo;
    h.nRateNamed = nPrice;
    {
        WriteC1Payload(mtx.vchBillPayload, h);   // signed over the finished tx
        const CTransaction ctxDigest(mtx);
        if (!keyAcceptor.Sign(fIntoEscrow ? BillHRetireEscrowSigHash(ctxDigest, bill.billID)
                                          : BillHRetireNotesSigHash(ctxDigest, bill.billID),
                              h.vchAcceptorSig)) {
            strFail = "Failed to sign the retirement in notes!"; return false;
        }
    }
    CDataStream ssPayload(SER_NETWORK, PROTOCOL_VERSION);
    ssPayload << h;
    mtx.vchBillPayload = std::vector<unsigned char>(ssPayload.begin(), ssPayload.end());

    const CTransaction txToSign(mtx);
    unsigned int nIn = 1;   // vin[0] is the escrow
    for (const WalletNoteCoin& nc : vNotes) {
        const CAmount nValue = mapWallet.at(nc.outpoint.hash).tx->vout[nc.outpoint.n].nValue;
        SignatureData sigdata;
        if (!ProduceSignature(TransactionSignatureCreator(this, &txToSign, nIn, nValue, SIGHASH_ALL), nc.script, sigdata)) {
            strFail = "Signing the note inputs failed!"; return false;
        }
        UpdateTransaction(mtx, nIn, sigdata);
        nIn++;
    }
    for (const auto& coin : setCoins) {
        SignatureData sigdata;
        if (!ProduceSignature(TransactionSignatureCreator(this, &txToSign, nIn, coin.txout.nValue, SIGHASH_ALL), coin.txout.scriptPubKey, sigdata)) {
            strFail = "Signing retirement inputs failed!"; return false;
        }
        UpdateTransaction(mtx, nIn, sigdata);
        nIn++;
    }

    CWalletTx walletTx;
    walletTx.fTimeReceivedIsTxTime = true;
    walletTx.fFromMe = true;
    walletTx.BindWallet(this);
    walletTx.SetTx(MakeTransactionRef(std::move(mtx)));
    CValidationState state;
    if (!CommitTransaction(walletTx, reserveKey, g_connman.get(), state)) {
        strFail = "Failed to commit the retirement in notes! Reject reason: " + FormatStateMessage(state);
        return false;
    }
    if (RefusedByPool(this, walletTx, state, strFail))
        return false;
    txidOut = walletTx.tx->GetHash();
    nUnitsBurnedOut = nUnitsBurned;
    return true;
}

bool CWallet::ClaimBillIntoHouseEscrow(std::string& strFail, uint256& txidOut, const CBill& bill, const CHouse& house,
                                       const CAmount& nFee)
{
    // Op 11 (FAILED_HOUSE_DESIGN.md A): anyone, once the drawee has defaulted, moves the whole bond into the
    // Deferred/Insolvent house's escrow. No quorum - the destination is fixed - and the fee comes from this wallet.
    AssertLockHeld(cs_main);
    AssertLockHeld(cs_wallet);
    if (HouseStateChangePending(this, bill.nOwnerHouseID, nFee, true, true)) {
        strFail = "A house-state-changing op for this house is already in the mempool - retry next block!" + HouseSlotFeeHint();
        return false;
    }
    if ((uint32_t)chainActive.Height() + 1 < TermDeadlineHeight(bill.nIssuedHeight, bill.nMaturityHeight, (uint64_t)bill.nGraceBlocks + 1, chainActive.Height() + 1)
            .ValueOr(DEADLINE_IF_UNKNOWN)) {
        strFail = "Bill has not passed maturity + grace yet!"; return false;
    }
    if (HouseClosed(house)) { strFail = "The owning house is closed!"; return false; }

    std::vector<COutput> vCoins;
    AvailableCoins(vCoins, true /* fOnlySafe */);
    std::set<CInputCoin> setCoins;
    CAmount nAmountRet = 0;
    if (!SelectCoins(vCoins, nFee, setCoins, nAmountRet)) { strFail = "Could not collect coins for the fee!"; return false; }

    CMutableTransaction mtx;
    mtx.nVersion = TRANSACTION_BILL_VERSION;
    mtx.nBillOp = BILL_OP_HCLAIM_ESCROW;
    mtx.vout.push_back(CTxOut(bill.amountEscrow, HouseEscrowScript(house.houseID)));
    CReserveKey reserveKey(this);
    const CAmount nChange = nAmountRet - nFee;
    if (nChange > 0) {
        CPubKey pubChange;
        if (!reserveKey.GetReservedKey(pubChange, true)) { strFail = "Keypool ran out, please call keypoolrefill first!"; return false; }
        const CTxOut outChange(nChange, GetScriptForDestination(pubChange.GetID()));
        if (!IsDust(outChange, ::dustRelayFee))
            mtx.vout.push_back(outChange);
    }
    mtx.vin.push_back(CTxIn(bill.outEscrow.hash, bill.outEscrow.n, CScript()));
    for (const auto& coin : setCoins)
        mtx.vin.push_back(CTxIn(coin.outpoint.hash, coin.outpoint.n, CScript()));

    BillHClaimEscrow h;
    h.nBillID = bill.nBillID;
    h.nOwnerHouseID = bill.nOwnerHouseID;
    h.amountFace = bill.amount;
    h.nBillMaturityHeight = bill.nMaturityHeight;
    h.nPrevLoanBookFace = house.nLoanBookFace;
    h.nPrevLoanWtMatHi = house.nLoanWtMatHi;
    h.nPrevLoanWtMatLo = house.nLoanWtMatLo;
    CDataStream ssPayload(SER_NETWORK, PROTOCOL_VERSION);
    ssPayload << h;
    mtx.vchBillPayload = std::vector<unsigned char>(ssPayload.begin(), ssPayload.end());

    const CTransaction txToSign(mtx);
    unsigned int nIn = 1;   // vin[0] is the bill escrow
    for (const auto& coin : setCoins) {
        SignatureData sigdata;
        if (!ProduceSignature(TransactionSignatureCreator(this, &txToSign, nIn, coin.txout.nValue, SIGHASH_ALL),
                coin.txout.scriptPubKey, sigdata)) {
            strFail = "Signing the fee inputs failed!"; return false;
        }
        UpdateTransaction(mtx, nIn, sigdata);
        nIn++;
    }

    CWalletTx walletTx;
    walletTx.fTimeReceivedIsTxTime = true;
    walletTx.fFromMe = true;
    walletTx.BindWallet(this);
    walletTx.SetTx(MakeTransactionRef(std::move(mtx)));
    CValidationState state;
    if (!CommitTransaction(walletTx, reserveKey, g_connman.get(), state)) {
        strFail = "Failed to commit the claim into escrow! Reject reason: " + FormatStateMessage(state);
        return false;
    }
    if (RefusedByPool(this, walletTx, state, strFail))
        return false;
    txidOut = walletTx.tx->GetHash();
    return true;
}

bool CWallet::HouseHeldClaimBillEscrow(std::string& strFail, uint256& txidOut,
                                       const CBill& bill, const CAmount& nFee)
{
    AssertLockHeld(cs_main);
    AssertLockHeld(cs_wallet);

    if (HouseStateChangePending(this, bill.nOwnerHouseID, nFee, true, true)) {
        strFail = "A house-state-changing op for this house is already in the mempool - retry next block!" + HouseSlotFeeHint();
        return false;
    }
    if ((uint32_t)chainActive.Height() + 1 < TermDeadlineHeight(bill.nIssuedHeight, bill.nMaturityHeight, (uint64_t)bill.nGraceBlocks + 1, chainActive.Height() + 1)
            .ValueOr(DEADLINE_IF_UNKNOWN)) {
        strFail = "Bill has not passed maturity + grace yet!"; return false;
    }
    CHouse house;
    if (!phousetree->GetHouse(bill.nOwnerHouseID, house)) { strFail = "Unknown owning house!"; return false; }
    if (nFee <= 0 || nFee >= bill.amountEscrow) {
        strFail = "Fee must be positive and below the escrow value!"; return false;
    }

    CMutableTransaction mtx;
    mtx.nVersion = TRANSACTION_BILL_VERSION;
    mtx.nBillOp = BILL_OP_HCLAIM;

    mtx.vin.push_back(CTxIn(bill.outEscrow.hash, bill.outEscrow.n, CScript()));
    // The proceeds belong to the HOUSE, so they go to its consensus-known
    // custody key - not to a fresh key of whichever partner happened to run the
    // RPC. Consensus pins no destination here (the quorum signature binds the
    // output set, which is enough for it), so this is a wallet-layer choice:
    // the quorum authorizes, therefore the quorum's house is paid.
    mtx.vout.push_back(CTxOut(bill.amountEscrow - nFee, BillScriptForPubKey(house.vchRedemptionDestPK)));

    BillHClaim h;
    h.nBillID = bill.nBillID;
    h.nOwnerHouseID = bill.nOwnerHouseID;
    h.amountFace = bill.amount;
    h.nBillMaturityHeight = bill.nMaturityHeight;
    h.nPrevLoanBookFace = house.nLoanBookFace;
    h.nPrevLoanWtMatHi = house.nLoanWtMatHi;
    h.nPrevLoanWtMatLo = house.nLoanWtMatLo;
    // The QUORUM replaces op 4's single holder signature - the custody key alone
    // must never direct the escrow payout, nor take a bill out of the book.
    WriteC1Payload(mtx.vchBillPayload, h);   // signed over the finished tx
    if (!SignHouseApprovers(this, house, BillClaimSigHash(CTransaction(mtx), bill.billID, true, house.houseID),
                            h.vApproverIndex, h.vApproverSig, strFail))
        return false;

    CDataStream ssPayload(SER_NETWORK, PROTOCOL_VERSION);
    ssPayload << h;
    mtx.vchBillPayload = std::vector<unsigned char>(ssPayload.begin(), ssPayload.end());

    CWalletTx walletTx;
    walletTx.fTimeReceivedIsTxTime = true;
    walletTx.fFromMe = true;
    walletTx.BindWallet(this);
    walletTx.SetTx(MakeTransactionRef(std::move(mtx)));
    CReserveKey reserveKey(this);
    CValidationState state;
    if (!CommitTransaction(walletTx, reserveKey, g_connman.get(), state)) {
        strFail = "Failed to commit the house-held escrow claim! Reject reason: " + FormatStateMessage(state);
        return false;
    }
    if (RefusedByPool(this, walletTx, state, strFail))
        return false;
    txidOut = walletTx.tx->GetHash();
    return true;
}

bool CWallet::RegisterHouse(std::string& strFail, uint256& txidOut, uint8_t nTier, uint32_t nThresholdM, const std::string& strClassID, uint64_t nDenomMgGold, const std::vector<CAmount>& vPledge, const CAmount& nFee, uint8_t nFlags)
{
    strFail = "Unknown error!";

    if (!HasWallets()) {
        strFail = "No active wallet!";
        return false;
    }
    if (!IsValidHouseClassID(strClassID)) {
        strFail = "Invalid class id (lowercase [a-z0-9], 1-16 chars)!";
        return false;
    }
    if (vPledge.empty() || vPledge.size() > MAX_HOUSE_PARTNERS) {
        strFail = "Invalid partner count!";
        return false;
    }
    // The wallet's mirror of the consensus guard (MAX_HOUSE_THRESHOLD, switch-on): an approval set is up to ~78 bytes
    // per approver (index + DER signature), and a settle EXCHANGE carries BOTH houses' sets in one 4096-byte payload
    // (MAX_SETTLE_PAYLOAD), a bill HCLAIM one set in MAX_BILL_OP_PAYLOAD. Above 24 approvers a house could never
    // settle bilaterally, and above ~50 its escrow could never be claimed. So the wallet won't register one.
    static const uint32_t MAX_WALLET_HOUSE_THRESHOLD = 24;
    if (nThresholdM > MAX_WALLET_HOUSE_THRESHOLD) {
        strFail = strprintf("A threshold of %u approvers is too many: at most %u fit (two houses' approvals must fit one "
                            "4096-byte settle payload)!", nThresholdM, MAX_WALLET_HOUSE_THRESHOLD);
        return false;
    }
    for (const CAmount& amount : vPledge) {
        if (amount < HOUSE_MIN_PLEDGE) {
            strFail = "Pledge below the consensus minimum!";
            return false;
        }
    }


    LOCK2(cs_main, cs_wallet);

    if (phousetree->HaveClassID(strClassID)) {
        strFail = "Class id already registered!";
        return false;
    }

    // Fresh key per partner + the redemption key
    HouseRegister reg;
    reg.nTier = nTier;
    reg.nThresholdM = nThresholdM;
    reg.strClassID = strClassID;
    reg.nDenomMgGold = nDenomMgGold;
    reg.vPledgeAmount = vPledge;

    CPubKey pubRedemption;
    if (!GetKeyFromPool(pubRedemption)) {
        strFail = "Keypool ran out, please call keypoolrefill first!";
        return false;
    }
    reg.vchRedemptionDestPK = std::vector<unsigned char>(pubRedemption.begin(), pubRedemption.end());

    std::vector<CKey> vPartnerKey;
    for (size_t i = 0; i < vPledge.size(); i++) {
        CPubKey pub;
        if (!GetKeyFromPool(pub)) {
            strFail = "Keypool ran out, please call keypoolrefill first!";
            return false;
        }
        CKey key;
        if (!GetKey(pub.GetID(), key)) {
            strFail = "Failed to load partner key!";
            return false;
        }
        reg.vPartnerPubKey.push_back(std::vector<unsigned char>(pub.begin(), pub.end()));
        vPartnerKey.push_back(key);
    }

    // A members-only (or redeem-only) house registers with REGISTER_MO; its flags are in the digest
    const uint256 declDigest = HouseDeclarationDigest(reg, nFlags);
    for (size_t i = 0; i < vPartnerKey.size(); i++) {
        std::vector<unsigned char> vchSig;
        if (!vPartnerKey[i].Sign(HouseRegisterSigHash(declDigest, i, vPledge[i]), vchSig)) {
            strFail = "Failed to sign house registration!";
            return false;
        }
        reg.vPartnerSig.push_back(vchSig);
    }

    const uint256 houseID = HouseIDFromDeclaration(reg, nFlags);

    CMutableTransaction mtx;
    mtx.nVersion = TRANSACTION_HOUSE_VERSION;
    mtx.nHouseOp = nFlags ? HOUSE_OP_REGISTER_MO : HOUSE_OP_REGISTER;

    CDataStream ssPayload(SER_NETWORK, PROTOCOL_VERSION);
    if (nFlags) {
        HouseRegisterMO mo;
        mo.reg = reg;
        mo.nFlags = nFlags;
        ssPayload << mo;
    } else {
        ssPayload << reg;
    }
    mtx.vchHousePayload = std::vector<unsigned char>(ssPayload.begin(), ssPayload.end());

    // vout[i] = partner i's pledge escrow
    CAmount nPledgeTotal = 0;
    for (const CAmount& amount : vPledge) {
        mtx.vout.push_back(CTxOut(amount, HouseEscrowScript(houseID)));
        nPledgeTotal += amount;
    }

    const CAmount nTarget = nPledgeTotal + nFee;
    std::vector<COutput> vCoins;
    AvailableCoins(vCoins, true /* fOnlySafe */);
    std::set<CInputCoin> setCoins;
    CAmount nAmountRet = CAmount(0);
    if (!SelectCoins(vCoins, nTarget, setCoins, nAmountRet)) {
        strFail = "Could not collect enough coins to fund the pledges + fee!";
        return false;
    }

    CReserveKey reserveKey(this);
    const CAmount nChange = nAmountRet - nTarget;
    if (nChange > 0) {
        CPubKey vchPubKey;
        if (!reserveKey.GetReservedKey(vchPubKey)) {
            strFail = "Keypool ran out, please call keypoolrefill first!";
            return false;
        }
        CTxOut out(nChange, GetScriptForDestination(vchPubKey.GetID()));
        if (!IsDust(out, ::dustRelayFee))
            mtx.vout.push_back(out);
    }

    for (const auto& coin : setCoins)
        mtx.vin.push_back(CTxIn(coin.outpoint.hash, coin.outpoint.n, CScript()));

    const CTransaction txToSign = mtx;
    int nIn = 0;
    for (const auto& coin : setCoins) {
        SignatureData sigdata;
        if (!ProduceSignature(TransactionSignatureCreator(this, &txToSign, nIn, coin.txout.nValue, SIGHASH_ALL), coin.txout.scriptPubKey, sigdata)) {
            strFail = "Signing house registration inputs failed!";
            return false;
        }
        UpdateTransaction(mtx, nIn, sigdata);
        nIn++;
    }

    CWalletTx walletTx;
    walletTx.fTimeReceivedIsTxTime = true;
    walletTx.fFromMe = true;
    walletTx.BindWallet(this);
    walletTx.SetTx(MakeTransactionRef(std::move(mtx)));

    CValidationState state;
    if (!CommitTransaction(walletTx, reserveKey, g_connman.get(), state)) {
        strFail = "Failed to commit house registration! Reject reason: " + FormatStateMessage(state);
        return false;
    }
    if (RefusedByPool(this, walletTx, state, strFail))
        return false;
    txidOut = walletTx.tx->GetHash();

    return true;
}

// The smallest plain P2PKH change relay policy accepts. A house op whose change is its only plain output funds
// the fee plus this much, so the change is never dust (policy refuses a dust output a FreeBank op doesn't tag).
static CAmount MinPlainChange()
{
    return GetDustThreshold(CTxOut(0, CScript() << OP_DUP << OP_HASH160 << std::vector<unsigned char>(20, 0)
                                                << OP_EQUALVERIFY << OP_CHECKSIG), ::dustRelayFee);
}

bool CWallet::HouseMembersOp(std::string& strFail, uint256& txidOut, uint8_t nHouseOp, uint32_t nHouseID, const std::vector<uint160>& vKeyID, const CAmount& nFee)
{
    strFail = "Unknown error!";
    if (!HasWallets()) {
        strFail = "No active wallet!";
        return false;
    }
    if (!IsHouseMemberOp(nHouseOp)) {
        strFail = "Not a member op!";
        return false;
    }
    if (vKeyID.empty() || vKeyID.size() > MAX_HOUSE_MEMBER_BATCH) {
        strFail = strprintf("Give 1 to %u member keys!", (unsigned)MAX_HOUSE_MEMBER_BATCH);
        return false;
    }
    if (std::set<uint160>(vKeyID.begin(), vKeyID.end()).size() != vKeyID.size()) {
        strFail = "A member key is listed twice!";
        return false;
    }

    LOCK2(cs_main, cs_wallet);

    CHouse house;
    if (!phousetree->GetHouse(nHouseID, house)) {
        strFail = "Unknown house!";
        return false;
    }
    if (!house.IsMembersOnly()) {
        strFail = "This house is open: it has no member list!";
        return false;
    }
    {
        // One member op per house per block (the consensus member slot);
        // -memberopguard=0 is a regtest-only gate knob (init refuses it elsewhere)
        LOCK(mempool.cs);
        const bool fGuard = gArgs.GetBoolArg("-memberopguard", true);
        for (CTxMemPool::txiter mi = mempool.mapTx.begin(); fGuard && mi != mempool.mapTx.end(); mi++) {
            const CTransaction& mtx = mi->GetTx();
            uint32_t nTheirs = 0;
            if (mtx.nVersion == TRANSACTION_HOUSE_VERSION && IsHouseMemberOp(mtx.nHouseOp) && mtx.vchHousePayload.size() >= 4) {
                nTheirs = ReadLE32(mtx.vchHousePayload.data());
                if (nTheirs == nHouseID) {
                    strFail = "A member op for this house is already in the mempool - retry next block!";
                    return false;
                }
            }
        }
    }

    // Priors from the confirmed records, and the consensus rules checked here first (CommitTransaction does not
    // surface a mempool rejection)
    const uint32_t nNext = (uint32_t)chainActive.Height() + 1;
    const std::vector<uint160> vOwn = HouseOwnKeyIDs(house);
    HouseMemberOp op;
    op.nHouseID = nHouseID;
    op.vKeyID = vKeyID;
    op.nPrevCount = phousetree->GetHouseMemberCount(nHouseID);
    uint64_t nCount = op.nPrevCount;
    for (const uint160& key : vKeyID) {
        HouseMemberPrior prior;
        prior.fPresent = phousetree->GetHouseMember(nHouseID, key, prior.rec) ? 1 : 0;
        const std::string strKey = EncodeDestination(CKeyID(key));
        if (nHouseOp == HOUSE_OP_MEMBER_ADD) {
            if (std::find(vOwn.begin(), vOwn.end(), key) != vOwn.end()) {
                strFail = strprintf("%s is one of the house's own keys: a member already", strKey);
                return false;
            }
            if (prior.fPresent && prior.rec.nRemoveHeight == 0) {
                strFail = strprintf("%s is a member already", strKey);
                return false;
            }
            if (!prior.fPresent)
                nCount++;
        } else if (nHouseOp == HOUSE_OP_MEMBER_REMOVE) {
            if (!prior.fPresent || prior.rec.nRemoveHeight != 0) {
                strFail = strprintf("%s is not a member (or its removal is already scheduled)", strKey);
                return false;
            }
        } else {
            if (!prior.fPresent || prior.rec.nRemoveHeight == 0 || prior.rec.nRemoveHeight > nNext) {
                strFail = strprintf("%s has no final removal to purge", strKey);
                return false;
            }
        }
        op.vPrior.push_back(prior);
    }
    if (nCount > MAX_HOUSE_MEMBERS) {
        strFail = strprintf("The house would have more than %u member records (purge removed members first)", (unsigned)MAX_HOUSE_MEMBERS);
        return false;
    }

    CMutableTransaction mtx;
    mtx.nVersion = TRANSACTION_HOUSE_VERSION;
    mtx.nHouseOp = nHouseOp;

    std::vector<COutput> vCoins;
    AvailableCoins(vCoins, true /* fOnlySafe */);
    std::set<CInputCoin> setCoins;
    CAmount nAmountRet = CAmount(0);
    if (!SelectCoins(vCoins, nFee + MinPlainChange(), setCoins, nAmountRet)) {   // change never dust
        strFail = "Could not collect enough coins to pay the fee!";
        return false;
    }
    CReserveKey reserveKey(this);
    CPubKey vchPubKey;
    if (!reserveKey.GetReservedKey(vchPubKey)) {
        strFail = "Keypool ran out, please call keypoolrefill first!";
        return false;
    }
    const CAmount nChange = nAmountRet - nFee;
    mtx.vout.push_back(CTxOut(nChange, GetScriptForDestination(vchPubKey.GetID())));
    for (const auto& coin : setCoins)
        mtx.vin.push_back(CTxIn(coin.outpoint.hash, coin.outpoint.n, CScript()));

    // The approvals bind the inputs (no replay), so they are signed once the inputs are fixed
    WriteC1Payload(mtx.vchHousePayload, op);   // the approvers sign the finished transaction
    const uint256 sighash = HouseMemberSigHash(CTransaction(mtx), house.houseID);
    if (!SignHouseApprovers(this, house, sighash, op.vApproverIndex, op.vApproverSig, strFail))
        return false;
    CDataStream ssPayload(SER_NETWORK, PROTOCOL_VERSION);
    ssPayload << op;
    mtx.vchHousePayload = std::vector<unsigned char>(ssPayload.begin(), ssPayload.end());

    const CTransaction txToSign = mtx;
    int nIn = 0;
    for (const auto& coin : setCoins) {
        SignatureData sigdata;
        if (!ProduceSignature(TransactionSignatureCreator(this, &txToSign, nIn, coin.txout.nValue, SIGHASH_ALL), coin.txout.scriptPubKey, sigdata)) {
            strFail = "Signing member-op inputs failed!";
            return false;
        }
        UpdateTransaction(mtx, nIn, sigdata);
        nIn++;
    }

    CWalletTx walletTx;
    walletTx.fTimeReceivedIsTxTime = true;
    walletTx.fFromMe = true;
    walletTx.BindWallet(this);
    walletTx.SetTx(MakeTransactionRef(std::move(mtx)));
    CValidationState state;
    if (!CommitTransaction(walletTx, reserveKey, g_connman.get(), state)) {
        strFail = "Member op refused: " + FormatStateMessage(state);
        AbandonTransaction(walletTx.GetHash());
        return false;
    }
    if (RefusedByPool(this, walletTx, state, strFail))
        return false;
    txidOut = walletTx.tx->GetHash();
    return true;
}

bool CWallet::TopupHouse(std::string& strFail, uint256& txidOut, const uint32_t nHouseID, const uint32_t nPartnerIndex, const CAmount& nAmount, const CAmount& nFee)
{
    strFail = "Unknown error!";

    if (!HasWallets()) {
        strFail = "No active wallet!";
        return false;
    }
    if (nAmount <= 0) {
        strFail = "Invalid top-up amount!";
        return false;
    }
    if (nAmount < HOUSE_MIN_PLEDGE) {   // D-2026-11-29-1: consensus refuses a smaller top-up (bad-house-topup-vout)
        strFail = strprintf("Top-up below the pledge minimum (%s)!", FormatMoney(HOUSE_MIN_PLEDGE));
        return false;
    }


    LOCK2(cs_main, cs_wallet);

    CHouse house;
    if (!phousetree->GetHouse(nHouseID, house)) {
        strFail = "Unknown house!";
        return false;
    }
    // TOPUP takes the house's one-op-per-block slot, so it fails fast like
    // every other slot-taking wallet op (MintNote, CreatePool, RetirePool,
    // settle, signdiscount, retirebill, claimbillescrow): a top-up built while
    // a house op its fee doesn't outbid is pooled is a tx the pool refuses;
    // failing here saves the build and names the fee that would displace.
    if (HouseFailFastEnabled() && HouseStateChangePending(this, nHouseID, nFee)) {
        strFail = "A house-state-changing op for this house is already in the mempool - retry next block!" + HouseSlotFeeHint();
        return false;
    }
    {
        // Top-up is recovery capital: open at Open, Stressed AND Deferred
        // (restoring the house is the entire purpose of the suspension window).
        const char chEff = HouseEffectiveStatus(house, chainActive.Height() + 1);
        if ((chEff != HOUSE_STATUS_OPEN && chEff != HOUSE_STATUS_STRESSED &&
                chEff != HOUSE_STATUS_DEFERRED) || nPartnerIndex >= house.vPartner.size()) {
            strFail = "House closed or invalid partner index!";
            return false;
        }
    }

    CKey keyPartner;
    if (!GetKey(CPubKey(house.vPartner[nPartnerIndex].vchPubKey).GetID(), keyPartner)) {
        strFail = "This wallet does not hold that partner's key!";
        return false;
    }

    // The payload signature binds the full output set, so outputs (escrow +
    // change) are finalized before the payload is signed.
    CMutableTransaction mtx;
    mtx.nVersion = TRANSACTION_HOUSE_VERSION;
    mtx.nHouseOp = HOUSE_OP_TOPUP;
    mtx.vout.push_back(CTxOut(nAmount, HouseEscrowScript(house.houseID)));

    const CAmount nTarget = nAmount + nFee;
    std::vector<COutput> vCoins;
    AvailableCoins(vCoins, true /* fOnlySafe */);
    std::set<CInputCoin> setCoins;
    CAmount nAmountRet = CAmount(0);
    if (!SelectCoins(vCoins, nTarget, setCoins, nAmountRet)) {
        strFail = "Could not collect enough coins to fund the top-up + fee!";
        return false;
    }

    CReserveKey reserveKey(this);
    const CAmount nChange = nAmountRet - nTarget;
    if (nChange > 0) {
        CPubKey vchPubKey;
        if (!reserveKey.GetReservedKey(vchPubKey)) {
            strFail = "Keypool ran out, please call keypoolrefill first!";
            return false;
        }
        CTxOut out(nChange, GetScriptForDestination(vchPubKey.GetID()));
        if (!IsDust(out, ::dustRelayFee))
            mtx.vout.push_back(out);
    }

    HouseTopup topup;
    topup.nHouseID = nHouseID;
    topup.nPartnerIndex = nPartnerIndex;
    // D-2026-11-29-1: merge into the partner's newest tranche while it is still young, as consensus requires at
    // the next block (and refuses after); a new tranche otherwise.
    {
        size_t nNewest = 0;
        if (HouseTopupMergeRequired(house, nPartnerIndex, chainActive.Height() + 1, nNewest)) {
            topup.amountMergePrior = house.vEscrowTranche[nNewest].amount;
            topup.nMergePriorStart = house.vEscrowTranche[nNewest].nStartHeight;
        }
    }
    // The inputs first - the signature binds them
    for (const auto& coin : setCoins)
        mtx.vin.push_back(CTxIn(coin.outpoint.hash, coin.outpoint.n, CScript()));
    WriteC1Payload(mtx.vchHousePayload, topup);   // signed over the finished tx
    const uint256 sighash = HouseTopupSigHash(CTransaction(mtx), house.houseID);
    if (!keyPartner.Sign(sighash, topup.vchSig)) {
        strFail = "Failed to sign house top-up!";
        return false;
    }

    CDataStream ssPayload(SER_NETWORK, PROTOCOL_VERSION);
    ssPayload << topup;
    mtx.vchHousePayload = std::vector<unsigned char>(ssPayload.begin(), ssPayload.end());


    const CTransaction txToSign = mtx;
    int nIn = 0;
    for (const auto& coin : setCoins) {
        SignatureData sigdata;
        if (!ProduceSignature(TransactionSignatureCreator(this, &txToSign, nIn, coin.txout.nValue, SIGHASH_ALL), coin.txout.scriptPubKey, sigdata)) {
            strFail = "Signing house top-up inputs failed!";
            return false;
        }
        UpdateTransaction(mtx, nIn, sigdata);
        nIn++;
    }

    CWalletTx walletTx;
    walletTx.fTimeReceivedIsTxTime = true;
    walletTx.fFromMe = true;
    walletTx.BindWallet(this);
    walletTx.SetTx(MakeTransactionRef(std::move(mtx)));

    CValidationState state;
    if (!CommitTransaction(walletTx, reserveKey, g_connman.get(), state)) {
        strFail = "Failed to commit house top-up! Reject reason: " + FormatStateMessage(state);
        return false;
    }
    if (RefusedByPool(this, walletTx, state, strFail))
        return false;
    txidOut = walletTx.tx->GetHash();

    return true;
}

bool CWallet::AdmitPartner(std::string& strFail, uint256& txidOut, const uint32_t nHouseID, const CAmount& nPledge, const CAmount& nFee)
{
    strFail = "Unknown error!";

    if (!HasWallets()) {
        strFail = "No active wallet!";
        return false;
    }
    if (nPledge < HOUSE_MIN_PLEDGE) {
        strFail = "Pledge below the consensus minimum!";
        return false;
    }


    LOCK2(cs_main, cs_wallet);

    CHouse house;
    if (!phousetree->GetHouse(nHouseID, house)) {
        strFail = "Unknown house!";
        return false;
    }
    if (HouseEffectiveStatus(house, chainActive.Height() + 1) != HOUSE_STATUS_OPEN || house.nTier != HOUSE_TIER_MULTI_PARTNER) {
        strFail = "House closed or not tier 3 (admission gate)!";
        return false;
    }
    // Same as TOPUP above - ADMIT mutates the house record, so it takes the
    // slot and must not be built against a pooled op.
    if (HouseFailFastEnabled() && HouseStateChangePending(this, nHouseID, nFee)) {
        strFail = "A house-state-changing op for this house is already in the mempool - retry next block!" + HouseSlotFeeHint();
        return false;
    }

    CPubKey pubNew;
    if (!GetKeyFromPool(pubNew)) {
        strFail = "Keypool ran out, please call keypoolrefill first!";
        return false;
    }
    CKey keyNew;
    if (!GetKey(pubNew.GetID(), keyNew)) {
        strFail = "Failed to load new partner key!";
        return false;
    }

    HouseAdmit admit;
    admit.nHouseID = nHouseID;
    admit.vchNewPubKey = std::vector<unsigned char>(pubNew.begin(), pubNew.end());

    // The approval is good for about a day (well inside HOUSE_ADMIT_APPROVAL_MAX_BLOCKS), then expires.
    admit.nExpiryHeight = (uint32_t)chainActive.Height() + 1 + 144;
    const uint256 sighash = HouseAdmitSigHash(house.houseID, admit.vchNewPubKey, nPledge, admit.nExpiryHeight);
    if (!keyNew.Sign(sighash, admit.vchNewSig)) {
        strFail = "Failed to sign admission (new partner)!";
        return false;
    }
    if (!SignHouseApprovers(this, house, sighash, admit.vApproverIndex, admit.vApproverSig, strFail))
        return false;

    CMutableTransaction mtx;
    mtx.nVersion = TRANSACTION_HOUSE_VERSION;
    mtx.nHouseOp = HOUSE_OP_ADMIT;

    CDataStream ssPayload(SER_NETWORK, PROTOCOL_VERSION);
    ssPayload << admit;
    mtx.vchHousePayload = std::vector<unsigned char>(ssPayload.begin(), ssPayload.end());

    mtx.vout.push_back(CTxOut(nPledge, HouseEscrowScript(house.houseID)));

    const CAmount nTarget = nPledge + nFee;
    std::vector<COutput> vCoins;
    AvailableCoins(vCoins, true /* fOnlySafe */);
    std::set<CInputCoin> setCoins;
    CAmount nAmountRet = CAmount(0);
    if (!SelectCoins(vCoins, nTarget, setCoins, nAmountRet)) {
        strFail = "Could not collect enough coins to fund the pledge + fee!";
        return false;
    }

    CReserveKey reserveKey(this);
    const CAmount nChange = nAmountRet - nTarget;
    if (nChange > 0) {
        CPubKey vchPubKey;
        if (!reserveKey.GetReservedKey(vchPubKey)) {
            strFail = "Keypool ran out, please call keypoolrefill first!";
            return false;
        }
        CTxOut out(nChange, GetScriptForDestination(vchPubKey.GetID()));
        if (!IsDust(out, ::dustRelayFee))
            mtx.vout.push_back(out);
    }

    for (const auto& coin : setCoins)
        mtx.vin.push_back(CTxIn(coin.outpoint.hash, coin.outpoint.n, CScript()));

    const CTransaction txToSign = mtx;
    int nIn = 0;
    for (const auto& coin : setCoins) {
        SignatureData sigdata;
        if (!ProduceSignature(TransactionSignatureCreator(this, &txToSign, nIn, coin.txout.nValue, SIGHASH_ALL), coin.txout.scriptPubKey, sigdata)) {
            strFail = "Signing admission inputs failed!";
            return false;
        }
        UpdateTransaction(mtx, nIn, sigdata);
        nIn++;
    }

    CWalletTx walletTx;
    walletTx.fTimeReceivedIsTxTime = true;
    walletTx.fFromMe = true;
    walletTx.BindWallet(this);
    walletTx.SetTx(MakeTransactionRef(std::move(mtx)));

    CValidationState state;
    if (!CommitTransaction(walletTx, reserveKey, g_connman.get(), state)) {
        strFail = "Failed to commit admission! Reject reason: " + FormatStateMessage(state);
        return false;
    }
    if (RefusedByPool(this, walletTx, state, strFail))
        return false;
    txidOut = walletTx.tx->GetHash();

    return true;
}

bool CWallet::ExitPartner(std::string& strFail, uint256& txidOut, const uint32_t nHouseID, const uint32_t nPartnerIndex, const CAmount& nFee)
{
    strFail = "Unknown error!";

    if (!HasWallets()) {
        strFail = "No active wallet!";
        return false;
    }
    // Fail fast (knob-gated like TOPUP/ADMIT): this op takes the house
    // slot, so against a pooled house-state op its fee doesn't outbid, the
    // pool refuses it (RefusedByPool would report that); failing here saves
    // the build and names the fee that would displace (HouseSlotFeeHint).
    if (HouseFailFastEnabled() && HouseStateChangePending(this, nHouseID, nFee)) {
        strFail = "A house-state-changing op (or a pending settle) for this house is already in the mempool - retry next block!" + HouseSlotFeeHint();
        return false;
    }


    LOCK2(cs_main, cs_wallet);

    CHouse house;
    if (!phousetree->GetHouse(nHouseID, house)) {
        strFail = "Unknown house!";
        return false;
    }
    if (HouseEffectiveStatus(house, chainActive.Height() + 1) != HOUSE_STATUS_OPEN || nPartnerIndex >= house.vPartner.size()) {
        strFail = "House closed or invalid partner index!";
        return false;
    }
    if (house.nTier != HOUSE_TIER_MULTI_PARTNER) {
        strFail = "Individual exit is tier-3 only (tier-2 sets are fixed; solo houses wind down)!";
        return false;
    }
    if (house.ActivePartnerCount() - 1 < (int)house.nThresholdM) {
        strFail = "Exit would drop the house below its approval threshold - wind down instead!";
        return false;
    }

    CKey keyPartner;
    if (!GetKey(CPubKey(house.vPartner[nPartnerIndex].vchPubKey).GetID(), keyPartner)) {
        strFail = "This wallet does not hold that partner's key!";
        return false;
    }

    CMutableTransaction mtx;
    mtx.nVersion = TRANSACTION_HOUSE_VERSION;
    mtx.nHouseOp = HOUSE_OP_EXIT;

    // Fee-only funding; a dust marker output keeps the tx standard. Outputs are
    // finalized BEFORE the payload signature, which signs the whole tx
    // (CreditTxSigHash).
    const CAmount nTarget = nFee;
    std::vector<COutput> vCoins;
    AvailableCoins(vCoins, true /* fOnlySafe */);
    std::set<CInputCoin> setCoins;
    CAmount nAmountRet = CAmount(0);
    if (!SelectCoins(vCoins, nTarget + MinPlainChange(), setCoins, nAmountRet)) {   // change never dust
        strFail = "Could not collect enough coins to pay the fee!";
        return false;
    }

    CReserveKey reserveKey(this);
    const CAmount nChange = nAmountRet - nTarget;
    CPubKey vchPubKey;
    if (!reserveKey.GetReservedKey(vchPubKey)) {
        strFail = "Keypool ran out, please call keypoolrefill first!";
        return false;
    }
    mtx.vout.push_back(CTxOut(nChange, GetScriptForDestination(vchPubKey.GetID())));

    HouseExit ex;
    ex.nHouseID = nHouseID;
    ex.nPartnerIndex = nPartnerIndex;
    // The inputs first - the signature binds them
    for (const auto& coin : setCoins)
        mtx.vin.push_back(CTxIn(coin.outpoint.hash, coin.outpoint.n, CScript()));
    WriteC1Payload(mtx.vchHousePayload, ex);   // signed over the finished tx
    const uint256 sighash = HouseExitSigHash(CTransaction(mtx), house.houseID);
    if (!keyPartner.Sign(sighash, ex.vchPartnerSig)) {
        strFail = "Failed to sign exit!";
        return false;
    }

    CDataStream ssPayload(SER_NETWORK, PROTOCOL_VERSION);
    ssPayload << ex;
    mtx.vchHousePayload = std::vector<unsigned char>(ssPayload.begin(), ssPayload.end());


    const CTransaction txToSign = mtx;
    int nIn = 0;
    for (const auto& coin : setCoins) {
        SignatureData sigdata;
        if (!ProduceSignature(TransactionSignatureCreator(this, &txToSign, nIn, coin.txout.nValue, SIGHASH_ALL), coin.txout.scriptPubKey, sigdata)) {
            strFail = "Signing exit inputs failed!";
            return false;
        }
        UpdateTransaction(mtx, nIn, sigdata);
        nIn++;
    }

    CWalletTx walletTx;
    walletTx.fTimeReceivedIsTxTime = true;
    walletTx.fFromMe = true;
    walletTx.BindWallet(this);
    walletTx.SetTx(MakeTransactionRef(std::move(mtx)));

    CValidationState state;
    if (!CommitTransaction(walletTx, reserveKey, g_connman.get(), state)) {
        strFail = "Failed to commit exit! Reject reason: " + FormatStateMessage(state);
        return false;
    }
    if (RefusedByPool(this, walletTx, state, strFail))
        return false;
    txidOut = walletTx.tx->GetHash();

    return true;
}

bool CWallet::WinddownHouse(std::string& strFail, uint256& txidOut, const uint32_t nHouseID, const CAmount& nFee)
{
    strFail = "Unknown error!";

    if (!HasWallets()) {
        strFail = "No active wallet!";
        return false;
    }
    // Fail fast (knob-gated like TOPUP/ADMIT): this op takes the house
    // slot, so against a pooled house-state op its fee doesn't outbid, the
    // pool refuses it (RefusedByPool would report that); failing here saves
    // the build and names the fee that would displace (HouseSlotFeeHint).
    if (HouseFailFastEnabled() && HouseStateChangePending(this, nHouseID, nFee)) {
        strFail = "A house-state-changing op (or a pending settle) for this house is already in the mempool - retry next block!" + HouseSlotFeeHint();
        return false;
    }


    LOCK2(cs_main, cs_wallet);

    CHouse house;
    if (!phousetree->GetHouse(nHouseID, house)) {
        strFail = "Unknown house!";
        return false;
    }
    if (HouseEffectiveStatus(house, chainActive.Height() + 1) != HOUSE_STATUS_OPEN) {
        strFail = "House is not effectively open!";
        return false;
    }
    // Fail-fast: a house cannot abandon outstanding liabilities (a wound-down
    // house is neither Open for withdraw nor Insolvent for claim, so its
    // holders would be orphaned). The same checks as consensus: notes (N),
    // term deposits (D) and pending swaps (GetHouseLiabilities), a swap
    // shortfall claim still inside its lapse (D-2026-11-20-2), and an open
    // loan book.
    if (house.nMintedUnits != 0) {
        strFail = "House has notes outstanding; redeem them before winding down!";
        return false;
    }
    if (house.nDepositUnits != 0) {
        strFail = "House has term deposits outstanding; they must mature and be withdrawn before winding down!";
        return false;
    }
    if (HousePendingSwapUnitsForChecks(ReadView::BlockStart, nHouseID) != 0) {
        strFail = "House has pending swaps; they must be paid, claimed or expire before winding down!";
        return false;
    }
    {
        const int nNextHeight = chainActive.Height() + 1;
        const int64_t nLapse = (int64_t)Params().GetConsensus().GramAt(nNextHeight).nShortfallLapseSecs / 600;
        if (HouseLiveShortfallMgForChecks(ReadView::BlockStart, nHouseID, ClockAtHeight(nNextHeight)
                .ValueOr(CLOCK_IF_UNKNOWN), nLapse) != 0) {
            strFail = "House owes a swap shortfall claim still inside its lapse; it can wind down once that lapses!";
            return false;
        }
    }
    if (house.nLoanBookFace != 0) {
        strFail = "House still holds bills in its loan book; they must be repaid or their bonds claimed before winding down!";
        return false;
    }

    // From the family rules' switch a WINDDOWN spends every live coin on the house's two escrow lists, never a pledge,
    // and pays the CHANGE coins to the partners by live pledge (consensus: CheckHouseOperation's WINDDOWN). The
    // approvers sign every input, so each list is first merged to one coin and the merge confirmed: a MERGE needs two
    // coins of a list, so none can then land between the signing and the mining and void the signatures. With more,
    // this sends the merges and asks to be run again once they confirm.
    std::vector<std::pair<COutPoint, CAmount>> vEscrowIn;
    CAmount amountChangeIn = 0, amountReserveIn = 0;
    std::vector<CTxOut> vPinned;
    if (FamilyRulesOn(chainActive.Height() + 1)) {
        std::string strMerged;
        for (const uint8_t nList : {(uint8_t)HOUSE_ESCROW_LIST_CHANGE, (uint8_t)HOUSE_ESCROW_LIST_RESERVE}) {
            const char* pszList = nList == HOUSE_ESCROW_LIST_CHANGE ? "change" : "reserve";
            std::vector<std::pair<COutPoint, CAmount>> vLive;
            for (const COutPoint& out : house.EscrowListLoad(nList)) {
                Coin coin;
                if (!pcoinsTip->GetCoin(out, coin) || coin.IsSpent() || !coin.fHouseEscrow)
                    continue;
                if (mempool.isSpent(out)) {
                    strFail = strprintf("A pooled transaction spends the house's %s escrow (a merge?); run winddownhouse "
                                        "again once it confirms.", pszList);
                    return false;
                }
                vLive.emplace_back(out, coin.out.nValue);
            }
            if (vLive.size() > 1) {
                uint256 txidMerge;
                size_t nMerged = 0;
                std::string strMergeFail;
                if (!MergeHouseEscrow(strMergeFail, txidMerge, nMerged, nHouseID, nList, nFee)) {
                    strFail = strprintf("The house's %s escrow is %u coins and must be merged to one first; the merge "
                                        "failed: %s", pszList, vLive.size(), strMergeFail);
                    return false;
                }
                strMerged += strprintf(" Merged %u of the house's %u %s escrow coins (%s).", nMerged, vLive.size(),
                                       pszList, txidMerge.GetHex());
                continue;
            }
            for (const std::pair<COutPoint, CAmount>& c : vLive) {
                vEscrowIn.push_back(c);
                (nList == HOUSE_ESCROW_LIST_CHANGE ? amountChangeIn : amountReserveIn) += c.second;
            }
        }
        if (!strMerged.empty()) {
            strFail = "A wind-down spends each escrow list as one coin, since the approvers sign every input." + strMerged +
                      " Run winddownhouse again once the merge confirms.";
            return false;
        }
        std::vector<CAmount> vLivePledge(house.vPartner.size(), 0);
        CAmount amountPledgeSum = 0;
        for (size_t j = 0; j < house.vPartner.size(); j++) {
            for (const COutPoint& out : house.vPartner[j].vOutPledge) {
                Coin coin;
                if (pcoinsTip->GetCoin(out, coin) && !coin.IsSpent() && coin.fHouseEscrow && coin.nHouseID == nHouseID)
                    vLivePledge[j] += coin.out.nValue;
            }
            amountPledgeSum += vLivePledge[j];
        }
        for (size_t j = 0; j < house.vPartner.size(); j++) {
            const CAmount amountShare = HouseResidualShare(vLivePledge[j], amountChangeIn, amountPledgeSum);
            if (amountShare > 0)
                vPinned.push_back(CTxOut(amountShare, NoteScriptForPubKey(house.vPartner[j].vchPubKey)));
        }
    }

    CMutableTransaction mtx;
    mtx.nVersion = TRANSACTION_HOUSE_VERSION;
    mtx.nHouseOp = HOUSE_OP_WINDDOWN;

    // Outputs finalized before the approver signatures, which sign the whole
    // tx (CreditTxSigHash). The CHANGE payouts first (their places are pinned), then the wallet's change, which takes
    // the RESERVE coins too (the approvers' to direct, as at RELEASE). The CHANGE payouts' floor remainder is fee.
    const CAmount nTarget = nFee;
    std::vector<COutput> vCoins;
    AvailableCoins(vCoins, true /* fOnlySafe */);
    std::set<CInputCoin> setCoins;
    CAmount nAmountRet = CAmount(0);
    if (!SelectCoins(vCoins, nTarget + MinPlainChange(), setCoins, nAmountRet)) {   // change never dust
        strFail = "Could not collect enough coins to pay the fee!";
        return false;
    }

    CReserveKey reserveKey(this);
    const CAmount nChange = nAmountRet - nTarget + amountReserveIn;
    CPubKey vchPubKey;
    if (!reserveKey.GetReservedKey(vchPubKey)) {
        strFail = "Keypool ran out, please call keypoolrefill first!";
        return false;
    }
    mtx.vout = vPinned;
    mtx.vout.push_back(CTxOut(nChange, GetScriptForDestination(vchPubKey.GetID())));

    HouseWinddown wd;
    wd.nHouseID = nHouseID;
    wd.nExpiryHeight = WalletApprovalExpiry();
    // The inputs first - the signature binds them. The escrow coins lead: <house id> OP_DROP OP_TRUE, no signature.
    for (const std::pair<COutPoint, CAmount>& c : vEscrowIn)
        mtx.vin.push_back(CTxIn(c.first, CScript()));
    for (const auto& coin : setCoins)
        mtx.vin.push_back(CTxIn(coin.outpoint.hash, coin.outpoint.n, CScript()));
    WriteC1Payload(mtx.vchHousePayload, wd);   // signed over the finished tx
    const uint256 sighash = HouseWinddownSigHash(CTransaction(mtx), house.houseID);
    if (!SignHouseApprovers(this, house, sighash, wd.vApproverIndex, wd.vApproverSig, strFail))
        return false;

    CDataStream ssPayload(SER_NETWORK, PROTOCOL_VERSION);
    ssPayload << wd;
    mtx.vchHousePayload = std::vector<unsigned char>(ssPayload.begin(), ssPayload.end());


    const CTransaction txToSign = mtx;
    int nIn = (int)vEscrowIn.size();
    for (const auto& coin : setCoins) {
        SignatureData sigdata;
        if (!ProduceSignature(TransactionSignatureCreator(this, &txToSign, nIn, coin.txout.nValue, SIGHASH_ALL), coin.txout.scriptPubKey, sigdata)) {
            strFail = "Signing wind-down inputs failed!";
            return false;
        }
        UpdateTransaction(mtx, nIn, sigdata);
        nIn++;
    }

    CWalletTx walletTx;
    walletTx.fTimeReceivedIsTxTime = true;
    walletTx.fFromMe = true;
    walletTx.BindWallet(this);
    walletTx.SetTx(MakeTransactionRef(std::move(mtx)));

    CValidationState state;
    if (!CommitTransaction(walletTx, reserveKey, g_connman.get(), state)) {
        strFail = "Failed to commit wind-down! Reject reason: " + FormatStateMessage(state);
        return false;
    }
    if (RefusedByPool(this, walletTx, state, strFail))
        return false;
    txidOut = walletTx.tx->GetHash();

    return true;
}

/** DEFER, M-of-N approved: vout[0] locks the till into escrow, then one change
 * output, and the approvers sign the finished tx. fRenew asks for the retired
 * RENEW, which is refused. */
bool CWallet::BuildDeferOrRenew(std::string& strFail, uint256& txidOut,
                                const uint32_t nHouseID, const CAmount& nFee, bool fRenew)
{
    CWallet* const pwallet = this;
    strFail = "Unknown error!";
    // RENEW is invalid from block 0 - never build one.
    if (fRenew) {
        strFail = "renewdeferral is retired (v0.2.18): a suspension can't be extended, so there is nothing to renew. A suspended house stays suspended until it reopens (an attestation proving a till of 2% of notes) or goes silent; keep attesting on cadence.";
        return false;
    }
    if (!HasWallets()) { strFail = "No active wallet!"; return false; }
    // Fail fast (knob-gated like TOPUP/ADMIT): this op takes the house
    // slot, so against a pooled house-state op its fee doesn't outbid, the
    // pool refuses it (RefusedByPool would report that); failing here saves
    // the build and names the fee that would displace (HouseSlotFeeHint).
    if (HouseFailFastEnabled() && HouseStateChangePending(this, nHouseID, nFee, true, !fRenew)) {
        strFail = "A house-state-changing op (or a pending settle) for this house is already in the mempool - retry next block!" + HouseSlotFeeHint();
        return false;
    }

    LOCK2(cs_main, cs_wallet);

    CHouse house;
    if (!phousetree->GetHouse(nHouseID, house)) { strFail = "Unknown house!"; return false; }

    // Fail-fast mirrors of consensus (a plain message before the build; the
    // pool would refuse it too).
    const int nNextHeight = chainActive.Height() + 1;
    const char chEff = HouseEffectiveStatus(house, nNextHeight);
    // A repeat suspension is allowed.
    if (chEff != HOUSE_STATUS_STRESSED) {
        strFail = "The option clause is a STRESSED-state tool: the house must be stressed "
                  "(and not already deferring, wound down, or insolvent).";
        return false;
    }

    CMutableTransaction mtx;
    mtx.nVersion = TRANSACTION_HOUSE_VERSION;
    mtx.nHouseOp = fRenew ? HOUSE_OP_RENEW : HOUSE_OP_DEFER;

    // A DEFER must LOCK THE TILL: vout[0] puts at least the house's
    // attested reserves into consensus custody, where the holders it has stopped
    // paying can reach them. Suspension is not free. With gold or USD tokens in the attested till, the lock adds their
    // part in sECX at the 30-day highest ask (D-2026-12-23-3, draft 4 C).
    // At least 1 sat: a house with no attested reserves still locks a coin (CheckHouseTransaction refuses a 0-value
    // lock, "bad-house-defer-vout").
    const CAmount amountLock = fRenew ? 0 : std::max<CAmount>(1, HouseDeferLockSats(house, chainActive.Height() + 1));

    // Outputs finalized before the approver signatures (which bind them).
    std::vector<COutput> vCoins;
    pwallet->AvailableCoins(vCoins, true /* fOnlySafe */);
    std::set<CInputCoin> setCoins;
    CAmount nAmountRet = 0;
    if (!pwallet->SelectCoins(vCoins, amountLock + nFee + MinPlainChange(), setCoins, nAmountRet)) {   // no dust change
        strFail = fRenew ? "Could not collect enough coins to pay the fee!"
                         : "Could not fund the till lock: invoking the option clause requires locking "
                           "the house's ATTESTED reserves into consensus custody (with gold or USD tokens in "
                           "the attested till, their part too, in sECX). Re-attest (truthfully, lower) if the "
                           "till has shrunk since the last attestation.";
        return false;
    }
    CReserveKey reserveKey(this);
    const CAmount nChange = nAmountRet - amountLock - nFee;
    CPubKey vchPubKey;
    if (!reserveKey.GetReservedKey(vchPubKey)) { strFail = "Keypool ran out!"; return false; }
    if (!fRenew)
        mtx.vout.push_back(CTxOut(amountLock, HouseEscrowScript(house.houseID)));
    mtx.vout.push_back(CTxOut(nChange, GetScriptForDestination(vchPubKey.GetID())));

    // Inputs must be in place before the approver sighash: the approvers sign
    // the finished tx, prevouts included.
    for (const auto& coin : setCoins)
        mtx.vin.push_back(CTxIn(coin.outpoint.hash, coin.outpoint.n, CScript()));

    CDataStream ssPayload(SER_NETWORK, PROTOCOL_VERSION);
    if (fRenew) {
        // RENEW is retired (consensus refuses it, and it has no digest).
        strFail = "RENEW is retired: a deferral is not renewed";
        return false;
    } else {
        HouseDefer def;
        def.nHouseID = nHouseID;
        def.nPrevLastActivation = house.nDeferLastActivation;
        def.nPrevEpisodeAnchor = house.nEpisodeAnchor;               // priors: must equal the house record
        def.nPrevEpisodeDeferBlocks = house.nEpisodeDeferBlocks;
        def.nPrevEpisodeFloorUsed = house.fEpisodeFloorUsed;
        def.nPrevDeferInEpisode = house.fDeferInEpisode;
        def.nExpiryHeight = WalletApprovalExpiry();
        // Bind the anti-replay anchor (the prior activation height), NOT the
        // invocation height - see HouseDeferSigHash. A crisis tool must not be
        // valid in only one block.
        WriteC1Payload(mtx.vchHousePayload, def);   // the approvers sign the finished transaction
        const uint256 sighash = HouseDeferSigHash(CTransaction(mtx), house.houseID);
        if (!SignHouseApprovers(pwallet, house, sighash, def.vApproverIndex, def.vApproverSig, strFail))
            return false;
        ssPayload << def;
    }
    mtx.vchHousePayload = std::vector<unsigned char>(ssPayload.begin(), ssPayload.end());

    const CTransaction txToSign = mtx;
    int nIn = 0;
    for (const auto& coin : setCoins) {
        SignatureData sigdata;
        if (!ProduceSignature(TransactionSignatureCreator(pwallet, &txToSign, nIn, coin.txout.nValue, SIGHASH_ALL), coin.txout.scriptPubKey, sigdata)) {
            strFail = "Signing inputs failed!";
            return false;
        }
        UpdateTransaction(mtx, nIn, sigdata);
        nIn++;
    }

    CWalletTx walletTx;
    walletTx.fTimeReceivedIsTxTime = true;
    walletTx.fFromMe = true;
    walletTx.BindWallet(pwallet);
    walletTx.SetTx(MakeTransactionRef(std::move(mtx)));
    CValidationState state;
    if (!pwallet->CommitTransaction(walletTx, reserveKey, g_connman.get(), state)) {
        strFail = std::string(fRenew ? "Failed to commit renewal! " : "Failed to commit deferral! ")
                + "Reject reason: " + FormatStateMessage(state);
        return false;
    }
    if (RefusedByPool(pwallet, walletTx, state, strFail))
        return false;
    txidOut = walletTx.tx->GetHash();
    return true;
}

bool CWallet::DeferHouse(std::string& strFail, uint256& txidOut, const uint32_t nHouseID, const CAmount& nFee)
{
    return BuildDeferOrRenew(strFail, txidOut, nHouseID, nFee, false /* fRenew */);
}

bool CWallet::RenewDeferral(std::string& strFail, uint256& txidOut, const uint32_t nHouseID, const CAmount& nFee)
{
    return BuildDeferOrRenew(strFail, txidOut, nHouseID, nFee, true /* fRenew */);
}

bool CWallet::MergeHouseEscrow(std::string& strFail, uint256& txidOut, size_t& nMergedOut, const uint32_t nHouseID,
                               uint8_t nList, const CAmount& nFee, uint32_t nPartner)
{
    strFail = "Unknown error!";
    nMergedOut = 0;
    if (!HasWallets()) { strFail = "No active wallet!"; return false; }
    if (nList != HOUSE_ESCROW_LIST_CHANGE && nList != HOUSE_ESCROW_LIST_RESERVE && nList != HOUSE_ESCROW_LIST_PLEDGE) {
        strFail = "Unknown escrow list";
        return false;
    }
    LOCK2(cs_main, cs_wallet);
    CHouse house;
    if (!phousetree->GetHouse(nHouseID, house)) { strFail = "Unknown house!"; return false; }
    CMutableTransaction mtx;
    mtx.nVersion = TRANSACTION_HOUSE_VERSION;
    mtx.nHouseOp = HOUSE_OP_ESCROW_MERGE;
    CAmount nSum = 0;
    if (nList == HOUSE_ESCROW_LIST_PLEDGE) {
        // The rule takes every live pledge coin of the partner at once, so a coin a pooled tx spends stops the merge
        // (the pool would refuse it as a conflict) instead of being skipped.
        if (!FamilyRulesOn(chainActive.Height() + 1)) { strFail = "Pledge merges start at the family rules' switch"; return false; }
        if (nPartner >= house.vPartner.size()) { strFail = "Unknown partner index"; return false; }
        for (const COutPoint& out : house.vPartner[nPartner].vOutPledge) {
            Coin coin;
            if (!pcoinsTip->GetCoin(out, coin) || coin.IsSpent() || !coin.fHouseEscrow || coin.nHouseID != nHouseID)
                continue;
            if (mempool.isSpent(out)) {
                strFail = "A pooled transaction spends one of the partner's pledge coins; merge once it confirms";
                return false;
            }
            mtx.vin.push_back(CTxIn(out, CScript()));
            nSum += coin.out.nValue;
        }
        if (mtx.vin.size() > MAX_HOUSE_ESCROW_MERGE_INPUTS) { strFail = "Too many pledge coins for one merge"; return false; }
        if (mtx.vin.size() < 2) { strFail = "The partner has fewer than two live pledge coins - nothing to merge"; return false; }
    } else {
        // D-2026-12-02-1: a merge takes no house slot, so another pooled op on the house doesn't stop it; the coins
        // a pooled tx already spends are skipped below.
        const std::vector<COutPoint> vList = house.EscrowListLoad(nList == HOUSE_ESCROW_LIST_RESERVE ? HOUSE_ESCROW_LIST_RESERVE : HOUSE_ESCROW_LIST_CHANGE);
        for (const COutPoint& out : vList) {
            if (mtx.vin.size() >= MAX_HOUSE_ESCROW_MERGE_INPUTS)
                break;
            Coin coin;
            if (!pcoinsTip->GetCoin(out, coin) || coin.IsSpent() || !coin.fHouseEscrow || mempool.isSpent(out))
                continue;
            mtx.vin.push_back(CTxIn(out, CScript()));
            nSum += coin.out.nValue;
        }
        if (mtx.vin.size() < 2) { strFail = "Fewer than two of that list's escrow coins are spendable - nothing to merge"; return false; }
    }
    const size_t nEscrowIn = mtx.vin.size();
    mtx.vout.push_back(CTxOut(nSum, HouseEscrowScript(house.houseID)));
    HouseEscrowMerge m;
    m.nHouseID = nHouseID;
    m.nList = nList;
    CDataStream ssPayload(SER_NETWORK, PROTOCOL_VERSION);
    ssPayload << m;
    mtx.vchHousePayload = std::vector<unsigned char>(ssPayload.begin(), ssPayload.end());

    std::vector<COutput> vCoins;
    AvailableCoins(vCoins, true /* fOnlySafe */);
    std::set<CInputCoin> setCoins;
    CAmount nAmountRet = 0;
    if (!SelectCoins(vCoins, nFee + MinPlainChange(), setCoins, nAmountRet)) {
        strFail = "Could not collect enough coins to pay the fee!";
        return false;
    }
    CReserveKey reserveKey(this);
    CPubKey vchPubKey;
    if (!reserveKey.GetReservedKey(vchPubKey)) { strFail = "Keypool ran out, please call keypoolrefill first!"; return false; }
    mtx.vout.push_back(CTxOut(nAmountRet - nFee, GetScriptForDestination(vchPubKey.GetID())));
    for (const auto& coin : setCoins)
        mtx.vin.push_back(CTxIn(coin.outpoint.hash, coin.outpoint.n, CScript()));
    // The escrow inputs are <house id> OP_DROP OP_TRUE: no signature. Sign the fee inputs.
    const CTransaction txToSign = mtx;
    size_t nIn = nEscrowIn;
    for (const auto& coin : setCoins) {
        SignatureData sigdata;
        if (!ProduceSignature(TransactionSignatureCreator(this, &txToSign, nIn, coin.txout.nValue, SIGHASH_ALL),
                              coin.txout.scriptPubKey, sigdata)) {
            strFail = "Signing the fee inputs failed!";
            return false;
        }
        UpdateTransaction(mtx, nIn, sigdata);
        nIn++;
    }
    CWalletTx walletTx;
    walletTx.fTimeReceivedIsTxTime = true;
    walletTx.fFromMe = true;
    walletTx.BindWallet(this);
    walletTx.SetTx(MakeTransactionRef(std::move(mtx)));
    CValidationState state;
    if (!CommitTransaction(walletTx, reserveKey, g_connman.get(), state)) {
        strFail = "Failed to commit the escrow merge! Reject reason: " + FormatStateMessage(state);
        return false;
    }
    if (RefusedByPool(this, walletTx, state, strFail))
        return false;
    txidOut = walletTx.tx->GetHash();
    nMergedOut = nEscrowIn;
    return true;
}

bool CWallet::ReleaseReserves(std::string& strFail, uint256& txidOut, const uint32_t nHouseID, const CAmount& nFee)
{
    strFail = "Unknown error!";
    if (!HasWallets()) { strFail = "No active wallet!"; return false; }
    // Fail fast (knob-gated like TOPUP/ADMIT): this op takes the house
    // slot, so against a pooled house-state op its fee doesn't outbid, the
    // pool refuses it (RefusedByPool would report that); failing here saves
    // the build and names the fee that would displace (HouseSlotFeeHint).
    if (HouseFailFastEnabled() && HouseStateChangePending(this, nHouseID, nFee)) {
        strFail = "A house-state-changing op (or a pending settle) for this house is already in the mempool - retry next block!" + HouseSlotFeeHint();
        return false;
    }

    LOCK2(cs_main, cs_wallet);

    CHouse house;
    if (!phousetree->GetHouse(nHouseID, house)) { strFail = "Unknown house!"; return false; }
    if (HouseEffectiveStatus(house, chainActive.Height() + 1) != HOUSE_STATUS_OPEN) {
        strFail = "The locked till is released only once the clause has been LIFTED - while the "
                  "house is stressed, suspended or insolvent it stays where the holders can reach it.";
        return false;
    }
    if (house.EscrowListCount(HOUSE_ESCROW_LIST_RESERVE) == 0) { strFail = "Nothing is locked."; return false; }

    CAmount amountLocked = 0;
    std::vector<COutPoint> vSpend;
    {
        LOCK(mempool.cs);
        CCoinsViewMemPool viewMempool(pcoinsTip.get(), mempool);
        for (const COutPoint& out : house.EscrowListLoad(HOUSE_ESCROW_LIST_RESERVE)) {
            Coin coin;
            if (viewMempool.GetCoin(out, coin) && !coin.IsSpent() && coin.fHouseEscrow) {
                vSpend.push_back(out);
                amountLocked += coin.out.nValue;
            }
        }
    }
    if (vSpend.empty() || amountLocked <= nFee) {
        strFail = "The locked till no longer covers the fee.";
        return false;
    }

    CMutableTransaction mtx;
    mtx.nVersion = TRANSACTION_HOUSE_VERSION;
    mtx.nHouseOp = HOUSE_OP_RELEASE;
    for (const COutPoint& out : vSpend)
        mtx.vin.push_back(CTxIn(out, CScript()));

    CReserveKey reserveKey(this);
    CPubKey vchPubKey;
    if (!reserveKey.GetReservedKey(vchPubKey)) { strFail = "Keypool ran out!"; return false; }
    mtx.vout.push_back(CTxOut(amountLocked - nFee, GetScriptForDestination(vchPubKey.GetID())));

    HouseRelease rel;
    rel.nHouseID = nHouseID;
    rel.nExpiryHeight = WalletApprovalExpiry();
    WriteC1Payload(mtx.vchHousePayload, rel);   // signed over the finished tx
    const uint256 sighash = HouseReleaseSigHash(CTransaction(mtx), house.houseID);
    if (!SignHouseApprovers(this, house, sighash, rel.vApproverIndex, rel.vApproverSig, strFail))
        return false;
    CDataStream ssPayload(SER_NETWORK, PROTOCOL_VERSION);
    ssPayload << rel;
    mtx.vchHousePayload = std::vector<unsigned char>(ssPayload.begin(), ssPayload.end());

    // Escrow inputs need no scriptSig (the guard + payload signature authorize).
    CWalletTx walletTx;
    walletTx.fTimeReceivedIsTxTime = true;
    walletTx.fFromMe = true;
    walletTx.BindWallet(this);
    walletTx.SetTx(MakeTransactionRef(std::move(mtx)));
    CValidationState state;
    if (!CommitTransaction(walletTx, reserveKey, g_connman.get(), state)) {
        strFail = "Failed to commit the release! Reject reason: " + FormatStateMessage(state);
        return false;
    }
    if (RefusedByPool(this, walletTx, state, strFail))
        return false;
    txidOut = walletTx.tx->GetHash();
    return true;
}

bool CWallet::AttestHouse(std::string& strFail, uint256& txidOut, const uint32_t nHouseID, const CAmount& nFee,
                          bool fAllowZero)
{
    strFail = "Unknown error!";

    if (!HasWallets()) {
        strFail = "No active wallet!";
        return false;
    }


    LOCK2(cs_main, cs_wallet);

    CHouse house;
    if (!phousetree->GetHouse(nHouseID, house)) {
        strFail = "Unknown house!";
        return false;
    }
    // Fail-fast mirrors of the consensus gates (CommitTransaction does not
    // surface ATMP rejection to the RPC caller).
    const int nNextHeight = chainActive.Height() + 1;
    const char chEff = HouseEffectiveStatus(house, nNextHeight);
    if (chEff != HOUSE_STATUS_OPEN && chEff != HOUSE_STATUS_STRESSED &&
            chEff != HOUSE_STATUS_DEFERRED) {
        strFail = "House is wound down or insolvent - attestation closed!";
        return false;
    }
    const uint32_t nAsOfHeight = (uint32_t)chainActive.Height();
    if (nAsOfHeight <= house.nLastAttestHeight) {
        strFail = "Already attested at this chain height - wait for the next block!";
        return false;
    }
    const uint256 hashAsOf = chainActive.Tip()->GetBlockHash();

    // Gather reserve-proof candidates: confirmed, PLAIN (no consensus tags),
    // single-key P2PKH/P2WPKH coins this wallet can sign for. Exactly mirrors
    // the consensus proof rules.
    std::vector<COutput> vCoins;
    AvailableCoins(vCoins, true /* fOnlySafe */);

    struct ReserveCandidate {
        COutPoint outpoint;
        CTxOut txout;
        CKeyID keyid;
    };
    std::vector<ReserveCandidate> vCandidate;
    std::vector<COutput> vFeePool;
    for (const COutput& out : vCoins) {
        const COutPoint outpoint(out.tx->GetHash(), out.i);
        const CTxOut& txout = out.tx->tx->vout[out.i];

        Coin coin;
        bool fReserve = out.nDepth >= 1 && out.fSpendable &&
                pcoinsTip->GetCoin(outpoint, coin) && !coin.IsSpent() &&
                coin.nHeight <= nAsOfHeight &&
                !(coin.fBitAsset || coin.fBitAssetControl || coin.fBill ||
                  coin.fBillEscrow || coin.fHouseEscrow || coin.fNote) &&
                !(coin.IsCoinBase() && nNextHeight - (int)coin.nHeight < COINBASE_MATURITY);

        CKeyID keyid;
        if (fReserve) {
            CTxDestination dest;
            fReserve = ExtractDestination(txout.scriptPubKey, dest);
            if (fReserve) {
                if (const CKeyID* id = boost::get<CKeyID>(&dest))
                    keyid = *id;
                else if (const WitnessV0KeyHash* wid = boost::get<WitnessV0KeyHash>(&dest))
                    keyid = CKeyID(*wid);
                else
                    fReserve = false;
            }
            CKey key;
            if (fReserve)
                fReserve = GetKey(keyid, key);
            // Mirror the consensus rule EXACTLY: the coin's script must BE the
            // canonical P2PKH/P2WPKH for that key. ExtractDestination also maps
            // e.g. bare P2PK to a CKeyID, and such coins would be rejected at
            // connect ("bad-house-attest-coin-script").
            if (fReserve)
                fReserve = txout.scriptPubKey == GetScriptForDestination(keyid) ||
                           txout.scriptPubKey == GetScriptForDestination(WitnessV0KeyHash(keyid));
        }

        if (fReserve) {
            ReserveCandidate cand;
            cand.outpoint = outpoint;
            cand.txout = txout;
            cand.keyid = keyid;
            vCandidate.push_back(cand);
        } else {
            vFeePool.push_back(out);
        }
    }
    // From the gold and USD switch the house's gold and USD token coins its charter names are proved too (D-2026-12-23-3,
    // draft 4 F and I), in up to half the proof slots; consensus records their units beside the sECX. They never fund
    // the fee, and they don't count in amountReserves (the sECX alone).
    // The slots are split by AttestTokenSlots: the sECX first, a token coin in an sECX coin's slot only when it counts
    // for more.
    std::vector<AttestProof> vTokenProofs;
    HouseTillTokens vTillTokens;
    // Largest first; the proof list is capped, so attest the deepest value
    std::sort(vCandidate.begin(), vCandidate.end(),
        [](const ReserveCandidate& a, const ReserveCandidate& b) { return a.txout.nValue > b.txout.nValue; });
    if (NativeTokensOn(nNextHeight)) {
        std::vector<WalletTokenProofCand> vTokenCands;
        WalletTokenProofCands(this, house, nAsOfHeight, nNextHeight, vTokenCands);
        if (!vTokenCands.empty()) {
            uint64_t nBidMax = 0, nAskMax = 0;
            if (!HouseRateMaxForChecks(ReadView::SoFar, nHouseID, nNextHeight, 30, nBidMax, nAskMax))
                nAskMax = 0;
            std::vector<CAmount> vSecxSats;
            vSecxSats.reserve(vCandidate.size());
            for (const ReserveCandidate& c : vCandidate)
                vSecxSats.push_back(c.txout.nValue);
            vTokenCands.resize(AttestTokenSlots(vSecxSats, vTokenCands, nAskMax));
        }
        if (!WalletSignTokenProofs(this, house, nAsOfHeight, hashAsOf, vTokenCands, vTokenProofs, vTillTokens, strFail))
            return false;
    }
    if (vCandidate.size() > MAX_ATTEST_PROOFS - vTokenProofs.size())
        vCandidate.resize(MAX_ATTEST_PROOFS - vTokenProofs.size());

    // When another op holds this house's slot, the ATTEST has to displace it by fee, and a displacing tx may not add
    // unconfirmed inputs (BIP125 rule 2): fund it from CONFIRMED coins only, releasing proof coins (all confirmed) if
    // the confirmed spare coins fall short. A pooled rate op takes its own slot (D-2026-11-11-3), so it doesn't
    // count.
    std::vector<uint256> vPendingPosts;
    CAmount nSlotFees = 0;
    const bool fDisplacing = HouseStateChangePendingExceptRatePosts(nHouseID, vPendingPosts, &nSlotFees, true);
    if (fDisplacing) {
        vFeePool.erase(std::remove_if(vFeePool.begin(), vFeePool.end(),
                                      [](const COutput& out) { return out.nDepth < 1; }), vFeePool.end());
        if (nFee <= nSlotFees)
            LogPrintf("AttestHouse: house %u's slot is held by pooled ops paying %s; a fee of %s will not displace them\n",
                      nHouseID, FormatMoney(nSlotFees), FormatMoney(nFee));
    }

    // Fund the fee from coins OUTSIDE the proof set (consensus rejects an
    // attest that spends its own reserves). If the non-proof pool cannot
    // cover the fee, release the smallest proof coins until it can.
    const size_t nCandidatesFound = vCandidate.size();
    std::set<CInputCoin> setCoins;
    CAmount nAmountRet = CAmount(0);
    // The ATTEST's one output is its change, so fund the fee plus a change that isn't dust (relay policy refuses a
    // dust output a FreeBank op doesn't tag).
    const CAmount nMinChange = MinPlainChange();
    while (true) {
        setCoins.clear();
        nAmountRet = 0;
        if (SelectCoins(vFeePool, nFee + nMinChange, setCoins, nAmountRet))
            break;
        if (vCandidate.empty()) {
            strFail = fDisplacing ?
                "Could not collect enough CONFIRMED coins to pay the attestation fee: another op holds this house's slot, "
                "and an attestation that displaces it may only spend confirmed coins. Wait a block, or send this wallet "
                "a coin and let it confirm." :
                "Could not collect enough coins to pay the attestation fee!";
            return false;
        }
        // Release the smallest proof candidate into the fee pool
        const ReserveCandidate released = vCandidate.back();
        vCandidate.pop_back();
        for (const COutput& out : vCoins) {
            if (COutPoint(out.tx->GetHash(), out.i) == released.outpoint) {
                vFeePool.push_back(out);
                break;
            }
        }
    }

    // Releasing proof coins for the fee must not empty the
    // proof set: the house would publish an attestation of ZERO reserves
    // from a wallet that holds them.
    if (nCandidatesFound > 0 && vCandidate.empty() && !fAllowZero) {
        strFail = "Paying the fee would use every sECX coin, so the attestation would prove zero sECX. Send a "
                  "separate small coin to this wallet from another wallet, wait for one confirmation, then attest again.";
        return false;
    }

    CAmount amountReserves = 0;
    for (const ReserveCandidate& cand : vCandidate)
        amountReserves += cand.txout.nValue;
    // Nor zero while the house last proved reserves, whatever the reason (its reserve coins may be
    // unconfirmed change, which proves nothing yet). Attesting zero on purpose takes allowzero.
    if (amountReserves == 0 && house.amountLastAttestReserves > 0 && !fAllowZero) {
        strFail = strprintf("This attestation would prove zero sECX; the house last proved %s. If its sECX "
                            "coins are unconfirmed, wait for a confirmation and attest again. To attest zero on purpose, "
                            "pass allowzero=true.", FormatMoney(house.amountLastAttestReserves));
        return false;
    }

    // Outputs finalized before the approver signatures (they bind
    // BillHashOutputs).
    CMutableTransaction mtx;
    mtx.nVersion = TRANSACTION_HOUSE_VERSION;
    mtx.nHouseOp = HOUSE_OP_ATTEST;

    CReserveKey reserveKey(this);
    const CAmount nChange = nAmountRet - nFee;
    CPubKey vchPubKey;
    if (!reserveKey.GetReservedKey(vchPubKey)) {
        strFail = "Keypool ran out, please call keypoolrefill first!";
        return false;
    }
    mtx.vout.push_back(CTxOut(nChange, GetScriptForDestination(vchPubKey.GetID())));   // >= nMinChange (selected above)

    HouseAttest att;
    att.nHouseID = nHouseID;
    att.nSchemaVersion = 1;
    att.nAsOfHeight = nAsOfHeight;
    att.nPrevLastAttestHeight = house.nLastAttestHeight;
    att.nPrevStressSince = house.nStressSinceHeight;
    att.amountPrevReserves = house.amountLastAttestReserves;
    att.nPrevCureLeft = house.nCureLeft;   // the prior of a continued cure
    att.nPrevDeferInvokedHeight = house.nDeferInvokedHeight;
    att.nPrevDeferRenewals = house.nDeferRenewals;
    att.nPrevDeferCumBlocks = house.nDeferCumBlocks;
    att.nPrevDeferEndedHeight = house.nDeferEndedHeight;
    att.nPrevEpisodeDeferBlocks = house.nEpisodeDeferBlocks;   // priors: must equal the house record
    att.nPrevEpisodeFloorUsed = house.fEpisodeFloorUsed;
    att.nPrevDeferInEpisode = house.fDeferInEpisode;
    att.amountReserves = amountReserves;

    for (const ReserveCandidate& cand : vCandidate) {
        CKey key;
        if (!GetKey(cand.keyid, key)) {
            strFail = "Lost a reserve key mid-build!";
            return false;
        }
        AttestProof proof;
        proof.outpoint = cand.outpoint;
        const CPubKey pub = key.GetPubKey();
        proof.vchPubKey = std::vector<unsigned char>(pub.begin(), pub.end());
        const uint256 challenge = HouseAttestChallenge(house.houseID, nAsOfHeight, hashAsOf, cand.outpoint);
        if (!key.Sign(challenge, proof.vchSig)) {
            strFail = "Failed to sign a reserve proof!";
            return false;
        }
        att.vProofs.push_back(proof);
    }
    att.vProofs.insert(att.vProofs.end(), vTokenProofs.begin(), vTokenProofs.end());

    // The inputs go in before the approvers sign, who sign the prevouts.
    for (const auto& coin : setCoins)
        mtx.vin.push_back(CTxIn(coin.outpoint.hash, coin.outpoint.n, CScript()));

    WriteC1Payload(mtx.vchHousePayload, att);   // signed over the finished tx
    const uint256 sighash = HouseAttestSigHash(CTransaction(mtx), house.houseID);
    if (!SignHouseApprovers(this, house, sighash, att.vApproverIndex, att.vApproverSig, strFail))
        return false;

    CDataStream ssPayload(SER_NETWORK, PROTOCOL_VERSION);
    ssPayload << att;
    mtx.vchHousePayload = std::vector<unsigned char>(ssPayload.begin(), ssPayload.end());

    const CTransaction txToSign = mtx;
    int nIn = 0;
    for (const auto& coin : setCoins) {
        SignatureData sigdata;
        if (!ProduceSignature(TransactionSignatureCreator(this, &txToSign, nIn, coin.txout.nValue, SIGHASH_ALL), coin.txout.scriptPubKey, sigdata)) {
            strFail = "Signing attestation inputs failed!";
            return false;
        }
        UpdateTransaction(mtx, nIn, sigdata);
        nIn++;
    }

    CWalletTx walletTx;
    walletTx.fTimeReceivedIsTxTime = true;
    walletTx.fFromMe = true;
    walletTx.BindWallet(this);
    walletTx.SetTx(MakeTransactionRef(std::move(mtx)));

    CValidationState state;
    if (!CommitTransaction(walletTx, reserveKey, g_connman.get(), state)) {
        strFail = "Failed to commit attestation! Reject reason: " + FormatStateMessage(state);
        return false;
    }
    if (RefusedByPool(this, walletTx, state, strFail))
        return false;
    txidOut = walletTx.tx->GetHash();

    return true;
}

bool CWallet::ReclaimPledge(std::string& strFail, uint256& txidOut, const uint32_t nHouseID, const uint32_t nPartnerIndex, const CAmount& nFee,
                            bool fClearBills)
{
    strFail = "Unknown error!";

    if (!HasWallets()) {
        strFail = "No active wallet!";
        return false;
    }
    // Fail fast (knob-gated like TOPUP/ADMIT): this op takes the house
    // slot, so against a pooled house-state op its fee doesn't outbid, the
    // pool refuses it (RefusedByPool would report that); failing here saves
    // the build and names the fee that would displace (HouseSlotFeeHint).
    // A RECLAIM at an insolvent house (the partners' residual settle) is protective.
    bool fReclaimProtective = false;
    {
        LOCK(cs_main);
        CHouse houseNow;
        fReclaimProtective = phousetree->GetHouse(nHouseID, houseNow) &&
                             HouseEffectiveStatus(houseNow, chainActive.Height() + 1) == HOUSE_STATUS_INSOLVENT;
    }
    if (HouseFailFastEnabled() && HouseStateChangePending(this, nHouseID, nFee, true, fReclaimProtective)) {
        strFail = "A house-state-changing op (or a pending settle) for this house is already in the mempool - retry next block!" + HouseSlotFeeHint();
        return false;
    }


    LOCK2(cs_main, cs_wallet);

    CHouse house;
    if (!phousetree->GetHouse(nHouseID, house)) {
        strFail = "Unknown house!";
        return false;
    }
    if (nPartnerIndex >= house.vPartner.size()) {
        strFail = "Invalid partner index!";
        return false;
    }
    const HousePartner& partner = house.vPartner[nPartnerIndex];

    CKey keyPartner;
    if (!GetKey(CPubKey(partner.vchPubKey).GetID(), keyPartner)) {
        strFail = "This wallet does not hold that partner's key!";
        return false;
    }

    const char chEffReclaim = HouseEffectiveStatus(house, chainActive.Height() + 1);
    if (chEffReclaim == HOUSE_STATUS_STRESSED) {
        strFail = "House is stressed - no escrow leaves during the stress window!";
        return false;
    }

    if (chEffReclaim == HOUSE_STATUS_INSOLVENT) {
        // WHOLE-HOUSE RESIDUAL SETTLE: spends every live pledge coin, pays
        // each partner their pro-rata residual at forced P2PKH outputs
        // (mirrors the consensus layout exactly).
        if (partner.status == HOUSE_PARTNER_SETTLED) {
            strFail = "Partner already settled!";
            return false;
        }
        // The residual settle needs an empty book (consensus), so clear a ready bill first and wait for it, as the
        // other payouts do.
        if (!HousePayoutReady(this, house, chainActive.Height() + 1, nFee, strFail, fClearBills))
            return false;
        if (house.nMintedUnits != 0) {
            strFail = "Notes still outstanding - holders claim first (holders senior)!";
            return false;
        }
        if (house.nDepositUnits != 0) {
            strFail = "Term deposits still outstanding - depositors claim first (deposits senior to partners)!";
            return false;
        }

        LOCK(mempool.cs);
        CCoinsViewMemPool viewSettle(pcoinsTip.get(), mempool);
        CAmount amountLive = 0;
        std::vector<COutPoint> vSpend;
        std::vector<COutPoint> vSettleOutpoints;
        for (const HousePartner& p : house.vPartner)
            vSettleOutpoints.insert(vSettleOutpoints.end(), p.vOutPledge.begin(), p.vOutPledge.end());
        { const std::vector<COutPoint> vList = house.EscrowListLoad(HOUSE_ESCROW_LIST_CHANGE); vSettleOutpoints.insert(vSettleOutpoints.end(), vList.begin(), vList.end()); }
        // The till locked at DEFER and op 10's repayments are part of the pot, and consensus requires the settle to
        // spend them too (HouseEscrowOutpoints); without them it would be refused bad-house-settle-incomplete after any
        // DEFER.
        { const std::vector<COutPoint> vList = house.EscrowListLoad(HOUSE_ESCROW_LIST_RESERVE); vSettleOutpoints.insert(vSettleOutpoints.end(), vList.begin(), vList.end()); }
        for (const COutPoint& out : vSettleOutpoints) {
            Coin coin;
            if (viewSettle.GetCoin(out, coin) && !coin.IsSpent() && coin.fHouseEscrow) {
                vSpend.push_back(out);
                amountLive += coin.out.nValue;
            }
        }
        // Snapshot (or what the self-materializing settle will snapshot). Partners
        // are LAST in the loss order (escrow -> deposits -> notes), so the residual
        // is the pot MINUS both senior tranches: the note par snapshot AND the
        // junior deposit snapshot - exactly the consensus amountSenior. (Both D and
        // N are 0 here by the gate above, so a self-materializing settle snapshots
        // both seniors to 0; a settle after claims uses the frozen snapshots.)
        const uint64_t nNoteSnap = WalletSnapshotUnits(house);
        const uint64_t nDepSnap = house.status == HOUSE_STATUS_INSOLVENT ? house.nInsolventDepositPrincipal : house.nDepositUnits;
        const CAmount amountPot = house.status == HOUSE_STATUS_INSOLVENT ? house.amountInsolventPot : amountLive;
        uint64_t nSnapPrice = 0, nSnapGold = 0;
        if (!WalletClaimSnapshot(house, nSnapPrice, nSnapGold, strFail))
            return false;
        const CAmount amountSenior = SeniorSatsReserved(nNoteSnap + nDepSnap, nSnapGold, amountPot, nSnapPrice);
        // Consensus pays at most what is live; live escrow over the residual goes to the fund in this same
        // transaction, built below.
        const CAmount amountResidual = std::min(amountPot > amountSenior ? amountPot - amountSenior : 0, amountLive);
        if (amountResidual <= 0 || vSpend.empty()) {
            strFail = "No residual to settle (pot fully consumed by note + deposit claims)!";
            return false;
        }

        // Weights mirror consensus: per-partner LIVE escrow frozen at
        // materialization. If the settle will self-materialize (zero-liability
        // lazy-insolvent house), compute what that snapshot WILL be.
        // HR3-2: the older money as the weight, the late money at par (HousePartnerLiveSplit, as materialization).
        // The consensus split (HouseResidualShares) runs over a copy carrying them as the frozen ones.
        CHouse houseWeights = house;
        if (house.status != HOUSE_STATUS_INSOLVENT) {
            const uint32_t nEpisodeStart = HouseFailingEpisodeStart(house, chainActive.Height() + 1);
            const auto fnGetCoin = [&viewSettle](const COutPoint& out, Coin& coin) { return viewSettle.GetCoin(out, coin); };
            for (size_t i = 0; i < houseWeights.vPartner.size(); i++) {
                HousePartner& p = houseWeights.vPartner.Edit(i);
                if (!HousePartnerLiveSplit(house, p, nEpisodeStart, fnGetCoin, p.amountInsolventPledge,
                                           p.amountInsolventPar)) {
                    strFail = "The house's merged pledge record doesn't match its coin (damaged database record)!";
                    return false;
                }
            }
        }
        std::vector<std::pair<size_t, CAmount>> vShare;
        CAmount amountShareSum = 0;
        HouseResidualShares(houseWeights, amountResidual, vShare, amountShareSum);
        if (vShare.empty() || amountLive < amountShareSum) {
            strFail = "Residual share computation failed (pot drained)!";
            return false;
        }
        // D-2026-11-27-2 (8): the last partner takes the residual's rounding only; live escrow over the residual
        // goes to the mutual fund output after the partners' (consensus bad-house-settle-fund), as at CLOSE.
        vShare.back().second += amountResidual - amountShareSum;
        const CAmount amountSettleFund = amountLive - amountResidual;

        CMutableTransaction mtx;
        mtx.nVersion = TRANSACTION_HOUSE_VERSION;
        mtx.nHouseOp = HOUSE_OP_RECLAIM;
        for (const COutPoint& out : vSpend)
            mtx.vin.push_back(CTxIn(out, CScript()));
        for (const auto& sh : vShare)
            mtx.vout.push_back(CTxOut(sh.second, NoteScriptForPubKey(house.vPartner[sh.first].vchPubKey)));
        if (amountSettleFund > 0)
            mtx.vout.push_back(CTxOut(amountSettleFund, MutualFundScript()));

        // Fee from plain coins; change appended after the forced outputs
        std::vector<COutput> vCoins;
        AvailableCoins(vCoins, true);
        std::set<CInputCoin> setCoins;
        CAmount nAmountRet = 0;
        if (!SelectCoins(vCoins, nFee, setCoins, nAmountRet)) {
            strFail = "Could not fund the settle fee!";
            return false;
        }
        CReserveKey reserveKeySettle(this);
        const CAmount nChange = nAmountRet - nFee;
        if (nChange > 0) {
            CPubKey vchPubKey;
            if (!reserveKeySettle.GetReservedKey(vchPubKey)) { strFail = "Keypool ran out!"; return false; }
            CTxOut out(nChange, GetScriptForDestination(vchPubKey.GetID()));
            if (!IsDust(out, ::dustRelayFee)) mtx.vout.push_back(out);
        }

        // Fee inputs join vin AFTER the escrow inputs - and before the signature, which binds them
        for (const auto& coin : setCoins)
            mtx.vin.push_back(CTxIn(coin.outpoint.hash, coin.outpoint.n, CScript()));
        HouseReclaim rec;
        rec.nHouseID = nHouseID;
        rec.nPartnerIndex = nPartnerIndex;
        WriteC1Payload(mtx.vchHousePayload, rec);   // signed over the finished tx
        const uint256 sighash = HouseReclaimSigHash(CTransaction(mtx), house.houseID);
        if (!keyPartner.Sign(sighash, rec.vchSig)) {
            strFail = "Failed to sign settle!";
            return false;
        }
        CDataStream ssPayload(SER_NETWORK, PROTOCOL_VERSION);
        ssPayload << rec;
        mtx.vchHousePayload = std::vector<unsigned char>(ssPayload.begin(), ssPayload.end());

        // Escrow inputs stay unsigned; sign the fee inputs (they follow the
        // escrow inputs in vin order)
        const CTransaction txToSign = mtx;
        int nIn = (int)vSpend.size();
        for (const auto& coin : setCoins) {
            SignatureData sigdata;
            if (!ProduceSignature(TransactionSignatureCreator(this, &txToSign, nIn, coin.txout.nValue, SIGHASH_ALL), coin.txout.scriptPubKey, sigdata)) {
                strFail = "Signing settle fee inputs failed!";
                return false;
            }
            UpdateTransaction(mtx, nIn, sigdata);
            nIn++;
        }

        CWalletTx walletTx;
        walletTx.fTimeReceivedIsTxTime = true;
        walletTx.fFromMe = true;
        walletTx.BindWallet(this);
        walletTx.SetTx(MakeTransactionRef(std::move(mtx)));
        CValidationState state;
        if (!CommitTransaction(walletTx, reserveKeySettle, g_connman.get(), state)) {
            strFail = "Failed to commit settle! Reject reason: " + FormatStateMessage(state);
            return false;
        }
        if (RefusedByPool(this, walletTx, state, strFail))
            return false;
        txidOut = walletTx.tx->GetHash();
        return true;
    }

    if (partner.status != HOUSE_PARTNER_TAIL) {
        strFail = "Partner pledge is not reclaimable (still active)!";
        return false;
    }
    if ((uint32_t)chainActive.Height() < partner.nTailUnlockHeight) {
        strFail = "Tail lock has not expired yet!";
        return false;
    }
    if (partner.vOutPledge.empty()) {
        strFail = "No pledge outputs left to reclaim!";
        return false;
    }

    // Spend every remaining pledge outpoint; pay the partner key minus fee
    CAmount nPledgeIn = 0;
    {
        LOCK(mempool.cs);
        CCoinsViewMemPool viewMempool(pcoinsTip.get(), mempool);
        for (const COutPoint& out : partner.vOutPledge) {
            Coin coin;
            if (!viewMempool.GetCoin(out, coin) || coin.IsSpent()) {
                strFail = "Pledge output missing or already spent!";
                return false;
            }
            nPledgeIn += coin.out.nValue;
        }
    }
    if (nPledgeIn <= nFee) {
        strFail = "Pledge value does not cover the fee!";
        return false;
    }

    CMutableTransaction mtx;
    mtx.nVersion = TRANSACTION_HOUSE_VERSION;
    mtx.nHouseOp = HOUSE_OP_RECLAIM;
    for (const COutPoint& out : partner.vOutPledge)
        mtx.vin.push_back(CTxIn(out, CScript()));
    if (nPledgeIn <= nFee) {
        strFail = "Pledge value does not cover the fee!";
        return false;
    }
    const CScript scriptPartner = GetScriptForDestination(CPubKey(partner.vchPubKey).GetID());
    mtx.vout.push_back(CTxOut(nPledgeIn - nFee, scriptPartner));

    HouseReclaim rec;
    rec.nHouseID = nHouseID;
    rec.nPartnerIndex = nPartnerIndex;
    WriteC1Payload(mtx.vchHousePayload, rec);   // signed over the finished tx (the pledges are in vin)
    const uint256 sighash = HouseReclaimSigHash(CTransaction(mtx), house.houseID);
    if (!keyPartner.Sign(sighash, rec.vchSig)) {
        strFail = "Failed to sign reclaim!";
        return false;
    }

    CDataStream ssPayload(SER_NETWORK, PROTOCOL_VERSION);
    ssPayload << rec;
    mtx.vchHousePayload = std::vector<unsigned char>(ssPayload.begin(), ssPayload.end());

    // The escrow script is <house_id> OP_DROP OP_TRUE: no input signatures
    // needed (the consensus spend guard + payload signature authorize).

    CWalletTx walletTx;
    walletTx.fTimeReceivedIsTxTime = true;
    walletTx.fFromMe = true;
    walletTx.BindWallet(this);
    walletTx.SetTx(MakeTransactionRef(std::move(mtx)));

    CReserveKey reserveKey(this);
    CValidationState state;
    if (!CommitTransaction(walletTx, reserveKey, g_connman.get(), state)) {
        strFail = "Failed to commit reclaim! Reject reason: " + FormatStateMessage(state);
        return false;
    }
    if (RefusedByPool(this, walletTx, state, strFail))
        return false;
    txidOut = walletTx.tx->GetHash();

    return true;
}



bool CWallet::CloseHouse(std::string& strFail, uint256& txidOut, CAmount& amountFundOut, const uint32_t nHouseID,
                         const CAmount& nFee, bool fClearBills)
{
    strFail = "Unknown error!";
    amountFundOut = 0;
    if (!HasWallets()) { strFail = "No active wallet!"; return false; }
    LOCK2(cs_main, cs_wallet);

    CHouse house;
    if (!phousetree->GetHouse(nHouseID, house)) { strFail = "Unknown house!"; return false; }
    const int nNext = chainActive.Height() + 1;
    if (HouseEffectiveStatus(house, nNext) != HOUSE_STATUS_INSOLVENT) { strFail = "The house is not insolvent!"; return false; }
    if (HouseClosed(house)) { strFail = "The house is already closed!"; return false; }
    const uint32_t nCloses = HouseClaimWindowCloses(house, nNext);
    if ((uint32_t)nNext < nCloses) {
        strFail = strprintf("The claim window is open until block %u - CLOSE is allowed from then on!", nCloses);
        return false;
    }
    if (!HousePayoutReady(this, house, nNext, nFee, strFail, fClearBills))
        return false;
    if (house.nLoanBookFace != 0) {
        strFail = "Bills are still in the house's loan book - clear each with claimbillescrow (anyone may, after maturity + "
                  "grace), then close!";
        return false;
    }
    // Consensus mirrors (from the family switch, D-2026-12-24-4): bad-house-close-claims-unpaid / -token-claims-unpaid.
    if (FamilyRulesOn(nNext) && house.nFailedClaimPaid != house.nFailedClaimRegs) {
        strFail = strprintf("%u registered claim(s) of this house are unpaid: pay them first (collectclaims %u), then close!",
                            house.nFailedClaimRegs - house.nFailedClaimPaid, nHouseID);
        return false;
    }
    if (FamilyRulesOn(nNext) && house.nTokenCollected != house.nTokenClaims) {
        strFail = strprintf("%u token claim(s) of this house are uncollected: collect them first (collecttokens %u), then "
                            "close!", house.nTokenClaims - house.nTokenCollected, nHouseID);
        return false;
    }
    if (HouseStateChangePending(this, nHouseID, nFee, true, true)) {
        strFail = "A house-state-changing op for this house is already in the mempool - retry next block!" + HouseSlotFeeHint();
        return false;
    }

    // The live escrow, and (if no claim ever came) the snapshot CLOSE will take - the consensus arithmetic.
    std::vector<std::pair<COutPoint, CAmount>> vEscrow;
    CAmount amountLive = 0;
    std::vector<CAmount> vPledgeLive(house.vPartner.size(), 0), vParLive(house.vPartner.size(), 0);
    {
        LOCK(mempool.cs);
        CCoinsViewMemPool viewMempool(pcoinsTip.get(), mempool);
        for (const COutPoint& out : HouseEscrowOutpoints(house)) {
            Coin coin;
            if (viewMempool.GetCoin(out, coin) && !coin.IsSpent() && coin.fHouseEscrow && coin.nHouseID == nHouseID) {
                vEscrow.push_back(std::make_pair(out, coin.out.nValue));
                amountLive += coin.out.nValue;
            }
        }
        // HR3-2: the split materialization will freeze (older money as the weight, late money at par)
        const uint32_t nEpisodeStart = HouseFailingEpisodeStart(house, nNext);
        const auto fnGetCoin = [&viewMempool](const COutPoint& out, Coin& coin) { return viewMempool.GetCoin(out, coin); };
        for (size_t j = 0; j < house.vPartner.size(); j++) {
            if (!HousePartnerLiveSplit(house, house.vPartner[j], nEpisodeStart, fnGetCoin, vPledgeLive[j], vParLive[j])) {
                strFail = "The house's merged pledge record doesn't match its coin (damaged database record)!";
                return false;
            }
        }
    }
    CAmount amountPot = house.amountInsolventPot;
    uint64_t nUnits = house.nInsolventUnits, nDeposit = house.nInsolventDepositPrincipal;
    if (house.status != HOUSE_STATUS_INSOLVENT) {
        amountPot = amountLive;
        nUnits = WalletSnapshotUnits(house);
        nDeposit = house.nDepositUnits;
        for (size_t j = 0; j < house.vPartner.size(); j++) {
            HousePartner& p = house.vPartner.Edit(j);
            p.amountInsolventPledge = vPledgeLive[j];
            p.amountInsolventPar = vParLive[j];
        }
    }
    uint64_t nSnapPrice = 0, nSnapGold = 0;
    if (!WalletClaimSnapshot(house, nSnapPrice, nSnapGold, strFail))
        return false;
    const CAmount amountSenior = SeniorSatsReserved(nUnits + nDeposit, nSnapGold, amountPot, nSnapPrice);
    const CAmount amountResidual = std::min(amountPot > amountSenior ? amountPot - amountSenior : 0, amountLive);
    CMutableTransaction mtx;
    mtx.nVersion = TRANSACTION_HOUSE_VERSION;
    mtx.nHouseOp = HOUSE_OP_CLOSE;
    std::vector<std::pair<size_t, CAmount>> vShare;
    CAmount amountShareSum = 0;
    HouseResidualShares(house, amountResidual, vShare, amountShareSum);   // the consensus split
    for (const auto& sh : vShare)
        mtx.vout.push_back(CTxOut(sh.second, NoteScriptForPubKey(house.vPartner[sh.first].vchPubKey)));
    if (amountLive < amountShareSum) { strFail = "Live escrow does not cover the partners' residual!"; return false; }
    amountFundOut = amountLive - amountShareSum;
    if (amountFundOut > 0)
        mtx.vout.push_back(CTxOut(amountFundOut, MutualFundScript()));

    // The fee (and any change) from this wallet's plain coins.
    std::vector<COutput> vCoins;
    AvailableCoins(vCoins, true /* fOnlySafe */);
    std::set<CInputCoin> setCoins;
    CAmount nAmountRet = 0;
    if (!SelectCoins(vCoins, nFee, setCoins, nAmountRet)) { strFail = "Could not collect coins for the fee!"; return false; }
    CReserveKey reserveKey(this);
    const CAmount nChange = nAmountRet - nFee;
    if (nChange > 0) {
        CPubKey pubChange;
        if (!reserveKey.GetReservedKey(pubChange, true)) { strFail = "Keypool ran out, please call keypoolrefill first!"; return false; }
        const CTxOut outChange(nChange, GetScriptForDestination(pubChange.GetID()));
        if (!IsDust(outChange, ::dustRelayFee))
            mtx.vout.push_back(outChange);
    }

    for (const auto& e : vEscrow)
        mtx.vin.push_back(CTxIn(e.first, CScript()));   // <house_id> OP_DROP OP_TRUE: no scriptSig
    for (const auto& coin : setCoins)
        mtx.vin.push_back(CTxIn(coin.outpoint.hash, coin.outpoint.n, CScript()));

    HouseClose cl;
    cl.nHouseID = nHouseID;
    CDataStream ssPayload(SER_NETWORK, PROTOCOL_VERSION);
    ssPayload << cl;
    mtx.vchHousePayload = std::vector<unsigned char>(ssPayload.begin(), ssPayload.end());

    const CTransaction txToSign(mtx);
    unsigned int nIn = (unsigned int)vEscrow.size();
    for (const auto& coin : setCoins) {
        SignatureData sigdata;
        if (!ProduceSignature(TransactionSignatureCreator(this, &txToSign, nIn, coin.txout.nValue, SIGHASH_ALL),
                coin.txout.scriptPubKey, sigdata)) {
            strFail = "Signing the fee inputs failed!"; return false;
        }
        UpdateTransaction(mtx, nIn, sigdata);
        nIn++;
    }

    CWalletTx walletTx;
    walletTx.fTimeReceivedIsTxTime = true;
    walletTx.fFromMe = true;
    walletTx.BindWallet(this);
    walletTx.SetTx(MakeTransactionRef(std::move(mtx)));
    CValidationState state;
    if (!CommitTransaction(walletTx, reserveKey, g_connman.get(), state)) {
        strFail = "Failed to commit the close! Reject reason: " + FormatStateMessage(state);
        return false;
    }
    if (RefusedByPool(this, walletTx, state, strFail))
        return false;
    txidOut = walletTx.tx->GetHash();
    return true;
}

bool WalletChangeListCure(const CHouse& house, int nNextHeight, CAmount amountChange,
                          const std::vector<std::pair<COutPoint, CAmount>>& vEscrowAll,
                          const std::vector<COutPoint>& vPicked, std::pair<COutPoint, CAmount>& extra)
{
    if (amountChange <= 0 || !FamilyRulesOn(nNextHeight) ||
            house.EscrowListCount(HOUSE_ESCROW_LIST_CHANGE) < HOUSE_ESCROW_LIST_MAX)
        return false;
    const std::vector<COutPoint> vListed = house.EscrowListLoad(HOUSE_ESCROW_LIST_CHANGE);   // sorted
    auto fnListed = [&](const COutPoint& out) { return std::binary_search(vListed.begin(), vListed.end(), out); };
    for (const COutPoint& out : vPicked)
        if (fnListed(out))
            return false;   // its prune already makes room
    for (auto it = vEscrowAll.rbegin(); it != vEscrowAll.rend(); ++it) {
        if (fnListed(it->first) && std::find(vPicked.begin(), vPicked.end(), it->first) == vPicked.end()) {
            extra = *it;
            return true;
        }
    }
    return false;
}

bool WalletEscrowListFull(const CTransaction& tx, const CHouse& house, int nNextHeight, std::string& strWhy)
{
    const uint8_t esc = GetOpRule(tx).escrow;
    if (!FamilyRulesOn(nNextHeight) || !(esc & (ESC_ADD_CHANGE | ESC_ADD_RESERVE)))
        return false;
    CHouse h = house;   // ApplyEscrowLists edits the copy
    CValidationState stateLists;
    if (ApplyEscrowLists(h, tx, nNextHeight, stateLists) || stateLists.GetRejectReason() != "bad-escrow-list-full")
        return false;
    const std::string strList = (esc & ESC_ADD_CHANGE) ? "change" : "reserve";
    strWhy = strprintf("house %u's %s list holds %u coins, the most it may: merge it first (mergehouseescrow %u %s; "
                       "anyone may), then build this again", house.nHouseID, strList, HOUSE_ESCROW_LIST_MAX,
                       house.nHouseID, strList);
    return true;
}

/**
 * Call after CreateTransaction unless you want to abort
 */
bool CWallet::CommitTransaction(CWalletTx& wtxNew, CReserveKey& reservekey, CConnman* connman, CValidationState& state)
{
    {
        LOCK2(cs_main, cs_wallet);
        // An op adding to its house's CHANGE or RESERVE list when the list is full at the next block: refused, as the
        // next block would refuse it, before it is stored (kept, it would wait in the wallet for a merge nobody asked
        // for). Every builder of such an op commits here.
        {
            std::vector<uint32_t> vHouse;
            CHouse house;
            std::string strWhy;
            if ((GetOpRule(*wtxNew.tx).escrow & (ESC_ADD_CHANGE | ESC_ADD_RESERVE)) && phousetree &&
                    GetHouseSlotSet(*wtxNew.tx, vHouse) && vHouse.size() == 1 &&
                    phousetree->GetHouse(vHouse[0], house) &&
                    WalletEscrowListFull(*wtxNew.tx, house, chainActive.Height() + 1, strWhy)) {
                state.DoS(0, false, REJECT_INVALID, "bad-escrow-list-full", false, strWhy);
                LogPrintf("CommitTransaction(): refused %s, %s\n", wtxNew.GetHash().ToString(),
                          FormatStateMessage(state));
                return false;
            }
        }
        // Credit binding: below the binding height (easynet only) the mempool refuses every credit
        // transaction. Kept anyway, it would sit in the wallet with its inputs spent and go out once the height
        // passes, days after the operator gave up on it: refuse it before it is stored.
        if (IsCreditBindingVersion(wtxNew.tx->nVersion) &&
                !Params().GetConsensus().CreditBindingActive(chainActive.Height() + 1)) {
            state.DoS(0, false, REJECT_NONSTANDARD, "credit-binding-not-active", false,
                      strprintf("credit transactions are accepted from block %d", Params().GetConsensus().nCreditBindingHeight));
            LogPrintf("CommitTransaction(): refused %s, %s\n", wtxNew.GetHash().ToString(), FormatStateMessage(state));
            return false;
        }
        // A transaction built on a damaged read is never committed: nothing is stored or sent (the open scope, the
        // RPC's, holds the damage; damage.h).
        TestDamagePoint("wallet-before-commit", chainActive.Height() + 1);
        if (DamageScope::PeekDamaged()) {
            state.Error(DamageAdvice());
            LogPrintf("CommitTransaction(): refused %s: it was built on a damaged record (%s)\n",
                      wtxNew.GetHash().ToString(), DamageAdvice());
            return false;
        }
        LogPrintf("CommitTransaction:\n%s", wtxNew.tx->ToString());
        {
            // Take key pair from key pool so it won't be used again
            reservekey.KeepKey();

            // Add tx to wallet, because if it has change it's also ours,
            // otherwise just for transaction history.
            AddToWallet(wtxNew);
            DamageScope::NoteCommitted();   // the RPC returns its result now, whatever it reads after

            // Notify that old coins are spent. A credit op can spend a counterparty's coin (a DEMAND the house
            // discharges, a claim): the wallet holds no record for it, so skip it rather than insert a blank one
            // (a blank one would be offered to the mempool at every resend and returned by gettransaction).
            for (const CTxIn& txin : wtxNew.tx->vin)
            {
                const auto itCoin = mapWallet.find(txin.prevout.hash);
                if (itCoin == mapWallet.end())
                    continue;
                CWalletTx &coin = itCoin->second;
                coin.BindWallet(this);
                NotifyTransactionChanged(this, coin.GetHash(), CT_UPDATED);
            }
        }

        // Get the inserted-CWalletTx from mapWallet so that the
        // fInMempool flag is cached properly
        CWalletTx& wtx = mapWallet[wtxNew.GetHash()];

        if (fBroadcastTransactions)
        {
            // Broadcast
            if (!wtx.AcceptToMemoryPool(maxTxFee, state)) {
                LogPrintf("CommitTransaction(): Transaction cannot be broadcast immediately, %s\n", FormatStateMessage(state));
                // TODO: if we expect the failure to be long term or permanent, instead delete wtx from the wallet and return failure.
            } else {
                wtx.RelayWalletTransaction(connman);
            }
        }
        TestDamagePoint("wallet-after-commit", chainActive.Height() + 1);
    }
    return true;
}

void CWallet::ListAccountCreditDebit(const std::string& strAccount, std::list<CAccountingEntry>& entries) {
    CWalletDB walletdb(*dbw);
    return walletdb.ListAccountCreditDebit(strAccount, entries);
}

bool CWallet::AddAccountingEntry(const CAccountingEntry& acentry)
{
    CWalletDB walletdb(*dbw);

    return AddAccountingEntry(acentry, &walletdb);
}

bool CWallet::AddAccountingEntry(const CAccountingEntry& acentry, CWalletDB *pwalletdb)
{
    if (!pwalletdb->WriteAccountingEntry(++nAccountingEntryNumber, acentry)) {
        return false;
    }

    laccentries.push_back(acentry);
    CAccountingEntry & entry = laccentries.back();
    wtxOrdered.insert(std::make_pair(entry.nOrderPos, TxPair(nullptr, &entry)));

    return true;
}

DBErrors CWallet::LoadWallet(bool& fFirstRunRet)
{
    LOCK2(cs_main, cs_wallet);

    fFirstRunRet = false;
    DBErrors nLoadWalletRet = CWalletDB(*dbw,"cr+").LoadWallet(this);
    if (nLoadWalletRet == DB_NEED_REWRITE)
    {
        if (dbw->Rewrite("\x04pool"))
        {
            setInternalKeyPool.clear();
            setExternalKeyPool.clear();
            m_pool_key_to_index.clear();
            // Note: can't top-up keypool here, because wallet is locked.
            // User will be prompted to unlock wallet the next operation
            // that requires a new key.
        }
    }

    // This wallet is in its first run if all of these are empty
    fFirstRunRet = mapKeys.empty() && mapCryptedKeys.empty() && mapWatchKeys.empty() && setWatchOnly.empty() && mapScripts.empty();

    if (nLoadWalletRet != DB_LOAD_OK)
        return nLoadWalletRet;

    uiInterface.LoadWallet(this);

    return DB_LOAD_OK;
}

DBErrors CWallet::ZapSelectTx(std::vector<uint256>& vHashIn, std::vector<uint256>& vHashOut)
{
    AssertLockHeld(cs_wallet); // mapWallet
    DBErrors nZapSelectTxRet = CWalletDB(*dbw,"cr+").ZapSelectTx(vHashIn, vHashOut);
    for (uint256 hash : vHashOut)
        mapWallet.erase(hash);

    if (nZapSelectTxRet == DB_NEED_REWRITE)
    {
        if (dbw->Rewrite("\x04pool"))
        {
            setInternalKeyPool.clear();
            setExternalKeyPool.clear();
            m_pool_key_to_index.clear();
            // Note: can't top-up keypool here, because wallet is locked.
            // User will be prompted to unlock wallet the next operation
            // that requires a new key.
        }
    }

    if (nZapSelectTxRet != DB_LOAD_OK)
        return nZapSelectTxRet;

    MarkDirty();

    return DB_LOAD_OK;

}

DBErrors CWallet::ZapWalletTx(std::vector<CWalletTx>& vWtx)
{
    DBErrors nZapWalletTxRet = CWalletDB(*dbw,"cr+").ZapWalletTx(vWtx);
    if (nZapWalletTxRet == DB_NEED_REWRITE)
    {
        if (dbw->Rewrite("\x04pool"))
        {
            LOCK(cs_wallet);
            setInternalKeyPool.clear();
            setExternalKeyPool.clear();
            m_pool_key_to_index.clear();
            // Note: can't top-up keypool here, because wallet is locked.
            // User will be prompted to unlock wallet the next operation
            // that requires a new key.
        }
    }

    if (nZapWalletTxRet != DB_LOAD_OK)
        return nZapWalletTxRet;

    return DB_LOAD_OK;
}


bool CWallet::SetAddressBook(const CTxDestination& address, const std::string& strName, const std::string& strPurpose)
{
    bool fUpdated = false;
    {
        LOCK(cs_wallet); // mapAddressBook
        std::map<CTxDestination, CAddressBookData>::iterator mi = mapAddressBook.find(address);
        fUpdated = mi != mapAddressBook.end();
        mapAddressBook[address].name = strName;
        if (!strPurpose.empty()) /* update purpose only if requested */
            mapAddressBook[address].purpose = strPurpose;
    }
    NotifyAddressBookChanged(this, address, strName, ::IsMine(*this, address) != ISMINE_NO,
                             strPurpose, (fUpdated ? CT_UPDATED : CT_NEW) );
    if (!strPurpose.empty() && !CWalletDB(*dbw).WritePurpose(EncodeDestination(address), strPurpose))
        return false;
    return CWalletDB(*dbw).WriteName(EncodeDestination(address), strName);
}

bool CWallet::DelAddressBook(const CTxDestination& address)
{
    {
        LOCK(cs_wallet); // mapAddressBook

        // Delete destdata tuples associated with address
        std::string strAddress = EncodeDestination(address);
        for (const std::pair<std::string, std::string> &item : mapAddressBook[address].destdata)
        {
            CWalletDB(*dbw).EraseDestData(strAddress, item.first);
        }
        mapAddressBook.erase(address);
    }

    NotifyAddressBookChanged(this, address, "", ::IsMine(*this, address) != ISMINE_NO, "", CT_DELETED);

    CWalletDB(*dbw).ErasePurpose(EncodeDestination(address));
    return CWalletDB(*dbw).EraseName(EncodeDestination(address));
}

const std::string& CWallet::GetAccountName(const CScript& scriptPubKey) const
{
    CTxDestination address;
    if (ExtractDestination(scriptPubKey, address) && !scriptPubKey.IsUnspendable()) {
        auto mi = mapAddressBook.find(address);
        if (mi != mapAddressBook.end()) {
            return mi->second.name;
        }
    }
    // A scriptPubKey that doesn't have an entry in the address book is
    // associated with the default account ("").
    const static std::string DEFAULT_ACCOUNT_NAME;
    return DEFAULT_ACCOUNT_NAME;
}

/**
 * Mark old keypool keys as used,
 * and generate all new keys
 */
bool CWallet::NewKeyPool()
{
    {
        LOCK(cs_wallet);
        CWalletDB walletdb(*dbw);

        for (int64_t nIndex : setInternalKeyPool) {
            walletdb.ErasePool(nIndex);
        }
        setInternalKeyPool.clear();

        for (int64_t nIndex : setExternalKeyPool) {
            walletdb.ErasePool(nIndex);
        }
        setExternalKeyPool.clear();

        m_pool_key_to_index.clear();

        if (!TopUpKeyPool()) {
            return false;
        }
        LogPrintf("CWallet::NewKeyPool rewrote keypool\n");
    }
    return true;
}

size_t CWallet::KeypoolCountExternalKeys()
{
    AssertLockHeld(cs_wallet); // setExternalKeyPool
    return setExternalKeyPool.size();
}

void CWallet::LoadKeyPool(int64_t nIndex, const CKeyPool &keypool)
{
    AssertLockHeld(cs_wallet);
    if (keypool.fInternal) {
        setInternalKeyPool.insert(nIndex);
    } else {
        setExternalKeyPool.insert(nIndex);
    }
    m_max_keypool_index = std::max(m_max_keypool_index, nIndex);
    m_pool_key_to_index[keypool.vchPubKey.GetID()] = nIndex;

    // If no metadata exists yet, create a default with the pool key's
    // creation time. Note that this may be overwritten by actually
    // stored metadata for that key later, which is fine.
    CKeyID keyid = keypool.vchPubKey.GetID();
    if (mapKeyMetadata.count(keyid) == 0)
        mapKeyMetadata[keyid] = CKeyMetadata(keypool.nTime);
}

bool CWallet::TopUpKeyPool(unsigned int kpSize)
{
    {
        LOCK(cs_wallet);

        if (IsLocked())
            return false;

        // Top up key pool
        unsigned int nTargetSize;
        if (kpSize > 0)
            nTargetSize = kpSize;
        else
            nTargetSize = std::max(gArgs.GetArg("-keypool", DEFAULT_KEYPOOL_SIZE), (int64_t) 0);

        // count amount of available keys (internal, external)
        // make sure the keypool of external and internal keys fits the user selected target (-keypool)
        int64_t missingExternal = std::max(std::max((int64_t) nTargetSize, (int64_t) 1) - (int64_t)setExternalKeyPool.size(), (int64_t) 0);
        int64_t missingInternal = std::max(std::max((int64_t) nTargetSize, (int64_t) 1) - (int64_t)setInternalKeyPool.size(), (int64_t) 0);

        if (!IsHDEnabled() || !CanSupportFeature(FEATURE_HD_SPLIT))
        {
            // don't create extra internal keys
            missingInternal = 0;
        }
        bool internal = false;
        CWalletDB walletdb(*dbw);
        for (int64_t i = missingInternal + missingExternal; i--;)
        {
            if (i < missingInternal) {
                internal = true;
            }

            assert(m_max_keypool_index < std::numeric_limits<int64_t>::max()); // How in the hell did you use so many keys?
            int64_t index = ++m_max_keypool_index;

            CPubKey pubkey(GenerateNewKey(walletdb, internal));
            if (!walletdb.WritePool(index, CKeyPool(pubkey, internal))) {
                throw std::runtime_error(std::string(__func__) + ": writing generated key failed");
            }

            if (internal) {
                setInternalKeyPool.insert(index);
            } else {
                setExternalKeyPool.insert(index);
            }
            m_pool_key_to_index[pubkey.GetID()] = index;
        }
        if (missingInternal + missingExternal > 0) {
            LogPrintf("keypool added %d keys (%d internal), size=%u (%u internal)\n", missingInternal + missingExternal, missingInternal, setInternalKeyPool.size() + setExternalKeyPool.size(), setInternalKeyPool.size());
        }
    }
    return true;
}

void CWallet::ReserveKeyFromKeyPool(int64_t& nIndex, CKeyPool& keypool, bool fRequestedInternal)
{
    nIndex = -1;
    keypool.vchPubKey = CPubKey();
    {
        LOCK(cs_wallet);

        if (!IsLocked())
            TopUpKeyPool();

        bool fReturningInternal = IsHDEnabled() && CanSupportFeature(FEATURE_HD_SPLIT) && fRequestedInternal;
        std::set<int64_t>& setKeyPool = fReturningInternal ? setInternalKeyPool : setExternalKeyPool;

        // Get the oldest key
        if(setKeyPool.empty())
            return;

        CWalletDB walletdb(*dbw);

        auto it = setKeyPool.begin();
        nIndex = *it;
        setKeyPool.erase(it);
        if (!walletdb.ReadPool(nIndex, keypool)) {
            throw std::runtime_error(std::string(__func__) + ": read failed");
        }
        if (!HaveKey(keypool.vchPubKey.GetID())) {
            throw std::runtime_error(std::string(__func__) + ": unknown key in key pool");
        }
        if (keypool.fInternal != fReturningInternal) {
            throw std::runtime_error(std::string(__func__) + ": keypool entry misclassified");
        }

        assert(keypool.vchPubKey.IsValid());
        m_pool_key_to_index.erase(keypool.vchPubKey.GetID());
        LogPrintf("keypool reserve %d\n", nIndex);
    }
}

void CWallet::KeepKey(int64_t nIndex)
{
    // Remove from key pool
    CWalletDB walletdb(*dbw);
    walletdb.ErasePool(nIndex);
    LogPrintf("keypool keep %d\n", nIndex);
}

void CWallet::ReturnKey(int64_t nIndex, bool fInternal, const CPubKey& pubkey)
{
    // Return to key pool
    {
        LOCK(cs_wallet);
        if (fInternal) {
            setInternalKeyPool.insert(nIndex);
        } else {
            setExternalKeyPool.insert(nIndex);
        }
        m_pool_key_to_index[pubkey.GetID()] = nIndex;
    }
    LogPrintf("keypool return %d\n", nIndex);
}

bool CWallet::GetKeyFromPool(CPubKey& result, bool internal)
{
    CKeyPool keypool;
    {
        LOCK(cs_wallet);
        int64_t nIndex = 0;
        ReserveKeyFromKeyPool(nIndex, keypool, internal);
        if (nIndex == -1)
        {
            if (IsLocked()) return false;
            CWalletDB walletdb(*dbw);
            result = GenerateNewKey(walletdb, internal);
            return true;
        }
        KeepKey(nIndex);
        result = keypool.vchPubKey;
    }
    return true;
}

static int64_t GetOldestKeyTimeInPool(const std::set<int64_t>& setKeyPool, CWalletDB& walletdb) {
    if (setKeyPool.empty()) {
        return GetTime();
    }

    CKeyPool keypool;
    int64_t nIndex = *(setKeyPool.begin());
    if (!walletdb.ReadPool(nIndex, keypool)) {
        throw std::runtime_error(std::string(__func__) + ": read oldest key in keypool failed");
    }
    assert(keypool.vchPubKey.IsValid());
    return keypool.nTime;
}

int64_t CWallet::GetOldestKeyPoolTime()
{
    LOCK(cs_wallet);

    CWalletDB walletdb(*dbw);

    // load oldest key from keypool, get time and return
    int64_t oldestKey = GetOldestKeyTimeInPool(setExternalKeyPool, walletdb);
    if (IsHDEnabled() && CanSupportFeature(FEATURE_HD_SPLIT)) {
        oldestKey = std::max(GetOldestKeyTimeInPool(setInternalKeyPool, walletdb), oldestKey);
    }

    return oldestKey;
}

std::map<CTxDestination, CAmount> CWallet::GetAddressBalances()
{
    std::map<CTxDestination, CAmount> balances;

    {
        LOCK(cs_wallet);
        for (const auto& walletEntry : mapWallet)
        {
            const CWalletTx *pcoin = &walletEntry.second;

            if (!pcoin->IsTrusted())
                continue;

            if (pcoin->IsCoinBase() && pcoin->GetBlocksToMaturity() > 0)
                continue;

            int nDepth = pcoin->GetDepthInMainChain();
            if (nDepth < (pcoin->IsFromMe(ISMINE_ALL) ? 0 : 1))
                continue;

            for (unsigned int i = 0; i < pcoin->tx->vout.size(); i++)
            {
                CTxDestination addr;
                if (!IsMine(pcoin->tx->vout[i]))
                    continue;
                if(!ExtractDestination(pcoin->tx->vout[i].scriptPubKey, addr))
                    continue;

                CAmount n = IsSpent(walletEntry.first, i) ? 0 : pcoin->tx->vout[i].nValue;

                if (!balances.count(addr))
                    balances[addr] = 0;
                balances[addr] += n;
            }
        }
    }

    return balances;
}

std::set< std::set<CTxDestination> > CWallet::GetAddressGroupings()
{
    AssertLockHeld(cs_wallet); // mapWallet
    std::set< std::set<CTxDestination> > groupings;
    std::set<CTxDestination> grouping;

    for (const auto& walletEntry : mapWallet)
    {
        const CWalletTx *pcoin = &walletEntry.second;

        if (pcoin->tx->vin.size() > 0)
        {
            bool any_mine = false;
            // group all input addresses with each other
            for (CTxIn txin : pcoin->tx->vin)
            {
                CTxDestination address;
                if(!IsMine(txin)) /* If this input isn't mine, ignore it */
                    continue;
                if(!ExtractDestination(mapWallet[txin.prevout.hash].tx->vout[txin.prevout.n].scriptPubKey, address))
                    continue;
                grouping.insert(address);
                any_mine = true;
            }

            // group change with input addresses
            if (any_mine)
            {
               for (CTxOut txout : pcoin->tx->vout)
                   if (IsChange(txout))
                   {
                       CTxDestination txoutAddr;
                       if(!ExtractDestination(txout.scriptPubKey, txoutAddr))
                           continue;
                       grouping.insert(txoutAddr);
                   }
            }
            if (grouping.size() > 0)
            {
                groupings.insert(grouping);
                grouping.clear();
            }
        }

        // group lone addrs by themselves
        for (const auto& txout : pcoin->tx->vout)
            if (IsMine(txout))
            {
                CTxDestination address;
                if(!ExtractDestination(txout.scriptPubKey, address))
                    continue;
                grouping.insert(address);
                groupings.insert(grouping);
                grouping.clear();
            }
    }

    std::set< std::set<CTxDestination>* > uniqueGroupings; // a set of pointers to groups of addresses
    std::map< CTxDestination, std::set<CTxDestination>* > setmap;  // map addresses to the unique group containing it
    for (std::set<CTxDestination> _grouping : groupings)
    {
        // make a set of all the groups hit by this new group
        std::set< std::set<CTxDestination>* > hits;
        std::map< CTxDestination, std::set<CTxDestination>* >::iterator it;
        for (CTxDestination address : _grouping)
            if ((it = setmap.find(address)) != setmap.end())
                hits.insert((*it).second);

        // merge all hit groups into a new single group and delete old groups
        std::set<CTxDestination>* merged = new std::set<CTxDestination>(_grouping);
        for (std::set<CTxDestination>* hit : hits)
        {
            merged->insert(hit->begin(), hit->end());
            uniqueGroupings.erase(hit);
            delete hit;
        }
        uniqueGroupings.insert(merged);

        // update setmap
        for (CTxDestination element : *merged)
            setmap[element] = merged;
    }

    std::set< std::set<CTxDestination> > ret;
    for (std::set<CTxDestination>* uniqueGrouping : uniqueGroupings)
    {
        ret.insert(*uniqueGrouping);
        delete uniqueGrouping;
    }

    return ret;
}

std::set<CTxDestination> CWallet::GetAccountAddresses(const std::string& strAccount) const
{
    LOCK(cs_wallet);
    std::set<CTxDestination> result;
    for (const std::pair<CTxDestination, CAddressBookData>& item : mapAddressBook)
    {
        const CTxDestination& address = item.first;
        const std::string& strName = item.second.name;
        if (strName == strAccount)
            result.insert(address);
    }
    return result;
}

bool CReserveKey::GetReservedKey(CPubKey& pubkey, bool internal)
{
    if (nIndex == -1)
    {
        CKeyPool keypool;
        pwallet->ReserveKeyFromKeyPool(nIndex, keypool, internal);
        if (nIndex != -1)
            vchPubKey = keypool.vchPubKey;
        else {
            return false;
        }
        fInternal = keypool.fInternal;
    }
    assert(vchPubKey.IsValid());
    pubkey = vchPubKey;
    return true;
}

void CReserveKey::KeepKey()
{
    if (nIndex != -1)
        pwallet->KeepKey(nIndex);
    nIndex = -1;
    vchPubKey = CPubKey();
}

void CReserveKey::ReturnKey()
{
    if (nIndex != -1) {
        pwallet->ReturnKey(nIndex, fInternal, vchPubKey);
    }
    nIndex = -1;
    vchPubKey = CPubKey();
}

void CWallet::MarkReserveKeysAsUsed(int64_t keypool_id)
{
    AssertLockHeld(cs_wallet);
    bool internal = setInternalKeyPool.count(keypool_id);
    if (!internal) assert(setExternalKeyPool.count(keypool_id));
    std::set<int64_t> *setKeyPool = internal ? &setInternalKeyPool : &setExternalKeyPool;
    auto it = setKeyPool->begin();

    CWalletDB walletdb(*dbw);
    while (it != std::end(*setKeyPool)) {
        const int64_t& index = *(it);
        if (index > keypool_id) break; // set*KeyPool is ordered

        CKeyPool keypool;
        if (walletdb.ReadPool(index, keypool)) { //TODO: This should be unnecessary
            m_pool_key_to_index.erase(keypool.vchPubKey.GetID());
        }
        LearnAllRelatedScripts(keypool.vchPubKey);
        walletdb.ErasePool(index);
        LogPrintf("keypool index %d removed\n", index);
        it = setKeyPool->erase(it);
    }
}

void CWallet::GetScriptForMining(std::shared_ptr<CReserveScript> &script)
{
    std::shared_ptr<CReserveKey> rKey = std::make_shared<CReserveKey>(this);
    CPubKey pubkey;
    if (!rKey->GetReservedKey(pubkey))
        return;

    script = rKey;
    script->reserveScript = CScript() << ToByteVector(pubkey) << OP_CHECKSIG;
}

void CWallet::LockCoin(const COutPoint& output)
{
    AssertLockHeld(cs_wallet); // setLockedCoins
    setLockedCoins.insert(output);
}

void CWallet::UnlockCoin(const COutPoint& output)
{
    AssertLockHeld(cs_wallet); // setLockedCoins
    setLockedCoins.erase(output);
}

void CWallet::UnlockAllCoins()
{
    AssertLockHeld(cs_wallet); // setLockedCoins
    setLockedCoins.clear();
}

bool CWallet::IsLockedCoin(uint256 hash, unsigned int n) const
{
    AssertLockHeld(cs_wallet); // setLockedCoins
    COutPoint outpt(hash, n);

    return (setLockedCoins.count(outpt) > 0);
}

void CWallet::ListLockedCoins(std::vector<COutPoint>& vOutpts) const
{
    AssertLockHeld(cs_wallet); // setLockedCoins
    for (std::set<COutPoint>::iterator it = setLockedCoins.begin();
         it != setLockedCoins.end(); it++) {
        COutPoint outpt = (*it);
        vOutpts.push_back(outpt);
    }
}

/** @} */ // end of Actions

void CWallet::GetKeyBirthTimes(std::map<CTxDestination, int64_t> &mapKeyBirth) const {
    AssertLockHeld(cs_wallet); // mapKeyMetadata
    mapKeyBirth.clear();

    // get birth times for keys with metadata
    for (const auto& entry : mapKeyMetadata) {
        if (entry.second.nCreateTime) {
            mapKeyBirth[entry.first] = entry.second.nCreateTime;
        }
    }

    // map in which we'll infer heights of other keys
    CBlockIndex *pindexMax = chainActive[std::max(0, chainActive.Height() - 144)]; // the tip can be reorganized; use a 144-block safety margin
    std::map<CKeyID, CBlockIndex*> mapKeyFirstBlock;
    for (const CKeyID &keyid : GetKeys()) {
        if (mapKeyBirth.count(keyid) == 0)
            mapKeyFirstBlock[keyid] = pindexMax;
    }

    // if there are no such keys, we're done
    if (mapKeyFirstBlock.empty())
        return;

    // find first block that affects those keys, if there are any left
    std::vector<CKeyID> vAffected;
    for (const auto& entry : mapWallet) {
        // iterate over all wallet transactions...
        const CWalletTx &wtx = entry.second;
        BlockMap::const_iterator blit = mapBlockIndex.find(wtx.hashBlock);
        if (blit != mapBlockIndex.end() && chainActive.Contains(blit->second)) {
            // ... which are already in a block
            int nHeight = blit->second->nHeight;
            for (const CTxOut &txout : wtx.tx->vout) {
                // iterate over all their outputs
                CAffectedKeysVisitor(*this, vAffected).Process(txout.scriptPubKey);
                for (const CKeyID &keyid : vAffected) {
                    // ... and all their affected keys
                    std::map<CKeyID, CBlockIndex*>::iterator rit = mapKeyFirstBlock.find(keyid);
                    if (rit != mapKeyFirstBlock.end() && nHeight < rit->second->nHeight)
                        rit->second = blit->second;
                }
                vAffected.clear();
            }
        }
    }

    // Extract block timestamps for those keys
    for (const auto& entry : mapKeyFirstBlock)
        mapKeyBirth[entry.first] = entry.second->GetBlockTime() - TIMESTAMP_WINDOW; // block times can be 2h off
}

/**
 * Compute smart timestamp for a transaction being added to the wallet.
 *
 * Logic:
 * - If sending a transaction, assign its timestamp to the current time.
 * - If receiving a transaction outside a block, assign its timestamp to the
 *   current time.
 * - If receiving a block with a future timestamp, assign all its (not already
 *   known) transactions' timestamps to the current time.
 * - If receiving a block with a past timestamp, before the most recent known
 *   transaction (that we care about), assign all its (not already known)
 *   transactions' timestamps to the same timestamp as that most-recent-known
 *   transaction.
 * - If receiving a block with a past timestamp, but after the most recent known
 *   transaction, assign all its (not already known) transactions' timestamps to
 *   the block time.
 *
 * For more information see CWalletTx::nTimeSmart,
 * https://bitcointalk.org/?topic=54527, or
 * https://github.com/bitcoin/bitcoin/pull/1393.
 */
unsigned int CWallet::ComputeTimeSmart(const CWalletTx& wtx) const
{
    unsigned int nTimeSmart = wtx.nTimeReceived;
    if (!wtx.hashUnset()) {
        if (mapBlockIndex.count(wtx.hashBlock)) {
            int64_t latestNow = wtx.nTimeReceived;
            int64_t latestEntry = 0;

            // Tolerate times up to the last timestamp in the wallet not more than 5 minutes into the future
            int64_t latestTolerated = latestNow + 300;
            const TxItems& txOrdered = wtxOrdered;
            for (auto it = txOrdered.rbegin(); it != txOrdered.rend(); ++it) {
                CWalletTx* const pwtx = it->second.first;
                if (pwtx == &wtx) {
                    continue;
                }
                CAccountingEntry* const pacentry = it->second.second;
                int64_t nSmartTime;
                if (pwtx) {
                    nSmartTime = pwtx->nTimeSmart;
                    if (!nSmartTime) {
                        nSmartTime = pwtx->nTimeReceived;
                    }
                } else {
                    nSmartTime = pacentry->nTime;
                }
                if (nSmartTime <= latestTolerated) {
                    latestEntry = nSmartTime;
                    if (nSmartTime > latestNow) {
                        latestNow = nSmartTime;
                    }
                    break;
                }
            }

            int64_t blocktime = mapBlockIndex[wtx.hashBlock]->GetBlockTime();
            nTimeSmart = std::max(latestEntry, std::min(blocktime, latestNow));
        } else {
            LogPrintf("%s: found %s in block %s not in index\n", __func__, wtx.GetHash().ToString(), wtx.hashBlock.ToString());
        }
    }
    return nTimeSmart;
}

bool CWallet::AddDestData(const CTxDestination &dest, const std::string &key, const std::string &value)
{
    if (boost::get<CNoDestination>(&dest))
        return false;

    mapAddressBook[dest].destdata.insert(std::make_pair(key, value));
    return CWalletDB(*dbw).WriteDestData(EncodeDestination(dest), key, value);
}

bool CWallet::EraseDestData(const CTxDestination &dest, const std::string &key)
{
    if (!mapAddressBook[dest].destdata.erase(key))
        return false;
    return CWalletDB(*dbw).EraseDestData(EncodeDestination(dest), key);
}

bool CWallet::LoadDestData(const CTxDestination &dest, const std::string &key, const std::string &value)
{
    mapAddressBook[dest].destdata.insert(std::make_pair(key, value));
    return true;
}

bool CWallet::GetDestData(const CTxDestination &dest, const std::string &key, std::string *value) const
{
    std::map<CTxDestination, CAddressBookData>::const_iterator i = mapAddressBook.find(dest);
    if(i != mapAddressBook.end())
    {
        CAddressBookData::StringMap::const_iterator j = i->second.destdata.find(key);
        if(j != i->second.destdata.end())
        {
            if(value)
                *value = j->second;
            return true;
        }
    }
    return false;
}

std::vector<std::string> CWallet::GetDestValues(const std::string& prefix) const
{
    LOCK(cs_wallet);
    std::vector<std::string> values;
    for (const auto& address : mapAddressBook) {
        for (const auto& data : address.second.destdata) {
            if (!data.first.compare(0, prefix.size(), prefix)) {
                values.emplace_back(data.second);
            }
        }
    }
    return values;
}

CWallet* CWallet::CreateWalletFromFile(const std::string walletFile)
{
    // needed to restore wallet transaction meta data after -zapwallettxes
    std::vector<CWalletTx> vWtx;

    if (gArgs.GetBoolArg("-zapwallettxes", false)) {
        uiInterface.InitMessage(_("Zapping all transactions from wallet..."));

        std::unique_ptr<CWalletDBWrapper> dbw(new CWalletDBWrapper(&bitdb, walletFile));
        std::unique_ptr<CWallet> tempWallet = MakeUnique<CWallet>(std::move(dbw));
        DBErrors nZapWalletRet = tempWallet->ZapWalletTx(vWtx);
        if (nZapWalletRet != DB_LOAD_OK) {
            InitError(strprintf(_("Error loading %s: Wallet corrupted"), walletFile));
            return nullptr;
        }
    }

    uiInterface.InitMessage(_("Loading wallet..."));

    int64_t nStart = GetTimeMillis();
    bool fFirstRun = true;
    std::unique_ptr<CWalletDBWrapper> dbw(new CWalletDBWrapper(&bitdb, walletFile));
    CWallet *walletInstance = new CWallet(std::move(dbw));
    DBErrors nLoadWalletRet = walletInstance->LoadWallet(fFirstRun);
    if (nLoadWalletRet != DB_LOAD_OK)
    {
        if (nLoadWalletRet == DB_CORRUPT) {
            InitError(strprintf(_("Error loading %s: Wallet corrupted"), walletFile));
            return nullptr;
        }
        else if (nLoadWalletRet == DB_NONCRITICAL_ERROR)
        {
            InitWarning(strprintf(_("Error reading %s! All keys read correctly, but transaction data"
                                         " or address book entries might be missing or incorrect."),
                walletFile));
        }
        else if (nLoadWalletRet == DB_TOO_NEW) {
            InitError(strprintf(_("Error loading %s: Wallet requires newer version of %s"), walletFile, _(PACKAGE_NAME)));
            return nullptr;
        }
        else if (nLoadWalletRet == DB_NEED_REWRITE)
        {
            InitError(strprintf(_("Wallet needed to be rewritten: restart %s to complete"), _(PACKAGE_NAME)));
            return nullptr;
        }
        else {
            InitError(strprintf(_("Error loading %s"), walletFile));
            return nullptr;
        }
    }

    if (gArgs.GetBoolArg("-upgradewallet", fFirstRun))
    {
        int nMaxVersion = gArgs.GetArg("-upgradewallet", 0);
        if (nMaxVersion == 0) // the -upgradewallet without argument case
        {
            LogPrintf("Performing wallet upgrade to %i\n", FEATURE_LATEST);
            nMaxVersion = CLIENT_VERSION;
            walletInstance->SetMinVersion(FEATURE_LATEST); // permanently upgrade the wallet immediately
        }
        else
            LogPrintf("Allowing wallet upgrade up to %i\n", nMaxVersion);
        if (nMaxVersion < walletInstance->GetVersion())
        {
            InitError(_("Cannot downgrade wallet"));
            return nullptr;
        }
        walletInstance->SetMaxVersion(nMaxVersion);
    }

    if (fFirstRun)
    {
        // ensure this wallet.dat can only be opened by clients supporting HD with chain split and expects no default key
        if (!gArgs.GetBoolArg("-usehd", true)) {
            InitError(strprintf(_("Error creating %s: You can't create non-HD wallets with this version."), walletFile));
            return nullptr;
        }
        walletInstance->SetMinVersion(FEATURE_NO_DEFAULT_KEY);

        // generate a new master key
        CPubKey masterPubKey = walletInstance->GenerateNewHDMasterKey();
        if (!walletInstance->SetHDMasterKey(masterPubKey))
            throw std::runtime_error(std::string(__func__) + ": Storing master key failed");

        // Top up the keypool
        if (!walletInstance->TopUpKeyPool()) {
            InitError(_("Unable to generate initial keys") += "\n");
            return nullptr;
        }

        walletInstance->SetBestChain(chainActive.GetLocator());
    }
    else if (gArgs.IsArgSet("-usehd")) {
        bool useHD = gArgs.GetBoolArg("-usehd", true);
        if (walletInstance->IsHDEnabled() && !useHD) {
            InitError(strprintf(_("Error loading %s: You can't disable HD on an already existing HD wallet"), walletFile));
            return nullptr;
        }
        if (!walletInstance->IsHDEnabled() && useHD) {
            InitError(strprintf(_("Error loading %s: You can't enable HD on an already existing non-HD wallet"), walletFile));
            return nullptr;
        }
    }

    LogPrintf(" wallet      %15dms\n", GetTimeMillis() - nStart);

    // Try to top up keypool. No-op if the wallet is locked.
    walletInstance->TopUpKeyPool();

    CBlockIndex *pindexRescan = chainActive.Genesis();
    if (!gArgs.GetBoolArg("-rescan", false))
    {
        CWalletDB walletdb(*walletInstance->dbw);
        CBlockLocator locator;
        if (walletdb.ReadBestBlock(locator))
            pindexRescan = FindForkInGlobalIndex(chainActive, locator);
    }

    walletInstance->m_last_block_processed = chainActive.Tip();
    RegisterValidationInterface(walletInstance);

    if (chainActive.Tip() && chainActive.Tip() != pindexRescan)
    {
        //We can't rescan beyond non-pruned blocks, stop and throw an error
        //this might happen if a user uses an old wallet within a pruned node
        // or if he ran -disablewallet for a longer time, then decided to re-enable
        if (fPruneMode)
        {
            CBlockIndex *block = chainActive.Tip();
            while (block && block->pprev && (block->pprev->nStatus & BLOCK_HAVE_DATA) && block->pprev->nTx > 0 && pindexRescan != block)
                block = block->pprev;

            if (pindexRescan != block) {
                InitError(_("Prune: last wallet synchronisation goes beyond pruned data. You need to -reindex (download the whole blockchain again in case of pruned node)"));
                return nullptr;
            }
        }

        uiInterface.InitMessage(_("Rescanning..."));
        LogPrintf("Rescanning last %i blocks (from block %i)...\n", chainActive.Height() - pindexRescan->nHeight, pindexRescan->nHeight);

        // No need to read and scan block if block was created before
        // our wallet birthday (as adjusted for block time variability)
        while (pindexRescan && walletInstance->nTimeFirstKey && (pindexRescan->GetBlockTime() < (walletInstance->nTimeFirstKey - TIMESTAMP_WINDOW))) {
            pindexRescan = chainActive.Next(pindexRescan);
        }

        nStart = GetTimeMillis();
        {
            WalletRescanReserver reserver(walletInstance);
            if (!reserver.reserve()) {
                InitError(_("Failed to rescan the wallet during initialization"));
                return nullptr;
            }
            walletInstance->ScanForWalletTransactions(pindexRescan, nullptr, reserver, true);
        }
        LogPrintf(" rescan      %15dms\n", GetTimeMillis() - nStart);
        walletInstance->SetBestChain(chainActive.GetLocator());
        walletInstance->dbw->IncrementUpdateCounter();

        // Restore wallet transaction metadata after -zapwallettxes=1
        if (gArgs.GetBoolArg("-zapwallettxes", false) && gArgs.GetArg("-zapwallettxes", "1") != "2")
        {
            CWalletDB walletdb(*walletInstance->dbw);

            for (const CWalletTx& wtxOld : vWtx)
            {
                uint256 hash = wtxOld.GetHash();
                std::map<uint256, CWalletTx>::iterator mi = walletInstance->mapWallet.find(hash);
                if (mi != walletInstance->mapWallet.end())
                {
                    const CWalletTx* copyFrom = &wtxOld;
                    CWalletTx* copyTo = &mi->second;
                    copyTo->mapValue = copyFrom->mapValue;
                    copyTo->vOrderForm = copyFrom->vOrderForm;
                    copyTo->nTimeReceived = copyFrom->nTimeReceived;
                    copyTo->nTimeSmart = copyFrom->nTimeSmart;
                    copyTo->fFromMe = copyFrom->fFromMe;
                    copyTo->strFromAccount = copyFrom->strFromAccount;
                    copyTo->nOrderPos = copyFrom->nOrderPos;
                    walletdb.WriteTx(*copyTo);
                }
            }
        }
    }
    walletInstance->SetBroadcastTransactions(gArgs.GetBoolArg("-walletbroadcast", DEFAULT_WALLETBROADCAST));

    {
        LOCK(walletInstance->cs_wallet);
        LogPrintf("setKeyPool.size() = %u\n",      walletInstance->GetKeyPoolSize());
        LogPrintf("mapWallet.size() = %u\n",       walletInstance->mapWallet.size());
        LogPrintf("mapAddressBook.size() = %u\n",  walletInstance->mapAddressBook.size());
    }

    return walletInstance;
}

std::atomic<bool> CWallet::fFlushScheduled(false);

void CWallet::postInitProcess(CScheduler& scheduler)
{
    // Add wallet transactions that aren't already in a block to mempool
    // Do this here as mempool requires genesis block to be loaded
    ReacceptWalletTransactions();

    // Run a thread to flush wallet periodically
    if (!CWallet::fFlushScheduled.exchange(true)) {
        scheduler.scheduleEvery(MaybeCompactWalletDB, 500);
    }
}

bool CWallet::BackupWallet(const std::string& strDest)
{
    return dbw->Backup(strDest);
}

CKeyPool::CKeyPool()
{
    nTime = GetTime();
    fInternal = false;
}

CKeyPool::CKeyPool(const CPubKey& vchPubKeyIn, bool internalIn)
{
    nTime = GetTime();
    vchPubKey = vchPubKeyIn;
    fInternal = internalIn;
}

CWalletKey::CWalletKey(int64_t nExpires)
{
    nTimeCreated = (nExpires ? GetTime() : 0);
    nTimeExpires = nExpires;
}

void CMerkleTx::SetMerkleBranch(const CBlockIndex* pindex, int posInBlock)
{
    // Update the tx's hashBlock
    hashBlock = pindex->GetBlockHash();

    // set the position of the transaction in the block
    nIndex = posInBlock;
}

int CMerkleTx::GetDepthInMainChain(const CBlockIndex* &pindexRet) const
{
    if (hashUnset())
        return 0;

    AssertLockHeld(cs_main);

    // Find the block it claims to be in
    BlockMap::iterator mi = mapBlockIndex.find(hashBlock);
    if (mi == mapBlockIndex.end())
        return 0;
    CBlockIndex* pindex = (*mi).second;
    if (!pindex || !chainActive.Contains(pindex))
        return 0;

    pindexRet = pindex;
    return ((nIndex == -1) ? (-1) : 1) * (chainActive.Height() - pindex->nHeight + 1);
}

int CMerkleTx::GetBlocksToMaturity() const
{
    if (!IsCoinBase())
        return 0;
    return std::max(0, (COINBASE_MATURITY+1) - GetDepthInMainChain());
}

bool CWalletTx::AcceptToMemoryPool(const CAmount& nAbsurdFee, CValidationState& state)
{
    // We must set fInMempool here - while it will be re-set to true by the
    // entered-mempool callback, if we did not there would be a race where a
    // user could call sendmoney in a loop and hit spurious out of funds errors
    // because we think that the transaction they just generated's change is
    // unavailable as we're not yet aware its in mempool.
    bool ret = ::AcceptToMemoryPool(mempool, state, tx, nullptr /* pfMissingInputs */,
                                nullptr /* plTxnReplaced */, false /* bypass_limits */, nAbsurdFee);
    fInMempool |= ret;
    return ret;
}

static const std::string OUTPUT_TYPE_STRING_LEGACY = "legacy";
static const std::string OUTPUT_TYPE_STRING_P2SH_SEGWIT = "p2sh-segwit";
static const std::string OUTPUT_TYPE_STRING_BECH32 = "bech32";

OutputType ParseOutputType(const std::string& type, OutputType default_type)
{
    if (type.empty()) {
        return default_type;
    } else if (type == OUTPUT_TYPE_STRING_LEGACY) {
        return OUTPUT_TYPE_LEGACY;
    } else if (type == OUTPUT_TYPE_STRING_P2SH_SEGWIT) {
        return OUTPUT_TYPE_P2SH_SEGWIT;
    } else if (type == OUTPUT_TYPE_STRING_BECH32) {
        return OUTPUT_TYPE_BECH32;
    } else {
        return OUTPUT_TYPE_NONE;
    }
}

const std::string& FormatOutputType(OutputType type)
{
    switch (type) {
    case OUTPUT_TYPE_LEGACY: return OUTPUT_TYPE_STRING_LEGACY;
    case OUTPUT_TYPE_P2SH_SEGWIT: return OUTPUT_TYPE_STRING_P2SH_SEGWIT;
    case OUTPUT_TYPE_BECH32: return OUTPUT_TYPE_STRING_BECH32;
    default: assert(false);
    }
}

void CWallet::LearnRelatedScripts(const CPubKey& key, OutputType type)
{
    if (key.IsCompressed() && (type == OUTPUT_TYPE_P2SH_SEGWIT || type == OUTPUT_TYPE_BECH32)) {
        CTxDestination witdest = WitnessV0KeyHash(key.GetID());
        CScript witprog = GetScriptForDestination(witdest);
        // Make sure the resulting program is solvable.
        assert(IsSolvable(*this, witprog));
        AddCScript(witprog);
    }
}

void CWallet::LearnAllRelatedScripts(const CPubKey& key)
{
    // OUTPUT_TYPE_P2SH_SEGWIT always adds all necessary scripts for all types.
    LearnRelatedScripts(key, OUTPUT_TYPE_P2SH_SEGWIT);
}

CTxDestination GetDestinationForKey(const CPubKey& key, OutputType type)
{
    switch (type) {
    case OUTPUT_TYPE_LEGACY: return key.GetID();
    case OUTPUT_TYPE_P2SH_SEGWIT:
    case OUTPUT_TYPE_BECH32: {
        if (!key.IsCompressed()) return key.GetID();
        CTxDestination witdest = WitnessV0KeyHash(key.GetID());
        CScript witprog = GetScriptForDestination(witdest);
        if (type == OUTPUT_TYPE_P2SH_SEGWIT) {
            return CScriptID(witprog);
        } else {
            return witdest;
        }
    }
    default: assert(false);
    }
}

std::vector<CTxDestination> GetAllDestinationsForKey(const CPubKey& key)
{
    CKeyID keyid = key.GetID();
    if (key.IsCompressed()) {
        CTxDestination segwit = WitnessV0KeyHash(keyid);
        CTxDestination p2sh = CScriptID(GetScriptForDestination(segwit));
        return std::vector<CTxDestination>{std::move(keyid), std::move(p2sh), std::move(segwit)};
    } else {
        return std::vector<CTxDestination>{std::move(keyid)};
    }
}

CTxDestination CWallet::AddAndGetDestinationForScript(const CScript& script, OutputType type)
{
    // Note that scripts over 520 bytes are not yet supported.
    switch (type) {
    case OUTPUT_TYPE_LEGACY:
        return CScriptID(script);
    case OUTPUT_TYPE_P2SH_SEGWIT:
    case OUTPUT_TYPE_BECH32: {
        WitnessV0ScriptHash hash;
        CSHA256().Write(script.data(), script.size()).Finalize(hash.begin());
        CTxDestination witdest = hash;
        CScript witprog = GetScriptForDestination(witdest);
        // Check if the resulting program is solvable (i.e. doesn't use an uncompressed key)
        if (!IsSolvable(*this, witprog)) return CScriptID(script);
        // Add the redeemscript, so that P2WSH and P2SH-P2WSH outputs are recognized as ours.
        AddCScript(witprog);
        if (type == OUTPUT_TYPE_BECH32) {
            return witdest;
        } else {
            return CScriptID(witprog);
        }
    }
    default: assert(false);
    }
}

bool CWallet::CreateWithdrawal(const CAmount& nAmount, const CAmount& nFee, const CAmount& nMainchainFee, const std::string& strDestination, const std::string& strRefundDestination, std::string& strFail, uint256& txid, uint256& id)
{
    if (!(nAmount > 0)) {
        strFail = "Invalid amount - must be greater than 0.";
        return false;
    }
    if (!(nFee > 0)) {
        strFail = "Invalid fee - must be greater than 0.";
        return false;
    }
    if (!(nMainchainFee > 0)) {
        strFail = "Invalid mainchain fee - must be greater than 0.";
        return false;
    }
    if (nAmount <= nFee) {
        strFail = "Invalid amount - must be greater than fee.";
        return false;
    }

    // strDestination is the STORED form (the RPC and Qt translate the user's L1
    // address into a carrier string first, mainchainaddress.h). Check it the way
    // the bundle code will read it.
    CTxDestination dest = DecodeDestination(strDestination, true /*fMainchain */);
    if (!IsValidDestination(dest) || !WithdrawalAddressCanonical(strDestination)) {
        strFail = "Invalid destination";
        return false;
    }

    // A payout the mainchain will not relay (non-standard script, or dust) makes
    // CreateWithdrawalBundleTx fail CoreIsStandardTx on EVERY attempt, and a
    // bundle that leaves the row out fails replication: one such row blocks all
    // withdrawals until its owner refunds it. Refuse to create one. (Consensus
    // refuses one too: the poison-row guard, CheckWithdrawalPayable, from
    // nWithdrawalGuardHeight.)
    {
        const CScript scriptPayout = MainchainPayoutScript(strDestination);
        txnouttype whichType;
        std::string strReason;
        if (!CoreIsStandard(scriptPayout, whichType, strReason)) {
            strFail = "Mainchain destination script is not standard (" + strReason + ")";
            return false;
        }
        const CTxOut payout(nAmount, scriptPayout);
        if (CoreIsDust(payout, CFeeRate(DUST_RELAY_TX_FEE))) {
            strFail = strprintf("Withdrawal amount is below the mainchain dust threshold for this address type "
                "(%d sats); it could never be paid and would block every withdrawal bundle",
                CoreGetDustThreshold(payout, CFeeRate(DUST_RELAY_TX_FEE)));
            return false;
        }
    }

    CTxDestination refundDest = DecodeDestination(strRefundDestination, false /*fMainchain */);
    if (!IsValidDestination(refundDest) || !WithdrawalAddressCanonical(strRefundDestination)) {
        strFail = "Invalid refund destination";
        return false;
    }
    // A refund is claimed with a signature that consensus checks against a
    // P2PKH key id (VerifyWithdrawalRefundRequest), so any other refund address
    // makes the withdrawal unrefundable. The default address type is
    // p2sh-segwit, so this is an easy mistake.
    if (!boost::get<CKeyID>(&refundDest)) {
        strFail = "Refund address must be a legacy (P2PKH) address, e.g. getnewaddress \"\" legacy";
        return false;
    }

    CAmount nTotal = nAmount + nFee + nMainchainFee;

    LOCK2(cs_main, cs_wallet);

    if (!(::IsMine(*this, refundDest) & ISMINE_SPENDABLE)) {
        strFail = "Refund address must belong to this wallet (the refund is signed with its key)";
        return false;
    }

    // Select coins to cover withdrawal
    std::vector<COutput> vCoins;
    AvailableCoins(vCoins, true /* fOnlySafe */);
    std::set<CInputCoin> setCoins;
    CAmount nAmountRet = CAmount(0);
    if (!SelectCoins(vCoins, nTotal, setCoins, nAmountRet)) {
        strFail = "Could not collect enough coins to cover withdrawal!\n";
        return false;
    }

    CMutableTransaction mtx;

    // Handle change
    const CAmount nChange = nAmountRet - nTotal;
    CReserveKey reserveKey(this);
    if (nChange > 0) {
        CScript scriptChange;

        // Reserve a new keypair from the pool
        CPubKey vchPubKey;
        if (!reserveKey.GetReservedKey(vchPubKey))
        {
            strFail = "Keypool ran out, please call keypoolrefill first!\n";
            return false;
        }
        scriptChange = GetScriptForDestination(vchPubKey.GetID());

        CTxOut out(nChange, scriptChange);
        if (!IsDust(out, ::dustRelayFee))
            mtx.vout.push_back(out);
    }

    // Add Withdrawalinputs
    for (const auto& coin : setCoins) {
        mtx.vin.push_back(CTxIn(coin.outpoint.hash, coin.outpoint.n, CScript()));
    }

    // Add Withdrawalburn output
    mtx.vout.push_back(CTxOut(nAmount + nMainchainFee, CScript() << OP_RETURN));

    // Withdrawaldata ouput
    SidechainWithdrawal wt;
    wt.nSidechain = THIS_SIDECHAIN;
    wt.strDestination = strDestination;
    wt.strRefundDestination = strRefundDestination;
    wt.amount = nAmount + nMainchainFee;
    wt.hashBlindTx = CTransaction(mtx).GetHash();
    wt.mainchainFee = nMainchainFee;

    id = wt.GetID();

    mtx.vout.push_back(CTxOut(CAmount(0), wt.GetScript()));

    // Dummy sign txn to calculate required feees
    std::set<CInputCoin> setCoinsTemp = setCoins;
    if (!DummySignTx(mtx, setCoinsTemp)) {
        strFail = "Dummy signing transaction for required fee calculation failed!\n";
        return false;
    }

    // Get transaction size with dummy signatures
    unsigned int nBytes = GetVirtualTransactionSize(mtx);

    // Calculate fee
    CCoinControl coinControl;
    FeeCalculation feeCalc;
    CAmount nFeeNeeded = GetMinimumFee(nBytes, coinControl, ::mempool, ::feeEstimator, &feeCalc);

    // Check that the fee is valid for relay
    if (nFeeNeeded < ::minRelayTxFee.GetFee(nBytes)) {
        strFail = "Transaction too large for fee policy!\n";
        return false;
    }

    if (nFee < nFeeNeeded) {
        strFail = "The fee you have set is too small!\n";
        return false;
    }

    // Remove dummy signatures
    for (auto& vin : mtx.vin) {
        vin.scriptSig = CScript();
        vin.scriptWitness.SetNull();
    }

    // Sign inputs
    const CTransaction txToSign = mtx;
    int nIn = 0;
    for (const auto& coin : setCoins) {
        const CScript& scriptPubKey = coin.txout.scriptPubKey;
        SignatureData sigdata;

        if (!ProduceSignature(
                    TransactionSignatureCreator(this, &txToSign, nIn,
                        coin.txout.nValue, SIGHASH_ALL),
                    scriptPubKey, sigdata)) {
            strFail = "Signing inputs failed!\n";
            return false;
        } else {
            UpdateTransaction(mtx, nIn, sigdata);
        }

        nIn++;
    }

    // Broadcast transaction
    CWalletTx wtx;
    wtx.mapValue["comment"] = "WT";
    wtx.fTimeReceivedIsTxTime = true;
    wtx.fFromMe = true;
    wtx.BindWallet(this);

    wtx.SetTx(MakeTransactionRef(std::move(mtx)));

    CValidationState state;
    if (!CommitTransaction(wtx, reserveKey, g_connman.get(), state)) {
        strFail = "Failed to commit withdrawal transaction! Reject reason: " + FormatStateMessage(state) + "\n";
        return false;
    }
    if (RefusedByPool(this, wtx, state, strFail))
        return false;

    txid = wtx.GetHash();

    return true;
}

bool CWallet::CreateWithdrawalRefundRequest(const uint256& id, const std::vector<unsigned char>& vchSig, std::string& strFail, uint256& txid)
{
    if (mempool.WithdrawalRefundExists(id)) {
        strFail = "A refund request is already in the mempool for this withdrawal!";
        return false;
    }

    CScript script = GenerateWithdrawalRefundRequest(id, vchSig);

    CWalletTx wtx;
    wtx.mapValue["comment"] = "WithdrawalRefund Request";
    wtx.fTimeReceivedIsTxTime = true;
    wtx.fFromMe = true;
    wtx.BindWallet(this);

    CReserveKey reserveKey(this);
    CRecipient recipient = {script, 0, false};
    CCoinControl coinControl;
    int nChangePosRet = -1;
    CAmount nFeeRequired = 0;
    std::string strError = "";
    if (!CreateTransaction(std::vector<CRecipient> { recipient }, wtx, reserveKey, nFeeRequired, nChangePosRet, strError, coinControl)) {
        strFail = "Failed to create refund tx! Reason: " + strError + "\n";
        return false;
    }

    CValidationState state;
    if (!CommitTransaction(wtx, reserveKey, g_connman.get(), state)) {
        strFail = "Failed to commit refund tx! Reject reason: " + FormatStateMessage(state) + "\n";
        return false;
    }
    if (RefusedByPool(this, wtx, state, strFail))
        return false;

    txid = wtx.GetHash();

    return true;
}

// ---------------------------------------------------------------------------
// BitAssets (D-2026-10-03-1)
// ---------------------------------------------------------------------------

bool CWallet::IsUnconfirmedAssetTx(const CWalletTx& wtx) const
{
    AssertLockHeld(cs_main);
    if (wtx.tx->nVersion == TRANSACTION_BITASSET_CREATE_VERSION && !wtx.tx->IsCoinBase())
        return true;
    // In the pool: its flag was decided at acceptance from the coins it spent,
    // and survives a reorg that drops those coins back into the pool.
    if (mempool.exists(wtx.GetHash()))
        return mempool.IsAssetTx(wtx.GetHash());
    // Not in the pool: decide from the UTXO set if every input is there;
    // otherwise its colour is unknown - never offer it as ECX (fail closed).
    for (const CTxIn& txin : wtx.tx->vin) {
        Coin coin;
        if (!pcoinsTip->GetCoin(txin.prevout, coin))
            return true;
        if (coin.IsV10Asset())
            return true;
    }
    return false;
}

bool CWallet::IsOutputAssetColoured(const CWalletTx& wtx, unsigned int n, int nDepth) const
{
    AssertLockHeld(cs_main);
    if (wtx.tx->nVersion == TRANSACTION_BITASSET_CREATE_VERSION && !wtx.tx->IsCoinBase() && n < 2)
        return true;
    if (nDepth <= 0)
        return false;    // the caller tests IsUnconfirmedAssetTx for the whole tx
    Coin coin;
    return pcoinsTip->GetCoin(COutPoint(wtx.GetHash(), n), coin) && coin.IsV10Asset();
}

void CWallet::AvailableAssets(std::vector<std::pair<COutPoint, Coin>>& vOut, const uint256& assetID) const
{
    AssertLockHeld(cs_main);
    AssertLockHeld(cs_wallet);
    vOut.clear();
    for (const auto& entry : mapWallet) {
        const CWalletTx& wtx = entry.second;
        if (wtx.GetDepthInMainChain() < 1)
            continue;    // asset outputs are spendable only once confirmed
        for (unsigned int i = 0; i < wtx.tx->vout.size(); i++) {
            if (IsSpent(entry.first, i) || IsLockedCoin(entry.first, i))
                continue;
            if ((IsMine(wtx.tx->vout[i]) & ISMINE_SPENDABLE) == ISMINE_NO)
                continue;
            Coin coin;
            if (!pcoinsTip->GetCoin(COutPoint(entry.first, i), coin) || !coin.IsV10Asset())
                continue;
            if (!assetID.IsNull() && coin.assetID != assetID)
                continue;
            vOut.emplace_back(COutPoint(entry.first, i), coin);
        }
    }
}

bool CWallet::FundSignCommitAssetTx(CMutableTransaction& mtx, const std::vector<std::pair<COutPoint, CTxOut>>& vAssetIn,
                                    const CAmount& nFee, std::string& strFail, uint256& txidOut)
{
    AssertLockHeld(cs_main);
    AssertLockHeld(cs_wallet);

    // Plain inputs fund every output not covered by the asset inputs, plus the
    // fee. AvailableCoins never offers an asset coin (IsOutputAssetColoured),
    // so a plain input cannot carry units in by accident.
    CAmount nOut = 0;
    for (const CTxOut& out : mtx.vout) nOut += out.nValue;
    CAmount nAssetValueIn = 0;
    for (const auto& in : vAssetIn) nAssetValueIn += in.second.nValue;
    const CAmount nPlainTarget = nOut + nFee - nAssetValueIn;

    std::set<CInputCoin> setCoins;
    CAmount nPlainIn = 0;
    if (nPlainTarget > 0) {
        std::vector<COutput> vCoins;
        AvailableCoins(vCoins, true /* fOnlySafe */);
        if (!SelectCoins(vCoins, nPlainTarget, setCoins, nPlainIn)) {
            strFail = "Could not collect enough plain coins to cover the outputs and the fee!";
            return false;
        }
    }

    // Change goes LAST: the leading outputs are the asset's (control, units).
    CReserveKey reserveKey(this);
    const CAmount nChange = nPlainIn - std::max<CAmount>(nPlainTarget, 0);
    if (nChange > 0) {
        CPubKey vchPubKey;
        if (!reserveKey.GetReservedKey(vchPubKey)) { strFail = "Keypool ran out, please call keypoolrefill first!"; return false; }
        CTxOut out(nChange, GetScriptForDestination(vchPubKey.GetID()));
        if (!IsDust(out, ::dustRelayFee))
            mtx.vout.push_back(out);
    }

    // Asset inputs first, then plain.
    std::vector<std::pair<CScript, CAmount>> vSign;
    for (const auto& in : vAssetIn) {
        mtx.vin.push_back(CTxIn(in.first, CScript()));
        vSign.emplace_back(in.second.scriptPubKey, in.second.nValue);
    }
    for (const auto& coin : setCoins) {
        mtx.vin.push_back(CTxIn(coin.outpoint, CScript()));
        vSign.emplace_back(coin.txout.scriptPubKey, coin.txout.nValue);
    }

    // Fee floor (size with real signatures is within a few bytes of this).
    {
        CMutableTransaction mtxDummy = mtx;
        for (size_t nIn = 0; nIn < vSign.size(); nIn++) {
            SignatureData sigdata;
            if (!ProduceSignature(DummySignatureCreator(this), vSign[nIn].first, sigdata)) { strFail = "Dummy signing failed!"; return false; }
            UpdateTransaction(mtxDummy, nIn, sigdata);
        }
        const unsigned int nBytes = GetVirtualTransactionSize(mtxDummy);
        CCoinControl coinControl;
        FeeCalculation feeCalc;
        const CAmount nFeeNeeded = GetMinimumFee(nBytes, coinControl, ::mempool, ::feeEstimator, &feeCalc);
        if (nFee < nFeeNeeded || nFee < ::minRelayTxFee.GetFee(nBytes)) {
            strFail = strprintf("The fee is too small: %s needed for %u bytes", FormatMoney(nFeeNeeded), nBytes);
            return false;
        }
    }

    const CTransaction txToSign = mtx;
    for (size_t nIn = 0; nIn < vSign.size(); nIn++) {
        SignatureData sigdata;
        if (!ProduceSignature(TransactionSignatureCreator(this, &txToSign, nIn, vSign[nIn].second, SIGHASH_ALL), vSign[nIn].first, sigdata)) {
            strFail = "Signing inputs failed!";
            return false;
        }
        UpdateTransaction(mtx, nIn, sigdata);
    }

    CWalletTx walletTx;
    walletTx.fTimeReceivedIsTxTime = true;
    walletTx.fFromMe = true;
    walletTx.BindWallet(this);
    walletTx.SetTx(MakeTransactionRef(std::move(mtx)));
    CValidationState state;
    if (!CommitTransaction(walletTx, reserveKey, g_connman.get(), state)) {
        strFail = "Failed to commit the asset transaction! Reject reason: " + FormatStateMessage(state);
        return false;
    }
    txidOut = walletTx.GetHash();
    // CommitTransaction records the tx even when the mempool refuses it. For
    // an asset op that is a phantom with its inputs marked spent: abandon it
    // and report the failure.
    if (fBroadcastTransactions && (!state.IsValid() || !mempool.exists(txidOut))) {
        AbandonTransaction(txidOut);
        strFail = "The asset transaction was refused: " + FormatStateMessage(state);
        return false;
    }
    return true;
}

bool CWallet::CreateAsset(std::string& strFail, uint256& txidOut, const std::string& strTicker, const std::string& strHeadline,
                          const uint256& payload, uint8_t nDecimals, CAmount nSupply,
                          const CTxDestination& destControl, const CTxDestination& destSupply, const CAmount& nFee)
{
    strFail = "Unknown error!";
    if (!HasWallets()) { strFail = "No active wallet!"; return false; }
    if (!IsValidDestination(destControl) || !IsValidDestination(destSupply)) { strFail = "Invalid destination!"; return false; }

    CMutableTransaction mtx;
    mtx.nVersion = TRANSACTION_BITASSET_CREATE_VERSION;
    mtx.ticker = strTicker;
    mtx.headline = strHeadline;
    mtx.payload = payload;
    mtx.nDecimals = nDecimals;
    mtx.vout.push_back(CTxOut(ASSET_CONTROL_VALUE, GetScriptForDestination(destControl)));   // vout[0]: control
    mtx.vout.push_back(CTxOut(nSupply, GetScriptForDestination(destSupply)));               // vout[1]: the supply

    // The consensus rule, before anything is funded or signed.
    std::string strReason;
    if (!CheckAssetGenesisShape(CTransaction(mtx), strReason)) { strFail = "Invalid asset: " + strReason; return false; }
    if (IsDust(mtx.vout[1], ::dustRelayFee)) {
        strFail = strprintf("The supply is below the relay dust limit (%d units for this address type)", GetDustThreshold(mtx.vout[1], ::dustRelayFee));
        return false;
    }

    LOCK2(cs_main, cs_wallet);
    return FundSignCommitAssetTx(mtx, {}, nFee, strFail, txidOut);
}

bool CWallet::TransferAsset(std::string& strFail, uint256& txidOut, const uint256& assetID, const CTxDestination& dest,
                            CAmount nUnits, const CAmount& nFee)
{
    strFail = "Unknown error!";
    if (!HasWallets()) { strFail = "No active wallet!"; return false; }
    if (assetID.IsNull()) { strFail = "Invalid asset id!"; return false; }
    if (!IsValidDestination(dest)) { strFail = "Invalid destination!"; return false; }
    if (nUnits <= 0 || !MoneyRange(nUnits)) { strFail = "Invalid amount of units!"; return false; }

    LOCK2(cs_main, cs_wallet);

    std::vector<std::pair<COutPoint, Coin>> vAvail;
    AvailableAssets(vAvail, assetID);
    std::vector<std::pair<COutPoint, CTxOut>> vIn;
    CAmount nIn = 0;
    for (const auto& a : vAvail) {
        if (!a.second.fBitAsset) continue;     // units only; the control coin stays put
        vIn.emplace_back(a.first, a.second.out);
        nIn += a.second.out.nValue;
        if (nIn >= nUnits) break;
    }
    if (nIn < nUnits) { strFail = "Insufficient units of this asset (confirmed)!"; return false; }

    // The leading outputs carry EXACTLY the units spent: the payment, then the
    // asset change back to us. Plain change (if any) follows.
    CMutableTransaction mtx;
    mtx.nVersion = 2;
    mtx.vout.push_back(CTxOut(nUnits, GetScriptForDestination(dest)));
    if (IsDust(mtx.vout[0], ::dustRelayFee)) {
        strFail = strprintf("A transfer below the relay dust limit (%d units for this address type) cannot relay", GetDustThreshold(mtx.vout[0], ::dustRelayFee));
        return false;
    }
    // The asset change goes to a new P2PKH key of ours: test that script.
    if (nIn > nUnits && IsDust(CTxOut(nIn - nUnits, GetScriptForDestination(CKeyID())), ::dustRelayFee)) {
        strFail = strprintf("The asset change (%d units) would be below the relay dust limit: send %d units, or fewer leaving more change",
                            nIn - nUnits, nIn);
        return false;
    }
    if (nIn > nUnits) {
        CReserveKey keyAsset(this);
        CPubKey vchPubKey;
        if (!keyAsset.GetReservedKey(vchPubKey)) { strFail = "Keypool ran out, please call keypoolrefill first!"; return false; }
        keyAsset.KeepKey();
        mtx.vout.push_back(CTxOut(nIn - nUnits, GetScriptForDestination(vchPubKey.GetID())));
    }
    return FundSignCommitAssetTx(mtx, vIn, nFee, strFail, txidOut);
}

bool CWallet::TransferAssetControl(std::string& strFail, uint256& txidOut, const uint256& assetID, const CTxDestination& dest,
                                   const CAmount& nFee)
{
    strFail = "Unknown error!";
    if (!HasWallets()) { strFail = "No active wallet!"; return false; }
    if (assetID.IsNull()) { strFail = "Invalid asset id!"; return false; }
    if (!IsValidDestination(dest)) { strFail = "Invalid destination!"; return false; }

    LOCK2(cs_main, cs_wallet);

    std::vector<std::pair<COutPoint, Coin>> vAvail;
    AvailableAssets(vAvail, assetID);
    std::vector<std::pair<COutPoint, CTxOut>> vIn;
    for (const auto& a : vAvail) {
        if (a.second.fBitAssetControl) { vIn.emplace_back(a.first, a.second.out); break; }
    }
    if (vIn.empty()) { strFail = "This wallet does not hold the asset's control coin (confirmed)!"; return false; }

    // The control coin passes to vout[0]; it carries no units.
    CMutableTransaction mtx;
    mtx.nVersion = 2;
    mtx.vout.push_back(CTxOut(std::max<CAmount>(vIn[0].second.nValue, ASSET_CONTROL_VALUE), GetScriptForDestination(dest)));
    return FundSignCommitAssetTx(mtx, vIn, nFee, strFail, txidOut);
}


// ---- The swap (GOLD_B.md §4): the wallet side of NOTE_OP_SWAP .. NOTE_OP_SWAP_EXPIRE ----

static bool SendSwapPayload(CWallet* pwallet, std::string& strFail, uint256& txidOut, uint8_t nOp,
                            const std::vector<unsigned char>& vchPayload, const CAmount& nFee,
                            const std::vector<CTxOut>& vOut = {})
{
    CMutableTransaction mtx;
    mtx.nVersion = TRANSACTION_NOTE_VERSION;
    mtx.nNoteOp = nOp;
    mtx.vout = vOut;
    return pwallet->SendFundedNoteOp(strFail, txidOut, mtx, 0, nFee, [&](CMutableTransaction& m, std::string&) {
        m.vchNotePayload = vchPayload;
        return true;
    });
}

template <typename T>
static std::vector<unsigned char> SerNotePayload(const T& t)
{
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << t;
    return std::vector<unsigned char>(ss.begin(), ss.end());
}

static bool OpenSwapRecord(const uint256& hashLock, CSwapRecord& r, std::string& strFail)
{
    if (!SwapRecordForChecks(ReadView::SoFar, hashLock, r)) { strFail = "Unknown swap (no record for this hash lock)"; return false; }
    if (!r.Open()) { strFail = "The swap is already settled"; return false; }
    return true;
}

// The swap secret, derived, never stored.
static const char* const SWAP_LOCK_DESTDATA = "fbswaplock";
static std::vector<unsigned char> DeriveSwapSecret(const CKey& key)
{
    static const char TAG[] = "FreeBank swap secret v1";
    std::vector<unsigned char> s(CHMAC_SHA256::OUTPUT_SIZE);
    CHMAC_SHA256(key.begin(), key.size()).Write((const unsigned char*)TAG, sizeof(TAG) - 1).Finalize(s.data());
    return s;
}
static uint256 SwapLockOfSecret(const std::vector<unsigned char>& s)
{
    uint256 h;   // as consensus checks SWAP_DONE: sha256(s), in byte order (HashLockHex)
    CSHA256().Write(s.data(), s.size()).Finalize(h.begin());
    return h;
}

bool CWallet::NewSwapLock(std::string& strFail, uint256& hashLockOut)
{
    LOCK(cs_wallet);
    CPubKey pub;
    if (!GetKeyFromPool(pub)) {
        strFail = "Keypool ran out, please call keypoolrefill first!";
        return false;
    }
    CKey key;
    if (!GetKey(pub.GetID(), key)) {
        strFail = "Could not read the swap key (is the wallet unlocked?)";
        return false;
    }
    hashLockOut = SwapLockOfSecret(DeriveSwapSecret(key));
    if (!AddDestData(pub.GetID(), SWAP_LOCK_DESTDATA, HexStr(hashLockOut.begin(), hashLockOut.end()))) {
        strFail = "Could not save the swap key's record";
        return false;
    }
    return true;
}

bool CWallet::GetSwapSecret(const uint256& hashLock, std::vector<unsigned char>& vchSecretOut)
{
    LOCK(cs_wallet);
    const std::string strLock = HexStr(hashLock.begin(), hashLock.end());
    for (const auto& item : mapAddressBook) {
        const auto it = item.second.destdata.find(SWAP_LOCK_DESTDATA);
        if (it == item.second.destdata.end() || it->second != strLock)
            continue;
        const CKeyID* pKeyID = boost::get<CKeyID>(&item.first);
        CKey key;
        if (!pKeyID || !GetKey(*pKeyID, key))
            return false;
        vchSecretOut = DeriveSwapSecret(key);
        return SwapLockOfSecret(vchSecretOut) == hashLock;
    }
    // Restored from the seed, or from a backup older than the swap, the address-book record is
    // gone; s is still derivable from the key, so try every key the wallet holds (and put the record back).
    for (const CKeyID& keyID : GetKeys()) {
        CKey key;
        if (!GetKey(keyID, key))
            continue;
        std::vector<unsigned char> s = DeriveSwapSecret(key);
        if (SwapLockOfSecret(s) == hashLock) {
            vchSecretOut = s;
            AddDestData(keyID, SWAP_LOCK_DESTDATA, strLock);
            return true;
        }
    }
    return false;
}

bool CWallet::SwapNotesInKind(std::string& strFail, uint256& txidOut, uint32_t nHouseID, uint64_t nUnits, uint64_t nChainID,
                              const std::vector<unsigned char>& vchContract, const std::vector<unsigned char>& vchEthAddress,
                              const uint256& hashLock, const CScript& scriptPayout, const CAmount& nFee)
{
    strFail = "Unknown error!";
    if (!HasWallets()) { strFail = "No active wallet!"; return false; }
    if (nUnits < NOTE_SWAP_MIN_MG) { strFail = strprintf("A swap is at least %u mg (10 g)", NOTE_SWAP_MIN_MG); return false; }
    if (vchContract.size() != 20 || vchEthAddress.size() != 20) { strFail = "The contract and the address are 20 bytes"; return false; }
    LOCK2(cs_main, cs_wallet);
    const int nNext = chainActive.Height() + 1;
    CHouse house;
    if (!phousetree->GetHouse(nHouseID, house)) { strFail = "Unknown house"; return false; }
    // No new swap at a suspended house or where a redemption would owe the spread (consensus refuses it).
    if (HouseEffectiveStatus(house, nNext) == HOUSE_STATUS_DEFERRED || GoldBrassageAmount(house, nNext, nUnits) > 0) {
        strFail = "The house is suspended or charges a redemption spread now: no new swaps (redeem in gold with the "
                  "spread, or wait for the house to recover)";
        return false;
    }
    CChainClock clock;
    CCharterToken token;
    if (!ChainClockForChecks(ReadView::SoFar, clock) || !HouseCharterTokenForChecks(ReadView::SoFar, nHouseID, nChainID, vchContract, clock, token)) {
        strFail = "That token is not on the house's charter"; return false;
    }
    CSwapRecord existing;
    if (SwapRecordForChecks(ReadView::SoFar, hashLock, existing)) { strFail = "This hash lock was used before (pick a new secret)"; return false; }
    uint64_t nBid = 0, nAsk = 0;
    if (!HouseRateForChecks(ReadView::SoFar, nHouseID, nNext, nBid, nAsk) || nBid == 0) { strFail = "The house has no rate in effect"; return false; }

    // One holder's plain (undemanded) coins summing to exactly nUnits: consensus burns the inputs' whole sum.
    std::map<std::pair<CKeyID, uint32_t>, std::vector<WalletNoteCoin>> mapByHolder;
    CollectWalletNoteCoins(this, nHouseID, mapByHolder, false, true);   // a slot op
    std::vector<WalletNoteCoin> spend;
    for (const auto& kv : mapByHolder) {
        if (kv.first.second != 0)
            continue;
        std::vector<WalletNoteCoin> v = kv.second;
        std::sort(v.begin(), v.end(), [](const WalletNoteCoin& a, const WalletNoteCoin& b) { return a.units > b.units; });
        std::vector<WalletNoteCoin> pick;
        uint64_t sum = 0;
        for (const WalletNoteCoin& nc : v)
            if (sum + nc.units <= nUnits) { pick.push_back(nc); sum += nc.units; }
        if (sum == nUnits) { spend = pick; break; }
    }
    if (spend.empty()) {
        strFail = "No holder's plain notes of this house sum to exactly that amount: send the amount to yourself first "
                  "(sendnote), then swap that coin";
        return false;
    }
    CKey keyHolder;
    if (!GetKey(CPubKey(spend[0].vchHolderPubKey).GetID(), keyHolder)) { strFail = "Holder key missing"; return false; }

    NoteSwap sw;
    sw.nHouseID = nHouseID;
    sw.nUnits = nUnits;
    sw.vchHolderPubKey = spend[0].vchHolderPubKey;
    sw.nChainID = nChainID;
    sw.vchContract = vchContract;
    sw.vchEthAddress = vchEthAddress;
    sw.hashLock = hashLock;
    sw.nRateNamed = nBid;
    sw.vchPayoutScript = std::vector<unsigned char>(scriptPayout.begin(), scriptPayout.end());

    CMutableTransaction mtx;
    mtx.nVersion = TRANSACTION_NOTE_VERSION;
    mtx.nNoteOp = NOTE_OP_SWAP;
    for (const WalletNoteCoin& nc : spend)
        mtx.vin.push_back(CTxIn(nc.outpoint.hash, nc.outpoint.n, CScript()));
    const CAmount amountDust = (CAmount)spend.size() * NOTE_DUST_VALUE;
    return SendFundedNoteOp(strFail, txidOut, mtx, amountDust, nFee, [&](CMutableTransaction& m, std::string& strErr) {
        m.vchNotePayload = SerNotePayload(sw);   // signed over the finished tx
        if (!keyHolder.Sign(NoteSwapSigHash(CTransaction(m)), sw.vchHolderSig)) { strErr = "Failed to sign the swap"; return false; }
        m.vchNotePayload = SerNotePayload(sw);
        const CTransaction txToSign(m);
        for (size_t i = 0; i < spend.size(); i++) {
            SignatureData sigdata;
            if (!ProduceSignature(TransactionSignatureCreator(this, &txToSign, i, NOTE_DUST_VALUE, SIGHASH_ALL), spend[i].script, sigdata)) {
                strErr = "Signing the note inputs failed"; return false;
            }
            UpdateTransaction(m, i, sigdata);
        }
        return true;
    });
}

/** Whose wallet is this, for a swap? The holder's if it owns the swap's payout script (the holder chose it at
 *  swapnotes) or sent the swap itself (a payout address outside the wallet); the house's if it holds any of the
 *  house's partner keys. Both can be true (one wallet running the house and
 *  holding its notes). */
static void SwapWalletRoles(const CWallet& wallet, const uint256& hashLock, const CSwapRecord& r, bool& fHolder, bool& fHouse)
{
    AssertLockHeld(wallet.cs_wallet);
    const CScript scriptPayout(r.vchPayoutScript.begin(), r.vchPayoutScript.end());
    fHolder = ::IsMine(wallet, scriptPayout) != ISMINE_NO;
    for (auto it = wallet.mapWallet.begin(); !fHolder && it != wallet.mapWallet.end(); ++it) {
        const CTransaction& wtx = *it->second.tx;
        uint256 hashTheirs;
        if (wtx.nVersion == TRANSACTION_NOTE_VERSION && wtx.nNoteOp == NOTE_OP_SWAP &&
                NoteSwapOpHashLock(wtx, hashTheirs) && hashTheirs == hashLock && wallet.IsFromMe(wtx))
            fHolder = true;
    }
    fHouse = false;
    CHouse house;
    if (phousetree->GetHouse(r.nHouseID, house)) {
        for (const HousePartner& p : house.vPartner)
            fHouse |= wallet.HaveKey(CPubKey(p.vchPubKey).GetID());
    }
}

bool CWallet::SwapDone(std::string& strFail, uint256& txidOut, const uint256& hashLock, const std::vector<unsigned char>& vchPreimage,
                       const CAmount& nFee, bool fClaimed)
{
    strFail = "Unknown error!";
    if (!HasWallets()) { strFail = "No active wallet!"; return false; }
    LOCK2(cs_main, cs_wallet);
    CSwapRecord r;
    if (!OpenSwapRecord(hashLock, r, strFail)) return false;
    // Posting s discharges the holder's notes. From the holder's own wallet that is right only once the holder has
    // claimed the tokens on Ethereum (which reveals s there anyway); before that it gives the notes up for nothing.
    bool fHolder = false, fHouse = false;
    SwapWalletRoles(*this, hashLock, r, fHolder, fHouse);
    if (fHolder && !fHouse && !fClaimed) {
        strFail = "This is the swap's holder's wallet: swapdone settles the swap as delivered and your notes are gone. "
                  "Claim the tokens on Ethereum first; then, if you still want to post s yourself, run swapdone with "
                  "claimed=true. Normally the house posts s.";
        return false;
    }
    uint256 hashCheck;
    CSHA256().Write(vchPreimage.data(), vchPreimage.size()).Finalize(hashCheck.begin());
    if (hashCheck != hashLock) { strFail = "sha256(preimage) is not the hash lock"; return false; }
    NoteSwapDone d;
    d.nHouseID = r.nHouseID;
    d.hashLock = hashLock;
    d.vchPreimage = vchPreimage;
    return SendSwapPayload(this, strFail, txidOut, NOTE_OP_SWAP_DONE, SerNotePayload(d), nFee);
}

bool CWallet::SwapPay(std::string& strFail, uint256& txidOut, const uint256& hashLock, const CAmount& nFee, CAmount& amountPaidOut)
{
    strFail = "Unknown error!";
    if (!HasWallets()) { strFail = "No active wallet!"; return false; }
    LOCK2(cs_main, cs_wallet);
    CSwapRecord r;
    if (!OpenSwapRecord(hashLock, r, strFail)) return false;
    // SWAP_PAY pays the holder and closes the swap. From the holder's own wallet it pays the holder with the
    // holder's coins and wipes the house's debt, so it is refused there. Anyone else may pay (the house, a guarantor).
    bool fHolder = false, fHouse = false;
    SwapWalletRoles(*this, hashLock, r, fHolder, fHouse);
    if (fHolder && !fHouse) {
        strFail = "This is the swap's holder's wallet: swappay would pay you with your own coins and close the swap, "
                  "wiping what the house owes. The house runs swappay. If it doesn't pay, protest (swapprotest); if it "
                  "fails, claim from its escrow (swapclaim).";
        return false;
    }
    uint64_t nBid = 0, nAsk = 0;
    if (!HouseRateForChecks(ReadView::SoFar, r.nHouseID, chainActive.Height() + 1, nBid, nAsk) || nBid == 0) { strFail = "The house has no rate in effect"; return false; }
    CChainClock clock;
    if (!ChainClockForChecks(ReadView::SoFar, clock)) { strFail = "No chain clock"; return false; }
    const uint64_t nRate = SwapPayRate(r, SwapBidAtDeadlineForChecks(ReadView::SoFar, r, (uint32_t)chainActive.Height() + 1), clock.nActiveTime);
    amountPaidOut = (CAmount)std::min<unsigned __int128>(((unsigned __int128)r.nUnits * nRate + 999) / 1000, (unsigned __int128)MAX_MONEY);
    NoteSwapPay p;
    p.nHouseID = r.nHouseID;
    p.hashLock = hashLock;
    p.nRateNamed = nBid;
    p.fWasProtested = r.nStatus == SWAP_PROTESTED ? 1 : 0;
    const CScript scriptPayout(r.vchPayoutScript.begin(), r.vchPayoutScript.end());
    return SendSwapPayload(this, strFail, txidOut, NOTE_OP_SWAP_PAY, SerNotePayload(p), nFee, {CTxOut(amountPaidOut, scriptPayout)});
}

bool CWallet::SwapProtest(std::string& strFail, uint256& txidOut, const uint256& hashLock, const CAmount& nFee)
{
    strFail = "Unknown error!";
    if (!HasWallets()) { strFail = "No active wallet!"; return false; }
    LOCK2(cs_main, cs_wallet);
    CSwapRecord r;
    if (!OpenSwapRecord(hashLock, r, strFail)) return false;
    if (r.nStatus == SWAP_PROTESTED) { strFail = "The swap is already protested"; return false; }
    CHouse house;
    if (!phousetree->GetHouse(r.nHouseID, house)) { strFail = "Unknown house"; return false; }
    NoteSwapProtest pro;
    pro.nHouseID = r.nHouseID;
    pro.hashLock = hashLock;
    pro.nPrevProtestOpen = house.nProtestOpen;
    pro.nPrevProtestHeight = house.nProtestHeight;
    pro.nPrevProtestDemandHeight = house.nProtestDemandHeight;
    return SendSwapPayload(this, strFail, txidOut, NOTE_OP_SWAP_PROTEST, SerNotePayload(pro), nFee);
}

bool CWallet::SwapExpire(std::string& strFail, uint256& txidOut, const uint256& hashLock, const CAmount& nFee)
{
    strFail = "Unknown error!";
    if (!HasWallets()) { strFail = "No active wallet!"; return false; }
    LOCK2(cs_main, cs_wallet);
    CSwapRecord r;
    if (!OpenSwapRecord(hashLock, r, strFail)) return false;
    uint64_t nBid = 0, nAsk = 0;
    if (!HouseRateForChecks(ReadView::SoFar, r.nHouseID, chainActive.Height() + 1, nBid, nAsk) || nBid == 0) { strFail = "The house has no rate in effect"; return false; }
    NoteSwapExpire e;
    e.nHouseID = r.nHouseID;
    e.hashLock = hashLock;
    e.nRateNamed = nBid;
    return SendSwapPayload(this, strFail, txidOut, NOTE_OP_SWAP_EXPIRE, SerNotePayload(e), nFee);
}

bool CWallet::SwapClaimFromEscrow(std::string& strFail, uint256& txidOut, const uint256& hashLock, const CAmount& nFee,
                                  CAmount& amountPaidOut, bool fClearBills)
{
    strFail = "Unknown error!";
    if (!HasWallets()) { strFail = "No active wallet!"; return false; }
    LOCK2(cs_main, cs_wallet);
    CSwapRecord r;
    if (!SwapRecordForChecks(ReadView::SoFar, hashLock, r)) { strFail = "Unknown swap"; return false; }
    CHouse house;
    if (!phousetree->GetHouse(r.nHouseID, house)) { strFail = "Unknown house"; return false; }
    const int nNext = chainActive.Height() + 1;
    if (HouseEffectiveStatus(house, nNext) != HOUSE_STATUS_INSOLVENT) { strFail = "The house has not failed"; return false; }
    if (!HousePayoutReady(this, house, nNext, nFee, strFail, fClearBills))
        return false;
    uint64_t nUnits = 0;
    if (r.Open())
        nUnits = r.nUnits;
    else if (r.nStatus == SWAP_PAID && r.nShortfallMg > 0)
        nUnits = r.nShortfallMg;   // consensus checks the lapse
    else { strFail = "This swap has nothing to claim (done, claimed, or paid in full)"; return false; }

    LOCK(mempool.cs);
    CCoinsViewMemPool viewMempool(pcoinsTip.get(), mempool);
    std::vector<COutPoint> vEscrowOutpoints;
    for (const HousePartner& p : house.vPartner)
        vEscrowOutpoints.insert(vEscrowOutpoints.end(), p.vOutPledge.begin(), p.vOutPledge.end());
    { const std::vector<COutPoint> vList = house.EscrowListLoad(HOUSE_ESCROW_LIST_CHANGE); vEscrowOutpoints.insert(vEscrowOutpoints.end(), vList.begin(), vList.end()); }
    { const std::vector<COutPoint> vList = house.EscrowListLoad(HOUSE_ESCROW_LIST_RESERVE); vEscrowOutpoints.insert(vEscrowOutpoints.end(), vList.begin(), vList.end()); }
    CAmount amountPot = house.amountInsolventPot;
    std::vector<std::pair<COutPoint, CAmount>> vEscrowAll;
    CAmount amountLive = 0;
    for (const COutPoint& out : vEscrowOutpoints) {
        Coin coin;
        if (viewMempool.GetCoin(out, coin) && !coin.IsSpent() && coin.fHouseEscrow) {
            vEscrowAll.push_back(std::make_pair(out, coin.out.nValue));
            amountLive += coin.out.nValue;
        }
    }
    if (house.status != HOUSE_STATUS_INSOLVENT)
        amountPot = amountLive;
    uint64_t nSnapPrice = 0, nSnapGold = 0;
    if (!WalletClaimSnapshot(house, nSnapPrice, nSnapGold, strFail))
        return false;
    const CAmount amountEntitlement = ClaimSatsEntitlement(nUnits, 0, amountPot, WalletSnapshotUnits(house), nSnapPrice);
    std::sort(vEscrowAll.begin(), vEscrowAll.end(),
        [](const std::pair<COutPoint, CAmount>& a, const std::pair<COutPoint, CAmount>& b) { return a.second > b.second; });
    std::vector<COutPoint> vEscrowSpend;
    CAmount amountEscrowIn = 0;
    for (const auto& e : vEscrowAll) {
        if (amountEscrowIn >= amountEntitlement && !vEscrowSpend.empty())
            break;
        vEscrowSpend.push_back(e.first);
        amountEscrowIn += e.second;
    }
    if (vEscrowSpend.empty() || amountEscrowIn < amountEntitlement) { strFail = "The escrow pot no longer covers it"; return false; }
    {   // at a full change list, one listed coin among the inputs makes room for the change
        std::pair<COutPoint, CAmount> extra;
        if (WalletChangeListCure(house, chainActive.Height() + 1, amountEscrowIn - amountEntitlement, vEscrowAll,
                                 vEscrowSpend, extra)) {
            vEscrowSpend.push_back(extra.first);
            amountEscrowIn += extra.second;
        }
    }
    const CAmount amountEscrowChange = amountEscrowIn - amountEntitlement;

    NoteSwapClaim c;
    c.nHouseID = r.nHouseID;
    c.hashLock = hashLock;
    c.fEscrowChange = amountEscrowChange > 0 ? 1 : 0;
    CMutableTransaction mtx;
    mtx.nVersion = TRANSACTION_NOTE_VERSION;
    mtx.nNoteOp = NOTE_OP_SWAP_CLAIM;
    for (const COutPoint& out : vEscrowSpend)
        mtx.vin.push_back(CTxIn(out));
    const CScript scriptPayout(r.vchPayoutScript.begin(), r.vchPayoutScript.end());
    mtx.vout.push_back(CTxOut(amountEntitlement, scriptPayout));
    if (c.fEscrowChange)
        mtx.vout.push_back(CTxOut(amountEscrowChange, HouseEscrowScript(house.houseID)));
    amountPaidOut = amountEntitlement;
    return SendFundedNoteOp(strFail, txidOut, mtx, amountEscrowIn, nFee, [&](CMutableTransaction& m, std::string&) {
        m.vchNotePayload = SerNotePayload(c);
        return true;
    });
}
