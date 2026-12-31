// Copyright (c) 2017-2020 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <sidechain.h>

#include <clientversion.h>
#include <core_io.h>
#include <base58.h>
#include <bech32.h>
#include <script/standard.h>
#include <hash.h>
#include <mainchainaddress.h>
#include <policy/corepolicy.h>
#include <policy/feerate.h>
#include <policy/policy.h>
#include <streams.h>
#include <utilmoneystr.h>
#include <utilstrencodings.h>

#include <algorithm>
#include <memory>
#include <sstream>

const uint32_t nType = 1;
const uint32_t nVersion = 1;

uint256 SidechainObj::GetHash(void) const
{
    uint256 ret;
    if (sidechainop == DB_SIDECHAIN_WITHDRAWAL_OP)
        ret = SerializeHash(*(SidechainWithdrawal *) this);
    else
    if (sidechainop == DB_SIDECHAIN_WITHDRAWAL_BUNDLE_OP)
        ret = SerializeHash(*(SidechainWithdrawalBundle *) this);
    else
    if (sidechainop == DB_SIDECHAIN_DEPOSIT_OP)
        ret = SerializeHash(*(SidechainDeposit *) this);

    return ret;
}

std::string SidechainObj::ToString(void) const
{
    std::stringstream str;
    str << "sidechainop=" << sidechainop << std::endl;
    return str.str();
}

std::string SidechainWithdrawal::ToString() const
{
    std::stringstream str;
    str << "sidechainop=" << sidechainop << std::endl;
    str << "nSidechain=" << std::to_string(nSidechain) << std::endl;
    str << "destination=" << strDestination << std::endl;
    str << "amount=" << FormatMoney(amount) << std::endl;
    str << "mainchainFee=" << FormatMoney(mainchainFee) << std::endl;
    str << "status=" << GetStatusStr() << std::endl;
    str << "hashBlindTx=" << hashBlindTx.ToString() << std::endl;
    return str.str();
}

std::string SidechainWithdrawal::GetStatusStr(void) const
{
    if (status == WITHDRAWAL_UNSPENT) {
        return "Unspent";
    }
    else
    if (status == WITHDRAWAL_IN_BUNDLE) {
        return "Pending - in WithdrawalBundle";
    }
    else
    if (status == WITHDRAWAL_SPENT) {
        return "Spent";
    }
    return "Unknown";
}

std::string SidechainWithdrawalBundle::ToString() const
{
    std::stringstream str;
    str << "sidechainop=" << sidechainop << std::endl;
    str << "nSidechain=" << std::to_string(nSidechain) << std::endl;
    str << "tx=" << CTransaction(tx).ToString() << std::endl;
    str << "status=" << GetStatusStr() << std::endl;
    return str.str();
}

std::string SidechainWithdrawalBundle::GetStatusStr(void) const
{
    if (status == WITHDRAWAL_BUNDLE_CREATED) {
        return "Created";
    }
    else
    if (status == WITHDRAWAL_BUNDLE_FAILED) {
        return "Failed";
    }
    else
    if (status == WITHDRAWAL_BUNDLE_SPENT) {
        return "Spent";
    }
    return "Unknown";
}

std::string SidechainDeposit::ToString() const
{
    std::stringstream str;
    str << "sidechainop=" << sidechainop << std::endl;
    str << "nSidechain=" << std::to_string(nSidechain) << std::endl;
    str << "strDest=" << strDest << std::endl;
    str << "payout=" << FormatMoney(amtUserPayout) << std::endl;
    str << "mainchaintxid=" << dtx.GetHash().ToString() << std::endl;
    str << "nBurnIndex=" << std::to_string(nBurnIndex) << std::endl;
    str << "nTx=" << std::to_string(nTx) << std::endl;
    str << "hashMainchainBlock=" << hashMainchainBlock.ToString() << std::endl;
    str << "inputs:\n";
    for (const CTxIn& in : dtx.vin) {
        str << in.prevout.ToString() << std::endl;
    }
    return str.str();
}

SidechainObj* ParseSidechainObj(const std::vector<unsigned char>& vch)
{
    if (vch.size() == 0)
        return NULL;

    const char *vch0 = (const char *) &vch.begin()[0];
    CDataStream ds(vch0, vch0+vch.size(), SER_DISK, CLIENT_VERSION);

    // Unserialize can throw on a malformed/truncated payload. These objects are
    // heap-allocated before the throw, and this function is reached pre-cost from
    // an unauthenticated peer's OP_RETURN at ATMP (validation.cpp), so an
    // un-freed throw is a repeatable, unbanned memory leak. Fail closed instead:
    // delete and return NULL, which every caller already treats as "reject".
    if (*vch0 == DB_SIDECHAIN_WITHDRAWAL_OP) {
        SidechainWithdrawal *obj = new SidechainWithdrawal;
        try {
            obj->Unserialize(ds);
        } catch (const std::exception&) {
            delete obj;
            return NULL;
        }
        return obj;
    }
    else
    if (*vch0 == DB_SIDECHAIN_WITHDRAWAL_BUNDLE_OP) {
        SidechainWithdrawalBundle *obj = new SidechainWithdrawalBundle;
        try {
            obj->Unserialize(ds);
        } catch (const std::exception&) {
            delete obj;
            return NULL;
        }
        return obj;
    }
    else
    if (*vch0 == DB_SIDECHAIN_DEPOSIT_OP) {
        SidechainDeposit *obj = new SidechainDeposit;
        try {
            obj->Unserialize(ds);
        } catch (const std::exception&) {
            delete obj;
            return NULL;
        }
        return obj;
    }

    return NULL;
}

struct CompareMainchainFee
{
    bool operator()(const SidechainWithdrawal& a, const SidechainWithdrawal& b) const
    {
        // TOTAL ORDER. mainchainFee is user-chosen, so ties are the common
        // case; an unstable std::sort would leave tied elements in libstdc++/libc++
        // order, which differs between the Linux and macOS binaries -> the bundle
        // payout order would diverge -> the exact-tx replication check
        // (validation.cpp) would reject across platforms = chain split. Tie-break on
        // GetID() (a hash, platform-identical and unique per row) so the order is
        // deterministic regardless of standard library or sort algorithm.
        if (a.mainchainFee != b.mainchainFee)
            return a.mainchainFee > b.mainchainFee;
        return a.GetID() < b.GetID();
    }
};

void SortWithdrawalByFee(std::vector<SidechainWithdrawal>& vWT)
{
    std::sort(vWT.begin(), vWT.end(), CompareMainchainFee());
}

struct CompareWithdrawalBundleHeight
{
    bool operator()(const SidechainWithdrawalBundle& a, const SidechainWithdrawalBundle& b) const
    {
        return a.nHeight > b.nHeight;
    }
};

void SortWithdrawalBundleByHeight(std::vector<SidechainWithdrawalBundle>& vWithdrawalBundle)
{
    std::sort(vWithdrawalBundle.begin(), vWithdrawalBundle.end(), CompareWithdrawalBundleHeight());
}

void SelectUnspentWithdrawal(std::vector<SidechainWithdrawal>& vWT)
{
    vWT.erase(std::remove_if(vWT.begin(), vWT.end(),[](const SidechainWithdrawal& wt)
                {return wt.status != WITHDRAWAL_UNSPENT;}), vWT.end());
}

CScript SidechainObj::GetScript(void) const
{
    CDataStream ds (SER_DISK, CLIENT_VERSION);
    if (sidechainop == DB_SIDECHAIN_WITHDRAWAL_OP)
        ((SidechainWithdrawal *) this)->Serialize(ds);
    else
    if (sidechainop == DB_SIDECHAIN_WITHDRAWAL_BUNDLE_OP)
        ((SidechainWithdrawalBundle *) this)->Serialize(ds);
    else
    if (sidechainop == DB_SIDECHAIN_DEPOSIT_OP)
        ((SidechainDeposit *) this)->Serialize(ds);

    CScript scriptPubKey;

    std::vector<unsigned char> vch(ds.begin(), ds.end());

    // Add script header
    scriptPubKey.resize(5 + vch.size());
    scriptPubKey[0] = OP_RETURN;
    scriptPubKey[1] = 0xAC;
    scriptPubKey[2] = 0xDC;
    scriptPubKey[3] = 0xF6;
    scriptPubKey[4] = 0x6F;

    // Add vch (serialization)
    memcpy(&scriptPubKey[5], vch.data(), vch.size());

    return scriptPubKey;
}

std::string GenerateDepositAddress(const std::string& strDestIn)
{
    std::string strDepositAddress = "";

    // Append sidechain number
    strDepositAddress += "s";
    strDepositAddress += std::to_string(THIS_SIDECHAIN);
    strDepositAddress += "_";

    // Append destination
    strDepositAddress += strDestIn;
    strDepositAddress += "_";

    // Generate checksum
    std::vector<unsigned char> vch;
    vch.resize(CSHA256::OUTPUT_SIZE);
    CSHA256().Write((unsigned char*)&strDepositAddress[0], strDepositAddress.size()).Finalize(&vch[0]);
    std::string strHash = HexStr(vch.begin(), vch.end());

    // Append checksum (first 6 letters of SHA-256 hash hex)

    strDepositAddress += strHash.substr(0, 6);

    return strDepositAddress;
}

bool ParseDepositAddress(const std::string& strAddressIn, std::string& strAddressOut, unsigned int& nSidechainOut)
{
    if (strAddressIn.empty())
        return false;

    // First character should be 's'
    if (strAddressIn.front() != 's')
        return false;

    unsigned int delim1 = strAddressIn.find_first_of("_") + 1;
    unsigned int delim2 = strAddressIn.find_last_of("_");

    if (delim1 == std::string::npos || delim2 == std::string::npos)
        return false;
    if (delim1 >= strAddressIn.size() || delim2 + 1 >= strAddressIn.size())
        return false;

    std::string strSidechain = strAddressIn.substr(1, delim1);
    if (strSidechain.empty())
        return false;

    // Get sidechain number
    try {
        nSidechainOut = std::stoul(strSidechain);
    } catch (...) {
        return false;
    }

    // Check sidechain number is within range
    if (nSidechainOut > 255)
        return false;

    // Get substring without prefix or suffix
    strAddressOut = strAddressIn.substr(delim1, delim2 - delim1);
    if (strAddressOut.empty())
        return false;

    // Get substring without checksum (for generating our checksum)
    std::string strNoCheck = strAddressIn.substr(0, delim2 + 1);
    if (strNoCheck.empty())
        return false;

    // Generate checksum (first 6 bytes of SHA-256 hash)
    std::vector<unsigned char> vch;
    vch.resize(CSHA256::OUTPUT_SIZE);
    CSHA256().Write((unsigned char*)&strNoCheck[0], strNoCheck.size()).Finalize(&vch[0]);
    std::string strHash = HexStr(vch.begin(), vch.end());

    if (strHash.size() != 64)
        return false;

    // Get checksum from address string
    std::string strCheck = strAddressIn.substr(delim2 + 1, strAddressIn.size());
    if (strCheck.size() != 6)
        return false;

    // Compare address checksum with our checksum
    if (strCheck != strHash.substr(0, 6))
        return false;

    return true;
}

bool GetDepositAddressFromL1Tx(const CMutableTransaction& tx, uint32_t nBurnIndex, std::string& strAddressOut)
{
    if ((uint64_t)nBurnIndex + 1 >= tx.vout.size())
        return false;
    const CScript& script = tx.vout[nBurnIndex + 1].scriptPubKey;
    CScript::const_iterator pc = script.begin();
    opcodetype opcode;
    std::vector<unsigned char> vch;
    if (!script.GetOp(pc, opcode) || opcode != OP_RETURN)
        return false;
    // A data push: OP_0 (empty), OP_PUSHBYTES_1..75 or OP_PUSHDATA1/2/4. GetOp
    // fails on a push that runs past the end, as the enforcer's parser does.
    if (!script.GetOp(pc, opcode, vch) || opcode > OP_PUSHDATA4)
        return false;
    if (pc != script.end())
        return false;
    strAddressOut.assign(vch.begin(), vch.end());
    return true;
}

bool ParseFullDepositAddress(const std::string& strDest, std::string& strAddressOut)
{
    // Consensus code (GetDepositPayoutOutput), so one exact grammar and nothing
    // looser: "s130_" + address + "_" + the first 6 lowercase hex characters of
    // SHA256("s130_" + address + "_"), exactly what GenerateDepositAddress
    // makes. ParseDepositAddress (RPC only) also accepts "s0130_", "s+130_" and
    // other slots, and must not be used here.
    const std::string strPrefix = "s" + std::to_string(THIS_SIDECHAIN) + "_";
    const size_t nCheck = 6;
    if (strDest.size() < strPrefix.size() + 1 + 1 + nCheck)
        return false;
    if (strDest.compare(0, strPrefix.size(), strPrefix) != 0)
        return false;
    const size_t nSep = strDest.size() - nCheck - 1;
    if (strDest[nSep] != '_')
        return false;

    const std::string strAddress = strDest.substr(strPrefix.size(), nSep - strPrefix.size());
    if (strAddress.empty() || strAddress.find('_') != std::string::npos)
        return false;
    // Only an address in its one canonical spelling: base58 decoding skips
    // spaces, so " X..." would otherwise pass.
    const CTxDestination dest = DecodeDestination(strAddress);
    if (!IsValidDestination(dest) || EncodeDestination(dest) != strAddress)
        return false;

    std::vector<unsigned char> vch(CSHA256::OUTPUT_SIZE);
    CSHA256().Write((const unsigned char*)strDest.data(), nSep + 1).Finalize(vch.data());
    if (strDest.compare(nSep + 1, nCheck, HexStr(vch.begin(), vch.end()).substr(0, nCheck)) != 0)
        return false;

    strAddressOut = strAddress;
    return true;
}

bool GetDepositPayoutOutput(const SidechainDeposit& deposit, CTxOut& out)
{
    // Withdrawal-bundle change return: recorded in the DB, paid to nobody.
    if (deposit.strDest == SIDECHAIN_WITHDRAWAL_BUNDLE_RETURN_DEST)
        return false;

    // Nothing left after the deposit fee. Note the comparison is strict: a
    // payout EQUAL to the fee would leave a zero-value output, which is not
    // worth creating. Builder and validator both ask here, so neither demands
    // an output for dust the other skips.
    if (deposit.amtUserPayout <= SIDECHAIN_DEPOSIT_FEE)
        return false;

    // strDest is depositor-chosen data carried up from the L1 transaction, so
    // it is untrusted input and may be anything at all. An undecodable
    // destination is a user error, not a reason to stop the chain: the deposit
    // is recorded and the value simply stays burned on the mainchain.
    //
    // The full deposit address s130_<address>_<checksum> pays <address>. It
    // is what getdepositaddress returns, and the enforcer writes whatever
    // string it is given into the OP_RETURN, so a depositor may pass it on
    // unchanged.
    std::string strAddress;
    if (!ParseFullDepositAddress(deposit.strDest, strAddress))
        strAddress = deposit.strDest;
    const CTxDestination dest = DecodeDestination(strAddress);
    if (!IsValidDestination(dest))
        return false;

    out = CTxOut(deposit.amtUserPayout - SIDECHAIN_DEPOSIT_FEE,
                 GetScriptForDestination(dest));
    return true;
}

bool ClaimDepositPayoutOutput(const CTxOut& required,
                              const std::vector<CTxOut>& vout,
                              std::set<size_t>& setClaimed)
{
    for (size_t i = 0; i < vout.size(); i++) {
        // Skip outputs an earlier deposit in this block already claimed:
        // without this one output would settle every identical debt and the
        // miner would keep the rest.
        if (setClaimed.count(i))
            continue;
        if (vout[i] == required) {
            setClaimed.insert(i);
            return true;
        }
    }
    return false;
}

CoinbasePayoutIndex::CoinbasePayoutIndex(const std::vector<CTxOut>& vout)
{
    for (size_t i = 0; i < vout.size(); i++)
        m_free[std::make_pair(vout[i].nValue, vout[i].scriptPubKey)].push_back(i);
}

bool CoinbasePayoutIndex::Claim(const CTxOut& required, std::set<size_t>& setClaimed)
{
    const auto it = m_free.find(std::make_pair(required.nValue, required.scriptPubKey));
    if (it == m_free.end())
        return false;
    std::deque<size_t>& q = it->second;
    while (!q.empty() && setClaimed.count(q.front()))   // claimed another way (index 0, a caller's own claim)
        q.pop_front();
    if (q.empty())
        return false;
    setClaimed.insert(q.front());
    q.pop_front();
    return true;
}

bool CheckWithdrawalPayable(const SidechainWithdrawal& withdrawal, std::string& strReason)
{
    if (!(withdrawal.amount > 0 && withdrawal.mainchainFee > 0 && withdrawal.amount > withdrawal.mainchainFee)) {
        strReason = "withdrawal payout must be positive";
        return false;
    }
    const CScript scriptPayout = MainchainPayoutScriptAnyFamily(withdrawal.strDestination);
    if (scriptPayout.empty()) {
        strReason = "withdrawal destination does not decode to a mainchain script";
        return false;
    }
    txnouttype whichType;
    std::string strStandard;
    if (!CoreIsStandard(scriptPayout, whichType, strStandard) || whichType == TX_NULL_DATA) {
        strReason = "withdrawal destination is not a standard mainchain script";
        return false;
    }
    if (CoreIsDust(CTxOut(withdrawal.amount - withdrawal.mainchainFee, scriptPayout), CFeeRate(DUST_RELAY_TX_FEE))) {
        strReason = "withdrawal payout is below the mainchain dust threshold";
        return false;
    }
    return true;
}

bool WithdrawalAddressCanonical(const std::string& str)
{
    if (str.empty())
        return true;   // nothing to encode
    if (str.size() > MAX_WITHDRAWAL_ADDRESS_BYTES)
        return false;
    // base58check: the base58 bytes end in the checksum of the rest, and encode back to str (DecodeBase58Check is
    // inline in base58.cpp only)
    std::vector<unsigned char> vch;
    if (DecodeBase58(str, vch) && vch.size() >= 4 && EncodeBase58(vch) == str) {
        const uint256 hash = Hash(vch.begin(), vch.end() - 4);
        if (memcmp(hash.begin(), &vch[vch.size() - 4], 4) == 0)
            return true;
    }
    const bech32::DecodeResult dec = bech32::DecodeEx(str);
    if (dec.encoding == bech32::Encoding::BECH32)
        return bech32::Encode(dec.hrp, dec.data) == str;
    if (dec.encoding == bech32::Encoding::BECH32M)
        return bech32::EncodeM(dec.hrp, dec.data) == str;
    return false;
}

bool TxWithdrawalAddressesCanonical(const CTransaction& tx, std::string& strReject)
{
    for (const CTxOut& txout : tx.vout) {
        std::vector<unsigned char> vch;
        if (!txout.scriptPubKey.IsSidechainObj(vch))
            continue;
        std::unique_ptr<SidechainObj> obj(ParseSidechainObj(vch));
        if (!obj || obj->sidechainop != DB_SIDECHAIN_WITHDRAWAL_OP)
            continue;
        const SidechainWithdrawal* withdrawal = dynamic_cast<const SidechainWithdrawal*>(obj.get());
        if (withdrawal && !(WithdrawalAddressCanonical(withdrawal->strDestination) &&
                            WithdrawalAddressCanonical(withdrawal->strRefundDestination))) {
            strReject = "bad-withdrawal-address-encoding";
            return false;
        }
    }
    return true;
}

bool WithdrawalGuardActive(int nHeight, int nGuardHeight)
{
    return nHeight >= nGuardHeight;
}

bool TxHasUnpayableWithdrawal(const CTransaction& tx, std::string& strReason)
{
    for (const CTxOut& txout : tx.vout) {
        std::vector<unsigned char> vch;
        if (!txout.scriptPubKey.IsSidechainObj(vch))
            continue;
        std::unique_ptr<SidechainObj> obj(ParseSidechainObj(vch));
        if (!obj || obj->sidechainop != DB_SIDECHAIN_WITHDRAWAL_OP)
            continue;
        const SidechainWithdrawal* withdrawal = dynamic_cast<const SidechainWithdrawal*>(obj.get());
        if (withdrawal && !CheckWithdrawalPayable(*withdrawal, strReason))
            return true;
    }
    return false;
}

void GetTxWithdrawalIDs(const CTransaction& tx, std::vector<uint256>& vID)
{
    vID.clear();
    for (const CTxOut& txout : tx.vout) {
        std::vector<unsigned char> vch;
        if (!txout.scriptPubKey.IsSidechainObj(vch))
            continue;
        std::unique_ptr<SidechainObj> obj(ParseSidechainObj(vch));
        if (!obj || obj->sidechainop != DB_SIDECHAIN_WITHDRAWAL_OP)
            continue;
        const SidechainWithdrawal* withdrawal = dynamic_cast<const SidechainWithdrawal*>(obj.get());
        if (withdrawal)
            vID.push_back(withdrawal->GetID());
    }
}

bool ClaimWithdrawalBurn(const SidechainWithdrawal& withdrawal,
                         const std::vector<CTxOut>& vout,
                         std::set<size_t>& setClaimed)
{
    // The amount/fee validity is a property of the withdrawal, not of any
    // particular output - if it fails, no output can back it.
    if (!(withdrawal.amount > 0 && withdrawal.mainchainFee > 0
            && withdrawal.amount > withdrawal.mainchainFee))
        return false;

    for (size_t i = 0; i < vout.size(); i++) {
        // Skip a burn an earlier withdrawal in this tx already claimed: without
        // this one OP_RETURN would back every identical-amount withdrawal row
        // and each would be paid, minting/draining the rest.
        if (setClaimed.count(i))
            continue;
        const CTxOut& o = vout[i];
        if (o.scriptPubKey.size() && o.scriptPubKey[0] == OP_RETURN
                && o.nValue == withdrawal.amount) {
            setClaimed.insert(i);
            return true;
        }
    }
    return false;
}
