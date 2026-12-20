// Copyright (c) 2026 The FreeBank developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <token.h>
#include <issued.h>   // CreditTxSigHash
#include <house.h>   // HashNetworkTag

#include <crypto/sha256.h>
#include <hash.h>
#include <consensus/consensus.h>   // WITNESS_SCALE_FACTOR
#include <primitives/transaction.h>
#include <script/script.h>
#include <serialize.h>

#include <string.h>

bool CTokenKeyset::KeyFor(uint64_t nAmount, CPubKey& key) const
{
    if (nAmount == 0 || (nAmount & (nAmount - 1)) != 0)
        return false;
    uint8_t nExp = 0;
    while ((1ULL << nExp) != nAmount)
        nExp++;
    for (const TokenKey& k : vKey) {
        if (k.nExp == nExp) {
            key = CPubKey(k.vchPubKey.begin(), k.vchPubKey.end());
            return true;
        }
    }
    return false;
}

uint64_t TokenKeysetID(const std::vector<TokenKey>& vKey)
{
    // NUT-02 (v1 ids): sort the keys by amount (the payload is already strictly ascending), concatenate the compressed
    // keys, SHA256, keep the first 7 bytes behind a 0x00 version byte.
    CSHA256 h;
    for (const TokenKey& k : vKey)
        h.Write(k.vchPubKey.data(), k.vchPubKey.size());
    unsigned char out[CSHA256::OUTPUT_SIZE];
    h.Finalize(out);
    uint64_t id = 0;
    for (int i = 0; i < 7; i++)
        id = (id << 8) | out[i];
    return id;   // the top byte is the version, 0x00
}

uint256 TokenYID(const CPubKey& Y)
{
    uint256 y;
    if (Y.size() == CPubKey::COMPRESSED_PUBLIC_KEY_SIZE)
        memcpy(y.begin(), Y.begin() + 1, 32);
    return y;
}

CPubKey TokenYPoint(const uint256& y)
{
    unsigned char buf[33];
    buf[0] = 0x02;
    memcpy(buf + 1, y.begin(), 32);
    return CPubKey(buf, buf + sizeof(buf));
}

uint256 TokenKeysetSigHash(const CTransaction& tx, const uint256& houseID)
{
    // The whole transaction except the signatures (CreditTxSigHash).
    return CreditTxSigHash(tx, "FreeBankToken/keyset", houseID);   // D-2026-11-27-2 (1): binds the house's permanent id
}

uint256 TokenPostSigHash(const CTransaction& tx)
{
    // The whole transaction except the signatures (CreditTxSigHash).
    return CreditTxSigHash(tx, "FreeBankToken/post");
}

uint256 TokenClaimSigHash(uint32_t nHouseID, const uint256& y, const std::vector<unsigned char>& vchPayoutScript,
                          uint16_t nFeeBps, const std::vector<unsigned char>& vchRelayerScript)
{
    CHashWriter ss(SER_GETHASH, 0);
    ss << std::string("FreeBankToken/claim");
    HashNetworkTag(ss);   // the network: a claim signed on one chain never verifies on another
    ss << nHouseID;
    ss << y;
    ss << vchPayoutScript;
    ss << nFeeBps;
    ss << vchRelayerScript;
    return ss.GetHash();
}

bool IsTokenConditionSecret(const std::vector<unsigned char>& vchSecret)
{
    // NUT-10: a well-known secret is the JSON array ["kind", {...}]. Leading whitespace is legal JSON.
    for (unsigned char c : vchSecret) {
        if (c == ' ' || c == '\t' || c == '\n' || c == '\r')
            continue;
        return c == '[';
    }
    return false;
}

uint64_t TokenClaimUnits(uint64_t nAmount, uint64_t nBase, uint64_t nClaimed)
{
    if (nClaimed <= nBase)
        return nAmount;
    return (uint64_t)(((unsigned __int128)nAmount * nBase) / nClaimed);
}

CAmount TokenRelayerFee(const CAmount& amountEntitlement, uint16_t nFeeBps)
{
    if (amountEntitlement <= 0 || nFeeBps == 0)
        return 0;
    return (CAmount)(((__int128)amountEntitlement * nFeeBps) / TOKEN_FEE_BPS_MAX);
}

CAmount ConsensusDustFloor(const CScript& script)
{
    // policy.cpp's GetDustThreshold at 3,000 sat/kB, written out so a policy change can't move a consensus rule
    if (script.IsUnspendable())
        return 0;
    size_t nSize = ::GetSerializeSize(CTxOut(0, script), SER_DISK, 0);
    int nWitnessVersion = 0;
    std::vector<unsigned char> vchWitnessProgram;
    if (script.IsWitnessProgram(nWitnessVersion, vchWitnessProgram))
        nSize += 32 + 4 + 1 + (107 / WITNESS_SCALE_FACTOR) + 4;
    else
        nSize += 32 + 4 + 1 + 107 + 4;
    return (CAmount)(3 * nSize);
}

void TokenCollectSplit(const CAmount& amountEntitlement, uint16_t nFeeBps, const CScript& scriptRelayer,
                       CAmount& amountPay, CAmount& amountFee)
{
    amountFee = TokenRelayerFee(amountEntitlement, nFeeBps);
    if (amountFee > 0 && amountFee < ConsensusDustFloor(scriptRelayer))
        amountFee = 0;   // folds into the payout
    amountPay = amountEntitlement - amountFee;
}
