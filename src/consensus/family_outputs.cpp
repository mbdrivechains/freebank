// Copyright (c) 2026 The FreeBank developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <consensus/family_outputs.h>

#include <asset.h>
#include <bill.h>
#include <coins.h>
#include <consensus_ops.h>
#include <house.h>
#include <issued.h>
#include <note.h>
#include <pool.h>
#include <primitives/transaction.h>
#include <script/script.h>

#include <atomic>

static std::atomic<uint64_t> g_nFamilyOutputTagPasses{0};
static std::atomic<uint64_t> g_nFamilyOutputTagChecks{0};

bool IsFreeBankFamilyScript(const CScript& script)
{
    return IsHouseEscrowScript(script) || IsBillEscrowScript(script) || IsNotePreAuthScript(script) ||
           IsPoolEscrowScript(script) || IsTokenPoolScript(script);
}

/** AddCoins of tx alone on scratch, with placeholder dense ids for the ones connect assigns. */
static void AddScratchCoins(CCoinsViewCache& scratch, const CTransaction& tx)
{
    AddCoins(scratch, tx, 1, AssetTags(), 1 /* nBillID placeholder */, 1 /* nHouseID placeholder */, false);
}

std::vector<Coin> FamilyOutputTags(const CTransaction& tx)
{
    CCoinsView viewEmpty;
    CCoinsViewCache scratch(&viewEmpty);
    AddScratchCoins(scratch, tx);
    std::vector<Coin> v;
    v.reserve(tx.vout.size());
    for (size_t i = 0; i < tx.vout.size(); i++)
        v.push_back(scratch.AccessCoin(COutPoint(tx.GetHash(), (uint32_t)i)));
    return v;
}

std::vector<Coin> FamilyOutputTagsAt(const CTransaction& tx, const std::vector<uint32_t>& vPos)
{
    return TaggedOutputCoins(tx, vPos, 1, AssetTags(), 1 /* nBillID placeholder */, 1 /* nHouseID placeholder */);
}

bool FamilyTagMatches(const CScript& script, const Coin& coin)
{
    if (IsHouseEscrowScript(script))   // == IsBillEscrowScript == IsPoolEscrowScript
        return coin.fHouseEscrow || coin.fBillEscrow || coin.fPoolEscrow;
    if (IsNotePreAuthScript(script))
        return coin.fNote || coin.fDeposit;   // demanded notes and receipts both re-issue onto pre-auth custody
    if (IsTokenPoolScript(script))
        return coin.fCustody;
    return false;
}

bool CheckFamilyOutputBytes(const CTransaction& tx, std::vector<uint32_t>& vFamily, std::string& strReject)
{
    vFamily.clear();
    if (tx.nVersion < TRANSACTION_BILL_VERSION || tx.nVersion > TRANSACTION_TOKEN_VERSION)
        return true;   // family versions only: a plain tx paying a family script stays policy's
    const bool fFundOut = GetOpRule(tx).fFundOut;
    for (size_t o = 0; o < tx.vout.size(); o++) {
        const CScript& script = tx.vout[o].scriptPubKey;
        // Nobody means to pay the fund from any other op: its coins pay only the CLOSE's and settle's pinned shares
        // (tx_verify), and policy has refused such an output all along.
        if (!fFundOut && IsMutualFundScript(script)) {
            vFamily.clear();
            strReject = "bad-txns-family-output-fund";
            return false;
        }
        if (IsFreeBankFamilyScript(script))
            vFamily.push_back((uint32_t)o);
    }
    return true;
}

bool CheckFamilyOutputCoins(const CTransaction& tx, const std::vector<uint32_t>& vFamily, const CCoinsViewCache& view,
                            std::string& strReject)
{
    g_nFamilyOutputTagChecks++;
    const uint256& txid = tx.GetHash();
    for (const uint32_t o : vFamily) {
        // Untagged (or tagged as another family), it is an anyone-can-spend coin no record holds.
        if (!FamilyTagMatches(tx.vout[o].scriptPubKey, view.AccessCoin(COutPoint(txid, o)))) {
            strReject = "bad-txns-family-output-untagged";
            return false;
        }
    }
    return true;
}

bool CheckFamilyOutputs(const CTransaction& tx, std::string& strReject)
{
    std::vector<uint32_t> vFamily;
    if (!CheckFamilyOutputBytes(tx, vFamily, strReject))
        return false;
    if (vFamily.empty())
        return true;
    g_nFamilyOutputTagPasses++;
    CCoinsView viewEmpty;
    CCoinsViewCache scratch(&viewEmpty);
    AddScratchCoins(scratch, tx);
    return CheckFamilyOutputCoins(tx, vFamily, scratch, strReject);
}

uint64_t FamilyOutputTagPasses()
{
    return g_nFamilyOutputTagPasses.load();
}

uint64_t FamilyOutputTagChecks()
{
    return g_nFamilyOutputTagChecks.load();
}
