// Copyright (c) 2026 The FreeBank developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <issued.h>

#include <asset.h>
#include <bill.h>
#include <creditbind.h>
#include <coins.h>
#include <consensus/validation.h>
#include <hash.h>
#include <deposit.h>
#include <token.h>
#include <house.h>
#include <note.h>
#include <script/standard.h>
#include <pool.h>
#include <pubkey.h>
#include <script/script.h>
#include <streams.h>
#include <version.h>

#include <map>
#include <tuple>
#include <set>

template <typename T>
bool DecodeIssuedPayload(const std::vector<unsigned char>& vch, T& payload)
{
    if (vch.size() > MAX_ISSUED_PAYLOAD)
        return false;
    try {
        CDataStream ss(vch, SER_NETWORK, PROTOCOL_VERSION);
        ss >> payload;
        if (!ss.empty())
            return false;   // trailing bytes: decode must be exact
    } catch (const std::exception&) {
        return false;
    }
    return true;
}

template bool DecodeIssuedPayload<IssuedCreate>(const std::vector<unsigned char>&, IssuedCreate&);
template bool DecodeIssuedPayload<IssuedCreateV2>(const std::vector<unsigned char>&, IssuedCreateV2&);
template bool DecodeIssuedPayload<IssuedBurnV2>(const std::vector<unsigned char>&, IssuedBurnV2&);
template bool DecodeIssuedPayload<IssuedRotateIssuer>(const std::vector<unsigned char>&, IssuedRotateIssuer&);
template bool DecodeIssuedPayload<IssuedRotateFreeze>(const std::vector<unsigned char>&, IssuedRotateFreeze&);
template bool DecodeIssuedPayload<IssuedMint>(const std::vector<unsigned char>&, IssuedMint&);
template bool DecodeIssuedPayload<IssuedBurn>(const std::vector<unsigned char>&, IssuedBurn&);
template bool DecodeIssuedPayload<IssuedFreeze>(const std::vector<unsigned char>&, IssuedFreeze&);
template bool DecodeIssuedPayload<IssuedPoolCreate>(const std::vector<unsigned char>&, IssuedPoolCreate&);
template bool DecodeIssuedPayload<IssuedPoolAdd>(const std::vector<unsigned char>&, IssuedPoolAdd&);
template bool DecodeIssuedPayload<IssuedPoolRemove>(const std::vector<unsigned char>&, IssuedPoolRemove&);
template bool DecodeIssuedPayload<IssuedPoolSwap>(const std::vector<unsigned char>&, IssuedPoolSwap&);

static const unsigned char ISSUED_POOL_TAG[4] = {'F', 'B', 'T', 'P'};

CScript TokenPoolScript(const uint256& tokenID)
{
    std::vector<unsigned char> v(ISSUED_POOL_TAG, ISSUED_POOL_TAG + 4);
    v.insert(v.end(), tokenID.begin(), tokenID.end());
    return CScript() << v << OP_DROP << OP_TRUE;
}

CScript CreationBurnScript()
{
    return CScript() << OP_RETURN << std::vector<unsigned char>{'F', 'B', 'C', 'F'};
}


bool IsTokenPoolScript(const CScript& script, uint256* pTokenID)
{
    if (script.size() != 39 || script[0] != 0x24 || script[37] != OP_DROP || script[38] != OP_TRUE)
        return false;
    if (!std::equal(ISSUED_POOL_TAG, ISSUED_POOL_TAG + 4, script.begin() + 1))
        return false;
    if (pTokenID)
        std::copy(script.begin() + 5, script.begin() + 37, pTokenID->begin());
    return true;
}

uint256 LpTokenID(const uint256& tokenID)
{
    CHashWriter ss(SER_GETHASH, 0);
    ss << std::string("FreeBank token pool LP") << tokenID;
    return ss.GetHash();
}

uint256 IssuedPoolOpToken(const CTransaction& tx)
{
    if (tx.nVersion != TRANSACTION_TOKEN_VERSION)
        return uint256();
    switch (tx.nIssuedOp) {
    case ISSUED_OP_POOL_CREATE: { IssuedPoolCreate x; return DecodeIssuedPayload(tx.vchIssuedPayload, x) ? x.tokenID : uint256(); }
    case ISSUED_OP_POOL_ADD: { IssuedPoolAdd x; return DecodeIssuedPayload(tx.vchIssuedPayload, x) ? x.tokenID : uint256(); }
    case ISSUED_OP_POOL_REMOVE: { IssuedPoolRemove x; return DecodeIssuedPayload(tx.vchIssuedPayload, x) ? x.tokenID : uint256(); }
    case ISSUED_OP_POOL_SWAP: { IssuedPoolSwap x; return DecodeIssuedPayload(tx.vchIssuedPayload, x) ? x.tokenID : uint256(); }
    }
    return uint256();
}

uint256 IssuedRotateOpToken(const CTransaction& tx)
{
    if (tx.nVersion != TRANSACTION_TOKEN_VERSION)
        return uint256();
    if (tx.nIssuedOp == ISSUED_OP_ROTATE_ISSUER) {
        IssuedRotateIssuer x;
        return DecodeIssuedPayload(tx.vchIssuedPayload, x) ? x.tokenID : uint256();
    }
    if (tx.nIssuedOp == ISSUED_OP_ROTATE_FREEZE) {
        IssuedRotateFreeze x;
        return DecodeIssuedPayload(tx.vchIssuedPayload, x) ? x.tokenID : uint256();
    }
    return uint256();
}

namespace {

bool IsCompressedKey(const std::vector<unsigned char>& vch)
{
    return vch.size() == CPubKey::COMPRESSED_PUBLIC_KEY_SIZE && CPubKey(vch).IsFullyValid();
}

/** D-2026-12-24-1: a key named in a payload signs when it is named, and only then. With a key: a signature of 1-72 bytes
 *  (strict DER's bounds are checked at the verify). With none: no signature bytes, so the payload has one form. */
bool NamedKeySigShapeOK(const std::vector<unsigned char>& vchKey, const std::vector<unsigned char>& vchSig)
{
    return vchKey.empty() ? vchSig.empty() : !vchSig.empty() && vchSig.size() <= 72;
}

/** Upstream id: 1-32 characters, a-z, 0-9 and '-'. */
bool IsValidUpstream(const std::string& str)
{
    if (str.empty() || str.size() > ISSUED_UPSTREAM_MAX)
        return false;
    for (char c : str)
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-'))
            return false;
    return true;
}

/** 1..nMax bytes of printable ASCII (0x20-0x7e), not starting or ending with a space: shown to holders as written. */
bool IsPrintableField(const std::string& str, size_t nMax)
{
    if (str.empty() || str.size() > nMax || str.front() == ' ' || str.back() == ' ')
        return false;
    for (unsigned char c : str)
        if (c < 0x20 || c > 0x7e)
            return false;
    return true;
}

bool IsAllZero(const std::vector<unsigned char>& vch)
{
    return std::all_of(vch.begin(), vch.end(), [](unsigned char c) { return c == 0; });
}

/** The payload with its signature emptied, re-encoded: what IssuedSigHash binds. */
std::vector<unsigned char> IssuedPayloadSigForm(const CTransaction& tx)
{
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    switch (tx.nIssuedOp) {
    case ISSUED_OP_CREATE: {
        IssuedCreate x;
        if (!DecodeIssuedPayload(tx.vchIssuedPayload, x)) return tx.vchIssuedPayload;
        x.vchIssuerSig.clear();
        ss << x;
        break;
    }
    case ISSUED_OP_MINT: {
        IssuedMint x;
        if (!DecodeIssuedPayload(tx.vchIssuedPayload, x)) return tx.vchIssuedPayload;
        x.vchIssuerSig.clear();
        ss << x;
        break;
    }
    case ISSUED_OP_FREEZE:
    case ISSUED_OP_UNFREEZE: {
        IssuedFreeze x;
        if (!DecodeIssuedPayload(tx.vchIssuedPayload, x)) return tx.vchIssuedPayload;
        x.vchFreezeSig.clear();
        ss << x;
        break;
    }
    default:
        return tx.vchIssuedPayload;
    }
    return std::vector<unsigned char>(ss.begin(), ss.end());
}

} // namespace

bool IssuedSumAnnex(const CTransaction& tx, std::map<uint256, uint64_t>& mapUnits, std::map<uint256, uint64_t>& mapFrozen)
{
    for (const CIssuedOut& o : tx.vIssuedOut) {
        uint64_t& nUnits = mapUnits[o.tokenID];
        uint64_t& nFrozen = mapFrozen[o.tokenID];
        if (o.nUnits > (uint64_t)MAX_MONEY || nUnits > (uint64_t)MAX_MONEY - o.nUnits)
            return false;
        nUnits += o.nUnits;
        nFrozen += o.nFrozen;   // <= nUnits per entry (shape), so no overflow past the units sum
    }
    return true;
}

bool DemandTokenChoiceShapeOK(const DemandTokenChoice& c)
{
    if (c.nKind != ISSUED_KIND_GOLD_MG && c.nKind != ISSUED_KIND_USD_CENTS)
        return false;
    if (c.vTokenID.empty() || c.vTokenID.size() > MAX_DEMAND_CHOICE_TOKENS)
        return false;
    for (size_t i = 0; i < c.vTokenID.size(); i++) {
        if (c.vTokenID[i].IsNull() || (i > 0 && !(c.vTokenID[i - 1] < c.vTokenID[i])))
            return false;
    }
    return true;
}

const char* DemandBidHeightRefusal(uint32_t nBidHeight, int nHeight, bool fSwitchOn)
{
    if (nBidHeight == 0)
        return fSwitchOn ? "no-bid-height" : nullptr;
    if (!fSwitchOn)
        return "bid-height-not-yet";
    if ((int64_t)nHeight < (int64_t)nBidHeight)
        return "bid-height";
    if (DemandBidWindowPassed(nBidHeight, nHeight))
        return "expired";
    return nullptr;
}

bool DemandTxBidHeight(const CTransaction& tx, uint32_t& nBidHeight)
{
    nBidHeight = 0;
    if (tx.nVersion == TRANSACTION_NOTE_VERSION && tx.nNoteOp == NOTE_OP_DEMAND) {
        NoteDemand d;
        if (!DecodeNotePayload(tx.vchNotePayload, d))
            return false;
        nBidHeight = d.nBidHeight;
        return true;
    }
    if (tx.nVersion == TRANSACTION_DEPOSIT_VERSION && tx.nDepositOp == DEPOSIT_OP_DEMAND) {
        DepositDemand d;
        if (!DecodeDepositPayload(tx.vchDepositPayload, d))
            return false;
        nBidHeight = d.nBidHeight;
        return true;
    }
    return false;
}

uint64_t IssuedBurnMinFloor(uint8_t nKind)
{
    switch (nKind) {
    case ISSUED_KIND_USD_CENTS: return ISSUED_BURN_MIN_UNITS;
    case ISSUED_KIND_GOLD_MG: return ISSUED_BURN_MIN_GOLD_MG;
    case ISSUED_KIND_GENERAL: return 1;
    default: return 0;
    }
}

uint256 IssuedSigHash(const CTransaction& tx)
{
    // The whole transaction except the signatures (CreditTxSigHash).
    return CreditTxSigHash(tx, "FreeBank issued token op v1");
}

const CIssuedOut* FindIssuedOut(const CTransaction& tx, uint32_t n)
{
    for (const CIssuedOut& o : tx.vIssuedOut) {
        if (o.nOut == n)
            return &o;
        if (o.nOut > n)
            break;
    }
    return nullptr;
}

void ApplyIssuedCoinTags(const CTransaction& tx, uint32_t n, Coin& coin)
{
    if (!HasIssuedAnnex(tx.nVersion))
        return;
    const CIssuedOut* p = FindIssuedOut(tx, n);
    if (p)
        coin.SetIssued(p->tokenID, p->nUnits, p->nFrozen);
}

/** Draft 4 G (D-2026-12-23-3): a discharge that restates its demands' token choices (a note REDEEM of the second
 *  discharge form, a deposit DISCHARGE with choices) may deliver the tokens the holders named. Both forms exist only from
 *  the gold and USD switch: before it CheckNoteOperation and CheckDepositOperation refuse them. tx_verify's coloured-input
 *  guards read the same two forms from the payloads they decode. */
static bool IsTokenDischarge(const CTransaction& tx)
{
    if (tx.nVersion == TRANSACTION_NOTE_VERSION && tx.nNoteOp == NOTE_OP_REDEEM) {
        NoteRedeem r;
        return DecodeNotePayload(tx.vchNotePayload, r) && r.fPreAuthDischarge == NOTE_DISCHARGE_CHOICE;
    }
    if (tx.nVersion == TRANSACTION_DEPOSIT_VERSION && tx.nDepositOp == DEPOSIT_OP_DISCHARGE) {
        DepositDischarge d;
        return DecodeDepositPayload(tx.vchDepositPayload, d) && !d.vChoice.empty();
    }
    return false;
}

/** Which transactions may carry issued units: the v18 MINT, BURN (both forms), TRANSFER and pool ops, and the token
 *  discharges above. A credit op that would hold or pay tokens needs its own rules first (docs-local/GOLD_USD_SCOPE.md
 *  steps 4-6). */
bool IssuedAnnexAllowed(const CTransaction& tx)
{
    if (tx.nVersion != TRANSACTION_TOKEN_VERSION)
        return IsTokenDischarge(tx);
    return tx.nIssuedOp == ISSUED_OP_MINT || tx.nIssuedOp == ISSUED_OP_BURN || tx.nIssuedOp == ISSUED_OP_BURN_V2 ||
           tx.nIssuedOp == ISSUED_OP_TRANSFER || IsIssuedPoolOp(tx.nIssuedOp);
}

/** A pool op's positional outputs: vout[0] the token custody (an annex entry of the token, nothing frozen), vout[1] the
 *  sats custody (no annex entry), both at the token's pool script; no other output at any pool script. */
static bool CheckPoolCustodyShape(const CTransaction& tx, const uint256& token, std::string& strReason)
{
    if (tx.vout.size() < 2 || tx.vout[0].scriptPubKey != TokenPoolScript(token) ||
            tx.vout[1].scriptPubKey != TokenPoolScript(token) || tx.vout[1].nValue <= 0) {
        strReason = "bad-issued-pool-custody"; return false;
    }
    const CIssuedOut* p0 = FindIssuedOut(tx, 0);
    if (!p0 || p0->tokenID != token || p0->nFrozen != 0 || FindIssuedOut(tx, 1)) {
        strReason = "bad-issued-pool-custody"; return false;
    }
    for (size_t o = 2; o < tx.vout.size(); o++)
        if (IsTokenPoolScript(tx.vout[o].scriptPubKey)) { strReason = "bad-issued-pool-stray"; return false; }
    return true;
}

/** An LP-share output at vout[2] carrying exactly nLp of the pool's LP token. */
static bool CheckPoolLpOut(const CTransaction& tx, const uint256& token, uint64_t nLp, std::string& strReason)
{
    const CIssuedOut* p2 = FindIssuedOut(tx, 2);
    if (tx.vout.size() < 3 || !p2 || p2->tokenID != LpTokenID(token) || p2->nUnits != nLp || p2->nFrozen != 0) {
        strReason = "bad-issued-pool-lp-out"; return false;
    }
    return true;
}

bool CheckIssuedShape(const CTransaction& tx, std::string& strReason)
{
    if (!HasIssuedAnnex(tx.nVersion))
        return true;
    // A coinbase never carries an annex - it skips the input-side checks, so it would create units
    // from nothing.
    if (tx.IsCoinBase()) { strReason = "bad-issued-coinbase"; return false; }

    if (!tx.vIssuedOut.empty()) {
        if (!IssuedAnnexAllowed(tx)) { strReason = "bad-issued-annex-op"; return false; }
        if (tx.vIssuedOut.size() > MAX_ISSUED_OUTS) { strReason = "bad-issued-annex-size"; return false; }
        std::set<uint256> setToken;
        for (size_t k = 0; k < tx.vIssuedOut.size(); k++) {
            const CIssuedOut& o = tx.vIssuedOut[k];
            if (k > 0 && o.nOut <= tx.vIssuedOut[k - 1].nOut) { strReason = "bad-issued-annex-order"; return false; }
            if (o.nOut >= tx.vout.size()) { strReason = "bad-issued-annex-out"; return false; }
            if (o.tokenID.IsNull() || o.nUnits == 0 || o.nUnits > (uint64_t)MAX_MONEY || o.nFrozen > o.nUnits) {
                strReason = "bad-issued-annex-units"; return false;
            }
            // A token discharge delivers unfrozen units only (draft 4 G): its annex carries none frozen.
            if (tx.nVersion != TRANSACTION_TOKEN_VERSION && o.nFrozen != 0) {
                strReason = "bad-issued-annex-frozen"; return false;
            }
            // Units leave only by a BURN, never into an unspendable output.
            const CScript& scriptOut = tx.vout[o.nOut].scriptPubKey;
            if (scriptOut.IsUnspendable()) { strReason = "bad-issued-annex-unspendable"; return false; }
            // Never onto another family's tagged output (a dual-tagged coin is refused by every later op of that
            // family: 1 unit on a claim's escrow change would lock the pot from all later claims). A
            // pool's own custody output is the pool op's to place (checked there).
            if (IsGoldUnpayableScript(scriptOut) && !(IsIssuedPoolOp(tx.nIssuedOp) && tx.nVersion == TRANSACTION_TOKEN_VERSION &&
                                                     IsTokenPoolScript(scriptOut))) {
                strReason = "bad-issued-annex-tagged-output"; return false;
            }
            setToken.insert(o.tokenID);
        }
        if (setToken.size() > MAX_ISSUED_TOKENS_PER_TX) { strReason = "bad-issued-annex-tokens"; return false; }
    }

    if (tx.nVersion != TRANSACTION_TOKEN_VERSION)
        return true;

    if (tx.vchIssuedPayload.size() > MAX_ISSUED_PAYLOAD) { strReason = "bad-issued-payload-size"; return false; }
    switch (tx.nIssuedOp) {
    case ISSUED_OP_CREATE: {
        IssuedCreate x;
        if (!DecodeIssuedPayload(tx.vchIssuedPayload, x)) { strReason = "bad-issued-create-payload"; return false; }
        // D-2026-11-07-1: gold tokens live on Ethereum, in each house's own custody; no gold kind on FreeBank.
        if (x.nKind != ISSUED_KIND_USD_CENTS) { strReason = "bad-issued-create-kind"; return false; }
        if (!IsValidAssetTicker(x.strTicker)) { strReason = "bad-issued-create-ticker"; return false; }
        if (!IsCompressedKey(x.vchIssuerKey)) { strReason = "bad-issued-create-issuer-key"; return false; }
        if (!x.vchFreezeKey.empty() && !IsCompressedKey(x.vchFreezeKey)) { strReason = "bad-issued-create-freeze-key"; return false; }
        if (x.vchBackingContract.size() != 20 || x.vchBackingAddress.size() != 20) {
            strReason = "bad-issued-create-backing"; return false;
        }
        if (!IsValidUpstream(x.strUpstream)) { strReason = "bad-issued-create-upstream"; return false; }
        // The house link arrives with the house machine (GOLD_USD_SCOPE.md step 5).
        if (x.nIssuerHouseID != 0) { strReason = "bad-issued-create-house"; return false; }
        if (!tx.vIssuedOut.empty()) { strReason = "bad-issued-annex-op"; return false; }
        break;
    }
    case ISSUED_OP_CREATE_V2: {
        // D-2026-12-23-3: gold, USD and general tokens, any custodian, Ethereum or off-FreeBank backing.
        IssuedCreateV2 x;
        if (!DecodeIssuedPayload(tx.vchIssuedPayload, x)) { strReason = "bad-issued-create-payload"; return false; }
        if (x.nVersion != ISSUED_CREATE_V2_VERSION) { strReason = "bad-issued-create-version"; return false; }
        if (x.nKind != ISSUED_KIND_GOLD_MG && x.nKind != ISSUED_KIND_USD_CENTS && x.nKind != ISSUED_KIND_GENERAL) {
            strReason = "bad-issued-create-kind"; return false;
        }
        if (!IsValidAssetTicker(x.strTicker)) { strReason = "bad-issued-create-ticker"; return false; }
        if (x.nKind == ISSUED_KIND_GENERAL ? !IsPrintableField(x.strUnitName, ISSUED_UNIT_NAME_MAX) || x.nDecimals > ISSUED_DECIMALS_MAX
                                           : !x.strUnitName.empty() || x.nDecimals != 0) {
            strReason = "bad-issued-create-unit"; return false;
        }
        if (!IsCompressedKey(x.vchIssuerKey)) { strReason = "bad-issued-create-issuer-key"; return false; }
        if (!x.vchFreezeKey.empty() && !IsCompressedKey(x.vchFreezeKey)) { strReason = "bad-issued-create-freeze-key"; return false; }
        if (!NamedKeySigShapeOK(x.vchFreezeKey, x.vchFreezeKeySig)) { strReason = "bad-issued-create-freeze-sig"; return false; }
        if (x.nBackingForm == ISSUED_BACKING_ETHEREUM) {
            if (x.vchBackingContract.size() != 20 || x.vchBackingAddress.size() != 20 || !x.strBackingStatement.empty()) {
                strReason = "bad-issued-create-backing"; return false;
            }
        } else if (x.nBackingForm == ISSUED_BACKING_OFFCHAIN) {
            if (!x.vchBackingContract.empty() || !x.vchBackingAddress.empty() ||
                    !IsPrintableField(x.strBackingStatement, ISSUED_STATEMENT_MAX)) {
                strReason = "bad-issued-create-backing"; return false;
            }
        } else {
            strReason = "bad-issued-create-backing-form"; return false;
        }
        if (x.nBurnForms == 0 || (x.nBurnForms & ~ISSUED_BURN_FORMS_ALL)) { strReason = "bad-issued-create-burn-forms"; return false; }
        if (x.nBurnMinUnits < IssuedBurnMinFloor(x.nKind) || x.nBurnMinUnits > (uint64_t)MAX_MONEY) {
            strReason = "bad-issued-create-burn-min"; return false;
        }
        if (!IsValidUpstream(x.strUpstream)) { strReason = "bad-issued-create-upstream"; return false; }
        if (x.nIssuerHouseID != 0) { strReason = "bad-issued-create-house"; return false; }
        if (!tx.vIssuedOut.empty()) { strReason = "bad-issued-annex-op"; return false; }
        break;
    }
    case ISSUED_OP_BURN_V2: {
        IssuedBurnV2 x;
        if (!DecodeIssuedPayload(tx.vchIssuedPayload, x)) { strReason = "bad-issued-burn-payload"; return false; }
        if (x.tokenID.IsNull() || x.nUnits == 0 || x.nUnits > (uint64_t)MAX_MONEY) { strReason = "bad-issued-burn-units"; return false; }
        if (x.nForm != ISSUED_BURN_ETHEREUM && x.nForm != ISSUED_BURN_OFFCHAIN) { strReason = "bad-issued-burn-form"; return false; }
        if (x.vchDest.size() != (x.nForm == ISSUED_BURN_ETHEREUM ? 20U : ISSUED_BURN_REF_SIZE)) {
            strReason = "bad-issued-burn-dest"; return false;
        }
        // Never the zero address (no burn the issuer can never pay, D-2026-11-04-1 (3d)), nor an all-zero reference.
        if (IsAllZero(x.vchDest)) { strReason = "bad-issued-burn-dest-zero"; return false; }
        // The token's burn minimum and forms are checked against its record (ConnectIssuedTx).
        break;
    }
    case ISSUED_OP_ROTATE_ISSUER: {
        // D-2026-12-23-4. The signatures and the token's keys are checked at connect.
        IssuedRotateIssuer x;
        if (!DecodeIssuedPayload(tx.vchIssuedPayload, x)) { strReason = "bad-issued-rotate-payload"; return false; }
        if (x.tokenID.IsNull()) { strReason = "bad-issued-rotate-token"; return false; }
        if (!IsCompressedKey(x.vchNewKey)) { strReason = "bad-issued-rotate-key"; return false; }
        if (!NamedKeySigShapeOK(x.vchNewKey, x.vchNewKeySig)) { strReason = "bad-issued-rotate-new-sig"; return false; }
        break;
    }
    case ISSUED_OP_ROTATE_FREEZE: {
        IssuedRotateFreeze x;
        if (!DecodeIssuedPayload(tx.vchIssuedPayload, x)) { strReason = "bad-issued-rotate-payload"; return false; }
        if (x.tokenID.IsNull()) { strReason = "bad-issued-rotate-token"; return false; }
        if (!x.vchNewKey.empty() && !IsCompressedKey(x.vchNewKey)) { strReason = "bad-issued-rotate-key"; return false; }
        if (!NamedKeySigShapeOK(x.vchNewKey, x.vchNewKeySig)) { strReason = "bad-issued-rotate-new-sig"; return false; }   // none on a removal
        break;
    }
    case ISSUED_OP_MINT: {
        IssuedMint x;
        if (!DecodeIssuedPayload(tx.vchIssuedPayload, x)) { strReason = "bad-issued-mint-payload"; return false; }
        if (x.tokenID.IsNull() || x.nUnits == 0 || x.nUnits > (uint64_t)MAX_MONEY) { strReason = "bad-issued-mint-units"; return false; }
        break;
    }
    case ISSUED_OP_BURN: {
        IssuedBurn x;
        if (!DecodeIssuedPayload(tx.vchIssuedPayload, x)) { strReason = "bad-issued-burn-payload"; return false; }
        if (x.tokenID.IsNull() || x.nUnits == 0 || x.nUnits > (uint64_t)MAX_MONEY) { strReason = "bad-issued-burn-units"; return false; }
        if (x.vchEthDest.size() != 20) { strReason = "bad-issued-burn-dest"; return false; }
        // D-2026-11-04-1 (3d): no burn the issuer can never pay to the zero address, and none so small
        // that its Ethereum transfer costs more than it pays (ten dollars).
        if (std::all_of(x.vchEthDest.begin(), x.vchEthDest.end(), [](unsigned char c) { return c == 0; })) {
            strReason = "bad-issued-burn-dest-zero"; return false;
        }
        if (x.nUnits < ISSUED_BURN_MIN_UNITS) { strReason = "bad-issued-burn-small"; return false; }
        break;
    }
    case ISSUED_OP_TRANSFER:
        if (!tx.vchIssuedPayload.empty()) { strReason = "bad-issued-transfer-payload"; return false; }
        if (tx.vIssuedOut.empty()) { strReason = "bad-issued-transfer-empty"; return false; }
        break;
    case ISSUED_OP_FREEZE:
    case ISSUED_OP_UNFREEZE: {
        IssuedFreeze x;
        if (!DecodeIssuedPayload(tx.vchIssuedPayload, x)) { strReason = "bad-issued-freeze-payload"; return false; }
        if (x.tokenID.IsNull() || x.vOutpoint.empty() ||
                x.vOutpoint.size() > MAX_ISSUED_FREEZE_OUTPOINTS || x.vFrozen.size() != x.vOutpoint.size()) {
            strReason = "bad-issued-freeze-shape"; return false;
        }
        std::set<COutPoint> setSeen;
        for (const COutPoint& o : x.vOutpoint)
            if (!setSeen.insert(o).second) { strReason = "bad-issued-freeze-duplicate"; return false; }
        if (!tx.vIssuedOut.empty()) { strReason = "bad-issued-annex-op"; return false; }
        break;
    }
    case ISSUED_OP_POOL_CREATE: {
        IssuedPoolCreate x;
        if (!DecodeIssuedPayload(tx.vchIssuedPayload, x) || x.tokenID.IsNull()) { strReason = "bad-issued-pool-payload"; return false; }
        if (x.nFeeBps < POOL_FEE_BPS_MIN || x.nFeeBps > POOL_FEE_BPS_MAX || x.nInitUnits == 0 || x.nInitSats <= 0 ||
                x.nInitSats > MAX_MONEY || x.nLpOut == 0) {
            strReason = "bad-issued-pool-amounts"; return false;
        }
        if (!CheckPoolCustodyShape(tx, x.tokenID, strReason) || !CheckPoolLpOut(tx, x.tokenID, x.nLpOut, strReason))
            return false;
        if (FindIssuedOut(tx, 0)->nUnits != x.nInitUnits || tx.vout[1].nValue != x.nInitSats) {
            strReason = "bad-issued-pool-custody-amount"; return false;
        }
        break;
    }
    case ISSUED_OP_POOL_ADD: {
        IssuedPoolAdd x;
        if (!DecodeIssuedPayload(tx.vchIssuedPayload, x) || x.tokenID.IsNull()) { strReason = "bad-issued-pool-payload"; return false; }
        if (x.nAddUnits == 0 || x.nAddSats <= 0 || x.nAddSats > MAX_MONEY || x.nLpMinted == 0) {
            strReason = "bad-issued-pool-amounts"; return false;
        }
        if (!CheckPoolCustodyShape(tx, x.tokenID, strReason) || !CheckPoolLpOut(tx, x.tokenID, x.nLpMinted, strReason))
            return false;
        break;
    }
    case ISSUED_OP_POOL_REMOVE: {
        IssuedPoolRemove x;
        if (!DecodeIssuedPayload(tx.vchIssuedPayload, x) || x.tokenID.IsNull()) { strReason = "bad-issued-pool-payload"; return false; }
        if (x.nBurnLp == 0 || x.nSatsOut < 0 || x.nSatsOut > MAX_MONEY || (x.nUnitsOut == 0 && x.nSatsOut == 0)) {
            strReason = "bad-issued-pool-amounts"; return false;
        }
        if (!CheckPoolCustodyShape(tx, x.tokenID, strReason))
            return false;
        break;
    }
    case ISSUED_OP_POOL_SWAP: {
        IssuedPoolSwap x;
        if (!DecodeIssuedPayload(tx.vchIssuedPayload, x) || x.tokenID.IsNull() || x.fSellTokens > 1) {
            strReason = "bad-issued-pool-payload"; return false;
        }
        if (x.nAmountIn == 0 || x.nAmountOut == 0 || x.nAmountIn > (uint64_t)MAX_MONEY || x.nAmountOut > (uint64_t)MAX_MONEY) {
            strReason = "bad-issued-pool-amounts"; return false;
        }
        if (!CheckPoolCustodyShape(tx, x.tokenID, strReason))
            return false;
        break;
    }
    default:
        strReason = "bad-issued-op";
        return false;
    }
    return true;
}

bool CheckIssuedFlow(const CTransaction& tx, const std::vector<const Coin*>& vSpent, std::string& strReason)
{
    if (vSpent.size() != tx.vin.size()) { strReason = "bad-issued-internal-inputs"; return false; }

    std::map<uint256, uint64_t> mapIn;
    int nAnnexAllowed = -1;   // read at the first issued input, once (a token discharge decodes its payload)
    for (const Coin* coin : vSpent) {
        if (!coin || !coin->fIssued)
            continue;
        if (nAnnexAllowed < 0)
            nAnnexAllowed = HasIssuedAnnex(tx.nVersion) && IssuedAnnexAllowed(tx) ? 1 : 0;
        if (!nAnnexAllowed) {
            strReason = "bad-issued-input-op"; return false;
        }
        uint64_t& n = mapIn[coin->assetID];
        if (coin->nIssuedUnits > (uint64_t)MAX_MONEY || n > (uint64_t)MAX_MONEY - coin->nIssuedUnits) {
            strReason = "bad-issued-input-units"; return false;
        }
        n += coin->nIssuedUnits;
    }
    if (!HasIssuedAnnex(tx.nVersion))
        return true;

    std::map<uint256, uint64_t> mapOut, mapFrozenOut;
    if (!IssuedSumAnnex(tx, mapOut, mapFrozenOut)) { strReason = "bad-issued-annex-units"; return false; }

    // What the op itself adds or removes: a MINT's units; a BURN's (either form); the LP shares a pool CREATE / ADD mints and a
    // REMOVE burns.
    uint256 tokenDelta;
    uint64_t nMinted = 0, nBurned = 0;
    if (tx.nVersion == TRANSACTION_TOKEN_VERSION && tx.nIssuedOp == ISSUED_OP_MINT) {
        IssuedMint x;
        if (!DecodeIssuedPayload(tx.vchIssuedPayload, x)) { strReason = "bad-issued-mint-payload"; return false; }
        tokenDelta = x.tokenID;
        nMinted = x.nUnits;
    } else if (tx.nVersion == TRANSACTION_TOKEN_VERSION && tx.nIssuedOp == ISSUED_OP_BURN) {
        IssuedBurn x;
        if (!DecodeIssuedPayload(tx.vchIssuedPayload, x)) { strReason = "bad-issued-burn-payload"; return false; }
        tokenDelta = x.tokenID;
        nBurned = x.nUnits;
    } else if (tx.nVersion == TRANSACTION_TOKEN_VERSION && tx.nIssuedOp == ISSUED_OP_BURN_V2) {
        IssuedBurnV2 x;
        if (!DecodeIssuedPayload(tx.vchIssuedPayload, x)) { strReason = "bad-issued-burn-payload"; return false; }
        tokenDelta = x.tokenID;
        nBurned = x.nUnits;
    } else if (tx.nVersion == TRANSACTION_TOKEN_VERSION && tx.nIssuedOp == ISSUED_OP_POOL_CREATE) {
        IssuedPoolCreate x;
        if (!DecodeIssuedPayload(tx.vchIssuedPayload, x)) { strReason = "bad-issued-pool-payload"; return false; }
        tokenDelta = LpTokenID(x.tokenID);
        nMinted = x.nLpOut;
    } else if (tx.nVersion == TRANSACTION_TOKEN_VERSION && tx.nIssuedOp == ISSUED_OP_POOL_ADD) {
        IssuedPoolAdd x;
        if (!DecodeIssuedPayload(tx.vchIssuedPayload, x)) { strReason = "bad-issued-pool-payload"; return false; }
        tokenDelta = LpTokenID(x.tokenID);
        nMinted = x.nLpMinted;
    } else if (tx.nVersion == TRANSACTION_TOKEN_VERSION && tx.nIssuedOp == ISSUED_OP_POOL_REMOVE) {
        IssuedPoolRemove x;
        if (!DecodeIssuedPayload(tx.vchIssuedPayload, x)) { strReason = "bad-issued-pool-payload"; return false; }
        tokenDelta = LpTokenID(x.tokenID);
        nBurned = x.nBurnLp;
    }

    std::set<uint256> setToken;
    for (const auto& p : mapIn) setToken.insert(p.first);
    for (const auto& p : mapOut) setToken.insert(p.first);
    if (!tokenDelta.IsNull()) setToken.insert(tokenDelta);
    for (const uint256& token : setToken) {
        const uint64_t nIn = mapIn.count(token) ? mapIn[token] : 0;
        const uint64_t nOut = mapOut.count(token) ? mapOut[token] : 0;
        if (token == tokenDelta) {
            if (nMinted && (nOut < nMinted || nOut - nMinted != nIn)) { strReason = "bad-issued-mint-flow"; return false; }
            if (nBurned && (nIn < nBurned || nIn - nBurned != nOut)) { strReason = "bad-issued-burn-flow"; return false; }
        } else if (nIn != nOut) {
            strReason = "bad-issued-flow";
            return false;
        }
    }
    return true;
}

uint256 CreditHashOutputs(const CTransaction& tx)
{
    CHashWriter ss(SER_GETHASH, 0);
    ss << std::string("FreeBank/credit-outputs");
    ss << BillHashOutputs(tx);
    ss << tx.vIssuedOut;
    return ss.GetHash();
}

uint256 CreditTxSigHash(const CTransaction& tx, const std::string& strDomain)
{
    CHashWriter ss(SER_GETHASH, 0);
    ss << strDomain;
    HashNetworkTag(ss);
    ss << tx.nVersion;
    ss << CreditBindingHash(tx);   // the op, the payload without its signature fields, the issued annex
    ss << BillTxBindingHash(tx);   // every prevout and nSequence, and nLockTime
    ss << CreditHashOutputs(tx);   // every output (and the annex again: harmless)
    return ss.GetHash();
}

uint256 CreditTxSigHash(const CTransaction& tx, const std::string& strDomain, const uint256& canonicalId)
{
    CHashWriter ss(SER_GETHASH, 0);
    ss << CreditTxSigHash(tx, strDomain);
    ss << canonicalId;
    return ss.GetHash();
}

bool IsGoldUnpayableScript(const CScript& script)
{
    // The mutual fund's script too - tx_verify refuses any payout to it, so a swap naming it
    // could never be paid and units sent there freeze.
    return script.IsUnspendable() || IsHouseEscrowScript(script) || IsBillEscrowScript(script) ||
           IsPoolEscrowScript(script) ||
           IsNotePreAuthScript(script) || IsTokenPoolScript(script) || IsMutualFundScript(script);
}

bool IsHousePayableScript(const CScript& script)
{
    // A payout a counterparty names and a house must pay
    // or face a protest must be one every stock node relays: exactly P2PKH, P2SH, P2WPKH or P2WSH. Anything else (a
    // non-standard script, an unknown witness version) makes every payment non-standard, so the house can't pay it
    // through any stock node and is protested into insolvency.
    if (IsGoldUnpayableScript(script))
        return false;
    txnouttype which;
    std::vector<std::vector<unsigned char>> vSolutions;
    if (!Solver(script, which, vSolutions))
        return false;
    return which == TX_PUBKEYHASH || which == TX_SCRIPTHASH || which == TX_WITNESS_V0_KEYHASH ||
           which == TX_WITNESS_V0_SCRIPTHASH;
}
