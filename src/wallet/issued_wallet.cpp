// Copyright (c) 2026 The FreeBank developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// Issued tokens in the wallet (issued.h, docs-local/GOLD_USD_SCOPE.md step 2): build, sign and send the v18 ops,
// list the wallet's token coins, and the RPCs over them.

#include <notices.h>
#include <wallet/wallet.h>

#include <asset.h>
#include <base58.h>
#include <bill.h>
#include <houserate.h>
#include <consensus/validation.h>
#include <core_io.h>
#include <crypto/common.h>
#include <crypto/hmac_sha256.h>
#include <crypto/sha256.h>
#include <house.h>
#include <issued.h>
#include <net.h>
#include <policy/policy.h>
#include <pool.h>
#include <random.h>
#include <txdb.h>
#include <txmempool.h>
#include <rpc/blockchain.h>   // SwapRecordToJSON
#include <rpc/server.h>
#include <script/sign.h>
#include <support/cleanse.h>
#include <units.h>

#include <algorithm>
#include <limits>
#include <set>
#include <utilstrencodings.h>
#include <validation.h>
#include <wallet/coincontrol.h>
#include <wallet/rpcwallet.h>

#include <univalue.h>

namespace {

template <typename T>
std::vector<unsigned char> EncodeIssued(const T& payload)
{
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << payload;
    return std::vector<unsigned char>(ss.begin(), ss.end());
}

/** Frozen units of a coin: a FREEZE / UNFREEZE record if there is one, else what its annex said (gettxout's rule too). */
uint64_t FrozenUnitsOf(const COutPoint& out, uint64_t nAnnexFrozen)
{
    return IssuedFrozenUnits(punitsdb.get(), out.hash, out.n, nAnnexFrozen);
}

} // namespace

void CWallet::ListIssuedCoins(const uint256& tokenID, std::vector<CIssuedWalletCoin>& vOut) const
{
    AssertLockHeld(cs_main);
    AssertLockHeld(cs_wallet);
    vOut.clear();
    for (const std::pair<const uint256, CWalletTx>& entry : mapWallet) {
        const CWalletTx& wtx = entry.second;
        if (!HasIssuedAnnex(wtx.tx->nVersion) || wtx.tx->vIssuedOut.empty())
            continue;
        if (wtx.GetDepthInMainChain() < 0 || (wtx.GetDepthInMainChain() == 0 && !wtx.InMempool()))
            continue;
        for (const CIssuedOut& o : wtx.tx->vIssuedOut) {
            if (!tokenID.IsNull() && o.tokenID != tokenID)
                continue;
            if (IsSpent(entry.first, o.nOut) || !(IsMine(wtx.tx->vout[o.nOut]) & ISMINE_SPENDABLE))
                continue;
            CIssuedWalletCoin c;
            c.outpoint = COutPoint(entry.first, o.nOut);
            c.tokenID = o.tokenID;
            c.nUnits = o.nUnits;
            c.nFrozen = FrozenUnitsOf(c.outpoint, o.nFrozen);
            c.txout = wtx.tx->vout[o.nOut];
            c.nDepth = wtx.GetDepthInMainChain();
            vOut.push_back(c);
        }
    }
}

/** Sign the wallet's inputs from nFirst on (an escrow input before them needs no signature) and commit: the tail of
 *  CommitIssuedTx, and finishissuedop's for a co-signed op. A token op the pool refuses is abandoned and reported. */
static bool SignAndCommitIssued(CWallet* pwallet, CMutableTransaction& mtx, const std::vector<CTxOut>& vSpentOut,
                                unsigned int nFirst, CReserveKey& reserveKey, std::string& strFail, uint256& txidOut)
{
    const CTransaction txToSign(mtx);
    for (unsigned int nInput = nFirst; nInput < mtx.vin.size(); nInput++) {
        SignatureData sigdata;
        if (!ProduceSignature(TransactionSignatureCreator(pwallet, &txToSign, nInput, vSpentOut[nInput].nValue, SIGHASH_ALL),
                              vSpentOut[nInput].scriptPubKey, sigdata)) {
            strFail = "Signing the inputs failed";
            return false;
        }
        UpdateTransaction(mtx, nInput, sigdata);
    }

    CWalletTx walletTx;
    walletTx.fTimeReceivedIsTxTime = true;
    walletTx.fFromMe = true;
    walletTx.BindWallet(pwallet);
    walletTx.SetTx(MakeTransactionRef(std::move(mtx)));
    CValidationState state;
    if (!pwallet->CommitTransaction(walletTx, reserveKey, g_connman.get(), state)) {
        strFail = "Commit failed: " + FormatStateMessage(state);
        return false;
    }
    // CommitTransaction keeps a transaction the pool refused and still returns true; a token op the pool refuses (or
    // didn't take for a missing input, with the state still valid) is a rule failure, not a relay delay, so say so and
    // abandon it.
    if (RefusedByPool(pwallet, walletTx, state, strFail))
        return false;
    txidOut = walletTx.tx->GetHash();
    return true;
}

bool CWallet::CommitIssuedTx(std::string& strFail, uint256& txidOut, CMutableTransaction& mtx,
                             const std::vector<CIssuedWalletCoin>& vTokenIn, const CAmount& nFee,
                             const std::function<bool(const CTransaction&)>& fnPayload,
                             const std::vector<std::pair<COutPoint, CTxOut>>& vEscrowIn, uint32_t nRateSetKeyHouse,
                             CMutableTransaction* pmtxUnsigned)
{
    AssertLockHeld(cs_main);
    AssertLockHeld(cs_wallet);
    if (mtx.nVersion != TRANSACTION_HOUSE_VERSION)   // a house op (CommitHouseOp) keeps its version
        mtx.nVersion = TRANSACTION_TOKEN_VERSION;

    // Fund the outputs' values and the fee from plain ECX; the token and escrow inputs bring their own value (a swap
    // that takes sats out of a pool's custody leaves nNeed negative: the difference is the swapper's change).
    CAmount nNeed = nFee;
    for (const CTxOut& o : mtx.vout)
        nNeed += o.nValue;
    for (const CIssuedWalletCoin& c : vTokenIn)
        nNeed -= c.txout.nValue;
    for (const std::pair<COutPoint, CTxOut>& e : vEscrowIn)
        nNeed -= e.second.nValue;
    std::vector<COutput> vAvailable;
    AvailableCoins(vAvailable, true);
    std::vector<COutPoint> vFixedIn;
    for (const CTxIn& in : mtx.vin)
        vFixedIn.push_back(in.prevout);
    for (const CIssuedWalletCoin& c : vTokenIn)
        vFixedIn.push_back(c.outpoint);
    for (const std::pair<COutPoint, CTxOut>& e : vEscrowIn)
        vFixedIn.push_back(e.first);
    DropUnconfirmedIfFreeYield(vAvailable, vFixedIn, nRateSetKeyHouse);
    std::vector<COutput> vPlain;
    for (const COutput& out : vAvailable)
        if (out.fSpendable)
            vPlain.push_back(out);
    std::set<CInputCoin> setCoins;
    CAmount nIn = 0;
    // An op with no outputs of its own (FREEZE, UNBOND, CREATE) needs its change as its one output: select enough
    // that the change is never dust (an exact-fee coin would leave a transaction with no outputs at all).
    const bool fNeedChange = mtx.vout.empty();
    const CAmount nChangeMin = fNeedChange ? 2 * ISSUED_COIN_VALUE : 0;
    if (nNeed + nChangeMin > 0 && !SelectCoins(vPlain, nNeed + nChangeMin, setCoins, nIn)) {
        strFail = "Insufficient plain funds for the outputs and fee";
        return false;
    }
    CReserveKey reserveKey(this);
    const CAmount nChange = nIn - nNeed;
    if (nChange > 0) {
        CPubKey pubChange;
        if (!reserveKey.GetReservedKey(pubChange)) { strFail = "Keypool ran out"; return false; }
        CTxOut outChange(nChange, GetScriptForDestination(pubChange.GetID()));
        if (!IsDust(outChange, ::dustRelayFee))
            mtx.vout.push_back(outChange);   // after every annex output, so the annex's indices stand
    }
    // Escrow inputs first (a pool's custody pair at vin[0] / vin[1]); their script needs no signature.
    std::vector<CTxOut> vSpentOut;
    for (const std::pair<COutPoint, CTxOut>& e : vEscrowIn) {
        mtx.vin.push_back(CTxIn(e.first));
        vSpentOut.push_back(e.second);
    }
    for (const CIssuedWalletCoin& c : vTokenIn) {
        mtx.vin.push_back(CTxIn(c.outpoint));
        vSpentOut.push_back(c.txout);
    }
    for (const CInputCoin& coin : setCoins) {
        mtx.vin.push_back(CTxIn(coin.outpoint));
        vSpentOut.push_back(coin.txout);
    }
    if (mtx.vin.empty()) { strFail = "No inputs"; return false; }

    // The token key's payload signature binds the prevouts, outputs and annex: inputs and outputs are final now.
    if (fnPayload && !fnPayload(CTransaction(mtx))) {
        strFail = "Failed to sign the token op";
        return false;
    }

    // A co-signed op (D-2026-12-24-1: a key this wallet doesn't hold signs too): stop here. The key's holder signs next
    // (signissuedop), then finishissuedop signs the inputs, last, since their signatures cover the payload. The inputs
    // stay locked meanwhile, and the change key is kept.
    if (pmtxUnsigned) {
        for (const CTxIn& in : mtx.vin)
            LockCoin(in.prevout);
        reserveKey.KeepKey();
        *pmtxUnsigned = mtx;
        return true;
    }
    return SignAndCommitIssued(this, mtx, vSpentOut, vEscrowIn.size(), reserveKey, strFail, txidOut);
}

/** Pick the wallet's coins of a token until their unfrozen units cover nUnits (sendissued, swaptoken and the other token
 *  builders; a discharge that delivers tokens passes wholly unfrozen coins only). */
bool PickTokenCoins(const std::vector<CIssuedWalletCoin>& vCoins, uint64_t nUnits, std::vector<CIssuedWalletCoin>& vPick,
                    uint64_t& nUnitsIn, uint64_t& nFrozenIn)
{
    vPick.clear();
    nUnitsIn = nFrozenIn = 0;
    uint64_t nFree = 0;
    for (const CIssuedWalletCoin& c : vCoins) {
        if (c.nUnits == c.nFrozen)
            continue;
        vPick.push_back(c);
        nUnitsIn += c.nUnits;
        nFrozenIn += c.nFrozen;
        nFree += c.nUnits - c.nFrozen;
        if (nFree >= nUnits)
            return true;
    }
    return false;
}

namespace {

/** A token or pool creation burns nCreateFeeSats of sECX (D-2026-11-04-1 (3b)). */
bool AddCreationBurn(CMutableTransaction& mtx, std::string& strFail)
{
    const int nNext = chainActive.Height() + 1;
    const Consensus::GramParams& gp = Params().GetConsensus().GramAt(nNext);
    if (gp.nCreateFeeSats <= 0)
        return true;
    mtx.vout.push_back(CTxOut(gp.nCreateFeeSats, CreationBurnScript()));
    return true;
}

CIssuedOut AnnexOut(uint32_t n, const uint256& token, uint64_t nUnits, uint64_t nFrozen)
{
    CIssuedOut o;
    o.nOut = n;
    o.tokenID = token;
    o.nUnits = nUnits;
    o.nFrozen = nFrozen;
    return o;
}

} // namespace

bool CWallet::CreateIssuedToken(std::string& strFail, uint256& tokenIDOut, IssuedCreate& create, bool fFreezeKey,
                                const CAmount& nFee)
{
    AssertLockHeld(cs_main);
    AssertLockHeld(cs_wallet);
    // From the gold and USD switch consensus refuses CREATE (bad-issued-op-replaced): CREATE_V2 replaces it.
    if (NativeTokensOn(chainActive.Height() + 1)) {
        strFail = "From the gold and USD switch a token is created with kind gold, usd or general and an options object "
                  "(CREATE_V2); consensus refuses the usd_cents form";
        return false;
    }
    CPubKey pubIssuer, pubFreeze;
    if (!GetKeyFromPool(pubIssuer, false) || (fFreezeKey && !GetKeyFromPool(pubFreeze, false))) {
        strFail = "Keypool ran out";
        return false;
    }
    create.vchIssuerKey = ToByteVector(pubIssuer);
    create.vchFreezeKey = fFreezeKey ? ToByteVector(pubFreeze) : std::vector<unsigned char>();
    CKey keyIssuer;
    if (!GetKey(pubIssuer.GetID(), keyIssuer)) { strFail = "Issuer key not in the wallet"; return false; }

    CMutableTransaction mtx;
    mtx.nIssuedOp = ISSUED_OP_CREATE;
    mtx.vchIssuedPayload = EncodeIssued(create);
    if (!AddCreationBurn(mtx, strFail))
        return false;
    if (!CommitIssuedTx(strFail, tokenIDOut, mtx, {}, nFee, [&](const CTransaction& tx) {
            CMutableTransaction m(tx);
            m.vchIssuedPayload = EncodeIssued(create);
            if (!keyIssuer.Sign(IssuedSigHash(CTransaction(m)), create.vchIssuerSig))
                return false;
            mtx.vchIssuedPayload = EncodeIssued(create);
            return true;
        }))
        return false;
    return true;
}

bool CWallet::MintIssued(std::string& strFail, uint256& txidOut, const uint256& tokenID, uint64_t nUnits,
                         const CTxDestination& dest, const CAmount& nFee)
{
    AssertLockHeld(cs_main);
    AssertLockHeld(cs_wallet);
    CIssuedToken token;
    {
        CUnitsView view(punitsdb.get());
        if (!view.Get(IssuedTokenKey(tokenID), token)) { strFail = "Unknown token"; return false; }
    }
    CKey keyIssuer;
    if (!GetKey(CPubKey(token.vchIssuerKey).GetID(), keyIssuer)) { strFail = "This wallet doesn't hold the token's issuer key"; return false; }

    IssuedMint mint;
    mint.tokenID = tokenID;
    mint.nUnits = nUnits;
    CMutableTransaction mtx;
    mtx.nIssuedOp = ISSUED_OP_MINT;
    mtx.vout.push_back(CTxOut(ISSUED_COIN_VALUE, GetScriptForDestination(dest)));
    mtx.vIssuedOut = {AnnexOut(0, tokenID, nUnits, 0)};
    mtx.vchIssuedPayload = EncodeIssued(mint);
    return CommitIssuedTx(strFail, txidOut, mtx, {}, nFee, [&](const CTransaction& tx) {
        if (!keyIssuer.Sign(IssuedSigHash(tx), mint.vchIssuerSig))
            return false;
        mtx.vchIssuedPayload = EncodeIssued(mint);
        return true;
    });
}

bool CWallet::SendIssued(std::string& strFail, uint256& txidOut, const uint256& tokenID, uint64_t nUnits,
                         const CTxDestination& dest, const CAmount& nFee)
{
    AssertLockHeld(cs_main);
    AssertLockHeld(cs_wallet);
    std::vector<CIssuedWalletCoin> vCoins, vPick;
    ListIssuedCoins(tokenID, vCoins);
    uint64_t nUnitsIn = 0, nFrozenIn = 0;
    if (!PickTokenCoins(vCoins, nUnits, vPick, nUnitsIn, nFrozenIn)) { strFail = "Insufficient unfrozen token units"; return false; }

    CMutableTransaction mtx;
    mtx.nIssuedOp = ISSUED_OP_TRANSFER;
    mtx.vout.push_back(CTxOut(ISSUED_COIN_VALUE, GetScriptForDestination(dest)));
    mtx.vIssuedOut = {AnnexOut(0, tokenID, nUnits, 0)};
    if (nUnitsIn > nUnits) {
        // Token change, with every frozen unit the inputs carried.
        CPubKey pubChange;
        if (!GetKeyFromPool(pubChange, true)) { strFail = "Keypool ran out"; return false; }
        mtx.vout.push_back(CTxOut(ISSUED_COIN_VALUE, GetScriptForDestination(pubChange.GetID())));
        mtx.vIssuedOut.push_back(AnnexOut(1, tokenID, nUnitsIn - nUnits, nFrozenIn));
    }
    return CommitIssuedTx(strFail, txidOut, mtx, vPick, nFee, nullptr);
}

namespace {
// The gold and USD builders, below FreezeIssued.
typedef std::function<std::vector<unsigned char>(const COutPoint&)> BurnDestFn;
bool WalletBurnIssuedV2(CWallet* pwallet, std::string& strFail, uint256& txidOut, const uint256& tokenID, uint64_t nUnits,
                        uint8_t nForm, const std::vector<unsigned char>& vchDest, const BurnDestFn& fnDest,
                        const CAmount& nFee);
} // namespace

bool CWallet::BurnIssued(std::string& strFail, uint256& txidOut, const uint256& tokenID, uint64_t nUnits,
                         const std::vector<unsigned char>& vchEthDest, const CAmount& nFee)
{
    AssertLockHeld(cs_main);
    AssertLockHeld(cs_wallet);
    // From the gold and USD switch consensus refuses BURN: a burn is a BURN_V2 in the Ethereum form (D-2026-12-23-3).
    if (NativeTokensOn(chainActive.Height() + 1))
        return WalletBurnIssuedV2(this, strFail, txidOut, tokenID, nUnits, ISSUED_BURN_ETHEREUM, vchEthDest, nullptr, nFee);
    {
        // Switch-on: consensus refuses a BURN of a token pool's LP shares; say so here, and point at REMOVE.
        CIssuedToken token;
        CUnitsView view(punitsdb.get());
        if (view.Get(IssuedTokenKey(tokenID), token) && token.nKind == ISSUED_KIND_POOL_LP) {
            strFail = "LP shares can't be burned; take your share out of the pool with a remove instead";
            return false;
        }
    }
    std::vector<CIssuedWalletCoin> vCoins, vPick;
    ListIssuedCoins(tokenID, vCoins);
    uint64_t nUnitsIn = 0, nFrozenIn = 0;
    if (!PickTokenCoins(vCoins, nUnits, vPick, nUnitsIn, nFrozenIn)) { strFail = "Insufficient unfrozen token units"; return false; }

    IssuedBurn burn;
    burn.tokenID = tokenID;
    burn.nUnits = nUnits;
    burn.vchEthDest = vchEthDest;
    CMutableTransaction mtx;
    mtx.nIssuedOp = ISSUED_OP_BURN;
    mtx.vchIssuedPayload = EncodeIssued(burn);
    if (nUnitsIn > nUnits) {
        CPubKey pubChange;
        if (!GetKeyFromPool(pubChange, true)) { strFail = "Keypool ran out"; return false; }
        mtx.vout.push_back(CTxOut(ISSUED_COIN_VALUE, GetScriptForDestination(pubChange.GetID())));
        mtx.vIssuedOut = {AnnexOut(0, tokenID, nUnitsIn - nUnits, nFrozenIn)};
    }
    return CommitIssuedTx(strFail, txidOut, mtx, vPick, nFee, nullptr);
}

bool CWallet::FreezeIssued(std::string& strFail, uint256& txidOut, const uint256& tokenID,
                           const std::vector<COutPoint>& vOutpoint, const std::vector<uint64_t>& vFrozen, bool fFreeze,
                           const CAmount& nFee)
{
    AssertLockHeld(cs_main);
    AssertLockHeld(cs_wallet);
    CIssuedToken token;
    {
        CUnitsView view(punitsdb.get());
        if (!view.Get(IssuedTokenKey(tokenID), token)) { strFail = "Unknown token"; return false; }
    }
    if (token.vchFreezeKey.empty()) { strFail = "The token has no freeze key"; return false; }
    CKey keyFreeze;
    if (!GetKey(CPubKey(token.vchFreezeKey).GetID(), keyFreeze)) { strFail = "This wallet doesn't hold the token's freeze key"; return false; }

    IssuedFreeze fz;
    fz.tokenID = tokenID;
    fz.vOutpoint = vOutpoint;
    fz.vFrozen = vFrozen;
    CMutableTransaction mtx;
    mtx.nIssuedOp = fFreeze ? ISSUED_OP_FREEZE : ISSUED_OP_UNFREEZE;
    mtx.vchIssuedPayload = EncodeIssued(fz);
    return CommitIssuedTx(strFail, txidOut, mtx, {}, nFee, [&](const CTransaction& tx) {
        if (!keyFreeze.Sign(IssuedSigHash(tx), fz.vchFreezeSig))
            return false;
        mtx.vchIssuedPayload = EncodeIssued(fz);
        return true;
    });
}

// ---- Gold and USD on FreeBank (D-2026-12-23-3; key rotation D-2026-12-23-4) ----------------------------------------
// From the gold and USD switch (NativeTokensOn at the next block) a token is made with CREATE_V2 and burnt with BURN_V2,
// and its issuer and freeze keys can rotate. Before the switch consensus refuses all four, so the wallet builds none.

namespace {

bool NativeOnNextBlock()
{
    AssertLockHeld(cs_main);
    return NativeTokensOn(chainActive.Height() + 1);
}

/** A token's record at the tip, for an op its keys sign: refused for an unknown token and for a pool's LP shares, which
 *  have no keys. */
bool ReadKeyedToken(const uint256& tokenID, CIssuedToken& token, std::string& strFail)
{
    CUnitsView view(punitsdb.get());
    if (!view.Get(IssuedTokenKey(tokenID), token)) { strFail = "Unknown token"; return false; }
    if (token.nKind == ISSUED_KIND_POOL_LP) { strFail = "A pool's LP shares have no keys"; return false; }
    return true;
}

bool WalletCreateIssuedTokenV2(CWallet* pwallet, std::string& strFail, uint256& tokenIDOut, IssuedCreateV2& create,
                               bool fWalletFreezeKey, const CAmount& nFee, CMutableTransaction* pmtxCosign = nullptr)
{
    AssertLockHeld(cs_main);
    AssertLockHeld(pwallet->cs_wallet);
    if (!NativeOnNextBlock()) {
        strFail = "Kinds gold, usd and general (CREATE_V2) need the gold and USD switch, which is not on at the next block "
                  "on this network; until then only usd_cents";
        return false;
    }
    CPubKey pubIssuer, pubFreeze;
    if (!pwallet->GetKeyFromPool(pubIssuer, false) || (fWalletFreezeKey && !pwallet->GetKeyFromPool(pubFreeze, false))) {
        strFail = "Keypool ran out";
        return false;
    }
    create.vchIssuerKey = ToByteVector(pubIssuer);
    if (fWalletFreezeKey)
        create.vchFreezeKey = ToByteVector(pubFreeze);
    CKey keyIssuer;
    if (!pwallet->GetKey(pubIssuer.GetID(), keyIssuer)) { strFail = "Issuer key not in the wallet"; return false; }
    // D-2026-12-24-1: a named freeze key signs the creation too. This wallet signs with it if it holds it; else, with
    // cosign, its holder signs (signissuedop) before finishissuedop sends.
    CKey keyFreeze;
    const bool fHoldFreeze = !create.vchFreezeKey.empty() && pwallet->GetKey(CPubKey(create.vchFreezeKey).GetID(), keyFreeze);
    if (!create.vchFreezeKey.empty() && !fHoldFreeze && !pmtxCosign) {
        strFail = "A freeze key signs the creation that names it, and this wallet doesn't hold that key (use freeze_key "
                  "true for a new key of this wallet, or cosign for its holder to sign with signissuedop)";
        return false;
    }
    if (pmtxCosign && !(!create.vchFreezeKey.empty() && !fHoldFreeze)) {
        strFail = "cosign is for a freeze key held by another wallet; this creation needs no other signer";
        return false;
    }

    CMutableTransaction mtx;
    mtx.nIssuedOp = ISSUED_OP_CREATE_V2;
    mtx.vchIssuedPayload = EncodeIssued(create);
    if (!AddCreationBurn(mtx, strFail))
        return false;
    // The issuer key (and a freeze key) signs the whole transaction but the signatures (IssuedSigHash), as CREATE.
    return pwallet->CommitIssuedTx(strFail, tokenIDOut, mtx, {}, nFee, [&](const CTransaction& tx) {
        const uint256 hash = IssuedSigHash(tx);   // every signature field is left out of it
        if (!keyIssuer.Sign(hash, create.vchIssuerSig))
            return false;
        if (fHoldFreeze && !keyFreeze.Sign(hash, create.vchFreezeKeySig))
            return false;
        mtx.vchIssuedPayload = EncodeIssued(create);
        return true;
    }, {}, 0, pmtxCosign);
}

/** BURN_V2. The Ethereum form's destination is vchDest, the address. The off-FreeBank form's is fnDest's reference hash,
 *  made once the inputs are final, from the first one (its salt depends on it, so no two burns share a hash). */
bool WalletBurnIssuedV2(CWallet* pwallet, std::string& strFail, uint256& txidOut, const uint256& tokenID, uint64_t nUnits,
                        uint8_t nForm, const std::vector<unsigned char>& vchDest, const BurnDestFn& fnDest,
                        const CAmount& nFee)
{
    AssertLockHeld(cs_main);
    AssertLockHeld(pwallet->cs_wallet);
    if (!NativeOnNextBlock()) {
        strFail = "Off-FreeBank burns (BURN_V2) need the gold and USD switch, which is not on at the next block on this network";
        return false;
    }
    CIssuedToken token;
    {
        CUnitsView view(punitsdb.get());
        if (!view.Get(IssuedTokenKey(tokenID), token)) { strFail = "Unknown token"; return false; }
    }
    if (token.nKind == ISSUED_KIND_POOL_LP) {
        strFail = "LP shares can't be burned; take your share out of the pool with a remove instead";
        return false;
    }
    // The issuer declared the forms it redeems and its smallest redemption (CREATE_V2; a CREATE token: Ethereum, 1,000
    // units); consensus refuses any other burn (bad-issued-burn-form-refused, bad-issued-burn-small).
    if (!(token.nBurnForms & nForm)) {
        strFail = nForm == ISSUED_BURN_ETHEREUM
                      ? "This token's issuer doesn't redeem on Ethereum (getissuedtoken burn_forms): use burnissuedoffchain"
                      : "This token's issuer doesn't redeem off FreeBank (getissuedtoken burn_forms): use burnissued with "
                        "an Ethereum address";
        return false;
    }
    if (nUnits < token.nBurnMinUnits) {
        strFail = strprintf("Below this token's burn minimum: at least %u units", token.nBurnMinUnits);
        return false;
    }
    // Never all zero (bad-issued-burn-dest-zero): nobody could be paid.
    const auto fnAllZero = [](const std::vector<unsigned char>& v) {
        return std::all_of(v.begin(), v.end(), [](unsigned char c) { return c == 0; });
    };
    if (!fnDest && fnAllZero(vchDest)) {
        strFail = "The burn's destination can't be all zero (nobody could be paid)";
        return false;
    }
    std::vector<CIssuedWalletCoin> vCoins, vPick;
    pwallet->ListIssuedCoins(tokenID, vCoins);
    uint64_t nUnitsIn = 0, nFrozenIn = 0;
    if (!PickTokenCoins(vCoins, nUnits, vPick, nUnitsIn, nFrozenIn)) { strFail = "Insufficient unfrozen token units"; return false; }

    IssuedBurnV2 burn;
    burn.tokenID = tokenID;
    burn.nUnits = nUnits;
    burn.nForm = nForm;
    burn.vchDest = fnDest ? std::vector<unsigned char>(ISSUED_BURN_REF_SIZE, 0) : vchDest;   // the hash comes below
    CMutableTransaction mtx;
    mtx.nIssuedOp = ISSUED_OP_BURN_V2;
    mtx.vchIssuedPayload = EncodeIssued(burn);
    if (nUnitsIn > nUnits) {
        // Token change, with every frozen unit the inputs carried (frozen units are never burnt).
        CPubKey pubChange;
        if (!pwallet->GetKeyFromPool(pubChange, true)) { strFail = "Keypool ran out"; return false; }
        mtx.vout.push_back(CTxOut(ISSUED_COIN_VALUE, GetScriptForDestination(pubChange.GetID())));
        mtx.vIssuedOut = {AnnexOut(0, tokenID, nUnitsIn - nUnits, nFrozenIn)};
    }
    std::function<bool(const CTransaction&)> fnPayload;
    if (fnDest) {
        // CommitIssuedTx calls this once the inputs and outputs are final and before it signs: the hash is made from
        // the transaction's actual first input, and made again if the inputs are ever picked again.
        fnPayload = [&](const CTransaction& tx) {
            if (tx.vin.empty())
                return false;
            burn.vchDest = fnDest(tx.vin[0].prevout);
            if (burn.vchDest.size() != ISSUED_BURN_REF_SIZE || fnAllZero(burn.vchDest))
                return false;
            mtx.vchIssuedPayload = EncodeIssued(burn);
            return true;
        };
    }
    return pwallet->CommitIssuedTx(strFail, txidOut, mtx, vPick, nFee, fnPayload);
}

const char* const ROTATE_NOT_YET =
    "Key rotation needs the gold and USD switch, which is not on at the next block on this network";

/** ROTATE_ISSUER: the current issuer key and the new one, both of which this wallet holds, sign vchNewKey (empty: a new
 *  key of this wallet, returned in it). The new key's signature: D-2026-12-24-1. */
bool WalletRotateIssuerKey(CWallet* pwallet, std::string& strFail, uint256& txidOut, const uint256& tokenID,
                           std::vector<unsigned char>& vchNewKey, const CAmount& nFee,
                           CMutableTransaction* pmtxCosign = nullptr)
{
    AssertLockHeld(cs_main);
    AssertLockHeld(pwallet->cs_wallet);
    if (!NativeOnNextBlock()) { strFail = ROTATE_NOT_YET; return false; }
    CIssuedToken token;
    if (!ReadKeyedToken(tokenID, token, strFail))
        return false;
    CKey keyIssuer;
    if (!pwallet->GetKey(CPubKey(token.vchIssuerKey).GetID(), keyIssuer)) {
        strFail = "This wallet doesn't hold the token's issuer key";
        return false;
    }
    if (vchNewKey.empty()) {
        if (pmtxCosign) { strFail = "cosign needs new_pubkey: the key another wallet holds, whose holder signs"; return false; }
        CPubKey pubNew;
        if (!pwallet->GetKeyFromPool(pubNew, false)) { strFail = "Keypool ran out"; return false; }
        vchNewKey = ToByteVector(pubNew);
    }
    if (vchNewKey == token.vchIssuerKey) { strFail = "new_pubkey is already the token's issuer key"; return false; }
    CKey keyNew;
    const bool fHoldNew = pwallet->GetKey(CPubKey(vchNewKey).GetID(), keyNew);
    if (!fHoldNew && !pmtxCosign) {
        strFail = "The new issuer key signs the change, and this wallet doesn't hold new_pubkey (leave it empty for a new "
                  "key of this wallet, or use cosign for its holder to sign with signissuedop)";
        return false;
    }
    if (fHoldNew && pmtxCosign) {
        strFail = "This wallet holds new_pubkey, so the change needs no other signer: leave cosign out";
        return false;
    }

    IssuedRotateIssuer rot;
    rot.tokenID = tokenID;
    rot.vchNewKey = vchNewKey;
    CMutableTransaction mtx;
    mtx.nIssuedOp = ISSUED_OP_ROTATE_ISSUER;
    mtx.vchIssuedPayload = EncodeIssued(rot);
    return pwallet->CommitIssuedTx(strFail, txidOut, mtx, {}, nFee, [&](const CTransaction& tx) {
        const uint256 hash = IssuedSigHash(tx);   // both signatures are left out of it
        if (!keyIssuer.Sign(hash, rot.vchIssuerSig) || (fHoldNew && !keyNew.Sign(hash, rot.vchNewKeySig)))
            return false;
        mtx.vchIssuedPayload = EncodeIssued(rot);
        return true;
    }, {}, 0, pmtxCosign);
}

/** ROTATE_FREEZE: both current keys and the new one, which this wallet must hold, sign vchNewKey (empty: remove the
 *  freeze key, and no third signature). As consensus: never added where none was declared, and never removed while any
 *  unit of the token is frozen. The new key's signature: D-2026-12-24-1. */
bool WalletRotateFreezeKey(CWallet* pwallet, std::string& strFail, uint256& txidOut, const uint256& tokenID,
                           const std::vector<unsigned char>& vchNewKey, const CAmount& nFee,
                           CMutableTransaction* pmtxCosign = nullptr)
{
    AssertLockHeld(cs_main);
    AssertLockHeld(pwallet->cs_wallet);
    if (!NativeOnNextBlock()) { strFail = ROTATE_NOT_YET; return false; }
    CIssuedToken token;
    if (!ReadKeyedToken(tokenID, token, strFail))
        return false;
    if (token.vchFreezeKey.empty()) {
        strFail = "The token has no freeze key (one is declared when the token is created, or never)";
        return false;
    }
    CKey keyIssuer, keyFreeze;
    const bool fIssuer = pwallet->GetKey(CPubKey(token.vchIssuerKey).GetID(), keyIssuer);
    const bool fFreeze = pwallet->GetKey(CPubKey(token.vchFreezeKey).GetID(), keyFreeze);
    if (!fIssuer || !fFreeze) {
        strFail = strprintf("A freeze-key change is signed by both the token's issuer key and its freeze key; this wallet "
                            "doesn't hold %s", !fIssuer && !fFreeze ? "either" : !fIssuer ? "the issuer key" : "the freeze key");
        return false;
    }
    if (vchNewKey == token.vchFreezeKey) { strFail = "new_pubkey is already the token's freeze key"; return false; }
    if (vchNewKey.empty() && token.nFrozenUnits > 0) {
        strFail = strprintf("%u units of this token are frozen: unfreeze them before removing the freeze key (nobody "
                            "could after)", token.nFrozenUnits);
        return false;
    }
    if (vchNewKey.empty() && pmtxCosign) {
        strFail = "A removal names no new key, so there is no one to co-sign: leave cosign out";
        return false;
    }
    CKey keyNew;
    const bool fHoldNew = !vchNewKey.empty() && pwallet->GetKey(CPubKey(vchNewKey).GetID(), keyNew);
    if (!vchNewKey.empty() && !fHoldNew && !pmtxCosign) {
        strFail = "The new freeze key signs the change, and this wallet doesn't hold new_pubkey (use cosign for its holder "
                  "to sign with signissuedop)";
        return false;
    }
    if (fHoldNew && pmtxCosign) {
        strFail = "This wallet holds new_pubkey, so the change needs no other signer: leave cosign out";
        return false;
    }

    IssuedRotateFreeze rot;
    rot.tokenID = tokenID;
    rot.vchNewKey = vchNewKey;
    CMutableTransaction mtx;
    mtx.nIssuedOp = ISSUED_OP_ROTATE_FREEZE;
    mtx.vchIssuedPayload = EncodeIssued(rot);
    return pwallet->CommitIssuedTx(strFail, txidOut, mtx, {}, nFee, [&](const CTransaction& tx) {
        const uint256 hash = IssuedSigHash(tx);   // every signature is left out of it
        if (!keyIssuer.Sign(hash, rot.vchIssuerSig) || !keyFreeze.Sign(hash, rot.vchFreezeSig))
            return false;
        if (fHoldNew && !keyNew.Sign(hash, rot.vchNewKeySig))
            return false;
        mtx.vchIssuedPayload = EncodeIssued(rot);
        return true;
    }, {}, 0, pmtxCosign);
}

} // namespace

// ---- The off-FreeBank burn reference (D-2026-12-23-3, draft 4 K; revised after qday's review) -----------------------
// Consensus sees only the 32-byte hash. The salt is derived per burn from the wallet's HD seed, so a wallet restored from
// its seed makes it again and can prove the burn; an app derives it the same way from its own seed. The burn's first
// input is in the salt, so two burns of the same units to the same ref never share a hash (which would link them on
// chain). The salt has a fixed length, so salt || ref parses one way. Domain strings are their ASCII bytes, with no
// length prefix and no NUL; the hash is one SHA-256, not the double hash.

static const char BURN_KEY_DOMAIN[] = "FreeBank burn key v1";
static const char BURN_SALT_DOMAIN[] = "FreeBank burn salt v1";
static const char BURN_REF_DOMAIN[] = "FreeBank burn reference v1";
static const size_t BURN_SALT_SIZE = 16;
static const size_t BURN_REF_MAX = 64;   // the reference: 1-64 bytes of text, as given

std::vector<unsigned char> BurnReferenceHash(const std::vector<unsigned char>& vchSalt, const std::string& strRef)
{
    std::vector<unsigned char> vchHash(CSHA256::OUTPUT_SIZE);
    CSHA256()
        .Write((const unsigned char*)BURN_REF_DOMAIN, sizeof(BURN_REF_DOMAIN) - 1)
        .Write(vchSalt.data(), vchSalt.size())
        .Write((const unsigned char*)strRef.data(), strRef.size())
        .Finalize(vchHash.data());
    return vchHash;
}

void DeriveBurnReference(const CKey& keySeed, const uint256& tokenID, const COutPoint& firstIn, uint64_t nUnits,
                         const std::string& strRef, std::vector<unsigned char>& vchSalt, std::vector<unsigned char>& vchHash)
{
    // k_burn = HMAC-SHA256(seed, "FreeBank burn key v1"). Kept in memory only, and wiped after use.
    unsigned char kBurn[CHMAC_SHA256::OUTPUT_SIZE];
    CHMAC_SHA256(keySeed.begin(), keySeed.size())
        .Write((const unsigned char*)BURN_KEY_DOMAIN, sizeof(BURN_KEY_DOMAIN) - 1)
        .Finalize(kBurn);
    // salt = HMAC-SHA256(k_burn, "FreeBank burn salt v1" || token id (32 bytes, serialized order) || the burn's first
    //        input (txid 32 bytes, serialized order; vout 4 bytes LE) || units (8 bytes LE) || ref), first 16 bytes
    unsigned char vchVout[4], vchUnits[8];
    WriteLE32(vchVout, firstIn.n);
    WriteLE64(vchUnits, nUnits);
    unsigned char mac[CHMAC_SHA256::OUTPUT_SIZE];
    CHMAC_SHA256(kBurn, sizeof(kBurn))
        .Write((const unsigned char*)BURN_SALT_DOMAIN, sizeof(BURN_SALT_DOMAIN) - 1)
        .Write(tokenID.begin(), tokenID.size())
        .Write(firstIn.hash.begin(), firstIn.hash.size())
        .Write(vchVout, sizeof(vchVout))
        .Write(vchUnits, sizeof(vchUnits))
        .Write((const unsigned char*)strRef.data(), strRef.size())
        .Finalize(mac);
    vchSalt.assign(mac, mac + BURN_SALT_SIZE);
    memory_cleanse(kBurn, sizeof(kBurn));
    memory_cleanse(mac, sizeof(mac));
    vchHash = BurnReferenceHash(vchSalt, strRef);
}

// ---- Token pools ---------------------------------------------------------------------------------------------------

namespace {

/** The pool's current custody pair: the record's, followed along any pending pool ops in the mempool (each spends the
 *  pair and makes the next), with the units and sats each coin holds. vChain gets the txids followed, oldest first;
 *  pool.outToken stays the record's confirmed custody coin, where the chain starts. */
bool PoolCustodyTip(const uint256& tokenID, CTokenPool& pool, std::pair<COutPoint, CTxOut>& token,
                    std::pair<COutPoint, CTxOut>& sats, uint64_t& nUnits, std::vector<uint256>& vChain,
                    std::string& strFail)
{
    AssertLockHeld(cs_main);
    vChain.clear();
    {
        CUnitsView view(punitsdb.get());
        if (!view.Get(TokenPoolKey(tokenID), pool)) { strFail = "The token has no pool"; return false; }
    }
    COutPoint outToken = pool.outToken, outSats = pool.outSats;
    nUnits = pool.nUnits;
    CAmount nSats = pool.nSats;
    {
        LOCK(mempool.cs);
        for (;;) {
            auto it = mempool.mapNextTx.find(outToken);
            if (it == mempool.mapNextTx.end())
                break;
            const CTransaction& next = *it->second;
            if (next.nVersion != TRANSACTION_TOKEN_VERSION || !IsIssuedPoolOp(next.nIssuedOp) || next.vout.size() < 2)
                break;
            const CIssuedOut* p0 = FindIssuedOut(next, 0);
            if (!p0)
                break;
            outToken = COutPoint(next.GetHash(), 0);
            outSats = COutPoint(next.GetHash(), 1);
            nUnits = p0->nUnits;
            nSats = next.vout[1].nValue;
            vChain.push_back(next.GetHash());
        }
    }
    const CScript script = TokenPoolScript(tokenID);
    token = std::make_pair(outToken, CTxOut(0, script));
    sats = std::make_pair(outSats, CTxOut(nSats, script));
    // The token custody coin's own dust value: read it from wherever it is.
    Coin coin;
    {
        LOCK(mempool.cs);
        CCoinsViewMemPool viewMempool(pcoinsTip.get(), mempool);
        if (!viewMempool.GetCoin(outToken, coin) || coin.IsSpent()) { strFail = "The pool's custody coin is missing"; return false; }
    }
    token.second.nValue = coin.out.nValue;
    pool.nUnits = nUnits;
    pool.nSats = nSats;
    return true;
}

} // namespace

bool CWallet::CreateTokenPool(std::string& strFail, uint256& txidOut, const uint256& tokenID, uint64_t nUnits,
                              const CAmount& nSats, uint32_t nFeeBps, const CAmount& nFee)
{
    AssertLockHeld(cs_main);
    AssertLockHeld(cs_wallet);
    std::vector<CIssuedWalletCoin> vCoins, vPick;
    ListIssuedCoins(tokenID, vCoins);
    uint64_t nUnitsIn = 0, nFrozenIn = 0;
    if (!PickTokenCoins(vCoins, nUnits, vPick, nUnitsIn, nFrozenIn)) { strFail = "Insufficient unfrozen token units"; return false; }
    uint64_t nLpOut = 0, nLpSupply = 0;
    if (!PoolLpMintInitial(nUnits, nSats, nLpOut, nLpSupply)) { strFail = "Pool too small (sqrt(units * sats) must exceed 1000)"; return false; }
    CPubKey pubLp, pubChange;
    if (!GetKeyFromPool(pubLp, true) || !GetKeyFromPool(pubChange, true)) { strFail = "Keypool ran out"; return false; }

    IssuedPoolCreate x;
    x.tokenID = tokenID;
    x.nFeeBps = nFeeBps;
    x.nInitUnits = nUnits;
    x.nInitSats = nSats;
    x.nLpOut = nLpOut;
    CMutableTransaction mtx;
    mtx.nIssuedOp = ISSUED_OP_POOL_CREATE;
    mtx.vchIssuedPayload = EncodeIssued(x);
    mtx.vout.push_back(CTxOut(ISSUED_COIN_VALUE, TokenPoolScript(tokenID)));
    mtx.vout.push_back(CTxOut(nSats, TokenPoolScript(tokenID)));
    mtx.vout.push_back(CTxOut(ISSUED_COIN_VALUE, GetScriptForDestination(pubLp.GetID())));
    mtx.vIssuedOut = {AnnexOut(0, tokenID, nUnits, 0), AnnexOut(2, LpTokenID(tokenID), nLpOut, 0)};
    if (nUnitsIn > nUnits) {
        mtx.vout.push_back(CTxOut(ISSUED_COIN_VALUE, GetScriptForDestination(pubChange.GetID())));
        mtx.vIssuedOut.push_back(AnnexOut(3, tokenID, nUnitsIn - nUnits, nFrozenIn));
    } else if (nFrozenIn) {
        strFail = "Frozen units can't enter a pool";
        return false;
    }
    if (!AddCreationBurn(mtx, strFail))   // after every annex output, so the annex's indices stand
        return false;
    return CommitIssuedTx(strFail, txidOut, mtx, vPick, nFee, nullptr);
}

bool CWallet::AddTokenLiquidity(std::string& strFail, uint256& txidOut, const uint256& tokenID, uint64_t nUnits,
                                const CAmount& nFee, const CAmount& nMaxSats)
{
    AssertLockHeld(cs_main);
    AssertLockHeld(cs_wallet);
    CTokenPool pool;
    std::pair<COutPoint, CTxOut> cToken, cSats;
    uint64_t nReserveUnits = 0;
    std::vector<uint256> vChain;
    if (!PoolCustodyTip(tokenID, pool, cToken, cSats, nReserveUnits, vChain, strFail))
        return false;
    const CAmount nSats = (CAmount)(((unsigned __int128)nUnits * pool.nSats + pool.nUnits - 1) / pool.nUnits);   // ceil
    // The caller's bound: the pool's ratio follows its pending transactions, so a buy pushed into the mempool
    // first could raise the sats this add takes. max_sats refuses to build above it.
    if (nMaxSats > 0 && nSats > nMaxSats) {
        strFail = strprintf("The pool's ratio now asks %d sats for these units, above max_sats %d", nSats, nMaxSats);
        return false;
    }
    uint64_t nMinted = 0;
    if (!PoolLpMintProportional(nUnits, nSats, pool.nUnits, pool.nSats, pool.nLpSupply, nMinted)) {
        strFail = "Liquidity too small to mint a share";
        return false;
    }
    std::vector<CIssuedWalletCoin> vCoins, vPick;
    ListIssuedCoins(tokenID, vCoins);
    uint64_t nUnitsIn = 0, nFrozenIn = 0;
    if (!PickTokenCoins(vCoins, nUnits, vPick, nUnitsIn, nFrozenIn)) { strFail = "Insufficient unfrozen token units"; return false; }
    CPubKey pubLp, pubChange;
    if (!GetKeyFromPool(pubLp, true) || !GetKeyFromPool(pubChange, true)) { strFail = "Keypool ran out"; return false; }

    IssuedPoolAdd x;
    x.tokenID = tokenID;
    x.nPriorLpSupply = pool.nLpSupply;
    x.nAddUnits = nUnits;
    x.nAddSats = nSats;
    x.nLpMinted = nMinted;
    CMutableTransaction mtx;
    mtx.nIssuedOp = ISSUED_OP_POOL_ADD;
    mtx.vchIssuedPayload = EncodeIssued(x);
    mtx.vout.push_back(CTxOut(cToken.second.nValue, TokenPoolScript(tokenID)));
    mtx.vout.push_back(CTxOut(pool.nSats + nSats, TokenPoolScript(tokenID)));
    mtx.vout.push_back(CTxOut(ISSUED_COIN_VALUE, GetScriptForDestination(pubLp.GetID())));
    mtx.vIssuedOut = {AnnexOut(0, tokenID, pool.nUnits + nUnits, 0), AnnexOut(2, LpTokenID(tokenID), nMinted, 0)};
    if (nUnitsIn > nUnits) {
        mtx.vout.push_back(CTxOut(ISSUED_COIN_VALUE, GetScriptForDestination(pubChange.GetID())));
        mtx.vIssuedOut.push_back(AnnexOut(3, tokenID, nUnitsIn - nUnits, nFrozenIn));
    }
    if (!CommitIssuedTx(strFail, txidOut, mtx, vPick, nFee, nullptr, {cToken, cSats}))
        return false;
    RecordPoolCustodyChain(this, txidOut, pool.outToken, vChain);
    return true;
}

bool CWallet::RemoveTokenLiquidity(std::string& strFail, uint256& txidOut, const uint256& tokenID, uint64_t nLp,
                                   const CAmount& nFee)
{
    AssertLockHeld(cs_main);
    AssertLockHeld(cs_wallet);
    CTokenPool pool;
    std::pair<COutPoint, CTxOut> cToken, cSats;
    uint64_t nReserveUnits = 0;
    std::vector<uint256> vChain;
    if (!PoolCustodyTip(tokenID, pool, cToken, cSats, nReserveUnits, vChain, strFail))
        return false;
    uint64_t nUnitsOut = 0;
    CAmount nSatsOut = 0;
    if (!PoolLpRedeemAmounts(nLp, pool.nUnits, pool.nSats, pool.nLpSupply, nUnitsOut, nSatsOut)) {
        strFail = "That many shares can't be removed (the pool keeps its floor)";
        return false;
    }
    const uint256 lpID = LpTokenID(tokenID);
    std::vector<CIssuedWalletCoin> vCoins, vPick;
    ListIssuedCoins(lpID, vCoins);
    uint64_t nLpIn = 0, nFrozenIn = 0;
    if (!PickTokenCoins(vCoins, nLp, vPick, nLpIn, nFrozenIn)) { strFail = "Insufficient LP shares"; return false; }
    CPubKey pubOut, pubChange;
    if (!GetKeyFromPool(pubOut, true) || !GetKeyFromPool(pubChange, true)) { strFail = "Keypool ran out"; return false; }

    IssuedPoolRemove x;
    x.tokenID = tokenID;
    x.nPriorLpSupply = pool.nLpSupply;
    x.nBurnLp = nLp;
    x.nUnitsOut = nUnitsOut;
    x.nSatsOut = nSatsOut;
    CMutableTransaction mtx;
    mtx.nIssuedOp = ISSUED_OP_POOL_REMOVE;
    mtx.vchIssuedPayload = EncodeIssued(x);
    mtx.vout.push_back(CTxOut(cToken.second.nValue, TokenPoolScript(tokenID)));
    mtx.vout.push_back(CTxOut(pool.nSats - nSatsOut, TokenPoolScript(tokenID)));
    mtx.vIssuedOut = {AnnexOut(0, tokenID, pool.nUnits - nUnitsOut, 0)};
    uint32_t n = 2;
    if (nUnitsOut > 0) {
        mtx.vout.push_back(CTxOut(ISSUED_COIN_VALUE, GetScriptForDestination(pubOut.GetID())));
        mtx.vIssuedOut.push_back(AnnexOut(n++, tokenID, nUnitsOut, 0));
    }
    if (nLpIn > nLp) {
        mtx.vout.push_back(CTxOut(ISSUED_COIN_VALUE, GetScriptForDestination(pubChange.GetID())));
        mtx.vIssuedOut.push_back(AnnexOut(n++, lpID, nLpIn - nLp, nFrozenIn));
    }
    if (!CommitIssuedTx(strFail, txidOut, mtx, vPick, nFee, nullptr, {cToken, cSats}))
        return false;
    RecordPoolCustodyChain(this, txidOut, pool.outToken, vChain);
    return true;
}

bool CWallet::SwapToken(std::string& strFail, uint256& txidOut, const uint256& tokenID, bool fSell, uint64_t nAmountIn,
                        const CAmount& nFee, uint64_t nMinOut)
{
    AssertLockHeld(cs_main);
    AssertLockHeld(cs_wallet);
    CTokenPool pool;
    std::pair<COutPoint, CTxOut> cToken, cSats;
    uint64_t nReserveUnits = 0;
    std::vector<uint256> vChain;
    if (!PoolCustodyTip(tokenID, pool, cToken, cSats, nReserveUnits, vChain, strFail))
        return false;
    uint64_t nOut = 0;
    const bool fOk = fSell ? PoolSwapOut(nAmountIn, pool.nUnits, (uint64_t)pool.nSats, pool.nFeeBps, nOut)
                           : PoolSwapOut(nAmountIn, (uint64_t)pool.nSats, pool.nUnits, pool.nFeeBps, nOut);
    if (!fOk) { strFail = "Swap out of range for the pool"; return false; }
    // The caller's bound: the exact output follows the pool's pending transactions; min_out refuses to build below
    // it (the chain then holds the swap to that exact output).
    if (nMinOut > 0 && nOut < nMinOut) {
        strFail = strprintf("The pool now gives %u for this swap, below min_out %u", nOut, nMinOut);
        return false;
    }

    IssuedPoolSwap x;
    x.tokenID = tokenID;
    x.fSellTokens = fSell ? 1 : 0;
    x.nAmountIn = nAmountIn;
    x.nAmountOut = nOut;
    CMutableTransaction mtx;
    mtx.nIssuedOp = ISSUED_OP_POOL_SWAP;
    mtx.vchIssuedPayload = EncodeIssued(x);
    mtx.vout.push_back(CTxOut(cToken.second.nValue, TokenPoolScript(tokenID)));
    std::vector<CIssuedWalletCoin> vPick;
    if (fSell) {
        // Token units in; the sats out come back as this wallet's change (the custody coin shrinks).
        mtx.vout.push_back(CTxOut(pool.nSats - (CAmount)nOut, TokenPoolScript(tokenID)));
        mtx.vIssuedOut = {AnnexOut(0, tokenID, pool.nUnits + nAmountIn, 0)};
        std::vector<CIssuedWalletCoin> vCoins;
        ListIssuedCoins(tokenID, vCoins);
        uint64_t nUnitsIn = 0, nFrozenIn = 0;
        if (!PickTokenCoins(vCoins, nAmountIn, vPick, nUnitsIn, nFrozenIn)) { strFail = "Insufficient unfrozen token units"; return false; }
        if (nUnitsIn > nAmountIn) {
            CPubKey pubChange;
            if (!GetKeyFromPool(pubChange, true)) { strFail = "Keypool ran out"; return false; }
            mtx.vout.push_back(CTxOut(ISSUED_COIN_VALUE, GetScriptForDestination(pubChange.GetID())));
            mtx.vIssuedOut.push_back(AnnexOut(2, tokenID, nUnitsIn - nAmountIn, nFrozenIn));
        }
    } else {
        mtx.vout.push_back(CTxOut(pool.nSats + (CAmount)nAmountIn, TokenPoolScript(tokenID)));
        mtx.vIssuedOut = {AnnexOut(0, tokenID, pool.nUnits - nOut, 0)};
        CPubKey pubOut;
        if (!GetKeyFromPool(pubOut, true)) { strFail = "Keypool ran out"; return false; }
        mtx.vout.push_back(CTxOut(ISSUED_COIN_VALUE, GetScriptForDestination(pubOut.GetID())));
        mtx.vIssuedOut.push_back(AnnexOut(2, tokenID, nOut, 0));
    }
    if (!CommitIssuedTx(strFail, txidOut, mtx, vPick, nFee, nullptr, {cToken, cSats}))
        return false;
    RecordPoolCustodyChain(this, txidOut, pool.outToken, vChain);
    return true;
}

static bool HouseApproverKeys(const CWallet& wallet, const CHouse& house, std::vector<uint32_t>& vIdx, std::vector<CKey>& vKey)
{
    vIdx.clear();
    vKey.clear();
    for (uint32_t i = 0; i < house.vPartner.size() && vIdx.size() < house.nThresholdM; i++) {
        if (house.vPartner[i].status != HOUSE_PARTNER_ACTIVE)
            continue;
        CKey k;
        if (wallet.GetKey(CPubKey(house.vPartner[i].vchPubKey).GetID(), k)) {
            vIdx.push_back(i);
            vKey.push_back(k);
        }
    }
    return vIdx.size() >= house.nThresholdM;
}

// ---- The house's rate (HOUSE_OP_RATE) and charter (HOUSE_OP_CHARTER) ----

static bool CommitHouseOp(CWallet* pwallet, std::string& strFail, uint256& txidOut, uint8_t nOp, const CAmount& nFee,
                          const std::function<bool(const CTransaction&, CMutableTransaction&)>& fnSign,
                          uint32_t nRateSetKeyHouse = 0)
{
    CMutableTransaction mtx;
    mtx.nVersion = TRANSACTION_HOUSE_VERSION;
    mtx.nHouseOp = nOp;
    return pwallet->CommitIssuedTx(strFail, txidOut, mtx, std::vector<CIssuedWalletCoin>(), nFee,
                                   [&](const CTransaction& tx) { return fnSign(tx, mtx); }, {}, nRateSetKeyHouse);
}

/** nUsdBid 0: an ECX rate only (HOUSE_RATE_POST). Else, from the gold and USD switch, the USD rate in cents per gram with
 *  it (HOUSE_RATE_POST_USD, D-2026-12-23-3): the same spread in its own series, and both land or neither. */
static bool WalletPostHouseRate(CWallet* pwallet, std::string& strFail, uint256& txidOut, uint32_t nHouseID, uint64_t nBid,
                                uint64_t nAsk, const CAmount& nFee, uint64_t nUsdBid = 0, uint64_t nUsdAsk = 0)
{
    AssertLockHeld(cs_main);
    AssertLockHeld(pwallet->cs_wallet);
    const Consensus::GramParams& gp = Params().GetConsensus().GramAt(chainActive.Height() + 1);
    if (!HouseRateShapeOK(nBid, nAsk, gp.nRateSpreadBps)) {
        strFail = strprintf("Need 0 < bid <= ask <= bid x %.2f", 1.0 + gp.nRateSpreadBps / 10000.0); return false;
    }
    const bool fUsd = nUsdBid != 0;
    if (fUsd) {
        if (!NativeTokensOn(chainActive.Height() + 1)) {
            strFail = "A USD rate needs the gold and USD switch, which is not on at the next block on this network";
            return false;
        }
        if (!HouseRateShapeOK(nUsdBid, nUsdAsk, gp.nRateSpreadBps)) {
            strFail = strprintf("Need 0 < usd_bid <= usd_ask <= usd_bid x %.2f", 1.0 + gp.nRateSpreadBps / 10000.0);
            return false;
        }
    }
    std::vector<unsigned char> vchKey;
    if (!HouseRateKeyForChecks(ReadView::SoFar, nHouseID, vchKey)) { strFail = "The house has no rate key yet (sethouseratekey)"; return false; }
    CKey key;
    if (!pwallet->GetKey(CPubKey(vchKey).GetID(), key)) { strFail = "This wallet doesn't hold the house's rate key"; return false; }
    CHouse house;
    if (!phousetree->GetHouse(nHouseID, house)) { strFail = "Unknown house"; return false; }
    HouseRate rate;
    rate.nHouseID = nHouseID;
    rate.houseID = house.houseID;   // signed for this house, not whichever holds the dense id
    rate.nKind = fUsd ? HOUSE_RATE_POST_USD : HOUSE_RATE_POST;
    rate.nBid = nBid;
    rate.nAsk = nAsk;
    if (fUsd) {
        rate.nUsdBid = nUsdBid;
        rate.nUsdAsk = nUsdAsk;
    }
    rate.nPrevSeq = HouseRatePostSeqForChecks(ReadView::SoFar, nHouseID);   // a POST names the post count
    return CommitHouseOp(pwallet, strFail, txidOut, HOUSE_OP_RATE, nFee, [&](const CTransaction&, CMutableTransaction& m) {
        m.vchHousePayload = EncodeIssued(rate);   // in place first: the signature covers the whole tx
        if (!key.Sign(HouseRateSigHash(CTransaction(m)), rate.vchRateSig))
            return false;
        m.vchHousePayload = EncodeIssued(rate);
        return true;
    });
}

static bool WalletHouseApproved(CWallet* pwallet, std::string& strFail, const CHouse& house, std::vector<uint32_t>& vIdx,
                                std::vector<CKey>& vKey)
{
    if (!HouseApproverKeys(*pwallet, house, vIdx, vKey)) {
        strFail = strprintf("This wallet holds fewer than %u of the house's partner keys", house.nThresholdM); return false;
    }
    return true;
}

static bool WalletSetHouseRateKey(CWallet* pwallet, std::string& strFail, uint256& txidOut, uint32_t nHouseID,
                                  const CPubKey& pubKey, const CAmount& nFee)
{
    AssertLockHeld(cs_main);
    AssertLockHeld(pwallet->cs_wallet);
    CHouse house;
    if (!phousetree->GetHouse(nHouseID, house)) { strFail = "Unknown house"; return false; }
    std::vector<uint32_t> vIdx;
    std::vector<CKey> vKey;
    if (!WalletHouseApproved(pwallet, strFail, house, vIdx, vKey)) return false;
    if (!pubKey.IsCompressed()) { strFail = "The rate key must be a compressed public key"; return false; }
    HouseRate rate;
    rate.nHouseID = nHouseID;
    rate.houseID = house.houseID;   // signed for this house, not whichever holds the dense id
    rate.nKind = HOUSE_RATE_SETKEY;
    rate.vchRatePubKey = std::vector<unsigned char>(pubKey.begin(), pubKey.end());
    rate.nPrevSeq = HouseRateKeySeqForChecks(ReadView::SoFar, nHouseID);   // a SETKEY names the key count
    return CommitHouseOp(pwallet, strFail, txidOut, HOUSE_OP_RATE, nFee, [&](const CTransaction&, CMutableTransaction& m) {
        m.vchHousePayload = EncodeIssued(rate);   // in place first: the signatures cover the whole tx
        const uint256 h = HouseRateSigHash(CTransaction(m));
        rate.vApproverIndex = vIdx;
        rate.vApproverSig.assign(vKey.size(), {});
        for (size_t i = 0; i < vKey.size(); i++)
            if (!vKey[i].Sign(h, rate.vApproverSig[i]))
                return false;
        m.vchHousePayload = EncodeIssued(rate);
        return true;
    }, nHouseID);   // a SETKEY evicts the house's pooled POST for free: confirmed coins then (SEC-12-10-4)
}

static bool WalletHouseCharter(CWallet* pwallet, std::string& strFail, uint256& txidOut, HouseCharter op, const CAmount& nFee)
{
    AssertLockHeld(cs_main);
    AssertLockHeld(pwallet->cs_wallet);
    CHouse house;
    if (!phousetree->GetHouse(op.nHouseID, house)) { strFail = "Unknown house"; return false; }
    op.houseID = house.houseID;   // signed for this house, not whichever holds the dense id
    op.nPrevSeq = HouseCharterSeqForChecks(ReadView::SoFar, op.nHouseID);   // a charter op names the charter op count
    if (op.nKind == HOUSE_CHARTER_REMOVE || op.nKind == HOUSE_CHARTER_RELATED) {
        // Switch-on: name the token at the index, so the signed op can't land on another one if an ADD
        // renumbers the list first (consensus refuses the mismatch).
        CHouseCharter charter;
        CUnitsView view(punitsdb.get());
        if (!view.Get(HouseCharterKey(op.nHouseID), charter) || op.nIndex >= charter.vToken.size()) {
            strFail = "No charter entry at that index"; return false;
        }
        op.nChainID = charter.vToken[op.nIndex].nChainID;
        op.vchContract = charter.vToken[op.nIndex].vchContract;
    }
    std::vector<uint32_t> vIdx;
    std::vector<CKey> vKey;
    if (!WalletHouseApproved(pwallet, strFail, house, vIdx, vKey)) return false;
    return CommitHouseOp(pwallet, strFail, txidOut, HOUSE_OP_CHARTER, nFee, [&](const CTransaction&, CMutableTransaction& m) {
        m.vchHousePayload = EncodeIssued(op);   // in place first: the signatures cover the whole tx
        const uint256 h = HouseCharterSigHash(CTransaction(m));
        op.vApproverIndex = vIdx;
        op.vApproverSig.assign(vKey.size(), {});
        for (size_t i = 0; i < vKey.size(); i++)
            if (!vKey[i].Sign(h, op.vApproverSig[i]))
                return false;
        m.vchHousePayload = EncodeIssued(op);
        return true;
    });
}

// ---- RPCs ----------------------------------------------------------------------------------------------------------

namespace {

uint256 ParseTokenID(const UniValue& v)
{
    const uint256 id = ParseHashV(v, "token_id");
    if (id.IsNull())
        throw JSONRPCError(RPC_INVALID_PARAMETER, "token_id is null");
    return id;
}

uint64_t ParseUnits(const UniValue& v)
{
    const int64_t n = v.get_int64();
    if (n <= 0 || n > MAX_MONEY)
        throw JSONRPCError(RPC_INVALID_PARAMETER, "units out of range");
    return (uint64_t)n;
}

std::vector<unsigned char> ParseBytes20(const UniValue& v, const std::string& strName)
{
    std::string str = v.get_str();
    if (str.size() >= 2 && str[0] == '0' && (str[1] == 'x' || str[1] == 'X'))
        str = str.substr(2);
    if (str.size() != 40 || !IsHex(str))
        throw JSONRPCError(RPC_INVALID_PARAMETER, strName + " must be 20 bytes of hex (an Ethereum address)");
    return ParseHex(str);
}

CAmount ParseFee(const JSONRPCRequest& request, size_t nIndex)
{
    if (request.params.size() > nIndex && !request.params[nIndex].isNull())
        return AmountFromValue(request.params[nIndex]);
    return 100000;
}

CWallet* WalletOrThrow(const JSONRPCRequest& request)
{
    CWallet* const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp))
        return nullptr;
    return pwallet;
}

// ---- Gold and USD arguments (D-2026-12-23-3) ----

/** 1..nMax bytes of printable ASCII, no space at either end: CheckIssuedShape's rule for a backing statement and a
 *  unit name, checked here for a clear message. */
bool IsPrintableAscii(const std::string& str, size_t nMax)
{
    if (str.empty() || str.size() > nMax || str.front() == ' ' || str.back() == ' ')
        return false;
    return std::all_of(str.begin(), str.end(), [](unsigned char c) { return c >= 0x20 && c <= 0x7e; });
}

/** An upstream id as CheckIssuedShape takes it: 1-32 of a-z, 0-9 and '-'. */
bool IsUpstreamName(const std::string& str)
{
    return !str.empty() && str.size() <= ISSUED_UPSTREAM_MAX &&
           std::all_of(str.begin(), str.end(), [](char c) { return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-'; });
}

/** A token key as consensus takes one: a compressed public key on the curve, 33 bytes of hex. */
std::vector<unsigned char> ParseTokenPubKey(const UniValue& v, const std::string& strName)
{
    const std::string str = v.get_str();
    const std::vector<unsigned char> vch = IsHex(str) ? ParseHex(str) : std::vector<unsigned char>();
    if (vch.size() != CPubKey::COMPRESSED_PUBLIC_KEY_SIZE || !CPubKey(vch).IsFullyValid())
        throw JSONRPCError(RPC_INVALID_PARAMETER, strName + " must be a compressed public key (33 bytes of hex)");
    return vch;
}

/** An off-FreeBank burn's reference: 1-64 bytes of text, as given (UTF-8). */
std::string ParseBurnRef(const UniValue& v)
{
    const std::string str = v.get_str();
    if (str.empty() || str.size() > BURN_REF_MAX)
        throw JSONRPCError(RPC_INVALID_PARAMETER, "ref must be 1-64 bytes of text");
    return str;
}

/** The wallet's HD seed key, which the burn reference's salt is derived from; false for a wallet with none. */
bool WalletBurnSeed(CWallet* pwallet, CKey& keySeed)
{
    LOCK(pwallet->cs_wallet);
    return pwallet->IsHDEnabled() && pwallet->GetKey(pwallet->GetHDChain().masterKeyID, keySeed);
}

const char* KindName(uint8_t nKind)
{
    return nKind == ISSUED_KIND_GOLD_MG ? "gold_mg" : nKind == ISSUED_KIND_USD_CENTS ? "usd_cents" :
           nKind == ISSUED_KIND_POOL_LP ? "pool_lp" : nKind == ISSUED_KIND_GENERAL ? "general" : "unknown";
}

UniValue BurnFormsToUniv(uint8_t nForms)
{
    UniValue arr(UniValue::VARR);
    if (nForms & ISSUED_BURN_ETHEREUM)
        arr.push_back("ethereum");
    if (nForms & ISSUED_BURN_OFFCHAIN)
        arr.push_back("offchain");
    return arr;
}

UniValue TokenToUniv(const CIssuedToken& t)
{
    UniValue o(UniValue::VOBJ);
    o.pushKV("token_id", t.tokenID.GetHex());
    o.pushKV("kind", KindName(t.nKind));
    o.pushKV("ticker", t.strTicker);
    o.pushKV("issuer_key", HexStr(t.vchIssuerKey));
    o.pushKV("freeze_key", HexStr(t.vchFreezeKey));
    o.pushKV("backing_contract", "0x" + HexStr(t.vchBackingContract));
    o.pushKV("backing_address", "0x" + HexStr(t.vchBackingAddress));
    o.pushKV("upstream", t.strUpstream);
    o.pushKV("issuer_house", (uint64_t)t.nIssuerHouseID);
    o.pushKV("create_height", t.nCreateHeight);
    o.pushKV("supply", (uint64_t)t.nSupply);
    o.pushKV("burns_queued", (uint64_t)t.nBurnSeq);
    // Gold and USD (D-2026-12-23-3): a general token's unit, the backing form and the burn rules the issuer declared. A
    // CREATE token reads as Ethereum backing, the Ethereum burn form and a 1,000-unit minimum; LP shares as neither.
    o.pushKV("unit_name", t.strUnitName);
    o.pushKV("decimals", (int)t.nDecimals);
    o.pushKV("backing", t.nBackingForm == ISSUED_BACKING_ETHEREUM ? "ethereum" :
                        t.nBackingForm == ISSUED_BACKING_OFFCHAIN ? "offchain" : "none");
    o.pushKV("backing_statement", t.strBackingStatement);
    o.pushKV("burn_forms", BurnFormsToUniv(t.nBurnForms));
    o.pushKV("burn_min_units", t.nBurnMinUnits);
    o.pushKV("frozen_units", t.nFrozenUnits);
    // D-2026-12-23-4: "the app shows each token's current keys and when each last changed".
    o.pushKV("issuer_key_height", (uint64_t)t.nIssuerKeyHeight);
    o.pushKV("freeze_key_height", (uint64_t)t.nFreezeKeyHeight);
    return o;
}

/** createissuedtoken's options (kinds gold, usd and general): a JSON object, or a string holding one (bitcoin-cli
 *  passes it so). An unknown key is refused, so a misspelt option is never silently left out. */
void ParseCreateV2Options(uint8_t nKind, const UniValue& vOptions, IssuedCreateV2& c, bool& fWalletFreezeKey,
                          bool& fCosign)
{
    UniValue o;
    if (vOptions.isObject())
        o = vOptions;
    else if (!vOptions.isStr() || !o.read(vOptions.get_str()) || !o.isObject())
        throw JSONRPCError(RPC_INVALID_PARAMETER, "options must be a JSON object");
    static const std::set<std::string> setKeys = {"backing", "backing_contract", "backing_address", "backing_statement",
                                                  "burn_forms", "burn_min", "unit_name", "decimals", "freeze_key", "upstream",
                                                  "cosign"};
    for (const std::string& strKey : o.getKeys())
        if (!setKeys.count(strKey))
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Unknown option: " + strKey);
    c.nKind = nKind;

    // The unit: gold counts mg and usd counts cents; a general token names its unit, with decimals (shown, counted
    // nowhere).
    const UniValue& vUnit = find_value(o, "unit_name");
    const UniValue& vDecimals = find_value(o, "decimals");
    if (nKind == ISSUED_KIND_GENERAL) {
        if (!vUnit.isStr() || !IsPrintableAscii(vUnit.get_str(), ISSUED_UNIT_NAME_MAX))
            throw JSONRPCError(RPC_INVALID_PARAMETER, "A general token needs unit_name: 1-12 printable ASCII characters, no "
                               "space at either end");
        c.strUnitName = vUnit.get_str();
        if (!vDecimals.isNull()) {
            const int n = vDecimals.get_int();
            if (n < 0 || n > ISSUED_DECIMALS_MAX)
                throw JSONRPCError(RPC_INVALID_PARAMETER, "decimals 0-8");
            c.nDecimals = (uint8_t)n;
        }
    } else if (!vUnit.isNull() || !vDecimals.isNull()) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "unit_name and decimals are for general tokens: gold counts mg and usd "
                           "counts cents");
    }

    // The backing: on Ethereum (a contract and the account holding it) or off FreeBank (a statement). The chain checks
    // shape only.
    const UniValue& vBacking = find_value(o, "backing");
    const UniValue& vContract = find_value(o, "backing_contract");
    const UniValue& vAddress = find_value(o, "backing_address");
    const UniValue& vStatement = find_value(o, "backing_statement");
    const std::string strBacking = vBacking.isStr() ? vBacking.get_str() : "";
    if (strBacking == "ethereum") {
        if (vContract.isNull() || vAddress.isNull() || !vStatement.isNull())
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Ethereum backing takes backing_contract and backing_address, and no "
                               "backing_statement");
        c.nBackingForm = ISSUED_BACKING_ETHEREUM;
        c.vchBackingContract = ParseBytes20(vContract, "backing_contract");
        c.vchBackingAddress = ParseBytes20(vAddress, "backing_address");
    } else if (strBacking == "offchain") {
        if (!vContract.isNull() || !vAddress.isNull())
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Off-FreeBank backing takes backing_statement, and no backing_contract "
                               "or backing_address");
        if (!vStatement.isStr() || !IsPrintableAscii(vStatement.get_str(), ISSUED_STATEMENT_MAX))
            throw JSONRPCError(RPC_INVALID_PARAMETER, "backing_statement: where and by whom the asset is held, 1-64 "
                               "printable ASCII characters, no space at either end");
        c.nBackingForm = ISSUED_BACKING_OFFCHAIN;
        c.strBackingStatement = vStatement.get_str();
    } else {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "backing must be \"ethereum\" or \"offchain\"");
    }

    // The burn forms the issuer redeems (default: the backing's own) and its smallest redemption (default: the kind's
    // floor).
    const UniValue& vForms = find_value(o, "burn_forms");
    if (vForms.isNull()) {
        c.nBurnForms = c.nBackingForm == ISSUED_BACKING_ETHEREUM ? ISSUED_BURN_ETHEREUM : ISSUED_BURN_OFFCHAIN;
    } else {
        if (!vForms.isArray() || vForms.empty())
            throw JSONRPCError(RPC_INVALID_PARAMETER, "burn_forms must be a non-empty list of \"ethereum\" and \"offchain\"");
        for (const UniValue& f : vForms.getValues()) {
            const std::string strForm = f.isStr() ? f.get_str() : "";
            if (strForm == "ethereum")
                c.nBurnForms |= ISSUED_BURN_ETHEREUM;
            else if (strForm == "offchain")
                c.nBurnForms |= ISSUED_BURN_OFFCHAIN;
            else
                throw JSONRPCError(RPC_INVALID_PARAMETER, "burn_forms must be a non-empty list of \"ethereum\" and \"offchain\"");
        }
    }
    const uint64_t nFloor = IssuedBurnMinFloor(nKind);
    c.nBurnMinUnits = nFloor;
    const UniValue& vMin = find_value(o, "burn_min");
    if (!vMin.isNull()) {
        const int64_t n = vMin.get_int64();
        if (n < (int64_t)nFloor)
            throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("burn_min must be at least %u units (this kind's floor)",
                                                                nFloor));
        if (n > MAX_MONEY)   // consensus's bound too (CheckIssuedShape)
            throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("burn_min must be at most %d units", MAX_MONEY));
        c.nBurnMinUnits = (uint64_t)n;
    }

    // The freeze key: declared now or never (rotatefreezekey changes or removes it).
    fWalletFreezeKey = false;
    const UniValue& vFreeze = find_value(o, "freeze_key");
    if (vFreeze.isBool())
        fWalletFreezeKey = vFreeze.get_bool();
    else if (vFreeze.isStr())
        c.vchFreezeKey = ParseTokenPubKey(vFreeze, "freeze_key");
    else if (!vFreeze.isNull())
        throw JSONRPCError(RPC_INVALID_PARAMETER, "freeze_key must be true, false or a compressed public key");

    // D-2026-12-24-1: a freeze key another wallet holds signs too, so the creation goes out unsigned for its holder.
    const UniValue& vCosign = find_value(o, "cosign");
    if (!vCosign.isNull() && !vCosign.isBool())
        throw JSONRPCError(RPC_INVALID_PARAMETER, "cosign must be true or false");
    fCosign = vCosign.isBool() && vCosign.get_bool();

    const UniValue& vUpstream = find_value(o, "upstream");
    if (!vUpstream.isStr() || !IsUpstreamName(vUpstream.get_str()))
        throw JSONRPCError(RPC_INVALID_PARAMETER, "upstream is required: the company behind the token, 1-32 of a-z, 0-9, '-'");
    c.strUpstream = vUpstream.get_str();
}

// ---- Co-signed token ops (D-2026-12-24-1) ----------------------------------------------------------------------------
// A newly named issuer or freeze key signs too. When another wallet holds it (a handover, an outside custodian's freeze
// key, a cold key), the builder runs createissuedtoken, rotateissuerkey or rotatefreezekey with cosign and gets the
// transaction unsigned; the key's holder runs signissuedop on the whole transaction (never a bare hash: its wallet works
// out what it signs, says what it is, and signs only with approve); the builder runs finishissuedop, which checks every
// signature, signs the inputs and sends.

namespace {

/** A co-signed op decoded: which op, where the co-signer's signature goes, and the token a rotation changes. */
struct CosignOp {
    uint8_t nOp = 0;
    IssuedCreateV2 create;
    IssuedRotateIssuer ri;
    IssuedRotateFreeze rf;
    CIssuedToken token;                        // a rotation's token, at this node's tip
    std::vector<unsigned char> vchCoKey;       // the key whose holder co-signs
    std::vector<unsigned char>* pvchCoSig = nullptr;
    std::string strRole;                       // "issuer" or "freeze"

    std::vector<unsigned char> Encode() const
    {
        return nOp == ISSUED_OP_CREATE_V2 ? EncodeIssued(create) : nOp == ISSUED_OP_ROTATE_ISSUER ? EncodeIssued(ri)
                                                                                                  : EncodeIssued(rf);
    }
};

bool DecodeCosignOp(const CTransaction& tx, CosignOp& op, std::string& strFail)
{
    AssertLockHeld(cs_main);
    op.nOp = tx.nIssuedOp;
    if (tx.nVersion != TRANSACTION_TOKEN_VERSION || (op.nOp != ISSUED_OP_CREATE_V2 && op.nOp != ISSUED_OP_ROTATE_ISSUER &&
                                                     op.nOp != ISSUED_OP_ROTATE_FREEZE)) {
        strFail = "Not a token creation or key rotation (the ops a second key signs)";
        return false;
    }
    if (op.nOp == ISSUED_OP_CREATE_V2) {
        if (!DecodeIssuedPayload(tx.vchIssuedPayload, op.create)) { strFail = "The creation's payload doesn't decode"; return false; }
        if (op.create.vchFreezeKey.empty()) { strFail = "The creation names no freeze key: nothing to co-sign"; return false; }
        op.vchCoKey = op.create.vchFreezeKey;
        op.pvchCoSig = &op.create.vchFreezeKeySig;
        op.strRole = "freeze";
        return true;
    }
    uint256 tokenID;
    if (op.nOp == ISSUED_OP_ROTATE_ISSUER) {
        if (!DecodeIssuedPayload(tx.vchIssuedPayload, op.ri)) { strFail = "The rotation's payload doesn't decode"; return false; }
        tokenID = op.ri.tokenID;
        op.vchCoKey = op.ri.vchNewKey;
        op.pvchCoSig = &op.ri.vchNewKeySig;
        op.strRole = "issuer";
    } else {
        if (!DecodeIssuedPayload(tx.vchIssuedPayload, op.rf)) { strFail = "The rotation's payload doesn't decode"; return false; }
        if (op.rf.vchNewKey.empty()) { strFail = "A freeze key's removal names no new key: nothing to co-sign"; return false; }
        tokenID = op.rf.tokenID;
        op.vchCoKey = op.rf.vchNewKey;
        op.pvchCoSig = &op.rf.vchNewKeySig;
        op.strRole = "freeze";
    }
    return ReadKeyedToken(tokenID, op.token, strFail);
}

/** Every signature but the co-signer's, checked against the keys that must sign: the payload's issuer key for a creation,
 *  the token's current keys at this node's tip for a rotation. strWhich names the first that fails. */
bool CosignOwnSigsOK(const CTransaction& tx, const CosignOp& op, std::string& strWhich)
{
    const uint256 hash = IssuedSigHash(tx);
    if (op.nOp == ISSUED_OP_CREATE_V2) {
        if (!FbVerifyStrict(CPubKey(op.create.vchIssuerKey), hash, op.create.vchIssuerSig)) { strWhich = "the issuer key's"; return false; }
    } else if (op.nOp == ISSUED_OP_ROTATE_ISSUER) {
        if (!FbVerifyStrict(CPubKey(op.token.vchIssuerKey), hash, op.ri.vchIssuerSig)) { strWhich = "the current issuer key's"; return false; }
    } else {
        if (!FbVerifyStrict(CPubKey(op.token.vchIssuerKey), hash, op.rf.vchIssuerSig)) { strWhich = "the issuer key's"; return false; }
        if (!FbVerifyStrict(CPubKey(op.token.vchFreezeKey), hash, op.rf.vchFreezeSig)) { strWhich = "the current freeze key's"; return false; }
    }
    return true;
}

/** What the co-signer is asked to sign, from the transaction itself. */
UniValue CosignDescribe(const CosignOp& op)
{
    UniValue o(UniValue::VOBJ);
    o.pushKV("op", op.nOp == ISSUED_OP_CREATE_V2 ? "create" : op.nOp == ISSUED_OP_ROTATE_ISSUER ? "rotate_issuer" : "rotate_freeze");
    o.pushKV("role", op.strRole);
    o.pushKV("your_key", HexStr(op.vchCoKey));
    if (op.nOp == ISSUED_OP_CREATE_V2) {
        o.pushKV("kind", KindName(op.create.nKind));
        o.pushKV("ticker", op.create.strTicker);
        o.pushKV("unit_name", op.create.strUnitName);
        o.pushKV("issuer_key", HexStr(op.create.vchIssuerKey));
        o.pushKV("backing", op.create.nBackingForm == ISSUED_BACKING_ETHEREUM ? "ethereum" : "offchain");
        o.pushKV("backing_contract", op.create.vchBackingContract.empty() ? "" : "0x" + HexStr(op.create.vchBackingContract));
        o.pushKV("backing_address", op.create.vchBackingAddress.empty() ? "" : "0x" + HexStr(op.create.vchBackingAddress));
        o.pushKV("backing_statement", op.create.strBackingStatement);
        o.pushKV("upstream", op.create.strUpstream);
    } else {
        o.pushKV("token_id", op.token.tokenID.GetHex());
        o.pushKV("kind", KindName(op.token.nKind));
        o.pushKV("ticker", op.token.strTicker);
        o.pushKV("upstream", op.token.strUpstream);
        o.pushKV("issuer_key", HexStr(op.token.vchIssuerKey));
        o.pushKV("freeze_key", HexStr(op.token.vchFreezeKey));
        o.pushKV("frozen_units", op.token.nFrozenUnits);
    }
    return o;
}

CMutableTransaction ParseCosignTx(const UniValue& v)
{
    CMutableTransaction mtx;
    if (!v.isStr() || !DecodeHexTx(mtx, v.get_str()))
        throw JSONRPCError(RPC_DESERIALIZATION_ERROR, "TX decode failed");
    return mtx;
}

bool InputsUnsigned(const CMutableTransaction& mtx)
{
    for (const CTxIn& in : mtx.vin)
        if (!in.scriptSig.empty() || !in.scriptWitness.IsNull())
            return false;
    return !mtx.vin.empty();
}

UniValue CosignResult(const CMutableTransaction& mtx, const std::vector<unsigned char>& vchCoKey)
{
    UniValue o(UniValue::VOBJ);
    o.pushKV("hex", EncodeHexTx(CTransaction(mtx)));
    o.pushKV("cosign_key", HexStr(vchCoKey));
    o.pushKV("next", "the holder of cosign_key runs signissuedop on hex, then this wallet runs finishissuedop on its result "
                     "(this wallet's inputs stay locked until then; lockunspent true releases them)");
    return o;
}

} // namespace

UniValue createissuedtoken(const JSONRPCRequest& request)
{
    CWallet* const pwallet = WalletOrThrow(request);
    if (!pwallet)
        return NullUniValue;
    // Two forms, told apart by the kind. From the gold and USD switch (D-2026-12-23-3): gold, usd or general with an
    // options object (CREATE_V2). Before it: usd_cents with the positional Ethereum backing (CREATE), which consensus
    // refuses from the switch.
    const std::string strKindArg = !request.fHelp && !request.params.empty() && request.params[0].isStr()
                                       ? request.params[0].get_str() : "";
    const uint8_t nV2Kind = strKindArg == "gold" ? ISSUED_KIND_GOLD_MG : strKindArg == "usd" ? ISSUED_KIND_USD_CENTS :
                            strKindArg == "general" ? ISSUED_KIND_GENERAL : 0;
    if (request.fHelp || request.params.size() < (nV2Kind ? 3U : 5U) || request.params.size() > 7)
        throw std::runtime_error(
            "createissuedtoken \"kind\" \"ticker\" options ( fee )                              (from the gold and USD switch)\n"
            "createissuedtoken \"usd_cents\" \"ticker\" \"backing_contract\" \"backing_address\" \"upstream\" ( freeze_key fee )\n"
            "                                                                                 (before it)\n"
            HELP_ROLE_TOKEN_ISSUER
            "\nCreate an issued token, minted by this wallet's new issuer key. Its id is the transaction id. Burns the fixed\n"
            "creation fee (0.1 ECX, GramParams::nCreateFeeSats).\n"
            "\nFrom the gold and USD switch (D-2026-12-23-3) any custodian may issue gold (units of 1 mg), USD tokens (units\n"
            "of 1 US cent) or a general token (a unit the issuer names; FreeBank counts it nowhere), backed on Ethereum or off\n"
            "FreeBank (CREATE_V2). Before the switch only the second form: USD tokens in cents backed on Ethereum (CREATE),\n"
            "which consensus refuses from the switch.\n"
            "\nArguments (from the switch):\n"
            "1. kind      (string) \"gold\", \"usd\" or \"general\"\n"
            "2. ticker    (string) 1-12 characters, A-Z and 0-9\n"
            "3. options   (object, or a string holding one; named: options)\n"
            "   {\n"
            "     \"backing\": \"ethereum\"|\"offchain\", (string, required) where the asset is held\n"
            "     \"backing_contract\": \"0x..\",     (string) ethereum: the token contract held as backing, 20 bytes\n"
            "     \"backing_address\": \"0x..\",      (string) ethereum: the account that holds it, 20 bytes\n"
            "     \"backing_statement\": \"..\",      (string) offchain: where and by whom it is held, 1-64 printable ASCII\n"
            "                                     characters, shown to holders as written (the chain checks shape only)\n"
            "     \"burn_forms\": [\"ethereum\",\"offchain\"], (array, optional, default the backing's form) how holders may\n"
            "                                     redeem: an Ethereum address (burnissued), a reference off FreeBank\n"
            "                                     (burnissuedoffchain), or both\n"
            "     \"burn_min\": n,                  (numeric, optional, default the kind's floor: gold 100, usd 1000,\n"
            "                                     general 1) the smallest burn the issuer redeems, in units\n"
            "     \"unit_name\": \"..\",              (string) general only, required: 1-12 printable ASCII characters\n"
            "     \"decimals\": n,                  (numeric) general only, 0-8, default 0 (shown, counted nowhere)\n"
            "     \"freeze_key\": true|\"pubkey\",    (boolean or string, optional, default none) a freeze key: true for a new\n"
            "                                     key of this wallet, or a compressed public key (the freeze key signs the\n"
            "                                     creation, D-2026-12-24-1); declared now or never (rotatefreezekey changes\n"
            "                                     or removes it)\n"
            "     \"cosign\": true|false,           (boolean, optional, default false) the freeze key is another wallet's:\n"
            "                                     return the creation unsigned for its holder's signissuedop, then send it\n"
            "                                     with finishissuedop\n"
            "     \"upstream\": \"..\"                (string, required) the company behind the token, 1-32 of a-z, 0-9, '-'\n"
            "   }\n"
            "4. fee       (numeric, optional, default 0.001)\n"
            "\nArguments (before the switch):\n"
            "1. kind              (string) \"usd_cents\" (\"gold_mg\" is refused under Gold B)\n"
            "2. ticker            (string) 1-12 characters, A-Z and 0-9\n"
            "3. backing_contract  (string) the Ethereum token contract held as backing, 0x + 20 bytes\n"
            "4. backing_address   (string) the Ethereum account that holds it, 0x + 20 bytes\n"
            "5. upstream          (string) the company behind the contract, 1-32 of a-z, 0-9, '-'\n"
            "6. freeze_key        (boolean, optional, default false) also take a freeze key (declared now or never)\n"
            "7. fee               (numeric, optional, default 0.001)\n"
            "\nResult: {\"token_id\", \"issuer_key\", \"freeze_key\"}; with cosign {\"hex\", \"cosign_key\", \"next\", \"issuer_key\",\n"
            "\"freeze_key\"}\n"
            + HelpExampleCli("createissuedtoken", "gold GOLDA '{\"backing\":\"offchain\",\"backing_statement\":\"Vault 7, Zurich, "
                             "held by Example AG\",\"upstream\":\"example-ag\"}'")
            + HelpExampleCli("createissuedtoken", "usd_cents USDA 0xdac17f958d2ee523a2206206994597c13d831ec7 0x1111111111111111111111111111111111111111 tether"));
    if (nV2Kind) {
        IssuedCreateV2 create;
        create.strTicker = request.params[1].get_str();
        if (!IsValidAssetTicker(create.strTicker))
            throw JSONRPCError(RPC_INVALID_PARAMETER, "ticker must be 1-12 characters, A-Z and 0-9");
        bool fWalletFreeze = false, fCosign = false;
        ParseCreateV2Options(nV2Kind, request.params[2], create, fWalletFreeze, fCosign);
        // The fee by position (4th), or by name, which lands at the usd_cents form's place (7th). Nothing between.
        if ((request.params.size() > 4 && !request.params[4].isNull()) || (request.params.size() > 5 && !request.params[5].isNull()))
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Kinds gold, usd and general take kind, ticker, options and fee");
        const CAmount nFee = request.params.size() > 3 && !request.params[3].isNull() ? ParseFee(request, 3) : ParseFee(request, 6);
        EnsureWalletIsUnlocked(pwallet);
        pwallet->BlockUntilSyncedToCurrentChain();
        LOCK2(cs_main, pwallet->cs_wallet);
        uint256 tokenID;
        std::string strFail;
        CMutableTransaction mtxCosign;
        if (!WalletCreateIssuedTokenV2(pwallet, strFail, tokenID, create, fWalletFreeze, nFee, fCosign ? &mtxCosign : nullptr))
            throw JSONRPCError(RPC_WALLET_ERROR, strFail);
        if (fCosign) {
            UniValue r = CosignResult(mtxCosign, create.vchFreezeKey);
            r.pushKV("issuer_key", HexStr(create.vchIssuerKey));
            r.pushKV("freeze_key", HexStr(create.vchFreezeKey));
            return r;
        }
        UniValue r(UniValue::VOBJ);
        r.pushKV("token_id", tokenID.GetHex());
        r.pushKV("issuer_key", HexStr(create.vchIssuerKey));
        r.pushKV("freeze_key", HexStr(create.vchFreezeKey));
        return r;
    }
    IssuedCreate create;
    const std::string strKind = request.params[0].get_str();
    if (strKind != "usd_cents") {
        bool fNative;
        {
            LOCK(cs_main);
            fNative = NativeOnNextBlock();
        }
        if (fNative)
            throw JSONRPCError(RPC_INVALID_PARAMETER, "kind must be gold, usd or general");
    }
    // Consensus refuses a gold_mg token (gold is held on Ethereum), so refuse it here instead of building a tx the
    // node will reject.
    if (strKind == "gold_mg")
        throw JSONRPCError(RPC_INVALID_PARAMETER, "gold_mg tokens are retired under Gold B; kind must be usd_cents");
    else if (strKind == "usd_cents")
        create.nKind = ISSUED_KIND_USD_CENTS;
    else
        throw JSONRPCError(RPC_INVALID_PARAMETER, "kind must be usd_cents");
    create.strTicker = request.params[1].get_str();
    create.vchBackingContract = ParseBytes20(request.params[2], "backing_contract");
    create.vchBackingAddress = ParseBytes20(request.params[3], "backing_address");
    create.strUpstream = request.params[4].get_str();
    const bool fFreeze = request.params.size() > 5 && !request.params[5].isNull() && request.params[5].get_bool();
    const CAmount nFee = ParseFee(request, 6);

    EnsureWalletIsUnlocked(pwallet);
    pwallet->BlockUntilSyncedToCurrentChain();
    LOCK2(cs_main, pwallet->cs_wallet);
    uint256 tokenID;
    std::string strFail;
    if (!pwallet->CreateIssuedToken(strFail, tokenID, create, fFreeze, nFee))
        throw JSONRPCError(RPC_WALLET_ERROR, strFail);
    UniValue r(UniValue::VOBJ);
    r.pushKV("token_id", tokenID.GetHex());
    r.pushKV("issuer_key", HexStr(create.vchIssuerKey));
    r.pushKV("freeze_key", HexStr(create.vchFreezeKey));
    return r;
}

UniValue mintissued(const JSONRPCRequest& request)
{
    CWallet* const pwallet = WalletOrThrow(request);
    if (!pwallet)
        return NullUniValue;
    if (request.fHelp || request.params.size() < 3 || request.params.size() > 4)
        throw std::runtime_error(
            "mintissued \"token_id\" units \"address\" ( fee )\n"
            HELP_ROLE_TOKEN_ISSUER
            "\nMint units of a token this wallet issues, to an address.\n");
    const uint256 tokenID = ParseTokenID(request.params[0]);
    const uint64_t nUnits = ParseUnits(request.params[1]);
    const CTxDestination dest = DecodeDestination(request.params[2].get_str());
    if (!IsValidDestination(dest))
        throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Invalid address");
    const CAmount nFee = ParseFee(request, 3);
    EnsureWalletIsUnlocked(pwallet);
    pwallet->BlockUntilSyncedToCurrentChain();
    LOCK2(cs_main, pwallet->cs_wallet);
    uint256 txid;
    std::string strFail;
    if (!pwallet->MintIssued(strFail, txid, tokenID, nUnits, dest, nFee))
        throw JSONRPCError(RPC_WALLET_ERROR, strFail);
    return txid.GetHex();
}

UniValue sendissued(const JSONRPCRequest& request)
{
    CWallet* const pwallet = WalletOrThrow(request);
    if (!pwallet)
        return NullUniValue;
    if (request.fHelp || request.params.size() < 3 || request.params.size() > 4)
        throw std::runtime_error(
            "sendissued \"token_id\" units \"address\" ( fee )\n"
            "\nSend units of a token from this wallet (unfrozen units only; frozen units stay with the change).\n");
    const uint256 tokenID = ParseTokenID(request.params[0]);
    const uint64_t nUnits = ParseUnits(request.params[1]);
    const CTxDestination dest = DecodeDestination(request.params[2].get_str());
    if (!IsValidDestination(dest))
        throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Invalid address");
    const CAmount nFee = ParseFee(request, 3);
    EnsureWalletIsUnlocked(pwallet);
    pwallet->BlockUntilSyncedToCurrentChain();
    LOCK2(cs_main, pwallet->cs_wallet);
    uint256 txid;
    std::string strFail;
    if (!pwallet->SendIssued(strFail, txid, tokenID, nUnits, dest, nFee))
        throw JSONRPCError(RPC_WALLET_ERROR, strFail);
    return txid.GetHex();
}

UniValue burnissued(const JSONRPCRequest& request)
{
    CWallet* const pwallet = WalletOrThrow(request);
    if (!pwallet)
        return NullUniValue;
    if (request.fHelp || request.params.size() < 3 || request.params.size() > 4)
        throw std::runtime_error(
            "burnissued \"token_id\" units \"eth_address\" ( fee )\n"
            HELP_ROLE_TOKEN_ISSUER
            "\nBurn units of a token and ask its issuer to pay them out on Ethereum at eth_address.\n"
            "From the gold and USD switch (D-2026-12-23-3) this is a BURN_V2 in the Ethereum form: refused for a token whose\n"
            "issuer doesn't redeem on Ethereum (getissuedtoken burn_forms; burnissuedoffchain is the other form) and below\n"
            "the token's burn minimum (burn_min_units).\n");
    const uint256 tokenID = ParseTokenID(request.params[0]);
    const uint64_t nUnits = ParseUnits(request.params[1]);
    const std::vector<unsigned char> vchDest = ParseBytes20(request.params[2], "eth_address");
    const CAmount nFee = ParseFee(request, 3);
    EnsureWalletIsUnlocked(pwallet);
    pwallet->BlockUntilSyncedToCurrentChain();
    LOCK2(cs_main, pwallet->cs_wallet);
    uint256 txid;
    std::string strFail;
    if (!pwallet->BurnIssued(strFail, txid, tokenID, nUnits, vchDest, nFee))
        throw JSONRPCError(RPC_WALLET_ERROR, strFail);
    return txid.GetHex();
}

// The burn reference's derivation, as the help of burnissuedoffchain and getburnreference prints it (an app matches it).
#define HELP_BURN_REFERENCE \
    "\nThe chain keeps only hash = SHA256(\"FreeBank burn reference v1\" || salt || ref), one SHA-256, so ref can't be read\n" \
    "or guessed from it. The salt is 16 bytes made from this wallet's HD seed and the burn's first input, so the wallet\n" \
    "can make it again after a restore, and no two burns share a hash:\n" \
    "  k_burn = HMAC-SHA256(key = the HD seed key's 32 bytes, msg = \"FreeBank burn key v1\")\n" \
    "  salt   = the first 16 bytes of HMAC-SHA256(key = k_burn, msg = \"FreeBank burn salt v1\" || the token id's 32 bytes in\n" \
    "           serialized order (the reverse of its hex) || the burn's first input: its txid's 32 bytes in serialized\n" \
    "           order, then its vout as 4 bytes little-endian || units as 8 bytes little-endian || ref)\n" \
    "The strings are their ASCII bytes, no length prefix, no NUL. ref is hashed as exactly the bytes given, 1-64 of them:\n" \
    "an app trims it and normalises it (Unicode NFC) before calling. The salt's fixed length makes salt || ref parse one\n" \
    "way.\n"

UniValue burnissuedoffchain(const JSONRPCRequest& request)
{
    CWallet* const pwallet = WalletOrThrow(request);
    if (!pwallet)
        return NullUniValue;
    if (request.fHelp || request.params.size() < 3 || request.params.size() > 4)
        throw std::runtime_error(
            "burnissuedoffchain \"token_id\" units \"ref\" ( fee )\n"
            "\nFrom the gold and USD switch (D-2026-12-23-3): burn units of a token and ask its issuer to redeem them off\n"
            "FreeBank against ref, which you and the issuer agree identifies you: \"at the counter\", an account or an\n"
            "invoice id. Refused for a token whose issuer doesn't redeem off FreeBank (getissuedtoken burn_forms) and below\n"
            "its burn minimum (burn_min_units). Give the issuer ref and salt: it checks them against the burn's hash\n"
            "(listissuedburns). Keep ref: getburnreference makes the salt and hash again from it and the burn's txid.\n"
            HELP_BURN_REFERENCE
            "A wallet with no HD seed makes a random salt instead: keep it, since nothing can make it again.\n"
            "\nArguments:\n"
            "1. token_id  (string, required)\n"
            "2. units     (numeric, required)\n"
            "3. ref       (string, required) 1-64 bytes of text, trimmed and NFC-normalised by the caller\n"
            "4. fee       (numeric, optional, default 0.001)\n"
            "\nResult: {\"txid\", \"ref\", \"salt\" (hex), \"hash\" (hex, the burn's reference hash), \"salt_from_seed\" (boolean),\n"
            "\"warning\" (only for a random salt)}\n");
    const uint256 tokenID = ParseTokenID(request.params[0]);
    const uint64_t nUnits = ParseUnits(request.params[1]);
    const std::string strRef = ParseBurnRef(request.params[2]);
    const CAmount nFee = ParseFee(request, 3);
    EnsureWalletIsUnlocked(pwallet);
    CKey keySeed;
    const bool fSeed = WalletBurnSeed(pwallet, keySeed);
    std::vector<unsigned char> vchSalt, vchHash;
    if (!fSeed) {
        // No seed to make it again from: a random salt, which only the caller keeps.
        vchSalt.resize(BURN_SALT_SIZE);
        GetStrongRandBytes(vchSalt.data(), vchSalt.size());
        vchHash = BurnReferenceHash(vchSalt, strRef);
    }
    const BurnDestFn fnDest = [&](const COutPoint& firstIn) {
        if (fSeed)
            DeriveBurnReference(keySeed, tokenID, firstIn, nUnits, strRef, vchSalt, vchHash);
        return vchHash;
    };
    pwallet->BlockUntilSyncedToCurrentChain();
    LOCK2(cs_main, pwallet->cs_wallet);
    uint256 txid;
    std::string strFail;
    if (!WalletBurnIssuedV2(pwallet, strFail, txid, tokenID, nUnits, ISSUED_BURN_OFFCHAIN, {}, fnDest, nFee))
        throw JSONRPCError(RPC_WALLET_ERROR, strFail);
    UniValue o(UniValue::VOBJ);
    o.pushKV("txid", txid.GetHex());
    o.pushKV("ref", strRef);
    o.pushKV("salt", HexStr(vchSalt));
    o.pushKV("hash", HexStr(vchHash));
    o.pushKV("salt_from_seed", fSeed);
    if (!fSeed)
        o.pushKV("warning", "Keep this salt: it can't be recovered (this wallet has no HD seed to make it again)");
    return o;
}

UniValue getburnreference(const JSONRPCRequest& request)
{
    CWallet* const pwallet = WalletOrThrow(request);
    if (!pwallet)
        return NullUniValue;
    if (request.fHelp || request.params.size() != 2)
        throw std::runtime_error(
            "getburnreference \"txid\" \"ref\"\n"
            "\nMake an off-FreeBank burn's salt and hash again (burnissuedoffchain) from this wallet's HD seed, to prove the\n"
            "burn to its issuer, after a restore too. It reads the token, units and first input from the burn, and tries\n"
            "each HD seed the wallet holds (sethdseed may have replaced the one it was made with); the result is the salt\n"
            "whose hash is the burn's. A random salt (a wallet with no seed) can't be made again. Nothing is sent.\n"
            HELP_BURN_REFERENCE
            "\nArguments:\n"
            "1. txid  (string, required) the burn, a transaction of this wallet\n"
            "2. ref   (string, required) the ref it was made with, exactly\n"
            "\nResult: {\"salt\" (hex), \"hash\" (hex)}\n");
    const uint256 txid = ParseHashV(request.params[0], "txid");
    const std::string strRef = ParseBurnRef(request.params[1]);
    EnsureWalletIsUnlocked(pwallet);
    LOCK(pwallet->cs_wallet);
    const auto it = pwallet->mapWallet.find(txid);
    if (it == pwallet->mapWallet.end())
        throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Not a transaction of this wallet");
    const CTransaction& tx = *it->second.tx;
    IssuedBurnV2 burn;
    if (tx.nVersion != TRANSACTION_TOKEN_VERSION || tx.nIssuedOp != ISSUED_OP_BURN_V2 || tx.vin.empty() ||
        !DecodeIssuedPayload(tx.vchIssuedPayload, burn) || burn.nForm != ISSUED_BURN_OFFCHAIN)
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Not an off-FreeBank burn (BURN_V2 in the off-FreeBank form)");
    // Every seed the wallet holds: the current one, and each seed a key's metadata names (a replaced seed's key is kept,
    // its own metadata naming itself).
    std::set<CKeyID> setSeed;
    if (pwallet->IsHDEnabled())
        setSeed.insert(pwallet->GetHDChain().masterKeyID);
    for (const std::pair<const CKeyID, CKeyMetadata>& m : pwallet->mapKeyMetadata)
        if (!m.second.hdMasterKeyID.IsNull())
            setSeed.insert(m.second.hdMasterKeyID);
    for (const CKeyID& id : setSeed) {
        CKey keySeed;
        if (!pwallet->GetKey(id, keySeed))
            continue;
        std::vector<unsigned char> vchSalt, vchHash;
        DeriveBurnReference(keySeed, burn.tokenID, tx.vin[0].prevout, burn.nUnits, strRef, vchSalt, vchHash);
        if (vchHash == burn.vchDest) {
            UniValue o(UniValue::VOBJ);
            o.pushKV("salt", HexStr(vchSalt));
            o.pushKV("hash", HexStr(vchHash));
            return o;
        }
    }
    throw JSONRPCError(RPC_WALLET_ERROR, "None of this wallet's HD seeds makes this burn's hash with this ref: check ref's "
                       "exact bytes; a burn made by a wallet with no seed has a random salt, given only when it was made");
}

UniValue rotateissuerkey(const JSONRPCRequest& request)
{
    CWallet* const pwallet = WalletOrThrow(request);
    if (!pwallet)
        return NullUniValue;
    if (request.fHelp || request.params.size() < 1 || request.params.size() > 4)
        throw std::runtime_error(
            "rotateissuerkey \"token_id\" ( \"new_pubkey\" fee cosign )\n"
            "\nFrom the gold and USD switch (D-2026-12-23-4): replace a token's issuer key, signed by the current one and by\n"
            "the new one (D-2026-12-24-1: no key becomes an issuer without its holder's signature), both of which this\n"
            "wallet must hold. Without new_pubkey (or with \"\"), a new key of this wallet. The new key signs from the next\n"
            "block: no other issuer op of the token (mint, freeze, unfreeze, rotation) shares the rotation's block.\n"
            "With cosign true, new_pubkey is another wallet's (a handover, a cold key): the rotation comes back unsigned\n"
            "for its holder's signissuedop, then finishissuedop sends it.\n"
            "\nResult: {\"txid\", \"issuer_key\"}; with cosign {\"hex\", \"cosign_key\", \"next\"}\n");
    const uint256 tokenID = ParseTokenID(request.params[0]);
    std::vector<unsigned char> vchNewKey;
    if (request.params.size() > 1 && !request.params[1].isNull() && !request.params[1].get_str().empty())
        vchNewKey = ParseTokenPubKey(request.params[1], "new_pubkey");
    const CAmount nFee = ParseFee(request, 2);
    const bool fCosign = request.params.size() > 3 && !request.params[3].isNull() && request.params[3].get_bool();
    EnsureWalletIsUnlocked(pwallet);
    pwallet->BlockUntilSyncedToCurrentChain();
    LOCK2(cs_main, pwallet->cs_wallet);
    uint256 txid;
    std::string strFail;
    CMutableTransaction mtxCosign;
    if (!WalletRotateIssuerKey(pwallet, strFail, txid, tokenID, vchNewKey, nFee, fCosign ? &mtxCosign : nullptr))
        throw JSONRPCError(RPC_WALLET_ERROR, strFail);
    if (fCosign)
        return CosignResult(mtxCosign, vchNewKey);
    UniValue o(UniValue::VOBJ);
    o.pushKV("txid", txid.GetHex());
    o.pushKV("issuer_key", HexStr(vchNewKey));
    return o;
}

UniValue rotatefreezekey(const JSONRPCRequest& request)
{
    CWallet* const pwallet = WalletOrThrow(request);
    if (!pwallet)
        return NullUniValue;
    if (request.fHelp || request.params.size() < 2 || request.params.size() > 4)
        throw std::runtime_error(
            "rotatefreezekey \"token_id\" \"new_pubkey\" ( fee cosign )\n"
            "\nFrom the gold and USD switch (D-2026-12-23-4): replace a token's freeze key with new_pubkey, or remove it\n"
            "with \"\", signed by both its current issuer key and its current freeze key, and by new_pubkey (D-2026-12-24-1;\n"
            "a removal has no new key), all of which this wallet must hold. A token created without a freeze key never gets\n"
            "one, and a removal is refused while any of its units are frozen (nobody could unfreeze them after).\n"
            "With cosign true, new_pubkey is another wallet's (an outside custodian, a cold key): the change comes back\n"
            "unsigned for its holder's signissuedop, then finishissuedop sends it.\n"
            "\nResult: {\"txid\", \"freeze_key\" (\"\" when removed)}; with cosign {\"hex\", \"cosign_key\", \"next\"}\n");
    const uint256 tokenID = ParseTokenID(request.params[0]);
    const std::vector<unsigned char> vchNewKey = request.params[1].get_str().empty()
                                                     ? std::vector<unsigned char>()
                                                     : ParseTokenPubKey(request.params[1], "new_pubkey");
    const CAmount nFee = ParseFee(request, 2);
    const bool fCosign = request.params.size() > 3 && !request.params[3].isNull() && request.params[3].get_bool();
    EnsureWalletIsUnlocked(pwallet);
    pwallet->BlockUntilSyncedToCurrentChain();
    LOCK2(cs_main, pwallet->cs_wallet);
    uint256 txid;
    std::string strFail;
    CMutableTransaction mtxCosign;
    if (!WalletRotateFreezeKey(pwallet, strFail, txid, tokenID, vchNewKey, nFee, fCosign ? &mtxCosign : nullptr))
        throw JSONRPCError(RPC_WALLET_ERROR, strFail);
    if (fCosign)
        return CosignResult(mtxCosign, vchNewKey);
    UniValue o(UniValue::VOBJ);
    o.pushKV("txid", txid.GetHex());
    o.pushKV("freeze_key", HexStr(vchNewKey));
    return o;
}

UniValue signissuedop(const JSONRPCRequest& request)
{
    CWallet* const pwallet = WalletOrThrow(request);
    if (!pwallet)
        return NullUniValue;
    if (request.fHelp || request.params.size() < 1 || request.params.size() > 2)
        throw std::runtime_error(
            "signissuedop \"hexstring\" ( approve )\n"
            HELP_ROLE_TOKEN_ISSUER
            "\nSign a token op as its second key (D-2026-12-24-1): a creation naming this wallet's key as its freeze key, or\n"
            "a rotation to this wallet's key, built by another wallet with cosign. This wallet reads the whole transaction,\n"
            "works out what it would sign, and checks that the other signatures verify against the token as this node sees\n"
            "it. Without approve it only says what the op is; with approve true it signs and returns the transaction for the\n"
            "builder's finishissuedop.\n"
            "\nArguments:\n"
            "1. hexstring  (string, required) the transaction from createissuedtoken, rotateissuerkey or rotatefreezekey\n"
            "              with cosign\n"
            "2. approve    (boolean, optional, default false) sign it\n"
            "\nResult: {\"op\", \"role\" (\"issuer\" or \"freeze\"), \"your_key\", the token's details (a rotation: its id,\n"
            "kind, ticker, upstream and current keys; a creation: its kind, ticker, issuer key, backing and upstream),\n"
            "\"signed\", \"hex\" (when signed)}\n");
    CMutableTransaction mtx = ParseCosignTx(request.params[0]);
    const bool fApprove = request.params.size() > 1 && !request.params[1].isNull() && request.params[1].get_bool();
    EnsureWalletIsUnlocked(pwallet);
    pwallet->BlockUntilSyncedToCurrentChain();
    LOCK2(cs_main, pwallet->cs_wallet);
    CosignOp op;
    std::string strFail;
    if (!DecodeCosignOp(CTransaction(mtx), op, strFail))
        throw JSONRPCError(RPC_WALLET_ERROR, strFail);
    if (!NativeOnNextBlock())
        throw JSONRPCError(RPC_WALLET_ERROR, ROTATE_NOT_YET);
    CKey keyCo;
    if (!pwallet->GetKey(CPubKey(op.vchCoKey).GetID(), keyCo))
        throw JSONRPCError(RPC_WALLET_ERROR, "This wallet doesn't hold the key the op names: its holder signs");
    if (!op.pvchCoSig->empty())
        throw JSONRPCError(RPC_WALLET_ERROR, "The op already carries a signature for this key");
    if (!InputsUnsigned(mtx))
        throw JSONRPCError(RPC_WALLET_ERROR, "The inputs are signed already: the builder signs them after this signature "
                           "(finishissuedop), since they cover it");
    std::string strWhich;
    if (!CosignOwnSigsOK(CTransaction(mtx), op, strWhich))
        throw JSONRPCError(RPC_WALLET_ERROR, "The op's other signatures don't verify (" + strWhich + ") against the token as "
                           "this node sees it: the request is stale, or not from the token's key holders");
    UniValue o = CosignDescribe(op);
    o.pushKV("signed", fApprove);
    if (fApprove) {
        if (!keyCo.Sign(IssuedSigHash(CTransaction(mtx)), *op.pvchCoSig))
            throw JSONRPCError(RPC_WALLET_ERROR, "Signing failed");
        mtx.vchIssuedPayload = op.Encode();
        o.pushKV("hex", EncodeHexTx(CTransaction(mtx)));
    }
    return o;
}

UniValue finishissuedop(const JSONRPCRequest& request)
{
    CWallet* const pwallet = WalletOrThrow(request);
    if (!pwallet)
        return NullUniValue;
    if (request.fHelp || request.params.size() != 1)
        throw std::runtime_error(
            "finishissuedop \"hexstring\"\n"
            HELP_ROLE_TOKEN_ISSUER
            "\nSend a co-signed token op (D-2026-12-24-1): the transaction this wallet built with cosign, once the second\n"
            "key's holder has signed it (signissuedop). Every signature must verify, the keys this wallet signed with must\n"
            "be its own, and so must every input; then it signs the inputs and sends.\n"
            "\nResult: {\"txid\", and \"token_id\" for a creation (its txid)}\n");
    CMutableTransaction mtx = ParseCosignTx(request.params[0]);
    EnsureWalletIsUnlocked(pwallet);
    pwallet->BlockUntilSyncedToCurrentChain();
    LOCK2(cs_main, pwallet->cs_wallet);
    CosignOp op;
    std::string strFail;
    if (!DecodeCosignOp(CTransaction(mtx), op, strFail))
        throw JSONRPCError(RPC_WALLET_ERROR, strFail);
    if (!NativeOnNextBlock())
        throw JSONRPCError(RPC_WALLET_ERROR, ROTATE_NOT_YET);
    // The keys this wallet signed with are its own, so a transaction altered after it left can't spend its inputs on
    // someone else's op: its own signatures would no longer verify.
    std::vector<std::vector<unsigned char>> vOwn;
    if (op.nOp == ISSUED_OP_CREATE_V2)
        vOwn = {op.create.vchIssuerKey};
    else if (op.nOp == ISSUED_OP_ROTATE_ISSUER)
        vOwn = {op.token.vchIssuerKey};
    else
        vOwn = {op.token.vchIssuerKey, op.token.vchFreezeKey};
    for (const std::vector<unsigned char>& vch : vOwn)
        if (!pwallet->HaveKey(CPubKey(vch).GetID()))
            throw JSONRPCError(RPC_WALLET_ERROR, "This wallet doesn't hold the op's issuer or current freeze key: it isn't "
                               "the op's builder");
    std::string strWhich;
    if (!CosignOwnSigsOK(CTransaction(mtx), op, strWhich))
        throw JSONRPCError(RPC_WALLET_ERROR, "The op's signatures don't verify (" + strWhich + "): the transaction changed "
                           "after it was built, or the token's keys did; build it again");
    if (!FbVerifyStrict(CPubKey(op.vchCoKey), IssuedSigHash(CTransaction(mtx)), *op.pvchCoSig))
        throw JSONRPCError(RPC_WALLET_ERROR, op.pvchCoSig->empty() ? "The second key hasn't signed yet (signissuedop)"
                                                                     : "The second key's signature doesn't verify");
    if (!InputsUnsigned(mtx))
        throw JSONRPCError(RPC_WALLET_ERROR, "The inputs are signed already");
    std::vector<CTxOut> vSpentOut;
    for (const CTxIn& in : mtx.vin) {
        const CWalletTx* wtx = pwallet->GetWalletTx(in.prevout.hash);
        if (!wtx || in.prevout.n >= wtx->tx->vout.size() ||
            !(pwallet->IsMine(wtx->tx->vout[in.prevout.n]) & ISMINE_SPENDABLE))
            throw JSONRPCError(RPC_WALLET_ERROR, "An input isn't this wallet's: it isn't the op's builder");
        vSpentOut.push_back(wtx->tx->vout[in.prevout.n]);
    }
    std::vector<COutPoint> vIn;
    for (const CTxIn& in : mtx.vin)
        vIn.push_back(in.prevout);
    CReserveKey reserveKey(pwallet);   // the change key was kept when the op was built
    uint256 txid;
    if (!SignAndCommitIssued(pwallet, mtx, vSpentOut, 0, reserveKey, strFail, txid))
        throw JSONRPCError(RPC_WALLET_ERROR, strFail);
    for (const COutPoint& out : vIn)
        pwallet->UnlockCoin(out);
    UniValue o(UniValue::VOBJ);
    o.pushKV("txid", txid.GetHex());
    if (op.nOp == ISSUED_OP_CREATE_V2)
        o.pushKV("token_id", txid.GetHex());
    return o;
}

UniValue FreezeRPC(const JSONRPCRequest& request, bool fFreeze)
{
    CWallet* const pwallet = WalletOrThrow(request);
    if (!pwallet)
        return NullUniValue;
    if (request.fHelp || request.params.size() < 2 || request.params.size() > 3)
        throw std::runtime_error(
            std::string(fFreeze ? "freezeissued" : "unfreezeissued") +
            " \"token_id\" [{\"txid\":\"hex\",\"vout\":n,\"frozen\":units},...] ( fee )\n"
            "\nSet the frozen units of coins of a token whose freeze key this wallet holds (freeze raises, unfreeze\n"
            "lowers). A freeze zeroes value for counting, never spendability.\n");
    const uint256 tokenID = ParseTokenID(request.params[0]);
    std::vector<COutPoint> vOut;
    std::vector<uint64_t> vFrozen;
    for (const UniValue& e : request.params[1].get_array().getValues()) {
        const int64_t n = find_value(e, "frozen").get_int64();
        if (n < 0 || n > MAX_MONEY)
            throw JSONRPCError(RPC_INVALID_PARAMETER, "frozen out of range");
        vOut.push_back(COutPoint(ParseHashO(e, "txid"), find_value(e, "vout").get_int()));
        vFrozen.push_back((uint64_t)n);
    }
    const CAmount nFee = ParseFee(request, 2);
    EnsureWalletIsUnlocked(pwallet);
    pwallet->BlockUntilSyncedToCurrentChain();
    LOCK2(cs_main, pwallet->cs_wallet);
    uint256 txid;
    std::string strFail;
    if (!pwallet->FreezeIssued(strFail, txid, tokenID, vOut, vFrozen, fFreeze, nFee))
        throw JSONRPCError(RPC_WALLET_ERROR, strFail);
    return txid.GetHex();
}

UniValue freezeissued(const JSONRPCRequest& request) { return FreezeRPC(request, true); }
UniValue unfreezeissued(const JSONRPCRequest& request) { return FreezeRPC(request, false); }

UniValue listissued(const JSONRPCRequest& request)
{
    CWallet* const pwallet = WalletOrThrow(request);
    if (!pwallet)
        return NullUniValue;
    if (request.fHelp || request.params.size() > 1)
        throw std::runtime_error(
            "listissued ( \"token_id\" )\n"
            "\nThe wallet's unspent issued-token coins (confirmed, or unconfirmed in the pool), with units and frozen units.\n");
    uint256 tokenID;
    if (request.params.size() > 0 && !request.params[0].isNull())
        tokenID = ParseTokenID(request.params[0]);
    pwallet->BlockUntilSyncedToCurrentChain();
    LOCK2(cs_main, pwallet->cs_wallet);
    std::vector<CIssuedWalletCoin> vCoins;
    pwallet->ListIssuedCoins(tokenID, vCoins);
    UniValue arr(UniValue::VARR);
    for (const CIssuedWalletCoin& c : vCoins) {
        UniValue o(UniValue::VOBJ);
        o.pushKV("txid", c.outpoint.hash.GetHex());
        o.pushKV("vout", (uint64_t)c.outpoint.n);
        o.pushKV("token_id", c.tokenID.GetHex());
        o.pushKV("units", (uint64_t)c.nUnits);
        o.pushKV("frozen", (uint64_t)c.nFrozen);
        o.pushKV("confirmations", c.nDepth);
        CTxDestination dest;
        if (ExtractDestination(c.txout.scriptPubKey, dest))
            o.pushKV("address", EncodeDestination(dest));
        arr.push_back(o);
    }
    return arr;
}

UniValue getissuedtoken(const JSONRPCRequest& request)
{
    if (request.fHelp || request.params.size() != 1)
        throw std::runtime_error(
            "getissuedtoken \"token_id\"\n"
            "\nAn issued token's chain record: kind, keys, backing (declared, not checked), supply.\n"
            "\nResult: {token_id, kind (\"gold_mg\", \"usd_cents\", \"general\", \"pool_lp\"), ticker, issuer_key, freeze_key\n"
            "(\"\" for none), backing_contract, backing_address, upstream, issuer_house, create_height, supply, burns_queued,\n"
            "unit_name and decimals (a general token's), backing (\"ethereum\", \"offchain\", \"none\"), backing_statement\n"
            "(offchain backing's, quoted as the issuer wrote it), burn_forms ([\"ethereum\", \"offchain\"], the issuer's\n"
            "redemptions), burn_min_units (its smallest), frozen_units (the token's units frozen now), issuer_key_height and\n"
            "freeze_key_height (the block that set each key: its creation, or its last rotation; D-2026-12-23-4)}. A token made\n"
            "before the gold and USD switch reads as Ethereum backing and burns, minimum 1000 units.\n");
    const uint256 tokenID = ParseTokenID(request.params[0]);
    LOCK(cs_main);
    CIssuedToken token;
    CUnitsView view(punitsdb.get());
    if (!view.Get(IssuedTokenKey(tokenID), token))
        throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Unknown token");
    return TokenToUniv(token);
}

UniValue listissuedburns(const JSONRPCRequest& request)
{
    if (request.fHelp || request.params.size() < 1 || request.params.size() > 3)
        throw std::runtime_error(
            "listissuedburns \"token_id\" ( from count )\n"
            "\nA token's queued burns, the redemptions its issuer is asked for, in order from sequence number from (default\n"
            "0), at most count (default 100, at most 1000). An Ethereum burn names its payout address; an off-FreeBank one\n"
            "its reference hash, which the holder proves with ref and salt (burnissuedoffchain, getburnreference).\n"
            "\nResult: {\"token_id\", \"burns_queued\", \"burns\": [{\"seq\", \"units\", \"form\" (\"ethereum\" or \"offchain\"),\n"
            "\"eth_address\" or \"ref_hash\" (hex), \"height\", \"txid\", \"cum_units\"}, ...]}\n");
    const uint256 tokenID = ParseTokenID(request.params[0]);
    const int64_t nFrom = request.params.size() > 1 && !request.params[1].isNull() ? request.params[1].get_int64() : 0;
    const int64_t nCount = request.params.size() > 2 && !request.params[2].isNull() ? request.params[2].get_int64() : 100;
    if (nFrom < 0 || nCount < 1 || nCount > 1000)
        throw JSONRPCError(RPC_INVALID_PARAMETER, "from must be 0 or more and count 1-1000");
    LOCK(cs_main);
    CUnitsView view(punitsdb.get());
    CIssuedToken token;
    if (!view.Get(IssuedTokenKey(tokenID), token))
        throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Unknown token");
    UniValue arr(UniValue::VARR);
    for (uint64_t i = 0; i < (uint64_t)nCount && (uint64_t)nFrom + i < token.nBurnSeq; i++) {
        const uint64_t nSeq = (uint64_t)nFrom + i;
        CIssuedBurn burn;
        if (!view.Get(IssuedBurnKey(tokenID, nSeq), burn))
            continue;
        UniValue e(UniValue::VOBJ);
        e.pushKV("seq", nSeq);
        e.pushKV("units", burn.nUnits);
        if (burn.nForm == ISSUED_BURN_OFFCHAIN) {
            e.pushKV("form", "offchain");
            e.pushKV("ref_hash", HexStr(burn.vchDest));
        } else {
            e.pushKV("form", "ethereum");
            e.pushKV("eth_address", "0x" + HexStr(burn.vchDest));
        }
        e.pushKV("height", burn.nHeight);
        e.pushKV("txid", burn.txid.GetHex());
        e.pushKV("cum_units", burn.nCumUnits);
        arr.push_back(e);
    }
    UniValue o(UniValue::VOBJ);
    o.pushKV("token_id", tokenID.GetHex());
    o.pushKV("burns_queued", token.nBurnSeq);
    o.pushKV("burns", arr);
    return o;
}

UniValue gethousecapital(const JSONRPCRequest& request)
{
    if (request.fHelp || request.params.size() != 1)
        throw std::runtime_error(
            "gethousecapital houseid\n"
            "\nA house's rate and capital as the chain counts them (Gold B, D-2026-11-07-1 and -3). FreeBank doesn't check\n"
            "what a house holds; it shows whether the house pays.\n"
            "\nResult: the rate in effect for the next block (bid, ask, sats per gram), its highest ask of the last 30 days\n"
            "(the floors, the ramp and bill repayment use it) and highest bid of the last 90 days (the waterfall's); the\n"
            "sECX escrow and the attested till (sECX the house showed it controls at a recent block; it can spend it\n"
            "afterwards), in sats and in mg at the 30-day ask; the issuing caps (capital_cap_mg on the ramp: each escrow\n"
            "tranche counts 1x, doubling per 180 clean days up to 10x; a protest restarts it; an issue is checked against both caps less\n"
            "owed_outside_notes_mg: pending_swaps_mg, the notes still owed by open swaps, plus live_shortfall_mg, what swaps paid short\n"
            "still owe until their lapse); rate_fresh (issuing needs a rate posted within 24 h of the chain clock;\n"
            "rate_posted_time and rate_fresh_until are on that clock, median-time based); and overdue_bills_seen, the bills in its\n"
            "book the chain sees as overdue. That count is never complete: a house can repay a bill for its borrower, so not\n"
            "every bad loan shows. A house closes only when it doesn't pay a demand (D-2026-11-07-3).\n"
            "usd_bid and usd_ask: from the gold and USD switch, the house's USD rate in effect for the next block, in cents\n"
            "per gram (posthouserate; D-2026-12-23-3), null if it has never posted one. The house sets it itself.\n"
            "usd_ask_30d_high: its highest USD ask of the last 30 days (A30usd: the charter and the till count its USD tokens\n"
            "at it), null with no USD rate.\n"
            "till_mg: from the switch, the till as the issuing checks count it: till_secx_mg (the attested sECX in mg) plus the\n"
            "attested gold and USD tokens, till_tokens_mg (gold 1 mg per unit, USD at A30usd, each counted up to half their\n"
            "total), counted up to till_secx_mg. till_tokens lists the attested token holdings {token_id, units, value_mg,\n"
            "counted_mg}: value_mg as the till values the token (0 if it doesn't count: not a live native entry of the house's\n"
            "charter, or USD with no 30-day USD ask), counted_mg its part of till_tokens_mg (value_mg, at most half the tokens'\n"
            "total value); the counted_mg sum to till_tokens_mg. Empty before the switch, when till_mg equals till_secx_mg.\n");
    const uint32_t nHouseID = request.params[0].get_int();
    LOCK(cs_main);
    CHouse house;
    if (!phousetree->GetHouse(nHouseID, house))
        throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Unknown house");
    const int nNext = chainActive.Height() + 1;
    const Consensus::GramParams& gp = Params().GetConsensus().GramAt(nNext);
    UniValue o(UniValue::VOBJ);
    uint64_t nBid = 0, nAsk = 0, nBid90 = 0, nAsk30 = 0, nUnused = 0;
    if (HouseRateForChecks(ReadView::SoFar, nHouseID, nNext, nBid, nAsk)) {
        o.pushKV("bid", nBid);
        o.pushKV("ask", nAsk);
    } else {
        o.pushKV("bid", NullUniValue);
        o.pushKV("ask", NullUniValue);
    }
    {
        // The USD rate (cents per gram), its own series (D-2026-12-23-3, design M).
        uint64_t nUsdBid = 0, nUsdAsk = 0;
        const bool fUsd = HouseRateForChecks(ReadView::SoFar, nHouseID, nNext, nUsdBid, nUsdAsk, RATE_SERIES_USD);
        o.pushKV("usd_bid", fUsd ? UniValue(nUsdBid) : NullUniValue);
        o.pushKV("usd_ask", fUsd ? UniValue(nUsdAsk) : NullUniValue);
        uint64_t nUsdAsk30 = 0, nUnusedBid = 0;
        o.pushKV("usd_ask_30d_high", HouseRateMaxForChecks(ReadView::SoFar, nHouseID, nNext, 30, nUnusedBid, nUsdAsk30, RATE_SERIES_USD)
                                         ? UniValue(nUsdAsk30) : NullUniValue);
    }
    // Issuing needs a rate posted within nRateRefreshSecs (24 h) of the chain clock (monotone, median-time based).
    {
        CHouseRate rate;
        if (HouseRateRecordForChecks(ReadView::SoFar, nHouseID, rate)) {
            o.pushKV("rate_posted_height", (uint64_t)rate.nPostHeight);
            o.pushKV("rate_posted_time", rate.nPostTime);
            o.pushKV("rate_fresh_until", rate.nPostTime + (int64_t)gp.nRateRefreshSecs);
        }
        o.pushKV("rate_fresh", HouseRateFreshForChecks(ReadView::SoFar, nHouseID, nNext, (int64_t)gp.nRateRefreshSecs));   // for the next block
    }
    o.pushKV("ask_30d_high", HouseRateMaxForChecks(ReadView::SoFar, nHouseID, nNext, 30, nUnused, nAsk30) ? UniValue(nAsk30) : NullUniValue);
    o.pushKV("bid_90d_high", HouseRateMaxForChecks(ReadView::SoFar, nHouseID, nNext, 90, nBid90, nUnused) ? UniValue(nBid90) : NullUniValue);
    const CAmount amountTill = HouseAttestedTillSats(house, nNext);
    CHouseCapital cap;
    const bool fCap = HouseCapitalForChecks(house, nNext, amountTill, cap);
    o.pushKV("escrow_sats", (int64_t)house.ActiveEscrow());
    o.pushKV("escrow_mg", fCap ? UniValue(cap.nEscrowMg) : NullUniValue);
    o.pushKV("till_attested_sats", (int64_t)amountTill);
    // From the gold and USD switch the till also counts the attested gold and USD tokens, as consensus does (draft 4 F,
    // D-2026-12-23-3): S + min(K, S). Before the switch the list is empty and till_mg is the sECX part alone.
    const HouseTillTokens vTillTokens = HouseAttestedTillTokens(house, nNext);
    uint64_t nTillMg = 0;
    const bool fTill = fCap && HouseTillMgForChecks(house, nNext, amountTill, nTillMg, &vTillTokens);
    o.pushKV("till_mg", fTill ? UniValue(nTillMg) : NullUniValue);
    o.pushKV("till_secx_mg", fCap ? UniValue(cap.nTillMg) : NullUniValue);
    o.pushKV("till_tokens_mg", fCap ? UniValue(HouseTokenTillMg(house, nNext, vTillTokens)) : NullUniValue);
    {
        // Each token's value and its part of K, from the code consensus runs (draft 4 F), so the app never recomputes them.
        const std::vector<uint64_t> vValue = HouseTokenTillValues(house, nNext, vTillTokens);
        const std::vector<uint64_t> vCounted = TillTokenCounted(vValue);
        UniValue toks(UniValue::VARR);
        for (size_t i = 0; i < vTillTokens.size(); i++) {
            UniValue e(UniValue::VOBJ);
            e.pushKV("token_id", vTillTokens[i].first.GetHex());
            e.pushKV("units", vTillTokens[i].second);
            e.pushKV("value_mg", vValue[i]);
            e.pushKV("counted_mg", vCounted[i]);
            toks.push_back(e);
        }
        o.pushKV("till_tokens", toks);
    }
    o.pushKV("notes_mg", (uint64_t)house.nMintedUnits);
    o.pushKV("deposits_mg", (uint64_t)house.nDepositUnits);
    // Notes still owed by open swaps (units 'W'): the issue checks take them off both caps (GOLD_B §4); the caps shown are gross.
    o.pushKV("pending_swaps_mg", HousePendingSwapUnitsForChecks(ReadView::BlockStart, nHouseID));
    // And the live shortfalls of swaps it paid short: the issue checks take pending + live shortfall
    // (owed_outside_notes_mg) off both caps.
    {
        const unsigned __int128 nOwed = HouseOwedOutsideNotesMg(house, nNext);
        const uint64_t nPending = HousePendingSwapUnitsForChecks(ReadView::BlockStart, nHouseID);
        const uint64_t nOwed64 = (uint64_t)std::min<unsigned __int128>(nOwed, (unsigned __int128)UINT64_MAX);
        o.pushKV("live_shortfall_mg", nOwed64 > nPending ? nOwed64 - nPending : 0);
        o.pushKV("owed_outside_notes_mg", nOwed64);
    }
    // The ramp (GOLD_B §5): each escrow tranche at 1x, doubling per 180 clean days, up to the 10% floor's 10x.
    o.pushKV("capital_cap_mg", fCap ? UniValue(cap.nCapacityMg) : NullUniValue);
    o.pushKV("capital_cap_at_full_ramp_mg", (uint64_t)((unsigned __int128)cap.nEscrowMg * 10000 / gp.nCapitalMinBps));
    o.pushKV("till_cap_mg", (uint64_t)((unsigned __int128)(fTill ? nTillMg : cap.nTillMg) * 10000 / gp.nTillMinBps));
    o.pushKV("demand_interest_mg", HouseDemandInterestForChecks(ReadView::SoFar, house, nNext));
    // The bills the chain sees as overdue - never complete (a house can repay a bill for its borrower, D-2026-11-07-3).
    {
        const std::vector<uint32_t> vOverdue = HouseOverdueBills(house, nNext);   // judged on the chain clock
        o.pushKV("overdue_bills_seen", (uint64_t)vOverdue.size());
        UniValue ids(UniValue::VARR);
        for (uint32_t id : vOverdue)
            ids.push_back((uint64_t)id);
        o.pushKV("overdue_bill_ids", ids);   // never complete as a measure of loan quality (D-2026-11-07-3)
    }
    return o;
}


// ---- House rate, charter and swap RPCs ----

uint8_t ParseRelated(const UniValue& v)
{
    // A declaration is yes or no; "undeclared" names only the entries admitted before the field (RelatedName).
    const std::string str = v.get_str();
    if (str == "no") return HOUSE_RELATED_NO;
    if (str == "yes") return HOUSE_RELATED_YES;
    throw JSONRPCError(RPC_INVALID_PARAMETER, "related must be \"yes\" or \"no\"");
}

const char* RelatedName(uint8_t n)
{
    return n == HOUSE_RELATED_YES ? "yes" : n == HOUSE_RELATED_NO ? "no" : "undeclared";
}

UniValue TxidResult(const uint256& txid)
{
    UniValue o(UniValue::VOBJ);
    o.pushKV("txid", txid.GetHex());
    return o;
}

/** A house op's result: TxidResult, and "warning" when one of house nHouseID's escrow lists holds more than
 *  HOUSE_ESCROW_LIST_WARN coins (HouseEscrowListWarning). Read at the tip. */
static UniValue HouseTxidResult(const uint256& txid, uint32_t nHouseID)
{
    UniValue o = TxidResult(txid);
    LOCK(cs_main);
    CHouse house;
    if (phousetree && phousetree->GetHouse(nHouseID, house)) {
        const std::string strWarning = HouseEscrowListWarning(house);
        if (!strWarning.empty())
            o.pushKV("warning", strWarning);
    }
    return o;
}

UniValue posthouserate(const JSONRPCRequest& request)
{
    CWallet* const pwallet = WalletOrThrow(request);
    if (!pwallet)
        return NullUniValue;
    if (request.fHelp || request.params.size() < 3 || request.params.size() > 6)
        throw std::runtime_error(
            "posthouserate houseid bid ask ( fee usd_bid usd_ask )\n"
            "\nPost the house's binding rate in sats per gram (Gold B, D-2026-11-07-1), signed by its rate key, which this\n"
            "wallet must hold. It takes effect from the next block. The ask is at most 2% above the bid; the bid may rise\n"
            "at most 25% in 24 hours, and may fall any amount.\n"
            "From the gold and USD switch (D-2026-12-23-3), usd_bid and usd_ask (cents per gram, both or neither) post the\n"
            "house's USD rate with it, under the same rules in a series of its own; both rates take effect or neither. The\n"
            "house sets its USD rate itself (gethousecapital usd_bid, usd_ask).\n");
    const uint32_t nHouseID = request.params[0].get_int();
    const int64_t nBid = request.params[1].get_int64(), nAsk = request.params[2].get_int64();
    if (nBid <= 0 || nAsk <= 0)
        throw JSONRPCError(RPC_INVALID_PARAMETER, "bid and ask must be positive");
    const CAmount nFee = ParseFee(request, 3);
    const bool fUsdBid = request.params.size() > 4 && !request.params[4].isNull();
    const bool fUsdAsk = request.params.size() > 5 && !request.params[5].isNull();
    if (fUsdBid != fUsdAsk)
        throw JSONRPCError(RPC_INVALID_PARAMETER, "usd_bid and usd_ask go together: give both or neither");
    const int64_t nUsdBid = fUsdBid ? request.params[4].get_int64() : 0, nUsdAsk = fUsdAsk ? request.params[5].get_int64() : 0;
    if (fUsdBid && (nUsdBid <= 0 || nUsdAsk <= 0))
        throw JSONRPCError(RPC_INVALID_PARAMETER, "usd_bid and usd_ask must be positive");
    EnsureWalletIsUnlocked(pwallet);
    pwallet->BlockUntilSyncedToCurrentChain();
    LOCK2(cs_main, pwallet->cs_wallet);
    uint256 txid;
    std::string strFail;
    if (!WalletPostHouseRate(pwallet, strFail, txid, nHouseID, (uint64_t)nBid, (uint64_t)nAsk, nFee, (uint64_t)nUsdBid,
                             (uint64_t)nUsdAsk))
        throw JSONRPCError(RPC_WALLET_ERROR, strFail);
    return HouseTxidResult(txid, nHouseID);
}

UniValue sethouseratekey(const JSONRPCRequest& request)
{
    CWallet* const pwallet = WalletOrThrow(request);
    if (!pwallet)
        return NullUniValue;
    if (request.fHelp || request.params.size() < 1 || request.params.size() > 3)
        throw std::runtime_error(
            "sethouseratekey houseid ( \"pubkey\" fee )\n"
            "\nRegister the key that signs the house's rate postings, approved by the house's M-of-N partner keys in this\n"
            "wallet. Without a pubkey, a new key of this wallet is used.\n"
            "\nResult: {\"txid\", \"pubkey\"}\n");
    const uint32_t nHouseID = request.params[0].get_int();
    const CAmount nFee = ParseFee(request, 2);
    EnsureWalletIsUnlocked(pwallet);
    pwallet->BlockUntilSyncedToCurrentChain();
    LOCK2(cs_main, pwallet->cs_wallet);
    CPubKey pubKey;
    if (request.params.size() > 1 && !request.params[1].isNull() && !request.params[1].get_str().empty()) {
        const std::vector<unsigned char> v = ParseHex(request.params[1].get_str());
        pubKey = CPubKey(v.begin(), v.end());
        if (!pubKey.IsFullyValid())
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid public key");
    } else if (!pwallet->GetKeyFromPool(pubKey)) {
        throw JSONRPCError(RPC_WALLET_KEYPOOL_RAN_OUT, "Keypool ran out");
    }
    uint256 txid;
    std::string strFail;
    if (!WalletSetHouseRateKey(pwallet, strFail, txid, nHouseID, pubKey, nFee))
        throw JSONRPCError(RPC_WALLET_ERROR, strFail);
    UniValue o = HouseTxidResult(txid, nHouseID);
    o.pushKV("pubkey", HexStr(pubKey.begin(), pubKey.end()));
    return o;
}

/** A native charter entry's token, as ApplyHouseCharter checks it (D-2026-12-23-3): from the switch, an existing gold or
 *  USD token (a general token counts nowhere; LP shares are no asset). cs_main held. */
bool NativeCharterTokenOK(const uint256& tokenID, std::string& strFail)
{
    if (!NativeOnNextBlock()) {
        strFail = "A FreeBank token in a charter (chain_id 0) needs the gold and USD switch, which is not on at the next "
                  "block on this network";
        return false;
    }
    CIssuedToken token;
    CUnitsView view(punitsdb.get());
    if (!view.Get(IssuedTokenKey(tokenID), token)) {
        strFail = "Unknown token: a charter names a FreeBank token once its creation is in a block";
        return false;
    }
    if (token.nKind != ISSUED_KIND_GOLD_MG && token.nKind != ISSUED_KIND_USD_CENTS) {
        strFail = strprintf("Only gold and USD tokens go in a charter; this one is %s", KindName(token.nKind));
        return false;
    }
    return true;
}

UniValue addchartertoken(const JSONRPCRequest& request)
{
    CWallet* const pwallet = WalletOrThrow(request);
    if (!pwallet)
        return NullUniValue;
    if (request.fHelp || request.params.size() < 7 || request.params.size() > 8)
        throw std::runtime_error(
            "addchartertoken houseid chain_id \"contract\" decimals grams_num grams_den \"related\" ( fee )\n"
            "\nAdd a gold token (on an Ethereum chain) to the house's charter: the tokens it pays in kind on a swap demand\n"
            "(GOLD_B.md §2). One token = grams_num / grams_den grams. related: \"yes\" or \"no\", the\n"
            "partners' declaration whether the token's issuer is related to them. Approved by the M-of-N in this wallet.\n"
            "The chain checks nothing on Ethereum: the charter is the house's statement.\n"
            "From the gold and USD switch (D-2026-12-23-3), chain_id 0 names a FreeBank gold or USD token: contract is its\n"
            "token id (64 hex characters, as getissuedtoken shows it), and decimals, grams_num and grams_den are 0 or null,\n"
            "since its grams come from its kind (gold: 1 mg a unit; USD: at the house's USD rate). The token must exist.\n");
    HouseCharter op;
    op.nHouseID = request.params[0].get_int();
    op.nKind = HOUSE_CHARTER_ADD;
    const int64_t nChain = request.params[1].get_int64();
    if (nChain < 0)
        throw JSONRPCError(RPC_INVALID_PARAMETER, "chain_id must be positive, or 0 for a FreeBank token");
    const bool fNative = nChain == (int64_t)CHARTER_CHAIN_NATIVE;
    uint256 nativeID;
    if (fNative) {
        // A FreeBank token: its id's 32 bytes (as the uint256 stores them) in place of a contract.
        const std::string strID = request.params[2].get_str();
        if (strID.size() != 64 || !IsHex(strID))
            throw JSONRPCError(RPC_INVALID_PARAMETER, "With chain_id 0, contract is a FreeBank token id: 64 hex characters, "
                               "as getissuedtoken shows it");
        nativeID.SetHex(strID);
        for (size_t i = 3; i <= 5; i++)
            if (!request.params[i].isNull() && request.params[i].get_int64() != 0)
                throw JSONRPCError(RPC_INVALID_PARAMETER, "A FreeBank token's entry takes decimals, grams_num and grams_den "
                                   "0 or null: its grams come from its kind");
        op.nChainID = CHARTER_CHAIN_NATIVE;
        op.vchContract.assign(nativeID.begin(), nativeID.end());
    } else {
        op.nChainID = (uint64_t)nChain;
        op.vchContract = ParseBytes20(request.params[2], "contract");
        const int nDecimals = request.params[3].get_int();
        if (nDecimals < 0 || nDecimals > 36)
            throw JSONRPCError(RPC_INVALID_PARAMETER, "decimals 0-36");
        op.nDecimals = (uint8_t)nDecimals;
        const int64_t nNum = request.params[4].get_int64(), nDen = request.params[5].get_int64();
        if (nNum <= 0 || nDen <= 0)
            throw JSONRPCError(RPC_INVALID_PARAMETER, "grams_num and grams_den must be positive");
        op.nGramsNum = (uint64_t)nNum;
        op.nGramsDen = (uint64_t)nDen;
    }
    op.nRelated = ParseRelated(request.params[6]);
    const CAmount nFee = ParseFee(request, 7);
    EnsureWalletIsUnlocked(pwallet);
    pwallet->BlockUntilSyncedToCurrentChain();
    LOCK2(cs_main, pwallet->cs_wallet);
    uint256 txid;
    std::string strFail;
    if (fNative && !NativeCharterTokenOK(nativeID, strFail))
        throw JSONRPCError(RPC_WALLET_ERROR, strFail);
    if (!WalletHouseCharter(pwallet, strFail, txid, op, nFee))
        throw JSONRPCError(RPC_WALLET_ERROR, strFail);
    return HouseTxidResult(txid, op.nHouseID);
}

UniValue removechartertoken(const JSONRPCRequest& request)
{
    CWallet* const pwallet = WalletOrThrow(request);
    if (!pwallet)
        return NullUniValue;
    if (request.fHelp || request.params.size() < 2 || request.params.size() > 3)
        throw std::runtime_error(
            "removechartertoken houseid index ( fee )\n"
            "\nRemove the charter entry at index (gethousecharter). It stops counting 30 days after this, so demands already\n"
            "named against it stand. The house's last entry can't be removed. Approved by the M-of-N in this wallet.\n");
    HouseCharter op;
    op.nHouseID = request.params[0].get_int();
    op.nKind = HOUSE_CHARTER_REMOVE;
    op.nIndex = request.params[1].get_int();
    const CAmount nFee = ParseFee(request, 2);
    EnsureWalletIsUnlocked(pwallet);
    pwallet->BlockUntilSyncedToCurrentChain();
    LOCK2(cs_main, pwallet->cs_wallet);
    uint256 txid;
    std::string strFail;
    if (!WalletHouseCharter(pwallet, strFail, txid, op, nFee))
        throw JSONRPCError(RPC_WALLET_ERROR, strFail);
    return HouseTxidResult(txid, op.nHouseID);
}

UniValue setcharterrelated(const JSONRPCRequest& request)
{
    CWallet* const pwallet = WalletOrThrow(request);
    if (!pwallet)
        return NullUniValue;
    if (request.fHelp || request.params.size() < 3 || request.params.size() > 4)
        throw std::runtime_error(
            "setcharterrelated houseid index \"related\" ( fee )\n"
            "\nRestate the partners' related-issuer declaration (\"yes\" or \"no\") for the charter entry at\n"
            "index. Approved by the M-of-N in this wallet.\n");
    HouseCharter op;
    op.nHouseID = request.params[0].get_int();
    op.nKind = HOUSE_CHARTER_RELATED;
    op.nIndex = request.params[1].get_int();
    op.nRelated = ParseRelated(request.params[2]);
    const CAmount nFee = ParseFee(request, 3);
    EnsureWalletIsUnlocked(pwallet);
    pwallet->BlockUntilSyncedToCurrentChain();
    LOCK2(cs_main, pwallet->cs_wallet);
    uint256 txid;
    std::string strFail;
    if (!WalletHouseCharter(pwallet, strFail, txid, op, nFee))
        throw JSONRPCError(RPC_WALLET_ERROR, strFail);
    return HouseTxidResult(txid, op.nHouseID);
}

// ---- The house's vault display (HOUSE_OP_VAULT, D-2026-12-23-3) ----

/** Build, approve with the M-of-N partner keys in this wallet, and send a vault op. A REMOVE names the entry at its
 *  index, so the signed op can't land on another one. */
bool WalletHouseVault(CWallet* pwallet, std::string& strFail, uint256& txidOut, HouseVault op, const CAmount& nFee)
{
    AssertLockHeld(cs_main);
    AssertLockHeld(pwallet->cs_wallet);
    CHouse house;
    if (!phousetree->GetHouse(op.nHouseID, house)) { strFail = "Unknown house"; return false; }
    op.houseID = house.houseID;   // signed for this house, not whichever holds the dense id
    op.nPrevSeq = HouseVaultSeqForChecks(ReadView::SoFar, op.nHouseID);   // a vault op names the vault-op count
    if (op.nKind == HOUSE_VAULT_REMOVE) {
        CHouseVault vault;
        if (!HouseVaultForChecks(ReadView::SoFar, op.nHouseID, vault) || op.nIndex >= vault.vEntry.size()) {
            strFail = "No vault entry at that index"; return false;
        }
        op.nChainID = vault.vEntry[op.nIndex].nChainID;
        op.vchAddress = vault.vEntry[op.nIndex].vchAddress;
    }
    std::vector<uint32_t> vIdx;
    std::vector<CKey> vKey;
    if (!WalletHouseApproved(pwallet, strFail, house, vIdx, vKey)) return false;
    return CommitHouseOp(pwallet, strFail, txidOut, HOUSE_OP_VAULT, nFee, [&](const CTransaction&, CMutableTransaction& m) {
        m.vchHousePayload = EncodeIssued(op);   // in place first: the signatures cover the whole tx
        const uint256 h = HouseVaultSigHash(CTransaction(m));
        op.vApproverIndex = vIdx;
        op.vApproverSig.assign(vKey.size(), {});
        for (size_t i = 0; i < vKey.size(); i++)
            if (!vKey[i].Sign(h, op.vApproverSig[i]))
                return false;
        m.vchHousePayload = EncodeIssued(op);
        return true;
    });
}

UniValue addhousevault(const JSONRPCRequest& request)
{
    CWallet* const pwallet = WalletOrThrow(request);
    if (!pwallet)
        return NullUniValue;
    if (request.fHelp || request.params.size() < 4 || request.params.size() > 5)
        throw std::runtime_error(
            "addhousevault houseid chain_id \"address\" \"signature_hex\" ( fee )\n"
            "\nAdd one of the Ethereum addresses this house names to its vault display (gethousevault; D-2026-12-23-3).\n"
            "signature_hex is the address's own signature over the EIP-712 typed data\n"
            "gethousevaultmessage returns for this house, chain id and address (0 to 1,024 bytes; \"\" for a contract wallet that approved the message\n"
            "on-chain). The chain stores it and checks only its size: the app checks the signature on Ethereum. At most\n"
            "8 entries per house, and one per chain id and address. From the gold and USD switch. Approved by the M-of-N\n"
            "in this wallet.\n"
            "\nResult: {\"txid\"}\n");
    HouseVault op;
    op.nHouseID = request.params[0].get_int();
    op.nKind = HOUSE_VAULT_ADD;
    const int64_t nChain = request.params[1].get_int64();
    if (nChain <= 0)
        throw JSONRPCError(RPC_INVALID_PARAMETER, "chain_id must be positive");
    op.nChainID = (uint64_t)nChain;
    op.vchAddress = ParseBytes20(request.params[2], "address");
    if (op.vchAddress == std::vector<unsigned char>(20, 0))
        throw JSONRPCError(RPC_INVALID_PARAMETER, "address is zero");
    std::string strSig = request.params[3].get_str();
    if (strSig.size() >= 2 && strSig[0] == '0' && (strSig[1] == 'x' || strSig[1] == 'X'))
        strSig = strSig.substr(2);
    if (strSig.size() % 2 != 0 || (!strSig.empty() && !IsHex(strSig)))
        throw JSONRPCError(RPC_INVALID_PARAMETER, "signature_hex must be hex");
    op.vchAddressSig = ParseHex(strSig);
    if (op.vchAddressSig.size() > MAX_HOUSE_VAULT_SIG)
        throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("signature_hex is over %u bytes", MAX_HOUSE_VAULT_SIG));
    const CAmount nFee = ParseFee(request, 4);
    EnsureWalletIsUnlocked(pwallet);
    pwallet->BlockUntilSyncedToCurrentChain();
    LOCK2(cs_main, pwallet->cs_wallet);
    uint256 txid;
    std::string strFail;
    if (!WalletHouseVault(pwallet, strFail, txid, op, nFee))
        throw JSONRPCError(RPC_WALLET_ERROR, strFail);
    return HouseTxidResult(txid, op.nHouseID);
}

UniValue removehousevault(const JSONRPCRequest& request)
{
    CWallet* const pwallet = WalletOrThrow(request);
    if (!pwallet)
        return NullUniValue;
    if (request.fHelp || request.params.size() < 2 || request.params.size() > 3)
        throw std::runtime_error(
            "removehousevault houseid index ( fee )\n"
            "\nRemove the entry at index (gethousevault) from the house's vault display, at once; later entries move down\n"
            "one index. Approved by the M-of-N in this wallet.\n"
            "\nResult: {\"txid\"}\n");
    HouseVault op;
    op.nHouseID = request.params[0].get_int();
    op.nKind = HOUSE_VAULT_REMOVE;
    const int nIndex = request.params[1].get_int();
    if (nIndex < 0)
        throw JSONRPCError(RPC_INVALID_PARAMETER, "index must be 0 or more");
    op.nIndex = (uint32_t)nIndex;
    const CAmount nFee = ParseFee(request, 2);
    EnsureWalletIsUnlocked(pwallet);
    pwallet->BlockUntilSyncedToCurrentChain();
    LOCK2(cs_main, pwallet->cs_wallet);
    uint256 txid;
    std::string strFail;
    if (!WalletHouseVault(pwallet, strFail, txid, op, nFee))
        throw JSONRPCError(RPC_WALLET_ERROR, strFail);
    return HouseTxidResult(txid, op.nHouseID);
}

UniValue gethousecharter(const JSONRPCRequest& request)
{
    if (request.fHelp || request.params.size() != 1)
        throw std::runtime_error(
            "gethousecharter houseid\n"
            "\nThe house's charter: the gold tokens it pays in kind, by index. remove_at is the time an entry stops counting\n"
            "(0 = not being removed); remove_active, when not 0, is the chain active time it stops counting instead (a\n"
            "removal made under the family switch, so a stall doesn't shorten the notice). A statement by the house; the\n"
            "chain checks nothing on Ethereum.\n"
            "native: true for a FreeBank gold or USD token (chain_id 0, from the gold and USD switch), shown with its\n"
            "token_id; its grams come from its kind, so decimals and grams are 0.\n");
    const uint32_t nHouseID = request.params[0].get_int();
    LOCK(cs_main);
    CHouseCharter charter;
    UniValue arr(UniValue::VARR);
    if (HouseCharterForChecks(ReadView::SoFar, nHouseID, charter)) {
        for (size_t i = 0; i < charter.vToken.size(); i++) {
            const CCharterToken& t = charter.vToken[i];
            UniValue o(UniValue::VOBJ);
            o.pushKV("index", (uint64_t)i);
            o.pushKV("chain_id", t.nChainID);
            // A FreeBank token (D-2026-12-23-3): the contract field holds its id's 32 bytes.
            const bool fNative = t.nChainID == CHARTER_CHAIN_NATIVE && t.vchContract.size() == 32;
            o.pushKV("native", fNative);
            if (fNative)
                o.pushKV("token_id", uint256(t.vchContract).GetHex());
            o.pushKV("contract", "0x" + HexStr(t.vchContract));
            o.pushKV("decimals", (int)t.nDecimals);
            o.pushKV("grams_num", t.nGramsNum);
            o.pushKV("grams_den", t.nGramsDen);
            o.pushKV("related", RelatedName(t.nRelated));
            o.pushKV("related_height", (uint64_t)t.nRelatedHeight);
            o.pushKV("added_time", t.nAddedTime);
            o.pushKV("remove_at", t.nRemoveAt);
            o.pushKV("remove_active", i < charter.vRemoveActive.size() ? charter.vRemoveActive[i] : (int64_t)0);
            arr.push_back(o);
        }
    }
    return arr;
}

/** A hash lock as the plain hex of sha256(s), byte for byte - what an Ethereum HTLC and the app print. (ParseHashV would
 *  reverse it, txid-style, and no preimage would ever match.) */
uint256 ParseHashLock(const UniValue& v)
{
    std::string str = v.get_str();
    if (str.size() >= 2 && str[0] == '0' && (str[1] == 'x' || str[1] == 'X'))
        str = str.substr(2);
    if (str.size() != 64 || !IsHex(str))
        throw JSONRPCError(RPC_INVALID_PARAMETER, "hash_lock must be 32 bytes of hex (sha256 of the secret)");
    const std::vector<unsigned char> v32 = ParseHex(str);
    uint256 h;
    std::copy(v32.begin(), v32.end(), h.begin());
    if (h.IsNull())
        throw JSONRPCError(RPC_INVALID_PARAMETER, "hash_lock is null");
    return h;
}

std::string HashLockHex(const uint256& h) { return HexStr(h.begin(), h.end()); }

UniValue swapnotes(const JSONRPCRequest& request)
{
    CWallet* const pwallet = WalletOrThrow(request);
    if (!pwallet)
        return NullUniValue;
    if (request.fHelp || request.params.size() < 7 || request.params.size() > 8)
        throw std::runtime_error(
            "swapnotes houseid units chain_id \"contract\" \"eth_address\" ( \"hash_lock\" ) \"payout_address\" ( fee )\n"
            "\nDemand units mg (at least 10 g) of the house's notes in a gold token on its charter (GOLD_B.md §4). The notes\n"
            "leave circulation. The house locks the tokens for eth_address under hash_lock = sha256(s); revealing s claims\n"
            "them and settles the swap (swapdone). Unsettled after 72 hours of chain time, the house owes it in sECX at the\n"
            "lower of its bid at the demand and its highest bid in the day before the deadline, paid to payout_address\n"
            "(swappay); unpaid a day later it can be\n"
            "protested (swapprotest). One holder's plain coins summing to exactly units are handed in.\n"
            "\nOnly the holder may know s. Anyone else who knows it - the house included - can settle the swap as delivered\n"
            "(swapdone) without delivering, and the notes are gone. So leave hash_lock out (null, or \"\" by position): this\n"
            "wallet then makes s from one of its own keys and returns the hash; getswapsecret shows s when you claim the\n"
            "tokens. A hash_lock given here is refused unless this wallet made it.\n"
            "\nResult: {\"txid\", \"hash_lock\"}\n");
    const uint32_t nHouseID = request.params[0].get_int();
    const uint64_t nUnits = ParseUnits(request.params[1]);
    const int64_t nChain = request.params[2].get_int64();
    if (nChain <= 0)
        throw JSONRPCError(RPC_INVALID_PARAMETER, "chain_id must be positive");
    const std::vector<unsigned char> vchContract = ParseBytes20(request.params[3], "contract");
    const std::vector<unsigned char> vchEth = ParseBytes20(request.params[4], "eth_address");
    const bool fMakeLock = request.params[5].isNull() || request.params[5].get_str().empty();
    uint256 hashLock = fMakeLock ? uint256() : ParseHashLock(request.params[5]);
    const CTxDestination dest = DecodeDestination(request.params[6].get_str());
    if (!IsValidDestination(dest))
        throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Invalid payout address");
    const CAmount nFee = ParseFee(request, 7);
    EnsureWalletIsUnlocked(pwallet);
    pwallet->BlockUntilSyncedToCurrentChain();
    uint256 txid;
    std::string strFail;
    // Only the holder may know s.
    if (fMakeLock) {
        if (!pwallet->NewSwapLock(strFail, hashLock))
            throw JSONRPCError(RPC_WALLET_ERROR, strFail);
    } else {
        std::vector<unsigned char> vchS;
        if (!pwallet->GetSwapSecret(hashLock, vchS))
            throw JSONRPCError(RPC_INVALID_PARAMETER, "This wallet doesn't hold the preimage of hash_lock: only the holder "
                               "may know s (anyone who knows it can settle the swap without delivering). Leave hash_lock "
                               "out and the wallet makes one.");
    }
    if (!pwallet->SwapNotesInKind(strFail, txid, nHouseID, nUnits, (uint64_t)nChain, vchContract, vchEth, hashLock,
                                  GetScriptForDestination(dest), nFee))
        throw JSONRPCError(RPC_WALLET_ERROR, strFail);
    UniValue o = TxidResult(txid);
    o.pushKV("hash_lock", HashLockHex(hashLock));
    return o;
}

UniValue getswapsecret(const JSONRPCRequest& request)
{
    CWallet* const pwallet = WalletOrThrow(request);
    if (!pwallet)
        return NullUniValue;
    if (request.fHelp || request.params.size() != 1)
        throw std::runtime_error(
            "getswapsecret \"hash_lock\"\n"
            "\nShow s (hex) for a swap whose hash lock this wallet made (swapnotes with no hash_lock): what you reveal on\n"
            "Ethereum to claim the tokens. Only the holder may know s: give it to nobody, and claim on Ethereum before\n"
            "anyone posts it here (swapdone).\n"
            "\nResult: {\"hash_lock\", \"secret\"}\n");
    const uint256 hashLock = ParseHashLock(request.params[0]);
    EnsureWalletIsUnlocked(pwallet);
    std::vector<unsigned char> vchS;
    if (!pwallet->GetSwapSecret(hashLock, vchS))
        throw JSONRPCError(RPC_INVALID_PARAMETER, "This wallet didn't make hash_lock (no secret for it here)");
    UniValue o(UniValue::VOBJ);
    o.pushKV("hash_lock", HashLockHex(hashLock));
    o.pushKV("secret", HexStr(vchS.begin(), vchS.end()));
    return o;
}

UniValue swapdone(const JSONRPCRequest& request)
{
    CWallet* const pwallet = WalletOrThrow(request);
    if (!pwallet)
        return NullUniValue;
    if (request.fHelp || request.params.size() < 2 || request.params.size() > 4)
        throw std::runtime_error(
            "swapdone \"hash_lock\" \"preimage\" ( fee claimed )\n"
            "\nSettle a swap as delivered: post s (hex) with sha256(s) = hash_lock before its deadline. Anyone may; the house\n"
            "normally does, copying s from Ethereum once the holder has claimed the tokens. A holder who posts s before\n"
            "claiming the tokens gives up the notes: claim on Ethereum first. From the holder's own wallet (one that owns the\n"
            "swap's payout address and holds none of the house's partner keys) it is refused unless claimed is true.\n"
            "\nArguments:\n"
            "1. \"hash_lock\"  (string, required) the swap's hash lock\n"
            "2. \"preimage\"   (string, required) s, hex\n"
            "3. fee          (numeric, optional) default 0.001\n"
            "4. claimed      (boolean, optional, default false) the holder says the tokens are claimed on Ethereum\n");
    const uint256 hashLock = ParseHashLock(request.params[0]);
    const std::vector<unsigned char> vchPre = ParseHex(request.params[1].get_str());
    const CAmount nFee = ParseFee(request, 2);
    const bool fClaimed = request.params.size() > 3 && !request.params[3].isNull() && request.params[3].get_bool();
    EnsureWalletIsUnlocked(pwallet);
    uint256 txid;
    std::string strFail;
    if (!pwallet->SwapDone(strFail, txid, hashLock, vchPre, nFee, fClaimed))
        throw JSONRPCError(RPC_WALLET_ERROR, strFail);
    return TxidResult(txid);
}

UniValue swappay(const JSONRPCRequest& request)
{
    CWallet* const pwallet = WalletOrThrow(request);
    if (!pwallet)
        return NullUniValue;
    if (request.fHelp || request.params.size() < 1 || request.params.size() > 2)
        throw std::runtime_error(
            "swappay \"hash_lock\" ( fee )\n"
            "\nPay a swap in sECX from this wallet to its payout address: before its deadline at the house's bid at the\n"
            "demand; after it at the lower of that and the house's highest bid in the day before the deadline (any shortfall\n"
            "is kept in grams). Anyone may; it is how the house settles a swap it doesn't deliver. It is refused from the\n"
            "holder's own wallet (one that owns the swap's payout address and holds none of the house's partner keys): there\n"
            "it would pay the holder from the holder's coins and close the swap. The house's wallet runs it.\n"
            "\nResult: {\"txid\", \"paid_sats\"}\n");
    const uint256 hashLock = ParseHashLock(request.params[0]);
    const CAmount nFee = ParseFee(request, 1);
    EnsureWalletIsUnlocked(pwallet);
    pwallet->BlockUntilSyncedToCurrentChain();
    uint256 txid;
    std::string strFail;
    CAmount amountPaid = 0;
    if (!pwallet->SwapPay(strFail, txid, hashLock, nFee, amountPaid))
        throw JSONRPCError(RPC_WALLET_ERROR, strFail);
    UniValue o = TxidResult(txid);
    o.pushKV("paid_sats", amountPaid);
    return o;
}

UniValue swapprotest(const JSONRPCRequest& request)
{
    CWallet* const pwallet = WalletOrThrow(request);
    if (!pwallet)
        return NullUniValue;
    if (request.fHelp || request.params.size() < 1 || request.params.size() > 2)
        throw std::runtime_error(
            "swapprotest \"hash_lock\" ( fee )\n"
            "\nProtest a swap still unpaid a day after its deadline: an unpaid demand, which starts the house's 7-day cure\n"
            "(or, within 180 days of its last cure, fails it). Anyone may.\n");
    const uint256 hashLock = ParseHashLock(request.params[0]);
    const CAmount nFee = ParseFee(request, 1);
    EnsureWalletIsUnlocked(pwallet);
    uint256 txid;
    std::string strFail;
    if (!pwallet->SwapProtest(strFail, txid, hashLock, nFee))
        throw JSONRPCError(RPC_WALLET_ERROR, strFail);
    return TxidResult(txid);
}

UniValue swapexpire(const JSONRPCRequest& request)
{
    CWallet* const pwallet = WalletOrThrow(request);
    if (!pwallet)
        return NullUniValue;
    if (request.fHelp || request.params.size() < 1 || request.params.size() > 2)
        throw std::runtime_error(
            "swapexpire \"hash_lock\" ( fee )\n"
            "\nAt or after a swap's deadline, fix its rate at the house's bid then. Optional: any later swap op fixes it.\n");
    const uint256 hashLock = ParseHashLock(request.params[0]);
    const CAmount nFee = ParseFee(request, 1);
    EnsureWalletIsUnlocked(pwallet);
    pwallet->BlockUntilSyncedToCurrentChain();
    uint256 txid;
    std::string strFail;
    if (!pwallet->SwapExpire(strFail, txid, hashLock, nFee))
        throw JSONRPCError(RPC_WALLET_ERROR, strFail);
    return TxidResult(txid);
}

UniValue swapclaim(const JSONRPCRequest& request)
{
    CWallet* const pwallet = WalletOrThrow(request);
    if (!pwallet)
        return NullUniValue;
    if (request.fHelp || request.params.size() < 1 || request.params.size() > 3)
        throw std::runtime_error(
            "swapclaim \"hash_lock\" ( fee clearbills )\n"
            "clearbills: (boolean, optional) default true: at a failed house, first clear one ready bill from its loan book (op 11, claimbillescrow, this wallet pays the fee) and ask to run again; false sends nothing and names the bill\n"
            "\nAt a failed house (after its bills are collected), claim a pending swap, or a shortfall the house paid within\n"
            "90 days before it failed, at the noteholders' rank: its exact pro-rata share of the escrow pot goes to the\n"
            "swap's payout address. Anyone may; this wallet pays the fee.\n"
            "\nResult: {\"txid\", \"paid_sats\"}\n");
    const uint256 hashLock = ParseHashLock(request.params[0]);
    const CAmount nFee = ParseFee(request, 1);
    const bool fClearBills = request.params.size() <= 2 || request.params[2].isNull() ? true : request.params[2].get_bool();
    EnsureWalletIsUnlocked(pwallet);
    pwallet->BlockUntilSyncedToCurrentChain();
    uint256 txid;
    std::string strFail;
    CAmount amountPaid = 0;
    if (!pwallet->SwapClaimFromEscrow(strFail, txid, hashLock, nFee, amountPaid, fClearBills))
        throw JSONRPCError(RPC_WALLET_ERROR, strFail);
    UniValue o = TxidResult(txid);
    o.pushKV("paid_sats", amountPaid);
    return o;
}

UniValue getswap(const JSONRPCRequest& request)
{
    if (request.fHelp || request.params.size() != 1)
        throw std::runtime_error(
            "getswap \"hash_lock\"\n"
            "\nA swap's record: house, units (mg), the token, the Ethereum address, the house's bid at the demand, the\n"
            "deadline (chain active time), status (pending, done, paid, protested), any shortfall in mg, and the bid at the\n"
            "deadline once fixed. listswaps lists a house's swaps.\n");
    const uint256 hashLock = ParseHashLock(request.params[0]);
    LOCK(cs_main);
    CSwapRecord r;
    if (!SwapRecordForChecks(ReadView::SoFar, hashLock, r))
        throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Unknown swap");
    CChainClock clock;
    const bool fClock = ChainClockForChecks(ReadView::SoFar, clock);
    return SwapRecordToJSON(hashLock, r, fClock ? UniValue(clock.nActiveTime) : NullUniValue);   // listswaps shows the same
}

UniValue createtokenpool(const JSONRPCRequest& request)
{
    CWallet* const pwallet = WalletOrThrow(request);
    if (!pwallet)
        return NullUniValue;
    if (request.fHelp || request.params.size() < 3 || request.params.size() > 5)
        throw std::runtime_error(
            "createtokenpool \"token_id\" units sats ( fee_bps fee )\n"
            HELP_ROLE_POOL
            "\nCreate the token/sECX pool of a dollar token (one per token) with this wallet's units and sats; the LP\n"
            "shares come back to the wallet. fee_bps 1-100, default 30. Burns the fixed creation fee (0.1 ECX). Dollar\n"
            "pools open at the later-rules time (getblockchaininfo dollar_pools_open).\n");
    const uint256 tokenID = ParseTokenID(request.params[0]);
    const uint64_t nUnits = ParseUnits(request.params[1]);
    const CAmount nSats = request.params[2].get_int64();
    if (nSats <= 0 || nSats > MAX_MONEY)
        throw JSONRPCError(RPC_INVALID_PARAMETER, "sats out of range");
    const uint32_t nFeeBps = request.params.size() > 3 && !request.params[3].isNull() ? request.params[3].get_int() : 30;
    const CAmount nFee = ParseFee(request, 4);
    EnsureWalletIsUnlocked(pwallet);
    pwallet->BlockUntilSyncedToCurrentChain();
    LOCK2(cs_main, pwallet->cs_wallet);
    uint256 txid;
    std::string strFail;
    if (!pwallet->CreateTokenPool(strFail, txid, tokenID, nUnits, nSats, nFeeBps, nFee))
        throw JSONRPCError(RPC_WALLET_ERROR, strFail);
    return txid.GetHex();
}

UniValue addtokenliquidity(const JSONRPCRequest& request)
{
    CWallet* const pwallet = WalletOrThrow(request);
    if (!pwallet)
        return NullUniValue;
    if (request.fHelp || request.params.size() < 2 || request.params.size() > 4)
        throw std::runtime_error(
            "addtokenliquidity \"token_id\" units ( fee max_sats )\n"
            HELP_ROLE_POOL
            "\nAdd units, and the sats that match the pool's ratio, to a token pool; LP shares come back. max_sats\n"
            "(optional): refuse if the ratio, which follows the pool's pending transactions, asks more sats than this.\n");
    const uint256 tokenID = ParseTokenID(request.params[0]);
    const uint64_t nUnits = ParseUnits(request.params[1]);
    const CAmount nFee = ParseFee(request, 2);
    const CAmount nMaxSats = request.params.size() > 3 && !request.params[3].isNull() ? request.params[3].get_int64() : 0;
    if (nMaxSats < 0 || nMaxSats > MAX_MONEY)
        throw JSONRPCError(RPC_INVALID_PARAMETER, "max_sats out of range");
    EnsureWalletIsUnlocked(pwallet);
    pwallet->BlockUntilSyncedToCurrentChain();
    LOCK2(cs_main, pwallet->cs_wallet);
    uint256 txid;
    std::string strFail;
    if (!pwallet->AddTokenLiquidity(strFail, txid, tokenID, nUnits, nFee, nMaxSats))
        throw JSONRPCError(RPC_WALLET_ERROR, strFail);
    return txid.GetHex();
}

UniValue removetokenliquidity(const JSONRPCRequest& request)
{
    CWallet* const pwallet = WalletOrThrow(request);
    if (!pwallet)
        return NullUniValue;
    if (request.fHelp || request.params.size() < 2 || request.params.size() > 3)
        throw std::runtime_error(
            "removetokenliquidity \"token_id\" lp_units ( fee )\n"
            "\nBurn LP shares for their part of a token pool's units and sats.\n");
    const uint256 tokenID = ParseTokenID(request.params[0]);
    const uint64_t nLp = ParseUnits(request.params[1]);
    const CAmount nFee = ParseFee(request, 2);
    EnsureWalletIsUnlocked(pwallet);
    pwallet->BlockUntilSyncedToCurrentChain();
    LOCK2(cs_main, pwallet->cs_wallet);
    uint256 txid;
    std::string strFail;
    if (!pwallet->RemoveTokenLiquidity(strFail, txid, tokenID, nLp, nFee))
        throw JSONRPCError(RPC_WALLET_ERROR, strFail);
    return txid.GetHex();
}

UniValue swaptoken(const JSONRPCRequest& request)
{
    CWallet* const pwallet = WalletOrThrow(request);
    if (!pwallet)
        return NullUniValue;
    if (request.fHelp || request.params.size() < 3 || request.params.size() > 5)
        throw std::runtime_error(
            "swaptoken \"token_id\" \"sell|buy\" amount_in ( fee min_out )\n"
            "\nSwap through a token pool: sell token units for sats, or buy units with sats (amount_in in sats). min_out\n"
            "(optional): refuse if the pool, which follows its pending transactions, gives less than this.\n");
    const uint256 tokenID = ParseTokenID(request.params[0]);
    const std::string strDir = request.params[1].get_str();
    if (strDir != "sell" && strDir != "buy")
        throw JSONRPCError(RPC_INVALID_PARAMETER, "direction must be sell or buy");
    const uint64_t nIn = ParseUnits(request.params[2]);
    const CAmount nFee = ParseFee(request, 3);
    const int64_t nMinOutRaw = request.params.size() > 4 && !request.params[4].isNull() ? request.params[4].get_int64() : 0;
    if (nMinOutRaw < 0 || nMinOutRaw > MAX_MONEY)
        throw JSONRPCError(RPC_INVALID_PARAMETER, "min_out out of range");
    const uint64_t nMinOut = (uint64_t)nMinOutRaw;   // 0 = no bound
    EnsureWalletIsUnlocked(pwallet);
    pwallet->BlockUntilSyncedToCurrentChain();
    LOCK2(cs_main, pwallet->cs_wallet);
    uint256 txid;
    std::string strFail;
    if (!pwallet->SwapToken(strFail, txid, tokenID, strDir == "sell", nIn, nFee, nMinOut))
        throw JSONRPCError(RPC_WALLET_ERROR, strFail);
    return txid.GetHex();
}

/** One token pool as JSON (gettokenpool, listtokenpools). cs_main held. */
static UniValue TokenPoolToJSON(const CUnitsView& view, const uint256& tokenID, const CTokenPool& pool, int nTip,
                                const Consensus::GramParams& gp)
{
    UniValue o(UniValue::VOBJ);
    o.pushKV("token_id", tokenID.GetHex());
    CIssuedToken token;
    if (view.Get(IssuedTokenKey(tokenID), token))
        o.pushKV("ticker", token.strTicker);
    o.pushKV("lp_token_id", LpTokenID(tokenID).GetHex());
    o.pushKV("fee_bps", (uint64_t)pool.nFeeBps);
    o.pushKV("units", (uint64_t)pool.nUnits);
    o.pushKV("sats", (int64_t)pool.nSats);
    o.pushKV("lp_supply", (uint64_t)pool.nLpSupply);
    o.pushKV("create_height", pool.nCreateHeight);
    o.pushKV("custody_txid", pool.outSats.hash.GetHex());   // vout 0 = token side, vout 1 = sats side
    // Spot price from the reserves (sats per token unit x 1000): a market, never a price the chain uses.
    if (pool.nUnits > 0)
        o.pushKV("spot_sats_per_1000_units", (int64_t)((unsigned __int128)pool.nSats * 1000 / pool.nUnits));
    return o;
}

UniValue gettokenpool(const JSONRPCRequest& request)
{
    if (request.fHelp || request.params.size() != 1)
        throw std::runtime_error(
            "gettokenpool \"token_id\"\n"
            "\nA token pool (confirmed): reserves, LP supply, fee and spot price. A market; the chain uses no pool price.\n");
    const uint256 tokenID = ParseTokenID(request.params[0]);
    LOCK(cs_main);
    CUnitsView view(punitsdb.get());
    CTokenPool pool;
    if (!view.Get(TokenPoolKey(tokenID), pool))
        throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "The token has no pool");
    const int nTip = chainActive.Height();
    const Consensus::GramParams& gp = Params().GetConsensus().GramAt(nTip);
    return TokenPoolToJSON(view, tokenID, pool, nTip, gp);
}

UniValue listtokenpools(const JSONRPCRequest& request)
{
    if (request.fHelp || request.params.size() != 0)
        throw std::runtime_error(
            "listtokenpools\n"
            "\nEvery token pool (confirmed), in token-id order, with the fields of gettokenpool.\n"
            "\nResult: {\"pools\": [ {token_id, ticker, lp_token_id, fee_bps, units, sats, lp_supply, create_height,\n"
            "custody_txid, spot_sats_per_1000_units}, ... ]}\n");
    LOCK(cs_main);
    CUnitsView view(punitsdb.get());
    const int nTip = chainActive.Height();
    const Consensus::GramParams& gp = Params().GetConsensus().GramAt(nTip);
    UniValue arr(UniValue::VARR);
    const UnitsKey prefix(UNITS_TOKEN_POOL);
    for (const std::pair<UnitsKey, UnitsValue>& kv : view.Scan(prefix, prefix, std::numeric_limits<size_t>::max())) {
        CTokenPool pool;
        UnitsTypeHook<CTokenPool>(kv.first);
        try {
            CDataStream ss(kv.second, SER_DISK, CLIENT_VERSION);
            ss >> pool;
        } catch (const std::exception&) {
            continue;
        }
        arr.push_back(TokenPoolToJSON(view, pool.tokenID, pool, nTip, gp));
    }
    UniValue o(UniValue::VOBJ);
    o.pushKV("pools", arr);
    return o;
}

const CRPCCommand issuedCommands[] = {
    //  category              name                      actor (function)         argNames
    { "token",            "createissuedtoken",      &createissuedtoken,      {"kind", "ticker", "backing_contract|options", "backing_address", "upstream", "freeze_key", "fee"} },
    { "token",            "mintissued",             &mintissued,             {"token_id", "units", "address", "fee"} },
    { "token",            "sendissued",             &sendissued,             {"token_id", "units", "address", "fee"} },
    { "token",            "burnissued",             &burnissued,             {"token_id", "units", "eth_address", "fee"} },
    { "token",            "freezeissued",           &freezeissued,           {"token_id", "coins", "fee"} },
    { "token",            "unfreezeissued",         &unfreezeissued,         {"token_id", "coins", "fee"} },
    { "token",            "listissued",             &listissued,             {"token_id"} },
    { "token",            "burnissuedoffchain",     &burnissuedoffchain,     {"token_id", "units", "ref", "fee"} },
    { "token",            "getburnreference",       &getburnreference,       {"txid", "ref"} },
    { "token",            "rotateissuerkey",        &rotateissuerkey,        {"token_id", "new_pubkey", "fee", "cosign"} },
    { "token",            "rotatefreezekey",        &rotatefreezekey,        {"token_id", "new_pubkey", "fee", "cosign"} },
    { "token",            "signissuedop",           &signissuedop,           {"hexstring", "approve"} },
    { "token",            "finishissuedop",         &finishissuedop,         {"hexstring"} },
    { "token",            "createtokenpool",        &createtokenpool,        {"token_id", "units", "sats", "fee_bps", "fee"} },
    { "token",            "addtokenliquidity",      &addtokenliquidity,      {"token_id", "units", "fee", "max_sats"} },
    { "token",            "removetokenliquidity",   &removetokenliquidity,   {"token_id", "lp_units", "fee"} },
    { "token",            "swaptoken",              &swaptoken,              {"token_id", "direction", "amount_in", "fee", "min_out"} },
    { "house",            "posthouserate",          &posthouserate,          {"houseid", "bid", "ask", "fee", "usd_bid", "usd_ask"} },
    { "house",            "sethouseratekey",        &sethouseratekey,        {"houseid", "pubkey", "fee"} },
    { "house",            "addchartertoken",        &addchartertoken,        {"houseid", "chain_id", "contract", "decimals", "grams_num", "grams_den", "related", "fee"} },
    { "house",            "removechartertoken",     &removechartertoken,     {"houseid", "index", "fee"} },
    { "house",            "setcharterrelated",      &setcharterrelated,      {"houseid", "index", "related", "fee"} },
    { "house",            "addhousevault",          &addhousevault,          {"houseid", "chain_id", "address", "signature_hex", "fee"} },
    { "house",            "removehousevault",       &removehousevault,       {"houseid", "index", "fee"} },
    { "notes",            "swapnotes",              &swapnotes,              {"houseid", "units", "chain_id", "contract", "eth_address", "hash_lock", "payout_address", "fee"} },
    { "notes",            "getswapsecret",          &getswapsecret,          {"hash_lock"} },
    { "notes",            "swapdone",               &swapdone,               {"hash_lock", "preimage", "fee", "claimed"} },
    { "notes",            "swappay",                &swappay,                {"hash_lock", "fee"} },
    { "notes",            "swapprotest",            &swapprotest,            {"hash_lock", "fee"} },
    { "notes",            "swapexpire",             &swapexpire,             {"hash_lock", "fee"} },
    { "notes",            "swapclaim",              &swapclaim,              {"hash_lock", "fee", "clearbills"} },
};

// The read-only ones never touch a wallet, so they are registered with the node's commands, also under
// -disablewallet (a seed or an explorer's node runs without one).
const CRPCCommand issuedNodeCommands[] = {
    //  category              name                      actor (function)         argNames
    { "token",            "getissuedtoken",         &getissuedtoken,         {"token_id"} },
    { "token",            "listissuedburns",        &listissuedburns,        {"token_id", "from", "count"} },
    { "token",            "gethousecapital",        &gethousecapital,        {"houseid"} },
    { "house",            "gethousecharter",        &gethousecharter,        {"houseid"} },
    { "notes",            "getswap",                &getswap,                {"hash_lock"} },
    { "token",            "gettokenpool",           &gettokenpool,           {"token_id"} },
    { "token",            "listtokenpools",         &listtokenpools,         {} },
};

} // namespace

void RegisterIssuedRPCCommands(CRPCTable& t)
{
    for (const CRPCCommand& c : issuedCommands)
        t.appendCommand(c.name, &c);
}

void RegisterIssuedNodeRPCCommands(CRPCTable& t)
{
    for (const CRPCCommand& c : issuedNodeCommands)
        t.appendCommand(c.name, &c);
}
