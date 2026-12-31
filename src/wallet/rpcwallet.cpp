// Copyright (c) 2010 Satoshi Nakamoto
// Copyright (c) 2009-2017 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <amount.h>
#include <asset.h>
#include <base58.h>
#include <bill.h>
#include <house.h>
#include <pool.h>
#include <settle.h>
#include <note.h>
#include <deposit.h>
#include <token.h>
#include <cashu.h>
#include <bmmcache.h>
#include <chain.h>
#include <consensus/validation.h>
#include <core_io.h>
#include <httpserver.h>
#include <mainchainaddress.h>
#include <validation.h>
#include <net.h>
#include <policy/feerate.h>
#include <policy/fees.h>
#include <policy/policy.h>
#include <policy/rbf.h>
#include <rpc/blockchain.h>
#include <rpc/mining.h>
#include <rpc/rawtransaction.h>
#include <rpc/safemode.h>
#include <rpc/server.h>
#include <rpc/util.h>
#include <script/sign.h>
#include <timedata.h>
#include <txdb.h>
#include <undo.h>
#include <util.h>
#include <utilmoneystr.h>
#include <utilstrencodings.h>
#include <houserate.h>
#include <issued.h>
#include <notices.h>
#include <wallet/coincontrol.h>
#include <wallet/feebumper.h>
#include <wallet/rpcwallet.h>
#include <wallet/wallet.h>
#include <wallet/walletdb.h>
#include <wallet/walletutil.h>

#include <init.h>  // For StartShutdown

#include <stdint.h>

#include <univalue.h>

static const std::string WALLET_ENDPOINT_BASE = "/wallet/";

CWallet *GetWalletForJSONRPCRequest(const JSONRPCRequest& request)
{
    if (request.URI.substr(0, WALLET_ENDPOINT_BASE.size()) == WALLET_ENDPOINT_BASE) {
        // wallet endpoint was used
        std::string requestedWallet = urlDecode(request.URI.substr(WALLET_ENDPOINT_BASE.size()));
        for (CWalletRef pwallet : GetWallets()) {
            if (pwallet->GetName() == requestedWallet) {
                return pwallet;
            }
        }
        throw JSONRPCError(RPC_WALLET_NOT_FOUND, "Requested wallet does not exist or is not loaded");
    }
    const std::vector<CWalletRef> wallets = GetWallets();
    return wallets.size() == 1 || (request.fHelp && wallets.size() > 0) ? wallets[0] : nullptr;
}

std::string HelpRequiringPassphrase(CWallet * const pwallet)
{
    return pwallet && pwallet->IsCrypted()
        ? "\nRequires wallet passphrase to be set with walletpassphrase call."
        : "";
}

bool EnsureWalletIsAvailable(CWallet * const pwallet, bool avoidException)
{
    if (pwallet) return true;
    if (avoidException) return false;
    if (!HasWallets()) {
        // Note: It isn't currently possible to trigger this error because
        // wallet RPC methods aren't registered unless a wallet is loaded. But
        // this error is being kept as a precaution, because it's possible in
        // the future that wallet RPC methods might get or remain registered
        // when no wallets are loaded.
        throw JSONRPCError(
            RPC_METHOD_NOT_FOUND, "Method not found (wallet method is disabled because no wallet is loaded)");
    }
    throw JSONRPCError(RPC_WALLET_NOT_SPECIFIED,
        "Wallet file not specified (must request wallet RPC through /wallet/<filename> uri-path).");
}

void EnsureWalletIsUnlocked(CWallet * const pwallet)
{
    if (pwallet->IsLocked()) {
        throw JSONRPCError(RPC_WALLET_UNLOCK_NEEDED, "Error: Please enter the wallet passphrase with walletpassphrase first.");
    }
}

static UniValue DemandChoiceToValue(const DemandTokenChoice& choice);   // below

/** The units consensus summed for each entry of note discharge wtx (vEntryUnits), from the coins its block's undo data
 *  records it spending, each note coin counted against the entry its custody names. False, the map untouched, unless
 *  this node connected that block and still holds its undo (not pruned), and the undo at the wallet's position for wtx
 *  agrees with every input whose coin is in a wallet tx. Caller holds cs_main and cs_wallet. */
static bool NoteEntryUnitsFromUndo(const CWallet* pwallet, const CWalletTx& wtx, const NoteRedeem& redeem,
                                   std::map<size_t, uint64_t>& mapEntryUnits)
{
    AssertLockHeld(cs_main);
    const CTransaction& tx = *wtx.tx;
    const auto itBlock = mapBlockIndex.find(wtx.hashBlock);
    if (itBlock == mapBlockIndex.end() || wtx.nIndex < 1)
        return false;
    const CBlockIndex* const pindex = itBlock->second;
    if (pindex->nHeight == 0 || !(pindex->nStatus & BLOCK_HAVE_UNDO) || !chainActive.Contains(pindex))
        return false;
    CBlockUndo blockUndo;
    if (!UndoReadFromDisk(blockUndo, pindex) || (size_t)wtx.nIndex > blockUndo.vtxundo.size())
        return false;
    const std::vector<Coin>& vSpent = blockUndo.vtxundo[wtx.nIndex - 1].vprevout;   // the coinbase has no entry
    if (vSpent.size() != tx.vin.size())
        return false;
    std::map<size_t, uint64_t> mapUnits;
    for (size_t i = 0; i < tx.vin.size(); i++) {
        const COutPoint& prevout = tx.vin[i].prevout;
        const auto itPrev = pwallet->mapWallet.find(prevout.hash);
        if (itPrev != pwallet->mapWallet.end() &&
                (prevout.n >= itPrev->second.tx->vout.size() || !(itPrev->second.tx->vout[prevout.n] == vSpent[i].out)))
            return false;   // not this tx's coins
        uint256 id;
        if (!vSpent[i].fNote || !NoteCustodyDemandId(vSpent[i].out.scriptPubKey, id))
            continue;
        for (size_t k = 0; k < redeem.vDischarge.size(); k++) {
            if (redeem.vDischarge[k].demandId != id)
                continue;
            if (vSpent[i].nNoteUnits > (uint64_t)MAX_MONEY || mapUnits[k] + vSpent[i].nNoteUnits > (uint64_t)MAX_MONEY)
                return false;
            mapUnits[k] += vSpent[i].nNoteUnits;
        }
    }
    mapEntryUnits.swap(mapUnits);
    return true;
}

/** For the app (draft 4 A, B, H): what discharge tx paid this wallet's demands, read from the transaction, the wallet's
 *  own DEMANDs and, for burned coins in no wallet tx, the block's undo data (never a wallet-only record, so a wallet
 *  restored from its words shows the same after a rescan).
 *  Null unless tx is a note discharge (a REDEEM by standing authorisation) or a deposit DISCHARGE paying at least one
 *  demand this wallet made. Each entry: the demand, the choice the discharge restates for it, the tokens (issued annex)
 *  and sats at its payout output, and paid_short, consensus's draft 4 B count: a choice entry whose tokens, at their
 *  grams, fall short of what it is owed (the units its burned coins carry, or its receipt's principal, plus interest,
 *  less the spread it bears). paid_short is
 *  never a value that could be wrong: true or false only where the wallet knows it exactly, else null (the house's
 *  public count is the record). Caller holds cs_main and cs_wallet. */
static UniValue WalletDischargeToJSON(const CWallet* pwallet, const CWalletTx& wtx)
{
    const CTransaction& tx = *wtx.tx;
    if (!pwallet)
        return NullUniValue;
    const bool fNote = tx.nVersion == TRANSACTION_NOTE_VERSION && tx.nNoteOp == NOTE_OP_REDEEM;
    const bool fDeposit = tx.nVersion == TRANSACTION_DEPOSIT_VERSION && tx.nDepositOp == DEPOSIT_OP_DISCHARGE;
    if (!fNote && !fDeposit)
        return NullUniValue;
    NoteRedeem redeem;
    DepositDischarge dc;
    uint32_t nHouseID = 0;
    bool fBrassage = false, fChoiceForm = false;
    if (fNote) {
        if (!DecodeNotePayload(tx.vchNotePayload, redeem) || redeem.fPreAuthDischarge == 0)
            return NullUniValue;
        nHouseID = redeem.nHouseID;
        fBrassage = redeem.fBrassage != 0;
        fChoiceForm = redeem.fPreAuthDischarge == NOTE_DISCHARGE_CHOICE;
    } else {
        if (!DecodeDepositPayload(tx.vchDepositPayload, dc))
            return NullUniValue;
        nHouseID = dc.nHouseID;
        fBrassage = dc.fBrassage != 0;
        fChoiceForm = !dc.vChoice.empty();
    }
    // This wallet's entries: each custody input whose DEMAND is this wallet's. A note entry names its demand id, which
    // the custody script carries; a deposit entry is matched by its pre-auth signature, which its DEMAND carries.
    std::map<size_t, uint256> mapMine;   // entry index -> its DEMAND
    // A note entry's units as consensus reads them (vEntryUnits): the units of all the coins this discharge burns for
    // it, not its pre-auth's list, which still names coins the holder may have redeemed since. Each coin's units are in
    // the payload of the DEMAND or PROTEST that made it, at its output, when that tx is in the wallet. An input from a tx
    // the wallet doesn't hold (the house's token and funding coins, another holder's coins, a protest someone else made
    // or funded) could be one of this wallet's entries' coins: fInputsRead false sends the count to the block's undo
    // data below.
    std::map<size_t, uint64_t> mapEntryUnits;
    std::set<size_t> setUnitsUnread;
    bool fInputsRead = true;
    for (const CTxIn& in : tx.vin) {
        const auto itPrev = pwallet->mapWallet.find(in.prevout.hash);
        if (itPrev == pwallet->mapWallet.end() || in.prevout.n >= itPrev->second.tx->vout.size()) {
            fInputsRead = false;
            continue;
        }
        uint256 id, demandTxid;
        if (!NoteCustodyDemandId(itPrev->second.tx->vout[in.prevout.n].scriptPubKey, id))
            continue;
        // A coin counts toward its entry's units whether or not the wallet can walk it back to the DEMAND (a protest
        // with someone else's fee input first can't be walked); only a coin that walks back makes the entry this
        // wallet's.
        const bool fBehind = pwallet->DemandBehind(in.prevout.hash, demandTxid);
        if (fNote) {
            const CTransaction& prev = *itPrev->second.tx;
            std::vector<uint64_t> vPrevUnits;
            if (prev.nVersion == TRANSACTION_NOTE_VERSION && prev.nNoteOp == NOTE_OP_DEMAND) {
                NoteDemand pd;
                if (DecodeNotePayload(prev.vchNotePayload, pd))
                    vPrevUnits = pd.vUnits;
            } else if (prev.nVersion == TRANSACTION_NOTE_VERSION && prev.nNoteOp == NOTE_OP_PROTEST) {
                NoteProtest pp;
                if (DecodeNotePayload(prev.vchNotePayload, pp))
                    vPrevUnits = pp.vUnits;
            }
            for (size_t k = 0; k < redeem.vDischarge.size(); k++) {
                if (redeem.vDischarge[k].demandId != id)
                    continue;
                if (fBehind)
                    mapMine.emplace(k, demandTxid);
                if (in.prevout.n < vPrevUnits.size() && vPrevUnits[in.prevout.n] <= (uint64_t)MAX_MONEY &&
                        mapEntryUnits[k] + vPrevUnits[in.prevout.n] <= (uint64_t)MAX_MONEY)
                    mapEntryUnits[k] += vPrevUnits[in.prevout.n];
                else
                    setUnitsUnread.insert(k);
            }
        } else {
            DepositDemand d;
            if (!fBehind || !DecodeDepositPayload(pwallet->mapWallet.at(demandTxid).tx->vchDepositPayload, d))
                continue;
            for (size_t i = 0; i < dc.vEntries.size(); i++)
                if (dc.vEntries[i].vchPreAuthSig == d.vchPreAuthSig && dc.vEntries[i].vchHolderPubKey == d.vchHolderPubKey)
                    mapMine.emplace(i, demandTxid);
        }
    }
    if (mapMine.empty())
        return NullUniValue;

    // paid_short can be exact only for a discharge in a block (its height fixes the interest and the clock), with no
    // spread (fBrassage 0: consensus then required none; a spread reads the till at that block, which the wallet can't
    // know later), and for notes on a house record whose reopen and suspension heights are both before that block. Only
    // a reopen sets nDeferEndedHeight (to its height) and clears nDeferInvokedHeight, and only an invocation sets
    // nDeferInvokedHeight, so then the record holds the two heights the interest read at that block.
    const bool fConfirmed = wtx.GetDepthInMainChain() > 0;
    const int nHeight = fConfirmed ? mapBlockIndex.at(wtx.hashBlock)->nHeight : 0;
    CHouse house;
    const bool fHouse = phousetree && phousetree->GetHouse(nHouseID, house);
    const bool fExact = fConfirmed && !fBrassage &&
                        (!fNote || (fHouse && house.nDeferEndedHeight < (uint32_t)nHeight &&
                                    house.nDeferInvokedHeight < (uint32_t)nHeight));
    // Units the wallet couldn't read in full: every burned coin from the block's undo data, as consensus summed them;
    // without that undo (pruned, or a block this node didn't connect) this wallet's note entries show null, never a
    // count that may have missed a coin.
    if (fNote && fExact && (!fInputsRead || !setUnitsUnread.empty())) {
        setUnitsUnread.clear();
        if (!NoteEntryUnitsFromUndo(pwallet, wtx, redeem, mapEntryUnits))
            for (const auto& mine : mapMine)
                setUnitsUnread.insert(mine.first);
    }
    const auto DemandHeight = [&](const uint256& demandTxid, uint32_t nPrior) -> int {
        if (nPrior != 0)
            return (int)nPrior;   // an upgrade keeps its plain demand's height
        const CWalletTx& wd = pwallet->mapWallet.at(demandTxid);
        if (wd.GetDepthInMainChain() <= 0)
            return -1;
        return mapBlockIndex.at(wd.hashBlock)->nHeight;
    };
    UniValue entries(UniValue::VARR);
    for (const auto& mine : mapMine) {
        const size_t k = mine.first;
        const CWalletTx& wd = pwallet->mapWallet.at(mine.second);
        const size_t nOut = fNote ? NoteDischargePayoutVout(k, fBrassage) : DepositDischargePayoutVout(k, fBrassage);
        DemandTokenChoice choice;
        if (fChoiceForm)
            choice = fNote ? (k < redeem.vDischargeChoice.size() ? redeem.vDischargeChoice[k] : DemandTokenChoice())
                           : (k < dc.vChoice.size() ? dc.vChoice[k] : DemandTokenChoice());
        UniValue e(UniValue::VOBJ);
        e.pushKV("demand_txid", mine.second.GetHex());
        e.pushKV("demand_kind", fNote ? "note" : "deposit");   // which of the holder's demands, from the discharge alone
        e.pushKV("choice", DemandChoiceToValue(choice));
        UniValue tokens(UniValue::VARR);
        for (const CIssuedOut& o : tx.vIssuedOut) {
            if (o.nOut != nOut)
                continue;
            UniValue t(UniValue::VOBJ);
            t.pushKV("token_id", o.tokenID.GetHex());
            t.pushKV("units", o.nUnits);
            tokens.push_back(t);
        }
        e.pushKV("paid_tokens", tokens);
        e.pushKV("paid_sats", nOut < tx.vout.size() ? tx.vout[nOut].nValue : 0);
        // paid_short: consensus counts only a choice entry of the discharge that restates choices (false for any other:
        // exact whatever the house did); for a choice entry, only where exact (fExact) and every figure can be read
        UniValue vShort(false);
        if (fChoiceForm && choice.IsSet()) {
            vShort = NullUniValue;
            CAmount amountDue = -1;
            int nDemandHeight = -1;
            if (fNote) {
                NoteDemand d;
                if (fExact && DecodeNotePayload(wd.tx->vchNotePayload, d)) {
                    nDemandHeight = DemandHeight(mine.second, d.nPriorDemandHeight);
                    const uint64_t nUnits = mapEntryUnits[k];   // its burned coins' units, read above
                    if (nDemandHeight > 0 && !setUnitsUnread.count(k)) {
                        // From the family rules' switch, rounded as consensus: by the demand's signed total.
                        const uint32_t nTag = NoteDemandTag((uint32_t)nDemandHeight, d.fPreAuth);
                        uint64_t nSigned = 0;
                        for (const uint64_t u : d.vUnits) nSigned += u;
                        const CAmount amountInterest = FamilyRulesOn(nHeight)
                            ? NoteDemandInterestOwed(house, nTag, nUnits, (uint32_t)nHeight, Params().GetConsensus(),
                                                     NoteDemandRoundsUp(nSigned))
                            : NoteDemandInterest(house, nTag, nUnits, (uint32_t)nHeight, Params().GetConsensus());
                        amountDue = (CAmount)nUnits + amountInterest;   // no spread (fExact)
                    }
                }
            } else {
                DepositDemand d;
                if (fExact && DecodeDepositPayload(wd.tx->vchDepositPayload, d)) {
                    nDemandHeight = DemandHeight(mine.second, 0);
                    const int64_t nBlocks = ClockSince(d.nOriginationHeight, nHeight)
                            .ValueOr(CLOCK_IF_UNKNOWN);   // clock blocks (GOLD_B §6)
                    if (nDemandHeight > 0 && nBlocks >= 0 && nBlocks <= (int64_t)std::numeric_limits<uint32_t>::max()) {
                        const uint64_t nOwed = d.nPrincipal +
                            (uint64_t)DepositMaturityInterest(d.nPrincipal, (uint32_t)nBlocks, d.nRateBps,
                                                              FamilyRulesOn(nHeight));
                        amountDue = (CAmount)std::min<uint64_t>(nOwed, (uint64_t)MAX_MONEY);   // no spread (fExact)
                    }
                }
            }
            if (amountDue >= 0) {
                // The tokens at their grams (DischargeTokenValueForChecks): gold, the units; USD, at the USD bid recorded
                // at the demand. Only the first annex entry at the output counts, and only a token the holder named.
                uint64_t nTokenMg = 0;
                const CIssuedOut* p = FindIssuedOut(tx, (uint32_t)nOut);
                if (p && choice.Contains(p->tokenID)) {
                    if (choice.nKind == ISSUED_KIND_GOLD_MG) {
                        nTokenMg = p->nUnits;
                    } else {
                        const uint64_t nUsdBid = DemandUsdBidForChecks(ReadView::SoFar, nHouseID, (uint32_t)nDemandHeight);
                        if (nUsdBid > 0)
                            nTokenMg = (uint64_t)((unsigned __int128)p->nUnits * 1000 / nUsdBid);
                    }
                }
                vShort = UniValue((CAmount)nTokenMg < amountDue);
            }
        }
        e.pushKV("paid_short", vShort);
        entries.push_back(e);
    }
    UniValue ret(UniValue::VOBJ);
    ret.pushKV("house_id", (int64_t)nHouseID);
    ret.pushKV("entries", entries);
    return ret;
}

void WalletTxToJSON(const CWallet* pwallet, const CWalletTx& wtx, UniValue& entry)
{
    int confirms = wtx.GetDepthInMainChain();
    entry.pushKV("confirmations", confirms);
    if (wtx.IsCoinBase())
        entry.pushKV("generated", true);
    if (confirms > 0)
    {
        entry.pushKV("blockhash", wtx.hashBlock.GetHex());
        entry.pushKV("blockindex", wtx.nIndex);
        entry.pushKV("blocktime", mapBlockIndex[wtx.hashBlock]->GetBlockTime());
    } else {
        entry.pushKV("trusted", wtx.IsTrusted());
    }
    uint256 hash = wtx.GetHash();
    entry.pushKV("txid", hash.GetHex());
    UniValue conflicts(UniValue::VARR);
    for (const uint256& conflict : wtx.GetConflicts())
        conflicts.push_back(conflict.GetHex());
    entry.pushKV("walletconflicts", conflicts);
    entry.pushKV("time", wtx.GetTxTime());
    entry.pushKV("timereceived", (int64_t)wtx.nTimeReceived);
    // D-2026-12-23-9: a note or deposit demand's bid height, and whether it can no longer confirm (in no block and past
    // its window at the next block: the wallet refuses it as expired and abandons it)
    uint32_t nBidHeight = 0;
    if (DemandTxBidHeight(*wtx.tx, nBidHeight) && nBidHeight != 0) {
        entry.pushKV("demand_bid_height", (int64_t)nBidHeight);
        entry.pushKV("demand_expired", confirms <= 0 && DemandBidWindowPassed(nBidHeight, chainActive.Height() + 1));
    }
    // What a discharge paid this wallet's demands (draft 4 A, B, H)
    const UniValue discharge = WalletDischargeToJSON(pwallet, wtx);
    if (!discharge.isNull())
        entry.pushKV("discharge", discharge);

    // Add opt-in RBF status
    std::string rbfStatus = "no";
    if (confirms <= 0) {
        LOCK(mempool.cs);
        RBFTransactionState rbfState = IsRBFOptIn(*wtx.tx, mempool);
        if (rbfState == RBF_TRANSACTIONSTATE_UNKNOWN)
            rbfStatus = "unknown";
        else if (rbfState == RBF_TRANSACTIONSTATE_REPLACEABLE_BIP125)
            rbfStatus = "yes";
    }
    entry.pushKV("bip125-replaceable", rbfStatus);

    for (const std::pair<std::string, std::string>& item : wtx.mapValue) {
        if (item.first == POOL_CUSTODY_CHAIN_KEY)
            continue;   // the wallet's own bookkeeping (wallet.h), not a field of the result
        entry.pushKV(item.first, item.second);
    }
}

std::string AccountFromValue(const UniValue& value)
{
    std::string strAccount = value.get_str();
    if (strAccount == "*")
        throw JSONRPCError(RPC_WALLET_INVALID_ACCOUNT_NAME, "Invalid account name");
    return strAccount;
}

UniValue getnewaddress(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }

    if (request.fHelp || request.params.size() > 2)
        throw std::runtime_error(
            "getnewaddress ( \"account\" \"address_type\" )\n"
            "\nReturns a new Bitcoin address for receiving payments.\n"
            "If 'account' is specified (DEPRECATED), it is added to the address book \n"
            "so payments received with the address will be credited to 'account'.\n"
            "\nArguments:\n"
            "1. \"account\"        (string, optional) DEPRECATED. The account name for the address to be linked to. If not provided, the default account \"\" is used. It can also be set to the empty string \"\" to represent the default account. The account does not need to exist, it will be created if there is no account by the given name.\n"
            "2. \"address_type\"   (string, optional) The address type to use. Options are \"legacy\", \"p2sh-segwit\", and \"bech32\". Default is set by -addresstype.\n"
            "\nResult:\n"
            "\"address\"    (string) The new bitcoin address\n"
            "\nExamples:\n"
            + HelpExampleCli("getnewaddress", "")
            + HelpExampleRpc("getnewaddress", "")
        );

    LOCK2(cs_main, pwallet->cs_wallet);

    // Parse the account first so we don't generate a key if there's an error
    std::string strAccount;
    if (!request.params[0].isNull())
        strAccount = AccountFromValue(request.params[0]);

    OutputType output_type = g_address_type;
    if (!request.params[1].isNull()) {
        output_type = ParseOutputType(request.params[1].get_str(), g_address_type);
        if (output_type == OUTPUT_TYPE_NONE) {
            throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, strprintf("Unknown address type '%s'", request.params[1].get_str()));
        }
    }

    if (!pwallet->IsLocked()) {
        pwallet->TopUpKeyPool();
    }

    // Generate a new key that is added to wallet
    CPubKey newKey;
    if (!pwallet->GetKeyFromPool(newKey)) {
        throw JSONRPCError(RPC_WALLET_KEYPOOL_RAN_OUT, "Error: Keypool ran out, please call keypoolrefill first");
    }
    pwallet->LearnRelatedScripts(newKey, output_type);
    CTxDestination dest = GetDestinationForKey(newKey, output_type);

    pwallet->SetAddressBook(dest, strAccount, "receive");

    return EncodeDestination(dest);
}

UniValue getdepositaddress(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }

    if (request.fHelp || request.params.size() > 1)
        throw std::runtime_error(
            "getdepositaddress ( verbose )\n"
            "\nReturns a new deposit address of this wallet, for moving eCash (L1) coins into FreeBank (slot 130).\n"
            "A deposit address has TWO forms, and each tool wants a different one:\n"
            "  full form  s130_<address>_<checksum>  for BitWindow's deposit screen and any wallet that asks for a\n"
            "             \"deposit address\": it checks the slot and checksum, then strips them.\n"
            "  bare form  <address> (a legacy FreeBank address, X...)  for a DIRECT enforcer call:\n"
            "             WalletService/CreateDepositTransaction {sidechain_id: 130, address: <bare form>,\n"
            "             value_sats, fee_sats}. The enforcer writes the string it is given into the deposit\n"
            "             unchanged. Give it the bare form: since v0.2.17 FreeBank also pays a deposit made out\n"
            "             to the exact full form, but v0.2.16 and older paid no one for it, and a full form with\n"
            "             a typo (wrong slot or checksum) is still recorded and paid to no one.\n"
            "Sequence: 1. getdepositaddress true. 2. Send the deposit on L1 (BitWindow with the full form, or the\n"
            "enforcer with the bare form). 3. Wait for the L1 transaction to confirm. 4. The next FreeBank block\n"
            "connected after that L1 block pays the deposit, minus a " + FormatMoney(SIDECHAIN_DEPOSIT_FEE) + " " + CURRENCY_UNIT + " deposit fee, to the\n"
            "address (see listtransactions / getbalance). A deposit of " + FormatMoney(SIDECHAIN_DEPOSIT_FEE) + " or less is not paid.\n"
            "\nArguments:\n"
            "1. verbose  (boolean, optional, default=false) false: return the full form as a string (unchanged since\n"
            "            v0.2.16). true: return both forms, labelled.\n"
            "\nResult (verbose=false):\n"
            "\"deposit_address\"    (string) The full form s130_<address>_<checksum>\n"
            "\nResult (verbose=true):\n"
            "{\n"
            "  \"deposit_address\": \"s130_...\", (string) full form, for BitWindow and deposit-address fields\n"
            "  \"address\": \"X...\",             (string) bare form, for the enforcer's CreateDepositTransaction\n"
            "  \"sidechain_id\": 130           (numeric) the slot, for CreateDepositTransaction's sidechain_id\n"
            "}\n"
            "\nExamples:\n"
            + HelpExampleCli("getdepositaddress", "")
            + HelpExampleCli("getdepositaddress", "true")
            + HelpExampleRpc("getdepositaddress", "true")
        );

    const bool fVerbose = !request.params.empty() && !request.params[0].isNull() && request.params[0].get_bool();

    LOCK2(cs_main, pwallet->cs_wallet);

    OutputType output_type = OUTPUT_TYPE_LEGACY;

    if (!pwallet->IsLocked()) {
        pwallet->TopUpKeyPool();
    }

    // Generate a new key that is added to wallet
    CPubKey newKey;
    if (!pwallet->GetKeyFromPool(newKey)) {
        throw JSONRPCError(RPC_WALLET_KEYPOOL_RAN_OUT, "Error: Keypool ran out, please call keypoolrefill first");
    }
    pwallet->LearnRelatedScripts(newKey, output_type);
    CTxDestination dest = GetDestinationForKey(newKey, output_type);

    pwallet->SetAddressBook(dest, "sidechain", "deposit");

    const std::string strAddress = EncodeDestination(dest);
    const std::string strDepositAddress = GenerateDepositAddress(strAddress);
    if (!fVerbose)
        return strDepositAddress;

    UniValue obj(UniValue::VOBJ);
    obj.pushKV("deposit_address", strDepositAddress);
    obj.pushKV("address", strAddress);
    obj.pushKV("sidechain_id", (int)THIS_SIDECHAIN);
    return obj;
}

CTxDestination GetAccountDestination(CWallet* const pwallet, std::string strAccount, bool bForceNew=false)
{
    CTxDestination dest;
    if (!pwallet->GetAccountDestination(dest, strAccount, bForceNew)) {
        throw JSONRPCError(RPC_WALLET_KEYPOOL_RAN_OUT, "Error: Keypool ran out, please call keypoolrefill first");
    }

    return dest;
}

UniValue getaccountaddress(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }

    if (request.fHelp || request.params.size() != 1)
        throw std::runtime_error(
            "getaccountaddress \"account\"\n"
            "\nDEPRECATED. Returns the current Bitcoin address for receiving payments to this account.\n"
            "\nArguments:\n"
            "1. \"account\"       (string, required) The account name for the address. It can also be set to the empty string \"\" to represent the default account. The account does not need to exist, it will be created and a new address created  if there is no account by the given name.\n"
            "\nResult:\n"
            "\"address\"          (string) The account bitcoin address\n"
            "\nExamples:\n"
            + HelpExampleCli("getaccountaddress", "")
            + HelpExampleCli("getaccountaddress", "\"\"")
            + HelpExampleCli("getaccountaddress", "\"myaccount\"")
            + HelpExampleRpc("getaccountaddress", "\"myaccount\"")
        );

    LOCK2(cs_main, pwallet->cs_wallet);

    // Parse the account first so we don't generate a key if there's an error
    std::string strAccount = AccountFromValue(request.params[0]);

    UniValue ret(UniValue::VSTR);

    ret = EncodeDestination(GetAccountDestination(pwallet, strAccount));
    return ret;
}


UniValue getrawchangeaddress(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }

    if (request.fHelp || request.params.size() > 1)
        throw std::runtime_error(
            "getrawchangeaddress ( \"address_type\" )\n"
            "\nReturns a new Bitcoin address, for receiving change.\n"
            "This is for use with raw transactions, NOT normal use.\n"
            "\nArguments:\n"
            "1. \"address_type\"           (string, optional) The address type to use. Options are \"legacy\", \"p2sh-segwit\", and \"bech32\". Default is set by -changetype.\n"
            "\nResult:\n"
            "\"address\"    (string) The address\n"
            "\nExamples:\n"
            + HelpExampleCli("getrawchangeaddress", "")
            + HelpExampleRpc("getrawchangeaddress", "")
       );

    LOCK2(cs_main, pwallet->cs_wallet);

    if (!pwallet->IsLocked()) {
        pwallet->TopUpKeyPool();
    }

    OutputType output_type = g_change_type != OUTPUT_TYPE_NONE ? g_change_type : g_address_type;
    if (!request.params[0].isNull()) {
        output_type = ParseOutputType(request.params[0].get_str(), output_type);
        if (output_type == OUTPUT_TYPE_NONE) {
            throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, strprintf("Unknown address type '%s'", request.params[0].get_str()));
        }
    }

    CReserveKey reservekey(pwallet);
    CPubKey vchPubKey;
    if (!reservekey.GetReservedKey(vchPubKey, true))
        throw JSONRPCError(RPC_WALLET_KEYPOOL_RAN_OUT, "Error: Keypool ran out, please call keypoolrefill first");

    reservekey.KeepKey();

    pwallet->LearnRelatedScripts(vchPubKey, output_type);
    CTxDestination dest = GetDestinationForKey(vchPubKey, output_type);

    return EncodeDestination(dest);
}


UniValue setaccount(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }

    if (request.fHelp || request.params.size() < 1 || request.params.size() > 2)
        throw std::runtime_error(
            "setaccount \"address\" \"account\"\n"
            "\nDEPRECATED. Sets the account associated with the given address.\n"
            "\nArguments:\n"
            "1. \"address\"         (string, required) The bitcoin address to be associated with an account.\n"
            "2. \"account\"         (string, required) The account to assign the address to.\n"
            "\nExamples:\n"
            + HelpExampleCli("setaccount", "\"1D1ZrZNe3JUo7ZycKEYQQiQAWd9y54F4XX\" \"tabby\"")
            + HelpExampleRpc("setaccount", "\"1D1ZrZNe3JUo7ZycKEYQQiQAWd9y54F4XX\", \"tabby\"")
        );

    LOCK2(cs_main, pwallet->cs_wallet);

    CTxDestination dest = DecodeDestination(request.params[0].get_str());
    if (!IsValidDestination(dest)) {
        throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Invalid Bitcoin address");
    }

    std::string strAccount;
    if (!request.params[1].isNull())
        strAccount = AccountFromValue(request.params[1]);

    // Only add the account if the address is yours.
    if (IsMine(*pwallet, dest)) {
        // Detect when changing the account of an address that is the 'unused current key' of another account:
        if (pwallet->mapAddressBook.count(dest)) {
            std::string strOldAccount = pwallet->mapAddressBook[dest].name;
            if (dest == GetAccountDestination(pwallet, strOldAccount)) {
                GetAccountDestination(pwallet, strOldAccount, true);
            }
        }
        pwallet->SetAddressBook(dest, strAccount, "receive");
    }
    else
        throw JSONRPCError(RPC_MISC_ERROR, "setaccount can only be used with own address");

    return NullUniValue;
}


UniValue getaccount(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }

    if (request.fHelp || request.params.size() != 1)
        throw std::runtime_error(
            "getaccount \"address\"\n"
            "\nDEPRECATED. Returns the account associated with the given address.\n"
            "\nArguments:\n"
            "1. \"address\"         (string, required) The bitcoin address for account lookup.\n"
            "\nResult:\n"
            "\"accountname\"        (string) the account address\n"
            "\nExamples:\n"
            + HelpExampleCli("getaccount", "\"1D1ZrZNe3JUo7ZycKEYQQiQAWd9y54F4XX\"")
            + HelpExampleRpc("getaccount", "\"1D1ZrZNe3JUo7ZycKEYQQiQAWd9y54F4XX\"")
        );

    LOCK2(cs_main, pwallet->cs_wallet);

    CTxDestination dest = DecodeDestination(request.params[0].get_str());
    if (!IsValidDestination(dest)) {
        throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Invalid Bitcoin address");
    }

    std::string strAccount;
    std::map<CTxDestination, CAddressBookData>::iterator mi = pwallet->mapAddressBook.find(dest);
    if (mi != pwallet->mapAddressBook.end() && !(*mi).second.name.empty()) {
        strAccount = (*mi).second.name;
    }
    return strAccount;
}


UniValue getaddressesbyaccount(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }

    if (request.fHelp || request.params.size() != 1)
        throw std::runtime_error(
            "getaddressesbyaccount \"account\"\n"
            "\nDEPRECATED. Returns the list of addresses for the given account.\n"
            "\nArguments:\n"
            "1. \"account\"        (string, required) The account name.\n"
            "\nResult:\n"
            "[                     (json array of string)\n"
            "  \"address\"         (string) a bitcoin address associated with the given account\n"
            "  ,...\n"
            "]\n"
            "\nExamples:\n"
            + HelpExampleCli("getaddressesbyaccount", "\"tabby\"")
            + HelpExampleRpc("getaddressesbyaccount", "\"tabby\"")
        );

    LOCK2(cs_main, pwallet->cs_wallet);

    std::string strAccount = AccountFromValue(request.params[0]);

    // Find all addresses that have the given account
    UniValue ret(UniValue::VARR);
    for (const std::pair<CTxDestination, CAddressBookData>& item : pwallet->mapAddressBook) {
        const CTxDestination& dest = item.first;
        const std::string& strName = item.second.name;
        if (strName == strAccount) {
            ret.push_back(EncodeDestination(dest));
        }
    }
    return ret;
}

static void SendMoney(CWallet * const pwallet, const CTxDestination &address, CAmount nValue, bool fSubtractFeeFromAmount, CWalletTx& wtxNew, const CCoinControl& coin_control)
{
    CAmount curBalance = pwallet->GetBalance();

    // Check amount
    if (nValue <= 0)
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid amount");

    if (nValue > curBalance)
        throw JSONRPCError(RPC_WALLET_INSUFFICIENT_FUNDS, "Insufficient funds");

    if (pwallet->GetBroadcastTransactions() && !g_connman) {
        throw JSONRPCError(RPC_CLIENT_P2P_DISABLED, "Error: Peer-to-peer functionality missing or disabled");
    }

    // Parse Bitcoin address
    CScript scriptPubKey = GetScriptForDestination(address);

    // Create and send the transaction
    CReserveKey reservekey(pwallet);
    CAmount nFeeRequired;
    std::string strError;
    std::vector<CRecipient> vecSend;
    int nChangePosRet = -1;
    CRecipient recipient = {scriptPubKey, nValue, fSubtractFeeFromAmount};
    vecSend.push_back(recipient);
    if (!pwallet->CreateTransaction(vecSend, wtxNew, reservekey, nFeeRequired, nChangePosRet, strError, coin_control)) {
        if (!fSubtractFeeFromAmount && nValue + nFeeRequired > curBalance)
            strError = strprintf("Error: This transaction requires a transaction fee of at least %s", FormatMoney(nFeeRequired));
        throw JSONRPCError(RPC_WALLET_ERROR, strError);
    }
    CValidationState state;
    if (!pwallet->CommitTransaction(wtxNew, reservekey, g_connman.get(), state)) {
        strError = strprintf("Error: The transaction was rejected! Reason given: %s", FormatStateMessage(state));
        throw JSONRPCError(RPC_WALLET_ERROR, strError);
    }
}

UniValue sendtoaddress(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }

    if (request.fHelp || request.params.size() < 2 || request.params.size() > 8)
        throw std::runtime_error(
            "sendtoaddress \"address\" amount ( \"comment\" \"comment_to\" subtractfeefromamount replaceable conf_target \"estimate_mode\")\n"
            "\nSend an amount to a given address.\n"
            + HelpRequiringPassphrase(pwallet) +
            "\nArguments:\n"
            "1. \"address\"            (string, required) The bitcoin address to send to.\n"
            "2. \"amount\"             (numeric or string, required) The amount in " + CURRENCY_UNIT + " to send. eg 0.1\n"
            "3. \"comment\"            (string, optional) A comment used to store what the transaction is for. \n"
            "                             This is not part of the transaction, just kept in your wallet.\n"
            "4. \"comment_to\"         (string, optional) A comment to store the name of the person or organization \n"
            "                             to which you're sending the transaction. This is not part of the \n"
            "                             transaction, just kept in your wallet.\n"
            "5. subtractfeefromamount  (boolean, optional, default=false) The fee will be deducted from the amount being sent.\n"
            "                             The recipient will receive less bitcoins than you enter in the amount field.\n"
            "6. replaceable            (boolean, optional) Allow this transaction to be replaced by a transaction with higher fees via BIP 125\n"
            "7. conf_target            (numeric, optional) Confirmation target (in blocks)\n"
            "8. \"estimate_mode\"      (string, optional, default=UNSET) The fee estimate mode, must be one of:\n"
            "       \"UNSET\"\n"
            "       \"ECONOMICAL\"\n"
            "       \"CONSERVATIVE\"\n"
            "\nResult:\n"
            "\"txid\"                  (string) The transaction id.\n"
            "\nExamples:\n"
            + HelpExampleCli("sendtoaddress", "\"1M72Sfpbz1BPpXFHz9m3CdqATR44Jvaydd\" 0.1")
            + HelpExampleCli("sendtoaddress", "\"1M72Sfpbz1BPpXFHz9m3CdqATR44Jvaydd\" 0.1 \"donation\" \"seans outpost\"")
            + HelpExampleCli("sendtoaddress", "\"1M72Sfpbz1BPpXFHz9m3CdqATR44Jvaydd\" 0.1 \"\" \"\" true")
            + HelpExampleRpc("sendtoaddress", "\"1M72Sfpbz1BPpXFHz9m3CdqATR44Jvaydd\", 0.1, \"donation\", \"seans outpost\"")
        );

    ObserveSafeMode();

    // Make sure the results are valid at least up to the most recent block
    // the user could have gotten from another RPC command prior to now
    pwallet->BlockUntilSyncedToCurrentChain();

    LOCK2(cs_main, pwallet->cs_wallet);

    CTxDestination dest = DecodeDestination(request.params[0].get_str());
    if (!IsValidDestination(dest)) {
        throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Invalid address");
    }

    // Amount
    CAmount nAmount = AmountFromValue(request.params[1]);
    if (nAmount <= 0)
        throw JSONRPCError(RPC_TYPE_ERROR, "Invalid amount for send");

    // Wallet comments
    CWalletTx wtx;
    if (!request.params[2].isNull() && !request.params[2].get_str().empty())
        wtx.mapValue["comment"] = request.params[2].get_str();
    if (!request.params[3].isNull() && !request.params[3].get_str().empty())
        wtx.mapValue["to"]      = request.params[3].get_str();

    bool fSubtractFeeFromAmount = false;
    if (!request.params[4].isNull()) {
        fSubtractFeeFromAmount = request.params[4].get_bool();
    }

    CCoinControl coin_control;
    if (!request.params[5].isNull()) {
        coin_control.signalRbf = request.params[5].get_bool();
    }

    if (!request.params[6].isNull()) {
        coin_control.m_confirm_target = ParseConfirmTarget(request.params[6]);
    }

    if (!request.params[7].isNull()) {
        if (!FeeModeFromString(request.params[7].get_str(), coin_control.m_fee_mode)) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid estimate_mode parameter");
        }
    }


    EnsureWalletIsUnlocked(pwallet);

    SendMoney(pwallet, dest, nAmount, fSubtractFeeFromAmount, wtx, coin_control);

    return wtx.GetHash().GetHex();
}

UniValue listaddressgroupings(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }

    if (request.fHelp || request.params.size() != 0)
        throw std::runtime_error(
            "listaddressgroupings\n"
            "\nLists groups of addresses which have had their common ownership\n"
            "made public by common use as inputs or as the resulting change\n"
            "in past transactions\n"
            "\nResult:\n"
            "[\n"
            "  [\n"
            "    [\n"
            "      \"address\",            (string) The bitcoin address\n"
            "      amount,                 (numeric) The amount in " + CURRENCY_UNIT + "\n"
            "      \"account\"             (string, optional) DEPRECATED. The account\n"
            "    ]\n"
            "    ,...\n"
            "  ]\n"
            "  ,...\n"
            "]\n"
            "\nExamples:\n"
            + HelpExampleCli("listaddressgroupings", "")
            + HelpExampleRpc("listaddressgroupings", "")
        );

    ObserveSafeMode();

    // Make sure the results are valid at least up to the most recent block
    // the user could have gotten from another RPC command prior to now
    pwallet->BlockUntilSyncedToCurrentChain();

    LOCK2(cs_main, pwallet->cs_wallet);

    UniValue jsonGroupings(UniValue::VARR);
    std::map<CTxDestination, CAmount> balances = pwallet->GetAddressBalances();
    for (const std::set<CTxDestination>& grouping : pwallet->GetAddressGroupings()) {
        UniValue jsonGrouping(UniValue::VARR);
        for (const CTxDestination& address : grouping)
        {
            UniValue addressInfo(UniValue::VARR);
            addressInfo.push_back(EncodeDestination(address));
            addressInfo.push_back(ValueFromAmount(balances[address]));
            {
                if (pwallet->mapAddressBook.find(address) != pwallet->mapAddressBook.end()) {
                    addressInfo.push_back(pwallet->mapAddressBook.find(address)->second.name);
                }
            }
            jsonGrouping.push_back(addressInfo);
        }
        jsonGroupings.push_back(jsonGrouping);
    }
    return jsonGroupings;
}

UniValue signmessage(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }

    if (request.fHelp || request.params.size() != 2)
        throw std::runtime_error(
            "signmessage \"address\" \"message\"\n"
            "\nSign a message with the private key of an address"
            + HelpRequiringPassphrase(pwallet) + "\n"
            "\nArguments:\n"
            "1. \"address\"         (string, required) The bitcoin address to use for the private key.\n"
            "2. \"message\"         (string, required) The message to create a signature of.\n"
            "\nResult:\n"
            "\"signature\"          (string) The signature of the message encoded in base 64\n"
            "\nExamples:\n"
            "\nUnlock the wallet for 30 seconds\n"
            + HelpExampleCli("walletpassphrase", "\"mypassphrase\" 30") +
            "\nCreate the signature\n"
            + HelpExampleCli("signmessage", "\"1D1ZrZNe3JUo7ZycKEYQQiQAWd9y54F4XX\" \"my message\"") +
            "\nVerify the signature\n"
            + HelpExampleCli("verifymessage", "\"1D1ZrZNe3JUo7ZycKEYQQiQAWd9y54F4XX\" \"signature\" \"my message\"") +
            "\nAs json rpc\n"
            + HelpExampleRpc("signmessage", "\"1D1ZrZNe3JUo7ZycKEYQQiQAWd9y54F4XX\", \"my message\"")
        );

    LOCK2(cs_main, pwallet->cs_wallet);

    EnsureWalletIsUnlocked(pwallet);

    std::string strAddress = request.params[0].get_str();
    std::string strMessage = request.params[1].get_str();

    CTxDestination dest = DecodeDestination(strAddress);
    if (!IsValidDestination(dest)) {
        throw JSONRPCError(RPC_TYPE_ERROR, "Invalid address");
    }

    const CKeyID *keyID = boost::get<CKeyID>(&dest);
    if (!keyID) {
        throw JSONRPCError(RPC_TYPE_ERROR, "Address does not refer to key");
    }

    CKey key;
    if (!pwallet->GetKey(*keyID, key)) {
        throw JSONRPCError(RPC_WALLET_ERROR, "Private key not available");
    }

    CHashWriter ss(SER_GETHASH, 0);
    ss << strMessageMagic;
    ss << strMessage;

    std::vector<unsigned char> vchSig;
    if (!key.SignCompact(ss.GetHash(), vchSig))
        throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Sign failed");

    return EncodeBase64(vchSig.data(), vchSig.size());
}

UniValue getreceivedbyaddress(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }

    if (request.fHelp || request.params.size() < 1 || request.params.size() > 2)
        throw std::runtime_error(
            "getreceivedbyaddress \"address\" ( minconf )\n"
            "\nReturns the total amount received by the given address in transactions with at least minconf confirmations.\n"
            "\nArguments:\n"
            "1. \"address\"         (string, required) The bitcoin address for transactions.\n"
            "2. minconf             (numeric, optional, default=1) Only include transactions confirmed at least this many times.\n"
            "\nResult:\n"
            "amount   (numeric) The total amount in " + CURRENCY_UNIT + " received at this address.\n"
            "\nExamples:\n"
            "\nThe amount from transactions with at least 1 confirmation\n"
            + HelpExampleCli("getreceivedbyaddress", "\"1D1ZrZNe3JUo7ZycKEYQQiQAWd9y54F4XX\"") +
            "\nThe amount including unconfirmed transactions, zero confirmations\n"
            + HelpExampleCli("getreceivedbyaddress", "\"1D1ZrZNe3JUo7ZycKEYQQiQAWd9y54F4XX\" 0") +
            "\nThe amount with at least 6 confirmations\n"
            + HelpExampleCli("getreceivedbyaddress", "\"1D1ZrZNe3JUo7ZycKEYQQiQAWd9y54F4XX\" 6") +
            "\nAs a json rpc call\n"
            + HelpExampleRpc("getreceivedbyaddress", "\"1D1ZrZNe3JUo7ZycKEYQQiQAWd9y54F4XX\", 6")
       );

    ObserveSafeMode();

    // Make sure the results are valid at least up to the most recent block
    // the user could have gotten from another RPC command prior to now
    pwallet->BlockUntilSyncedToCurrentChain();

    LOCK2(cs_main, pwallet->cs_wallet);

    // Bitcoin address
    CTxDestination dest = DecodeDestination(request.params[0].get_str());
    if (!IsValidDestination(dest)) {
        throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Invalid Bitcoin address");
    }
    CScript scriptPubKey = GetScriptForDestination(dest);
    if (!IsMine(*pwallet, scriptPubKey)) {
        throw JSONRPCError(RPC_WALLET_ERROR, "Address not found in wallet");
    }

    // Minimum confirmations
    int nMinDepth = 1;
    if (!request.params[1].isNull())
        nMinDepth = request.params[1].get_int();

    // Tally
    CAmount nAmount = 0;
    for (const std::pair<uint256, CWalletTx>& pairWtx : pwallet->mapWallet) {
        const CWalletTx& wtx = pairWtx.second;
        if (wtx.IsCoinBase() || !CheckFinalTx(*wtx.tx))
            continue;

        for (const CTxOut& txout : wtx.tx->vout)
            if (txout.scriptPubKey == scriptPubKey)
                if (wtx.GetDepthInMainChain() >= nMinDepth)
                    nAmount += txout.nValue;
    }

    return  ValueFromAmount(nAmount);
}


UniValue getreceivedbyaccount(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }

    if (request.fHelp || request.params.size() < 1 || request.params.size() > 2)
        throw std::runtime_error(
            "getreceivedbyaccount \"account\" ( minconf )\n"
            "\nDEPRECATED. Returns the total amount received by addresses with <account> in transactions with at least [minconf] confirmations.\n"
            "\nArguments:\n"
            "1. \"account\"      (string, required) The selected account, may be the default account using \"\".\n"
            "2. minconf          (numeric, optional, default=1) Only include transactions confirmed at least this many times.\n"
            "\nResult:\n"
            "amount              (numeric) The total amount in " + CURRENCY_UNIT + " received for this account.\n"
            "\nExamples:\n"
            "\nAmount received by the default account with at least 1 confirmation\n"
            + HelpExampleCli("getreceivedbyaccount", "\"\"") +
            "\nAmount received at the tabby account including unconfirmed amounts with zero confirmations\n"
            + HelpExampleCli("getreceivedbyaccount", "\"tabby\" 0") +
            "\nThe amount with at least 6 confirmations\n"
            + HelpExampleCli("getreceivedbyaccount", "\"tabby\" 6") +
            "\nAs a json rpc call\n"
            + HelpExampleRpc("getreceivedbyaccount", "\"tabby\", 6")
        );

    ObserveSafeMode();

    // Make sure the results are valid at least up to the most recent block
    // the user could have gotten from another RPC command prior to now
    pwallet->BlockUntilSyncedToCurrentChain();

    LOCK2(cs_main, pwallet->cs_wallet);

    // Minimum confirmations
    int nMinDepth = 1;
    if (!request.params[1].isNull())
        nMinDepth = request.params[1].get_int();

    // Get the set of pub keys assigned to account
    std::string strAccount = AccountFromValue(request.params[0]);
    std::set<CTxDestination> setAddress = pwallet->GetAccountAddresses(strAccount);

    // Tally
    CAmount nAmount = 0;
    for (const std::pair<uint256, CWalletTx>& pairWtx : pwallet->mapWallet) {
        const CWalletTx& wtx = pairWtx.second;
        if (wtx.IsCoinBase() || !CheckFinalTx(*wtx.tx))
            continue;

        for (const CTxOut& txout : wtx.tx->vout)
        {
            CTxDestination address;
            if (ExtractDestination(txout.scriptPubKey, address) && IsMine(*pwallet, address) && setAddress.count(address)) {
                if (wtx.GetDepthInMainChain() >= nMinDepth)
                    nAmount += txout.nValue;
            }
        }
    }

    return ValueFromAmount(nAmount);
}


UniValue getbalance(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }

    if (request.fHelp || request.params.size() > 3)
        throw std::runtime_error(
            "getbalance ( \"account\" minconf include_watchonly )\n"
            "\nIf account is not specified, returns the server's total available balance.\n"
            "The available balance is what the wallet considers currently spendable, and is\n"
            "thus affected by options which limit spendability such as -spendzeroconfchange.\n"
            "If account is specified (DEPRECATED), returns the balance in the account.\n"
            "Note that the account \"\" is not the same as leaving the parameter out.\n"
            "The server total may be different to the balance in the default \"\" account.\n"
            "\nArguments:\n"
            "1. \"account\"         (string, optional) DEPRECATED. The account string may be given as a\n"
            "                     specific account name to find the balance associated with wallet keys in\n"
            "                     a named account, or as the empty string (\"\") to find the balance\n"
            "                     associated with wallet keys not in any named account, or as \"*\" to find\n"
            "                     the balance associated with all wallet keys regardless of account.\n"
            "                     When this option is specified, it calculates the balance in a different\n"
            "                     way than when it is not specified, and which can count spends twice when\n"
            "                     there are conflicting pending transactions (such as those created by\n"
            "                     the bumpfee command), temporarily resulting in low or even negative\n"
            "                     balances. In general, account balance calculation is not considered\n"
            "                     reliable and has resulted in confusing outcomes, so it is recommended to\n"
            "                     avoid passing this argument.\n"
            "2. minconf           (numeric, optional, default=1) Only include transactions confirmed at least this many times.\n"
            "3. include_watchonly (bool, optional, default=false) Also include balance in watch-only addresses (see 'importaddress')\n"
            "\nResult:\n"
            "amount              (numeric) The total amount in " + CURRENCY_UNIT + " received for this account.\n"
            "\nExamples:\n"
            "\nThe total amount in the wallet with 1 or more confirmations\n"
            + HelpExampleCli("getbalance", "") +
            "\nThe total amount in the wallet at least 6 blocks confirmed\n"
            + HelpExampleCli("getbalance", "\"*\" 6") +
            "\nAs a json rpc call\n"
            + HelpExampleRpc("getbalance", "\"*\", 6")
        );

    ObserveSafeMode();

    // Make sure the results are valid at least up to the most recent block
    // the user could have gotten from another RPC command prior to now
    pwallet->BlockUntilSyncedToCurrentChain();

    LOCK2(cs_main, pwallet->cs_wallet);

    const UniValue& account_value = request.params[0];
    const UniValue& minconf = request.params[1];
    const UniValue& include_watchonly = request.params[2];

    if (account_value.isNull()) {
        if (!minconf.isNull()) {
            throw JSONRPCError(RPC_INVALID_PARAMETER,
                "getbalance minconf option is only currently supported if an account is specified");
        }
        if (!include_watchonly.isNull()) {
            throw JSONRPCError(RPC_INVALID_PARAMETER,
                "getbalance include_watchonly option is only currently supported if an account is specified");
        }
        return ValueFromAmount(pwallet->GetBalance());
    }

    const std::string& account_param = account_value.get_str();
    const std::string* account = account_param != "*" ? &account_param : nullptr;

    int nMinDepth = 1;
    if (!minconf.isNull())
        nMinDepth = minconf.get_int();
    isminefilter filter = ISMINE_SPENDABLE;
    if(!include_watchonly.isNull())
        if(include_watchonly.get_bool())
            filter = filter | ISMINE_WATCH_ONLY;

    return ValueFromAmount(pwallet->GetLegacyBalance(filter, nMinDepth, account));
}

UniValue getunconfirmedbalance(const JSONRPCRequest &request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }

    if (request.fHelp || request.params.size() > 0)
        throw std::runtime_error(
                "getunconfirmedbalance\n"
                "Returns the server's total unconfirmed balance\n");

    ObserveSafeMode();

    // Make sure the results are valid at least up to the most recent block
    // the user could have gotten from another RPC command prior to now
    pwallet->BlockUntilSyncedToCurrentChain();

    LOCK2(cs_main, pwallet->cs_wallet);

    return ValueFromAmount(pwallet->GetUnconfirmedBalance());
}


UniValue movecmd(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }

    if (request.fHelp || request.params.size() < 3 || request.params.size() > 5)
        throw std::runtime_error(
            "move \"fromaccount\" \"toaccount\" amount ( minconf \"comment\" )\n"
            "\nDEPRECATED. Move a specified amount from one account in your wallet to another.\n"
            "\nArguments:\n"
            "1. \"fromaccount\"   (string, required) The name of the account to move funds from. May be the default account using \"\".\n"
            "2. \"toaccount\"     (string, required) The name of the account to move funds to. May be the default account using \"\".\n"
            "3. amount            (numeric) Quantity of " + CURRENCY_UNIT + " to move between accounts.\n"
            "4. (dummy)           (numeric, optional) Ignored. Remains for backward compatibility.\n"
            "5. \"comment\"       (string, optional) An optional comment, stored in the wallet only.\n"
            "\nResult:\n"
            "true|false           (boolean) true if successful.\n"
            "\nExamples:\n"
            "\nMove 0.01 " + CURRENCY_UNIT + " from the default account to the account named tabby\n"
            + HelpExampleCli("move", "\"\" \"tabby\" 0.01") +
            "\nMove 0.01 " + CURRENCY_UNIT + " timotei to akiko with a comment and funds have 6 confirmations\n"
            + HelpExampleCli("move", "\"timotei\" \"akiko\" 0.01 6 \"happy birthday!\"") +
            "\nAs a json rpc call\n"
            + HelpExampleRpc("move", "\"timotei\", \"akiko\", 0.01, 6, \"happy birthday!\"")
        );

    ObserveSafeMode();
    LOCK2(cs_main, pwallet->cs_wallet);

    std::string strFrom = AccountFromValue(request.params[0]);
    std::string strTo = AccountFromValue(request.params[1]);
    CAmount nAmount = AmountFromValue(request.params[2]);
    if (nAmount <= 0)
        throw JSONRPCError(RPC_TYPE_ERROR, "Invalid amount for send");
    if (!request.params[3].isNull())
        // unused parameter, used to be nMinDepth, keep type-checking it though
        (void)request.params[3].get_int();
    std::string strComment;
    if (!request.params[4].isNull())
        strComment = request.params[4].get_str();

    if (!pwallet->AccountMove(strFrom, strTo, nAmount, strComment)) {
        throw JSONRPCError(RPC_DATABASE_ERROR, "database error");
    }

    return true;
}


UniValue sendfrom(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }

    if (request.fHelp || request.params.size() < 3 || request.params.size() > 6)
        throw std::runtime_error(
            "sendfrom \"fromaccount\" \"toaddress\" amount ( minconf \"comment\" \"comment_to\" )\n"
            "\nDEPRECATED (use sendtoaddress). Sent an amount from an account to a bitcoin address."
            + HelpRequiringPassphrase(pwallet) + "\n"
            "\nArguments:\n"
            "1. \"fromaccount\"       (string, required) The name of the account to send funds from. May be the default account using \"\".\n"
            "                       Specifying an account does not influence coin selection, but it does associate the newly created\n"
            "                       transaction with the account, so the account's balance computation and transaction history can reflect\n"
            "                       the spend.\n"
            "2. \"toaddress\"         (string, required) The bitcoin address to send funds to.\n"
            "3. amount                (numeric or string, required) The amount in " + CURRENCY_UNIT + " (transaction fee is added on top).\n"
            "4. minconf               (numeric, optional, default=1) Only use funds with at least this many confirmations.\n"
            "5. \"comment\"           (string, optional) A comment used to store what the transaction is for. \n"
            "                                     This is not part of the transaction, just kept in your wallet.\n"
            "6. \"comment_to\"        (string, optional) An optional comment to store the name of the person or organization \n"
            "                                     to which you're sending the transaction. This is not part of the transaction, \n"
            "                                     it is just kept in your wallet.\n"
            "\nResult:\n"
            "\"txid\"                 (string) The transaction id.\n"
            "\nExamples:\n"
            "\nSend 0.01 " + CURRENCY_UNIT + " from the default account to the address, must have at least 1 confirmation\n"
            + HelpExampleCli("sendfrom", "\"\" \"1M72Sfpbz1BPpXFHz9m3CdqATR44Jvaydd\" 0.01") +
            "\nSend 0.01 from the tabby account to the given address, funds must have at least 6 confirmations\n"
            + HelpExampleCli("sendfrom", "\"tabby\" \"1M72Sfpbz1BPpXFHz9m3CdqATR44Jvaydd\" 0.01 6 \"donation\" \"seans outpost\"") +
            "\nAs a json rpc call\n"
            + HelpExampleRpc("sendfrom", "\"tabby\", \"1M72Sfpbz1BPpXFHz9m3CdqATR44Jvaydd\", 0.01, 6, \"donation\", \"seans outpost\"")
        );

    ObserveSafeMode();

    // Make sure the results are valid at least up to the most recent block
    // the user could have gotten from another RPC command prior to now
    pwallet->BlockUntilSyncedToCurrentChain();

    LOCK2(cs_main, pwallet->cs_wallet);

    std::string strAccount = AccountFromValue(request.params[0]);
    CTxDestination dest = DecodeDestination(request.params[1].get_str());
    if (!IsValidDestination(dest)) {
        throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Invalid Bitcoin address");
    }
    CAmount nAmount = AmountFromValue(request.params[2]);
    if (nAmount <= 0)
        throw JSONRPCError(RPC_TYPE_ERROR, "Invalid amount for send");
    int nMinDepth = 1;
    if (!request.params[3].isNull())
        nMinDepth = request.params[3].get_int();

    CWalletTx wtx;
    wtx.strFromAccount = strAccount;
    if (!request.params[4].isNull() && !request.params[4].get_str().empty())
        wtx.mapValue["comment"] = request.params[4].get_str();
    if (!request.params[5].isNull() && !request.params[5].get_str().empty())
        wtx.mapValue["to"]      = request.params[5].get_str();

    EnsureWalletIsUnlocked(pwallet);

    // Check funds
    CAmount nBalance = pwallet->GetLegacyBalance(ISMINE_SPENDABLE, nMinDepth, &strAccount);
    if (nAmount > nBalance)
        throw JSONRPCError(RPC_WALLET_INSUFFICIENT_FUNDS, "Account has insufficient funds");

    CCoinControl no_coin_control; // This is a deprecated API
    SendMoney(pwallet, dest, nAmount, false, wtx, no_coin_control);

    return wtx.GetHash().GetHex();
}


UniValue sendmany(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }

    if (request.fHelp || request.params.size() < 2 || request.params.size() > 8)
        throw std::runtime_error(
            "sendmany \"fromaccount\" {\"address\":amount,...} ( minconf \"comment\" [\"address\",...] replaceable conf_target \"estimate_mode\")\n"
            "\nSend multiple times. Amounts are double-precision floating point numbers."
            + HelpRequiringPassphrase(pwallet) + "\n"
            "\nArguments:\n"
            "1. \"fromaccount\"         (string, required) DEPRECATED. The account to send the funds from. Should be \"\" for the default account\n"
            "2. \"amounts\"             (string, required) A json object with addresses and amounts\n"
            "    {\n"
            "      \"address\":amount   (numeric or string) The bitcoin address is the key, the numeric amount (can be string) in " + CURRENCY_UNIT + " is the value\n"
            "      ,...\n"
            "    }\n"
            "3. minconf                 (numeric, optional, default=1) Only use the balance confirmed at least this many times.\n"
            "4. \"comment\"             (string, optional) A comment\n"
            "5. subtractfeefrom         (array, optional) A json array with addresses.\n"
            "                           The fee will be equally deducted from the amount of each selected address.\n"
            "                           Those recipients will receive less bitcoins than you enter in their corresponding amount field.\n"
            "                           If no addresses are specified here, the sender pays the fee.\n"
            "    [\n"
            "      \"address\"          (string) Subtract fee from this address\n"
            "      ,...\n"
            "    ]\n"
            "6. replaceable            (boolean, optional) Allow this transaction to be replaced by a transaction with higher fees via BIP 125\n"
            "7. conf_target            (numeric, optional) Confirmation target (in blocks)\n"
            "8. \"estimate_mode\"      (string, optional, default=UNSET) The fee estimate mode, must be one of:\n"
            "       \"UNSET\"\n"
            "       \"ECONOMICAL\"\n"
            "       \"CONSERVATIVE\"\n"
             "\nResult:\n"
            "\"txid\"                   (string) The transaction id for the send. Only 1 transaction is created regardless of \n"
            "                                    the number of addresses.\n"
            "\nExamples:\n"
            "\nSend two amounts to two different addresses:\n"
            + HelpExampleCli("sendmany", "\"\" \"{\\\"1D1ZrZNe3JUo7ZycKEYQQiQAWd9y54F4XX\\\":0.01,\\\"1353tsE8YMTA4EuV7dgUXGjNFf9KpVvKHz\\\":0.02}\"") +
            "\nSend two amounts to two different addresses setting the confirmation and comment:\n"
            + HelpExampleCli("sendmany", "\"\" \"{\\\"1D1ZrZNe3JUo7ZycKEYQQiQAWd9y54F4XX\\\":0.01,\\\"1353tsE8YMTA4EuV7dgUXGjNFf9KpVvKHz\\\":0.02}\" 6 \"testing\"") +
            "\nSend two amounts to two different addresses, subtract fee from amount:\n"
            + HelpExampleCli("sendmany", "\"\" \"{\\\"1D1ZrZNe3JUo7ZycKEYQQiQAWd9y54F4XX\\\":0.01,\\\"1353tsE8YMTA4EuV7dgUXGjNFf9KpVvKHz\\\":0.02}\" 1 \"\" \"[\\\"1D1ZrZNe3JUo7ZycKEYQQiQAWd9y54F4XX\\\",\\\"1353tsE8YMTA4EuV7dgUXGjNFf9KpVvKHz\\\"]\"") +
            "\nAs a json rpc call\n"
            + HelpExampleRpc("sendmany", "\"\", {\"1D1ZrZNe3JUo7ZycKEYQQiQAWd9y54F4XX\":0.01,\"1353tsE8YMTA4EuV7dgUXGjNFf9KpVvKHz\":0.02}, 6, \"testing\"")
        );

    ObserveSafeMode();

    // Make sure the results are valid at least up to the most recent block
    // the user could have gotten from another RPC command prior to now
    pwallet->BlockUntilSyncedToCurrentChain();

    LOCK2(cs_main, pwallet->cs_wallet);

    if (pwallet->GetBroadcastTransactions() && !g_connman) {
        throw JSONRPCError(RPC_CLIENT_P2P_DISABLED, "Error: Peer-to-peer functionality missing or disabled");
    }

    std::string strAccount = AccountFromValue(request.params[0]);
    UniValue sendTo = request.params[1].get_obj();
    int nMinDepth = 1;
    if (!request.params[2].isNull())
        nMinDepth = request.params[2].get_int();

    CWalletTx wtx;
    wtx.strFromAccount = strAccount;
    if (!request.params[3].isNull() && !request.params[3].get_str().empty())
        wtx.mapValue["comment"] = request.params[3].get_str();

    UniValue subtractFeeFromAmount(UniValue::VARR);
    if (!request.params[4].isNull())
        subtractFeeFromAmount = request.params[4].get_array();

    CCoinControl coin_control;
    if (!request.params[5].isNull()) {
        coin_control.signalRbf = request.params[5].get_bool();
    }

    if (!request.params[6].isNull()) {
        coin_control.m_confirm_target = ParseConfirmTarget(request.params[6]);
    }

    if (!request.params[7].isNull()) {
        if (!FeeModeFromString(request.params[7].get_str(), coin_control.m_fee_mode)) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid estimate_mode parameter");
        }
    }

    std::set<CTxDestination> destinations;
    std::vector<CRecipient> vecSend;

    CAmount totalAmount = 0;
    std::vector<std::string> keys = sendTo.getKeys();
    for (const std::string& name_ : keys) {
        CTxDestination dest = DecodeDestination(name_);
        if (!IsValidDestination(dest)) {
            throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, std::string("Invalid Bitcoin address: ") + name_);
        }

        if (destinations.count(dest)) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, std::string("Invalid parameter, duplicated address: ") + name_);
        }
        destinations.insert(dest);

        CScript scriptPubKey = GetScriptForDestination(dest);
        CAmount nAmount = AmountFromValue(sendTo[name_]);
        if (nAmount <= 0)
            throw JSONRPCError(RPC_TYPE_ERROR, "Invalid amount for send");
        totalAmount += nAmount;

        bool fSubtractFeeFromAmount = false;
        for (unsigned int idx = 0; idx < subtractFeeFromAmount.size(); idx++) {
            const UniValue& addr = subtractFeeFromAmount[idx];
            if (addr.get_str() == name_)
                fSubtractFeeFromAmount = true;
        }

        CRecipient recipient = {scriptPubKey, nAmount, fSubtractFeeFromAmount};
        vecSend.push_back(recipient);
    }

    EnsureWalletIsUnlocked(pwallet);

    // Check funds
    CAmount nBalance = pwallet->GetLegacyBalance(ISMINE_SPENDABLE, nMinDepth, &strAccount);
    if (totalAmount > nBalance)
        throw JSONRPCError(RPC_WALLET_INSUFFICIENT_FUNDS, "Account has insufficient funds");

    // Send
    CReserveKey keyChange(pwallet);
    CAmount nFeeRequired = 0;
    int nChangePosRet = -1;
    std::string strFailReason;
    bool fCreated = pwallet->CreateTransaction(vecSend, wtx, keyChange, nFeeRequired, nChangePosRet, strFailReason, coin_control);
    if (!fCreated)
        throw JSONRPCError(RPC_WALLET_INSUFFICIENT_FUNDS, strFailReason);
    CValidationState state;
    if (!pwallet->CommitTransaction(wtx, keyChange, g_connman.get(), state)) {
        strFailReason = strprintf("Transaction commit failed:: %s", FormatStateMessage(state));
        throw JSONRPCError(RPC_WALLET_ERROR, strFailReason);
    }

    return wtx.GetHash().GetHex();
}

UniValue addmultisigaddress(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }

    if (request.fHelp || request.params.size() < 2 || request.params.size() > 4) {
        std::string msg = "addmultisigaddress nrequired [\"key\",...] ( \"account\" \"address_type\" )\n"
            "\nAdd a nrequired-to-sign multisignature address to the wallet. Requires a new wallet backup.\n"
            "Each key is a Bitcoin address or hex-encoded public key.\n"
            "This functionality is only intended for use with non-watchonly addresses.\n"
            "See `importaddress` for watchonly p2sh address support.\n"
            "If 'account' is specified (DEPRECATED), assign address to that account.\n"

            "\nArguments:\n"
            "1. nrequired                      (numeric, required) The number of required signatures out of the n keys or addresses.\n"
            "2. \"keys\"                         (string, required) A json array of bitcoin addresses or hex-encoded public keys\n"
            "     [\n"
            "       \"address\"                  (string) bitcoin address or hex-encoded public key\n"
            "       ...,\n"
            "     ]\n"
            "3. \"account\"                      (string, optional) DEPRECATED. An account to assign the addresses to.\n"
            "4. \"address_type\"                 (string, optional) The address type to use. Options are \"legacy\", \"p2sh-segwit\", and \"bech32\". Default is set by -addresstype.\n"

            "\nResult:\n"
            "{\n"
            "  \"address\":\"multisigaddress\",    (string) The value of the new multisig address.\n"
            "  \"redeemScript\":\"script\"         (string) The string value of the hex-encoded redemption script.\n"
            "}\n"
            "\nExamples:\n"
            "\nAdd a multisig address from 2 addresses\n"
            + HelpExampleCli("addmultisigaddress", "2 \"[\\\"16sSauSf5pF2UkUwvKGq4qjNRzBZYqgEL5\\\",\\\"171sgjn4YtPu27adkKGrdDwzRTxnRkBfKV\\\"]\"") +
            "\nAs json rpc call\n"
            + HelpExampleRpc("addmultisigaddress", "2, \"[\\\"16sSauSf5pF2UkUwvKGq4qjNRzBZYqgEL5\\\",\\\"171sgjn4YtPu27adkKGrdDwzRTxnRkBfKV\\\"]\"")
        ;
        throw std::runtime_error(msg);
    }

    LOCK2(cs_main, pwallet->cs_wallet);

    std::string strAccount;
    if (!request.params[2].isNull())
        strAccount = AccountFromValue(request.params[2]);

    int required = request.params[0].get_int();

    // Get the public keys
    const UniValue& keys_or_addrs = request.params[1].get_array();
    std::vector<CPubKey> pubkeys;
    for (unsigned int i = 0; i < keys_or_addrs.size(); ++i) {
        if (IsHex(keys_or_addrs[i].get_str()) && (keys_or_addrs[i].get_str().length() == 66 || keys_or_addrs[i].get_str().length() == 130)) {
            pubkeys.push_back(HexToPubKey(keys_or_addrs[i].get_str()));
        } else {
            pubkeys.push_back(AddrToPubKey(pwallet, keys_or_addrs[i].get_str()));
        }
    }

    OutputType output_type = g_address_type;
    if (!request.params[3].isNull()) {
        output_type = ParseOutputType(request.params[3].get_str(), output_type);
        if (output_type == OUTPUT_TYPE_NONE) {
            throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, strprintf("Unknown address type '%s'", request.params[3].get_str()));
        }
    }

    // Construct using pay-to-script-hash:
    CScript inner = CreateMultisigRedeemscript(required, pubkeys);
    pwallet->AddCScript(inner);
    CTxDestination dest = pwallet->AddAndGetDestinationForScript(inner, output_type);
    pwallet->SetAddressBook(dest, strAccount, "send");

    UniValue result(UniValue::VOBJ);
    result.pushKV("address", EncodeDestination(dest));
    result.pushKV("redeemScript", HexStr(inner.begin(), inner.end()));
    return result;
}

class Witnessifier : public boost::static_visitor<bool>
{
public:
    CWallet * const pwallet;
    CTxDestination result;
    bool already_witness;

    explicit Witnessifier(CWallet *_pwallet) : pwallet(_pwallet), already_witness(false) {}

    bool operator()(const CKeyID &keyID) {
        if (pwallet) {
            CScript basescript = GetScriptForDestination(keyID);
            CScript witscript = GetScriptForWitness(basescript);
            if (!IsSolvable(*pwallet, witscript)) {
                return false;
            }
            return ExtractDestination(witscript, result);
        }
        return false;
    }

    bool operator()(const CScriptID &scriptID) {
        CScript subscript;
        if (pwallet && pwallet->GetCScript(scriptID, subscript)) {
            int witnessversion;
            std::vector<unsigned char> witprog;
            if (subscript.IsWitnessProgram(witnessversion, witprog)) {
                ExtractDestination(subscript, result);
                already_witness = true;
                return true;
            }
            CScript witscript = GetScriptForWitness(subscript);
            if (!IsSolvable(*pwallet, witscript)) {
                return false;
            }
            return ExtractDestination(witscript, result);
        }
        return false;
    }

    bool operator()(const WitnessV0KeyHash& id)
    {
        already_witness = true;
        result = id;
        return true;
    }

    bool operator()(const WitnessV0ScriptHash& id)
    {
        already_witness = true;
        result = id;
        return true;
    }

    template<typename T>
    bool operator()(const T& dest) { return false; }
};

UniValue addwitnessaddress(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }

    if (request.fHelp || request.params.size() < 1 || request.params.size() > 2)
    {
        std::string msg = "addwitnessaddress \"address\" ( p2sh )\n"
            "\nDEPRECATED: set the address_type argument of getnewaddress, or option -addresstype=[bech32|p2sh-segwit] instead.\n"
            "Add a witness address for a script (with pubkey or redeemscript known). Requires a new wallet backup.\n"
            "It returns the witness script.\n"

            "\nArguments:\n"
            "1. \"address\"       (string, required) An address known to the wallet\n"
            "2. p2sh            (bool, optional, default=true) Embed inside P2SH\n"

            "\nResult:\n"
            "\"witnessaddress\",  (string) The value of the new address (P2SH or BIP173).\n"
            "}\n"
        ;
        throw std::runtime_error(msg);
    }

    if (!IsDeprecatedRPCEnabled("addwitnessaddress")) {
        throw JSONRPCError(RPC_METHOD_DEPRECATED, "addwitnessaddress is deprecated and will be fully removed in v0.17. "
            "To use addwitnessaddress in v0.16, restart freebankd with -deprecatedrpc=addwitnessaddress.\n"
            "Projects should transition to using the address_type argument of getnewaddress, or option -addresstype=[bech32|p2sh-segwit] instead.\n");
    }

    {
        LOCK(cs_main);
        if (!IsWitnessEnabled(chainActive.Tip(), Params().GetConsensus()) && !gArgs.GetBoolArg("-walletprematurewitness", false)) {
            throw JSONRPCError(RPC_WALLET_ERROR, "Segregated witness not enabled on network");
        }
    }

    CTxDestination dest = DecodeDestination(request.params[0].get_str());
    if (!IsValidDestination(dest)) {
        throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Invalid Bitcoin address");
    }

    bool p2sh = true;
    if (!request.params[1].isNull()) {
        p2sh = request.params[1].get_bool();
    }

    Witnessifier w(pwallet);
    bool ret = boost::apply_visitor(w, dest);
    if (!ret) {
        throw JSONRPCError(RPC_WALLET_ERROR, "Public key or redeemscript not known to wallet, or the key is uncompressed");
    }

    CScript witprogram = GetScriptForDestination(w.result);

    if (p2sh) {
        w.result = CScriptID(witprogram);
    }

    if (w.already_witness) {
        if (!(dest == w.result)) {
            throw JSONRPCError(RPC_WALLET_ERROR, "Cannot convert between witness address types");
        }
    } else {
        pwallet->AddCScript(witprogram); // Implicit for single-key now, but necessary for multisig and for compatibility with older software
        pwallet->SetAddressBook(w.result, "", "receive");
    }

    return EncodeDestination(w.result);
}

struct tallyitem
{
    CAmount nAmount;
    int nConf;
    std::vector<uint256> txids;
    bool fIsWatchonly;
    tallyitem()
    {
        nAmount = 0;
        nConf = std::numeric_limits<int>::max();
        fIsWatchonly = false;
    }
};

UniValue ListReceived(CWallet * const pwallet, const UniValue& params, bool fByAccounts)
{
    // Minimum confirmations
    int nMinDepth = 1;
    if (!params[0].isNull())
        nMinDepth = params[0].get_int();

    // Whether to include empty accounts
    bool fIncludeEmpty = false;
    if (!params[1].isNull())
        fIncludeEmpty = params[1].get_bool();

    isminefilter filter = ISMINE_SPENDABLE;
    if(!params[2].isNull())
        if(params[2].get_bool())
            filter = filter | ISMINE_WATCH_ONLY;

    // Tally
    std::map<CTxDestination, tallyitem> mapTally;
    for (const std::pair<uint256, CWalletTx>& pairWtx : pwallet->mapWallet) {
        const CWalletTx& wtx = pairWtx.second;

        if (wtx.IsCoinBase() || !CheckFinalTx(*wtx.tx))
            continue;

        int nDepth = wtx.GetDepthInMainChain();
        if (nDepth < nMinDepth)
            continue;

        for (const CTxOut& txout : wtx.tx->vout)
        {
            CTxDestination address;
            if (!ExtractDestination(txout.scriptPubKey, address))
                continue;

            isminefilter mine = IsMine(*pwallet, address);
            if(!(mine & filter))
                continue;

            tallyitem& item = mapTally[address];
            item.nAmount += txout.nValue;
            item.nConf = std::min(item.nConf, nDepth);
            item.txids.push_back(wtx.GetHash());
            if (mine & ISMINE_WATCH_ONLY)
                item.fIsWatchonly = true;
        }
    }

    // Reply
    UniValue ret(UniValue::VARR);
    std::map<std::string, tallyitem> mapAccountTally;
    for (const std::pair<CTxDestination, CAddressBookData>& item : pwallet->mapAddressBook) {
        const CTxDestination& dest = item.first;
        const std::string& strAccount = item.second.name;
        std::map<CTxDestination, tallyitem>::iterator it = mapTally.find(dest);
        if (it == mapTally.end() && !fIncludeEmpty)
            continue;

        CAmount nAmount = 0;
        int nConf = std::numeric_limits<int>::max();
        bool fIsWatchonly = false;
        if (it != mapTally.end())
        {
            nAmount = (*it).second.nAmount;
            nConf = (*it).second.nConf;
            fIsWatchonly = (*it).second.fIsWatchonly;
        }

        if (fByAccounts)
        {
            tallyitem& _item = mapAccountTally[strAccount];
            _item.nAmount += nAmount;
            _item.nConf = std::min(_item.nConf, nConf);
            _item.fIsWatchonly = fIsWatchonly;
        }
        else
        {
            UniValue obj(UniValue::VOBJ);
            if(fIsWatchonly)
                obj.pushKV("involvesWatchonly", true);
            obj.pushKV("address",       EncodeDestination(dest));
            obj.pushKV("account",       strAccount);
            obj.pushKV("amount",        ValueFromAmount(nAmount));
            obj.pushKV("confirmations", (nConf == std::numeric_limits<int>::max() ? 0 : nConf));
            if (!fByAccounts)
                obj.pushKV("label", strAccount);
            UniValue transactions(UniValue::VARR);
            if (it != mapTally.end())
            {
                for (const uint256& _item : (*it).second.txids)
                {
                    transactions.push_back(_item.GetHex());
                }
            }
            obj.pushKV("txids", transactions);
            ret.push_back(obj);
        }
    }

    if (fByAccounts)
    {
        for (const auto& entry : mapAccountTally)
        {
            CAmount nAmount = entry.second.nAmount;
            int nConf = entry.second.nConf;
            UniValue obj(UniValue::VOBJ);
            if (entry.second.fIsWatchonly)
                obj.pushKV("involvesWatchonly", true);
            obj.pushKV("account",       entry.first);
            obj.pushKV("amount",        ValueFromAmount(nAmount));
            obj.pushKV("confirmations", (nConf == std::numeric_limits<int>::max() ? 0 : nConf));
            ret.push_back(obj);
        }
    }

    return ret;
}

UniValue listreceivedbyaddress(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }

    if (request.fHelp || request.params.size() > 3)
        throw std::runtime_error(
            "listreceivedbyaddress ( minconf include_empty include_watchonly)\n"
            "\nList balances by receiving address.\n"
            "\nArguments:\n"
            "1. minconf           (numeric, optional, default=1) The minimum number of confirmations before payments are included.\n"
            "2. include_empty     (bool, optional, default=false) Whether to include addresses that haven't received any payments.\n"
            "3. include_watchonly (bool, optional, default=false) Whether to include watch-only addresses (see 'importaddress').\n"

            "\nResult:\n"
            "[\n"
            "  {\n"
            "    \"involvesWatchonly\" : true,        (bool) Only returned if imported addresses were involved in transaction\n"
            "    \"address\" : \"receivingaddress\",  (string) The receiving address\n"
            "    \"account\" : \"accountname\",       (string) DEPRECATED. The account of the receiving address. The default account is \"\".\n"
            "    \"amount\" : x.xxx,                  (numeric) The total amount in " + CURRENCY_UNIT + " received by the address\n"
            "    \"confirmations\" : n,               (numeric) The number of confirmations of the most recent transaction included\n"
            "    \"label\" : \"label\",               (string) A comment for the address/transaction, if any\n"
            "    \"txids\": [\n"
            "       n,                                (numeric) The ids of transactions received with the address \n"
            "       ...\n"
            "    ]\n"
            "  }\n"
            "  ,...\n"
            "]\n"

            "\nExamples:\n"
            + HelpExampleCli("listreceivedbyaddress", "")
            + HelpExampleCli("listreceivedbyaddress", "6 true")
            + HelpExampleRpc("listreceivedbyaddress", "6, true, true")
        );

    ObserveSafeMode();

    // Make sure the results are valid at least up to the most recent block
    // the user could have gotten from another RPC command prior to now
    pwallet->BlockUntilSyncedToCurrentChain();

    LOCK2(cs_main, pwallet->cs_wallet);

    return ListReceived(pwallet, request.params, false);
}

UniValue listreceivedbyaccount(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }

    if (request.fHelp || request.params.size() > 3)
        throw std::runtime_error(
            "listreceivedbyaccount ( minconf include_empty include_watchonly)\n"
            "\nDEPRECATED. List balances by account.\n"
            "\nArguments:\n"
            "1. minconf           (numeric, optional, default=1) The minimum number of confirmations before payments are included.\n"
            "2. include_empty     (bool, optional, default=false) Whether to include accounts that haven't received any payments.\n"
            "3. include_watchonly (bool, optional, default=false) Whether to include watch-only addresses (see 'importaddress').\n"

            "\nResult:\n"
            "[\n"
            "  {\n"
            "    \"involvesWatchonly\" : true,   (bool) Only returned if imported addresses were involved in transaction\n"
            "    \"account\" : \"accountname\",  (string) The account name of the receiving account\n"
            "    \"amount\" : x.xxx,             (numeric) The total amount received by addresses with this account\n"
            "    \"confirmations\" : n,          (numeric) The number of confirmations of the most recent transaction included\n"
            "    \"label\" : \"label\"           (string) A comment for the address/transaction, if any\n"
            "  }\n"
            "  ,...\n"
            "]\n"

            "\nExamples:\n"
            + HelpExampleCli("listreceivedbyaccount", "")
            + HelpExampleCli("listreceivedbyaccount", "6 true")
            + HelpExampleRpc("listreceivedbyaccount", "6, true, true")
        );

    ObserveSafeMode();

    // Make sure the results are valid at least up to the most recent block
    // the user could have gotten from another RPC command prior to now
    pwallet->BlockUntilSyncedToCurrentChain();

    LOCK2(cs_main, pwallet->cs_wallet);

    return ListReceived(pwallet, request.params, true);
}

static void MaybePushAddress(UniValue & entry, const CTxDestination &dest)
{
    if (IsValidDestination(dest)) {
        entry.pushKV("address", EncodeDestination(dest));
    }
}

/**
 * List transactions based on the given criteria.
 *
 * @param  pwallet    The wallet.
 * @param  wtx        The wallet transaction.
 * @param  strAccount The account, if any, or "*" for all.
 * @param  nMinDepth  The minimum confirmation depth.
 * @param  fLong      Whether to include the JSON version of the transaction.
 * @param  ret        The UniValue into which the result is stored.
 * @param  filter     The "is mine" filter bool.
 */
void ListTransactions(CWallet* const pwallet, const CWalletTx& wtx, const std::string& strAccount, int nMinDepth, bool fLong, UniValue& ret, const isminefilter& filter)
{
    CAmount nFee;
    std::string strSentAccount;
    std::list<COutputEntry> listReceived;
    std::list<COutputEntry> listSent;

    wtx.GetAmounts(listReceived, listSent, nFee, strSentAccount, filter);

    bool fAllAccounts = (strAccount == std::string("*"));
    bool involvesWatchonly = wtx.IsFromMe(ISMINE_WATCH_ONLY);

    // Sent
    if ((!listSent.empty() || nFee != 0) && (fAllAccounts || strAccount == strSentAccount))
    {
        for (const COutputEntry& s : listSent)
        {
            UniValue entry(UniValue::VOBJ);
            if (involvesWatchonly || (::IsMine(*pwallet, s.destination) & ISMINE_WATCH_ONLY)) {
                entry.pushKV("involvesWatchonly", true);
            }
            entry.pushKV("account", strSentAccount);
            MaybePushAddress(entry, s.destination);
            entry.pushKV("category", "send");
            entry.pushKV("amount", ValueFromAmount(-s.amount));
            if (pwallet->mapAddressBook.count(s.destination)) {
                entry.pushKV("label", pwallet->mapAddressBook[s.destination].name);
            }
            entry.pushKV("vout", s.vout);
            entry.pushKV("fee", ValueFromAmount(-nFee));
            if (fLong)
                WalletTxToJSON(pwallet, wtx, entry);
            entry.pushKV("abandoned", wtx.isAbandoned());
            ret.push_back(entry);
        }
    }

    // Received
    if (listReceived.size() > 0 && wtx.GetDepthInMainChain() >= nMinDepth)
    {
        for (const COutputEntry& r : listReceived)
        {
            std::string account;
            if (pwallet->mapAddressBook.count(r.destination)) {
                account = pwallet->mapAddressBook[r.destination].name;
            }
            if (fAllAccounts || (account == strAccount))
            {
                UniValue entry(UniValue::VOBJ);
                if (involvesWatchonly || (::IsMine(*pwallet, r.destination) & ISMINE_WATCH_ONLY)) {
                    entry.pushKV("involvesWatchonly", true);
                }
                entry.pushKV("account", account);
                MaybePushAddress(entry, r.destination);
                if (wtx.IsCoinBase())
                {
                    if (wtx.GetDepthInMainChain() < 1)
                        entry.pushKV("category", "orphan");
                    else if (wtx.GetBlocksToMaturity() > 0)
                        entry.pushKV("category", "immature");
                    else
                        entry.pushKV("category", "generate");
                }
                else
                {
                    entry.pushKV("category", "receive");
                }
                entry.pushKV("amount", ValueFromAmount(r.amount));
                if (pwallet->mapAddressBook.count(r.destination)) {
                    entry.pushKV("label", account);
                }
                entry.pushKV("vout", r.vout);
                if (fLong)
                    WalletTxToJSON(pwallet, wtx, entry);
                ret.push_back(entry);
            }
        }
    }
}

void AcentryToJSON(const CAccountingEntry& acentry, const std::string& strAccount, UniValue& ret)
{
    bool fAllAccounts = (strAccount == std::string("*"));

    if (fAllAccounts || acentry.strAccount == strAccount)
    {
        UniValue entry(UniValue::VOBJ);
        entry.pushKV("account", acentry.strAccount);
        entry.pushKV("category", "move");
        entry.pushKV("time", acentry.nTime);
        entry.pushKV("amount", ValueFromAmount(acentry.nCreditDebit));
        entry.pushKV("otheraccount", acentry.strOtherAccount);
        entry.pushKV("comment", acentry.strComment);
        ret.push_back(entry);
    }
}

UniValue listtransactions(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }

    if (request.fHelp || request.params.size() > 4)
        throw std::runtime_error(
            "listtransactions ( \"account\" count skip include_watchonly)\n"
            "\nReturns up to 'count' most recent transactions skipping the first 'from' transactions for account 'account'.\n"
            "\nArguments:\n"
            "1. \"account\"    (string, optional) DEPRECATED. The account name. Should be \"*\".\n"
            "2. count          (numeric, optional, default=10) The number of transactions to return\n"
            "3. skip           (numeric, optional, default=0) The number of transactions to skip\n"
            "4. include_watchonly (bool, optional, default=false) Include transactions to watch-only addresses (see 'importaddress')\n"
            "\nResult:\n"
            "[\n"
            "  {\n"
            "    \"account\":\"accountname\",       (string) DEPRECATED. The account name associated with the transaction. \n"
            "                                                It will be \"\" for the default account.\n"
            "    \"address\":\"address\",    (string) The bitcoin address of the transaction. Not present for \n"
            "                                                move transactions (category = move).\n"
            "    \"category\":\"send|receive|move\", (string) The transaction category. 'move' is a local (off blockchain)\n"
            "                                                transaction between accounts, and not associated with an address,\n"
            "                                                transaction id or block. 'send' and 'receive' transactions are \n"
            "                                                associated with an address, transaction id and block details\n"
            "    \"amount\": x.xxx,          (numeric) The amount in " + CURRENCY_UNIT + ". This is negative for the 'send' category, and for the\n"
            "                                         'move' category for moves outbound. It is positive for the 'receive' category,\n"
            "                                         and for the 'move' category for inbound funds.\n"
            "    \"label\": \"label\",       (string) A comment for the address/transaction, if any\n"
            "    \"vout\": n,                (numeric) the vout value\n"
            "    \"fee\": x.xxx,             (numeric) The amount of the fee in " + CURRENCY_UNIT + ". This is negative and only available for the \n"
            "                                         'send' category of transactions.\n"
            "    \"confirmations\": n,       (numeric) The number of confirmations for the transaction. Available for 'send' and \n"
            "                                         'receive' category of transactions. Negative confirmations indicate the\n"
            "                                         transaction conflicts with the block chain\n"
            "    \"trusted\": xxx,           (bool) Whether we consider the outputs of this unconfirmed transaction safe to spend.\n"
            "    \"blockhash\": \"hashvalue\", (string) The block hash containing the transaction. Available for 'send' and 'receive'\n"
            "                                          category of transactions.\n"
            "    \"blockindex\": n,          (numeric) The index of the transaction in the block that includes it. Available for 'send' and 'receive'\n"
            "                                          category of transactions.\n"
            "    \"blocktime\": xxx,         (numeric) The block time in seconds since epoch (1 Jan 1970 GMT).\n"
            "    \"txid\": \"transactionid\", (string) The transaction id. Available for 'send' and 'receive' category of transactions.\n"
            "    \"time\": xxx,              (numeric) The transaction time in seconds since epoch (midnight Jan 1 1970 GMT).\n"
            "    \"timereceived\": xxx,      (numeric) The time received in seconds since epoch (midnight Jan 1 1970 GMT). Available \n"
            "                                          for 'send' and 'receive' category of transactions.\n"
            "    \"comment\": \"...\",       (string) If a comment is associated with the transaction.\n"
            "    \"otheraccount\": \"accountname\",  (string) DEPRECATED. For the 'move' category of transactions, the account the funds came \n"
            "                                          from (for receiving funds, positive amounts), or went to (for sending funds,\n"
            "                                          negative amounts).\n"
            "    \"bip125-replaceable\": \"yes|no|unknown\",  (string) Whether this transaction could be replaced due to BIP125 (replace-by-fee);\n"
            "                                                     may be unknown for unconfirmed transactions not in the mempool\n"
            "    \"abandoned\": xxx          (bool) 'true' if the transaction has been abandoned (inputs are respendable). Only available for the \n"
            "                                         'send' category of transactions.\n"
            "    \"demand_bid_height\", \"demand_expired\", \"discharge\": as gettransaction shows them\n"
            "  }\n"
            "]\n"

            "\nExamples:\n"
            "\nList the most recent 10 transactions in the systems\n"
            + HelpExampleCli("listtransactions", "") +
            "\nList transactions 100 to 120\n"
            + HelpExampleCli("listtransactions", "\"*\" 20 100") +
            "\nAs a json rpc call\n"
            + HelpExampleRpc("listtransactions", "\"*\", 20, 100")
        );

    ObserveSafeMode();

    // Make sure the results are valid at least up to the most recent block
    // the user could have gotten from another RPC command prior to now
    pwallet->BlockUntilSyncedToCurrentChain();

    std::string strAccount = "*";
    if (!request.params[0].isNull())
        strAccount = request.params[0].get_str();
    int nCount = 10;
    if (!request.params[1].isNull())
        nCount = request.params[1].get_int();
    int nFrom = 0;
    if (!request.params[2].isNull())
        nFrom = request.params[2].get_int();
    isminefilter filter = ISMINE_SPENDABLE;
    if(!request.params[3].isNull())
        if(request.params[3].get_bool())
            filter = filter | ISMINE_WATCH_ONLY;

    if (nCount < 0)
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Negative count");
    if (nFrom < 0)
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Negative from");

    UniValue ret(UniValue::VARR);

    {
        LOCK2(cs_main, pwallet->cs_wallet);

        const CWallet::TxItems & txOrdered = pwallet->wtxOrdered;

        // iterate backwards until we have nCount items to return:
        for (CWallet::TxItems::const_reverse_iterator it = txOrdered.rbegin(); it != txOrdered.rend(); ++it)
        {
            CWalletTx *const pwtx = (*it).second.first;
            if (pwtx != nullptr)
                ListTransactions(pwallet, *pwtx, strAccount, 0, true, ret, filter);
            CAccountingEntry *const pacentry = (*it).second.second;
            if (pacentry != nullptr)
                AcentryToJSON(*pacentry, strAccount, ret);

            if ((int)ret.size() >= (nCount+nFrom)) break;
        }
    }

    // ret is newest to oldest

    if (nFrom > (int)ret.size())
        nFrom = ret.size();
    if ((nFrom + nCount) > (int)ret.size())
        nCount = ret.size() - nFrom;

    std::vector<UniValue> arrTmp = ret.getValues();

    std::vector<UniValue>::iterator first = arrTmp.begin();
    std::advance(first, nFrom);
    std::vector<UniValue>::iterator last = arrTmp.begin();
    std::advance(last, nFrom+nCount);

    if (last != arrTmp.end()) arrTmp.erase(last, arrTmp.end());
    if (first != arrTmp.begin()) arrTmp.erase(arrTmp.begin(), first);

    std::reverse(arrTmp.begin(), arrTmp.end()); // Return oldest to newest

    ret.clear();
    ret.setArray();
    ret.push_backV(arrTmp);

    return ret;
}

UniValue listaccounts(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }

    if (request.fHelp || request.params.size() > 2)
        throw std::runtime_error(
            "listaccounts ( minconf include_watchonly)\n"
            "\nDEPRECATED. Returns Object that has account names as keys, account balances as values.\n"
            "\nArguments:\n"
            "1. minconf             (numeric, optional, default=1) Only include transactions with at least this many confirmations\n"
            "2. include_watchonly   (bool, optional, default=false) Include balances in watch-only addresses (see 'importaddress')\n"
            "\nResult:\n"
            "{                      (json object where keys are account names, and values are numeric balances\n"
            "  \"account\": x.xxx,  (numeric) The property name is the account name, and the value is the total balance for the account.\n"
            "  ...\n"
            "}\n"
            "\nExamples:\n"
            "\nList account balances where there at least 1 confirmation\n"
            + HelpExampleCli("listaccounts", "") +
            "\nList account balances including zero confirmation transactions\n"
            + HelpExampleCli("listaccounts", "0") +
            "\nList account balances for 6 or more confirmations\n"
            + HelpExampleCli("listaccounts", "6") +
            "\nAs json rpc call\n"
            + HelpExampleRpc("listaccounts", "6")
        );

    ObserveSafeMode();

    // Make sure the results are valid at least up to the most recent block
    // the user could have gotten from another RPC command prior to now
    pwallet->BlockUntilSyncedToCurrentChain();

    LOCK2(cs_main, pwallet->cs_wallet);

    int nMinDepth = 1;
    if (!request.params[0].isNull())
        nMinDepth = request.params[0].get_int();
    isminefilter includeWatchonly = ISMINE_SPENDABLE;
    if(!request.params[1].isNull())
        if(request.params[1].get_bool())
            includeWatchonly = includeWatchonly | ISMINE_WATCH_ONLY;

    std::map<std::string, CAmount> mapAccountBalances;
    for (const std::pair<CTxDestination, CAddressBookData>& entry : pwallet->mapAddressBook) {
        if (IsMine(*pwallet, entry.first) & includeWatchonly) {  // This address belongs to me
            mapAccountBalances[entry.second.name] = 0;
        }
    }

    for (const std::pair<uint256, CWalletTx>& pairWtx : pwallet->mapWallet) {
        const CWalletTx& wtx = pairWtx.second;
        CAmount nFee;
        std::string strSentAccount;
        std::list<COutputEntry> listReceived;
        std::list<COutputEntry> listSent;
        int nDepth = wtx.GetDepthInMainChain();
        if (wtx.GetBlocksToMaturity() > 0 || nDepth < 0)
            continue;
        wtx.GetAmounts(listReceived, listSent, nFee, strSentAccount, includeWatchonly);
        mapAccountBalances[strSentAccount] -= nFee;
        for (const COutputEntry& s : listSent)
            mapAccountBalances[strSentAccount] -= s.amount;
        if (nDepth >= nMinDepth)
        {
            for (const COutputEntry& r : listReceived)
                if (pwallet->mapAddressBook.count(r.destination)) {
                    mapAccountBalances[pwallet->mapAddressBook[r.destination].name] += r.amount;
                }
                else
                    mapAccountBalances[""] += r.amount;
        }
    }

    const std::list<CAccountingEntry>& acentries = pwallet->laccentries;
    for (const CAccountingEntry& entry : acentries)
        mapAccountBalances[entry.strAccount] += entry.nCreditDebit;

    UniValue ret(UniValue::VOBJ);
    for (const std::pair<std::string, CAmount>& accountBalance : mapAccountBalances) {
        ret.pushKV(accountBalance.first, ValueFromAmount(accountBalance.second));
    }
    return ret;
}

UniValue listsinceblock(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }

    if (request.fHelp || request.params.size() > 4)
        throw std::runtime_error(
            "listsinceblock ( \"blockhash\" target_confirmations include_watchonly include_removed )\n"
            "\nGet all transactions in blocks since block [blockhash], or all transactions if omitted.\n"
            "If \"blockhash\" is no longer a part of the main chain, transactions from the fork point onward are included.\n"
            "Additionally, if include_removed is set, transactions affecting the wallet which were removed are returned in the \"removed\" array.\n"
            "\nArguments:\n"
            "1. \"blockhash\"            (string, optional) The block hash to list transactions since\n"
            "2. target_confirmations:    (numeric, optional, default=1) Return the nth block hash from the main chain. e.g. 1 would mean the best block hash. Note: this is not used as a filter, but only affects [lastblock] in the return value\n"
            "3. include_watchonly:       (bool, optional, default=false) Include transactions to watch-only addresses (see 'importaddress')\n"
            "4. include_removed:         (bool, optional, default=true) Show transactions that were removed due to a reorg in the \"removed\" array\n"
            "                                                           (not guaranteed to work on pruned nodes)\n"
            "\nResult:\n"
            "{\n"
            "  \"transactions\": [\n"
            "    \"account\":\"accountname\",       (string) DEPRECATED. The account name associated with the transaction. Will be \"\" for the default account.\n"
            "    \"address\":\"address\",    (string) The bitcoin address of the transaction. Not present for move transactions (category = move).\n"
            "    \"category\":\"send|receive\",     (string) The transaction category. 'send' has negative amounts, 'receive' has positive amounts.\n"
            "    \"amount\": x.xxx,          (numeric) The amount in " + CURRENCY_UNIT + ". This is negative for the 'send' category, and for the 'move' category for moves \n"
            "                                          outbound. It is positive for the 'receive' category, and for the 'move' category for inbound funds.\n"
            "    \"vout\" : n,               (numeric) the vout value\n"
            "    \"fee\": x.xxx,             (numeric) The amount of the fee in " + CURRENCY_UNIT + ". This is negative and only available for the 'send' category of transactions.\n"
            "    \"confirmations\": n,       (numeric) The number of confirmations for the transaction. Available for 'send' and 'receive' category of transactions.\n"
            "                                          When it's < 0, it means the transaction conflicted that many blocks ago.\n"
            "    \"blockhash\": \"hashvalue\",     (string) The block hash containing the transaction. Available for 'send' and 'receive' category of transactions.\n"
            "    \"blockindex\": n,          (numeric) The index of the transaction in the block that includes it. Available for 'send' and 'receive' category of transactions.\n"
            "    \"blocktime\": xxx,         (numeric) The block time in seconds since epoch (1 Jan 1970 GMT).\n"
            "    \"txid\": \"transactionid\",  (string) The transaction id. Available for 'send' and 'receive' category of transactions.\n"
            "    \"time\": xxx,              (numeric) The transaction time in seconds since epoch (Jan 1 1970 GMT).\n"
            "    \"timereceived\": xxx,      (numeric) The time received in seconds since epoch (Jan 1 1970 GMT). Available for 'send' and 'receive' category of transactions.\n"
            "    \"bip125-replaceable\": \"yes|no|unknown\",  (string) Whether this transaction could be replaced due to BIP125 (replace-by-fee);\n"
            "                                                   may be unknown for unconfirmed transactions not in the mempool\n"
            "    \"abandoned\": xxx,         (bool) 'true' if the transaction has been abandoned (inputs are respendable). Only available for the 'send' category of transactions.\n"
            "    \"comment\": \"...\",       (string) If a comment is associated with the transaction.\n"
            "    \"label\" : \"label\"       (string) A comment for the address/transaction, if any\n"
            "    \"to\": \"...\",            (string) If a comment to is associated with the transaction.\n"
            "  ],\n"
            "  \"removed\": [\n"
            "    <structure is the same as \"transactions\" above, only present if include_removed=true>\n"
            "    Note: transactions that were readded in the active chain will appear as-is in this array, and may thus have a positive confirmation count.\n"
            "  ],\n"
            "  \"lastblock\": \"lastblockhash\"     (string) The hash of the block (target_confirmations-1) from the best block on the main chain. This is typically used to feed back into listsinceblock the next time you call it. So you would generally use a target_confirmations of say 6, so you will be continually re-notified of transactions until they've reached 6 confirmations plus any new ones\n"
            "}\n"
            "\nExamples:\n"
            + HelpExampleCli("listsinceblock", "")
            + HelpExampleCli("listsinceblock", "\"000000000000000bacf66f7497b7dc45ef753ee9a7d38571037cdb1a57f663ad\" 6")
            + HelpExampleRpc("listsinceblock", "\"000000000000000bacf66f7497b7dc45ef753ee9a7d38571037cdb1a57f663ad\", 6")
        );

    ObserveSafeMode();

    // Make sure the results are valid at least up to the most recent block
    // the user could have gotten from another RPC command prior to now
    pwallet->BlockUntilSyncedToCurrentChain();

    LOCK2(cs_main, pwallet->cs_wallet);

    const CBlockIndex* pindex = nullptr;    // Block index of the specified block or the common ancestor, if the block provided was in a deactivated chain.
    const CBlockIndex* paltindex = nullptr; // Block index of the specified block, even if it's in a deactivated chain.
    int target_confirms = 1;
    isminefilter filter = ISMINE_SPENDABLE;

    if (!request.params[0].isNull() && !request.params[0].get_str().empty()) {
        uint256 blockId;

        blockId.SetHex(request.params[0].get_str());
        BlockMap::iterator it = mapBlockIndex.find(blockId);
        if (it == mapBlockIndex.end()) {
            throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Block not found");
        }
        paltindex = pindex = it->second;
        if (chainActive[pindex->nHeight] != pindex) {
            // the block being asked for is a part of a deactivated chain;
            // we don't want to depend on its perceived height in the block
            // chain, we want to instead use the last common ancestor
            pindex = chainActive.FindFork(pindex);
        }
    }

    if (!request.params[1].isNull()) {
        target_confirms = request.params[1].get_int();

        if (target_confirms < 1) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid parameter");
        }
    }

    if (!request.params[2].isNull() && request.params[2].get_bool()) {
        filter = filter | ISMINE_WATCH_ONLY;
    }

    bool include_removed = (request.params[3].isNull() || request.params[3].get_bool());

    int depth = pindex ? (1 + chainActive.Height() - pindex->nHeight) : -1;

    UniValue transactions(UniValue::VARR);

    for (const std::pair<uint256, CWalletTx>& pairWtx : pwallet->mapWallet) {
        CWalletTx tx = pairWtx.second;

        if (depth == -1 || tx.GetDepthInMainChain() < depth) {
            ListTransactions(pwallet, tx, "*", 0, true, transactions, filter);
        }
    }

    // when a reorg'd block is requested, we also list any relevant transactions
    // in the blocks of the chain that was detached
    UniValue removed(UniValue::VARR);
    while (include_removed && paltindex && paltindex != pindex) {
        CBlock block;
        if (!ReadBlockFromDisk(block, paltindex, Params().GetConsensus())) {
            throw JSONRPCError(RPC_INTERNAL_ERROR, "Can't read block from disk");
        }
        for (const CTransactionRef& tx : block.vtx) {
            auto it = pwallet->mapWallet.find(tx->GetHash());
            if (it != pwallet->mapWallet.end()) {
                // We want all transactions regardless of confirmation count to appear here,
                // even negative confirmation ones, hence the big negative.
                ListTransactions(pwallet, it->second, "*", -100000000, true, removed, filter);
            }
        }
        paltindex = paltindex->pprev;
    }

    CBlockIndex *pblockLast = chainActive[chainActive.Height() + 1 - target_confirms];
    uint256 lastblock = pblockLast ? pblockLast->GetBlockHash() : uint256();

    UniValue ret(UniValue::VOBJ);
    ret.pushKV("transactions", transactions);
    if (include_removed) ret.pushKV("removed", removed);
    ret.pushKV("lastblock", lastblock.GetHex());

    return ret;
}

UniValue gettransaction(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }

    if (request.fHelp || request.params.size() < 1 || request.params.size() > 2)
        throw std::runtime_error(
            "gettransaction \"txid\" ( include_watchonly )\n"
            "\nGet detailed information about in-wallet transaction <txid>\n"
            "\nArguments:\n"
            "1. \"txid\"                  (string, required) The transaction id\n"
            "2. \"include_watchonly\"     (bool, optional, default=false) Whether to include watch-only addresses in balance calculation and details[]\n"
            "\nResult:\n"
            "{\n"
            "  \"amount\" : x.xxx,        (numeric) The transaction amount in " + CURRENCY_UNIT + "\n"
            "  \"fee\": x.xxx,            (numeric) The amount of the fee in " + CURRENCY_UNIT + ". This is negative and only available for the \n"
            "                              'send' category of transactions.\n"
            "  \"confirmations\" : n,     (numeric) The number of confirmations\n"
            "  \"blockhash\" : \"hash\",  (string) The block hash\n"
            "  \"blockindex\" : xx,       (numeric) The index of the transaction in the block that includes it\n"
            "  \"blocktime\" : ttt,       (numeric) The time in seconds since epoch (1 Jan 1970 GMT)\n"
            "  \"txid\" : \"transactionid\",   (string) The transaction id.\n"
            "  \"time\" : ttt,            (numeric) The transaction time in seconds since epoch (1 Jan 1970 GMT)\n"
            "  \"timereceived\" : ttt,    (numeric) The time received in seconds since epoch (1 Jan 1970 GMT)\n"
            "  \"bip125-replaceable\": \"yes|no|unknown\",  (string) Whether this transaction could be replaced due to BIP125 (replace-by-fee);\n"
            "                                                   may be unknown for unconfirmed transactions not in the mempool\n"
            "  \"demand_bid_height\": n,   (numeric) a note or deposit demand's bid height (D-2026-12-23-9); absent otherwise\n"
            "  \"demand_expired\": true|false, (bool) that demand is in no block and past its window: it can't confirm\n"
            "  \"discharge\": {            (object) a note or deposit discharge paying this wallet's demands; absent otherwise\n"
            "    \"house_id\": n,\n"
            "    \"entries\": [ {           one per demand of this wallet the discharge paid\n"
            "      \"demand_txid\": \"hex\",  (string) this wallet's DEMAND\n"
            "      \"demand_kind\": \"note\"|\"deposit\",  (string) a note demand or a term deposit's demand\n"
            "      \"choice\": {...}|null,   (object) the token choice the discharge restates for it, as demandnote returns it\n"
            "      \"paid_tokens\": [ {\"token_id\": \"hex\", \"units\": n}, ... ],  (array) tokens paid at its output\n"
            "      \"paid_sats\": n,         (numeric) sats paid at its output\n"
            "      \"paid_short\": true|false|null  (bool) a choice entry whose tokens fell short of what it was owed (the\n"
            "                                 units of the coins the discharge burned for it, or the receipt's principal,\n"
            "                                 plus interest), as consensus counts it (draft 4 B); false for an entry with no\n"
            "                                 choice. True or false only when exact: the discharge is in a block, carries no\n"
            "                                 spread, and for a note discharge the house has neither reopened nor been\n"
            "                                 suspended at or after that block. Otherwise null: the wallet can't know it\n"
            "                                 exactly; the house's public count is the record\n"
            "    }, ... ]\n"
            "  },\n"
            "  \"details\" : [\n"
            "    {\n"
            "      \"account\" : \"accountname\",      (string) DEPRECATED. The account name involved in the transaction, can be \"\" for the default account.\n"
            "      \"address\" : \"address\",          (string) The bitcoin address involved in the transaction\n"
            "      \"category\" : \"send|receive\",    (string) The category, either 'send' or 'receive'\n"
            "      \"amount\" : x.xxx,                 (numeric) The amount in " + CURRENCY_UNIT + "\n"
            "      \"label\" : \"label\",              (string) A comment for the address/transaction, if any\n"
            "      \"vout\" : n,                       (numeric) the vout value\n"
            "      \"fee\": x.xxx,                     (numeric) The amount of the fee in " + CURRENCY_UNIT + ". This is negative and only available for the \n"
            "                                           'send' category of transactions.\n"
            "      \"abandoned\": xxx                  (bool) 'true' if the transaction has been abandoned (inputs are respendable). Only available for the \n"
            "                                           'send' category of transactions.\n"
            "    }\n"
            "    ,...\n"
            "  ],\n"
            "  \"hex\" : \"data\"         (string) Raw data for transaction\n"
            "}\n"

            "\nExamples:\n"
            + HelpExampleCli("gettransaction", "\"1075db55d416d3ca199f55b6084e2115b9345e16c5cf302fc80e9d5fbf5d48d\"")
            + HelpExampleCli("gettransaction", "\"1075db55d416d3ca199f55b6084e2115b9345e16c5cf302fc80e9d5fbf5d48d\" true")
            + HelpExampleRpc("gettransaction", "\"1075db55d416d3ca199f55b6084e2115b9345e16c5cf302fc80e9d5fbf5d48d\"")
        );

    ObserveSafeMode();

    // Make sure the results are valid at least up to the most recent block
    // the user could have gotten from another RPC command prior to now
    pwallet->BlockUntilSyncedToCurrentChain();

    LOCK2(cs_main, pwallet->cs_wallet);

    uint256 hash;
    hash.SetHex(request.params[0].get_str());

    isminefilter filter = ISMINE_SPENDABLE;
    if(!request.params[1].isNull())
        if(request.params[1].get_bool())
            filter = filter | ISMINE_WATCH_ONLY;

    UniValue entry(UniValue::VOBJ);
    auto it = pwallet->mapWallet.find(hash);
    if (it == pwallet->mapWallet.end()) {
        throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Invalid or non-wallet transaction id");
    }
    const CWalletTx& wtx = it->second;

    CAmount nCredit = wtx.GetCredit(filter);
    CAmount nDebit = wtx.GetDebit(filter);
    CAmount nNet = nCredit - nDebit;
    CAmount nFee = (wtx.IsFromMe(filter) ? wtx.tx->GetValueOut() - nDebit : 0);

    entry.pushKV("amount", ValueFromAmount(nNet - nFee));
    if (wtx.IsFromMe(filter))
        entry.pushKV("fee", ValueFromAmount(nFee));

    WalletTxToJSON(pwallet, wtx, entry);

    UniValue details(UniValue::VARR);
    ListTransactions(pwallet, wtx, "*", 0, false, details, filter);
    entry.pushKV("details", details);

    std::string strHex = EncodeHexTx(*wtx.tx, RPCSerializationFlags());
    entry.pushKV("hex", strHex);

    return entry;
}

UniValue abandontransaction(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }

    if (request.fHelp || request.params.size() != 1) {
        throw std::runtime_error(
            "abandontransaction \"txid\"\n"
            "\nMark in-wallet transaction <txid> as abandoned\n"
            "This will mark this transaction and all its in-wallet descendants as abandoned which will allow\n"
            "for their inputs to be respent.  It can be used to replace \"stuck\" or evicted transactions.\n"
            "It only works on transactions which are not included in a block and are not currently in the mempool.\n"
            "It has no effect on transactions which are already abandoned.\n"
            "\nArguments:\n"
            "1. \"txid\"    (string, required) The transaction id\n"
            "\nResult:\n"
            "\nExamples:\n"
            + HelpExampleCli("abandontransaction", "\"1075db55d416d3ca199f55b6084e2115b9345e16c5cf302fc80e9d5fbf5d48d\"")
            + HelpExampleRpc("abandontransaction", "\"1075db55d416d3ca199f55b6084e2115b9345e16c5cf302fc80e9d5fbf5d48d\"")
        );
    }

    ObserveSafeMode();

    // Make sure the results are valid at least up to the most recent block
    // the user could have gotten from another RPC command prior to now
    pwallet->BlockUntilSyncedToCurrentChain();

    LOCK2(cs_main, pwallet->cs_wallet);

    uint256 hash;
    hash.SetHex(request.params[0].get_str());

    if (!pwallet->mapWallet.count(hash)) {
        throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Invalid or non-wallet transaction id");
    }
    if (!pwallet->AbandonTransaction(hash)) {
        throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Transaction not eligible for abandonment");
    }

    return NullUniValue;
}


UniValue backupwallet(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }

    if (request.fHelp || request.params.size() != 1)
        throw std::runtime_error(
            "backupwallet \"destination\"\n"
            "\nSafely copies current wallet file to destination, which can be a directory or a path with filename.\n"
            "\nArguments:\n"
            "1. \"destination\"   (string) The destination directory or file\n"
            "\nExamples:\n"
            + HelpExampleCli("backupwallet", "\"backup.dat\"")
            + HelpExampleRpc("backupwallet", "\"backup.dat\"")
        );

    // Make sure the results are valid at least up to the most recent block
    // the user could have gotten from another RPC command prior to now
    pwallet->BlockUntilSyncedToCurrentChain();

    LOCK2(cs_main, pwallet->cs_wallet);

    std::string strDest = request.params[0].get_str();
    if (!pwallet->BackupWallet(strDest)) {
        throw JSONRPCError(RPC_WALLET_ERROR, "Error: Wallet backup failed!");
    }

    return NullUniValue;
}


UniValue keypoolrefill(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }

    if (request.fHelp || request.params.size() > 1)
        throw std::runtime_error(
            "keypoolrefill ( newsize )\n"
            "\nFills the keypool."
            + HelpRequiringPassphrase(pwallet) + "\n"
            "\nArguments\n"
            "1. newsize     (numeric, optional, default=100) The new keypool size\n"
            "\nExamples:\n"
            + HelpExampleCli("keypoolrefill", "")
            + HelpExampleRpc("keypoolrefill", "")
        );

    LOCK2(cs_main, pwallet->cs_wallet);

    // 0 is interpreted by TopUpKeyPool() as the default keypool size given by -keypool
    unsigned int kpSize = 0;
    if (!request.params[0].isNull()) {
        if (request.params[0].get_int() < 0)
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid parameter, expected valid size.");
        kpSize = (unsigned int)request.params[0].get_int();
    }

    EnsureWalletIsUnlocked(pwallet);
    pwallet->TopUpKeyPool(kpSize);

    if (pwallet->GetKeyPoolSize() < kpSize) {
        throw JSONRPCError(RPC_WALLET_ERROR, "Error refreshing keypool.");
    }

    return NullUniValue;
}

UniValue sethdseed(const JSONRPCRequest& request)
{
    CWallet* const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }

    if (request.fHelp || request.params.size() > 2) {
        throw std::runtime_error(
            "sethdseed ( \"newkeypool\" \"seed\" )\n"
            "\nSet or generate a new HD wallet seed. Non-HD wallets will not be upgraded to being a HD wallet.\n"
            "Wallets that are already HD will have a new HD seed set so that new keys added to the keypool will be\n"
            "derived from this new seed.\n"
            "\nThis lets an external manager (for example the BitWindow orchestrator) provision this wallet from a\n"
            "master mnemonic: derive a key from the mnemonic and pass it here, and every address the wallet then\n"
            "generates is recoverable from that same seed.\n"
            "\nNote that you will need to MAKE A NEW BACKUP of your wallet after setting the HD wallet seed.\n"
            + HelpRequiringPassphrase(pwallet) +
            "\nArguments:\n"
            "1. \"newkeypool\"         (boolean, optional, default=true) Whether to flush old unused addresses, including change\n"
            "                             addresses, from the keypool and regenerate it. If true, the next address from\n"
            "                             getnewaddress and the next change address will be derived from this new seed. If false,\n"
            "                             addresses from the existing keypool will be used until it has been depleted.\n"
            "2. \"seed\"               (string, optional) The WIF private key to use as the new HD seed; if not provided a random\n"
            "                             seed will be used. The value can be retrieved from another wallet with dumpwallet (the\n"
            "                             private key marked hdmaster=1).\n"
            "\nExamples:\n"
            + HelpExampleCli("sethdseed", "")
            + HelpExampleCli("sethdseed", "false")
            + HelpExampleCli("sethdseed", "true \"wifkey\"")
            + HelpExampleRpc("sethdseed", "true, \"wifkey\"")
            );
    }

    // Do not do anything to non-HD wallets
    if (!pwallet->IsHDEnabled()) {
        throw JSONRPCError(RPC_WALLET_ERROR, "Cannot set an HD seed on a non-HD wallet. Start with -upgradewallet in order to upgrade a non-HD wallet to HD");
    }

    LOCK2(cs_main, pwallet->cs_wallet);

    EnsureWalletIsUnlocked(pwallet);

    bool flush_key_pool = true;
    if (!request.params[0].isNull()) {
        flush_key_pool = request.params[0].get_bool();
    }

    CPubKey master_pub_key;
    if (request.params[1].isNull()) {
        master_pub_key = pwallet->GenerateNewHDMasterKey();
    } else {
        CBitcoinSecret vchSecret;
        if (!vchSecret.SetString(request.params[1].get_str())) {
            throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Invalid private key encoding");
        }
        CKey key = vchSecret.GetKey();
        if (!key.IsValid()) {
            throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Private key outside allowed range");
        }
        if (pwallet->HaveKey(key.GetPubKey().GetID())) {
            throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Already have this key (either as an HD seed or as a loose private key)");
        }
        master_pub_key = pwallet->DeriveNewSeed(key);
    }

    pwallet->SetHDMasterKey(master_pub_key);
    if (flush_key_pool) pwallet->NewKeyPool();

    return NullUniValue;
}


static void LockWallet(CWallet* pWallet)
{
    LOCK(pWallet->cs_wallet);
    pWallet->nRelockTime = 0;
    pWallet->Lock();
}

UniValue walletpassphrase(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }

    if (request.fHelp || request.params.size() != 2) {
        throw std::runtime_error(
            "walletpassphrase \"passphrase\" timeout\n"
            "\nStores the wallet decryption key in memory for 'timeout' seconds.\n"
            "This is needed prior to performing transactions related to private keys such as sending bitcoins\n"
            "\nArguments:\n"
            "1. \"passphrase\"     (string, required) The wallet passphrase\n"
            "2. timeout            (numeric, required) The time to keep the decryption key in seconds. Limited to at most 1073741824 (2^30) seconds.\n"
            "                                          Any value greater than 1073741824 seconds will be set to 1073741824 seconds.\n"
            "\nNote:\n"
            "Issuing the walletpassphrase command while the wallet is already unlocked will set a new unlock\n"
            "time that overrides the old one.\n"
            "\nExamples:\n"
            "\nUnlock the wallet for 60 seconds\n"
            + HelpExampleCli("walletpassphrase", "\"my pass phrase\" 60") +
            "\nLock the wallet again (before 60 seconds)\n"
            + HelpExampleCli("walletlock", "") +
            "\nAs json rpc call\n"
            + HelpExampleRpc("walletpassphrase", "\"my pass phrase\", 60")
        );
    }

    int64_t nSleepTime;
    {
        LOCK2(cs_main, pwallet->cs_wallet);

        if (request.fHelp)
            return true;
        if (!pwallet->IsCrypted()) {
            throw JSONRPCError(RPC_WALLET_WRONG_ENC_STATE, "Error: running with an unencrypted wallet, but walletpassphrase was called.");
        }

        // Note that the walletpassphrase is stored in request.params[0] which is not mlock()ed
        SecureString strWalletPass;
        strWalletPass.reserve(100);
        // TODO: get rid of this .c_str() by implementing SecureString::operator=(std::string)
        // Alternately, find a way to make request.params[0] mlock()'d to begin with.
        strWalletPass = request.params[0].get_str().c_str();

        // Get the timeout
        nSleepTime = request.params[1].get_int64();
        // Timeout cannot be negative, otherwise it will relock immediately
        if (nSleepTime < 0) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Timeout cannot be negative.");
        }
        // Clamp timeout to 2^30 seconds
        if (nSleepTime > (int64_t)1 << 30) {
            nSleepTime = (int64_t)1 << 30;
        }

        if (strWalletPass.length() > 0)
        {
            if (!pwallet->Unlock(strWalletPass)) {
                throw JSONRPCError(RPC_WALLET_PASSPHRASE_INCORRECT, "Error: The wallet passphrase entered was incorrect.");
            }
        }
        else
            throw std::runtime_error(
                "walletpassphrase <passphrase> <timeout>\n"
                "Stores the wallet decryption key in memory for <timeout> seconds.");

        pwallet->TopUpKeyPool();

        pwallet->nRelockTime = GetTime() + nSleepTime;
    }

    // Bitcoin Core PR #18487 (backport): RPCRunLater must be called without
    // cs_wallet held. It removes the previous relock timer and waits for its
    // callback if that is running, and the callback (LockWallet) takes
    // cs_wallet: called inside the locked section while an earlier unlock's
    // timer fires, it would hang the node for good (cs_main held too).
    RPCRunLater(strprintf("lockwallet(%s)", pwallet->GetName()), boost::bind(LockWallet, pwallet), nSleepTime);

    return NullUniValue;
}


UniValue walletpassphrasechange(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }

    if (request.fHelp || request.params.size() != 2) {
        throw std::runtime_error(
            "walletpassphrasechange \"oldpassphrase\" \"newpassphrase\"\n"
            "\nChanges the wallet passphrase from 'oldpassphrase' to 'newpassphrase'.\n"
            "\nArguments:\n"
            "1. \"oldpassphrase\"      (string) The current passphrase\n"
            "2. \"newpassphrase\"      (string) The new passphrase\n"
            "\nExamples:\n"
            + HelpExampleCli("walletpassphrasechange", "\"old one\" \"new one\"")
            + HelpExampleRpc("walletpassphrasechange", "\"old one\", \"new one\"")
        );
    }

    LOCK2(cs_main, pwallet->cs_wallet);

    if (request.fHelp)
        return true;
    if (!pwallet->IsCrypted()) {
        throw JSONRPCError(RPC_WALLET_WRONG_ENC_STATE, "Error: running with an unencrypted wallet, but walletpassphrasechange was called.");
    }

    // TODO: get rid of these .c_str() calls by implementing SecureString::operator=(std::string)
    // Alternately, find a way to make request.params[0] mlock()'d to begin with.
    SecureString strOldWalletPass;
    strOldWalletPass.reserve(100);
    strOldWalletPass = request.params[0].get_str().c_str();

    SecureString strNewWalletPass;
    strNewWalletPass.reserve(100);
    strNewWalletPass = request.params[1].get_str().c_str();

    if (strOldWalletPass.length() < 1 || strNewWalletPass.length() < 1)
        throw std::runtime_error(
            "walletpassphrasechange <oldpassphrase> <newpassphrase>\n"
            "Changes the wallet passphrase from <oldpassphrase> to <newpassphrase>.");

    if (!pwallet->ChangeWalletPassphrase(strOldWalletPass, strNewWalletPass)) {
        throw JSONRPCError(RPC_WALLET_PASSPHRASE_INCORRECT, "Error: The wallet passphrase entered was incorrect.");
    }

    return NullUniValue;
}


UniValue walletlock(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }

    if (request.fHelp || request.params.size() != 0) {
        throw std::runtime_error(
            "walletlock\n"
            "\nRemoves the wallet encryption key from memory, locking the wallet.\n"
            "After calling this method, you will need to call walletpassphrase again\n"
            "before being able to call any methods which require the wallet to be unlocked.\n"
            "\nExamples:\n"
            "\nSet the passphrase for 2 minutes to perform a transaction\n"
            + HelpExampleCli("walletpassphrase", "\"my pass phrase\" 120") +
            "\nPerform a send (requires passphrase set)\n"
            + HelpExampleCli("sendtoaddress", "\"1M72Sfpbz1BPpXFHz9m3CdqATR44Jvaydd\" 1.0") +
            "\nClear the passphrase since we are done before 2 minutes is up\n"
            + HelpExampleCli("walletlock", "") +
            "\nAs json rpc call\n"
            + HelpExampleRpc("walletlock", "")
        );
    }

    LOCK2(cs_main, pwallet->cs_wallet);

    if (request.fHelp)
        return true;
    if (!pwallet->IsCrypted()) {
        throw JSONRPCError(RPC_WALLET_WRONG_ENC_STATE, "Error: running with an unencrypted wallet, but walletlock was called.");
    }

    pwallet->Lock();
    pwallet->nRelockTime = 0;

    return NullUniValue;
}


UniValue encryptwallet(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }

    if (request.fHelp || request.params.size() != 1) {
        throw std::runtime_error(
            "encryptwallet \"passphrase\"\n"
            "\nEncrypts the wallet with 'passphrase'. This is for first time encryption.\n"
            "After this, any calls that interact with private keys such as sending or signing \n"
            "will require the passphrase to be set prior the making these calls.\n"
            "Use the walletpassphrase call for this, and then walletlock call.\n"
            "If the wallet is already encrypted, use the walletpassphrasechange call.\n"
            "Note that this will shutdown the server.\n"
            "\nArguments:\n"
            "1. \"passphrase\"    (string) The pass phrase to encrypt the wallet with. It must be at least 1 character, but should be long.\n"
            "\nExamples:\n"
            "\nEncrypt your wallet\n"
            + HelpExampleCli("encryptwallet", "\"my pass phrase\"") +
            "\nNow set the passphrase to use the wallet, such as for signing or sending bitcoin\n"
            + HelpExampleCli("walletpassphrase", "\"my pass phrase\"") +
            "\nNow we can do something like sign\n"
            + HelpExampleCli("signmessage", "\"address\" \"test message\"") +
            "\nNow lock the wallet again by removing the passphrase\n"
            + HelpExampleCli("walletlock", "") +
            "\nAs a json rpc call\n"
            + HelpExampleRpc("encryptwallet", "\"my pass phrase\"")
        );
    }

    LOCK2(cs_main, pwallet->cs_wallet);

    if (request.fHelp)
        return true;
    if (pwallet->IsCrypted()) {
        throw JSONRPCError(RPC_WALLET_WRONG_ENC_STATE, "Error: running with an encrypted wallet, but encryptwallet was called.");
    }

    // TODO: get rid of this .c_str() by implementing SecureString::operator=(std::string)
    // Alternately, find a way to make request.params[0] mlock()'d to begin with.
    SecureString strWalletPass;
    strWalletPass.reserve(100);
    strWalletPass = request.params[0].get_str().c_str();

    if (strWalletPass.length() < 1)
        throw std::runtime_error(
            "encryptwallet <passphrase>\n"
            "Encrypts the wallet with <passphrase>.");

    if (!pwallet->EncryptWallet(strWalletPass)) {
        throw JSONRPCError(RPC_WALLET_ENCRYPTION_FAILED, "Error: Failed to encrypt the wallet.");
    }

    // BDB seems to have a bad habit of writing old data into
    // slack space in .dat files; that is bad if the old data is
    // unencrypted private keys. So:
    StartShutdown();
    return "wallet encrypted; Bitcoin server stopping, restart to run with encrypted wallet. The keypool has been flushed and a new HD seed was generated (if you are using HD). You need to make a new backup.";
}

UniValue lockunspent(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }

    if (request.fHelp || request.params.size() < 1 || request.params.size() > 2)
        throw std::runtime_error(
            "lockunspent unlock ([{\"txid\":\"txid\",\"vout\":n},...])\n"
            "\nUpdates list of temporarily unspendable outputs.\n"
            "Temporarily lock (unlock=false) or unlock (unlock=true) specified transaction outputs.\n"
            "If no transaction outputs are specified when unlocking then all current locked transaction outputs are unlocked.\n"
            "A locked transaction output will not be chosen by automatic coin selection, when spending bitcoins.\n"
            "Locks are stored in memory only. Nodes start with zero locked outputs, and the locked output list\n"
            "is always cleared (by virtue of process exit) when a node stops or fails.\n"
            "Also see the listunspent call\n"
            "\nArguments:\n"
            "1. unlock            (boolean, required) Whether to unlock (true) or lock (false) the specified transactions\n"
            "2. \"transactions\"  (string, optional) A json array of objects. Each object the txid (string) vout (numeric)\n"
            "     [           (json array of json objects)\n"
            "       {\n"
            "         \"txid\":\"id\",    (string) The transaction id\n"
            "         \"vout\": n         (numeric) The output number\n"
            "       }\n"
            "       ,...\n"
            "     ]\n"

            "\nResult:\n"
            "true|false    (boolean) Whether the command was successful or not\n"

            "\nExamples:\n"
            "\nList the unspent transactions\n"
            + HelpExampleCli("listunspent", "") +
            "\nLock an unspent transaction\n"
            + HelpExampleCli("lockunspent", "false \"[{\\\"txid\\\":\\\"a08e6907dbbd3d809776dbfc5d82e371b764ed838b5655e72f463568df1aadf0\\\",\\\"vout\\\":1}]\"") +
            "\nList the locked transactions\n"
            + HelpExampleCli("listlockunspent", "") +
            "\nUnlock the transaction again\n"
            + HelpExampleCli("lockunspent", "true \"[{\\\"txid\\\":\\\"a08e6907dbbd3d809776dbfc5d82e371b764ed838b5655e72f463568df1aadf0\\\",\\\"vout\\\":1}]\"") +
            "\nAs a json rpc call\n"
            + HelpExampleRpc("lockunspent", "false, \"[{\\\"txid\\\":\\\"a08e6907dbbd3d809776dbfc5d82e371b764ed838b5655e72f463568df1aadf0\\\",\\\"vout\\\":1}]\"")
        );

    // Make sure the results are valid at least up to the most recent block
    // the user could have gotten from another RPC command prior to now
    pwallet->BlockUntilSyncedToCurrentChain();

    LOCK2(cs_main, pwallet->cs_wallet);

    RPCTypeCheckArgument(request.params[0], UniValue::VBOOL);

    bool fUnlock = request.params[0].get_bool();

    if (request.params[1].isNull()) {
        if (fUnlock)
            pwallet->UnlockAllCoins();
        return true;
    }

    RPCTypeCheckArgument(request.params[1], UniValue::VARR);

    const UniValue& output_params = request.params[1];

    // Create and validate the COutPoints first.

    std::vector<COutPoint> outputs;
    outputs.reserve(output_params.size());

    for (unsigned int idx = 0; idx < output_params.size(); idx++) {
        const UniValue& o = output_params[idx].get_obj();

        RPCTypeCheckObj(o,
            {
                {"txid", UniValueType(UniValue::VSTR)},
                {"vout", UniValueType(UniValue::VNUM)},
            });

        const std::string& txid = find_value(o, "txid").get_str();
        if (!IsHex(txid)) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid parameter, expected hex txid");
        }

        const int nOutput = find_value(o, "vout").get_int();
        if (nOutput < 0) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid parameter, vout must be positive");
        }

        const COutPoint outpt(uint256S(txid), nOutput);

        const auto it = pwallet->mapWallet.find(outpt.hash);
        if (it == pwallet->mapWallet.end()) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid parameter, unknown transaction");
        }

        const CWalletTx& trans = it->second;

        if (outpt.n >= trans.tx->vout.size()) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid parameter, vout index out of bounds");
        }

        if (pwallet->IsSpent(outpt.hash, outpt.n)) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid parameter, expected unspent output");
        }

        const bool is_locked = pwallet->IsLockedCoin(outpt.hash, outpt.n);

        if (fUnlock && !is_locked) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid parameter, expected locked output");
        }

        if (!fUnlock && is_locked) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid parameter, output already locked");
        }

        outputs.push_back(outpt);
    }

    // Atomically set (un)locked status for the outputs.
    for (const COutPoint& outpt : outputs) {
        if (fUnlock) pwallet->UnlockCoin(outpt);
        else pwallet->LockCoin(outpt);
    }

    return true;
}

UniValue listlockunspent(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }

    if (request.fHelp || request.params.size() > 0)
        throw std::runtime_error(
            "listlockunspent\n"
            "\nReturns list of temporarily unspendable outputs.\n"
            "See the lockunspent call to lock and unlock transactions for spending.\n"
            "\nResult:\n"
            "[\n"
            "  {\n"
            "    \"txid\" : \"transactionid\",     (string) The transaction id locked\n"
            "    \"vout\" : n                      (numeric) The vout value\n"
            "  }\n"
            "  ,...\n"
            "]\n"
            "\nExamples:\n"
            "\nList the unspent transactions\n"
            + HelpExampleCli("listunspent", "") +
            "\nLock an unspent transaction\n"
            + HelpExampleCli("lockunspent", "false \"[{\\\"txid\\\":\\\"a08e6907dbbd3d809776dbfc5d82e371b764ed838b5655e72f463568df1aadf0\\\",\\\"vout\\\":1}]\"") +
            "\nList the locked transactions\n"
            + HelpExampleCli("listlockunspent", "") +
            "\nUnlock the transaction again\n"
            + HelpExampleCli("lockunspent", "true \"[{\\\"txid\\\":\\\"a08e6907dbbd3d809776dbfc5d82e371b764ed838b5655e72f463568df1aadf0\\\",\\\"vout\\\":1}]\"") +
            "\nAs a json rpc call\n"
            + HelpExampleRpc("listlockunspent", "")
        );

    ObserveSafeMode();
    LOCK2(cs_main, pwallet->cs_wallet);

    std::vector<COutPoint> vOutpts;
    pwallet->ListLockedCoins(vOutpts);

    UniValue ret(UniValue::VARR);

    for (COutPoint &outpt : vOutpts) {
        UniValue o(UniValue::VOBJ);

        o.pushKV("txid", outpt.hash.GetHex());
        o.pushKV("vout", (int)outpt.n);
        ret.push_back(o);
    }

    return ret;
}

UniValue settxfee(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }

    if (request.fHelp || request.params.size() < 1 || request.params.size() > 1)
        throw std::runtime_error(
            "settxfee amount\n"
            "\nSet the transaction fee per kB. Overwrites the paytxfee parameter.\n"
            "\nArguments:\n"
            "1. amount         (numeric or string, required) The transaction fee in " + CURRENCY_UNIT + "/kB\n"
            "\nResult\n"
            "true|false        (boolean) Returns true if successful\n"
            "\nExamples:\n"
            + HelpExampleCli("settxfee", "0.00001")
            + HelpExampleRpc("settxfee", "0.00001")
        );

    LOCK2(cs_main, pwallet->cs_wallet);

    // Amount
    CAmount nAmount = AmountFromValue(request.params[0]);

    payTxFee = CFeeRate(nAmount, 1000);
    return true;
}

UniValue getwalletinfo(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }

    if (request.fHelp || request.params.size() != 0)
        throw std::runtime_error(
            "getwalletinfo\n"
            "Returns an object containing various wallet state info.\n"
            "\nResult:\n"
            "{\n"
            "  \"walletname\": xxxxx,             (string) the wallet name\n"
            "  \"walletversion\": xxxxx,          (numeric) the wallet version\n"
            "  \"balance\": xxxxxxx,              (numeric) the total confirmed balance of the wallet in " + CURRENCY_UNIT + "\n"
            "  \"unconfirmed_balance\": xxx,      (numeric) the total unconfirmed balance of the wallet in " + CURRENCY_UNIT + "\n"
            "  \"immature_balance\": xxxxxx,      (numeric) the total immature balance of the wallet in " + CURRENCY_UNIT + "\n"
            "  \"txcount\": xxxxxxx,              (numeric) the total number of transactions in the wallet\n"
            "  \"keypoololdest\": xxxxxx,         (numeric) the timestamp (seconds since Unix epoch) of the oldest pre-generated key in the key pool\n"
            "  \"keypoolsize\": xxxx,             (numeric) how many new keys are pre-generated (only counts external keys)\n"
            "  \"keypoolsize_hd_internal\": xxxx, (numeric) how many new keys are pre-generated for internal use (used for change outputs, only appears if the wallet is using this feature, otherwise external keys are used)\n"
            "  \"unlocked_until\": ttt,           (numeric) the timestamp in seconds since epoch (midnight Jan 1 1970 GMT) that the wallet is unlocked for transfers, or 0 if the wallet is locked\n"
            "                                    (only present when the wallet is encrypted)\n"
            "  \"encrypted\": true|false,         (boolean) whether the wallet's private keys are encrypted (see encryptwallet)\n"
            "  \"encryption_warning\": \"...\",     (string, optional) present only when the wallet is NOT encrypted and holds\n"
            "                                    funds (balance + unconfirmed + immature > 0); says how to encrypt\n"
            "  \"paytxfee\": x.xxxx,              (numeric) the transaction fee configuration, set in " + CURRENCY_UNIT + "/kB\n"
            "  \"hdmasterkeyid\": \"<hash160>\"     (string, optional) the Hash160 of the HD master pubkey (only present when HD is enabled)\n"
            "}\n"
            "\nExamples:\n"
            + HelpExampleCli("getwalletinfo", "")
            + HelpExampleRpc("getwalletinfo", "")
        );

    ObserveSafeMode();

    // Make sure the results are valid at least up to the most recent block
    // the user could have gotten from another RPC command prior to now
    pwallet->BlockUntilSyncedToCurrentChain();

    LOCK2(cs_main, pwallet->cs_wallet);

    UniValue obj(UniValue::VOBJ);

    size_t kpExternalSize = pwallet->KeypoolCountExternalKeys();
    obj.pushKV("walletname", pwallet->GetName());
    obj.pushKV("walletversion", pwallet->GetVersion());
    obj.pushKV("balance",       ValueFromAmount(pwallet->GetBalance()));
    obj.pushKV("unconfirmed_balance", ValueFromAmount(pwallet->GetUnconfirmedBalance()));
    obj.pushKV("immature_balance",    ValueFromAmount(pwallet->GetImmatureBalance()));
    obj.pushKV("txcount",       (int)pwallet->mapWallet.size());
    obj.pushKV("keypoololdest", pwallet->GetOldestKeyPoolTime());
    obj.pushKV("keypoolsize", (int64_t)kpExternalSize);
    CKeyID masterKeyID = pwallet->GetHDChain().masterKeyID;
    if (!masterKeyID.IsNull() && pwallet->CanSupportFeature(FEATURE_HD_SPLIT)) {
        obj.pushKV("keypoolsize_hd_internal",   (int64_t)(pwallet->GetKeyPoolSize() - kpExternalSize));
    }
    if (pwallet->IsCrypted()) {
        obj.pushKV("unlocked_until", pwallet->nRelockTime);
    }
    obj.pushKV("encrypted", pwallet->IsCrypted());
    const std::string strEncWarning = pwallet->GetEncryptionWarning();
    if (!strEncWarning.empty())
        obj.pushKV("encryption_warning", strEncWarning);
    obj.pushKV("paytxfee",      ValueFromAmount(payTxFee.GetFeePerK()));
    if (!masterKeyID.IsNull())
         obj.pushKV("hdmasterkeyid", masterKeyID.GetHex());
    return obj;
}

UniValue listwallets(const JSONRPCRequest& request)
{
    if (request.fHelp || request.params.size() != 0)
        throw std::runtime_error(
            "listwallets\n"
            "Returns a list of currently loaded wallets.\n"
            "For full information on the wallet, use \"getwalletinfo\"\n"
            "\nResult:\n"
            "[                         (json array of strings)\n"
            "  \"walletname\"            (string) the wallet name\n"
            "   ...\n"
            "]\n"
            "\nExamples:\n"
            + HelpExampleCli("listwallets", "")
            + HelpExampleRpc("listwallets", "")
        );

    UniValue obj(UniValue::VARR);

    for (CWalletRef pwallet : GetWallets()) {

        if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
            return NullUniValue;
        }

        LOCK(pwallet->cs_wallet);

        obj.push_back(pwallet->GetName());
    }

    return obj;
}

// Load and create wallets while the node runs (as Core 0.17 #10740 / #13058).
// A wallet name is a file name in the wallet directory, checked as a
// -wallet name is at startup (VerifyWallets). One load at a time, so two calls
// for one name cannot open its database twice. Loaded wallets are not added to
// the config: name them with -wallet= to load them at startup.
static CCriticalSection cs_walletload;

static void CheckWalletName(const std::string& strName)
{
    if (strName.empty() || fs::path(strName).filename() != strName)
        throw JSONRPCError(RPC_INVALID_PARAMETER, "A wallet name is a file name in the wallet directory, not a path");
    if (SanitizeString(strName, SAFE_CHARS_FILENAME) != strName)
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid characters in the wallet name");
    for (CWalletRef pwallet : GetWallets()) {
        if (pwallet->GetName() == strName)
            throw JSONRPCError(RPC_WALLET_ALREADY_LOADED, strprintf("Wallet %s is already loaded", strName));
    }
}

static UniValue OpenWalletAtRuntime(const std::string& strName)
{
    std::string strError, strWarning;
    if (!CWalletDB::VerifyEnvironment(strName, GetWalletDir(), strError))
        throw JSONRPCError(RPC_WALLET_ERROR, "Wallet environment check failed: " + strError);
    if (!CWalletDB::VerifyDatabaseFile(strName, GetWalletDir(), strWarning, strError))
        throw JSONRPCError(RPC_WALLET_ERROR, "Wallet file verification failed: " + strError);

    CWallet * const pwallet = CWallet::CreateWalletFromFile(strName);
    if (!pwallet)
        throw JSONRPCError(RPC_WALLET_ERROR, "Wallet loading failed (see the log)");
    AddWallet(pwallet);
    // As StartWallets does at startup (the periodic flush is already scheduled)
    pwallet->ReacceptWalletTransactions();

    const std::string strEnc = pwallet->GetEncryptionWarning();
    if (!strEnc.empty())
        strWarning += (strWarning.empty() ? "" : " ") + strEnc;
    UniValue obj(UniValue::VOBJ);
    obj.pushKV("name", pwallet->GetName());
    obj.pushKV("warning", strWarning);
    return obj;
}

UniValue loadwallet(const JSONRPCRequest& request)
{
    if (request.fHelp || request.params.size() != 1)
        throw std::runtime_error(
            "loadwallet \"filename\"\n"
            "\nLoads a wallet from a wallet file in the wallet directory while the node runs.\n"
            "Wallets named with -wallet= are loaded at startup; this one is not added to them.\n"
            "\nArguments:\n"
            "1. \"filename\"    (string, required) The wallet file name in the wallet directory\n"
            "\nResult:\n"
            "{\n"
            "  \"name\" :    <wallet_name>,        (string) The wallet name, for -rpcwallet= or /wallet/<name>\n"
            "  \"warning\" : <warning>,            (string) Warning message, if any\n"
            "}\n"
            "\nExamples:\n"
            + HelpExampleCli("loadwallet", "\"savings\"")
            + HelpExampleRpc("loadwallet", "\"savings\"")
        );

    const std::string strName = request.params[0].get_str();
    LOCK(cs_walletload);
    CheckWalletName(strName);
    const fs::path path = fs::absolute(strName, GetWalletDir());
    if (!fs::exists(path))
        throw JSONRPCError(RPC_WALLET_NOT_FOUND, strprintf("Wallet %s not found", strName));
    if (!fs::is_regular_file(path) || fs::is_symlink(path))
        throw JSONRPCError(RPC_WALLET_ERROR, strprintf("Wallet %s is not a regular file", strName));
    return OpenWalletAtRuntime(strName);
}

UniValue createwallet(const JSONRPCRequest& request)
{
    if (request.fHelp || request.params.size() != 1)
        throw std::runtime_error(
            "createwallet \"wallet_name\"\n"
            "\nCreates and loads a new wallet (a new HD seed) while the node runs.\n"
            "Name it with -wallet= to load it at startup.\n"
            "\nArguments:\n"
            "1. \"wallet_name\"    (string, required) The new wallet's file name in the wallet directory\n"
            "\nResult:\n"
            "{\n"
            "  \"name\" :    <wallet_name>,        (string) The wallet name, for -rpcwallet= or /wallet/<name>\n"
            "  \"warning\" : <warning>,            (string) Warning message, if any\n"
            "}\n"
            "\nExamples:\n"
            + HelpExampleCli("createwallet", "\"savings\"")
            + HelpExampleRpc("createwallet", "\"savings\"")
        );

    const std::string strName = request.params[0].get_str();
    LOCK(cs_walletload);
    CheckWalletName(strName);
    if (fs::symlink_status(fs::absolute(strName, GetWalletDir())).type() != fs::file_not_found)
        throw JSONRPCError(RPC_WALLET_ERROR, strprintf("Wallet %s already exists", strName));
    return OpenWalletAtRuntime(strName);
}

UniValue resendwallettransactions(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }

    if (request.fHelp || request.params.size() != 0)
        throw std::runtime_error(
            "resendwallettransactions\n"
            "Immediately re-broadcast unconfirmed wallet transactions to all peers.\n"
            "Intended only for testing; the wallet code periodically re-broadcasts\n"
            "automatically.\n"
            "Returns an RPC error if -walletbroadcast is set to false.\n"
            "Returns array of transaction ids that were re-broadcast.\n"
            );

    if (!g_connman)
        throw JSONRPCError(RPC_CLIENT_P2P_DISABLED, "Error: Peer-to-peer functionality missing or disabled");

    LOCK2(cs_main, pwallet->cs_wallet);

    if (!pwallet->GetBroadcastTransactions()) {
        throw JSONRPCError(RPC_WALLET_ERROR, "Error: Wallet transaction broadcasting is disabled with -walletbroadcast");
    }

    std::vector<uint256> txids = pwallet->ResendWalletTransactionsBefore(GetTime(), g_connman.get());
    UniValue result(UniValue::VARR);
    for (const uint256& txid : txids)
    {
        result.push_back(txid.ToString());
    }
    return result;
}

UniValue listunspent(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }

    if (request.fHelp || request.params.size() > 5)
        throw std::runtime_error(
            "listunspent ( minconf maxconf  [\"addresses\",...] [include_unsafe] [query_options])\n"
            "\nReturns array of unspent transaction outputs\n"
            "with between minconf and maxconf (inclusive) confirmations.\n"
            "Optionally filter to only include txouts paid to specified addresses.\n"
            "\nArguments:\n"
            "1. minconf          (numeric, optional, default=1) The minimum confirmations to filter\n"
            "2. maxconf          (numeric, optional, default=9999999) The maximum confirmations to filter\n"
            "3. \"addresses\"      (string) A json array of bitcoin addresses to filter\n"
            "    [\n"
            "      \"address\"     (string) bitcoin address\n"
            "      ,...\n"
            "    ]\n"
            "4. include_unsafe (bool, optional, default=true) Include outputs that are not safe to spend\n"
            "                  See description of \"safe\" attribute below.\n"
            "5. query_options    (json, optional) JSON with query options\n"
            "    {\n"
            "      \"minimumAmount\"    (numeric or string, default=0) Minimum value of each UTXO in " + CURRENCY_UNIT + "\n"
            "      \"maximumAmount\"    (numeric or string, default=unlimited) Maximum value of each UTXO in " + CURRENCY_UNIT + "\n"
            "      \"maximumCount\"     (numeric or string, default=unlimited) Maximum number of UTXOs\n"
            "      \"minimumSumAmount\" (numeric or string, default=unlimited) Minimum sum value of all UTXOs in " + CURRENCY_UNIT + "\n"
            "    }\n"
            "\nResult\n"
            "[                   (array of json object)\n"
            "  {\n"
            "    \"txid\" : \"txid\",          (string) the transaction id \n"
            "    \"vout\" : n,               (numeric) the vout value\n"
            "    \"address\" : \"address\",    (string) the bitcoin address\n"
            "    \"account\" : \"account\",    (string) DEPRECATED. The associated account, or \"\" for the default account\n"
            "    \"scriptPubKey\" : \"key\",   (string) the script key\n"
            "    \"amount\" : x.xxx,         (numeric) the transaction output amount in " + CURRENCY_UNIT + "\n"
            "    \"confirmations\" : n,      (numeric) The number of confirmations\n"
            "    \"redeemScript\" : n        (string) The redeemScript if scriptPubKey is P2SH\n"
            "    \"spendable\" : xxx,        (bool) Whether we have the private keys to spend this output\n"
            "    \"solvable\" : xxx,         (bool) Whether we know how to spend this output, ignoring the lack of keys\n"
            "    \"safe\" : xxx              (bool) Whether this output is considered safe to spend. Unconfirmed transactions\n"
            "                              from outside keys and unconfirmed replacement transactions are considered unsafe\n"
            "                              and are not eligible for spending by fundrawtransaction and sendtoaddress.\n"
            "  }\n"
            "  ,...\n"
            "]\n"

            "\nExamples\n"
            + HelpExampleCli("listunspent", "")
            + HelpExampleCli("listunspent", "6 9999999 \"[\\\"1PGFqEzfmQch1gKD3ra4k18PNj3tTUUSqg\\\",\\\"1LtvqCaApEdUGFkpKMM4MstjcaL4dKg8SP\\\"]\"")
            + HelpExampleRpc("listunspent", "6, 9999999 \"[\\\"1PGFqEzfmQch1gKD3ra4k18PNj3tTUUSqg\\\",\\\"1LtvqCaApEdUGFkpKMM4MstjcaL4dKg8SP\\\"]\"")
            + HelpExampleCli("listunspent", "6 9999999 '[]' true '{ \"minimumAmount\": 0.005 }'")
            + HelpExampleRpc("listunspent", "6, 9999999, [] , true, { \"minimumAmount\": 0.005 } ")
        );

    ObserveSafeMode();

    int nMinDepth = 1;
    if (!request.params[0].isNull()) {
        RPCTypeCheckArgument(request.params[0], UniValue::VNUM);
        nMinDepth = request.params[0].get_int();
    }

    int nMaxDepth = 9999999;
    if (!request.params[1].isNull()) {
        RPCTypeCheckArgument(request.params[1], UniValue::VNUM);
        nMaxDepth = request.params[1].get_int();
    }

    std::set<CTxDestination> destinations;
    if (!request.params[2].isNull()) {
        RPCTypeCheckArgument(request.params[2], UniValue::VARR);
        UniValue inputs = request.params[2].get_array();
        for (unsigned int idx = 0; idx < inputs.size(); idx++) {
            const UniValue& input = inputs[idx];
            CTxDestination dest = DecodeDestination(input.get_str());
            if (!IsValidDestination(dest)) {
                throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, std::string("Invalid Bitcoin address: ") + input.get_str());
            }
            if (!destinations.insert(dest).second) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, std::string("Invalid parameter, duplicated address: ") + input.get_str());
            }
        }
    }

    bool include_unsafe = true;
    if (!request.params[3].isNull()) {
        RPCTypeCheckArgument(request.params[3], UniValue::VBOOL);
        include_unsafe = request.params[3].get_bool();
    }

    CAmount nMinimumAmount = 0;
    CAmount nMaximumAmount = MAX_MONEY;
    CAmount nMinimumSumAmount = MAX_MONEY;
    uint64_t nMaximumCount = 0;

    if (!request.params[4].isNull()) {
        const UniValue& options = request.params[4].get_obj();

        if (options.exists("minimumAmount"))
            nMinimumAmount = AmountFromValue(options["minimumAmount"]);

        if (options.exists("maximumAmount"))
            nMaximumAmount = AmountFromValue(options["maximumAmount"]);

        if (options.exists("minimumSumAmount"))
            nMinimumSumAmount = AmountFromValue(options["minimumSumAmount"]);

        if (options.exists("maximumCount"))
            nMaximumCount = options["maximumCount"].get_int64();
    }

    // Make sure the results are valid at least up to the most recent block
    // the user could have gotten from another RPC command prior to now
    pwallet->BlockUntilSyncedToCurrentChain();

    UniValue results(UniValue::VARR);
    std::vector<COutput> vecOutputs;
    LOCK2(cs_main, pwallet->cs_wallet);

    pwallet->AvailableCoins(vecOutputs, !include_unsafe, nullptr, nMinimumAmount, nMaximumAmount, nMinimumSumAmount, nMaximumCount, nMinDepth, nMaxDepth);
    for (const COutput& out : vecOutputs) {
        CTxDestination address;
        const CScript& scriptPubKey = out.tx->tx->vout[out.i].scriptPubKey;
        bool fValidAddress = ExtractDestination(scriptPubKey, address);

        if (destinations.size() && (!fValidAddress || !destinations.count(address)))
            continue;

        UniValue entry(UniValue::VOBJ);
        entry.pushKV("txid", out.tx->GetHash().GetHex());
        entry.pushKV("vout", out.i);

        if (fValidAddress) {
            entry.pushKV("address", EncodeDestination(address));

            if (pwallet->mapAddressBook.count(address)) {
                entry.pushKV("account", pwallet->mapAddressBook[address].name);
            }

            if (scriptPubKey.IsPayToScriptHash()) {
                const CScriptID& hash = boost::get<CScriptID>(address);
                CScript redeemScript;
                if (pwallet->GetCScript(hash, redeemScript)) {
                    entry.pushKV("redeemScript", HexStr(redeemScript.begin(), redeemScript.end()));
                }
            }
        }

        entry.pushKV("scriptPubKey", HexStr(scriptPubKey.begin(), scriptPubKey.end()));
        entry.pushKV("amount", ValueFromAmount(out.tx->tx->vout[out.i].nValue));
        entry.pushKV("confirmations", out.nDepth);
        entry.pushKV("spendable", out.fSpendable);
        entry.pushKV("solvable", out.fSolvable);
        entry.pushKV("safe", out.fSafe);
        results.push_back(entry);
    }

    return results;
}

UniValue fundrawtransaction(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }

    if (request.fHelp || request.params.size() < 1 || request.params.size() > 3)
        throw std::runtime_error(
                            "fundrawtransaction \"hexstring\" ( options iswitness )\n"
                            "\nAdd inputs to a transaction until it has enough in value to meet its out value.\n"
                            "This will not modify existing inputs, and will add at most one change output to the outputs.\n"
                            "No existing outputs will be modified unless \"subtractFeeFromOutputs\" is specified.\n"
                            "Note that inputs which were signed may need to be resigned after completion since in/outputs have been added.\n"
                            "The inputs added will not be signed, use signrawtransaction for that.\n"
                            "Note that all existing inputs must have their previous output transaction be in the wallet.\n"
                            "Note that all inputs selected must be of standard form and P2SH scripts must be\n"
                            "in the wallet using importaddress or addmultisigaddress (to calculate fees).\n"
                            "You can see whether this is the case by checking the \"solvable\" field in the listunspent output.\n"
                            "Only pay-to-pubkey, multisig, and P2SH versions thereof are currently supported for watch-only\n"
                            "\nArguments:\n"
                            "1. \"hexstring\"           (string, required) The hex string of the raw transaction\n"
                            "2. options                 (object, optional)\n"
                            "   {\n"
                            "     \"changeAddress\"          (string, optional, default pool address) The bitcoin address to receive the change\n"
                            "     \"changePosition\"         (numeric, optional, default random) The index of the change output\n"
                            "     \"change_type\"            (string, optional) The output type to use. Only valid if changeAddress is not specified. Options are \"legacy\", \"p2sh-segwit\", and \"bech32\". Default is set by -changetype.\n"
                            "     \"includeWatching\"        (boolean, optional, default false) Also select inputs which are watch only\n"
                            "     \"lockUnspents\"           (boolean, optional, default false) Lock selected unspent outputs\n"
                            "     \"feeRate\"                (numeric, optional, default not set: makes wallet determine the fee) Set a specific fee rate in " + CURRENCY_UNIT + "/kB\n"
                            "     \"subtractFeeFromOutputs\" (array, optional) A json array of integers.\n"
                            "                              The fee will be equally deducted from the amount of each specified output.\n"
                            "                              The outputs are specified by their zero-based index, before any change output is added.\n"
                            "                              Those recipients will receive less bitcoins than you enter in their corresponding amount field.\n"
                            "                              If no outputs are specified here, the sender pays the fee.\n"
                            "                                  [vout_index,...]\n"
                            "     \"replaceable\"            (boolean, optional) Marks this transaction as BIP125 replaceable.\n"
                            "                              Allows this transaction to be replaced by a transaction with higher fees\n"
                            "     \"conf_target\"            (numeric, optional) Confirmation target (in blocks)\n"
                            "     \"estimate_mode\"          (string, optional, default=UNSET) The fee estimate mode, must be one of:\n"
                            "         \"UNSET\"\n"
                            "         \"ECONOMICAL\"\n"
                            "         \"CONSERVATIVE\"\n"
                            "   }\n"
                            "                         for backward compatibility: passing in a true instead of an object will result in {\"includeWatching\":true}\n"
                            "3. iswitness               (boolean, optional) Whether the transaction hex is a serialized witness transaction \n"
                            "                              If iswitness is not present, heuristic tests will be used in decoding\n"

                            "\nResult:\n"
                            "{\n"
                            "  \"hex\":       \"value\", (string)  The resulting raw transaction (hex-encoded string)\n"
                            "  \"fee\":       n,         (numeric) Fee in " + CURRENCY_UNIT + " the resulting transaction pays\n"
                            "  \"changepos\": n          (numeric) The position of the added change output, or -1\n"
                            "}\n"
                            "\nExamples:\n"
                            "\nCreate a transaction with no inputs\n"
                            + HelpExampleCli("createrawtransaction", "\"[]\" \"{\\\"myaddress\\\":0.01}\"") +
                            "\nAdd sufficient unsigned inputs to meet the output value\n"
                            + HelpExampleCli("fundrawtransaction", "\"rawtransactionhex\"") +
                            "\nSign the transaction\n"
                            + HelpExampleCli("signrawtransaction", "\"fundedtransactionhex\"") +
                            "\nSend the transaction\n"
                            + HelpExampleCli("sendrawtransaction", "\"signedtransactionhex\"")
                            );

    ObserveSafeMode();
    RPCTypeCheck(request.params, {UniValue::VSTR});

    // Make sure the results are valid at least up to the most recent block
    // the user could have gotten from another RPC command prior to now
    pwallet->BlockUntilSyncedToCurrentChain();

    CCoinControl coinControl;
    int changePosition = -1;
    bool lockUnspents = false;
    UniValue subtractFeeFromOutputs;
    std::set<int> setSubtractFeeFromOutputs;

    if (!request.params[1].isNull()) {
      if (request.params[1].type() == UniValue::VBOOL) {
        // backward compatibility bool only fallback
        coinControl.fAllowWatchOnly = request.params[1].get_bool();
      }
      else {
        RPCTypeCheck(request.params, {UniValue::VSTR, UniValue::VOBJ, UniValue::VBOOL});

        UniValue options = request.params[1];

        RPCTypeCheckObj(options,
            {
                {"changeAddress", UniValueType(UniValue::VSTR)},
                {"changePosition", UniValueType(UniValue::VNUM)},
                {"change_type", UniValueType(UniValue::VSTR)},
                {"includeWatching", UniValueType(UniValue::VBOOL)},
                {"lockUnspents", UniValueType(UniValue::VBOOL)},
                {"feeRate", UniValueType()}, // will be checked below
                {"subtractFeeFromOutputs", UniValueType(UniValue::VARR)},
                {"replaceable", UniValueType(UniValue::VBOOL)},
                {"conf_target", UniValueType(UniValue::VNUM)},
                {"estimate_mode", UniValueType(UniValue::VSTR)},
            },
            true, true);

        if (options.exists("changeAddress")) {
            CTxDestination dest = DecodeDestination(options["changeAddress"].get_str());

            if (!IsValidDestination(dest)) {
                throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "changeAddress must be a valid bitcoin address");
            }

            coinControl.destChange = dest;
        }

        if (options.exists("changePosition"))
            changePosition = options["changePosition"].get_int();

        if (options.exists("change_type")) {
            if (options.exists("changeAddress")) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Cannot specify both changeAddress and address_type options");
            }
            coinControl.change_type = ParseOutputType(options["change_type"].get_str(), coinControl.change_type);
            if (coinControl.change_type == OUTPUT_TYPE_NONE) {
                throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, strprintf("Unknown change type '%s'", options["change_type"].get_str()));
            }
        }

        if (options.exists("includeWatching"))
            coinControl.fAllowWatchOnly = options["includeWatching"].get_bool();

        if (options.exists("lockUnspents"))
            lockUnspents = options["lockUnspents"].get_bool();

        if (options.exists("feeRate"))
        {
            coinControl.m_feerate = CFeeRate(AmountFromValue(options["feeRate"]));
            coinControl.fOverrideFeeRate = true;
        }

        if (options.exists("subtractFeeFromOutputs"))
            subtractFeeFromOutputs = options["subtractFeeFromOutputs"].get_array();

        if (options.exists("replaceable")) {
            coinControl.signalRbf = options["replaceable"].get_bool();
        }
        if (options.exists("conf_target")) {
            if (options.exists("feeRate")) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Cannot specify both conf_target and feeRate");
            }
            coinControl.m_confirm_target = ParseConfirmTarget(options["conf_target"]);
        }
        if (options.exists("estimate_mode")) {
            if (options.exists("feeRate")) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Cannot specify both estimate_mode and feeRate");
            }
            if (!FeeModeFromString(options["estimate_mode"].get_str(), coinControl.m_fee_mode)) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid estimate_mode parameter");
            }
        }
      }
    }

    // parse hex string from parameter
    CMutableTransaction tx;
    bool try_witness = request.params[2].isNull() ? true : request.params[2].get_bool();
    bool try_no_witness = request.params[2].isNull() ? true : !request.params[2].get_bool();
    if (!DecodeHexTx(tx, request.params[0].get_str(), try_no_witness, try_witness)) {
        throw JSONRPCError(RPC_DESERIALIZATION_ERROR, "TX decode failed");
    }

    if (tx.vout.size() == 0)
        throw JSONRPCError(RPC_INVALID_PARAMETER, "TX must have at least one output");

    if (changePosition != -1 && (changePosition < 0 || (unsigned int)changePosition > tx.vout.size()))
        throw JSONRPCError(RPC_INVALID_PARAMETER, "changePosition out of bounds");

    for (unsigned int idx = 0; idx < subtractFeeFromOutputs.size(); idx++) {
        int pos = subtractFeeFromOutputs[idx].get_int();
        if (setSubtractFeeFromOutputs.count(pos))
            throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("Invalid parameter, duplicated position: %d", pos));
        if (pos < 0)
            throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("Invalid parameter, negative position: %d", pos));
        if (pos >= int(tx.vout.size()))
            throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("Invalid parameter, position too large: %d", pos));
        setSubtractFeeFromOutputs.insert(pos);
    }

    CAmount nFeeOut;
    std::string strFailReason;

    if (!pwallet->FundTransaction(tx, nFeeOut, changePosition, strFailReason, lockUnspents, setSubtractFeeFromOutputs, coinControl)) {
        throw JSONRPCError(RPC_WALLET_ERROR, strFailReason);
    }

    UniValue result(UniValue::VOBJ);
    result.pushKV("hex", EncodeHexTx(tx));
    result.pushKV("changepos", changePosition);
    result.pushKV("fee", ValueFromAmount(nFeeOut));

    return result;
}

UniValue signrawtransactionwithwallet(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }

    if (request.fHelp || request.params.size() < 1 || request.params.size() > 3)
        throw std::runtime_error(
            "signrawtransactionwithwallet \"hexstring\" ( [{\"txid\":\"id\",\"vout\":n,\"scriptPubKey\":\"hex\",\"redeemScript\":\"hex\"},...] sighashtype )\n"
            "\nSign inputs for raw transaction (serialized, hex-encoded).\n"
            "The second optional argument (may be null) is an array of previous transaction outputs that\n"
            "this transaction depends on but may not yet be in the block chain.\n"
            + HelpRequiringPassphrase(pwallet) + "\n"

            "\nArguments:\n"
            "1. \"hexstring\"                      (string, required) The transaction hex string\n"
            "2. \"prevtxs\"                        (string, optional) An json array of previous dependent transaction outputs\n"
            "     [                              (json array of json objects, or 'null' if none provided)\n"
            "       {\n"
            "         \"txid\":\"id\",               (string, required) The transaction id\n"
            "         \"vout\":n,                  (numeric, required) The output number\n"
            "         \"scriptPubKey\": \"hex\",     (string, required) script key\n"
            "         \"redeemScript\": \"hex\",     (string, required for P2SH or P2WSH) redeem script\n"
            "         \"amount\": value            (numeric, required) The amount spent\n"
            "       }\n"
            "       ,...\n"
            "    ]\n"
            "3. \"sighashtype\"                    (string, optional, default=ALL) The signature hash type. Must be one of\n"
            "       \"ALL\"\n"
            "       \"NONE\"\n"
            "       \"SINGLE\"\n"
            "       \"ALL|ANYONECANPAY\"\n"
            "       \"NONE|ANYONECANPAY\"\n"
            "       \"SINGLE|ANYONECANPAY\"\n"

            "\nResult:\n"
            "{\n"
            "  \"hex\" : \"value\",                  (string) The hex-encoded raw transaction with signature(s)\n"
            "  \"complete\" : true|false,          (boolean) If the transaction has a complete set of signatures\n"
            "  \"errors\" : [                      (json array of objects) Script verification errors (if there are any)\n"
            "    {\n"
            "      \"txid\" : \"hash\",              (string) The hash of the referenced, previous transaction\n"
            "      \"vout\" : n,                   (numeric) The index of the output to spent and used as input\n"
            "      \"scriptSig\" : \"hex\",          (string) The hex-encoded signature script\n"
            "      \"sequence\" : n,               (numeric) Script sequence number\n"
            "      \"error\" : \"text\"              (string) Verification or signing error related to the input\n"
            "    }\n"
            "    ,...\n"
            "  ]\n"
            "}\n"

            "\nExamples:\n"
            + HelpExampleCli("signrawtransactionwithwallet", "\"myhex\"")
            + HelpExampleRpc("signrawtransactionwithwallet", "\"myhex\"")
        );

    RPCTypeCheck(request.params, {UniValue::VSTR, UniValue::VARR, UniValue::VSTR}, true);

    CMutableTransaction mtx;
    if (!DecodeHexTx(mtx, request.params[0].get_str(), true)) {
        throw JSONRPCError(RPC_DESERIALIZATION_ERROR, "TX decode failed");
    }

    // Sign the transaction
    LOCK2(cs_main, pwallet->cs_wallet);
    return SignTransaction(mtx, request.params[1], pwallet, false, request.params[2]);
}

UniValue bumpfee(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);

    if (!EnsureWalletIsAvailable(pwallet, request.fHelp))
        return NullUniValue;

    if (request.fHelp || request.params.size() < 1 || request.params.size() > 2) {
        throw std::runtime_error(
            "bumpfee \"txid\" ( options ) \n"
            "\nBumps the fee of an opt-in-RBF transaction T, replacing it with a new transaction B.\n"
            "An opt-in RBF transaction with the given txid must be in the wallet.\n"
            "The command will pay the additional fee by decreasing (or perhaps removing) its change output.\n"
            "If the change output is not big enough to cover the increased fee, the command will currently fail\n"
            "instead of adding new inputs to compensate. (A future implementation could improve this.)\n"
            "The command will fail if the wallet or mempool contains a transaction that spends one of T's outputs.\n"
            "By default, the new fee will be calculated automatically using estimatesmartfee.\n"
            "The user can specify a confirmation target for estimatesmartfee.\n"
            "Alternatively, the user can specify totalFee, or use RPC settxfee to set a higher fee rate.\n"
            "At a minimum, the new fee rate must be high enough to pay an additional new relay fee (incrementalfee\n"
            "returned by getnetworkinfo) to enter the node's mempool.\n"
            "\nArguments:\n"
            "1. txid                  (string, required) The txid to be bumped\n"
            "2. options               (object, optional)\n"
            "   {\n"
            "     \"confTarget\"        (numeric, optional) Confirmation target (in blocks)\n"
            "     \"totalFee\"          (numeric, optional) Total fee (NOT feerate) to pay, in satoshis.\n"
            "                         In rare cases, the actual fee paid might be slightly higher than the specified\n"
            "                         totalFee if the tx change output has to be removed because it is too close to\n"
            "                         the dust threshold.\n"
            "     \"replaceable\"       (boolean, optional, default true) Whether the new transaction should still be\n"
            "                         marked bip-125 replaceable. If true, the sequence numbers in the transaction will\n"
            "                         be left unchanged from the original. If false, any input sequence numbers in the\n"
            "                         original transaction that were less than 0xfffffffe will be increased to 0xfffffffe\n"
            "                         so the new transaction will not be explicitly bip-125 replaceable (though it may\n"
            "                         still be replaceable in practice, for example if it has unconfirmed ancestors which\n"
            "                         are replaceable).\n"
            "     \"estimate_mode\"     (string, optional, default=UNSET) The fee estimate mode, must be one of:\n"
            "         \"UNSET\"\n"
            "         \"ECONOMICAL\"\n"
            "         \"CONSERVATIVE\"\n"
            "   }\n"
            "\nResult:\n"
            "{\n"
            "  \"txid\":    \"value\",   (string)  The id of the new transaction\n"
            "  \"origfee\":  n,         (numeric) Fee of the replaced transaction\n"
            "  \"fee\":      n,         (numeric) Fee of the new transaction\n"
            "  \"errors\":  [ str... ] (json array of strings) Errors encountered during processing (may be empty)\n"
            "}\n"
            "\nExamples:\n"
            "\nBump the fee, get the new transaction\'s txid\n" +
            HelpExampleCli("bumpfee", "<txid>"));
    }

    RPCTypeCheck(request.params, {UniValue::VSTR, UniValue::VOBJ});
    uint256 hash;
    hash.SetHex(request.params[0].get_str());

    // optional parameters
    CAmount totalFee = 0;
    CCoinControl coin_control;
    coin_control.signalRbf = true;
    if (!request.params[1].isNull()) {
        UniValue options = request.params[1];
        RPCTypeCheckObj(options,
            {
                {"confTarget", UniValueType(UniValue::VNUM)},
                {"totalFee", UniValueType(UniValue::VNUM)},
                {"replaceable", UniValueType(UniValue::VBOOL)},
                {"estimate_mode", UniValueType(UniValue::VSTR)},
            },
            true, true);

        if (options.exists("confTarget") && options.exists("totalFee")) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, "confTarget and totalFee options should not both be set. Please provide either a confirmation target for fee estimation or an explicit total fee for the transaction.");
        } else if (options.exists("confTarget")) { // TODO: alias this to conf_target
            coin_control.m_confirm_target = ParseConfirmTarget(options["confTarget"]);
        } else if (options.exists("totalFee")) {
            totalFee = options["totalFee"].get_int64();
            if (totalFee <= 0) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("Invalid totalFee %s (must be greater than 0)", FormatMoney(totalFee)));
            }
        }

        if (options.exists("replaceable")) {
            coin_control.signalRbf = options["replaceable"].get_bool();
        }
        if (options.exists("estimate_mode")) {
            if (!FeeModeFromString(options["estimate_mode"].get_str(), coin_control.m_fee_mode)) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid estimate_mode parameter");
            }
        }
    }

    // Make sure the results are valid at least up to the most recent block
    // the user could have gotten from another RPC command prior to now
    pwallet->BlockUntilSyncedToCurrentChain();

    LOCK2(cs_main, pwallet->cs_wallet);
    EnsureWalletIsUnlocked(pwallet);


    std::vector<std::string> errors;
    CAmount old_fee;
    CAmount new_fee;
    CMutableTransaction mtx;
    feebumper::Result res = feebumper::CreateTransaction(pwallet, hash, coin_control, totalFee, errors, old_fee, new_fee, mtx);
    if (res != feebumper::Result::OK) {
        switch(res) {
            case feebumper::Result::INVALID_ADDRESS_OR_KEY:
                throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, errors[0]);
                break;
            case feebumper::Result::INVALID_REQUEST:
                throw JSONRPCError(RPC_INVALID_REQUEST, errors[0]);
                break;
            case feebumper::Result::INVALID_PARAMETER:
                throw JSONRPCError(RPC_INVALID_PARAMETER, errors[0]);
                break;
            case feebumper::Result::WALLET_ERROR:
                throw JSONRPCError(RPC_WALLET_ERROR, errors[0]);
                break;
            default:
                throw JSONRPCError(RPC_MISC_ERROR, errors[0]);
                break;
        }
    }

    // sign bumped transaction
    if (!feebumper::SignTransaction(pwallet, mtx)) {
        throw JSONRPCError(RPC_WALLET_ERROR, "Can't sign transaction.");
    }
    // commit the bumped transaction
    uint256 txid;
    if (feebumper::CommitTransaction(pwallet, hash, std::move(mtx), errors, txid) != feebumper::Result::OK) {
        throw JSONRPCError(RPC_WALLET_ERROR, errors[0]);
    }
    UniValue result(UniValue::VOBJ);
    result.pushKV("txid", txid.GetHex());
    result.pushKV("origfee", ValueFromAmount(old_fee));
    result.pushKV("fee", ValueFromAmount(new_fee));
    UniValue result_errors(UniValue::VARR);
    for (const std::string& error : errors) {
        result_errors.push_back(error);
    }
    result.pushKV("errors", result_errors);

    return result;
}

UniValue createwithdrawal(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }

    if (request.fHelp || request.params.size() != 5)
        throw std::runtime_error(
            "createwithdrawal \"address\" \"refundaddress\" amount fee mainchainfee\n"
            "\nWithdraw FreeBank coins to an eCash (L1) address. The withdrawal waits in a pool until a\n"
            "block producer bundles it; the bundle then needs L1 miners' ACKs before it pays out, so a payout\n"
            "takes many L1 blocks (see the lifecycle below).\n"
            + HelpRequiringPassphrase(pwallet) +
            "\nArguments:\n"
            "1. \"address\"            (string, required) The MAINCHAIN address to pay: P2PKH, P2SH, P2WPKH, P2WSH\n"
            "                           or P2TR of the L1 this node follows (e.g. 1.. 3.. bc1q.. bc1p.. on a\n"
            "                           main-family L1; m../n.. 2.. tb1q.. tb1p.. on a test family; bcrt1.. on\n"
            "                           regtest). A FreeBank (sidechain) address is refused.\n"
            "2. \"refundaddress\"      (string, required) Legacy (P2PKH) FreeBank address of THIS wallet for refunds\n"
            "                           (the refund is signed with its key): getnewaddress \"\" legacy\n"
            "3. \"amount\"             (numeric or string, required) The amount in " + CURRENCY_UNIT + " the mainchain address receives. eg 0.1\n"
            "                           Must be above the mainchain dust threshold for the address type.\n"
            "4. \"fee\"                (numeric or string, required) The amount in " + CURRENCY_UNIT + " to be subtracted for fees. eg 0.1\n"
            "5. \"mainchainfee\"       (numeric or string, required) The amount in " + CURRENCY_UNIT + " to be subtracted for fees on the mainchain. eg 0.1\n"
            "\nResult:\n"
            "{\n"
            "  \"txid\" : \"hex\",          (string) The transaction id.\n"
            "  \"destination\" : \"str\",   (string) The mainchain address, normalized\n"
            "  \"scriptpubkey\" : \"hex\",  (string) The mainchain payout script\n"
            "  \"id\" : \"hex\"             (string) The withdrawal ID, for getwithdrawal and createwithdrawalrefundrequest\n"
            "}\n"
            + std::string(
            "\nLifecycle of a withdrawal (check each step with getwithdrawal \"id\"):\n"
            "  1. createwithdrawal: amount + mainchainfee (the withdrawal) and fee (this transaction's FreeBank\n"
            "     fee) leave the wallet at once. Status \"Unspent\" once the transaction is in a FreeBank block.\n"
            "  2. A block producer bundles the Unspent withdrawals once at least -minwithdrawal of them wait (its\n"
            "     policy; default " + std::to_string(DEFAULT_MIN_WITHDRAWAL_CREATE_BUNDLE) + "), no bundle is pending, and " + std::to_string(WITHDRAWAL_BUNDLE_FAIL_WAIT_PERIOD) + " FreeBank blocks have passed since a failed\n"
            "     one. Status \"Pending - in WithdrawalBundle\" (see getwithdrawalbundle).\n"
            "  3. The node hands the bundle to the enforcer, which proposes it on L1 (M3); L1 miners ACK it. It\n"
            "     pays out (M6) once it has the L1's BIP300 threshold of ACKs (mainnet: 13,150 within 26,300\n"
            "     blocks; test networks use far fewer). Status \"Spent\" = paid on L1.\n"
            "  4. If the bundle fails instead, its withdrawals go back to \"Unspent\" and are bundled again.\n"
            "  While a withdrawal is \"Unspent\" (not yet in a bundle) createwithdrawalrefundrequest \"id\" (or\n"
            "  refundallwithdrawals) returns amount + mainchainfee to its refundaddress.\n"            ) +
            "\nExamples:\n"
            + HelpExampleCli("createwithdrawal", "\"bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq\" \"XrefundLegacyAddress\" 0.3 0.1 0.1")
            + HelpExampleRpc("createwithdrawal", "\"bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq\", \"XrefundLegacyAddress\", 0.3, 0.1, 0.1")
        );

    ObserveSafeMode();

    // The user gives the real L1 address; store the carrier string the frozen
    // consensus decoder maps to the same L1 script (mainchainaddress.h).
    CScript scriptL1;
    std::string strParseError;
    if (!ParseMainchainAddress(request.params[0].get_str(), scriptL1, strParseError)) {
        throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Invalid mainchain address: " + strParseError);
    }
    const std::string strCarrier = EncodeMainchainCarrier(scriptL1);
    if (strCarrier.empty()) {
        throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Mainchain address type not supported for withdrawal");
    }

    CTxDestination refundDest = DecodeDestination(request.params[1].get_str(), false /*fMainchainAddress */);
    if (!IsValidDestination(refundDest)) {
        throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Invalid refund address");
    }

    // Amount
    CAmount nAmount = AmountFromValue(request.params[2]);
    if (nAmount <= 0)
        throw JSONRPCError(RPC_TYPE_ERROR, "Invalid amount for send");

    // Fee
    CAmount nFee = AmountFromValue(request.params[3]);
    if (nFee <= 0)
        throw JSONRPCError(RPC_TYPE_ERROR, "Invalid amount for fee");

    // Mainchain fee
    CAmount nMainchainFee = AmountFromValue(request.params[4]);
    if (nMainchainFee <= 0)
        throw JSONRPCError(RPC_TYPE_ERROR, "Invalid amount for mainchain fee");

    // Make sure the results are valid at least up to the most recent block
    // the user could have gotten from another RPC command prior to now
    pwallet->BlockUntilSyncedToCurrentChain();

    LOCK2(cs_main, pwallet->cs_wallet);

    EnsureWalletIsUnlocked(pwallet);

    std::string strFail = "";
    uint256 txid;
    uint256 wtid;
    if (!pwallet->CreateWithdrawal(nAmount, nFee, nMainchainFee, strCarrier, request.params[1].get_str(), strFail, txid, wtid)) {
        throw JSONRPCError(RPC_MISC_ERROR, strFail);
    }

    // Cache user's withdrawal ID
    bmmCache.CacheWithdrawalID(wtid);

    UniValue response(UniValue::VOBJ);
    response.pushKV("txid", txid.ToString());
    response.pushKV("destination", EncodeMainchainAddress(scriptL1));
    response.pushKV("scriptpubkey", HexStr(scriptL1.begin(), scriptL1.end()));
    response.pushKV("id", wtid.ToString());
    return response;
}

UniValue createwithdrawalrefundrequest(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }

    if (request.fHelp || request.params.size() != 1)
        throw std::runtime_error(
            "createwithdrawalrefundrequest \"id\"\n"
            "\nCancel a withdrawal that is still \"Unspent\" (not yet in a bundle; see getwithdrawal) and get its\n"
            "amount + mainchain fee back. The request is signed with the key of the withdrawal's refundaddress, so\n"
            "that key must be in this wallet. The block that includes the request pays the refund to the\n"
            "refundaddress (a coinbase output) and marks the withdrawal \"Spent\". A withdrawal already in a\n"
            "bundle cannot be refunded; if that bundle fails it becomes \"Unspent\" again.\n"
            + HelpRequiringPassphrase(pwallet) +
            "\nArguments:\n"
            "1. \"id\"        (string, required) The withdrawal ID (createwithdrawal's \"id\", or listmywithdrawals).\n"
            "\nResult:\n"
            "{\n"
            "  \"txid\" : \"hex\"    (string) The refund request transaction id.\n"
            "}\n"
            "\nExamples:\n"
            + HelpExampleCli("createwithdrawalrefundrequest", "\"bd63ef0e581c53ec261fea45436c171033a313d6c3a4bcac435da0b8a353249a\"")
            + HelpExampleRpc("createwithdrawalrefundrequest", "\"bd63ef0e581c53ec261fea45436c171033a313d6c3a4bcac435da0b8a353249a\"")
        );

    ObserveSafeMode();

    uint256 wtID = uint256S(request.params[0].get_str());
    if (wtID.IsNull()) {
        throw JSONRPCError(RPC_MISC_ERROR, "Invalid withdrawal ID!");
    }

    // Get withdrawal
    SidechainWithdrawal wt;
    if (!psidechaintree->GetWithdrawal(wtID, wt)) {
        throw JSONRPCError(RPC_MISC_ERROR, "Specified withdrawal not found!");
    }

    // Check status
    if (wt.status != WITHDRAWAL_UNSPENT) {
        throw JSONRPCError(RPC_MISC_ERROR, "Withdrawal is already spent or in a bundle!");
    }

    // Get refund address
    CTxDestination dest = DecodeDestination(wt.strRefundDestination);
    if (!IsValidDestination(dest)) {
        throw JSONRPCError(RPC_MISC_ERROR, "Withdrawal has invalid refund address!");
    }

    // Double checking that the destination is for a KeyID
    const CKeyID* id = boost::get<CKeyID>(&dest);
    if (!id) {
        throw JSONRPCError(RPC_MISC_ERROR, "Withdrawal has non P2PKH destination!");
    }

    // Make sure the results are valid at least up to the most recent block
    // the user could have gotten from another RPC command prior to now
    pwallet->BlockUntilSyncedToCurrentChain();

    LOCK2(cs_main, pwallet->cs_wallet);

    EnsureWalletIsUnlocked(pwallet);

    // Get private key for refund destination from wallet
    CKey privKey;
    if (!pwallet->GetKey(*id, privKey)) {
        throw JSONRPCError(RPC_MISC_ERROR, "Private key for refund address not found in wallet!");
    }

    // Get refund message hash
    uint256 hashMessage = GetWithdrawalRefundMessageHash(wtID);

    // Sign refund message hash
    std::vector<unsigned char> vchSig;
    if (!privKey.SignCompact(hashMessage, vchSig)) {
        throw JSONRPCError(RPC_MISC_ERROR, "Failed to sign!");
    }

    std::string strFail = "";
    uint256 txid;
    if (!pwallet->CreateWithdrawalRefundRequest(wtID, vchSig, strFail, txid)) {
        throw JSONRPCError(RPC_MISC_ERROR, strFail);
    }

    UniValue response(UniValue::VOBJ);
    response.pushKV("txid", txid.ToString());
    return response;
}

UniValue refundallwithdrawals(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }

    if (request.fHelp || request.params.size())
        throw std::runtime_error(
            "refundallwithdrawals\n"
            "\nCreate a refund request (see createwithdrawalrefundrequest) for every withdrawal in this node's\n"
            "listmywithdrawals that is still \"Unspent\"; the others are skipped.\n"
            + HelpRequiringPassphrase(pwallet) +
            "\nResult:\n"
            "[\n"
            "  { \"txid\" : \"hex\" },  (object) one refund request transaction per refunded withdrawal\n"
            "  ...\n"
            "]\n"
            "\nExamples:\n"
            + HelpExampleCli("refundallwithdrawals", "")
            + HelpExampleRpc("refundallwithdrawals", "")
        );

    ObserveSafeMode();

    UniValue result(UniValue::VARR);
    std::set<uint256> setWithdrawalID = bmmCache.GetCachedWithdrawalID();
    for (const uint256& wtID : setWithdrawalID) {
        if (wtID.IsNull()) {
            throw JSONRPCError(RPC_MISC_ERROR, "Invalid withdrawal ID!");
        }

        // Get withdrawal
        SidechainWithdrawal wt;
        if (!psidechaintree->GetWithdrawal(wtID, wt)) {
            continue;
        }

        // Check status
        if (wt.status != WITHDRAWAL_UNSPENT) {
            continue;
        }

        // Get refund address
        CTxDestination dest = DecodeDestination(wt.strRefundDestination);
        if (!IsValidDestination(dest)) {
            throw JSONRPCError(RPC_MISC_ERROR, "Withdrawal has invalid refund address!");
        }

        // Double checking that the destination is for a KeyID
        const CKeyID* id = boost::get<CKeyID>(&dest);
        if (!id) {
            throw JSONRPCError(RPC_MISC_ERROR, "Withdrawal has non P2PKH destination!");
        }

        // Make sure the results are valid at least up to the most recent block
        // the user could have gotten from another RPC command prior to now
        pwallet->BlockUntilSyncedToCurrentChain();

        LOCK2(cs_main, pwallet->cs_wallet);

        EnsureWalletIsUnlocked(pwallet);

        // Get private key for refund destination from wallet
        CKey privKey;
        if (!pwallet->GetKey(*id, privKey)) {
            throw JSONRPCError(RPC_MISC_ERROR, "Private key for refund address not found in wallet!");
        }

        // Get refund message hash
        uint256 hashMessage = GetWithdrawalRefundMessageHash(wtID);

        // Sign refund message hash
        std::vector<unsigned char> vchSig;
        if (!privKey.SignCompact(hashMessage, vchSig)) {
            throw JSONRPCError(RPC_MISC_ERROR, "Failed to sign!");
        }

        std::string strFail = "";
        uint256 txid;
        if (!pwallet->CreateWithdrawalRefundRequest(wtID, vchSig, strFail, txid)) {
            throw JSONRPCError(RPC_MISC_ERROR, strFail);
        }

        UniValue obj(UniValue::VOBJ);
        obj.pushKV("txid", txid.ToString());
        result.push_back(obj);
    }

    return result;
}

UniValue issuebill(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }

    if (request.fHelp || request.params.size() < 4 || request.params.size() > 7)
        throw std::runtime_error(
            "issuebill\n"
            HELP_ROLE_BILL
            "\nArguments:\n"
            "1. \"body\"            (string, required) hex of the encrypted bill body\n"
            "2. \"face_mg\"         (numeric, required) the face in mg of gold, a whole number (v1.1.1; v1.1.0 read\n"
            "                     an 8-decimal amount here, x1e8)\n"
            "3. \"escrow\"          (numeric or string, required) escrow bond in sECX. It is also the least the drawee\n"
            "                     repays: retiring pays the holder the face at the reference's 30-day high ask or the\n"
            "                     bond, whichever is more, so a bond above the face is not returned (D-2026-11-11-2)\n"
            "4. \"maturityheight\"  (numeric, required) sidechain height the bill matures at\n"
            "5. \"graceblocks\"     (numeric, optional) grace period, default 1008\n"
            "6. \"fee\"             (numeric or string, optional) default 0.001\n"
            "7. \"ref_house\"       (numeric, required for now as the last argument) the reference house: while the\n"
            "                     bill is privately held, the drawee repays in sECX at this house's highest ask of\n"
            "                     the last 30 days (Gold B). It must have posted a rate.\n"
            "\nIssue (draw + accept) a bill of exchange. v1 single-wallet handshake:\n"
            "this wallet plays drawer, acceptor and initial holder with fresh keys.\n"
            + HelpRequiringPassphrase(pwallet) +
            "\nExamples:\n"
            + HelpExampleCli("issuebill", "\"deadbeef\" 10000000 7.5 500")
            + HelpExampleRpc("issuebill", "\"deadbeef\" 10000000 7.5 500")
        );

    ObserveSafeMode();

    std::string strBody = request.params[0].get_str();
    if (!IsHex(strBody))
        throw JSONRPCError(RPC_MISC_ERROR, "Invalid body (need hex)");
    std::vector<unsigned char> vchBody = ParseHex(strBody);

    const CAmount nAmount = MgFromValue(request.params[1], "face_mg");
    CAmount nEscrow = AmountFromValue(request.params[2]);
    int nMaturityHeight = request.params[3].get_int();
    if (nMaturityHeight <= 0)
        throw JSONRPCError(RPC_MISC_ERROR, "Invalid maturity height");

    uint32_t nGraceBlocks = DEFAULT_BILL_GRACE_BLOCKS;
    if (request.params.size() >= 5)
        nGraceBlocks = request.params[4].get_int();

    CAmount nFee = 100000;
    if (request.params.size() >= 6)
        nFee = AmountFromValue(request.params[5]);
    if (request.params.size() < 7 || request.params[6].get_int() <= 0)
        throw JSONRPCError(RPC_INVALID_PARAMETER, "ref_house is required: the house whose 30-day highest ask the bill repays at (Gold B)");
    const uint32_t nRefHouseID = (uint32_t)request.params[6].get_int();

    EnsureWalletIsUnlocked(pwallet);
    pwallet->BlockUntilSyncedToCurrentChain();

    LOCK2(cs_main, pwallet->cs_wallet);

    CTransactionRef tx;
    std::string strFail = "";
    if (!pwallet->IssueBill(tx, strFail, vchBody, nAmount, nEscrow, nMaturityHeight, nGraceBlocks, nFee, nRefHouseID)) {
        LogPrintf("%s: %s\n", __func__, strFail);
        throw JSONRPCError(RPC_MISC_ERROR, strFail);
    }

    UniValue response(UniValue::VOBJ);
    response.pushKV("txid", tx->GetHash().ToString());
    response.pushKV("bill_id", BillIDFromBody(vchBody).ToString());
    // From the family rules' switch the acceptance names its last valid height (the wallet signs the next block + 144).
    BillIssue issue;
    if (DecodeBillPayload(tx->vchBillPayload, issue) && issue.nExpiryHeight != 0)
        response.pushKV("expiry_height", (int64_t)issue.nExpiryHeight);
    return response;
}

UniValue endorsebill(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }

    if (request.fHelp || request.params.size() < 2 || request.params.size() > 3)
        throw std::runtime_error(
            "endorsebill\n"
            "\nArguments:\n"
            "1. \"id\"        (numeric, required) the bill ID number\n"
            "2. \"topubkey\"  (string, required) endorsee pubkey (33-byte compressed hex)\n"
            "3. \"fee\"       (numeric or string, optional) default 0.001\n"
            "\nEndorse (transfer) a bill of exchange to a new holder.\n"
            + HelpRequiringPassphrase(pwallet) +
            "\nExamples:\n"
            + HelpExampleCli("endorsebill", "1 \"02...\"")
            + HelpExampleRpc("endorsebill", "1 \"02...\"")
        );

    ObserveSafeMode();

    const uint32_t nBillID = request.params[0].get_int();

    std::string strPubKey = request.params[1].get_str();
    if (!IsHex(strPubKey))
        throw JSONRPCError(RPC_MISC_ERROR, "Invalid endorsee pubkey (need hex)");
    std::vector<unsigned char> vchToPubKey = ParseHex(strPubKey);

    CAmount nFee = 100000;
    if (request.params.size() >= 3)
        nFee = AmountFromValue(request.params[2]);

    EnsureWalletIsUnlocked(pwallet);
    pwallet->BlockUntilSyncedToCurrentChain();

    LOCK2(cs_main, pwallet->cs_wallet);

    uint256 txid;
    std::string strFail = "";
    if (!pwallet->EndorseBill(strFail, txid, nBillID, vchToPubKey, nFee)) {
        LogPrintf("%s: %s\n", __func__, strFail);
        throw JSONRPCError(RPC_MISC_ERROR, strFail);
    }

    UniValue response(UniValue::VOBJ);
    response.pushKV("txid", txid.ToString());
    return response;
}



UniValue mintnote(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp))
        return NullUniValue;

    if (request.fHelp || request.params.size() < 2 || request.params.size() > 4)
        throw std::runtime_error(
            "mintnote\n"
            HELP_ROLE_HOUSE
            "\nArguments:\n"
            "1. \"id\"     (numeric, required) the house ID number\n"
            "2. \"units\"  (numeric, required) note units to mint, mg of gold (1 unit = 1 mg)\n"
            "3. \"fee\"    (numeric or string, optional) default 0.001\n"
            "4. \"address\" (string, optional) the holder's FreeBank P2PKH address (a member, for a members-only\n"
            "               house); default a fresh key of this wallet, or a members-only house's own redemption key\n"
            "\nMint house notes to a fresh holder key. House M-of-N authorized. Needs a rate posted within 24 h; notes plus\n"
            "deposits stay within the ramped escrow capacity and notes within the till cap, both less the notes owed by\n"
            "open swaps (gethousecapital: capital_cap_mg, till_cap_mg, pending_swaps_mg).\n"
            + HelpRequiringPassphrase(pwallet) +
            "\nExamples:\n"
            + HelpExampleCli("mintnote", "1 100000")
            + HelpExampleRpc("mintnote", "1 100000")
        );

    ObserveSafeMode();
    const uint32_t nHouseID = request.params[0].get_int();
    const uint64_t nUnits = request.params[1].get_int64();
    CAmount nFee = 100000;
    if (request.params.size() >= 3 && !request.params[2].isNull()) nFee = AmountFromValue(request.params[2]);
    CScript scriptRecipient;
    if (request.params.size() >= 4 && !request.params[3].get_str().empty()) {
        CTxDestination dest = DecodeDestination(request.params[3].get_str());
        if (!boost::get<CKeyID>(&dest))
            throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "The holder must be a FreeBank P2PKH address");
        scriptRecipient = GetScriptForDestination(dest);
    }

    EnsureWalletIsUnlocked(pwallet);
    pwallet->BlockUntilSyncedToCurrentChain();
    LOCK2(cs_main, pwallet->cs_wallet);

    uint256 txid;
    std::string strFail = "";
    if (!pwallet->MintNote(strFail, txid, nHouseID, nUnits, nFee, scriptRecipient)) {
        LogPrintf("%s: %s\n", __func__, strFail);
        throw JSONRPCError(RPC_MISC_ERROR, strFail);
    }
    UniValue response(UniValue::VOBJ);
    response.pushKV("txid", txid.ToString());
    return response;
}

/** An optional "fromaddress" (a P2PKH holder of this wallet's notes) at params[n]. */
static bool ParseFromAddress(const JSONRPCRequest& request, size_t n, CKeyID& keyFrom)
{
    if (request.params.size() <= n || request.params[n].isNull() || request.params[n].get_str().empty())
        return false;
    const CTxDestination dest = DecodeDestination(request.params[n].get_str());
    const CKeyID* pKey = boost::get<CKeyID>(&dest);
    if (!pKey)
        throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "fromaddress must be a legacy (P2PKH) address");
    keyFrom = *pKey;
    return true;
}

UniValue locknotes(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp))
        return NullUniValue;

    if (request.fHelp || request.params.size() < 2 || request.params.size() > 4)
        throw std::runtime_error(
            "locknotes \"id\" units ( fee \"fromaddress\" )\n"
            "\nRecord a mint of the house's Chaumian tokens on-chain (v0.2.20, NOTE_OP_LOCK): lock this wallet's\n"
            "undemanded notes of the house as the tokens' backing. Change returns to the same holder. Needs the\n"
            "notes' key and the house's approver keys in this wallet (both sign). Refused for a members-only house\n"
            "and while the house is suspended or insolvent.\n"
            "\nArguments:\n"
            "1. \"id\"     (numeric, required) the house ID number\n"
            "2. \"units\"  (numeric, required) note units to lock as token backing\n"
            "3. \"fee\"    (numeric or string, optional) default 0.001\n"
            "4. \"fromaddress\" (string, optional) lock only this holder's notes (a P2PKH address of this wallet);\n"
            "               change returns to it\n"
            "\nResult:\n"
            "{ \"txid\": \"hex\" }\n"
            + HelpRequiringPassphrase(pwallet) +
            "\nExamples:\n"
            + HelpExampleCli("locknotes", "1 50000")
            + HelpExampleRpc("locknotes", "1, 50000")
        );

    ObserveSafeMode();
    const uint32_t nHouseID = request.params[0].get_int();
    const uint64_t nUnits = request.params[1].get_int64();
    CAmount nFee = 100000;
    if (request.params.size() >= 3 && !request.params[2].isNull()) nFee = AmountFromValue(request.params[2]);

    EnsureWalletIsUnlocked(pwallet);
    pwallet->BlockUntilSyncedToCurrentChain();
    LOCK2(cs_main, pwallet->cs_wallet);

    uint256 txid;
    std::string strFail = "";
    CKeyID keyFrom;
    const bool fFrom = ParseFromAddress(request, 3, keyFrom);
    if (!pwallet->LockNotes(strFail, txid, nHouseID, nUnits, nFee, nullptr, fFrom ? &keyFrom : nullptr)) {
        LogPrintf("%s: %s\n", __func__, strFail);
        throw JSONRPCError(RPC_MISC_ERROR, strFail);
    }
    UniValue response(UniValue::VOBJ);
    response.pushKV("txid", txid.ToString());
    return response;
}

UniValue createnotelock(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp))
        return NullUniValue;

    if (request.fHelp || request.params.size() < 2 || request.params.size() > 4)
        throw std::runtime_error(
            "createnotelock \"id\" units ( fee \"fromaddress\" )\n"
            "\nOne-step lock, the customer's half (v0.2.21): build and sign a lock of this wallet's undemanded notes of\n"
            "the house as backing for the house's tokens, without the house's approval, and send nothing. Give the\n"
            "hex to the house: it checks it and adds its partners' signatures (approvenotelock), then sends it\n"
            "(sendrawtransaction). This wallet pays the fee; change comes back to the same holder. The fee coins are\n"
            "held back from this wallet's other spends until a restart. Refused for a members-only house and while\n"
            "the house is suspended or insolvent.\n"
            "\nArguments:\n"
            "1. \"id\"     (numeric, required) the house ID number\n"
            "2. \"units\"  (numeric, required) note units to lock as token backing\n"
            "3. \"fee\"    (numeric or string, optional) default 0.001\n"
            "4. \"fromaddress\" (string, optional) lock only this holder's notes; change returns to it\n"
            "\nResult:\n"
            "{ \"hex\": \"hex\", \"house\": n, \"units\": n }\n"
            + HelpRequiringPassphrase(pwallet) +
            "\nExamples:\n"
            + HelpExampleCli("createnotelock", "1 50000")
            + HelpExampleRpc("createnotelock", "1, 50000")
        );

    ObserveSafeMode();
    const uint32_t nHouseID = request.params[0].get_int();
    const uint64_t nUnits = request.params[1].get_int64();
    CAmount nFee = 100000;
    if (request.params.size() >= 3 && !request.params[2].isNull()) nFee = AmountFromValue(request.params[2]);

    EnsureWalletIsUnlocked(pwallet);
    pwallet->BlockUntilSyncedToCurrentChain();
    LOCK2(cs_main, pwallet->cs_wallet);

    uint256 txid;
    CMutableTransaction mtx;
    std::string strFail = "";
    CKeyID keyFrom;
    const bool fFrom = ParseFromAddress(request, 3, keyFrom);
    if (!pwallet->LockNotes(strFail, txid, nHouseID, nUnits, nFee, &mtx, fFrom ? &keyFrom : nullptr)) {
        LogPrintf("%s: %s\n", __func__, strFail);
        throw JSONRPCError(RPC_MISC_ERROR, strFail);
    }
    UniValue response(UniValue::VOBJ);
    response.pushKV("hex", EncodeHexTx(mtx));
    response.pushKV("house", (int64_t)nHouseID);
    response.pushKV("units", (int64_t)nUnits);
    return response;
}

UniValue approvenotelock(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp))
        return NullUniValue;

    if (request.fHelp || request.params.size() != 1)
        throw std::runtime_error(
            "approvenotelock \"hex\"\n"
            "\nOne-step lock, the house's half (v0.2.21): check a customer's lock (createnotelock) and add the house's\n"
            "partners' signatures from this wallet's keys. The customer's signature must cover the lock as given.\n"
            "Nothing is sent: send the returned hex with sendrawtransaction, and issue tokens for \"units\" once it\n"
            "is accepted. Refused for a members-only house, while the house is suspended or insolvent, and while\n"
            "another house-state op of the house is in the mempool.\n"
            "\nArguments:\n"
            "1. \"hex\"    (string, required) the customer's lock\n"
            "\nResult:\n"
            "{ \"hex\": \"hex\", \"txid\": \"hex\", \"house\": n, \"units\": n, \"holder\": \"address\" }\n"
            + HelpRequiringPassphrase(pwallet) +
            "\nExamples:\n"
            + HelpExampleCli("approvenotelock", "\"0d000000...\"")
            + HelpExampleRpc("approvenotelock", "\"0d000000...\"")
        );

    ObserveSafeMode();
    CMutableTransaction mtx;
    if (!DecodeHexTx(mtx, request.params[0].get_str(), true))
        throw JSONRPCError(RPC_DESERIALIZATION_ERROR, "TX decode failed");

    EnsureWalletIsUnlocked(pwallet);
    pwallet->BlockUntilSyncedToCurrentChain();

    NoteLock lock;
    std::string strFail = "";
    if (!pwallet->ApproveNoteLock(strFail, mtx, lock)) {
        LogPrintf("%s: %s\n", __func__, strFail);
        throw JSONRPCError(RPC_MISC_ERROR, strFail);
    }
    UniValue response(UniValue::VOBJ);
    response.pushKV("hex", EncodeHexTx(mtx));
    response.pushKV("txid", mtx.GetHash().GetHex());
    response.pushKV("house", (int64_t)lock.nHouseID);
    response.pushKV("units", (int64_t)lock.nUnits);
    response.pushKV("holder", EncodeDestination(CPubKey(lock.vchHolderPubKey).GetID()));
    return response;
}

// Token holders' claim at a failed house (token.h; gateway docs/freebank/TOKEN_CLAIM_DESIGN.md)

static uint64_t ParseTokenKeysetID(const UniValue& v)
{
    const std::string str = v.get_str();
    if (str.size() != 16 || !IsHex(str))
        throw JSONRPCError(RPC_INVALID_PARAMETER, "A keyset id is 16 hex characters");
    return std::stoull(str, nullptr, 16);
}

static uint8_t ParseTokenAmountExp(const UniValue& v)
{
    const int64_t n = v.get_int64();
    if (n <= 0 || (n & (n - 1)) != 0 || n > ((int64_t)1 << MAX_TOKEN_AMOUNT_EXP))
        throw JSONRPCError(RPC_INVALID_PARAMETER, "A token amount is a power of two, at most 2^50");
    uint8_t e = 0;
    while (((int64_t)1 << e) != n)
        e++;
    return e;
}

static std::vector<unsigned char> ParseTokenPoint(const UniValue& v, const char* name)
{
    const std::vector<unsigned char> b = ParseHex(v.get_str());
    if (b.size() != CPubKey::COMPRESSED_PUBLIC_KEY_SIZE || !CPubKey(b).IsFullyValid())
        throw JSONRPCError(RPC_INVALID_PARAMETER, std::string(name) + " must be a compressed point (33 bytes, hex)");
    return b;
}

/** A Y as a 33-byte 02-point or its 32-byte x (raw, as gettokenclaims lists it). */
static uint256 ParseTokenY(const UniValue& v)
{
    const std::vector<unsigned char> b = ParseHex(v.get_str());
    uint256 y;
    if (b.size() == 33 && b[0] == 0x02)
        memcpy(y.begin(), b.data() + 1, 32);
    else if (b.size() == 32)
        memcpy(y.begin(), b.data(), 32);
    else
        throw JSONRPCError(RPC_INVALID_PARAMETER, "A Y is a 02-prefixed point (33 bytes) or its x (32 bytes), hex");
    return y;
}

static CashuScalar ParseTokenScalar(const UniValue& v, const char* name)
{
    const std::vector<unsigned char> b = ParseHex(v.get_str());
    if (b.size() != 32)
        throw JSONRPCError(RPC_INVALID_PARAMETER, std::string(name) + " must be 32 bytes, hex");
    CashuScalar s;
    memcpy(s.data(), b.data(), 32);
    return s;
}

static CAmount ParseTokenFee(const JSONRPCRequest& request, size_t n)
{
    if (request.params.size() > n && !request.params[n].isNull())
        return AmountFromValue(request.params[n]);
    return 100000;
}

UniValue registertokenkeyset(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp))
        return NullUniValue;
    if (request.fHelp || request.params.size() < 3 || request.params.size() > 4)
        throw std::runtime_error(
            "registertokenkeyset \"id\" [{\"amount\":n,\"pubkey\":\"hex\"},...] \"postingpubkey\" ( fee )\n"
            "\nRecord the house's mint keyset on chain (v0.2.21): one public key per amount (powers of two), and the\n"
            "posting key that signs the mint's posts (posttokens). The house's partners sign: this wallet needs\n"
            "enough of their keys. Keys are unique on the chain. Needed before the house fails, for its tokens to\n"
            "be claimable.\n"
            "\nResult:\n"
            "{ \"txid\": \"hex\", \"keysetid\": \"hex\" (Cashu NUT-02) }\n"
            + HelpExampleCli("registertokenkeyset", "1 '[{\"amount\":1,\"pubkey\":\"02..\"}]' \"02..\"")
        );
    ObserveSafeMode();
    const uint32_t nHouseID = request.params[0].get_int();
    std::vector<TokenKey> vKey;
    for (const UniValue& k : request.params[1].get_array().getValues())
        vKey.emplace_back(ParseTokenAmountExp(find_value(k, "amount")), ParseTokenPoint(find_value(k, "pubkey"), "pubkey"));
    std::sort(vKey.begin(), vKey.end(), [](const TokenKey& a, const TokenKey& b) { return a.nExp < b.nExp; });
    const std::vector<unsigned char> vchPosting = ParseTokenPoint(request.params[2], "postingpubkey");
    const CAmount nFee = ParseTokenFee(request, 3);
    EnsureWalletIsUnlocked(pwallet);
    pwallet->BlockUntilSyncedToCurrentChain();
    uint256 txid;
    uint64_t nKeysetID = 0;
    std::string strFail;
    if (!pwallet->RegisterTokenKeyset(strFail, txid, nKeysetID, nHouseID, vKey, CPubKey(vchPosting), nFee))
        throw JSONRPCError(RPC_MISC_ERROR, strFail);
    UniValue ret(UniValue::VOBJ);
    ret.pushKV("txid", txid.ToString());
    ret.pushKV("keysetid", strprintf("%016x", nKeysetID));
    return ret;
}

UniValue posttokens(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp))
        return NullUniValue;
    if (request.fHelp || request.params.size() < 4 || request.params.size() > 5)
        throw std::runtime_error(
            "posttokens \"id\" \"keysetid\" [{\"B_\":\"hex\",\"amount\":n},...] [\"Y\",...] ( fee )\n"
            "\nThe mint's post (v0.2.21): blinded messages this keyset signed (B_, amount) and token Ys the mint\n"
            "marked spent. Signed with the keyset's posting key (in this wallet). A record already posted is\n"
            "ignored. Refused once the house is insolvent. At most 2,000 entries.\n"
            "\nResult:\n"
            "{ \"txid\": \"hex\" }\n"
            + HelpExampleCli("posttokens", "1 \"00ab..\" '[{\"B_\":\"02..\",\"amount\":8}]' '[\"02..\"]'")
        );
    ObserveSafeMode();
    const uint32_t nHouseID = request.params[0].get_int();
    const uint64_t nKeysetID = ParseTokenKeysetID(request.params[1]);
    std::vector<TokenIssued> vIssued;
    for (const UniValue& i : request.params[2].get_array().getValues()) {
        const int64_t n = find_value(i, "amount").get_int64();
        ParseTokenAmountExp(find_value(i, "amount"));
        vIssued.emplace_back(ParseTokenPoint(find_value(i, "B_"), "B_"), (uint64_t)n);
    }
    std::vector<uint256> vSpent;
    for (const UniValue& y : request.params[3].get_array().getValues())
        vSpent.push_back(ParseTokenY(y));
    const CAmount nFee = ParseTokenFee(request, 4);
    EnsureWalletIsUnlocked(pwallet);
    pwallet->BlockUntilSyncedToCurrentChain();
    uint256 txid;
    std::string strFail;
    if (!pwallet->PostTokens(strFail, txid, nHouseID, nKeysetID, vIssued, vSpent, nFee))
        throw JSONRPCError(RPC_MISC_ERROR, strFail);
    UniValue ret(UniValue::VOBJ);
    ret.pushKV("txid", txid.ToString());
    return ret;
}

/** claimtokens / signtokenclaims: proofs, payout address, fee bps and relayer address from params [1..4]. */
static void ParseTokenClaimTerms(const JSONRPCRequest& request, std::vector<TokenProofIn>& vProof, CScript& scriptPayout,
                                 uint16_t& nFeeBps, CScript& scriptRelayer)
{
    for (const UniValue& p : request.params[1].get_array().getValues()) {
        TokenProofIn in;
        // The chain's keyset id (16 hex); any other id (a CDK v2 id, say) is matched to a recorded keyset by its keys.
        const UniValue& vid = find_value(p, "id");
        const std::string strId = vid.isStr() ? vid.get_str() : "";
        in.nKeysetID = (strId.size() == 16 && IsHex(strId)) ? std::stoull(strId, nullptr, 16) : 0;
        ParseTokenAmountExp(find_value(p, "amount"));
        in.nAmount = (uint64_t)find_value(p, "amount").get_int64();
        const std::string strSecret = find_value(p, "secret").get_str();
        in.vchSecret.assign(strSecret.begin(), strSecret.end());
        in.C = CPubKey(ParseTokenPoint(find_value(p, "C"), "C"));
        const UniValue& dleq = find_value(p, "dleq");
        if (!dleq.isObject())
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Each proof needs its dleq (e, s, r)");
        in.e = ParseTokenScalar(find_value(dleq, "e"), "e");
        in.s = ParseTokenScalar(find_value(dleq, "s"), "s");
        in.r = ParseTokenScalar(find_value(dleq, "r"), "r");
        vProof.push_back(in);
    }
    const CTxDestination destPayout = DecodeDestination(request.params[2].get_str());
    if (!IsValidDestination(destPayout))
        throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Invalid payout address");
    scriptPayout = GetScriptForDestination(destPayout);
    nFeeBps = 0;
    if (request.params.size() >= 4 && !request.params[3].isNull()) {
        const int n = request.params[3].get_int();
        if (n < 0 || n > TOKEN_FEE_BPS_MAX)
            throw JSONRPCError(RPC_INVALID_PARAMETER, "feebps is 0 to 10000");
        nFeeBps = (uint16_t)n;
    }
    if (nFeeBps > 0) {
        if (request.params.size() < 5 || request.params[4].get_str().empty())
            throw JSONRPCError(RPC_INVALID_PARAMETER, "A relayer fee needs relayeraddress");
        const CTxDestination destRelayer = DecodeDestination(request.params[4].get_str());
        if (!IsValidDestination(destRelayer))
            throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Invalid relayer address");
        scriptRelayer = GetScriptForDestination(destRelayer);
    }
}

UniValue signtokenclaims(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp))
        return NullUniValue;
    if (request.fHelp || request.params.size() < 3 || request.params.size() > 5)
        throw std::runtime_error(
            "signtokenclaims \"id\" [proofs] \"payoutaddress\" ( feebps \"relayeraddress\" )\n"
            "\nA holder's half of a token claim (v0.2.21), as a phone does it: each Cashu proof signed with its blinding\n"
            "factor r over the payout terms. Sends nothing and needs no funds: hand the entries to any node to relay\n"
            "(relaytokenclaims). Whoever relays them can't change the payout. Proofs as in claimtokens.\n"
            "\nResult:\n"
            "{ \"entries\": [\"hex\",...] }\n"
            + HelpExampleCli("signtokenclaims", "1 '[...]' \"Xpayout...\" 100 \"Xrelayer...\"")
        );
    const uint32_t nHouseID = request.params[0].get_int();
    std::vector<TokenProofIn> vProof;
    CScript scriptPayout, scriptRelayer;
    uint16_t nFeeBps = 0;
    ParseTokenClaimTerms(request, vProof, scriptPayout, nFeeBps, scriptRelayer);
    std::vector<TokenClaimEntry> vEntry;
    std::string strFail;
    if (!pwallet->SignTokenClaims(strFail, nHouseID, vProof, scriptPayout, nFeeBps, scriptRelayer, vEntry))
        throw JSONRPCError(RPC_MISC_ERROR, strFail);
    UniValue arr(UniValue::VARR);
    for (const TokenClaimEntry& e : vEntry) {
        CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
        ss << e;
        arr.push_back(HexStr(ss.begin(), ss.end()));
    }
    UniValue ret(UniValue::VOBJ);
    ret.pushKV("entries", arr);
    return ret;
}

UniValue relaytokenclaims(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp))
        return NullUniValue;
    if (request.fHelp || request.params.size() < 2 || request.params.size() > 3)
        throw std::runtime_error(
            "relaytokenclaims \"id\" [\"entry\",...] ( fee )\n"
            "\nSend holders' signed token claim entries (signtokenclaims, or a phone wallet) as one claim (v0.2.21).\n"
            "This wallet pays the fee; its share of each payout is what each holder signed. Up to 64 entries.\n"
            "\nResult:\n"
            "{ \"txid\": \"hex\" }\n"
            + HelpExampleCli("relaytokenclaims", "1 '[\"0100..\"]'")
        );
    ObserveSafeMode();
    const uint32_t nHouseID = request.params[0].get_int();
    std::vector<TokenClaimEntry> vEntry;
    for (const UniValue& h : request.params[1].get_array().getValues()) {
        const std::vector<unsigned char> b = ParseHex(h.get_str());
        CDataStream ss(b, SER_NETWORK, PROTOCOL_VERSION);
        TokenClaimEntry e;
        try {
            ss >> e;
        } catch (const std::exception&) {
            throw JSONRPCError(RPC_DESERIALIZATION_ERROR, "An entry does not decode");
        }
        if (!ss.empty())
            throw JSONRPCError(RPC_DESERIALIZATION_ERROR, "An entry has trailing bytes");
        vEntry.push_back(e);
    }
    const CAmount nFee = ParseTokenFee(request, 2);
    EnsureWalletIsUnlocked(pwallet);
    pwallet->BlockUntilSyncedToCurrentChain();
    uint256 txid;
    std::string strFail;
    std::vector<uint256> vTxid;
    if (!pwallet->RelayTokenClaims(strFail, txid, nHouseID, vEntry, nFee, &vTxid))
        throw JSONRPCError(RPC_MISC_ERROR, strFail);
    UniValue ret(UniValue::VOBJ);
    ret.pushKV("txid", txid.ToString());
    UniValue arr(UniValue::VARR);   // relays take at most 32 entries a claim: a larger one goes as several
    for (const uint256& t : vTxid)
        arr.push_back(t.ToString());
    ret.pushKV("txids", arr);
    return ret;
}

UniValue claimtokens(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp))
        return NullUniValue;
    if (request.fHelp || request.params.size() < 3 || request.params.size() > 6)
        throw std::runtime_error(
            "claimtokens \"id\" [proofs] \"payoutaddress\" ( feebps \"relayeraddress\" fee )\n"
            "\nClaim a failed house's tokens (v0.2.21), during its claim window: each Cashu proof (with its NUT-12\n"
            "dleq e, s and r) is signed with its blinding factor r, so nobody who sees the claim can redirect it.\n"
            "This wallet relays it and pays the fee; it may take feebps (basis points) of the payout, paid to\n"
            "relayeraddress at the collect. The payout (ECX from the escrow, after the window) goes to\n"
            "payoutaddress. Up to 64 proofs, sent as claims of at most 32 (relay policy).\n"
            "\nArguments:\n"
            "2. proofs  [{\"id\":\"keysetid\",\"amount\":n,\"secret\":\"str\",\"C\":\"hex\",\"dleq\":{\"e\":\"hex\",\"s\":\"hex\",\"r\":\"hex\"}},...]\n"
            "\nResult:\n"
            "{ \"txid\": \"hex\", \"txids\": [\"hex\",...] }   (txid: the first claim)\n"
            + HelpExampleCli("claimtokens", "1 '[...]' \"Xpayout...\"")
        );
    ObserveSafeMode();
    const uint32_t nHouseID = request.params[0].get_int();
    std::vector<TokenProofIn> vProof;
    CScript scriptPayout, scriptRelayer;
    uint16_t nFeeBps = 0;
    ParseTokenClaimTerms(request, vProof, scriptPayout, nFeeBps, scriptRelayer);
    const CAmount nFee = ParseTokenFee(request, 5);
    EnsureWalletIsUnlocked(pwallet);
    pwallet->BlockUntilSyncedToCurrentChain();
    uint256 txid;
    std::string strFail;
    std::vector<uint256> vTxid;
    if (!pwallet->ClaimTokens(strFail, txid, nHouseID, vProof, scriptPayout, nFeeBps, scriptRelayer, nFee, &vTxid))
        throw JSONRPCError(RPC_MISC_ERROR, strFail);
    UniValue ret(UniValue::VOBJ);
    ret.pushKV("txid", txid.ToString());
    UniValue arr(UniValue::VARR);   // relays take at most 32 proofs a claim: a larger one goes as several
    for (const uint256& t : vTxid)
        arr.push_back(t.ToString());
    ret.pushKV("txids", arr);
    return ret;
}

UniValue collecttokens(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp))
        return NullUniValue;
    if (request.fHelp || request.params.size() < 1 || request.params.size() > 4)
        throw std::runtime_error(
            "collecttokens \"id\" ( [\"Y\",...] fee clearbills )\n"
            "clearbills: (boolean, optional) default true: at a failed house, first clear one ready bill from its loan book (op 11, claimbillescrow, this wallet pays the fee) and ask to run again; false sends nothing and names the bill\n"
            "\nAfter a failed house's claim window (v0.2.21): pay claims from the escrow - each its amount x\n"
            "min(1, backing / claimed) at a note's share of the pot, less its relayer fee. Anyone can send it; this\n"
            "wallet pays the fee. Default: up to 100 uncollected claims. With no claims made, it writes the backing off.\n"
            "Each claim is paid exactly what it is owed, under dust too (relay policy waives the dust rule for it).\n"
            "\nResult:\n"
            "{ \"txid\": \"hex\", \"collected\": n }\n"
            + HelpExampleCli("collecttokens", "1")
        );
    ObserveSafeMode();
    const uint32_t nHouseID = request.params[0].get_int();
    std::vector<uint256> vY;
    if (request.params.size() >= 2 && !request.params[1].isNull())
        for (const UniValue& y : request.params[1].get_array().getValues())
            vY.push_back(ParseTokenY(y));
    const CAmount nFee = ParseTokenFee(request, 2);
    const bool fClearBills = request.params.size() <= 3 || request.params[3].isNull() ? true : request.params[3].get_bool();
    EnsureWalletIsUnlocked(pwallet);
    pwallet->BlockUntilSyncedToCurrentChain();
    uint256 txid;
    std::string strFail;
    if (!pwallet->CollectTokens(strFail, txid, nHouseID, vY, nFee, fClearBills))
        throw JSONRPCError(RPC_MISC_ERROR, strFail);
    UniValue ret(UniValue::VOBJ);
    ret.pushKV("txid", txid.ToString());
    ret.pushKV("collected", (int64_t)vY.size());
    return ret;
}

/** A claim's key as the RPCs show it: "txid:n". */
static COutPoint ParseFailedClaimKey(const UniValue& v)
{
    const std::string s = v.get_str();
    const size_t nColon = s.find(':');
    int32_t n = -1;
    if (nColon != 64 || !IsHex(s.substr(0, 64)) || !ParseInt32(s.substr(65), &n) || n < 0)
        throw JSONRPCError(RPC_INVALID_PARAMETER, "A claim is named \"txid:n\" (getfailedclaims lists them)");
    return COutPoint(uint256S(s.substr(0, 64)), (uint32_t)n);
}

UniValue collectclaims(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp))
        return NullUniValue;
    if (request.fHelp || request.params.size() < 1 || request.params.size() > 4)
        throw std::runtime_error(
            "collectclaims \"id\" ( [\"txid:n\",...] fee clearbills )\n"
            "\nFrom the family rules (D-2026-12-24-4): pay up to 100 of a failed house's registered note and deposit claims\n"
            "(claimnote, claimdeposit) from its escrow, each at the insolvency snapshot's fixed amount less its relayer's\n"
            "share. Anyone can send it; this wallet pays the fee. It waits for the house's loan book, as every payout does.\n"
            "\nArguments:\n"
            "1. \"id\"        (numeric, required) the house ID number\n"
            "2. [\"txid:n\"]  (array, optional) the claims to pay (getfailedclaims); default the unpaid ones, oldest first\n"
            "3. \"fee\"       (numeric or string, optional) default 0.001\n"
            "4. clearbills  (boolean, optional) default true: first clear one ready bill from the house's loan book (op 11,\n"
            "               claimbillescrow, this wallet pays the fee) and ask to run again; false sends nothing and names it\n"
            "\nResult:\n"
            "{ \"txid\": \"hex\", \"collected\": n, \"paid\": x.xxx (from the escrow) }\n"
            + HelpExampleCli("collectclaims", "1")
        );
    ObserveSafeMode();
    const uint32_t nHouseID = request.params[0].get_int();
    std::vector<COutPoint> vKey;
    if (request.params.size() >= 2 && !request.params[1].isNull())
        for (const UniValue& v : request.params[1].get_array().getValues())
            vKey.push_back(ParseFailedClaimKey(v));
    const CAmount nFee = ParseTokenFee(request, 2);
    const bool fClearBills = request.params.size() <= 3 || request.params[3].isNull() ? true : request.params[3].get_bool();
    EnsureWalletIsUnlocked(pwallet);
    pwallet->BlockUntilSyncedToCurrentChain();
    uint256 txid;
    CAmount amountPaid = 0;
    std::string strFail;
    if (!pwallet->CollectFailedClaims(strFail, txid, amountPaid, nHouseID, vKey, nFee, fClearBills))
        throw JSONRPCError(RPC_MISC_ERROR, strFail);
    UniValue ret(UniValue::VOBJ);
    ret.pushKV("txid", txid.ToString());
    ret.pushKV("collected", (int64_t)vKey.size());
    ret.pushKV("paid", ValueFromAmount(amountPaid));
    return ret;
}

UniValue unlocknotes(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp))
        return NullUniValue;

    if (request.fHelp || request.params.size() < 2 || request.params.size() > 4)
        throw std::runtime_error(
            "unlocknotes \"id\" units ( fee \"address\" )\n"
            "\nRecord a burn of the house's Chaumian tokens on-chain (v0.2.20, NOTE_OP_UNLOCK): release that many\n"
            "units of the token backing as new notes, to whoever redeemed the tokens. House M-of-N approved.\n"
            "Consensus refuses a burn above the backing (gethouse \"tokenunits\"), and from v0.2.21 any burn while\n"
            "the house is suspended or insolvent (bad-note-unlock-house-status).\n"
            "\nArguments:\n"
            "1. \"id\"      (numeric, required) the house ID number\n"
            "2. \"units\"   (numeric, required) units to release\n"
            "3. \"fee\"     (numeric or string, optional) default 0.001\n"
            "4. \"address\" (string, optional) the FreeBank P2PKH address that gets the notes; default a fresh key\n"
            "               of this wallet\n"
            "\nResult:\n"
            "{ \"txid\": \"hex\" }\n"
            + HelpRequiringPassphrase(pwallet) +
            "\nExamples:\n"
            + HelpExampleCli("unlocknotes", "1 20000 0.001 \"Xredeemeraddress...\"")
            + HelpExampleRpc("unlocknotes", "1, 20000")
        );

    ObserveSafeMode();
    const uint32_t nHouseID = request.params[0].get_int();
    const uint64_t nUnits = request.params[1].get_int64();
    CAmount nFee = 100000;
    if (request.params.size() >= 3 && !request.params[2].isNull()) nFee = AmountFromValue(request.params[2]);
    CScript scriptRecipient;
    if (request.params.size() >= 4 && !request.params[3].get_str().empty()) {
        CTxDestination dest = DecodeDestination(request.params[3].get_str());
        if (!boost::get<CKeyID>(&dest))
            throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "The recipient must be a FreeBank P2PKH address");
        scriptRecipient = GetScriptForDestination(dest);
    }

    EnsureWalletIsUnlocked(pwallet);
    pwallet->BlockUntilSyncedToCurrentChain();
    LOCK2(cs_main, pwallet->cs_wallet);

    uint256 txid;
    std::string strFail = "";
    if (!pwallet->UnlockNotes(strFail, txid, nHouseID, nUnits, nFee, scriptRecipient)) {
        LogPrintf("%s: %s\n", __func__, strFail);
        throw JSONRPCError(RPC_MISC_ERROR, strFail);
    }
    UniValue response(UniValue::VOBJ);
    response.pushKV("txid", txid.ToString());
    return response;
}

UniValue transfernote(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp))
        return NullUniValue;

    if (request.fHelp || request.params.size() < 2 || request.params.size() > 5)
        throw std::runtime_error(
            "transfernote\n"
            "\nArguments:\n"
            "1. \"id\"        (numeric, required) the house ID number\n"
            "2. \"units\"     (numeric, required) note units to transfer\n"
            "3. \"fee\"       (numeric or string, optional) default 0.001\n"
            "4. \"toaddress\" (string, optional) a FreeBank P2PKH address to pay the notes to;\n"
            "               omit or pass \"\" to transfer to a fresh key in this wallet (self)\n"
            "5. \"fromaddress\" (string, optional) spend only this holder's notes (a P2PKH address of this wallet);\n"
            "               change returns to it\n"
            "\nTransfer notes of a house held by this wallet (single sender). A note is a\n"
            "plain P2PKH coin, so any standard address can receive it; the payee's wallet\n"
            "recognizes the incoming note automatically.\n"
            + HelpRequiringPassphrase(pwallet) +
            "\nExamples:\n"
            + HelpExampleCli("transfernote", "1 25000 0.001 \"Xrecipientaddress...\"")
            + HelpExampleRpc("transfernote", "1, 25000")
        );

    ObserveSafeMode();
    const uint32_t nHouseID = request.params[0].get_int();
    const uint64_t nUnits = request.params[1].get_int64();
    CAmount nFee = 100000;
    if (request.params.size() >= 3) nFee = AmountFromValue(request.params[2]);

    // Optional external recipient (arg 4). A note is a plain P2PKH coin, so any
    // valid FreeBank P2PKH address can receive it; empty/omitted => self-transfer.
    CScript scriptRecipient;
    if (request.params.size() >= 4 && !request.params[3].isNull()) {
        const std::string strAddr = request.params[3].get_str();
        if (!strAddr.empty()) {
            CTxDestination dest = DecodeDestination(strAddr);
            if (!IsValidDestination(dest))
                throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Invalid FreeBank address");
            if (!boost::get<CKeyID>(&dest))
                throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Note recipient must be a legacy (P2PKH) address");
            scriptRecipient = GetScriptForDestination(dest);
        }
    }

    EnsureWalletIsUnlocked(pwallet);
    pwallet->BlockUntilSyncedToCurrentChain();
    LOCK2(cs_main, pwallet->cs_wallet);

    uint256 txid;
    std::string strFail = "";
    CKeyID keyFrom;
    const bool fFrom = ParseFromAddress(request, 4, keyFrom);
    if (!pwallet->TransferNote(strFail, txid, nHouseID, nUnits, nFee, scriptRecipient, fFrom ? &keyFrom : nullptr)) {
        LogPrintf("%s: %s\n", __func__, strFail);
        throw JSONRPCError(RPC_MISC_ERROR, strFail);
    }
    UniValue response(UniValue::VOBJ);
    response.pushKV("txid", txid.ToString());
    return response;
}

UniValue redeemnote(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp))
        return NullUniValue;

    if (request.fHelp || request.params.size() < 2 || request.params.size() > 3)
        throw std::runtime_error(
            "redeemnote\n"
            "\nArguments:\n"
            "1. \"id\"     (numeric, required) the house ID number\n"
            "2. \"units\"  (numeric, required) note units to redeem (a holder's coins must sum exactly to this)\n"
            "3. \"fee\"    (numeric or string, optional) default 0.001\n"
            "\nBurn notes and receive sECX at the house's bid (mg x bid in sats per gram), less any brassage.\n"
            "The payout comes from this wallet's coins (the house's reserves in this version), so the wallet\n"
            "must hold one of the house's active partner keys; from v0.2.26 it refuses otherwise. A holder\n"
            "without the keys lodges a demand (demandnote) and the house pays it.\n"
            + HelpRequiringPassphrase(pwallet) +
            "\nExamples:\n"
            + HelpExampleCli("redeemnote", "1 25000")
            + HelpExampleRpc("redeemnote", "1 25000")
        );

    ObserveSafeMode();
    const uint32_t nHouseID = request.params[0].get_int();
    const uint64_t nUnits = request.params[1].get_int64();
    CAmount nFee = 100000;
    if (request.params.size() >= 3) nFee = AmountFromValue(request.params[2]);

    EnsureWalletIsUnlocked(pwallet);
    pwallet->BlockUntilSyncedToCurrentChain();
    LOCK2(cs_main, pwallet->cs_wallet);

    uint256 txid;
    std::string strFail = "";
    if (!pwallet->RedeemNote(strFail, txid, nHouseID, nUnits, nFee)) {
        LogPrintf("%s: %s\n", __func__, strFail);
        throw JSONRPCError(RPC_MISC_ERROR, strFail);
    }
    UniValue response(UniValue::VOBJ);
    response.pushKV("txid", txid.ToString());
    return response;
}

/** A demand's "choice" argument (draft 4 A, D-2026-12-23-3). null, "" or "ecx": none (the demand is paid in sECX).
 *  "gold" or "usd": that kind, the wallet naming every native token of it that the house's charter lets a demand name.
 *  {"kind": "gold"|"usd", "tokens": ["<token id>", ...]}: that kind and 1 to 8 named tokens (without "tokens", as the
 *  string). The object may come as JSON text too, so the command line can pass it unconverted. The wallet sorts the ids
 *  and checks them against consensus's rules before signing (WalletDemandChoice). */
static DemandTokenChoice DemandChoiceFromValue(const UniValue& vIn)
{
    const std::string strShape = "choice is \"ecx\", \"gold\", \"usd\" or {\"kind\": \"gold\"|\"usd\", \"tokens\": "
                                 "[\"<token id>\", ...]}";
    UniValue v = vIn;
    if (v.isStr() && !v.get_str().empty() && v.get_str()[0] == '{') {
        UniValue o;
        if (!o.read(v.get_str()) || !o.isObject())
            throw JSONRPCError(RPC_INVALID_PARAMETER, strShape);
        v = o;
    }
    DemandTokenChoice choice;
    const auto Kind = [&](const std::string& str) {
        if (str == "gold")
            return ISSUED_KIND_GOLD_MG;
        if (str == "usd")
            return ISSUED_KIND_USD_CENTS;
        throw JSONRPCError(RPC_INVALID_PARAMETER, strShape);
    };
    if (v.isNull())
        return choice;
    if (v.isStr()) {
        if (v.get_str().empty() || v.get_str() == "ecx")
            return choice;
        choice.nKind = Kind(v.get_str());
        return choice;
    }
    if (!v.isObject())
        throw JSONRPCError(RPC_INVALID_PARAMETER, strShape);
    for (const std::string& strKey : v.getKeys()) {
        if (strKey != "kind" && strKey != "tokens")
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Unknown key in choice: " + strKey);
    }
    const UniValue& vKind = find_value(v, "kind");
    if (!vKind.isStr())
        throw JSONRPCError(RPC_INVALID_PARAMETER, strShape);
    choice.nKind = Kind(vKind.get_str());
    const UniValue& vTokens = find_value(v, "tokens");
    if (vTokens.isNull())
        return choice;
    if (!vTokens.isArray() || vTokens.empty() || vTokens.size() > MAX_DEMAND_CHOICE_TOKENS)
        throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("choice's tokens are 1 to %u token ids",
                                                            (unsigned)MAX_DEMAND_CHOICE_TOKENS));
    for (size_t i = 0; i < vTokens.size(); i++)
        choice.vTokenID.push_back(ParseHashV(vTokens[i], "token id"));
    return choice;
}

/** The choice a demand signed, for its RPC's result: null for none. */
static UniValue DemandChoiceToValue(const DemandTokenChoice& choice)
{
    if (!choice.IsSet())
        return NullUniValue;
    UniValue o(UniValue::VOBJ);
    o.pushKV("kind", choice.nKind == ISSUED_KIND_GOLD_MG ? "gold" : "usd");
    UniValue arr(UniValue::VARR);
    for (const uint256& id : choice.vTokenID)
        arr.push_back(id.GetHex());
    o.pushKV("tokens", arr);
    return o;
}

/** A demand's "bid_height" argument (D-2026-12-23-9): null for the default (the next block), else a height. */
static uint32_t DemandBidHeightFromValue(const UniValue& v)
{
    if (v.isNull())
        return 0;
    const int64_t n = v.get_int64();
    if (n < 1 || n > (int64_t)std::numeric_limits<uint32_t>::max())
        throw JSONRPCError(RPC_INVALID_PARAMETER, "bid_height must be within the last 12 blocks");
    return (uint32_t)n;
}

/** The demand's S and the bid the wallet saw in effect at S for its series (D-2026-12-23-9), for its RPC's result:
 *  bid_height, expires_height (S + 11, the last block it can confirm in), priced_bid (sats per gram for an ECX or gold
 *  demand, the ECX bid standing in for a gold choice; cents per gram for a USD choice; null if the house had no bid)
 *  and priced_bid_unit. All null when it carries no S (before the switch). Caller holds cs_main. */
static void PushDemandPricing(UniValue& r, uint32_t nHouseID, uint32_t nBidHeight, const DemandTokenChoice& choice)
{
    if (nBidHeight == 0) {
        for (const char* key : {"bid_height", "expires_height", "priced_bid", "priced_bid_unit"})
            r.pushKV(key, NullUniValue);
        return;
    }
    const bool fUsd = choice.nKind == ISSUED_KIND_USD_CENTS;
    uint64_t nBid = 0, nAsk = 0;
    const bool fBid = HouseRateForChecks(ReadView::SoFar, nHouseID, (int)nBidHeight, nBid, nAsk, fUsd ? RATE_SERIES_USD : RATE_SERIES_ECX);
    r.pushKV("bid_height", (int64_t)nBidHeight);
    r.pushKV("expires_height", (int64_t)nBidHeight + DEMAND_PRICE_WINDOW_BLOCKS - 1);
    r.pushKV("priced_bid", fBid ? UniValue(nBid) : NullUniValue);
    r.pushKV("priced_bid_unit", fUsd ? "cents_per_g" : "sat_per_g");
}

/** D-2026-12-23-9, for the wallet's listings: S of the demand behind wallet tx txid (CWallet::DemandBehind: a note or
 *  deposit DEMAND, or the one a PROTEST re-issues), 0 if none. fExpired: that demand is in no block of the active chain
 *  and the next block is past its window, so it can never confirm and the wallet refuses it as expired
 *  (CWallet::AbandonUnconfirmableDemands). Caller holds cs_main and cs_wallet. */
static uint32_t WalletDemandBidHeight(const CWallet* pwallet, const uint256& txid, bool& fExpired)
{
    fExpired = false;
    uint256 demandTxid;
    if (!pwallet->DemandBehind(txid, demandTxid))
        return 0;
    const CWalletTx& wtx = pwallet->mapWallet.at(demandTxid);
    uint32_t nBid = 0;
    if (!DemandTxBidHeight(*wtx.tx, nBid) || nBid == 0)
        return 0;
    fExpired = wtx.GetDepthInMainChain() <= 0 && DemandBidWindowPassed(nBid, chainActive.Height() + 1);
    return nBid;
}

UniValue demandnote(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp))
        return NullUniValue;

    if (request.fHelp || request.params.size() < 2 || request.params.size() > 7)
        throw std::runtime_error(
            "demandnote id units ( fee \"payout\" plain \"choice\" bid_height )\n"
            "\nArguments:\n"
            "1. \"id\"       (numeric, required) the house ID number\n"
            "2. \"units\"    (numeric, required) note units to demand (an undemanded holder's coins must sum exactly to this)\n"
            "3. \"fee\"      (numeric or string, optional) default 0.001\n"
            "4. \"payout\"   (string, optional) address the discharge must pay (pre-auth mode; default: the holder's own key)\n"
            "5. \"plain\"    (boolean, optional, default false) DEFERRED only: lodge a plain demand instead of a pre-authorised one\n"
            "6. \"choice\"   (string or object, optional, default \"ecx\") from the gold and USD switch: the tokens you ask to be\n"
            "               paid in. \"ecx\": none (paid in sECX). \"gold\" or \"usd\": every native token of that kind the house's\n"
            "               charter lets a demand name. {\"kind\": \"gold\"|\"usd\", \"tokens\": [\"<token id>\", ...]}: 1 to 8 of\n"
            "               them (JSON text on the command line). Each must be a native charter entry of that kind for at\n"
            "               least 30 days; a USD choice needs the house's USD bid; the demand must be at least 10 g; never\n"
            "               with plain. The house may then pay in those tokens within an hour of the demand, else in sECX.\n"
            "7. bid_height (numeric, optional, default the next block) from the gold and USD switch: the height whose bid\n"
            "               you saw. The demand confirms only within 12 blocks of it (bid_height to bid_height + 11), so it\n"
            "               must be within the last 12 blocks; past its window the wallet drops it and your notes come back.\n"
            "\nLodge a redemption demand. Modes keyed on house status:\n"
            "- DEFERRED (house suspended): you join the queue; interest accrues from\n"
            "  the demand at the chain's rate (10%/yr). By default the demand is\n"
            "  PRE-AUTHORISED: the notes move onto the consensus custody script and\n"
            "  the house can pay you alone at any time (the notes can no longer be\n"
            "  transferred). With plain=true the notes stay on your key and stay\n"
            "  transferable, but only you can redeem them. After the house reopens\n"
            "  you are paid up to the reopen if paid within a week; after that week\n"
            "  queue interest stops, and a pre-authorised holder can protestnote.\n"
            "- OPEN/STRESSED: the B3 formal demand - notes move onto the consensus\n"
            "  custody script with a STANDING payout authorisation, so the house\n"
            "  can (and must) discharge unilaterally within the demand window;\n"
            "  an in-window discharge pays sECX at no less than the bid at the demand\n"
            "  (or demand gold tokens in kind: swapnotes). Custody notes cannot\n"
            "  transfer; if the window lapses, protestnote starts the teeth.\n"
            "\nResult: { \"txid\": \"hex\", \"choice\": null or {\"kind\": \"gold\"|\"usd\", \"tokens\": [\"<token id>\", ...]}\n"
            "          (the choice signed, its tokens sorted),\n"
            "          \"bid_height\": n, \"expires_height\": n (bid_height + 11, the last block it can confirm in),\n"
            "          \"priced_bid\": n (the house's bid in effect at bid_height for the demand: sats per gram, the ECX bid\n"
            "          for a gold choice; cents per gram for a USD choice; null if none), \"priced_bid_unit\": \"sat_per_g\"|\"cents_per_g\"\n"
            "          (these four null before the switch) }\n"
            + HelpRequiringPassphrase(pwallet) +
            "\nExamples:\n"
            + HelpExampleCli("demandnote", "1 25000")
            + HelpExampleCli("demandnote", "1 25000 0.001 \"\" false gold")
            + HelpExampleRpc("demandnote", "1 25000")
        );

    ObserveSafeMode();
    const uint32_t nHouseID = request.params[0].get_int();
    const uint64_t nUnits = request.params[1].get_int64();
    CAmount nFee = 100000;
    if (request.params.size() >= 3 && !request.params[2].isNull()) nFee = AmountFromValue(request.params[2]);
    CScript scriptPayout;
    if (request.params.size() >= 4 && !request.params[3].isNull() && !request.params[3].get_str().empty()) {
        CTxDestination dest = DecodeDestination(request.params[3].get_str());
        if (!IsValidDestination(dest))
            throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Invalid payout address");
        scriptPayout = GetScriptForDestination(dest);
    }
    const bool fPlain = request.params.size() >= 5 && !request.params[4].isNull() && request.params[4].get_bool();
    DemandTokenChoice choice = DemandChoiceFromValue(request.params.size() >= 6 ? request.params[5] : NullUniValue);
    uint32_t nBidHeight = DemandBidHeightFromValue(request.params.size() >= 7 ? request.params[6] : NullUniValue);

    EnsureWalletIsUnlocked(pwallet);
    pwallet->BlockUntilSyncedToCurrentChain();
    LOCK2(cs_main, pwallet->cs_wallet);

    uint256 txid;
    std::string strFail = "";
    if (!pwallet->DemandNote(strFail, txid, nHouseID, nUnits, nFee, scriptPayout, fPlain, false, &choice, &nBidHeight)) {
        LogPrintf("%s: %s\n", __func__, strFail);
        throw JSONRPCError(RPC_MISC_ERROR, strFail);
    }
    UniValue response(UniValue::VOBJ);
    response.pushKV("txid", txid.ToString());
    response.pushKV("choice", DemandChoiceToValue(choice));
    PushDemandPricing(response, nHouseID, nBidHeight, choice);
    return response;
}

UniValue upgradedemand(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp))
        return NullUniValue;

    if (request.fHelp || request.params.size() < 2 || request.params.size() > 4)
        throw std::runtime_error(
            "upgradedemand\n"
            "\nArguments:\n"
            "1. \"id\"       (numeric, required) the house ID number\n"
            "2. \"units\"    (numeric, required) units of ONE plain demand you hold (its coins must sum exactly to this)\n"
            "3. \"fee\"      (numeric or string, optional) default 0.001\n"
            "4. \"payout\"   (string, optional) address the house's payment must go to (default: the holder's own key)\n"
            "\nTurn a PLAIN demand (demandnote ... plain=true) into a pre-authorised one. Its interest clock\n"
            "keeps running from the ORIGINAL demand height. The notes move onto the consensus custody script\n"
            "(they can no longer be transferred) and the house can then pay you alone at any time; after a\n"
            "reopen, if it has not paid within a week, you can protestnote. Allowed while the house is\n"
            "suspended, open or stressed. From the gold and USD switch it signs the next block as its bid height.\n"
            + HelpRequiringPassphrase(pwallet) +
            "\nResult:\n"
            "{ \"txid\": \"hex\", \"bid_height\", \"expires_height\", \"priced_bid\", \"priced_bid_unit\": as demandnote's }\n"
            "\nExamples:\n"
            + HelpExampleCli("upgradedemand", "1 25000")
            + HelpExampleRpc("upgradedemand", "1 25000")
        );

    ObserveSafeMode();
    const uint32_t nHouseID = request.params[0].get_int();
    const uint64_t nUnits = request.params[1].get_int64();
    CAmount nFee = 100000;
    if (request.params.size() >= 3) nFee = AmountFromValue(request.params[2]);
    CScript scriptPayout;
    if (request.params.size() >= 4 && !request.params[3].get_str().empty()) {
        CTxDestination dest = DecodeDestination(request.params[3].get_str());
        if (!IsValidDestination(dest))
            throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Invalid payout address");
        scriptPayout = GetScriptForDestination(dest);
    }

    EnsureWalletIsUnlocked(pwallet);
    pwallet->BlockUntilSyncedToCurrentChain();
    LOCK2(cs_main, pwallet->cs_wallet);

    uint256 txid;
    std::string strFail = "";
    uint32_t nBidHeight = 0;   // the next block (D-2026-12-23-9); 0 back before the switch
    if (!pwallet->DemandNote(strFail, txid, nHouseID, nUnits, nFee, scriptPayout, false /* fPlain */, true /* fUpgrade */,
                             nullptr, &nBidHeight)) {
        LogPrintf("%s: %s\n", __func__, strFail);
        throw JSONRPCError(RPC_MISC_ERROR, strFail);
    }
    UniValue response(UniValue::VOBJ);
    response.pushKV("txid", txid.ToString());
    // The same pricing fields as demandnote's, so the app reads one shape (an upgrade names no token choice)
    PushDemandPricing(response, nHouseID, nBidHeight, DemandTokenChoice());
    return response;
}

UniValue protestnote(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp))
        return NullUniValue;

    if (request.fHelp || request.params.size() < 1 || request.params.size() > 2)
        throw std::runtime_error(
            "protestnote\n"
            "\nArguments:\n"
            "1. \"id\"     (numeric, required) the house ID number\n"
            "2. \"fee\"    (numeric or string, optional) default 0.001\n"
            "\nProtest this wallet's OLDEST pre-auth demand whose window the house\n"
            "let lapse (B3). The marked coins start (or join) the house's cure: it\n"
            "is Stressed for 7 days and insolvent at the end unless it discharges\n"
            "every protested claim. One cure per 180 days: a protest within 180 days\n"
            "of the last episode's end makes the house insolvent at once (gethouse\n"
            "shows next_cure_height). Reserves are not redemption - an attestation\n"
            "cannot clear a protest.\n"
            + HelpRequiringPassphrase(pwallet) +
            "\nExamples:\n"
            + HelpExampleCli("protestnote", "1")
            + HelpExampleRpc("protestnote", "1")
        );

    ObserveSafeMode();
    const uint32_t nHouseID = request.params[0].get_int();
    CAmount nFee = 100000;
    if (request.params.size() >= 2) nFee = AmountFromValue(request.params[1]);

    EnsureWalletIsUnlocked(pwallet);
    pwallet->BlockUntilSyncedToCurrentChain();
    LOCK2(cs_main, pwallet->cs_wallet);

    uint256 txid;
    std::string strFail = "";
    if (!pwallet->ProtestNote(strFail, txid, nHouseID, nFee)) {
        LogPrintf("%s: %s\n", __func__, strFail);
        throw JSONRPCError(RPC_MISC_ERROR, strFail);
    }
    UniValue response(UniValue::VOBJ);
    response.pushKV("txid", txid.ToString());
    return response;
}

/** A discharge's entries, in payload order: the gold or USD tokens each was paid in (draft 4 B, D-2026-12-23-3) and
 *  whether consensus will count it in the house's public count of token-choice demands paid short. */
static UniValue DischargeEntriesToJSON(const std::vector<CDischargeEntryResult>& vEntries, const std::string& strIdKey)
{
    UniValue arr(UniValue::VARR);
    for (const CDischargeEntryResult& e : vEntries) {
        UniValue o(UniValue::VOBJ);
        o.pushKV(strIdKey, e.id.GetHex());
        o.pushKV("vout", (uint64_t)e.nOut);
        UniValue tokens(UniValue::VARR);
        if (!e.tokenID.IsNull()) {
            UniValue t(UniValue::VOBJ);
            t.pushKV("token_id", e.tokenID.GetHex());
            t.pushKV("units", e.nUnits);
            t.pushKV("mg", e.nMg);
            tokens.push_back(t);
        }
        o.pushKV("tokens_delivered", tokens);
        o.pushKV("paid_short", e.fPaidShort);
        arr.push_back(o);
    }
    return arr;
}

/** The help for those entries; strIdLine names the entry. */
static std::string DischargeEntriesHelp(const std::string& strIdLine)
{
    return
        "  \"entries\": [      (array) each entry, in the transaction's order:\n"
        "    {\n"
        + strIdLine +
        "      \"vout\": n,              (numeric) its payout output\n"
        "      \"tokens_delivered\": [   (array) the gold or USD tokens paid at that output, empty when none: while a\n"
        "                              demand that names tokens would still be within 6 clock blocks of it a block\n"
        "                              after the next (so a slow block still clears it), this wallet pays it in one\n"
        "                              token it named, when it holds enough of one, confirmed, with no frozen units and\n"
        "                              no FREEZE pending, to cover the whole amount; otherwise in sECX\n"
        "        {\n"
        "          \"token_id\": \"hex\",  (string) the token\n"
        "          \"units\": n,         (numeric) its units: mg for gold, cents for USD\n"
        "          \"mg\": n             (numeric) their value in mg, as consensus counts it (USD at the house's USD\n"
        "                              bid recorded at the demand)\n"
        "        }\n"
        "      ],\n"
        "      \"paid_short\": b         (boolean) true when consensus will count the entry in the house's public count\n"
        "                              of token-choice demands paid short (gold_choice_paid_short or usd_choice_paid_short\n"
        "                              in gethouse): its demand named tokens, and the tokens delivered are worth less\n"
        "                              than it is owed at the next block\n"
        "    }, ...\n"
        "  ]\n";
}

UniValue dischargedemands(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp))
        return NullUniValue;

    if (request.fHelp || request.params.size() < 1 || request.params.size() > 4)
        throw std::runtime_error(
            "dischargedemands\n"
            "\nArguments:\n"
            "1. \"id\"     (numeric, required) the house ID number (this wallet must fund its payouts)\n"
            "2. \"fee\"    (numeric or string, optional) default 0.001\n"
            "3. fromcapital (boolean, optional, default false) removed in v1.2.0 (no gold capital): refused if true\n"
            "4. max    (numeric, optional, default 0) pay at most this many demands (0 = up to 400)\n"
            "\nDischarge the OLDEST outstanding pre-auth demands against the house\n"
            "(B3), up to 400 in one transaction (as many as fit the standard weight): pay each\n"
            "demand's pre-authorised script, at its own output, the consensus floor in sECX - its\n"
            "units at the higher of the bid at its demand and the bid now, plus the chain rate\n"
            "(10%/yr) after the window: from window lapse for a B3\n"
            "demand, from the demand for a queue demand filed while suspended - using each\n"
            "holder's standing authorisation; no holder action is needed. One\n"
            "discharge per call (it takes the house slot); call again next block\n"
            "while \"remaining\" > 0. Discharging a protested demand retires its\n"
            "marks, and the insolvency clock clears when the queue is empty.\n"
            "A demand that names gold or USD tokens is paid in one of them while\n"
            "it would still be within 6 clock blocks of the demand a block\n"
            "after the next (a slow block still clears it), when this wallet\n"
            "holds enough (see \"entries\"); otherwise in sECX, and counted paid\n"
            "short. One discharge carries at most 8 tokens and 64 token outputs:\n"
            "it ends before a demand it can't pay in tokens that the next one\n"
            "still could (counted in \"remaining\"). A token discharge the next\n"
            "block refuses for good (a late or frozen delivery) is abandoned once\n"
            "evicted: call again.\n"
            + HelpRequiringPassphrase(pwallet) +
            "\nResult:\n"
            "{\n"
            "  \"txid\": \"...\",     (string) the discharge transaction\n"
            "  \"discharged\": n    (numeric) demands this transaction pays\n"
            "  \"remaining\": n     (numeric) further dischargeable demands found\n"
            "  \"protective\": b,   (boolean) true when this wallet holds the house's rate key and signed the\n"
            "                     house's authorisation: only then is the discharge protective (no non-protective op\n"
            "                     displaces it); without it the discharge is valid but meets the house's other ops by fee\n"
            + DischargeEntriesHelp("      \"demand_id\": \"hex\",     (string) the demand's id\n") +
            "}\n"
            "\nExamples:\n"
            + HelpExampleCli("dischargedemands", "1")
            + HelpExampleRpc("dischargedemands", "1")
        );

    ObserveSafeMode();
    const uint32_t nHouseID = request.params[0].get_int();
    CAmount nFee = 100000;
    if (request.params.size() >= 2 && !request.params[1].isNull()) nFee = AmountFromValue(request.params[1]);
    const bool fFromCapital = request.params.size() >= 3 && !request.params[2].isNull() && request.params[2].get_bool();
    int nMax = 0;
    if (request.params.size() >= 4 && !request.params[3].isNull()) {
        nMax = request.params[3].get_int();
        if (nMax < 0) throw JSONRPCError(RPC_INVALID_PARAMETER, "max must be 0 (up to 400) or more");
    }

    EnsureWalletIsUnlocked(pwallet);
    pwallet->BlockUntilSyncedToCurrentChain();
    LOCK2(cs_main, pwallet->cs_wallet);

    uint256 txid;
    uint32_t nRemaining = 0, nDischarged = 0;
    bool fProtective = false;
    std::vector<CDischargeEntryResult> vEntries;
    std::string strFail = "";
    if (!pwallet->DischargeDemands(strFail, txid, nRemaining, nDischarged, nHouseID, nFee, fFromCapital, (uint32_t)nMax,
                                   &fProtective, &vEntries)) {
        LogPrintf("%s: %s\n", __func__, strFail);
        throw JSONRPCError(RPC_MISC_ERROR, strFail);
    }
    UniValue response(UniValue::VOBJ);
    response.pushKV("txid", txid.ToString());
    response.pushKV("discharged", (uint64_t)nDischarged);
    response.pushKV("remaining", (uint64_t)nRemaining);
    response.pushKV("protective", fProtective);
    response.pushKV("entries", DischargeEntriesToJSON(vEntries, "demand_id"));
    return response;
}

/** claimnote / claimdeposit params 4-7 (D-2026-12-24-4, the two-step form): the payout address (empty = a new address
 *  of this wallet), the relayer's fee and address, and the holder's address whose coins are burned. False when none is
 *  given. */
static bool ParseClaimRegisterTerms(const JSONRPCRequest& request, CScript& scriptPayout, uint16_t& nFeeBps,
                                    CScript& scriptRelayer, CKeyID& keyFrom, bool& fFrom)
{
    bool fAny = false;
    scriptPayout.clear();
    nFeeBps = 0;
    scriptRelayer.clear();
    fFrom = false;
    auto param = [&](size_t n) -> const UniValue* {
        if (request.params.size() <= n || request.params[n].isNull())
            return nullptr;
        fAny = true;
        return &request.params[n];
    };
    if (const UniValue* v = param(4)) {
        if (!v->get_str().empty()) {
            const CTxDestination dest = DecodeDestination(v->get_str());
            if (!IsValidDestination(dest))
                throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Invalid payout address");
            scriptPayout = GetScriptForDestination(dest);
        }
    }
    if (const UniValue* v = param(5)) {
        const int n = v->get_int();
        if (n < 0 || n > TOKEN_FEE_BPS_MAX)
            throw JSONRPCError(RPC_INVALID_PARAMETER, "feebps is 0 to 10000");
        nFeeBps = (uint16_t)n;
    }
    if (const UniValue* v = param(6)) {
        if (!v->get_str().empty()) {
            const CTxDestination dest = DecodeDestination(v->get_str());
            if (!IsValidDestination(dest))
                throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Invalid relayer address");
            scriptRelayer = GetScriptForDestination(dest);
        }
    }
    if (const UniValue* v = param(7)) {
        if (!v->get_str().empty()) {
            const CTxDestination dest = DecodeDestination(v->get_str());
            const CKeyID* pkeyid = boost::get<CKeyID>(&dest);
            if (!pkeyid)
                throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "fromaddress must be a holder's P2PKH address");
            keyFrom = *pkeyid;
            fFrom = true;
        }
    }
    return fAny;
}

static const char* const CLAIM_TWO_STEP_HELP =
    "\nFrom the family rules (D-2026-12-24-4; getblockchaininfo familyruleheight) a failed house's claims are paid in two\n"
    "steps: this registers the claim (burns the notes or receipt, names the payout), and collectclaims, which anyone may\n"
    "send, pays it at the insolvency snapshot's fixed amount. A registration waits for nothing (clearbills is not used);\n"
    "it is refused once the claim window closes. Its price: 0.000007 burned and a fee of at least 0.000003 (the default),\n"
    "paid from the burned coins' dust first.\n"
    "5. \"payoutaddress\"  (string, optional) where collectclaims pays the claim (default: a new address of this wallet)\n"
    "6. feebps           (numeric, optional) the relayer's share of the payout in basis points (default 0)\n"
    "7. \"relayeraddress\" (string, optional) where the relayer's share goes (with feebps above 0)\n"
    "8. \"fromaddress\"    (string, optional) the holder whose coins are burned (default: the first that fits)\n"
    "\nResult (two-step): { \"txid\": \"hex\", \"claim\": \"txid:n\" (the claim's key), \"payout\": \"address\" }\n";

static UniValue ClaimRegisterResult(const uint256& txid, const COutPoint& outKey, const CScript& scriptPayout)
{
    UniValue response(UniValue::VOBJ);
    response.pushKV("txid", txid.ToString());
    response.pushKV("claim", strprintf("%s:%u", outKey.hash.ToString(), outKey.n));
    CTxDestination dest;
    response.pushKV("payout", ExtractDestination(scriptPayout, dest) ? EncodeDestination(dest) : HexStr(scriptPayout));
    return response;
}

UniValue claimnote(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp))
        return NullUniValue;

    if (request.fHelp || request.params.size() < 2 || request.params.size() > 8)
        throw std::runtime_error(
            "claimnote \"id\" units ( fee clearbills \"payoutaddress\" feebps \"relayeraddress\" \"fromaddress\" )\n"
            "\nArguments:\n"
            "1. \"id\"     (numeric, required) the house ID number\n"
            "2. \"units\"  (numeric, required) note units to claim (a holder's coins must sum exactly to this)\n"
            "3. \"fee\"    (numeric or string, optional) default 0.001\n"
            "4. clearbills ((boolean, optional) default true: at a failed house, first clear one ready bill from its loan book (op 11, claimbillescrow, this wallet pays the fee) and ask to run again; false sends nothing and names the bill)\n"
            "\nInsolvency waterfall: burn notes of an INSOLVENT house and take\n"
            "the pro-rata entitlement from its escrow pot: each mg valued at the house's highest\n"
            "bid of the 90 days before it failed, scaled down pro rata if the pot is short.\n"
            + std::string(CLAIM_TWO_STEP_HELP)
            + HelpRequiringPassphrase(pwallet) +
            "\nExamples:\n"
            + HelpExampleCli("claimnote", "1 25000")
            + HelpExampleRpc("claimnote", "1 25000")
        );

    ObserveSafeMode();
    const uint32_t nHouseID = request.params[0].get_int();
    const uint64_t nUnits = request.params[1].get_int64();
    const bool fFeeGiven = request.params.size() >= 3 && !request.params[2].isNull();
    CAmount nFee = 100000;
    if (fFeeGiven) nFee = AmountFromValue(request.params[2]);
    const bool fClearBills = request.params.size() <= 3 || request.params[3].isNull() ? true : request.params[3].get_bool();
    CScript scriptPayout, scriptRelayer;
    uint16_t nFeeBps = 0;
    CKeyID keyFrom;
    bool fFrom = false;
    const bool fTerms = ParseClaimRegisterTerms(request, scriptPayout, nFeeBps, scriptRelayer, keyFrom, fFrom);

    EnsureWalletIsUnlocked(pwallet);
    pwallet->BlockUntilSyncedToCurrentChain();
    LOCK2(cs_main, pwallet->cs_wallet);

    uint256 txid;
    std::string strFail = "";
    if (FamilyRulesOn(chainActive.Height() + 1)) {
        COutPoint outKey;
        if (!pwallet->RegisterNoteClaim(strFail, txid, outKey, scriptPayout, nHouseID, nUnits,
                                        fFeeGiven ? nFee : FAILED_CLAIM_REGISTER_FEE, nFeeBps, scriptRelayer,
                                        fFrom ? &keyFrom : nullptr)) {
            LogPrintf("%s: %s\n", __func__, strFail);
            throw JSONRPCError(RPC_MISC_ERROR, strFail);
        }
        return ClaimRegisterResult(txid, outKey, scriptPayout);
    }
    if (fTerms)
        throw JSONRPCError(RPC_INVALID_PARAMETER, "payoutaddress, feebps, relayeraddress and fromaddress are for two-step "
                                                  "claims (the family rules), which are not on at the next block on this network");
    if (!pwallet->ClaimNote(strFail, txid, nHouseID, nUnits, nFee, fClearBills)) {
        LogPrintf("%s: %s\n", __func__, strFail);
        throw JSONRPCError(RPC_MISC_ERROR, strFail);
    }
    UniValue response(UniValue::VOBJ);
    response.pushKV("txid", txid.ToString());
    return response;
}

UniValue listnotecoins(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp))
        return NullUniValue;
    if (request.fHelp || request.params.size() > 1)
        throw std::runtime_error(
            "listnotecoins ( id )\n"
            "\nThis wallet's spendable note coins, one row each (v0.2.21): of one house, or of every house. Read-only;\n"
            "answered on a locked wallet.\n"
            "\nResult:\n"
            "[ { \"house_id\": n, \"txid\": \"hex\", \"vout\": n, \"units\": n, \"address\": \"x\" (the holder's P2PKH address),\n"
            "    \"confirmations\": n, \"demand_height\": n (0 if none), \"preauth\": true|false,\n"
            "    \"demand_bid_height\": n (the bid height its demand carries, from the gold and USD switch; 0 if none),\n"
            "    \"demand_expired\": true|false (its demand is in no block and past its window: it can't confirm),\n"
            "    \"demand_txid\": \"hex\"|null (the DEMAND that re-issued this coin, through any PROTEST; null for an undemanded\n"
            "                   coin, or a plain demand's notes a transfer carried here),\n"
            "    \"demand_choice\": {\"kind\": \"gold\"|\"usd\", \"tokens\": [\"id\", ...]}|null (the token choice that demand signed,\n"
            "                   as demandnote returns it; null: none, paid in sECX) }, ... ]\n"
            "\nEvery field is read from transactions and the coin set, so a wallet restored from its keys shows the same\n"
            "after a rescan.\n"
            + HelpExampleCli("listnotecoins", "1")
        );
    ObserveSafeMode();
    const uint32_t nHouseID = request.params.size() >= 1 && !request.params[0].isNull() ? request.params[0].get_int() : 0;
    pwallet->BlockUntilSyncedToCurrentChain();
    LOCK2(cs_main, pwallet->cs_wallet);
    std::vector<CWallet::NoteCoinRow> vRow;
    pwallet->ListNoteCoins(nHouseID, vRow);
    UniValue ret(UniValue::VARR);
    for (const CWallet::NoteCoinRow& r : vRow) {
        UniValue o(UniValue::VOBJ);
        o.pushKV("house_id", (int64_t)r.nHouseID);
        o.pushKV("txid", r.outpoint.hash.GetHex());
        o.pushKV("vout", (int64_t)r.outpoint.n);
        o.pushKV("units", r.units);
        o.pushKV("address", EncodeDestination(CPubKey(r.vchHolderPubKey).GetID()));
        o.pushKV("confirmations", (int64_t)std::max(0, r.nDepth));
        o.pushKV("demand_height", (int64_t)NoteDemandHeightOf(r.nDemandHeight));
        o.pushKV("preauth", NoteDemandIsPreAuth(r.nDemandHeight));
        bool fExpired = false;
        o.pushKV("demand_bid_height", (int64_t)WalletDemandBidHeight(pwallet, r.outpoint.hash, fExpired));
        o.pushKV("demand_expired", fExpired);
        uint256 demandTxid;
        DemandTokenChoice choice;
        const bool fDemand = pwallet->DemandBehind(r.outpoint.hash, demandTxid, &choice);
        o.pushKV("demand_txid", fDemand ? UniValue(demandTxid.GetHex()) : NullUniValue);
        o.pushKV("demand_choice", DemandChoiceToValue(choice));   // null when unset
        ret.push_back(o);
    }
    return ret;
}

UniValue listmynotes(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp))
        return NullUniValue;

    if (request.fHelp || request.params.size())
        throw std::runtime_error(
            "listmynotes\n"
            "\nList this wallet's note holdings, one row per house, with the house's\n"
            "current (effective) status and whether par redemption / demand is open.\n"
            "Units are mg of gold, paid in sECX at the house's bid.\n"
            "\nResult:\n"
            "[\n"
            "  {\n"
            "    \"house_id\": n,             (numeric) the house ID\n"
            "    \"units\": n,                (numeric) total note units held, the pending ones included\n"
            "    \"pending_units\": n,        (numeric) of those, units in coins whose transaction is still waiting for a\n"
            "                                 block (the app's till says Paid only once this is 0 for a sale)\n"
            "    \"demanded_units\": n,       (numeric) units stamped with a demand (option clause)\n"
            "    \"demanded_units_by_choice\": {\"ecx\": n, \"gold\": n, \"usd\": n}  (object) demanded_units by the token\n"
            "                                 choice their demand signed (none: ecx); the three add up to demanded_units\n"
            "    \"coins\": n,                (numeric) number of note UTXOs\n"
            "    \"house_status\": \"x\",       (string) effective status: o/s/d/i/w\n"
            "    \"house_keys\": true|false,  (bool) this wallet holds one of the house's active partner keys (v0.2.26)\n"
            "    \"redeemable\": true|false,  (bool) redeemnote in this wallet would pay some of these units now: the\n"
            "                                 wallet holds the house's keys (house_keys), and the house is open or\n"
            "                                 stressed (all units) or suspended (d, demanded units only). A holder\n"
            "                                 without the keys is paid through a demand (demandable)\n"
            "    \"redeemable_units\": n,      (numeric) how many units redeemnote in this wallet would pay now\n"
            "    \"demandable\": true|false   (bool) a demand can be lodged now (house open, stressed or suspended)\n"
            "  }, ...\n"
            "]\n"
            "\nExamples:\n"
            + HelpExampleCli("listmynotes", "")
            + HelpExampleRpc("listmynotes", "")
        );

    ObserveSafeMode();
    // Read-only, answered on a locked wallet. It reads public keys and IsMine
    // only, which need no passphrase.
    pwallet->BlockUntilSyncedToCurrentChain();
    LOCK2(cs_main, pwallet->cs_wallet);

    std::map<uint32_t, CWallet::WalletNoteHolding> holdings;
    pwallet->CollectNoteHoldings(holdings);

    const int nHeight = chainActive.Height();
    UniValue ret(UniValue::VARR);
    for (const auto& kv : holdings) {
        CHouse house;
        const bool haveHouse = phousetree && phousetree->GetHouse(kv.first, house);
        const char eff = haveHouse ? HouseEffectiveStatus(house, nHeight) : '?';

        UniValue obj(UniValue::VOBJ);
        obj.pushKV("house_id", (uint64_t)kv.first);
        obj.pushKV("units", kv.second.units);
        obj.pushKV("pending_units", kv.second.pendingUnits);   // in coins whose tx is still in the mempool
        obj.pushKV("demanded_units", kv.second.demandedUnits);
        {
            UniValue byChoice(UniValue::VOBJ);
            byChoice.pushKV("ecx", kv.second.demandedUnits - kv.second.demandedGoldUnits - kv.second.demandedUsdUnits);
            byChoice.pushKV("gold", kv.second.demandedGoldUnits);
            byChoice.pushKV("usd", kv.second.demandedUsdUnits);
            obj.pushKV("demanded_units_by_choice", byChoice);
        }
        // The formal-demand view - custody units, protested units, and the
        // oldest pre-auth demand height (the discharge deadline's anchor).
        if (kv.second.preauthUnits > 0) {
            obj.pushKV("preauth_units", kv.second.preauthUnits);
            obj.pushKV("protested_units", kv.second.protestedUnits);
            obj.pushKV("oldest_demand_height", (uint64_t)kv.second.oldestDemandHeight);
        }
        obj.pushKV("coins", (uint64_t)kv.second.coins);
        obj.pushKV("house_status", std::string(1, eff));
        // Par redemption is open through Stressed. While the house is
        // suspended (Deferred), demanded notes are redeemable too - at
        // principal + interest; undemanded ones are not. Insolvent: none.
        // The payout comes from this wallet's coins, so only a wallet
        // holding the house's keys can redeem (CWallet::HoldsHouseKey).
        const bool fHouseKeys = haveHouse && pwallet->HoldsHouseKey(house);
        obj.pushKV("house_keys", fHouseKeys);
        uint64_t nRedeemableUnits = 0;
        if (!fHouseKeys)
            nRedeemableUnits = 0;
        else if (eff == HOUSE_STATUS_OPEN || eff == HOUSE_STATUS_STRESSED)
            nRedeemableUnits = kv.second.units;
        else if (eff == HOUSE_STATUS_DEFERRED)
            nRedeemableUnits = kv.second.demandedUnits;
        obj.pushKV("redeemable", nRedeemableUnits > 0);
        obj.pushKV("redeemable_units", nRedeemableUnits);
        // A demand can be lodged in every live state - a pre-auth queue demand
        // (or plain, on request) while the clause runs (Deferred), the formal
        // pre-auth demand at Open or Stressed.
        obj.pushKV("demandable", eff == HOUSE_STATUS_DEFERRED ||
                                 eff == HOUSE_STATUS_OPEN || eff == HOUSE_STATUS_STRESSED);
        if (haveHouse) {
            obj.pushKV("house_tier", (uint64_t)house.nTier);
            obj.pushKV("house_minted_units", house.nMintedUnits);
        }
        ret.push_back(obj);
    }
    return ret;
}

UniValue listmylp(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp))
        return NullUniValue;

    if (request.fHelp || request.params.size())
        throw std::runtime_error(
            "listmylp\n"
            "\nList this wallet's LP-share holdings, one row per pool, with the pool's\n"
            "current reserves and this wallet's pro-rata claim on them.\n"
            "\nResult:\n"
            "[\n"
            "  {\n"
            "    \"pool_id\": n,             (numeric) the pool ID (== house ID)\n"
            "    \"lp_units\": n,            (numeric) LP units held by this wallet\n"
            "    \"lp_supply\": n,           (numeric) total LP units outstanding\n"
            "    \"share_bps\": n,           (numeric) this wallet's share in basis points\n"
            "    \"my_note_units\": n,       (numeric) pro-rata note-unit claim\n"
            "    \"my_btx_sats\": n,         (numeric) pro-rata base-sat claim\n"
            "    \"note_reserve\": n,        (numeric) pool note-unit reserve\n"
            "    \"btx_reserve\": n,         (numeric) pool base-sat reserve\n"
            "    \"fee_bps\": n              (numeric) pool swap fee in basis points\n"
            "  }, ...\n"
            "]\n"
            "\nExamples:\n"
            + HelpExampleCli("listmylp", "")
            + HelpExampleRpc("listmylp", "")
        );

    ObserveSafeMode();
    // Read-only, answered on a locked wallet. It reads public keys and IsMine
    // only, which need no passphrase.
    pwallet->BlockUntilSyncedToCurrentChain();
    LOCK2(cs_main, pwallet->cs_wallet);

    std::map<uint32_t, CWallet::WalletLpHolding> holdings;
    pwallet->CollectLpHoldings(holdings);

    UniValue ret(UniValue::VARR);
    for (const auto& kv : holdings) {
        CPool pool;
        if (!ppooltree || !ppooltree->GetPool(kv.first, pool))
            continue;
        if (pool.nLpSupply == 0)
            continue;

        const uint64_t units = kv.second.units;
        uint64_t myNote  = (uint64_t)((unsigned __int128)units * pool.nNoteReserve / pool.nLpSupply);
        CAmount  myBtx   = (CAmount)((unsigned __int128)units * (uint64_t)pool.amountBtxReserve / pool.nLpSupply);
        uint64_t shareBps = (uint64_t)((unsigned __int128)units * 10000 / pool.nLpSupply);
        // Clamp to a valid upper bound. The wallet's LP collector counts our own
        // still-unconfirmed coins, but reserves/supply come from connected chain
        // state, so a pending self addliquidity would momentarily report a share
        // over 100% (more than the pool holds). You can never own more than the
        // whole pool - cap the display; it self-corrects when the add confirms.
        // Display value only; no consensus or spend path here.
        if (shareBps > 10000) shareBps = 10000;
        if (myNote > pool.nNoteReserve) myNote = pool.nNoteReserve;
        if (myBtx > pool.amountBtxReserve) myBtx = pool.amountBtxReserve;

        UniValue obj(UniValue::VOBJ);
        obj.pushKV("pool_id", (uint64_t)kv.first);
        obj.pushKV("lp_units", units);
        obj.pushKV("lp_supply", pool.nLpSupply);
        obj.pushKV("share_bps", shareBps);
        obj.pushKV("my_note_units", myNote);
        obj.pushKV("my_btx_sats", myBtx);
        obj.pushKV("note_reserve", pool.nNoteReserve);
        obj.pushKV("btx_reserve", (int64_t)pool.amountBtxReserve);
        obj.pushKV("fee_bps", (uint64_t)pool.nFeeBps);
        ret.push_back(obj);
    }
    return ret;
}

UniValue originatedeposit(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp))
        return NullUniValue;

    if (request.fHelp || request.params.size() < 4 || request.params.size() > 6)
        throw std::runtime_error(
            "originatedeposit\n"
            HELP_ROLE_HOUSE
            "\nArguments:\n"
            "1. \"id\"        (numeric, required) the house ID number\n"
            "2. \"principal\" (numeric, required) deposit principal, mg of gold\n"
            "3. \"ratebps\"   (numeric, required) annual rate in basis points (house-set)\n"
            "4. \"maturity\"  (numeric, required) absolute sidechain height the term ends at\n"
            "5. \"fee\"       (numeric or string, optional) default 0.001\n"
            "6. \"address\"   (string, optional) the saver's FreeBank P2PKH address (a member, for a members-only\n"
            "                 house; required there); default a fresh key of this wallet\n"
            "\nHouse issues a term-deposit receipt to a fresh holder key. House M-of-N\n"
            "authorized; notes plus deposits stay within the ramped escrow capacity less the notes owed by\n"
            "open swaps (gethousecapital capital_cap_mg).\n"
            + HelpRequiringPassphrase(pwallet) +
            "\nExamples:\n"
            + HelpExampleCli("originatedeposit", "1 1000000 500 5000")
            + HelpExampleRpc("originatedeposit", "1 1000000 500 5000")
        );

    ObserveSafeMode();
    const uint32_t nHouseID = request.params[0].get_int();
    const uint64_t nPrincipal = request.params[1].get_int64();
    const uint32_t nRateBps = request.params[2].get_int();
    const uint32_t nMaturityHeight = request.params[3].get_int();
    CAmount nFee = 100000;
    if (request.params.size() >= 5 && !request.params[4].isNull()) nFee = AmountFromValue(request.params[4]);
    CScript scriptRecipient;
    if (request.params.size() >= 6 && !request.params[5].get_str().empty()) {
        CTxDestination dest = DecodeDestination(request.params[5].get_str());
        if (!boost::get<CKeyID>(&dest))
            throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "The saver must be a FreeBank P2PKH address");
        scriptRecipient = GetScriptForDestination(dest);
    }

    EnsureWalletIsUnlocked(pwallet);
    pwallet->BlockUntilSyncedToCurrentChain();
    LOCK2(cs_main, pwallet->cs_wallet);

    uint256 txid;
    std::string strFail = "";
    if (!pwallet->OriginateDeposit(strFail, txid, nHouseID, nPrincipal, nRateBps, nMaturityHeight, nFee, scriptRecipient)) {
        LogPrintf("%s: %s\n", __func__, strFail);
        throw JSONRPCError(RPC_MISC_ERROR, strFail);
    }
    UniValue response(UniValue::VOBJ);
    response.pushKV("txid", txid.ToString());
    return response;
}

UniValue transferdeposit(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp))
        return NullUniValue;

    if (request.fHelp || request.params.size() < 2 || request.params.size() > 5)
        throw std::runtime_error(
            "transferdeposit\n"
            "\nArguments:\n"
            "1. \"id\"        (numeric, required) the house ID number\n"
            "2. \"principal\" (numeric, required) principal of the whole receipt to reassign\n"
            "3. \"fee\"       (numeric or string, optional) default 0.001\n"
            "4. \"address\"   (string, optional) the recipient's FreeBank P2PKH address (a member, for a\n"
            "                 members-only house); default a fresh key of this wallet, or for a members-only\n"
            "                 house the receipt's own key (a fresh key would not be a member)\n"
            "5. \"receipt\"   (string, optional) \"txid:vout\" of the receipt to transfer; needed when this wallet holds\n"
            "                 receipts of that house and principal with different terms (the refusal lists them)\n"
            "\nReassign a whole term-deposit receipt (house, principal) held by this\n"
            "wallet to a fresh recipient key. Immutable terms carry over exactly.\n"
            + HelpRequiringPassphrase(pwallet) +
            "\nExamples:\n"
            + HelpExampleCli("transferdeposit", "1 1000000")
            + HelpExampleRpc("transferdeposit", "1 1000000")
        );

    ObserveSafeMode();
    const uint32_t nHouseID = request.params[0].get_int();
    const uint64_t nPrincipal = request.params[1].get_int64();
    CAmount nFee = 100000;
    if (request.params.size() >= 3 && !request.params[2].isNull()) nFee = AmountFromValue(request.params[2]);
    CScript scriptRecipient;
    if (request.params.size() >= 4 && !request.params[3].get_str().empty()) {
        CTxDestination dest = DecodeDestination(request.params[3].get_str());
        if (!boost::get<CKeyID>(&dest))
            throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "The recipient must be a FreeBank P2PKH address");
        scriptRecipient = GetScriptForDestination(dest);
    }
    COutPoint outReceipt;
    if (request.params.size() >= 5 && !request.params[4].get_str().empty()) {
        const std::string str = request.params[4].get_str();
        const size_t nColon = str.find(':');
        uint32_t nOut = 0;
        if (nColon != 64 || !IsHex(str.substr(0, 64)) || !ParseUInt32(str.substr(65), &nOut))
            throw JSONRPCError(RPC_INVALID_PARAMETER, "receipt must be \"txid:vout\"");
        outReceipt = COutPoint(uint256S(str.substr(0, 64)), nOut);
    }

    EnsureWalletIsUnlocked(pwallet);
    pwallet->BlockUntilSyncedToCurrentChain();
    LOCK2(cs_main, pwallet->cs_wallet);

    uint256 txid;
    std::string strFail = "";
    if (!pwallet->TransferDeposit(strFail, txid, nHouseID, nPrincipal, nFee, scriptRecipient, outReceipt)) {
        LogPrintf("%s: %s\n", __func__, strFail);
        throw JSONRPCError(RPC_MISC_ERROR, strFail);
    }
    UniValue response(UniValue::VOBJ);
    response.pushKV("txid", txid.ToString());
    return response;
}

UniValue demanddeposit(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp))
        return NullUniValue;
    if (request.fHelp || request.params.size() < 2 || request.params.size() > 6)
        throw std::runtime_error(
            "demanddeposit id principal ( \"address\" fee \"choice\" bid_height )\n"
            "\nDemand payment of a MATURED deposit receipt this wallet holds (v0.2.29): the receipt moves into custody\n"
            "with a pre-authorized payout, so the house can pay it alone (dischargedeposit). Unpaid for a week\n"
            "(nDemandWindow blocks), you may protest it (protestdeposit), which puts the house under stress.\n"
            "While the house is open or stressed only.\n"
            "\nArguments:\n"
            "1. id         (numeric, required) the house\n"
            "2. principal  (numeric, required) the receipt's principal, in mg\n"
            "3. address    (string, optional) where the house must pay; default: the receipt's own key\n"
            "4. fee        (numeric, optional) default 0.001\n"
            "5. choice     (string or object, optional, default \"ecx\") from the gold and USD switch: the tokens you ask to be\n"
            "              paid in, as demandnote's choice (\"ecx\", \"gold\", \"usd\", or {\"kind\": ..., \"tokens\": [...]});\n"
            "              the receipt's principal must be at least 10 g\n"
            "6. bid_height (numeric, optional, default the next block) from the switch: the height whose bid you saw, as\n"
            "              demandnote's (it confirms only within 12 blocks of it)\n"
            "\nResult: { \"txid\": \"hex\" (keep it: protestdeposit / dischargedeposit take it),\n"
            "          \"choice\": null or {\"kind\": \"gold\"|\"usd\", \"tokens\": [\"<token id>\", ...]} (the choice signed),\n"
            "          \"bid_height\", \"expires_height\", \"priced_bid\", \"priced_bid_unit\": as demandnote's }\n"
            + HelpExampleCli("demanddeposit", "1 1000000")
            + HelpExampleCli("demanddeposit", "1 1000000 \"\" 0.001 usd"));
    ObserveSafeMode();
    const uint32_t nHouseID = request.params[0].get_int();
    const int64_t nPrincipal = request.params[1].get_int64();
    if (nPrincipal <= 0 || nPrincipal > MAX_MONEY)
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid principal");
    CScript scriptPayout;
    if (request.params.size() >= 3 && !request.params[2].isNull() && !request.params[2].get_str().empty()) {
        const CTxDestination dest = DecodeDestination(request.params[2].get_str());
        if (!IsValidDestination(dest))
            throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Invalid address");
        scriptPayout = GetScriptForDestination(dest);
    }
    CAmount nFee = 100000;
    if (request.params.size() >= 4 && !request.params[3].isNull())
        nFee = AmountFromValue(request.params[3]);
    DemandTokenChoice choice = DemandChoiceFromValue(request.params.size() >= 5 ? request.params[4] : NullUniValue);
    uint32_t nBidHeight = DemandBidHeightFromValue(request.params.size() >= 6 ? request.params[5] : NullUniValue);
    EnsureWalletIsUnlocked(pwallet);
    pwallet->BlockUntilSyncedToCurrentChain();
    uint256 txid;
    std::string strFail;
    if (!pwallet->DemandDeposit(strFail, txid, nHouseID, (uint64_t)nPrincipal, scriptPayout, nFee, &choice, &nBidHeight))
        throw JSONRPCError(RPC_MISC_ERROR, strFail);
    UniValue r(UniValue::VOBJ);
    r.pushKV("txid", txid.ToString());
    r.pushKV("choice", DemandChoiceToValue(choice));
    LOCK(cs_main);
    PushDemandPricing(r, nHouseID, nBidHeight, choice);
    return r;
}

UniValue protestdeposit(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp))
        return NullUniValue;
    if (request.fHelp || request.params.size() < 1 || request.params.size() > 2)
        throw std::runtime_error(
            "protestdeposit \"txid\" ( fee )\n"
            "\nProtest an unpaid deposit demand (v0.2.29), from nDemandWindow blocks after it: the house becomes\n"
            "stressed for its 7-day cure, and insolvent at the end unless it pays or suspends. One cure per 180 days:\n"
            "within 180 days of the last episode's end the house is insolvent at once.\n"
            "\nArguments:\n"
            "1. txid  (string, required) the demanddeposit transaction\n"
            "2. fee   (numeric, optional) default 0.001\n"
            "\nResult: { \"txid\": \"hex\" }\n"
            + HelpExampleCli("protestdeposit", "\"txid\""));
    ObserveSafeMode();
    const uint256 txidCustody = ParseHashV(request.params[0], "txid");
    CAmount nFee = 100000;
    if (request.params.size() >= 2 && !request.params[1].isNull())
        nFee = AmountFromValue(request.params[1]);
    EnsureWalletIsUnlocked(pwallet);
    pwallet->BlockUntilSyncedToCurrentChain();
    uint256 txid;
    std::string strFail;
    if (!pwallet->ProtestDeposit(strFail, txid, txidCustody, nFee))
        throw JSONRPCError(RPC_MISC_ERROR, strFail);
    UniValue r(UniValue::VOBJ);
    r.pushKV("txid", txid.ToString());
    return r;
}

UniValue dischargedeposit(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp))
        return NullUniValue;
    if (request.fHelp || request.params.size() < 1 || request.params.size() > 2)
        throw std::runtime_error(
            "dischargedeposit \"txid\"|[\"txid\",...] ( fee )\n"
            "\nPay demanded deposit receipts to their pre-authorized payouts (v0.2.29): principal plus interest at each\n"
            "one's own rate, funded from this wallet - the house's, normally. Paying a protested one lifts its protest.\n"
            "While the house is open or stressed only. One transaction pays up to 400 receipts of one house.\n"
            "At a stressed house whose till is below the floor, each receipt bears the spread a note pays there: it\n"
            "comes out of the payout and goes into the house's escrow pot.\n"
            "A receipt whose demand names gold or USD tokens is paid in one of them while it would still be within 6\n"
            "clock blocks of the demand a block after the next (a slow block still clears it), when this wallet holds\n"
            "enough (see \"entries\"); otherwise in sECX, and counted paid short. One discharge carries at most 8 tokens\n"
            "and 64 token outputs: if it can't pay a receipt in tokens that a later call still could, nothing is sent and\n"
            "the error names the receipts to leave for that call. A token discharge the next block refuses for good (a\n"
            "late or frozen delivery) is abandoned once evicted: call again.\n"
            "\nArguments:\n"
            "1. txid  (string or array of strings, required) each the transaction whose vout 0 is a demanded receipt\n"
            "         (its demanddeposit, or its protestdeposit once protested); listdepositdemands lists them\n"
            "2. fee   (numeric, optional) default 0.001\n"
            "\nResult:\n"
            "{\n"
            "  \"txid\": \"hex\",       (string) the discharge transaction\n"
            "  \"paid\": x.xxx,       (numeric) the sECX to all the receipts (a token payout's output carries a token\n"
            "                       coin's value)\n"
            "  \"spread\": x.xxx,     (numeric) what went into the escrow pot, 0 if none\n"
            "  \"protective\": b,     (boolean) this wallet holds the house's rate key and signed the house's\n"
            "                       authorisation, so the discharge holds the house's slot; without it the discharge is\n"
            "                       valid but meets the house's other ops by fee\n"
            + DischargeEntriesHelp("      \"txid\": \"hex\",          (string) the receipt's, as given\n") +
            "}\n"
            + HelpExampleCli("dischargedeposit", "\"txid\"")
            + HelpExampleCli("dischargedeposit", "'[\"txid1\",\"txid2\"]'"));
    ObserveSafeMode();
    // One txid, or an array of them (from the CLI, a JSON array in one string: the first argument stays a string so a
    // bare txid still works).
    UniValue txids = request.params[0];
    if (txids.isStr() && !txids.get_str().empty() && txids.get_str()[0] == '[') {
        UniValue parsed;
        if (!parsed.read(txids.get_str()) || !parsed.isArray())
            throw JSONRPCError(RPC_INVALID_PARAMETER, "txid: a txid, or a JSON array of txids");
        txids = parsed;
    }
    std::vector<uint256> vTxidCustody;
    if (txids.isArray()) {
        for (size_t i = 0; i < txids.size(); i++)
            vTxidCustody.push_back(ParseHashV(txids[i], "txid"));
    } else {
        vTxidCustody.push_back(ParseHashV(txids, "txid"));
    }
    CAmount nFee = 100000;
    if (request.params.size() >= 2 && !request.params[1].isNull())
        nFee = AmountFromValue(request.params[1]);
    EnsureWalletIsUnlocked(pwallet);
    pwallet->BlockUntilSyncedToCurrentChain();
    uint256 txid;
    CAmount amountPaid = 0, amountSpread = 0;
    bool fProtective = false;
    std::vector<CDischargeEntryResult> vEntries;
    std::string strFail;
    if (!pwallet->DischargeDeposit(strFail, txid, amountPaid, vTxidCustody, nFee, &fProtective, &amountSpread, &vEntries))
        throw JSONRPCError(RPC_MISC_ERROR, strFail);
    UniValue r(UniValue::VOBJ);
    r.pushKV("txid", txid.ToString());
    r.pushKV("paid", ValueFromAmount(amountPaid));
    r.pushKV("spread", ValueFromAmount(amountSpread));
    r.pushKV("protective", fProtective);
    r.pushKV("entries", DischargeEntriesToJSON(vEntries, "txid"));
    return r;
}

UniValue listdepositdemands(const JSONRPCRequest& request)
{
    if (request.fHelp || request.params.size() != 1)
        throw std::runtime_error(
            "listdepositdemands id\n"
            "\nThe deposit receipts savers have DEMANDED payment of at house `id` (v0.2.29), read from the UTXO set - so\n"
            "a house learns of every demand without being told. Pay each with dischargedeposit <txid> before\n"
            "protest_opens_at, or the saver may protest and the house becomes stressed.\n"
            "\nResult: [ { \"txid\", \"principal\", \"rate_bps\", \"maturity\", \"demand_height\", \"protested\",\n"
            "            \"protest_opens_at\", \"due_now_mg\" }, ... ]: principal and due_now_mg in mg of gold\n"
            + HelpExampleCli("listdepositdemands", "1"));
    const uint32_t nHouseID = request.params[0].get_int();
    FlushStateToDisk();
    LOCK(cs_main);
    CHouse house;
    if (!phousetree->GetHouse(nHouseID, house))
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Unknown house");
    const uint32_t nNext = (uint32_t)chainActive.Height() + 1;
    UniValue arr(UniValue::VARR);
    std::unique_ptr<CCoinsViewCursor> pcursor(pcoinsdbview->Cursor());
    while (pcursor && pcursor->Valid()) {
        COutPoint key;
        Coin coin;
        if (pcursor->GetKey(key) && pcursor->GetValue(coin) && !coin.IsSpent() && coin.fDeposit &&
                coin.nHouseID == nHouseID && NoteDemandIsPreAuth(coin.nDemandHeight) && !mempool.isSpent(key)) {
            const uint32_t nDemandH = NoteDemandHeightOf(coin.nDemandHeight);
            const uint32_t nBlocks = (uint32_t)ClockSince(coin.nDepositOriginationHeight, nNext)
                    .ValueOr(CLOCK_IF_UNKNOWN);   // clock blocks
            UniValue o(UniValue::VOBJ);
            o.pushKV("txid", key.hash.GetHex());
            o.pushKV("vout", (int)key.n);
            o.pushKV("principal", (uint64_t)coin.nDepositPrincipal);
            o.pushKV("rate_bps", (uint64_t)coin.nDepositRateBps);
            o.pushKV("maturity", (uint64_t)coin.nDepositMaturityHeight);
            o.pushKV("demand_height", (uint64_t)nDemandH);
            o.pushKV("protested", NoteDemandIsProtested(coin.nDemandHeight));
            o.pushKV("protest_opens_at", (uint64_t)ClockDeadlineHeight(std::max(nDemandH, house.nDeferEndedHeight),
                                                                       Params().GetConsensus().nDemandWindow, nNext)
                                                                               .ValueOr(DEADLINE_IF_UNKNOWN));
            // Whole mg; the interest rounded up from the family rules' switch.
            o.pushKV("due_now_mg", (uint64_t)coin.nDepositPrincipal +
                     (uint64_t)DepositMaturityInterest(coin.nDepositPrincipal, nBlocks, coin.nDepositRateBps,
                                                       FamilyRulesOn(nNext)));
            arr.push_back(o);
        }
        pcursor->Next();
    }
    return arr;
}

UniValue withdrawdeposit(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp))
        return NullUniValue;

    if (request.fHelp || request.params.size() < 2 || request.params.size() > 3)
        throw std::runtime_error(
            "withdrawdeposit\n"
            "\nArguments:\n"
            "1. \"id\"        (numeric, required) the house ID number\n"
            "2. \"principal\" (numeric, required) principal of the matured receipt to withdraw\n"
            "3. \"fee\"       (numeric or string, optional) default 0.001\n"
            "\nAt/after maturity and while the house is open, burn a matured receipt\n"
            "and receive principal + accrued interest (consensus floor) from the house.\n"
            "The payout comes from this wallet's coins (the house's reserves in this version), so the wallet\n"
            "must hold one of the house's active partner keys; from v0.2.26 it refuses otherwise.\n"
            + HelpRequiringPassphrase(pwallet) +
            "\nExamples:\n"
            + HelpExampleCli("withdrawdeposit", "1 1000000")
            + HelpExampleRpc("withdrawdeposit", "1 1000000")
        );

    ObserveSafeMode();
    const uint32_t nHouseID = request.params[0].get_int();
    const uint64_t nPrincipal = request.params[1].get_int64();
    CAmount nFee = 100000;
    if (request.params.size() >= 3) nFee = AmountFromValue(request.params[2]);

    EnsureWalletIsUnlocked(pwallet);
    pwallet->BlockUntilSyncedToCurrentChain();
    LOCK2(cs_main, pwallet->cs_wallet);

    uint256 txid;
    std::string strFail = "";
    if (!pwallet->WithdrawDeposit(strFail, txid, nHouseID, nPrincipal, nFee)) {
        LogPrintf("%s: %s\n", __func__, strFail);
        throw JSONRPCError(RPC_MISC_ERROR, strFail);
    }
    UniValue response(UniValue::VOBJ);
    response.pushKV("txid", txid.ToString());
    return response;
}

UniValue claimdeposit(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp))
        return NullUniValue;

    if (request.fHelp || request.params.size() < 2 || request.params.size() > 8)
        throw std::runtime_error(
            "claimdeposit \"id\" principal ( fee clearbills \"payoutaddress\" feebps \"relayeraddress\" \"fromaddress\" )\n"
            "\nArguments:\n"
            "1. \"id\"        (numeric, required) the house ID number\n"
            "2. \"principal\" (numeric, required) principal of the receipt to claim\n"
            "3. \"fee\"       (numeric or string, optional) default 0.001\n"
            "4. clearbills ((boolean, optional) default true: at a failed house, first clear one ready bill from its loan book (op 11, claimbillescrow, this wallet pays the fee) and ask to run again; false sends nothing and names the bill)\n"
            "\nInsolvency waterfall: burn a receipt of an INSOLVENT house and take the\n"
            "SUBORDINATED pro-rata from the escrow pot (junior to notes; capped at principal).\n"
            + std::string(CLAIM_TWO_STEP_HELP)
            + HelpRequiringPassphrase(pwallet) +
            "\nExamples:\n"
            + HelpExampleCli("claimdeposit", "1 1000000")
            + HelpExampleRpc("claimdeposit", "1 1000000")
        );

    ObserveSafeMode();
    const uint32_t nHouseID = request.params[0].get_int();
    const uint64_t nPrincipal = request.params[1].get_int64();
    const bool fFeeGiven = request.params.size() >= 3 && !request.params[2].isNull();
    CAmount nFee = 100000;
    if (fFeeGiven) nFee = AmountFromValue(request.params[2]);
    const bool fClearBills = request.params.size() <= 3 || request.params[3].isNull() ? true : request.params[3].get_bool();
    CScript scriptPayout, scriptRelayer;
    uint16_t nFeeBps = 0;
    CKeyID keyFrom;
    bool fFrom = false;
    const bool fTerms = ParseClaimRegisterTerms(request, scriptPayout, nFeeBps, scriptRelayer, keyFrom, fFrom);

    EnsureWalletIsUnlocked(pwallet);
    pwallet->BlockUntilSyncedToCurrentChain();
    LOCK2(cs_main, pwallet->cs_wallet);

    uint256 txid;
    std::string strFail = "";
    if (FamilyRulesOn(chainActive.Height() + 1)) {
        COutPoint outKey;
        if (!pwallet->RegisterDepositClaim(strFail, txid, outKey, scriptPayout, nHouseID, nPrincipal,
                                           fFeeGiven ? nFee : FAILED_CLAIM_REGISTER_FEE, nFeeBps, scriptRelayer,
                                           fFrom ? &keyFrom : nullptr)) {
            LogPrintf("%s: %s\n", __func__, strFail);
            throw JSONRPCError(RPC_MISC_ERROR, strFail);
        }
        return ClaimRegisterResult(txid, outKey, scriptPayout);
    }
    if (fTerms)
        throw JSONRPCError(RPC_INVALID_PARAMETER, "payoutaddress, feebps, relayeraddress and fromaddress are for two-step "
                                                  "claims (the family rules), which are not on at the next block on this network");
    if (!pwallet->ClaimDeposit(strFail, txid, nHouseID, nPrincipal, nFee, fClearBills)) {
        LogPrintf("%s: %s\n", __func__, strFail);
        throw JSONRPCError(RPC_MISC_ERROR, strFail);
    }
    UniValue response(UniValue::VOBJ);
    response.pushKV("txid", txid.ToString());
    return response;
}

UniValue createpool(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp))
        return NullUniValue;

    if (request.fHelp || request.params.size() < 3 || request.params.size() > 5)
        throw std::runtime_error(
            "createpool\n"
            HELP_ROLE_POOL
            "\nArguments:\n"
            "1. \"id\"        (numeric, required) the house ID (== the pool ID; one pool per house)\n"
            "2. \"noteunits\" (numeric, required) note units seeding the note side\n"
            "3. \"btxsats\"   (numeric, required) sats seeding the BTX side\n"
            "4. \"feebps\"    (numeric, optional) swap fee in basis points, default 30 (bounds 1..100)\n"
            "5. \"fee\"       (numeric or string, optional) default 0.001\n"
            "\nCharter the house's note<->BTX AMM pool (house M-of-N approved, effective-Open)\n"
            "and seed both sides. sqrt(noteunits*btxsats) must exceed the locked liquidity\n"
            "floor; the creator receives the LP shares above the lock.\n"
            + HelpRequiringPassphrase(pwallet) +
            "\nExamples:\n"
            + HelpExampleCli("createpool", "1 100000 100000")
            + HelpExampleRpc("createpool", "1 100000 100000")
        );

    ObserveSafeMode();
    const uint32_t nPoolID = request.params[0].get_int();
    const uint64_t nNoteUnits = request.params[1].get_int64();
    const CAmount amountBtx = request.params[2].get_int64();
    uint32_t nFeeBps = POOL_FEE_BPS_DEFAULT;
    if (request.params.size() >= 4) nFeeBps = request.params[3].get_int();
    CAmount nFee = 100000;
    if (request.params.size() >= 5) nFee = AmountFromValue(request.params[4]);

    EnsureWalletIsUnlocked(pwallet);
    pwallet->BlockUntilSyncedToCurrentChain();
    LOCK2(cs_main, pwallet->cs_wallet);

    if (!LaterRuleOn(Params().GetConsensus().nNotePoolTime, chainActive.Height() + 1))
        throw JSONRPCError(RPC_MISC_ERROR, "House note pools are closed on this network until its later-rules time "
                                           "(getblockchaininfo note_pools_open, later_rules_time); dollar-token pools open at dollar_pools_open");

    uint256 txid;
    std::string strFail = "";
    if (!pwallet->CreatePool(strFail, txid, nPoolID, nFeeBps, nNoteUnits, amountBtx, nFee)) {
        LogPrintf("%s: %s\n", __func__, strFail);
        throw JSONRPCError(RPC_MISC_ERROR, strFail);
    }
    UniValue response(UniValue::VOBJ);
    response.pushKV("txid", txid.ToString());
    return response;
}

UniValue addpoolliquidity(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp))
        return NullUniValue;

    if (request.fHelp || request.params.size() < 3 || request.params.size() > 4)
        throw std::runtime_error(
            "addpoolliquidity\n"
            HELP_ROLE_POOL
            "\nArguments:\n"
            "1. \"id\"        (numeric, required) the pool ID (== the house ID)\n"
            "2. \"noteunits\" (numeric, required) note units to add\n"
            "3. \"btxsats\"   (numeric, required) sats to add\n"
            "4. \"fee\"       (numeric or string, optional) default 0.001\n"
            "\nAdd liquidity to the pool. LP shares minted by the min-rule\n"
            "min(noteunits*S/X, btxsats*S/Y); an unbalanced add donates the excess.\n"
            + HelpRequiringPassphrase(pwallet) +
            "\nExamples:\n"
            + HelpExampleCli("addpoolliquidity", "1 10000 10000")
            + HelpExampleRpc("addpoolliquidity", "1 10000 10000")
        );

    ObserveSafeMode();
    const uint32_t nPoolID = request.params[0].get_int();
    const uint64_t nNoteUnits = request.params[1].get_int64();
    const CAmount amountBtx = request.params[2].get_int64();
    CAmount nFee = 100000;
    if (request.params.size() >= 4) nFee = AmountFromValue(request.params[3]);

    EnsureWalletIsUnlocked(pwallet);
    pwallet->BlockUntilSyncedToCurrentChain();
    LOCK2(cs_main, pwallet->cs_wallet);

    uint256 txid;
    std::string strFail = "";
    if (!pwallet->AddPoolLiquidity(strFail, txid, nPoolID, nNoteUnits, amountBtx, nFee)) {
        LogPrintf("%s: %s\n", __func__, strFail);
        throw JSONRPCError(RPC_MISC_ERROR, strFail);
    }
    UniValue response(UniValue::VOBJ);
    response.pushKV("txid", txid.ToString());
    return response;
}

UniValue removepoolliquidity(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp))
        return NullUniValue;

    if (request.fHelp || request.params.size() < 2 || request.params.size() > 3)
        throw std::runtime_error(
            "removepoolliquidity\n"
            "\nArguments:\n"
            "1. \"id\"       (numeric, required) the pool ID (== the house ID)\n"
            "2. \"lpunits\"  (numeric, required) LP units to burn\n"
            "3. \"fee\"      (numeric or string, optional) default 0.001\n"
            "\nBurn LP shares for the pro-rata of both sides (notes + sats). The locked\n"
            "liquidity floor is never redeemable.\n"
            + HelpRequiringPassphrase(pwallet) +
            "\nExamples:\n"
            + HelpExampleCli("removepoolliquidity", "1 5000")
            + HelpExampleRpc("removepoolliquidity", "1 5000")
        );

    ObserveSafeMode();
    const uint32_t nPoolID = request.params[0].get_int();
    const uint64_t nBurnLp = request.params[1].get_int64();
    CAmount nFee = 100000;
    if (request.params.size() >= 3) nFee = AmountFromValue(request.params[2]);

    EnsureWalletIsUnlocked(pwallet);
    pwallet->BlockUntilSyncedToCurrentChain();
    LOCK2(cs_main, pwallet->cs_wallet);

    uint256 txid;
    std::string strFail = "";
    if (!pwallet->RemovePoolLiquidity(strFail, txid, nPoolID, nBurnLp, nFee)) {
        LogPrintf("%s: %s\n", __func__, strFail);
        throw JSONRPCError(RPC_MISC_ERROR, strFail);
    }
    UniValue response(UniValue::VOBJ);
    response.pushKV("txid", txid.ToString());
    return response;
}

UniValue retirepool(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp))
        return NullUniValue;

    if (request.fHelp || request.params.size() < 1 || request.params.size() > 2)
        throw std::runtime_error(
            "retirepool\n"
            "\nArguments:\n"
            "1. \"id\"   (numeric, required) the pool ID (== the house ID)\n"
            "2. \"fee\"  (numeric or string, optional) default 0.001\n"
            "\nTerminally close a pool sitting at the locked liquidity floor (all\n"
            "issued LP removed): burns the residual note-units from the house, force-\n"
            "pays the floor BTX to the house redemption key, and deletes the record -\n"
            "letting a house that ever chartered a pool reach winddown / final settle.\n"
            "Charter M-of-N approves at any status; a single non-settled partner may\n"
            "trigger once the house is effectively insolvent.\n"
            + HelpRequiringPassphrase(pwallet) +
            "\nExamples:\n"
            + HelpExampleCli("retirepool", "1")
            + HelpExampleRpc("retirepool", "1")
        );

    ObserveSafeMode();
    const uint32_t nPoolID = request.params[0].get_int();
    CAmount nFee = 100000;
    if (request.params.size() >= 2) nFee = AmountFromValue(request.params[1]);

    EnsureWalletIsUnlocked(pwallet);
    pwallet->BlockUntilSyncedToCurrentChain();
    LOCK2(cs_main, pwallet->cs_wallet);

    uint256 txid;
    std::string strFail = "";
    if (!pwallet->RetirePool(strFail, txid, nPoolID, nFee)) {
        LogPrintf("%s: %s\n", __func__, strFail);
        throw JSONRPCError(RPC_MISC_ERROR, strFail);
    }
    UniValue response(UniValue::VOBJ);
    response.pushKV("txid", txid.ToString());
    return response;
}

UniValue swapnote(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp))
        return NullUniValue;

    if (request.fHelp || request.params.size() < 4 || request.params.size() > 5)
        throw std::runtime_error(
            "swapnote\n"
            "\nArguments:\n"
            "1. \"id\"        (numeric, required) the pool ID (== the house ID)\n"
            "2. \"direction\" (string, required) \"noteforbtx\" (notes in, sats out) or \"btxfornote\"\n"
            "3. \"amountin\"  (numeric, required) note units (noteforbtx) or sats (btxfornote) to swap in\n"
            "4. \"minout\"    (numeric, required) minimum acceptable out-amount (consensus slippage guard)\n"
            "5. \"fee\"       (numeric or string, optional) default 0.001\n"
            "\nSwap at x*y=k against the pool (fee accrues to the reserves). One pool op\n"
            "per pool per block: on a race, re-run for fresh priors.\n"
            + HelpRequiringPassphrase(pwallet) +
            "\nExamples:\n"
            + HelpExampleCli("swapnote", "1 \"noteforbtx\" 1000 980")
            + HelpExampleRpc("swapnote", "1 \"noteforbtx\" 1000 980")
        );

    ObserveSafeMode();
    const uint32_t nPoolID = request.params[0].get_int();
    const std::string strDir = request.params[1].get_str();
    bool fNoteToBtx;
    if (strDir == "noteforbtx") fNoteToBtx = true;
    else if (strDir == "btxfornote") fNoteToBtx = false;
    else throw JSONRPCError(RPC_INVALID_PARAMETER, "direction must be \"noteforbtx\" or \"btxfornote\"");
    const uint64_t nAmountIn = request.params[2].get_int64();
    const uint64_t nMinOut = request.params[3].get_int64();
    CAmount nFee = 100000;
    if (request.params.size() >= 5) nFee = AmountFromValue(request.params[4]);

    EnsureWalletIsUnlocked(pwallet);
    pwallet->BlockUntilSyncedToCurrentChain();
    LOCK2(cs_main, pwallet->cs_wallet);

    uint256 txid;
    std::string strFail = "";
    if (!pwallet->SwapNote(strFail, txid, nPoolID, fNoteToBtx, nAmountIn, nMinOut, nFee)) {
        LogPrintf("%s: %s\n", __func__, strFail);
        throw JSONRPCError(RPC_MISC_ERROR, strFail);
    }
    UniValue response(UniValue::VOBJ);
    response.pushKV("txid", txid.ToString());
    return response;
}

UniValue proposesettle(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp))
        return NullUniValue;

    if (request.fHelp || request.params.size() < 2 || request.params.size() > 5)
        throw std::runtime_error(
            "proposesettle\n"
            "\nArguments:\n"
            "1. \"ownid\"        (numeric, required) this wallet's house ID (the CREDITOR side of a residual settle)\n"
            "2. \"counterparty\" (numeric, required) the house to settle with (its wallet runs signsettle)\n"
            "3. \"maxunits\"     (numeric, optional, default 0 = all) cap the presented units (fires an exact-split consolidation if needed)\n"
            "4. \"expiryblocks\" (numeric, optional, default 72, 1 to 144) proposal + settle expiry, blocks from now\n"
            "5. \"fee\"          (numeric or string, optional) default 0.001 - used only by a consolidation step\n"
            "\nRound 1 of the settle ceremony: presents this wallet's counterparty-issued\n"
            "notes (largest single-key holding). May return a consolidation txid instead -\n"
            "re-run once it confirms. The DEBTOR must be the responder: initiate from the\n"
            "creditor's wallet (a pure equal swap may initiate from either).\n"
            + HelpRequiringPassphrase(pwallet) +
            "\nExamples:\n"
            + HelpExampleCli("proposesettle", "1 2")
            + HelpExampleRpc("proposesettle", "1 2")
        );

    ObserveSafeMode();
    const uint32_t nOwn = request.params[0].get_int();
    const uint32_t nCtpy = request.params[1].get_int();
    uint64_t nMaxUnits = 0;
    if (request.params.size() >= 3) nMaxUnits = request.params[2].get_int64();
    uint32_t nExpiryBlocks = 72;
    if (request.params.size() >= 4) {
        const int n = request.params[3].get_int();
        if (n < 1 || n > (int)SETTLE_MAX_EXPIRY_BLOCKS)
            throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("expiryblocks must be 1 to %u", SETTLE_MAX_EXPIRY_BLOCKS));
        nExpiryBlocks = (uint32_t)n;
    }
    CAmount nFee = 100000;
    if (request.params.size() >= 5) nFee = AmountFromValue(request.params[4]);

    EnsureWalletIsUnlocked(pwallet);
    pwallet->BlockUntilSyncedToCurrentChain();
    LOCK2(cs_main, pwallet->cs_wallet);

    std::string strHex, strFail;
    uint256 txidConsolidate;
    if (!pwallet->ProposeSettle(strFail, strHex, txidConsolidate, nOwn, nCtpy, nMaxUnits, nExpiryBlocks, nFee)) {
        if (!txidConsolidate.IsNull()) {
            UniValue response(UniValue::VOBJ);
            response.pushKV("status", "consolidating");
            response.pushKV("txid", txidConsolidate.ToString());
            response.pushKV("hint", strFail);
            return response;
        }
        LogPrintf("%s: %s\n", __func__, strFail);
        throw JSONRPCError(RPC_MISC_ERROR, strFail);
    }
    UniValue response(UniValue::VOBJ);
    response.pushKV("status", "proposed");
    response.pushKV("proposal", strHex);
    return response;
}

UniValue signsettle(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp))
        return NullUniValue;

    if (request.fHelp || request.params.size() < 1 || request.params.size() > 2)
        throw std::runtime_error(
            "signsettle\n"
            "\nArguments:\n"
            "1. \"proposal\" (string, required) the hex blob from the counterparty's proposesettle\n"
            "2. \"fee\"      (numeric or string, optional) default 0.001\n"
            "\nRound 2: the responder (who must be the DEBTOR, or a pure swap) presents its\n"
            "own paper, assembles + funds the final transaction (residual in sECX, at a rate inside\n"
            "the two houses' lowest-bid / highest-ask band, to\n"
            "the creditor's redemption key), signs its quorum + presenter + inputs, and\n"
            "returns the part-signed tx for the initiator's completesettle.\n"
            + HelpRequiringPassphrase(pwallet) +
            "\nExamples:\n"
            + HelpExampleCli("signsettle", "\"<proposalhex>\"")
            + HelpExampleRpc("signsettle", "\"<proposalhex>\"")
        );

    ObserveSafeMode();
    const std::string strProposal = request.params[0].get_str();
    CAmount nFee = 100000;
    if (request.params.size() >= 2) nFee = AmountFromValue(request.params[1]);

    EnsureWalletIsUnlocked(pwallet);
    pwallet->BlockUntilSyncedToCurrentChain();
    LOCK2(cs_main, pwallet->cs_wallet);

    std::string strHexTx, strFail;
    if (!pwallet->SignSettle(strFail, strHexTx, strProposal, nFee)) {
        LogPrintf("%s: %s\n", __func__, strFail);
        throw JSONRPCError(RPC_MISC_ERROR, strFail);
    }
    UniValue response(UniValue::VOBJ);
    response.pushKV("hex", strHexTx);
    return response;
}

UniValue completesettle(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp))
        return NullUniValue;

    if (request.fHelp || request.params.size() != 1)
        throw std::runtime_error(
            "completesettle\n"
            "\nArguments:\n"
            "1. \"hex\" (string, required) the part-signed tx from the counterparty's signsettle\n"
            "\nRound 3 (final): the initiator verifies the terms (a residual must pay THIS\n"
            "house's redemption key), counter-signs its quorum + presenter + inputs, and\n"
            "broadcasts. Returns the settle txid.\n"
            + HelpRequiringPassphrase(pwallet) +
            "\nExamples:\n"
            + HelpExampleCli("completesettle", "\"<txhex>\"")
            + HelpExampleRpc("completesettle", "\"<txhex>\"")
        );

    ObserveSafeMode();
    EnsureWalletIsUnlocked(pwallet);
    pwallet->BlockUntilSyncedToCurrentChain();
    LOCK2(cs_main, pwallet->cs_wallet);

    uint256 txid;
    std::string strFail;
    if (!pwallet->CompleteSettle(strFail, txid, request.params[0].get_str())) {
        LogPrintf("%s: %s\n", __func__, strFail);
        throw JSONRPCError(RPC_MISC_ERROR, strFail);
    }
    UniValue response(UniValue::VOBJ);
    response.pushKV("txid", txid.ToString());
    return response;
}

// Netting rounds (gateway/docs/freebank/NETTING_DESIGN.md s6).

static UniValue NettingConsolidating(const std::vector<uint256>& vConsolidate, const std::string& strHint)
{
    UniValue response(UniValue::VOBJ);
    response.pushKV("status", "consolidating");
    UniValue txids(UniValue::VARR);
    for (const uint256& txid : vConsolidate)
        txids.push_back(txid.ToString());
    response.pushKV("txids", txids);
    response.pushKV("hint", strHint);
    return response;
}

/** The round's one rate and this house's net (mg; negative: it pays), from a round this wallet has just returned, so the
 *  operator sees at each step what the house signs for (S1X-69). */
static void PushNettingTerms(UniValue& response, const std::string& strRound, uint32_t nOwn, const char* pszNetKey)
{
    SettleNetRoundV1 r;
    try {
        CDataStream ss(ParseHex(strRound), SER_NETWORK, PROTOCOL_VERSION);
        ss >> r;
    } catch (const std::exception&) {
        return;
    }
    response.pushKV("round_rate", r.nRoundRate);
    SettleNet n;
    std::vector<int64_t> vNet;
    std::string strFail;
    if (!SettleNetRoundBundles(r, n, vNet, strFail))
        return;
    const auto it = std::lower_bound(r.vHouseID.begin(), r.vHouseID.end(), nOwn);
    if (it != r.vHouseID.end() && *it == nOwn)
        response.pushKV(pszNetKey, vNet[it - r.vHouseID.begin()]);
}

UniValue createnetting(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp))
        return NullUniValue;

    if (request.fHelp || request.params.size() < 2 || request.params.size() > 4)
        throw std::runtime_error(
            "createnetting ownid [houses,...] ( expiryblocks fee )\n"
            "\nStarts a netting round (the Edinburgh exchange): every house in it hands in the other houses' notes\n"
            "it holds, all are burned, and only net positions are paid, in sECX at a rate inside the houses' bid/ask band. Every house signs. This house joins\n"
            "at once and pays the transaction fee. Pass the returned round to each other house's joinnetting, then\n"
            "fundnetting, then signnetting; the last signature sends it. The wallet remembers the round: as its starter\n"
            "this house funds and signs only that round, so a second createnetting by the same house voids the first.\n"
            "It also records this house's part, as joinnetting does.\n"
            "Every house checks the round's rate against the band's midpoint it computes itself; if a house posts a new\n"
            "rate before the round is sent, the round must be started again.\n"
            "\nArguments:\n"
            "1. ownid          (numeric, required) this wallet's house\n"
            "2. houses         (array, required) the other houses in the round\n"
            "3. expiryblocks   (numeric, optional, default 72, at most 144) the round expires this many blocks from now\n"
            "4. fee            (numeric or string, optional, default 0.001, at most -maxtxfee) the transaction fee, and\n"
            "                  the fee of any transfer moving notes onto one presentment key\n"
            "\nResult:\n"
            "{ \"status\": \"created\", \"round\": \"hex\" }, or { \"status\": \"consolidating\", \"txids\": [...] }:\n"
            "notes were moved onto one key; run it again once those confirm.\n"
            + HelpRequiringPassphrase(pwallet) +
            "\nExamples:\n"
            + HelpExampleCli("createnetting", "1 \"[2,3]\"")
            + HelpExampleRpc("createnetting", "1, [2,3]")
        );

    ObserveSafeMode();
    const uint32_t nOwn = request.params[0].get_int();
    std::vector<uint32_t> vHouse;
    const UniValue& houses = request.params[1].get_array();
    for (size_t i = 0; i < houses.size(); i++)
        vHouse.push_back(houses[i].get_int());
    uint32_t nExpiryBlocks = 72;
    if (request.params.size() >= 3) nExpiryBlocks = request.params[2].get_int();
    CAmount nFee = 100000;
    if (request.params.size() >= 4) nFee = AmountFromValue(request.params[3]);

    EnsureWalletIsUnlocked(pwallet);
    pwallet->BlockUntilSyncedToCurrentChain();
    LOCK2(cs_main, pwallet->cs_wallet);

    std::string strRound, strFail;
    std::vector<uint256> vConsolidate;
    if (!pwallet->CreateNetting(strFail, strRound, vConsolidate, nOwn, vHouse, nExpiryBlocks, nFee)) {
        if (!vConsolidate.empty())
            return NettingConsolidating(vConsolidate, strFail);
        throw JSONRPCError(RPC_MISC_ERROR, strFail);
    }
    UniValue response(UniValue::VOBJ);
    response.pushKV("status", "created");
    response.pushKV("round", strRound);
    return response;
}

UniValue joinnetting(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp))
        return NullUniValue;

    if (request.fHelp || request.params.size() < 2 || request.params.size() > 3)
        throw std::runtime_error(
            "joinnetting ownid \"round\" ( fee )\n"
            "\nAdds this house to a netting round: every undemanded, confirmed note of the round's other houses that\n"
            "this wallet holds, on one presentment key. Running it again replaces this house's part (until funding\n"
            "starts). The wallet records the part it builds (one round per house: joining a newer round replaces the\n"
            "record); fundnetting and signnetting go on only while the round carries that part unchanged.\n"
            "\nArguments:\n"
            "1. ownid   (numeric, required) this wallet's house\n"
            "2. round   (string, required) the round, from createnetting or the previous house\n"
            "3. fee     (numeric or string, optional, default 0.001) the fee of any transfer moving notes onto one key\n"
            "\nResult:\n"
            "{ \"status\": \"joined\", \"round_rate\": n (sats per gram), \"net_so_far\": n (this house's net in mg over the\n"
            "  houses joined so far; negative: it pays), \"round\": \"hex\" }, or { \"status\": \"consolidating\", \"txids\": [...] }.\n"
            + HelpRequiringPassphrase(pwallet) +
            "\nExamples:\n"
            + HelpExampleCli("joinnetting", "2 \"<round>\"")
            + HelpExampleRpc("joinnetting", "2, \"<round>\"")
        );

    ObserveSafeMode();
    const uint32_t nOwn = request.params[0].get_int();
    CAmount nFee = 100000;
    if (request.params.size() >= 3) nFee = AmountFromValue(request.params[2]);

    EnsureWalletIsUnlocked(pwallet);
    pwallet->BlockUntilSyncedToCurrentChain();
    LOCK2(cs_main, pwallet->cs_wallet);

    std::string strRound, strFail;
    std::vector<uint256> vConsolidate;
    if (!pwallet->JoinNetting(strFail, strRound, vConsolidate, nOwn, request.params[1].get_str(), nFee)) {
        if (!vConsolidate.empty())
            return NettingConsolidating(vConsolidate, strFail);
        throw JSONRPCError(RPC_MISC_ERROR, strFail);
    }
    UniValue response(UniValue::VOBJ);
    response.pushKV("status", "joined");
    PushNettingTerms(response, strRound, nOwn, "net_so_far");
    response.pushKV("round", strRound);
    return response;
}

UniValue fundnetting(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp))
        return NullUniValue;

    if (request.fHelp || request.params.size() != 2)
        throw std::runtime_error(
            "fundnetting ownid \"round\"\n"
            "\nOnce every house has joined: adds the confirmed coins paying this house's net debt in sECX at the round's rate (and the fee,\n"
            "for the house that started the round), with change back to this wallet. A house that owes nothing still\n"
            "runs it, to mark its part funded. Refused unless this house's presentment key and bundles are the ones this\n"
            "wallet recorded when it joined, and every bundle matches the chain. Running it again frees only the coins\n"
            "this wallet locked for the round.\n"
            "\nArguments:\n"
            "1. ownid   (numeric, required) this wallet's house\n"
            "2. round   (string, required) the round\n"
            "\nResult:\n"
            "{ \"status\": \"funded\", \"round_rate\": n (sats per gram), \"net\": n (this house's net in mg; negative: it\n"
            "  pays), \"round\": \"hex\" }\n"
            + HelpRequiringPassphrase(pwallet) +
            "\nExamples:\n"
            + HelpExampleCli("fundnetting", "2 \"<round>\"")
            + HelpExampleRpc("fundnetting", "2, \"<round>\"")
        );

    ObserveSafeMode();
    EnsureWalletIsUnlocked(pwallet);
    pwallet->BlockUntilSyncedToCurrentChain();
    LOCK2(cs_main, pwallet->cs_wallet);

    std::string strRound, strFail;
    if (!pwallet->FundNetting(strFail, strRound, request.params[0].get_int(), request.params[1].get_str()))
        throw JSONRPCError(RPC_MISC_ERROR, strFail);
    UniValue response(UniValue::VOBJ);
    response.pushKV("status", "funded");
    PushNettingTerms(response, strRound, request.params[0].get_int(), "net");
    response.pushKV("round", strRound);
    return response;
}

UniValue signnetting(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp))
        return NullUniValue;

    if (request.fHelp || request.params.size() < 2 || request.params.size() > 3)
        throw std::runtime_error(
            "signnetting ownid \"round\" ( send )\n"
            "\nOnce every house has funded: builds the round's transaction from the round and the chain, checks every\n"
            "bundle against the chain and this house's own part against what this wallet recorded when it joined and\n"
            "funded (presentment key, bundles, funding coins, change: refused if another house changed it, or for a\n"
            "round this wallet didn't join or has since replaced), and signs for this house (its partners' quorum, its\n"
            "presentment key, its inputs). The last house to sign sends it. Check the round with decodenetting first:\n"
            "signing agrees to every bundle, net and payment in it. Refused if the round doesn't expire within 144\n"
            "blocks, or if this house started it and its fee is above -maxtxfee.\n"
            "\nArguments:\n"
            "1. ownid   (numeric, required) this wallet's house\n"
            "2. round   (string, required) the round\n"
            "3. send    (boolean, optional, default true) false: when this is the last signature, return the finished\n"
            "           transaction as hex instead of sending it\n"
            "\nResult:\n"
            "{ \"status\": \"signed\", \"sent\" or \"complete\", \"round_rate\": n (sats per gram), \"net\": n (this house's net\n"
            "  position), \"pays\": x (ECX this\n"
            "  house's coins pay: its net debt, plus the fee if it started the round), \"fee\": x, \"expiryheight\": n,\n"
            "  \"round\": \"hex\", \"txid\": \"hex\" (when sent), \"hex\": \"hex\" (when complete and not sent) }\n"
            + HelpRequiringPassphrase(pwallet) +
            "\nExamples:\n"
            + HelpExampleCli("signnetting", "2 \"<round>\"")
            + HelpExampleRpc("signnetting", "2, \"<round>\"")
        );

    ObserveSafeMode();
    const bool fSend = request.params.size() < 3 || request.params[2].get_bool();
    EnsureWalletIsUnlocked(pwallet);
    pwallet->BlockUntilSyncedToCurrentChain();
    LOCK2(cs_main, pwallet->cs_wallet);

    std::string strRound, strFail, strHex;
    uint256 txid;
    int64_t nNet = 0;
    CAmount nPays = 0;
    if (!pwallet->SignNetting(strFail, strRound, txid, strHex, nNet, nPays, request.params[0].get_int(),
                              request.params[1].get_str(), fSend))
        throw JSONRPCError(RPC_MISC_ERROR, strFail);
    SettleNetRoundV1 r;
    {
        CDataStream ss(ParseHex(strRound), SER_NETWORK, PROTOCOL_VERSION);
        ss >> r;
    }
    UniValue response(UniValue::VOBJ);
    response.pushKV("status", !txid.IsNull() ? "sent" : (!strHex.empty() ? "complete" : "signed"));
    response.pushKV("round_rate", r.nRoundRate);
    response.pushKV("net", nNet);
    response.pushKV("pays", ValueFromAmount(nPays));
    response.pushKV("fee", ValueFromAmount(r.nFee));
    response.pushKV("expiryheight", (int64_t)r.nExpiryHeight);
    response.pushKV("round", strRound);
    if (!txid.IsNull())
        response.pushKV("txid", txid.ToString());
    if (!strHex.empty())
        response.pushKV("hex", strHex);
    return response;
}

UniValue decodenetting(const JSONRPCRequest& request)
{
    if (request.fHelp || request.params.size() != 1)
        throw std::runtime_error(
            "decodenetting \"round\"\n"
            "\nShows a netting round: its houses, each house's bundles, the nets once everyone has joined, the\n"
            "payments, and who has funded and signed.\n"
            "\nArguments:\n"
            "1. round   (string, required) the round\n"
            "\nExamples:\n"
            + HelpExampleCli("decodenetting", "\"<round>\"")
            + HelpExampleRpc("decodenetting", "\"<round>\"")
        );

    const std::string strHex = request.params[0].get_str();
    if (!IsHex(strHex))
        throw JSONRPCError(RPC_DESERIALIZATION_ERROR, "The round is not hex");
    SettleNetRoundV1 r;
    try {
        std::vector<unsigned char> vch = ParseHex(strHex);
        CDataStream ss(vch, SER_NETWORK, PROTOCOL_VERSION);
        ss >> r;
        if (!ss.empty())
            throw JSONRPCError(RPC_DESERIALIZATION_ERROR, "Trailing bytes in the round");
    } catch (const std::ios_base::failure&) {
        throw JSONRPCError(RPC_DESERIALIZATION_ERROR, "Undecodable round");
    }

    UniValue result(UniValue::VOBJ);
    result.pushKV("version", (int)r.nVersion);
    UniValue houses(UniValue::VARR);
    for (const uint32_t nID : r.vHouseID)
        houses.push_back((int64_t)nID);
    result.pushKV("houses", houses);
    result.pushKV("starter", (int64_t)r.nStarter);
    result.pushKV("expiryheight", (int64_t)r.nExpiryHeight);
    result.pushKV("fee", ValueFromAmount(r.nFee));

    LOCK(cs_main);   // funding values come from the UTXO set
    bool fAllFunded = r.vPart.size() == r.vHouseID.size();
    UniValue parts(UniValue::VARR);
    for (const SettleNetRoundPart& part : r.vPart) {
        UniValue p(UniValue::VOBJ);
        p.pushKV("house", (int64_t)part.nHouseID);
        p.pushKV("presentkey", HexStr(part.vchPresentKey));
        UniValue bundles(UniValue::VARR);
        for (const SettleNetRoundBundle& rb : part.vBundle) {
            UniValue b(UniValue::VOBJ);
            b.pushKV("issuer", (int64_t)rb.nIssuer);
            b.pushKV("units", (int64_t)rb.nUnits);
            b.pushKV("coins", (int64_t)rb.vCoin.size());
            bundles.push_back(b);
        }
        p.pushKV("bundles", bundles);
        p.pushKV("funded", part.fFunded);
        p.pushKV("fundingcoins", (int64_t)part.vFunding.size());
        CAmount nFunding = 0;
        bool fFound = true;
        for (const COutPoint& out : part.vFunding) {
            Coin coin;
            if (pcoinsTip->GetCoin(out, coin))
                nFunding += coin.out.nValue;
            else
                fFound = false;
        }
        if (fFound)
            p.pushKV("fundingvalue", ValueFromAmount(nFunding));   // what it pays is this less its change
        CTxDestination dest;
        p.pushKV("changeaddress", ExtractDestination(part.scriptChange, dest) ? EncodeDestination(dest) : "");
        parts.push_back(p);
        fAllFunded = fAllFunded && part.fFunded;
    }
    result.pushKV("parts", parts);

    std::string stage = r.vPart.size() < r.vHouseID.size() ? "joining" : (fAllFunded ? "signing" : "funding");
    if (r.vPart.size() == r.vHouseID.size()) {
        SettleNet n;
        std::vector<int64_t> vNet;
        std::string strFail;
        if (SettleNetRoundBundles(r, n, vNet, strFail)) {
            UniValue nets(UniValue::VARR);
            for (size_t i = 0; i < r.vHouseID.size(); i++) {
                UniValue e(UniValue::VOBJ);
                e.pushKV("house", (int64_t)r.vHouseID[i]);
                e.pushKV("net", vNet[i]);
                e.pushKV("receives", vNet[i] > 0 ? vNet[i] : 0);
                e.pushKV("pays", vNet[i] < 0 ? -vNet[i] : 0);
                nets.push_back(e);
            }
            result.pushKV("nets", nets);
        } else {
            result.pushKV("error", strFail);
        }
    }

    UniValue signedBy(UniValue::VARR);
    bool fComplete = false;
    if (!r.vchTx.empty()) {
        try {
            CMutableTransaction mtx;
            CDataStream ss(r.vchTx, SER_NETWORK, PROTOCOL_VERSION);
            ss >> mtx;
            SettleNet n;
            // Every per-house vector this reads, vPresentKey included, must be one per house: the round comes from a
            // counterparty, and a short vPresentKey would make this read past the end.
            if (DecodeSettlePayload(mtx.vchSettlePayload, n) && n.vApproverSig.size() == n.vHouseID.size() &&
                    n.vPresentSig.size() == n.vHouseID.size() && n.vPresentKey.size() == n.vHouseID.size() &&
                    n.vApproverIndex.size() == n.vHouseID.size()) {
                fComplete = true;
                for (size_t i = 0; i < n.vHouseID.size(); i++) {
                    const bool fSigned = !n.vApproverSig[i].empty() &&
                                         (n.vPresentKey[i].empty() || !n.vPresentSig[i].empty());
                    if (fSigned)
                        signedBy.push_back((int64_t)n.vHouseID[i]);
                    fComplete = fComplete && fSigned;
                }
                for (const CTxIn& in : mtx.vin)
                    fComplete = fComplete && !in.scriptSig.empty();
                if (fComplete)
                    result.pushKV("txid", mtx.GetHash().ToString());
            }
        } catch (const std::ios_base::failure&) {
            result.pushKV("error", "Undecodable transaction in the round");
        }
    }
    result.pushKV("signed", signedBy);
    result.pushKV("stage", fComplete ? "complete" : stage);
    return result;
}

UniValue listpresentable(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp))
        return NullUniValue;

    if (request.fHelp || request.params.size() != 1)
        throw std::runtime_error(
            "listpresentable\n"
            "\nArguments:\n"
            "1. \"id\" (numeric, required) the issuing house whose paper to inventory\n"
            "\nThis wallet's presentable (undemanded) notes of that issue, grouped by\n"
            "holder key, largest first - a settle bundle must ride ONE key.\n"
            "\nExamples:\n"
            + HelpExampleCli("listpresentable", "2")
            + HelpExampleRpc("listpresentable", "2")
        );

    ObserveSafeMode();
    const uint32_t nHouseID = request.params[0].get_int();
    std::vector<CWallet::PresentableGroup> vGroups;
    pwallet->ListPresentableNotes(nHouseID, vGroups);
    UniValue response(UniValue::VARR);
    for (const CWallet::PresentableGroup& g : vGroups) {
        UniValue o(UniValue::VOBJ);
        o.pushKV("holder_pubkey", HexStr(g.vchHolderPubKey));
        o.pushKV("units", g.nUnits);
        o.pushKV("coins", (uint64_t)g.nCoins);
        response.push_back(o);
    }
    return response;
}

UniValue listsettlements(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp))
        return NullUniValue;

    if (request.fHelp || request.params.size() != 0)
        throw std::runtime_error(
            "listsettlements\n"
            "\nEvery v16 settle this wallet has seen (either side), decoded - txid-keyed\n"
            "so board/panel numbers stay chain-addressable.\n"
            "\nExamples:\n"
            + HelpExampleCli("listsettlements", "")
            + HelpExampleRpc("listsettlements", "")
        );

    ObserveSafeMode();
    LOCK2(cs_main, pwallet->cs_wallet);
    UniValue response(UniValue::VARR);
    for (const auto& entry : pwallet->mapWallet) {
        const CWalletTx* pcoin = &entry.second;
        if (pcoin->tx->nVersion != TRANSACTION_SETTLE_VERSION)
            continue;
        if (pcoin->tx->nSettleOp == SETTLE_OP_NET) {
            // Netting round: per house, the units of its notes retired, its net and what it received.
            SettleNet n;
            std::vector<int64_t> vNet;
            std::vector<uint64_t> vBurn;
            if (!DecodeSettlePayload(pcoin->tx->vchSettlePayload, n) || !SettleNetPositions(n, vNet, vBurn) ||
                    n.vReceive.size() != n.vHouseID.size())
                continue;
            UniValue o(UniValue::VOBJ);
            o.pushKV("txid", entry.first.ToString());
            o.pushKV("op", "net");
            UniValue houses(UniValue::VARR);
            for (size_t i = 0; i < n.vHouseID.size(); i++) {
                UniValue h(UniValue::VOBJ);
                h.pushKV("house", (uint64_t)n.vHouseID[i]);
                h.pushKV("units_retired", vBurn[i]);
                h.pushKV("net", vNet[i]);
                h.pushKV("received_sats", n.vReceive[i]);
                houses.push_back(h);
            }
            o.pushKV("houses", houses);
            o.pushKV("confirmations", pcoin->GetDepthInMainChain());
            response.push_back(o);
            continue;
        }
        SettleExchange x;
        if (!DecodeSettlePayload(pcoin->tx->vchSettlePayload, x))
            continue;
        UniValue o(UniValue::VOBJ);
        o.pushKV("txid", entry.first.ToString());
        o.pushKV("op", "exchange");
        o.pushKV("house_a", (uint64_t)x.nHouseA);
        o.pushKV("house_b", (uint64_t)x.nHouseB);
        o.pushKV("units_a_retired", x.nUnitsANotes);
        o.pushKV("units_b_retired", x.nUnitsBNotes);
        o.pushKV("mode", x.nMode == 1 ? "residual" : "swap");
        o.pushKV("residual_sats", x.amountResidual);
        const int nDepth = pcoin->GetDepthInMainChain();
        o.pushKV("confirmations", nDepth);
        response.push_back(o);
    }
    return response;
}

UniValue registerhouse(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }

    if (request.fHelp || request.params.size() < 5 || request.params.size() > 7)
        throw std::runtime_error(
            "registerhouse\n"
            HELP_ROLE_HOUSE
            "\nArguments:\n"
            "1. \"tier\"      (numeric, required) how the house is owned, not how much it may issue (the cap is\n"
            "                 the escrow ramp and the till, gethousecapital): 0 or 1 = solo (one partner, threshold\n"
            "                 1; its pledge frees at wind-down); 2 = fixed partnership (2+ partners, threshold 2+,\n"
            "                 the set never changes); 3 = open partnership (as 2, and partners can be admitted and\n"
            "                 exit). A partnership's pledges wait the 157,680-block tail after wind-down.\n"
            "2. \"threshold\" (numeric, required) approvals M for threshold ops (1 for solo)\n"
            "3. \"classid\"   (string, required) note-class id, [a-z0-9]{1,16}, globally unique\n"
            "4. \"denommg\"   (numeric, required) note denomination unit in mg of gold\n"
            "5. \"pledges\"   (array, required) pledge amount per partner (1 entry = solo)\n"
            "6. \"fee\"       (numeric or string, optional) default 0.001\n"
            "7. \"type\"      (string, optional) \"open\" (default), \"members\" (its notes and deposit receipts\n"
            "                 go only to its members) or \"redeem\" (members-only, and notes pass only between\n"
            "                 the house and the holder). Fixed for the life of the house.\n"
            "\nRegister a discount house. This wallet holds every partner key\n"
            "(single-wallet handshake, v1).\n"
            + HelpRequiringPassphrase(pwallet) +
            "\nExamples:\n"
            + HelpExampleCli("registerhouse", "0 1 \"clyde\" 1000 \"[1.0]\"")
            + HelpExampleRpc("registerhouse", "3 2 \"ayr\" 1000 \"[1.0,1.0,1.0]\"")
        );

    ObserveSafeMode();

    const uint8_t nTier = request.params[0].get_int();
    const uint32_t nThresholdM = request.params[1].get_int();
    const std::string strClassID = request.params[2].get_str();
    const uint64_t nDenomMgGold = request.params[3].get_int64();

    std::vector<CAmount> vPledge;
    UniValue arr = request.params[4].get_array();
    for (size_t i = 0; i < arr.size(); i++)
        vPledge.push_back(AmountFromValue(arr[i]));

    CAmount nFee = 100000;
    if (request.params.size() >= 6 && !request.params[5].isNull())
        nFee = AmountFromValue(request.params[5]);

    uint8_t nFlags = 0;
    if (request.params.size() >= 7) {
        const std::string strType = request.params[6].get_str();
        if (strType == "members")
            nFlags = HOUSE_FLAG_MEMBERS_ONLY;
        else if (strType == "redeem")
            nFlags = HOUSE_FLAG_MEMBERS_ONLY | HOUSE_FLAG_REDEEM_ONLY;
        else if (strType != "open")
            throw JSONRPCError(RPC_INVALID_PARAMETER, "type must be \"open\", \"members\" or \"redeem\"");
    }

    EnsureWalletIsUnlocked(pwallet);
    pwallet->BlockUntilSyncedToCurrentChain();

    LOCK2(cs_main, pwallet->cs_wallet);

    uint256 txid;
    std::string strFail = "";
    if (!pwallet->RegisterHouse(strFail, txid, nTier, nThresholdM, strClassID, nDenomMgGold, vPledge, nFee, nFlags)) {
        LogPrintf("%s: %s\n", __func__, strFail);
        throw JSONRPCError(RPC_MISC_ERROR, strFail);
    }

    UniValue response(UniValue::VOBJ);
    response.pushKV("txid", txid.ToString());
    return response;
}

/** A house op's result gains "warning" when one of the house's escrow lists holds more than HOUSE_ESCROW_LIST_WARN
 *  coins (HouseEscrowListWarning: the list's length and the merge that shortens it). Read at the tip. */
static void PushHouseEscrowListWarning(UniValue& response, uint32_t nHouseID)
{
    LOCK(cs_main);
    CHouse house;
    if (!phousetree || !phousetree->GetHouse(nHouseID, house))
        return;
    const std::string strWarning = HouseEscrowListWarning(house);
    if (!strWarning.empty())
        response.pushKV("warning", strWarning);
}

// Members-only houses: addhousemembers / removehousemembers / purgehousemembers
static UniValue HouseMembersRPC(const JSONRPCRequest& request, uint8_t nHouseOp, const char* strName, const char* strWhat)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }
    if (request.fHelp || request.params.size() < 2 || request.params.size() > 3)
        throw std::runtime_error(
            std::string(strName) + " id [\"address\",...] ( fee )\n"
            "\n" + strWhat + "\n"
            "Approved with this wallet's partner keys (M-of-N). One member op per house per block.\n"
            "\nArguments:\n"
            "1. id          (numeric, required) the members-only house ID number\n"
            "2. members     (array, required) 1 to 256 FreeBank P2PKH addresses (keys dedicated to this house)\n"
            "3. fee         (numeric or string, optional) default 0.001\n"
            + HelpRequiringPassphrase(pwallet) +
            "\nExamples:\n"
            + HelpExampleCli(strName, "5 \"[\\\"Xaddress...\\\"]\"")
            + HelpExampleRpc(strName, "5, [\"Xaddress...\"]")
        );

    ObserveSafeMode();
    const uint32_t nHouseID = request.params[0].get_int();
    std::vector<uint160> vKeyID;
    const UniValue arr = request.params[1].get_array();
    for (size_t i = 0; i < arr.size(); i++) {
        CTxDestination dest = DecodeDestination(arr[i].get_str());
        const CKeyID* pKey = boost::get<CKeyID>(&dest);
        if (!pKey)
            throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Members are FreeBank P2PKH addresses: " + arr[i].get_str());
        vKeyID.push_back(*pKey);
    }
    CAmount nFee = 100000;
    if (request.params.size() >= 3)
        nFee = AmountFromValue(request.params[2]);

    EnsureWalletIsUnlocked(pwallet);
    pwallet->BlockUntilSyncedToCurrentChain();
    LOCK2(cs_main, pwallet->cs_wallet);

    uint256 txid;
    std::string strFail;
    if (!pwallet->HouseMembersOp(strFail, txid, nHouseOp, nHouseID, vKeyID, nFee)) {
        LogPrintf("%s: %s\n", strName, strFail);
        throw JSONRPCError(RPC_MISC_ERROR, strFail);
    }
    UniValue response(UniValue::VOBJ);
    response.pushKV("txid", txid.ToString());
    PushHouseEscrowListWarning(response, nHouseID);
    return response;
}

UniValue addhousemembers(const JSONRPCRequest& request)
{
    return HouseMembersRPC(request, HOUSE_OP_MEMBER_ADD, "addhousemembers",
        "Add members to a members-only house. They count from the next block.");
}

UniValue removehousemembers(const JSONRPCRequest& request)
{
    return HouseMembersRPC(request, HOUSE_OP_MEMBER_REMOVE, "removehousemembers",
        "Remove members from a members-only house, 3 blocks after this confirms. A removed member keeps their notes and\n"
        "can still redeem, demand, protest, claim, and pass notes back to their own key or to a member.");
}

UniValue purgehousemembers(const JSONRPCRequest& request)
{
    return HouseMembersRPC(request, HOUSE_OP_MEMBER_PURGE, "purgehousemembers",
        "Delete the records of removed members whose removal is final (they count toward the 100,000 cap until then).");
}

UniValue topuphouse(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }

    if (request.fHelp || request.params.size() < 3 || request.params.size() > 4)
        throw std::runtime_error(
            "topuphouse\n"
            "\nArguments:\n"
            "1. \"id\"      (numeric, required) the house ID number\n"
            "2. \"partner\" (numeric, required) partner index growing their pledge\n"
            "3. \"amount\"  (numeric or string, required) amount to add, at least 0.1 (the pledge minimum)\n"
            "4. \"fee\"     (numeric or string, optional) default 0.001\n"
            + HelpRequiringPassphrase(pwallet) +
            "\nExamples:\n"
            + HelpExampleCli("topuphouse", "1 0 2.5")
            + HelpExampleRpc("topuphouse", "1 0 2.5")
        );

    ObserveSafeMode();

    const uint32_t nHouseID = request.params[0].get_int();
    const uint32_t nPartnerIndex = request.params[1].get_int();
    const CAmount nAmount = AmountFromValue(request.params[2]);

    CAmount nFee = 100000;
    if (request.params.size() >= 4)
        nFee = AmountFromValue(request.params[3]);

    EnsureWalletIsUnlocked(pwallet);
    pwallet->BlockUntilSyncedToCurrentChain();

    LOCK2(cs_main, pwallet->cs_wallet);

    uint256 txid;
    std::string strFail = "";
    if (!pwallet->TopupHouse(strFail, txid, nHouseID, nPartnerIndex, nAmount, nFee)) {
        LogPrintf("%s: %s\n", __func__, strFail);
        throw JSONRPCError(RPC_MISC_ERROR, strFail);
    }

    UniValue response(UniValue::VOBJ);
    response.pushKV("txid", txid.ToString());
    PushHouseEscrowListWarning(response, nHouseID);
    return response;
}

UniValue admitpartner(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }

    if (request.fHelp || request.params.size() < 2 || request.params.size() > 3)
        throw std::runtime_error(
            "admitpartner\n"
            "\nArguments:\n"
            "1. \"id\"     (numeric, required) the house ID number (tier 3 only)\n"
            "2. \"pledge\" (numeric or string, required) the new partner's pledge\n"
            "3. \"fee\"    (numeric or string, optional) default 0.001\n"
            "\nAdmit a new partner (fresh key from this wallet) with M-of-N\n"
            "approval from the active partner keys this wallet holds.\n"
            + HelpRequiringPassphrase(pwallet) +
            "\nExamples:\n"
            + HelpExampleCli("admitpartner", "1 1.0")
            + HelpExampleRpc("admitpartner", "1 1.0")
        );

    ObserveSafeMode();

    const uint32_t nHouseID = request.params[0].get_int();
    const CAmount nPledge = AmountFromValue(request.params[1]);

    CAmount nFee = 100000;
    if (request.params.size() >= 3)
        nFee = AmountFromValue(request.params[2]);

    EnsureWalletIsUnlocked(pwallet);
    pwallet->BlockUntilSyncedToCurrentChain();

    LOCK2(cs_main, pwallet->cs_wallet);

    uint256 txid;
    std::string strFail = "";
    if (!pwallet->AdmitPartner(strFail, txid, nHouseID, nPledge, nFee)) {
        LogPrintf("%s: %s\n", __func__, strFail);
        throw JSONRPCError(RPC_MISC_ERROR, strFail);
    }

    UniValue response(UniValue::VOBJ);
    response.pushKV("txid", txid.ToString());
    PushHouseEscrowListWarning(response, nHouseID);
    return response;
}

UniValue exitpartner(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }

    if (request.fHelp || request.params.size() < 2 || request.params.size() > 3)
        throw std::runtime_error(
            "exitpartner\n"
            "\nArguments:\n"
            "1. \"id\"      (numeric, required) the house ID number (tier 3 only)\n"
            "2. \"partner\" (numeric, required) partner index leaving the house\n"
            "3. \"fee\"     (numeric or string, optional) default 0.001\n"
            "\nVoluntary partner exit. The pledge enters the tail-liability\n"
            "lock and is reclaimable after it expires.\n"
            + HelpRequiringPassphrase(pwallet) +
            "\nExamples:\n"
            + HelpExampleCli("exitpartner", "1 2")
            + HelpExampleRpc("exitpartner", "1 2")
        );

    ObserveSafeMode();

    const uint32_t nHouseID = request.params[0].get_int();
    const uint32_t nPartnerIndex = request.params[1].get_int();

    CAmount nFee = 100000;
    if (request.params.size() >= 3)
        nFee = AmountFromValue(request.params[2]);

    EnsureWalletIsUnlocked(pwallet);
    pwallet->BlockUntilSyncedToCurrentChain();

    LOCK2(cs_main, pwallet->cs_wallet);

    uint256 txid;
    std::string strFail = "";
    if (!pwallet->ExitPartner(strFail, txid, nHouseID, nPartnerIndex, nFee)) {
        LogPrintf("%s: %s\n", __func__, strFail);
        throw JSONRPCError(RPC_MISC_ERROR, strFail);
    }

    UniValue response(UniValue::VOBJ);
    response.pushKV("txid", txid.ToString());
    PushHouseEscrowListWarning(response, nHouseID);
    return response;
}

UniValue winddownhouse(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }

    if (request.fHelp || request.params.size() < 1 || request.params.size() > 2)
        throw std::runtime_error(
            "winddownhouse\n"
            "\nArguments:\n"
            "1. \"id\"   (numeric, required) the house ID number\n"
            "2. \"fee\"  (numeric or string, optional) default 0.001\n"
            "\nVoluntarily close a house (M-of-N approval). Multi-partner\n"
            "pledges enter the tail lock; solo pledges unlock immediately.\n"
            "Where the house's escrow lists can be spent (the family rules'\n"
            "switch), it spends every live coin on them: the change coins go to\n"
            "the partners by live pledge, the locked till to this wallet. Each\n"
            "list must hold one coin: with more it sends the merge first, and\n"
            "asks to be run again once that confirms.\n"
            + HelpRequiringPassphrase(pwallet) +
            "\nExamples:\n"
            + HelpExampleCli("winddownhouse", "1")
            + HelpExampleRpc("winddownhouse", "1")
        );

    ObserveSafeMode();

    const uint32_t nHouseID = request.params[0].get_int();

    CAmount nFee = 100000;
    if (request.params.size() >= 2)
        nFee = AmountFromValue(request.params[1]);

    EnsureWalletIsUnlocked(pwallet);
    pwallet->BlockUntilSyncedToCurrentChain();

    LOCK2(cs_main, pwallet->cs_wallet);

    uint256 txid;
    std::string strFail = "";
    if (!pwallet->WinddownHouse(strFail, txid, nHouseID, nFee)) {
        LogPrintf("%s: %s\n", __func__, strFail);
        throw JSONRPCError(RPC_MISC_ERROR, strFail);
    }

    UniValue response(UniValue::VOBJ);
    response.pushKV("txid", txid.ToString());
    PushHouseEscrowListWarning(response, nHouseID);
    return response;
}

UniValue attesthouse(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }

    if (request.fHelp || request.params.size() < 1 || request.params.size() > 3)
        throw std::runtime_error(
            "attesthouse\n"
            "\nArguments:\n"
            "1. \"id\"         (numeric, required) the house ID number\n"
            "2. \"fee\"        (numeric or string, optional) default 0.001\n"
            "3. \"allowzero\"  (boolean, optional) default false: attest zero sECX on purpose. Without it the\n"
            "                 wallet refuses an attestation that would prove zero while the house last proved more\n"
            "\nAttest the house's sECX: proves this wallet's plain\n"
            "confirmed coins as the house's liquid till (sECX, counted in grams at its\n"
            "30-day highest ask). An attestation never stresses a house: a till below 2%\n"
            "of notes only stops issuing. For a suspended house, a till back at 2% of\n"
            "notes lifts the suspension.\n"
            + HelpRequiringPassphrase(pwallet) +
            "\nExamples:\n"
            + HelpExampleCli("attesthouse", "1")
            + HelpExampleRpc("attesthouse", "1")
        );

    ObserveSafeMode();

    const uint32_t nHouseID = request.params[0].get_int();

    CAmount nFee = 100000;
    if (request.params.size() >= 2)
        nFee = AmountFromValue(request.params[1]);
    const bool fAllowZero = request.params.size() >= 3 && request.params[2].get_bool();

    EnsureWalletIsUnlocked(pwallet);
    pwallet->BlockUntilSyncedToCurrentChain();

    LOCK2(cs_main, pwallet->cs_wallet);

    uint256 txid;
    std::string strFail = "";
    if (!pwallet->AttestHouse(strFail, txid, nHouseID, nFee, fAllowZero)) {
        LogPrintf("%s: %s\n", __func__, strFail);
        throw JSONRPCError(RPC_MISC_ERROR, strFail);
    }

    UniValue response(UniValue::VOBJ);
    response.pushKV("txid", txid.ToString());
    PushHouseEscrowListWarning(response, nHouseID);
    return response;
}

static UniValue DeferOrRenewRPC(const JSONRPCRequest& request, bool fRenew)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp))
        return NullUniValue;

    const char* name = fRenew ? "renewdeferral" : "deferhouse";
    if (request.fHelp || request.params.size() < 1 || request.params.size() > 2)
        throw std::runtime_error(
            std::string(name) + "\n"
            "\nArguments:\n"
            "1. \"id\"   (numeric, required) the house ID number\n"
            "2. \"fee\"  (numeric or string, optional) default 0.001\n"
            + (fRenew
                ? "\nRETIRED in v0.2.18: a suspension can't be extended, so there is nothing\n"
                  "to renew. Always returns an error.\n"
                : "\nInvoke the option clause (ARCH s7 Option (c)): a STRESSED house\n"
                  "suspends payment for at most 12 months, then becomes Insolvent. Holders queue (demandnote)\n"
                  "and earn the scheduled rate (gethouse defer_interest_bps) from the date\n"
                  "of demand; the house may pay demanded notes while suspended. Recovery\n"
                  "(an attestation proving a till of 2% of notes) lifts it. A suspended house that\n"
                  "misses 2 attestation cadences and then stays silent until\n"
                  "defer_silence_insolvent_height becomes Insolvent. Refused at Open\n"
                  "(nothing to defer) and at Insolvent (resolution, never suspension).\n"
                  "Repeat suspensions are allowed.\n")
            + HelpRequiringPassphrase(pwallet) +
            "\nExamples:\n"
            + HelpExampleCli(name, "1")
            + HelpExampleRpc(name, "1")
        );

    // The op is invalid from block 0. Say so plainly, before touching the
    // wallet, rather than "Method not found".
    if (fRenew)
        throw JSONRPCError(RPC_MISC_ERROR, "renewdeferral is retired (v0.2.18): a suspension can't be extended, "
                                           "so there is nothing to renew. Keep attesting on cadence; a recovery "
                                           "attestation proving a till of 2% of notes reopens the house.");

    ObserveSafeMode();
    const uint32_t nHouseID = request.params[0].get_int();
    CAmount nFee = 100000;
    if (request.params.size() >= 2)
        nFee = AmountFromValue(request.params[1]);

    EnsureWalletIsUnlocked(pwallet);
    pwallet->BlockUntilSyncedToCurrentChain();
    LOCK2(cs_main, pwallet->cs_wallet);

    uint256 txid;
    std::string strFail = "";
    const bool ok = pwallet->DeferHouse(strFail, txid, nHouseID, nFee);
    if (!ok) {
        LogPrintf("%s: %s\n", __func__, strFail);
        throw JSONRPCError(RPC_MISC_ERROR, strFail);
    }
    UniValue response(UniValue::VOBJ);
    response.pushKV("txid", txid.ToString());
    PushHouseEscrowListWarning(response, nHouseID);
    return response;
}

UniValue releasereserves(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp))
        return NullUniValue;

    if (request.fHelp || request.params.size() < 1 || request.params.size() > 2)
        throw std::runtime_error(
            "releasereserves\n"
            "\nArguments:\n"
            "1. \"id\"   (numeric, required) the house ID number\n"
            "2. \"fee\"  (numeric or string, optional) default 0.001\n"
            "\nTake the house's locked till back out of consensus custody. Invoking\n"
            "the option clause LOCKS the attested reserves into the pot the holders\n"
            "can claim from; they come back only once the clause has been lifted\n"
            "(the house is effectively Open again), so it can pay its queue.\n"
            + HelpRequiringPassphrase(pwallet) +
            "\nExamples:\n"
            + HelpExampleCli("releasereserves", "1")
            + HelpExampleRpc("releasereserves", "1")
        );

    ObserveSafeMode();
    const uint32_t nHouseID = request.params[0].get_int();
    CAmount nFee = 100000;
    if (request.params.size() >= 2) nFee = AmountFromValue(request.params[1]);

    EnsureWalletIsUnlocked(pwallet);
    pwallet->BlockUntilSyncedToCurrentChain();
    LOCK2(cs_main, pwallet->cs_wallet);

    uint256 txid;
    std::string strFail = "";
    if (!pwallet->ReleaseReserves(strFail, txid, nHouseID, nFee)) {
        LogPrintf("%s: %s\n", __func__, strFail);
        throw JSONRPCError(RPC_MISC_ERROR, strFail);
    }
    UniValue response(UniValue::VOBJ);
    response.pushKV("txid", txid.ToString());
    PushHouseEscrowListWarning(response, nHouseID);
    return response;
}

UniValue deferhouse(const JSONRPCRequest& request)   { return DeferOrRenewRPC(request, false); }
UniValue renewdeferral(const JSONRPCRequest& request) { return DeferOrRenewRPC(request, true); }

UniValue reclaimpledge(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }

    if (request.fHelp || request.params.size() < 2 || request.params.size() > 4)
        throw std::runtime_error(
            "reclaimpledge\n"
            "\nArguments:\n"
            "1. \"id\"      (numeric, required) the house ID number\n"
            "2. \"partner\" (numeric, required) partner index reclaiming\n"
            "3. \"fee\"     (numeric or string, optional) default 0.001\n"
            "4. clearbills ((boolean, optional) default true: at a failed house, first clear one ready bill from its loan book (op 11, claimbillescrow, this wallet pays the fee) and ask to run again; false sends nothing and names the bill; the residual settle at an insolvent house only)\n"
            "\nReclaim a tail-expired pledge (or a solo pledge after wind-down).\n"
            + HelpRequiringPassphrase(pwallet) +
            "\nExamples:\n"
            + HelpExampleCli("reclaimpledge", "1 0")
            + HelpExampleRpc("reclaimpledge", "1 0")
        );

    ObserveSafeMode();

    const uint32_t nHouseID = request.params[0].get_int();
    const uint32_t nPartnerIndex = request.params[1].get_int();

    CAmount nFee = 100000;
    if (request.params.size() >= 3)
        nFee = AmountFromValue(request.params[2]);
    const bool fClearBills = request.params.size() <= 3 || request.params[3].isNull() ? true : request.params[3].get_bool();

    EnsureWalletIsUnlocked(pwallet);
    pwallet->BlockUntilSyncedToCurrentChain();

    LOCK2(cs_main, pwallet->cs_wallet);

    uint256 txid;
    std::string strFail = "";
    if (!pwallet->ReclaimPledge(strFail, txid, nHouseID, nPartnerIndex, nFee, fClearBills)) {
        LogPrintf("%s: %s\n", __func__, strFail);
        throw JSONRPCError(RPC_MISC_ERROR, strFail);
    }

    UniValue response(UniValue::VOBJ);
    response.pushKV("txid", txid.ToString());
    PushHouseEscrowListWarning(response, nHouseID);
    return response;
}

UniValue closehouse(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }

    if (request.fHelp || request.params.size() < 1 || request.params.size() > 3)
        throw std::runtime_error(
            "closehouse\n"
            "\nArguments:\n"
            "1. \"id\"   (numeric, required) the house ID number\n"
            "2. \"fee\"  (numeric or string, optional) default 0.001, paid from this wallet\n"
            "3. clearbills ((boolean, optional) default true: at a failed house, first clear one ready bill from its loan book (op 11, claimbillescrow, this wallet pays the fee) and ask to run again; false sends nothing and names the bill)\n"
            "\nClose a failed house once its claim window has closed (v0.2.28): two years after it became insolvent\n"
            "(gethouse: insolvent_since, claim_window_closes). Anyone may close it. The partners get exactly their\n"
            "residual (if the escrow covered notes and deposits at par); everything else in its escrow goes to the\n"
            "noteholders' mutual fund output, locked until the fund is built. Claims are refused from then on.\n"
            + HelpRequiringPassphrase(pwallet) +
            "\nResult:\n"
            "{ \"txid\": \"hex\", \"to_mutual_fund\": x.xxx }\n"
            "\nExamples:\n"
            + HelpExampleCli("closehouse", "3")
            + HelpExampleRpc("closehouse", "3")
        );

    ObserveSafeMode();
    const uint32_t nHouseID = request.params[0].get_int();
    CAmount nFee = 100000;
    if (request.params.size() >= 2 && !request.params[1].isNull())
        nFee = AmountFromValue(request.params[1]);
    const bool fClearBills = request.params.size() <= 2 || request.params[2].isNull() ? true : request.params[2].get_bool();

    EnsureWalletIsUnlocked(pwallet);
    pwallet->BlockUntilSyncedToCurrentChain();

    uint256 txid;
    CAmount amountFund = 0;
    std::string strFail = "";
    if (!pwallet->CloseHouse(strFail, txid, amountFund, nHouseID, nFee, fClearBills)) {
        LogPrintf("%s: %s\n", __func__, strFail);
        throw JSONRPCError(RPC_MISC_ERROR, strFail);
    }
    UniValue response(UniValue::VOBJ);
    response.pushKV("txid", txid.ToString());
    PushHouseEscrowListWarning(response, nHouseID);
    response.pushKV("to_mutual_fund", ValueFromAmount(amountFund));
    return response;
}

/** The optional margin_bps argument of a bill repayment (0-2500, default 50). */
static uint32_t ParseBillMarginBps(const JSONRPCRequest& request, size_t nIndex)
{
    if (request.params.size() <= nIndex || request.params[nIndex].isNull())
        return DEFAULT_BILL_RATE_MARGIN_BPS;
    const int64_t n = request.params[nIndex].get_int64();
    if (n < 0 || n > (int64_t)MAX_BILL_RATE_MARGIN_BPS)
        throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("margin_bps must be 0..%u", MAX_BILL_RATE_MARGIN_BPS));
    return (uint32_t)n;
}

UniValue retirebill(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }

    if (request.fHelp || request.params.size() < 1 || request.params.size() > 4)
        throw std::runtime_error(
            "retirebill\n"
            "\nArguments:\n"
            "1. \"id\"     (numeric, required) the bill ID number\n"
            "2. \"fee\"    (numeric or string, optional) default 0.001\n"
            "3. \"notes\"  (numeric, optional) default 0. A bill a discount house holds\n"
            "             only: pay up to this many units of the house's OWN notes,\n"
            "             burned at par (1 unit = 1 mg of face); the rest is paid in\n"
            "             sECX at the bill's reference house's 30-day highest ask, and at least the bond's\n"
            "             share of it (D-2026-11-20-1). Whole plain (undemanded) note coins are burned, the\n"
            "             largest that still fit, never more than face.\n"
            "4. \"margin_bps\" (numeric, optional, 0-2500) default 50. The sECX part is paid at the ask\n"
            "             plus this margin (50 = 0.5%), rounded up, so an ask raised before the\n"
            "             repayment confirms doesn't strand it; the margin goes to the holder.\n"
            "             0 names the ask exactly.\n"
            "\nRetire a bill: the drawee (acceptor) pays face to the current\n"
            "holder and reclaims the escrow bond.\n"
            "\nIf a discount house holds the bill this dispatches to the house-held\n"
            "form (op 8's twin, op 7) automatically - same authority, same money, and\n"
            "the face lands on the owning house's pinned custody key. The bill leaves\n"
            "that house's loan book as it retires. With \"notes\" it is op 9 (v0.2.27):\n"
            "the notes burned leave the house's notes outstanding too.\n"
            "\nOnce that house is suspended or insolvent (v0.2.28) it is op 10 instead:\n"
            "the face goes into the HOUSE'S ESCROW, where its noteholders and savers\n"
            "can reach it, never to the custody key (\"notes\" still burns its notes).\n"
            + HelpRequiringPassphrase(pwallet) +
            "\nResult:\n"
            "{\n"
            "  \"txid\": \"hex\",          (string)\n"
            "  \"notes_burned\": n       (numeric, only with \"notes\") units burned\n"
            "}\n"
            "\nExamples:\n"
            + HelpExampleCli("retirebill", "1")
            + HelpExampleCli("retirebill", "1 0.001 50000000")
            + HelpExampleRpc("retirebill", "1")
        );

    ObserveSafeMode();

    const uint32_t nBillID = request.params[0].get_int();

    CAmount nFee = 100000;
    if (request.params.size() >= 2 && !request.params[1].isNull())
        nFee = AmountFromValue(request.params[1]);

    uint64_t nNoteUnits = 0;
    if (request.params.size() >= 3 && !request.params[2].isNull()) {
        const int64_t n = request.params[2].get_int64();
        if (n < 0 || n > MAX_MONEY)
            throw JSONRPCError(RPC_INVALID_PARAMETER, "notes must be 0..MAX_MONEY units");
        nNoteUnits = (uint64_t)n;
    }
    const uint32_t nMarginBps = ParseBillMarginBps(request, 3);

    EnsureWalletIsUnlocked(pwallet);
    pwallet->BlockUntilSyncedToCurrentChain();

    LOCK2(cs_main, pwallet->cs_wallet);

    uint256 txid;
    uint64_t nBurned = 0;
    std::string strFail = "";
    if (!pwallet->RetireBill(strFail, txid, nBillID, nFee, nNoteUnits, &nBurned, nMarginBps)) {
        LogPrintf("%s: %s\n", __func__, strFail);
        throw JSONRPCError(RPC_MISC_ERROR, strFail);
    }

    UniValue response(UniValue::VOBJ);
    response.pushKV("txid", txid.ToString());
    if (nNoteUnits > 0)
        response.pushKV("notes_burned", (int64_t)nBurned);
    return response;
}

UniValue claimbillescrow(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }

    if (request.fHelp || request.params.size() < 1 || request.params.size() > 2)
        throw std::runtime_error(
            "claimbillescrow\n"
            "\nArguments:\n"
            "1. \"id\"   (numeric, required) the bill ID number\n"
            "2. \"fee\"  (numeric or string, optional) default 0.001\n"
            "\nDefault settlement: after maturity + grace the current holder\n"
            "claims the escrow bond.\n"
            "\nIf a discount house holds the bill this dispatches to the house-held\n"
            "form (op 8), whose authority is the owning house's M-of-N QUORUM rather\n"
            "than the single custody key - so run it from the HOUSE's wallet, and the\n"
            "proceeds go to that house's custody key.\n"
            "\nOnce that house is suspended or insolvent (v0.2.28) it is op 11 instead:\n"
            "ANYONE may run it, and the bond goes into the house's escrow.\n"
            + HelpRequiringPassphrase(pwallet) +
            "\nExamples:\n"
            + HelpExampleCli("claimbillescrow", "1")
            + HelpExampleRpc("claimbillescrow", "1")
        );

    ObserveSafeMode();

    const uint32_t nBillID = request.params[0].get_int();

    CAmount nFee = 100000;
    if (request.params.size() >= 2)
        nFee = AmountFromValue(request.params[1]);

    EnsureWalletIsUnlocked(pwallet);
    pwallet->BlockUntilSyncedToCurrentChain();

    LOCK2(cs_main, pwallet->cs_wallet);

    uint256 txid;
    std::string strFail = "";
    if (!pwallet->ClaimBillEscrow(strFail, txid, nBillID, nFee)) {
        LogPrintf("%s: %s\n", __func__, strFail);
        throw JSONRPCError(RPC_MISC_ERROR, strFail);
    }

    UniValue response(UniValue::VOBJ);
    response.pushKV("txid", txid.ToString());
    return response;
}

//
// The discount ceremony. Three messages because a discount
// carries TWO authorities over ONE digest that binds both the input set and the
// output set: neither side can sign until the transaction is complete, and only
// the buying house can complete it.
//

UniValue proposediscount(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp))
        return NullUniValue;

    if (request.fHelp || request.params.size() < 3 || request.params.size() > 4)
        throw std::runtime_error(
            "proposediscount\n"
            HELP_ROLE_BILL
            "\nArguments:\n"
            "1. \"id\"           (numeric, required) the bill to sell\n"
            "2. \"houseid\"      (numeric, required) the house asked to buy it\n"
            "3. \"price_mg\"     (numeric, required) the notes offered, in mg of gold (a whole number); 0 < price <=\n"
            "                  face (v1.1.1; v1.1.0 read an 8-decimal amount here, x1e8)\n"
            "4. \"expiryblocks\" (numeric, optional, default 252, 1 to 1008) blocks from now the offer stays live\n"
            "\nRound 1, from the SELLER's wallet: offer this wallet's bill to a discount\n"
            "house. Returns an unsigned proposal blob to hand to the house, which runs\n"
            "signdiscount. Nothing is signed here. The wallet remembers the proposal: one\n"
            "live proposal per bill (a newer one replaces it), and completediscount signs\n"
            "only a transaction that carries it (this bill, this house, at least this price,\n"
            "no later expiry) and re-verifies every other term against the chain.\n"
            "\nResult:\n"
            "{\n"
            "  \"status\": \"proposed\",\n"
            "  \"proposal\": \"hex\"    (string) hand this to the buying house\n"
            "}\n"
            "\nExamples:\n"
            + HelpExampleCli("proposediscount", "1 3 9500000")
            + HelpExampleRpc("proposediscount", "1, 3, 9500000")
        );

    ObserveSafeMode();
    const uint32_t nBillID = request.params[0].get_int();
    const uint32_t nHouseID = request.params[1].get_int();
    const CAmount amountPrice = MgFromValue(request.params[2], "price_mg");
    uint32_t nExpiryBlocks = 0;
    if (request.params.size() >= 4) {
        const int n = request.params[3].get_int();
        if (n < 1 || n > (int)BILL_DISCOUNT_MAX_EXPIRY_AHEAD)
            throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("expiryblocks must be 1 to %u", BILL_DISCOUNT_MAX_EXPIRY_AHEAD));
        nExpiryBlocks = (uint32_t)n;
    }

    EnsureWalletIsUnlocked(pwallet);
    pwallet->BlockUntilSyncedToCurrentChain();

    std::string strHex, strFail;
    if (!pwallet->ProposeDiscount(strFail, strHex, nBillID, nHouseID, amountPrice, nExpiryBlocks)) {
        LogPrintf("%s: %s\n", __func__, strFail);
        throw JSONRPCError(RPC_MISC_ERROR, strFail);
    }
    UniValue response(UniValue::VOBJ);
    response.pushKV("status", "proposed");
    response.pushKV("proposal", strHex);
    return response;
}

UniValue signdiscount(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp))
        return NullUniValue;

    if (request.fHelp || request.params.size() < 1 || request.params.size() > 2)
        throw std::runtime_error(
            "signdiscount\n"
            HELP_ROLE_HOUSE
            "\nArguments:\n"
            "1. \"proposal\" (string, required) the hex blob from the seller's proposediscount\n"
            "2. \"fee\"      (numeric or string, optional) default 0.001; must clear the\n"
            "                endorsement fee floor for the bill's chain length\n"
            "\nRound 2, from the BUYING HOUSE's wallet: assemble and fund the whole\n"
            "transaction, mint the priced note leg to the seller, prove a till of 2% of\n"
            "notes (sECX at the house's 30-day highest ask), and sign the house quorum plus the house's own inputs.\n"
            "Returns the part-signed transaction for the seller's completediscount.\n"
            "\nEvery claim in the proposal is re-derived from the chain here; only the\n"
            "price and the expiry are the seller's to set.\n"
            "\nResult:\n"
            "{\n"
            "  \"hex\": \"...\",          (string) hand this back to the seller\n"
            "  \"face_mg\": n,           (numeric) what the drawee owes at maturity, mg of gold\n"
            "  \"price_mg\": n,          (numeric) what the house pays now (new notes to the seller), mg of gold\n"
            "  \"bond\": x.xxx,          (numeric) the seller's bond in escrow, sECX\n"
            "  \"ref_house_id\": n,      (numeric) the bill's reference house: the drawee repays at its 30-day highest ask\n"
            "  \"repay_rate\": n,        (numeric) sats per gram the face repays at: the reference house's 30-day highest ask\n"
            "                            (null: no rate)\n"
            "  \"price_rate\": n,        (numeric) sats per gram the price is worth: this house's own 30-day highest ask, the\n"
            "                            rate its notes are counted at (null: no rate)\n"
            "  \"max_deficiency\": x.xxx, (numeric) face at repay_rate not covered by the bond, sECX (null without repay_rate)\n"
            "  \"max_loss\": x.xxx,      (numeric) price at price_rate minus bond, sECX: the most the house loses if the drawee\n"
            "                            pays nothing (null without price_rate). Recourse to the seller is CAPPED at the bond,\n"
            "                            not added to it\n"
            "  \"warning\": \"...\"        (string) empty, or why to check before handing the hex over: the face at repay_rate is\n"
            "                            below the price at price_rate (even paid in full, the bill returns less than its notes\n"
            "                            cost), or a rate is missing\n"
            "}\n"
            "\nExamples:\n"
            + HelpExampleCli("signdiscount", "\"<proposalhex>\"")
            + HelpExampleRpc("signdiscount", "\"<proposalhex>\"")
        );

    ObserveSafeMode();
    const std::string strProposal = request.params[0].get_str();
    CAmount nFee = 100000;
    if (request.params.size() >= 2) nFee = AmountFromValue(request.params[1]);

    EnsureWalletIsUnlocked(pwallet);
    pwallet->BlockUntilSyncedToCurrentChain();

    std::string strHexTx, strFail;
    DiscountFigures figures;
    if (!pwallet->SignDiscount(strFail, strHexTx, strProposal, nFee, &figures)) {
        LogPrintf("%s: %s\n", __func__, strFail);
        throw JSONRPCError(RPC_MISC_ERROR, strFail);
    }
    UniValue response(UniValue::VOBJ);
    response.pushKV("hex", strHexTx);
    // Show what the house takes on, so the bond and the seller's recourse cannot be counted twice by accident: recourse
    // is capped at the bond. SignDiscount worked these out from the same chain state it signed against: the face at the
    // bill's reference house's 30-day highest ask (D-2026-11-20-1: what the drawee repays), the price at this house's own
    // 30-day highest ask (the notes it pays with).
    response.pushKV("face_mg", figures.nFaceMg);
    response.pushKV("price_mg", figures.nPriceMg);
    response.pushKV("bond", ValueFromAmount(figures.amountBond));
    response.pushKV("ref_house_id", (uint64_t)figures.nRefHouseID);
    response.pushKV("repay_rate", figures.nRepayRate != 0 ? UniValue(figures.nRepayRate) : NullUniValue);
    response.pushKV("price_rate", figures.nPriceRate != 0 ? UniValue(figures.nPriceRate) : NullUniValue);
    response.pushKV("max_deficiency", figures.nRepayRate != 0 ? ValueFromAmount(figures.amountMaxDeficiency) : NullUniValue);
    response.pushKV("max_loss", figures.nPriceRate != 0 ? ValueFromAmount(figures.amountMaxLoss) : NullUniValue);
    response.pushKV("warning", figures.strWarning);
    return response;
}

UniValue completediscount(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp))
        return NullUniValue;

    if (request.fHelp || request.params.size() != 1)
        throw std::runtime_error(
            "completediscount\n"
            "\nArguments:\n"
            "1. \"hex\" (string, required) the part-signed tx from the house's signdiscount\n"
            "\nRound 3 (final), from the SELLER's wallet: check the transaction against\n"
            "this wallet's live proposal for the bill (proposediscount: the same bill and\n"
            "house, at least the offered price, no later expiry; refused without one),\n"
            "re-verify every term against the chain - the custody key, the face, the\n"
            "maturity, and that the whole price reaches this wallet and nothing else in\n"
            "the transaction pays it - then sign the endorsement link, the shared digest\n"
            "with that link, and the title input, and broadcast. The proposal is then\n"
            "used up. Returns the discount txid.\n"
            "\nExamples:\n"
            + HelpExampleCli("completediscount", "\"<txhex>\"")
            + HelpExampleRpc("completediscount", "\"<txhex>\"")
        );

    ObserveSafeMode();
    EnsureWalletIsUnlocked(pwallet);
    pwallet->BlockUntilSyncedToCurrentChain();

    uint256 txid;
    std::string strFail;
    if (!pwallet->CompleteDiscount(strFail, txid, request.params[0].get_str())) {
        LogPrintf("%s: %s\n", __func__, strFail);
        throw JSONRPCError(RPC_MISC_ERROR, strFail);
    }
    UniValue response(UniValue::VOBJ);
    response.pushKV("txid", txid.ToString());
    return response;
}

UniValue recoursebill(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp))
        return NullUniValue;

    if (request.fHelp || request.params.size() < 1 || request.params.size() > 3)
        throw std::runtime_error(
            "recoursebill\n"
            "\nArguments:\n"
            "1. \"id\"   (numeric, required) the dishonoured bill\n"
            "2. \"fee\"  (numeric or string, optional) default 0.001\n"
            "3. \"margin_bps\" (numeric, optional, 0-2500) default 50: the face is valued at the ask plus this\n"
            "             margin, rounded up, so an ask raised before it confirms doesn't strand it\n"
            "\nTake recourse on a dishonoured bill: a liable party pays the current\n"
            "holder at or above its best alternative and takes the position by\n"
            "subrogation. No title spend and no holder signature are involved, which is\n"
            "what makes it work against an uncooperative holder.\n"
            "\nThe payer key is chosen automatically: the first key of the liable set\n"
            "this wallet holds - the drawer, or any endorser up to and including the one\n"
            "that delivered the bill to the current holder. The acceptor is NOT liable\n"
            "(its escrow bond already answers). Never legal on house-held paper.\n"
            "\nThe payment is the floor: face-or-escrow, whichever is larger, on an\n"
            "ACTIVE bill past maturity + grace; the deficiency (face - escrow) on one\n"
            "already defaulted.\n"
            "\nOn a bill a house's quorum defaulted (op 8), the first recourse pays that\n"
            "house's custody key; while the house is Deferred or Insolvent the payment\n"
            "goes to its escrow instead. Paid after the insolvency snapshot, that money\n"
            "is outside the frozen pot: it goes to the mutual fund when the house\n"
            "closes, not to the claims. Once the house is closed no recourse is taken.\n"
            + HelpRequiringPassphrase(pwallet) +
            "\nExamples:\n"
            + HelpExampleCli("recoursebill", "1")
            + HelpExampleRpc("recoursebill", "1")
        );

    ObserveSafeMode();
    const uint32_t nBillID = request.params[0].get_int();
    CAmount nFee = 100000;
    if (request.params.size() >= 2 && !request.params[1].isNull()) nFee = AmountFromValue(request.params[1]);
    const uint32_t nMarginBps = ParseBillMarginBps(request, 2);

    EnsureWalletIsUnlocked(pwallet);
    pwallet->BlockUntilSyncedToCurrentChain();

    uint256 txid;
    std::string strFail;
    if (!pwallet->RecourseBill(strFail, txid, nBillID, nFee, nMarginBps)) {
        LogPrintf("%s: %s\n", __func__, strFail);
        throw JSONRPCError(RPC_MISC_ERROR, strFail);
    }
    UniValue response(UniValue::VOBJ);
    response.pushKV("txid", txid.ToString());
    return response;
}

UniValue mergehouseescrow(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp))
        return NullUniValue;

    if (request.fHelp || request.params.size() < 2 || request.params.size() > 4)
        throw std::runtime_error(
            "mergehouseescrow \"id\" \"list\" ( fee partner )\n"
            "\nArguments:\n"
            "1. \"id\"       (numeric, required) the house\n"
            "2. \"list\"     (string, required) \"change\" (the brassage / claim escrow change), \"reserve\" (the locked till)\n"
            "               or \"pledge\" (one partner's pledge coins, from the family rules' switch)\n"
            "3. \"fee\"      (numeric or string, optional) default 0.0001, from this wallet's plain coins\n"
            "4. \"partner\"  (numeric, required for \"pledge\") the partner's index in the house\n"
            "\nMerge up to 500 of the house's escrow coins on that list into one escrow coin holding their sum, so the\n"
            "house's settle and CLOSE stay buildable. Anyone may; nothing leaves the escrow. A merge takes no house slot:\n"
            "it shares a block with any other op on the house, and a claim, settle or CLOSE that needs one of its coins\n"
            "replaces a pending merge for free. A pledge merge takes every live pledge coin of the partner, and the\n"
            "merged coin keeps the heights its money came in at, so a partner at the pledge-coin cap can top up again.\n"
            + HelpRequiringPassphrase(pwallet) +
            "\nExamples:\n"
            + HelpExampleCli("mergehouseescrow", "1 change")
            + HelpExampleRpc("mergehouseescrow", "1, \"change\"")
        );

    ObserveSafeMode();
    const uint32_t nHouseID = request.params[0].get_int();
    const std::string strList = request.params[1].get_str();
    uint8_t nList;
    if (strList == "change") nList = HOUSE_ESCROW_LIST_CHANGE;
    else if (strList == "reserve") nList = HOUSE_ESCROW_LIST_RESERVE;
    else if (strList == "pledge") nList = HOUSE_ESCROW_LIST_PLEDGE;
    else throw JSONRPCError(RPC_INVALID_PARAMETER, "list must be \"change\", \"reserve\" or \"pledge\"");
    CAmount nFee = 10000;
    if (request.params.size() >= 3 && !request.params[2].isNull()) nFee = AmountFromValue(request.params[2]);
    uint32_t nPartner = 0;
    const bool fPartner = request.params.size() >= 4 && !request.params[3].isNull();
    if (fPartner) {
        const int n = request.params[3].get_int();
        if (n < 0) throw JSONRPCError(RPC_INVALID_PARAMETER, "partner must be an index, 0 or more");
        nPartner = (uint32_t)n;
    }
    if (nList == HOUSE_ESCROW_LIST_PLEDGE && !fPartner)
        throw JSONRPCError(RPC_INVALID_PARAMETER, "a pledge merge names the partner");
    if (nList != HOUSE_ESCROW_LIST_PLEDGE && fPartner)
        throw JSONRPCError(RPC_INVALID_PARAMETER, "only a pledge merge names a partner");
    EnsureWalletIsUnlocked(pwallet);
    pwallet->BlockUntilSyncedToCurrentChain();
    uint256 txid;
    size_t nMerged = 0;
    std::string strFail;
    if (!pwallet->MergeHouseEscrow(strFail, txid, nMerged, nHouseID, nList, nFee, nPartner)) {
        LogPrintf("%s: %s\n", __func__, strFail);
        throw JSONRPCError(RPC_MISC_ERROR, strFail);
    }
    UniValue response(UniValue::VOBJ);
    response.pushKV("txid", txid.ToString());
    PushHouseEscrowListWarning(response, nHouseID);
    response.pushKV("merged", (uint64_t)nMerged);
    return response;
}

UniValue releasebilltitle(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp))
        return NullUniValue;

    if (request.fHelp || request.params.size() < 1 || request.params.size() > 2)
        throw std::runtime_error(
            "releasebilltitle \"id\" ( fee )\n"
            "\nArguments:\n"
            "1. \"id\"   (numeric, required) a bill that has ended (retired or defaulted)\n"
            "2. \"fee\"  (numeric or string, optional) default 0.00001, out of the title's own value\n"
            "\nRelease the bill's title coin (its 0.0001 title value) to a new key of this wallet. The title has no\n"
            "use once a bill has ended; this wallet must hold it. Not for a bill a failed house's escrow took.\n"
            + HelpRequiringPassphrase(pwallet) +
            "\nExamples:\n"
            + HelpExampleCli("releasebilltitle", "1")
            + HelpExampleRpc("releasebilltitle", "1")
        );

    ObserveSafeMode();
    const uint32_t nBillID = request.params[0].get_int();
    CAmount nFee = 1000;
    if (request.params.size() >= 2 && !request.params[1].isNull()) nFee = AmountFromValue(request.params[1]);
    EnsureWalletIsUnlocked(pwallet);
    pwallet->BlockUntilSyncedToCurrentChain();
    uint256 txid;
    std::string strFail;
    if (!pwallet->ReleaseBillTitle(strFail, txid, nBillID, nFee)) {
        LogPrintf("%s: %s\n", __func__, strFail);
        throw JSONRPCError(RPC_MISC_ERROR, strFail);
    }
    UniValue response(UniValue::VOBJ);
    response.pushKV("txid", txid.ToString());
    return response;
}

UniValue getnewbillpubkey(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }

    if (request.fHelp || request.params.size())
        throw std::runtime_error(
            "getnewbillpubkey\n"
            "\nGet a fresh compressed pubkey for receiving a bill (as drawer,\n"
            "endorsee or holder). Fresh key per bill is the privacy default.\n"
            + HelpRequiringPassphrase(pwallet) +
            "\nExamples:\n"
            + HelpExampleCli("getnewbillpubkey", "")
            + HelpExampleRpc("getnewbillpubkey", "")
        );

    ObserveSafeMode();

    EnsureWalletIsUnlocked(pwallet);

    LOCK2(cs_main, pwallet->cs_wallet);

    CPubKey pubkey;
    if (!pwallet->GetKeyFromPool(pubkey))
        throw JSONRPCError(RPC_MISC_ERROR, "Keypool ran out, please call keypoolrefill first!");

    UniValue response(UniValue::VOBJ);
    response.pushKV("pubkey", HexStr(pubkey.begin(), pubkey.end()));
    return response;
}

UniValue listmybills(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }

    if (request.fHelp || request.params.size())
        throw std::runtime_error(
            "listmybills\n"
            "\nList bills this wallet participates in, with our role(s). \"face_mg\" is the face in mg of gold (a\n"
            "whole number), \"escrow\" the drawer's bond in sECX.\n"
            "\nExamples:\n"
            + HelpExampleCli("listmybills", "")
            + HelpExampleRpc("listmybills", "")
        );

    ObserveSafeMode();

    // Read-only, answered on a locked wallet. It asks HaveKey only, which
    // needs no passphrase.
    pwallet->BlockUntilSyncedToCurrentChain();

    LOCK2(cs_main, pwallet->cs_wallet);

    UniValue ret(UniValue::VARR);
    for (const CBill& bill : pbilltree->GetBills()) {
        bool fHolder = pwallet->HaveKey(CPubKey(bill.vchHolderPubKey).GetID());
        bool fDrawer = pwallet->HaveKey(CPubKey(bill.vchDrawerPubKey).GetID());
        bool fAcceptor = pwallet->HaveKey(CPubKey(bill.vchAcceptorPubKey).GetID());
        if (!fHolder && !fDrawer && !fAcceptor)
            continue;

        UniValue obj(UniValue::VOBJ);
        obj.pushKV("id", (uint64_t)bill.nBillID);
        obj.pushKV("bill_id", bill.billID.ToString());
        obj.pushKV("face_mg", (uint64_t)bill.amount);   // whole mg
        obj.pushKV("escrow", ValueFromAmount(bill.amountEscrow));
        obj.pushKV("status", std::string(1, bill.status));
        obj.pushKV("maturity_height", (uint64_t)bill.nMaturityHeight);
        obj.pushKV("grace_blocks", (uint64_t)bill.nGraceBlocks);
        obj.pushKV("ref_house_id", (uint64_t)bill.nRefHouseID);   // the house whose 30-day highest ask it repays at

        UniValue roles(UniValue::VARR);
        if (fHolder) roles.push_back("holder");
        if (fDrawer) roles.push_back("drawer");
        if (fAcceptor) roles.push_back("acceptor");
        obj.pushKV("roles", roles);

        ret.push_back(obj);
    }

    return ret;
}

static CTxDestination AssetDestOrNewKey(CWallet* const pwallet, const UniValue& param, const std::string& strWhat)
{
    if (!param.isNull() && !param.get_str().empty()) {
        CTxDestination dest = DecodeDestination(param.get_str());
        if (!IsValidDestination(dest))
            throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Invalid " + strWhat + " address");
        return dest;
    }
    if (!pwallet->IsLocked())
        pwallet->TopUpKeyPool();
    CPubKey newKey;
    if (!pwallet->GetKeyFromPool(newKey))
        throw JSONRPCError(RPC_WALLET_KEYPOOL_RAN_OUT, "Error: Keypool ran out, please call keypoolrefill first");
    return newKey.GetID();
}

static uint256 ParseAssetID(const UniValue& param)
{
    const std::string str = param.get_str();
    if (str.size() != 64 || !IsHex(str))
        throw JSONRPCError(RPC_INVALID_PARAMETER, "asset_id must be the asset's genesis txid (64 hex characters)");
    return uint256S(str);
}

UniValue createasset(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp))
        return NullUniValue;

    if (request.fHelp || request.params.size() < 3 || request.params.size() > 8)
        throw std::runtime_error(
            "createasset \"ticker\" \"headline\" supply ( \"payload\" decimals fee \"controladdress\" \"supplyaddress\" )\n"
            "\nCreate an asset: a fixed batch of units, 1 unit = 1 sat of ECX locked in the coins that carry them.\n"
            "The asset's identity is the txid of this transaction (tickers are not unique).\n"
            "\nArguments:\n"
            "1. \"ticker\"          (string, required) 1-12 characters, A-Z and 0-9 only\n"
            "2. \"headline\"        (string, required) up to 64 bytes of UTF-8, no control or invisible characters\n"
            "3. supply            (numeric, required) the whole supply, in units (= sats locked)\n"
            "4. \"payload\"         (string, optional) a 32-byte hash, e.g. of the custodian's attestation (hex; default none)\n"
            "5. decimals          (numeric, optional, default 0) 0-8, display only\n"
            "6. fee               (numeric or string, optional, default 0.001)\n"
            "7. \"controladdress\"  (string, optional) receives the control coin (default: a new key of this wallet)\n"
            "8. \"supplyaddress\"   (string, optional) receives the supply (default: a new key of this wallet)\n"
            + HelpRequiringPassphrase(pwallet) +
            "\nResult:\n"
            "{ \"txid\": \"hex\", \"asset_id\": \"hex\" }   (the asset id IS the txid)\n"
            "\nExamples:\n"
            + HelpExampleCli("createasset", "\"GOLD\" \"1 unit = 1 mg of gold held by X\" 1000000000")
            + HelpExampleRpc("createasset", "\"GOLD\", \"1 unit = 1 mg of gold held by X\", 1000000000")
        );

    ObserveSafeMode();
    const std::string strTicker = request.params[0].get_str();
    if (!IsValidAssetTicker(strTicker))
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid ticker: 1-12 characters, A-Z and 0-9 only");
    const std::string strHeadline = request.params[1].get_str();
    if (!IsValidAssetHeadline(strHeadline))
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid headline: up to 64 bytes of UTF-8, no control or invisible characters");
    const int64_t nSupply = request.params[2].get_int64();
    if (nSupply < 1 || !MoneyRange(nSupply))
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid supply");
    uint256 payload;
    if (request.params.size() >= 4 && !request.params[3].get_str().empty()) {
        const std::string str = request.params[3].get_str();
        if (str.size() != 64 || !IsHex(str))
            throw JSONRPCError(RPC_INVALID_PARAMETER, "payload must be 32 bytes of hex");
        payload = uint256S(str);
    }
    int nDecimals = 0;
    if (request.params.size() >= 5 && !request.params[4].isNull())
        nDecimals = request.params[4].get_int();
    if (nDecimals < 0 || nDecimals > ASSET_DECIMALS_MAX)
        throw JSONRPCError(RPC_INVALID_PARAMETER, "decimals must be 0-8");
    CAmount nFee = 100000;
    if (request.params.size() >= 6 && !request.params[5].isNull())
        nFee = AmountFromValue(request.params[5]);

    EnsureWalletIsUnlocked(pwallet);
    pwallet->BlockUntilSyncedToCurrentChain();
    LOCK2(cs_main, pwallet->cs_wallet);

    const CTxDestination destControl = AssetDestOrNewKey(pwallet, request.params.size() >= 7 ? request.params[6] : NullUniValue, "control");
    const CTxDestination destSupply = AssetDestOrNewKey(pwallet, request.params.size() >= 8 ? request.params[7] : NullUniValue, "supply");

    uint256 txid;
    std::string strFail;
    if (!pwallet->CreateAsset(strFail, txid, strTicker, strHeadline, payload, (uint8_t)nDecimals, nSupply, destControl, destSupply, nFee)) {
        LogPrintf("%s: %s\n", __func__, strFail);
        throw JSONRPCError(RPC_MISC_ERROR, strFail);
    }
    UniValue response(UniValue::VOBJ);
    response.pushKV("txid", txid.ToString());
    response.pushKV("asset_id", txid.ToString());
    return response;
}

UniValue listmyassets(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp))
        return NullUniValue;

    if (request.fHelp || request.params.size() > 1)
        throw std::runtime_error(
            "listmyassets ( \"asset_id\" )\n"
            "\nThis wallet's confirmed, unspent asset coins (units and control coins).\n"
            "\nArguments:\n"
            "1. \"asset_id\"   (string, optional) only this asset (its genesis txid)\n"
            "\nResult:\n"
            "[ { \"asset_id\": \"hex\", \"ticker\": \"..\", \"decimals\": n, \"units\": n, \"control\": true|false,\n"
            "    \"txid\": \"hex\", \"vout\": n, \"address\": \"..\", \"confirmations\": n }, ... ]\n"
            "  ticker/decimals come from the node's asset index and are omitted if it lacks the record.\n"
            "\nExamples:\n"
            + HelpExampleCli("listmyassets", "")
            + HelpExampleRpc("listmyassets", "")
        );

    ObserveSafeMode();
    uint256 assetID;
    if (request.params.size() >= 1 && !request.params[0].isNull())
        assetID = ParseAssetID(request.params[0]);

    pwallet->BlockUntilSyncedToCurrentChain();
    LOCK2(cs_main, pwallet->cs_wallet);

    std::vector<std::pair<COutPoint, Coin>> vOut;
    pwallet->AvailableAssets(vOut, assetID);

    UniValue ar(UniValue::VARR);
    for (const auto& o : vOut) {
        const Coin& coin = o.second;
        UniValue obj(UniValue::VOBJ);
        obj.pushKV("asset_id", coin.assetID.ToString());
        BitAsset asset;
        if (passettree && passettree->GetAsset(coin.assetID, asset)) {
            obj.pushKV("ticker", asset.strTicker);
            obj.pushKV("decimals", (int)asset.nDecimals);
        }
        obj.pushKV("units", coin.fBitAsset ? coin.out.nValue : 0);
        obj.pushKV("control", (bool)coin.fBitAssetControl);
        obj.pushKV("txid", o.first.hash.ToString());
        obj.pushKV("vout", (int)o.first.n);
        CTxDestination dest;
        if (ExtractDestination(coin.out.scriptPubKey, dest))
            obj.pushKV("address", EncodeDestination(dest));
        obj.pushKV("confirmations", chainActive.Height() - (int)coin.nHeight + 1);
        ar.push_back(obj);
    }
    return ar;
}

UniValue transferasset(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp))
        return NullUniValue;

    if (request.fHelp || request.params.size() < 3 || request.params.size() > 4)
        throw std::runtime_error(
            "transferasset \"asset_id\" \"address\" units ( fee )\n"
            "\nSend units of an asset. Uses this wallet's confirmed unit coins of that asset; any surplus comes\n"
            "back as asset change. The fee is paid from plain ECX.\n"
            "\nArguments:\n"
            "1. \"asset_id\"   (string, required) the asset's genesis txid\n"
            "2. \"address\"    (string, required) the recipient\n"
            "3. units        (numeric, required) how many units\n"
            "4. fee          (numeric or string, optional, default 0.001)\n"
            + HelpRequiringPassphrase(pwallet) +
            "\nResult:\n"
            "{ \"txid\": \"hex\" }\n"
            "\nExamples:\n"
            + HelpExampleCli("transferasset", "\"<asset_id>\" \"<address>\" 25000")
            + HelpExampleRpc("transferasset", "\"<asset_id>\", \"<address>\", 25000")
        );

    ObserveSafeMode();
    const uint256 assetID = ParseAssetID(request.params[0]);
    const CTxDestination dest = DecodeDestination(request.params[1].get_str());
    if (!IsValidDestination(dest))
        throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Invalid address");
    const int64_t nUnits = request.params[2].get_int64();
    if (nUnits <= 0 || !MoneyRange(nUnits))
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid amount of units");
    CAmount nFee = 100000;
    if (request.params.size() >= 4 && !request.params[3].isNull())
        nFee = AmountFromValue(request.params[3]);

    EnsureWalletIsUnlocked(pwallet);
    pwallet->BlockUntilSyncedToCurrentChain();
    LOCK2(cs_main, pwallet->cs_wallet);

    uint256 txid;
    std::string strFail;
    if (!pwallet->TransferAsset(strFail, txid, assetID, dest, nUnits, nFee)) {
        LogPrintf("%s: %s\n", __func__, strFail);
        throw JSONRPCError(RPC_MISC_ERROR, strFail);
    }
    UniValue response(UniValue::VOBJ);
    response.pushKV("txid", txid.ToString());
    return response;
}

UniValue transferassetcontrol(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp))
        return NullUniValue;

    if (request.fHelp || request.params.size() < 2 || request.params.size() > 3)
        throw std::runtime_error(
            "transferassetcontrol \"asset_id\" \"address\" ( fee )\n"
            "\nPass an asset's control coin (the issuer's on-chain badge; it carries no units) to a new holder.\n"
            "\nArguments:\n"
            "1. \"asset_id\"   (string, required) the asset's genesis txid\n"
            "2. \"address\"    (string, required) the new holder\n"
            "3. fee          (numeric or string, optional, default 0.001)\n"
            + HelpRequiringPassphrase(pwallet) +
            "\nResult:\n"
            "{ \"txid\": \"hex\" }\n"
            "\nExamples:\n"
            + HelpExampleCli("transferassetcontrol", "\"<asset_id>\" \"<address>\"")
            + HelpExampleRpc("transferassetcontrol", "\"<asset_id>\", \"<address>\"")
        );

    ObserveSafeMode();
    const uint256 assetID = ParseAssetID(request.params[0]);
    const CTxDestination dest = DecodeDestination(request.params[1].get_str());
    if (!IsValidDestination(dest))
        throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Invalid address");
    CAmount nFee = 100000;
    if (request.params.size() >= 3 && !request.params[2].isNull())
        nFee = AmountFromValue(request.params[2]);

    EnsureWalletIsUnlocked(pwallet);
    pwallet->BlockUntilSyncedToCurrentChain();
    LOCK2(cs_main, pwallet->cs_wallet);

    uint256 txid;
    std::string strFail;
    if (!pwallet->TransferAssetControl(strFail, txid, assetID, dest, nFee)) {
        LogPrintf("%s: %s\n", __func__, strFail);
        throw JSONRPCError(RPC_MISC_ERROR, strFail);
    }
    UniValue response(UniValue::VOBJ);
    response.pushKV("txid", txid.ToString());
    return response;
}

UniValue rescanblockchain(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }

    if (request.fHelp || request.params.size() > 2) {
        throw std::runtime_error(
            "rescanblockchain (\"start_height\") (\"stop_height\")\n"
            "\nRescan the local blockchain for wallet related transactions.\n"
            "\nArguments:\n"
            "1. \"start_height\"    (numeric, optional) block height where the rescan should start\n"
            "2. \"stop_height\"     (numeric, optional) the last block height that should be scanned\n"
            "\nResult:\n"
            "{\n"
            "  \"start_height\"     (numeric) The block height where the rescan has started. If omitted, rescan started from the genesis block.\n"
            "  \"stop_height\"      (numeric) The height of the last rescanned block. If omitted, rescan stopped at the chain tip.\n"
            "}\n"
            "\nExamples:\n"
            + HelpExampleCli("rescanblockchain", "100000 120000")
            + HelpExampleRpc("rescanblockchain", "100000, 120000")
            );
    }

    WalletRescanReserver reserver(pwallet);
    if (!reserver.reserve()) {
        throw JSONRPCError(RPC_WALLET_ERROR, "Wallet is currently rescanning. Abort existing rescan or wait.");
    }

    CBlockIndex *pindexStart = nullptr;
    CBlockIndex *pindexStop = nullptr;
    CBlockIndex *pChainTip = nullptr;
    {
        LOCK(cs_main);
        pindexStart = chainActive.Genesis();
        pChainTip = chainActive.Tip();

        if (!request.params[0].isNull()) {
            pindexStart = chainActive[request.params[0].get_int()];
            if (!pindexStart) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid start_height");
            }
        }

        if (!request.params[1].isNull()) {
            pindexStop = chainActive[request.params[1].get_int()];
            if (!pindexStop) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid stop_height");
            }
            else if (pindexStop->nHeight < pindexStart->nHeight) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "stop_height must be greater then start_height");
            }
        }
    }

    // We can't rescan beyond non-pruned blocks, stop and throw an error
    if (fPruneMode) {
        LOCK(cs_main);
        CBlockIndex *block = pindexStop ? pindexStop : pChainTip;
        while (block && block->nHeight >= pindexStart->nHeight) {
            if (!(block->nStatus & BLOCK_HAVE_DATA)) {
                throw JSONRPCError(RPC_MISC_ERROR, "Can't rescan beyond pruned data. Use RPC call getblockchaininfo to determine your pruned height.");
            }
            block = block->pprev;
        }
    }

    CBlockIndex *stopBlock = pwallet->ScanForWalletTransactions(pindexStart, pindexStop, reserver, true);
    if (!stopBlock) {
        if (pwallet->IsAbortingRescan()) {
            throw JSONRPCError(RPC_MISC_ERROR, "Rescan aborted.");
        }
        // if we got a nullptr returned, ScanForWalletTransactions did rescan up to the requested stopindex
        stopBlock = pindexStop ? pindexStop : pChainTip;
    }
    else {
        throw JSONRPCError(RPC_MISC_ERROR, "Rescan failed. Potentially corrupted data files.");
    }
    UniValue response(UniValue::VOBJ);
    response.pushKV("start_height", pindexStart->nHeight);
    response.pushKV("stop_height", stopBlock->nHeight);
    return response;
}

class DescribeWalletAddressVisitor : public boost::static_visitor<UniValue>
{
public:
    CWallet * const pwallet;

    void ProcessSubScript(const CScript& subscript, UniValue& obj, bool include_addresses = false) const
    {
        // Always present: script type and redeemscript
        txnouttype which_type;
        std::vector<std::vector<unsigned char>> solutions_data;
        Solver(subscript, which_type, solutions_data);
        obj.pushKV("script", GetTxnOutputType(which_type));
        obj.pushKV("hex", HexStr(subscript.begin(), subscript.end()));

        CTxDestination embedded;
        UniValue a(UniValue::VARR);
        if (ExtractDestination(subscript, embedded)) {
            // Only when the script corresponds to an address.
            UniValue subobj(UniValue::VOBJ);
            UniValue detail = DescribeAddress(embedded);
            subobj.pushKVs(detail);
            UniValue wallet_detail = boost::apply_visitor(*this, embedded);
            subobj.pushKVs(wallet_detail);
            subobj.pushKV("address", EncodeDestination(embedded));
            subobj.pushKV("scriptPubKey", HexStr(subscript.begin(), subscript.end()));
            // Always report the pubkey at the top level, so that `getnewaddress()['pubkey']` always works.
            if (subobj.exists("pubkey")) obj.pushKV("pubkey", subobj["pubkey"]);
            obj.pushKV("embedded", std::move(subobj));
            if (include_addresses) a.push_back(EncodeDestination(embedded));
        } else if (which_type == TX_MULTISIG) {
            // Also report some information on multisig scripts (which do not have a corresponding address).
            // TODO: abstract out the common functionality between this logic and ExtractDestinations.
            obj.pushKV("sigsrequired", solutions_data[0][0]);
            UniValue pubkeys(UniValue::VARR);
            for (size_t i = 1; i < solutions_data.size() - 1; ++i) {
                CPubKey key(solutions_data[i].begin(), solutions_data[i].end());
                if (include_addresses) a.push_back(EncodeDestination(key.GetID()));
                pubkeys.push_back(HexStr(key.begin(), key.end()));
            }
            obj.pushKV("pubkeys", std::move(pubkeys));
        }

        // The "addresses" field is confusing because it refers to public keys using their P2PKH address.
        // For that reason, only add the 'addresses' field when needed for backward compatibility. New applications
        // can use the 'embedded'->'address' field for P2SH or P2WSH wrapped addresses, and 'pubkeys' for
        // inspecting multisig participants.
        if (include_addresses) obj.pushKV("addresses", std::move(a));
    }

    explicit DescribeWalletAddressVisitor(CWallet* _pwallet) : pwallet(_pwallet) {}

    UniValue operator()(const CNoDestination& dest) const { return UniValue(UniValue::VOBJ); }

    UniValue operator()(const CKeyID& keyID) const
    {
        UniValue obj(UniValue::VOBJ);
        CPubKey vchPubKey;
        if (pwallet && pwallet->GetPubKey(keyID, vchPubKey)) {
            obj.pushKV("pubkey", HexStr(vchPubKey));
            obj.pushKV("iscompressed", vchPubKey.IsCompressed());
        }
        return obj;
    }

    UniValue operator()(const CScriptID& scriptID) const
    {
        UniValue obj(UniValue::VOBJ);
        CScript subscript;
        if (pwallet && pwallet->GetCScript(scriptID, subscript)) {
            ProcessSubScript(subscript, obj, IsDeprecatedRPCEnabled("validateaddress"));
        }
        return obj;
    }

    UniValue operator()(const WitnessV0KeyHash& id) const
    {
        UniValue obj(UniValue::VOBJ);
        CPubKey pubkey;
        if (pwallet && pwallet->GetPubKey(CKeyID(id), pubkey)) {
            obj.pushKV("pubkey", HexStr(pubkey));
        }
        return obj;
    }

    UniValue operator()(const WitnessV0ScriptHash& id) const
    {
        UniValue obj(UniValue::VOBJ);
        CScript subscript;
        CRIPEMD160 hasher;
        uint160 hash;
        hasher.Write(id.begin(), 32).Finalize(hash.begin());
        if (pwallet && pwallet->GetCScript(CScriptID(hash), subscript)) {
            ProcessSubScript(subscript, obj);
        }
        return obj;
    }

    UniValue operator()(const WitnessUnknown& id) const { return UniValue(UniValue::VOBJ); }
};

UniValue DescribeWalletAddress(CWallet* pwallet, const CTxDestination& dest)
{
    UniValue ret(UniValue::VOBJ);
    UniValue detail = DescribeAddress(dest);
    ret.pushKVs(detail);
    ret.pushKVs(boost::apply_visitor(DescribeWalletAddressVisitor(pwallet), dest));
    return ret;
}

UniValue getaddressinfo(const JSONRPCRequest& request)
{
    CWallet * const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) {
        return NullUniValue;
    }

    if (request.fHelp || request.params.size() != 1) {
        throw std::runtime_error(
            "getaddressinfo \"address\"\n"
            "\nReturn information about the given bitcoin address. Some information requires the address\n"
            "to be in the wallet.\n"
            "\nArguments:\n"
            "1. \"address\"                    (string, required) The bitcoin address to get the information of.\n"
            "\nResult:\n"
            "{\n"
            "  \"address\" : \"address\",        (string) The bitcoin address validated\n"
            "  \"scriptPubKey\" : \"hex\",       (string) The hex encoded scriptPubKey generated by the address\n"
            "  \"ismine\" : true|false,        (boolean) If the address is yours or not\n"
            "  \"iswatchonly\" : true|false,   (boolean) If the address is watchonly\n"
            "  \"isscript\" : true|false,      (boolean) If the key is a script\n"
            "  \"iswitness\" : true|false,     (boolean) If the address is a witness address\n"
            "  \"witness_version\" : version   (numeric, optional) The version number of the witness program\n"
            "  \"witness_program\" : \"hex\"     (string, optional) The hex value of the witness program\n"
            "  \"script\" : \"type\"             (string, optional) The output script type. Only if \"isscript\" is true and the redeemscript is known. Possible types: nonstandard, pubkey, pubkeyhash, scripthash, multisig, nulldata, witness_v0_keyhash, witness_v0_scripthash, witness_unknown\n"
            "  \"hex\" : \"hex\",                (string, optional) The redeemscript for the p2sh address\n"
            "  \"pubkeys\"                     (string, optional) Array of pubkeys associated with the known redeemscript (only if \"script\" is \"multisig\")\n"
            "    [\n"
            "      \"pubkey\"\n"
            "      ,...\n"
            "    ]\n"
            "  \"sigsrequired\" : xxxxx        (numeric, optional) Number of signatures required to spend multisig output (only if \"script\" is \"multisig\")\n"
            "  \"pubkey\" : \"publickeyhex\",    (string, optional) The hex value of the raw public key, for single-key addresses (possibly embedded in P2SH or P2WSH)\n"
            "  \"embedded\" : {...},           (object, optional) Information about the address embedded in P2SH or P2WSH, if relevant and known. It includes all getaddressinfo output fields for the embedded address, excluding metadata (\"timestamp\", \"hdkeypath\", \"hdmasterkeyid\") and relation to the wallet (\"ismine\", \"iswatchonly\", \"account\").\n"
            "  \"iscompressed\" : true|false,  (boolean) If the address is compressed\n"
            "  \"account\" : \"account\"         (string) The account associated with the address, \"\" is the default account\n"
            "  \"timestamp\" : timestamp,      (number, optional) The creation time of the key if available in seconds since epoch (Jan 1 1970 GMT)\n"
            "  \"hdkeypath\" : \"keypath\"       (string, optional) The HD keypath if the key is HD and available\n"
            "  \"hdmasterkeyid\" : \"<hash160>\" (string, optional) The Hash160 of the HD master pubkey\n"
            "}\n"
            "\nExamples:\n"
            + HelpExampleCli("getaddressinfo", "\"1PSSGeFHDnKNxiEyFrD1wcEaHr9hrQDDWc\"")
            + HelpExampleRpc("getaddressinfo", "\"1PSSGeFHDnKNxiEyFrD1wcEaHr9hrQDDWc\"")
        );
    }

    LOCK(pwallet->cs_wallet);

    UniValue ret(UniValue::VOBJ);
    CTxDestination dest = DecodeDestination(request.params[0].get_str());

    // Make sure the destination is valid
    if (!IsValidDestination(dest)) {
        throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Invalid address");
    }

    std::string currentAddress = EncodeDestination(dest);
    ret.pushKV("address", currentAddress);

    CScript scriptPubKey = GetScriptForDestination(dest);
    ret.pushKV("scriptPubKey", HexStr(scriptPubKey.begin(), scriptPubKey.end()));

    isminetype mine = IsMine(*pwallet, dest);
    ret.pushKV("ismine", bool(mine & ISMINE_SPENDABLE));
    ret.pushKV("iswatchonly", bool(mine & ISMINE_WATCH_ONLY));
    UniValue detail = DescribeWalletAddress(pwallet, dest);
    ret.pushKVs(detail);
    if (pwallet->mapAddressBook.count(dest)) {
        ret.pushKV("account", pwallet->mapAddressBook[dest].name);
    }
    const CKeyMetadata* meta = nullptr;
    CKeyID key_id = GetKeyForDestination(*pwallet, dest);
    if (!key_id.IsNull()) {
        auto it = pwallet->mapKeyMetadata.find(key_id);
        if (it != pwallet->mapKeyMetadata.end()) {
            meta = &it->second;
        }
    }
    if (!meta) {
        auto it = pwallet->m_script_metadata.find(CScriptID(scriptPubKey));
        if (it != pwallet->m_script_metadata.end()) {
            meta = &it->second;
        }
    }
    if (meta) {
        ret.pushKV("timestamp", meta->nCreateTime);
        if (!meta->hdKeypath.empty()) {
            ret.pushKV("hdkeypath", meta->hdKeypath);
            ret.pushKV("hdmasterkeyid", meta->hdMasterKeyID.GetHex());
        }
    }
    return ret;
}

extern UniValue abortrescan(const JSONRPCRequest& request); // in rpcdump.cpp
extern UniValue dumpprivkey(const JSONRPCRequest& request); // in rpcdump.cpp
extern UniValue importprivkey(const JSONRPCRequest& request);
extern UniValue importaddress(const JSONRPCRequest& request);
extern UniValue importpubkey(const JSONRPCRequest& request);
extern UniValue dumpwallet(const JSONRPCRequest& request);
extern UniValue importwallet(const JSONRPCRequest& request);
extern UniValue importprunedfunds(const JSONRPCRequest& request);
extern UniValue removeprunedfunds(const JSONRPCRequest& request);
extern UniValue importmulti(const JSONRPCRequest& request);
extern UniValue rescanblockchain(const JSONRPCRequest& request);

static const CRPCCommand commands[] =
{ //  category              name                                actor (function)                argNames
    //  --------------------- ------------------------          -----------------------         ----------
    { "rawtransactions",    "fundrawtransaction",               &fundrawtransaction,            {"hexstring","options","iswitness"} },
    { "hidden",             "resendwallettransactions",         &resendwallettransactions,      {} },
    { "wallet",             "abandontransaction",               &abandontransaction,            {"txid"} },
    { "wallet",             "abortrescan",                      &abortrescan,                   {} },
    { "wallet",             "addmultisigaddress",               &addmultisigaddress,            {"nrequired","keys","account","address_type"} },
    { "hidden",             "addwitnessaddress",                &addwitnessaddress,             {"address","p2sh"} },
    { "wallet",             "backupwallet",                     &backupwallet,                  {"destination"} },
    { "wallet",             "bumpfee",                          &bumpfee,                       {"txid", "options"} },
    { "wallet",             "dumpprivkey",                      &dumpprivkey,                   {"address"}  },
    { "wallet",             "dumpwallet",                       &dumpwallet,                    {"filename"} },
    { "wallet",             "encryptwallet",                    &encryptwallet,                 {"passphrase"} },
    { "wallet",             "getaccountaddress",                &getaccountaddress,             {"account"} },
    { "wallet",             "getaccount",                       &getaccount,                    {"address"} },
    { "wallet",             "getaddressesbyaccount",            &getaddressesbyaccount,         {"account"} },
    { "wallet",             "getaddressinfo",                   &getaddressinfo,                {"address"} },
    { "wallet",             "getbalance",                       &getbalance,                    {"account","minconf","include_watchonly"} },
    { "wallet",             "getnewaddress",                    &getnewaddress,                 {"account","address_type"} },
    { "wallet",             "getdepositaddress",                &getdepositaddress,             {"verbose"} },
    { "wallet",             "getrawchangeaddress",              &getrawchangeaddress,           {"address_type"} },
    { "wallet",             "getreceivedbyaccount",             &getreceivedbyaccount,          {"account","minconf"} },
    { "wallet",             "getreceivedbyaddress",             &getreceivedbyaddress,          {"address","minconf"} },
    { "wallet",             "gettransaction",                   &gettransaction,                {"txid","include_watchonly"} },
    { "wallet",             "getunconfirmedbalance",            &getunconfirmedbalance,         {} },
    { "wallet",             "getwalletinfo",                    &getwalletinfo,                 {} },
    { "wallet",             "importmulti",                      &importmulti,                   {"requests","options"} },
    { "wallet",             "importprivkey",                    &importprivkey,                 {"privkey","label","rescan"} },
    { "wallet",             "importwallet",                     &importwallet,                  {"filename"} },
    { "wallet",             "importaddress",                    &importaddress,                 {"address","label","rescan","p2sh"} },
    { "wallet",             "importprunedfunds",                &importprunedfunds,             {"rawtransaction","txoutproof"} },
    { "wallet",             "importpubkey",                     &importpubkey,                  {"pubkey","label","rescan"} },
    { "wallet",             "keypoolrefill",                    &keypoolrefill,                 {"newsize"} },
    { "wallet",             "listaccounts",                     &listaccounts,                  {"minconf","include_watchonly"} },
    { "wallet",             "listaddressgroupings",             &listaddressgroupings,          {} },
    { "wallet",             "listlockunspent",                  &listlockunspent,               {} },
    { "wallet",             "listreceivedbyaccount",            &listreceivedbyaccount,         {"minconf","include_empty","include_watchonly"} },
    { "wallet",             "listreceivedbyaddress",            &listreceivedbyaddress,         {"minconf","include_empty","include_watchonly"} },
    { "wallet",             "listsinceblock",                   &listsinceblock,                {"blockhash","target_confirmations","include_watchonly","include_removed"} },
    { "wallet",             "listtransactions",                 &listtransactions,              {"account","count","skip","include_watchonly"} },
    { "wallet",             "listunspent",                      &listunspent,                   {"minconf","maxconf","addresses","include_unsafe","query_options"} },
    { "wallet",             "listwallets",                      &listwallets,                   {} },
    { "wallet",             "loadwallet",                       &loadwallet,                    {"filename"} },
    { "wallet",             "createwallet",                     &createwallet,                  {"wallet_name"} },
    { "wallet",             "lockunspent",                      &lockunspent,                   {"unlock","transactions"} },
    { "wallet",             "move",                             &movecmd,                       {"fromaccount","toaccount","amount","minconf","comment"} },
    { "wallet",             "sendfrom",                         &sendfrom,                      {"fromaccount","toaddress","amount","minconf","comment","comment_to"} },
    { "wallet",             "sendmany",                         &sendmany,                      {"fromaccount","amounts","minconf","comment","subtractfeefrom","replaceable","conf_target","estimate_mode"} },
    { "wallet",             "sendtoaddress",                    &sendtoaddress,                 {"address","amount","comment","comment_to","subtractfeefromamount","replaceable","conf_target","estimate_mode"} },
    { "wallet",             "setaccount",                       &setaccount,                    {"address","account"} },
    { "wallet",             "sethdseed",                        &sethdseed,                     {"newkeypool","seed"} },
    { "wallet",             "settxfee",                         &settxfee,                      {"amount"} },
    { "wallet",             "signmessage",                      &signmessage,                   {"address","message"} },
    { "wallet",             "signrawtransactionwithwallet",     &signrawtransactionwithwallet,  {"hexstring","prevtxs","sighashtype"} },
    { "wallet",             "walletlock",                       &walletlock,                    {} },
    { "wallet",             "walletpassphrasechange",           &walletpassphrasechange,        {"oldpassphrase","newpassphrase"} },
    { "wallet",             "walletpassphrase",                 &walletpassphrase,              {"passphrase","timeout"} },
    { "wallet",             "removeprunedfunds",                &removeprunedfunds,             {"txid"} },
    { "wallet",             "rescanblockchain",                 &rescanblockchain,              {"start_height", "stop_height"} },

    { "sidechain",          "createwithdrawal",                 &createwithdrawal,              {"address","refundaddress","namount","nfee", "nmainchainfee"} },
    { "sidechain",          "createwithdrawalrefundrequest",    &createwithdrawalrefundrequest, {"id"} },
    { "sidechain",          "refundallwithdrawals",             &refundallwithdrawals,          {} },

    { "BitAssets",          "createasset",                      &createasset,                   {"ticker", "headline", "supply", "payload", "decimals", "fee", "controladdress", "supplyaddress"} },
    { "BitAssets",          "listmyassets",                     &listmyassets,                  {"asset_id"} },
    { "BitAssets",          "transferasset",                    &transferasset,                 {"asset_id", "address", "units", "fee"} },
    { "BitAssets",          "transferassetcontrol",             &transferassetcontrol,          {"asset_id", "address", "fee"} },

    { "bills",              "issuebill",                        &issuebill,                     {"body", "face_mg", "escrow", "maturityheight", "graceblocks", "fee", "ref_house"} },
    { "bills",              "endorsebill",                      &endorsebill,                   {"id", "topubkey", "fee"} },
    { "bills",              "retirebill",                       &retirebill,                    {"id", "fee", "notes", "margin_bps"} },
    { "bills",              "claimbillescrow",                  &claimbillescrow,               {"id", "fee"} },
    { "bills",              "proposediscount",                  &proposediscount,               {"id", "houseid", "price_mg", "expiryblocks"} },
    { "bills",              "signdiscount",                     &signdiscount,                  {"proposal", "fee"} },
    { "bills",              "completediscount",                 &completediscount,              {"hex"} },
    { "bills",              "recoursebill",                     &recoursebill,                  {"id", "fee", "margin_bps"} },
    { "bills",              "releasebilltitle",                 &releasebilltitle,              {"id", "fee"} },
    { "bills",              "listmybills",                      &listmybills,                   {} },
    { "bills",              "getnewbillpubkey",                 &getnewbillpubkey,              {} },
    { "notes",              "mintnote",                         &mintnote,                      {"id", "units", "fee", "address"} },
    { "notes",              "transfernote",                     &transfernote,                  {"id", "units", "fee", "toaddress", "fromaddress"} },
    { "notes",              "locknotes",                        &locknotes,                     {"id", "units", "fee", "fromaddress"} },
    { "notes",              "unlocknotes",                      &unlocknotes,                   {"id", "units", "fee", "address"} },
    { "notes",              "createnotelock",                   &createnotelock,                {"id", "units", "fee", "fromaddress"} },
    { "notes",              "approvenotelock",                  &approvenotelock,               {"hex"} },
    { "notes",              "registertokenkeyset",              &registertokenkeyset,           {"id", "keys", "postingpubkey", "fee"} },
    { "notes",              "posttokens",                       &posttokens,                    {"id", "keysetid", "issued", "spent", "fee"} },
    { "notes",              "claimtokens",                      &claimtokens,                   {"id", "proofs", "payoutaddress", "feebps", "relayeraddress", "fee"} },
    { "notes",              "collecttokens",                    &collecttokens,                 {"id", "ys", "fee", "clearbills"} },
    { "notes",              "signtokenclaims",                  &signtokenclaims,               {"id", "proofs", "payoutaddress", "feebps", "relayeraddress"} },
    { "notes",              "relaytokenclaims",                 &relaytokenclaims,              {"id", "entries", "fee"} },
    { "notes",              "listnotecoins",                    &listnotecoins,                 {"id"} },
    { "notes",              "redeemnote",                       &redeemnote,                    {"id", "units", "fee"} },
    { "notes",              "claimnote",                        &claimnote,                     {"id", "units", "fee", "clearbills", "payoutaddress", "feebps", "relayeraddress", "fromaddress"} },
    { "notes",              "collectclaims",                    &collectclaims,                 {"id", "claims", "fee", "clearbills"} },
    { "notes",              "demandnote",                       &demandnote,                    {"id", "units", "fee", "payout", "plain", "choice", "bid_height"} },
    { "notes",              "upgradedemand",                    &upgradedemand,                 {"id", "units", "fee", "payout"} },
    { "notes",              "protestnote",                      &protestnote,                   {"id", "fee"} },
    { "notes",              "dischargedemands",                 &dischargedemands,              {"id", "fee", "fromcapital", "max"} },
    { "notes",              "listmynotes",                      &listmynotes,                   {} },
    { "deposits",           "originatedeposit",                 &originatedeposit,              {"id", "principal", "ratebps", "maturity", "fee", "address"} },
    { "deposits",           "transferdeposit",                  &transferdeposit,               {"id", "principal", "fee", "address", "receipt"} },
    { "deposits",           "withdrawdeposit",                  &withdrawdeposit,               {"id", "principal", "fee"} },
    { "deposits",           "demanddeposit",                    &demanddeposit,                 {"id", "principal", "address", "fee", "choice", "bid_height"} },
    { "deposits",           "protestdeposit",                   &protestdeposit,                {"txid", "fee"} },
    { "deposits",           "dischargedeposit",                 &dischargedeposit,              {"txid", "fee"} },
    { "deposits",           "listdepositdemands",               &listdepositdemands,            {"id"} },
    { "deposits",           "claimdeposit",                     &claimdeposit,                  {"id", "principal", "fee", "clearbills", "payoutaddress", "feebps", "relayeraddress", "fromaddress"} },

    { "pools",              "createpool",                       &createpool,                    {"id", "noteunits", "btxsats", "feebps", "fee"} },
    { "pools",              "addpoolliquidity",                 &addpoolliquidity,              {"id", "noteunits", "btxsats", "fee"} },
    { "pools",              "removepoolliquidity",              &removepoolliquidity,           {"id", "lpunits", "fee"} },
    { "pools",              "retirepool",                       &retirepool,                    {"id", "fee"} },
    { "pools",              "swapnote",                         &swapnote,                      {"id", "direction", "amountin", "minout", "fee"} },
    { "pools",              "listmylp",                         &listmylp,                      {} },
    { "settle",             "proposesettle",                    &proposesettle,                 {"ownid", "counterparty", "maxunits", "expiryblocks", "fee"} },
    { "settle",             "signsettle",                       &signsettle,                    {"proposal", "fee"} },
    { "settle",             "completesettle",                   &completesettle,                {"hex"} },
    { "settle",             "createnetting",                    &createnetting,                 {"ownid", "houses", "expiryblocks", "fee"} },
    { "settle",             "joinnetting",                      &joinnetting,                   {"ownid", "round", "fee"} },
    { "settle",             "fundnetting",                      &fundnetting,                   {"ownid", "round"} },
    { "settle",             "signnetting",                      &signnetting,                   {"ownid", "round", "send"} },
    { "settle",             "decodenetting",                    &decodenetting,                 {"round"} },
    { "settle",             "listpresentable",                  &listpresentable,               {"id"} },
    { "settle",             "listsettlements",                  &listsettlements,               {} },
    { "houses",             "registerhouse",                    &registerhouse,                 {"tier", "threshold", "classid", "denommg", "pledges", "fee", "type"} },
    { "houses",             "addhousemembers",                  &addhousemembers,               {"id", "members", "fee"} },
    { "houses",             "removehousemembers",               &removehousemembers,            {"id", "members", "fee"} },
    { "houses",             "purgehousemembers",                &purgehousemembers,             {"id", "members", "fee"} },
    { "houses",             "topuphouse",                       &topuphouse,                    {"id", "partner", "amount", "fee"} },
    { "houses",             "admitpartner",                     &admitpartner,                  {"id", "pledge", "fee"} },
    { "houses",             "exitpartner",                      &exitpartner,                   {"id", "partner", "fee"} },
    { "houses",             "winddownhouse",                    &winddownhouse,                 {"id", "fee"} },
    { "houses",             "attesthouse",                      &attesthouse,                   {"id", "fee", "allowzero"} },
    { "houses",             "deferhouse",                       &deferhouse,                    {"id", "fee"} },
    { "houses",             "renewdeferral",                    &renewdeferral,                 {"id", "fee"} },
    { "houses",             "releasereserves",                  &releasereserves,               {"id", "fee"} },
    { "houses",             "mergehouseescrow",                 &mergehouseescrow,              {"id", "list", "fee", "partner"} },
    { "houses",             "reclaimpledge",                    &reclaimpledge,                 {"id", "partner", "fee", "clearbills"} },
    { "houses",             "closehouse",                       &closehouse,                    {"id", "fee", "clearbills"} },

};

void RegisterIssuedRPCCommands(CRPCTable& t);   // wallet/issued_wallet.cpp

void RegisterWalletRPCCommands(CRPCTable &t)
{
    for (unsigned int vcidx = 0; vcidx < ARRAYLEN(commands); vcidx++)
        t.appendCommand(commands[vcidx].name, &commands[vcidx]);
    RegisterIssuedRPCCommands(t);
}
