// Copyright (c) 2009-2017 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <core_io.h>

#include <base58.h>
#include <bill.h>
#include <deposit.h>
#include <house.h>
#include <note.h>
#include <issued.h>
#include <pool.h>
#include <settle.h>
#include <consensus/consensus.h>
#include <consensus/validation.h>
#include <script/script.h>
#include <script/standard.h>
#include <serialize.h>
#include <streams.h>
#include <univalue.h>
#include <util.h>
#include <utilmoneystr.h>
#include <utilstrencodings.h>

UniValue ValueFromAmount(const CAmount& amount)
{
    bool sign = amount < 0;
    int64_t n_abs = (sign ? -amount : amount);
    int64_t quotient = n_abs / COIN;
    int64_t remainder = n_abs % COIN;
    return UniValue(UniValue::VNUM,
            strprintf("%s%d.%08d", sign ? "-" : "", quotient, remainder));
}

std::string FormatScript(const CScript& script)
{
    std::string ret;
    CScript::const_iterator it = script.begin();
    opcodetype op;
    while (it != script.end()) {
        CScript::const_iterator it2 = it;
        std::vector<unsigned char> vch;
        if (script.GetOp2(it, op, &vch)) {
            if (op == OP_0) {
                ret += "0 ";
                continue;
            } else if ((op >= OP_1 && op <= OP_16) || op == OP_1NEGATE) {
                ret += strprintf("%i ", op - OP_1NEGATE - 1);
                continue;
            } else if (op >= OP_NOP && op <= OP_NOP10) {
                std::string str(GetOpName(op));
                if (str.substr(0, 3) == std::string("OP_")) {
                    ret += str.substr(3, std::string::npos) + " ";
                    continue;
                }
            }
            if (vch.size() > 0) {
                ret += strprintf("0x%x 0x%x ", HexStr(it2, it - vch.size()), HexStr(it - vch.size(), it));
            } else {
                ret += strprintf("0x%x ", HexStr(it2, it));
            }
            continue;
        }
        ret += strprintf("0x%x ", HexStr(it2, script.end()));
        break;
    }
    return ret.substr(0, ret.size() - 1);
}

const std::map<unsigned char, std::string> mapSigHashTypes = {
    {static_cast<unsigned char>(SIGHASH_ALL), std::string("ALL")},
    {static_cast<unsigned char>(SIGHASH_ALL|SIGHASH_ANYONECANPAY), std::string("ALL|ANYONECANPAY")},
    {static_cast<unsigned char>(SIGHASH_NONE), std::string("NONE")},
    {static_cast<unsigned char>(SIGHASH_NONE|SIGHASH_ANYONECANPAY), std::string("NONE|ANYONECANPAY")},
    {static_cast<unsigned char>(SIGHASH_SINGLE), std::string("SINGLE")},
    {static_cast<unsigned char>(SIGHASH_SINGLE|SIGHASH_ANYONECANPAY), std::string("SINGLE|ANYONECANPAY")},
};

/**
 * Create the assembly string representation of a CScript object.
 * @param[in] script    CScript object to convert into the asm string representation.
 * @param[in] fAttemptSighashDecode    Whether to attempt to decode sighash types on data within the script that matches the format
 *                                     of a signature. Only pass true for scripts you believe could contain signatures. For example,
 *                                     pass false, or omit the this argument (defaults to false), for scriptPubKeys.
 */
std::string ScriptToAsmStr(const CScript& script, const bool fAttemptSighashDecode)
{
    std::string str;
    opcodetype opcode;
    std::vector<unsigned char> vch;
    CScript::const_iterator pc = script.begin();
    while (pc < script.end()) {
        if (!str.empty()) {
            str += " ";
        }
        if (!script.GetOp(pc, opcode, vch)) {
            str += "[error]";
            return str;
        }
        if (0 <= opcode && opcode <= OP_PUSHDATA4) {
            if (vch.size() <= static_cast<std::vector<unsigned char>::size_type>(4)) {
                str += strprintf("%d", CScriptNum(vch, false).getint());
            } else {
                // the IsUnspendable check makes sure not to try to decode OP_RETURN data that may match the format of a signature
                if (fAttemptSighashDecode && !script.IsUnspendable()) {
                    std::string strSigHashDecode;
                    // goal: only attempt to decode a defined sighash type from data that looks like a signature within a scriptSig.
                    // this won't decode correctly formatted public keys in Pubkey or Multisig scripts due to
                    // the restrictions on the pubkey formats (see IsCompressedOrUncompressedPubKey) being incongruous with the
                    // checks in CheckSignatureEncoding.
                    if (CheckSignatureEncoding(vch, SCRIPT_VERIFY_STRICTENC, nullptr)) {
                        const unsigned char chSigHashType = vch.back();
                        if (mapSigHashTypes.count(chSigHashType)) {
                            strSigHashDecode = "[" + mapSigHashTypes.find(chSigHashType)->second + "]";
                            vch.pop_back(); // remove the sighash type byte. it will be replaced by the decode.
                        }
                    }
                    str += HexStr(vch) + strSigHashDecode;
                } else {
                    str += HexStr(vch);
                }
            }
        } else {
            str += GetOpName(opcode);
        }
    }
    return str;
}

std::string EncodeHexTx(const CTransaction& tx, const int serializeFlags)
{
    CDataStream ssTx(SER_NETWORK, PROTOCOL_VERSION | serializeFlags);
    ssTx << tx;
    return HexStr(ssTx.begin(), ssTx.end());
}

void ScriptPubKeyToUniv(const CScript& scriptPubKey,
                        UniValue& out, bool fIncludeHex)
{
    txnouttype type;
    std::vector<CTxDestination> addresses;
    int nRequired;

    out.pushKV("asm", ScriptToAsmStr(scriptPubKey));
    if (fIncludeHex)
        out.pushKV("hex", HexStr(scriptPubKey.begin(), scriptPubKey.end()));

    if (!ExtractDestinations(scriptPubKey, type, addresses, nRequired)) {
        out.pushKV("type", GetTxnOutputType(type));
        return;
    }

    out.pushKV("reqSigs", nRequired);
    out.pushKV("type", GetTxnOutputType(type));

    UniValue a(UniValue::VARR);
    for (const CTxDestination& addr : addresses) {
        a.push_back(EncodeDestination(addr));
    }
    out.pushKV("addresses", a);
}

const char* CreditFamilyName(int nVersion)
{
    switch (nVersion) {
    case TRANSACTION_BILL_VERSION:    return "bill";
    case TRANSACTION_HOUSE_VERSION:   return "house";
    case TRANSACTION_NOTE_VERSION:    return "note";
    case TRANSACTION_DEPOSIT_VERSION: return "deposit";
    case TRANSACTION_POOL_VERSION:    return "pool";
    case TRANSACTION_SETTLE_VERSION:  return "settle";
    case TRANSACTION_TOKEN_VERSION:   return "token";
    }
    return nullptr;
}

std::string CreditOpName(int nVersion, uint8_t nOp)
{
    // The header constants with the family prefix dropped, lower-cased: the
    // same names the explorer's own parser uses (freebank-tx-parser.ts).
    static const std::map<std::pair<int, uint8_t>, const char*> mapNames = {
        {{TRANSACTION_BILL_VERSION, BILL_OP_ISSUE}, "issue"},
        {{TRANSACTION_BILL_VERSION, BILL_OP_ENDORSE}, "endorse"},
        {{TRANSACTION_BILL_VERSION, BILL_OP_RETIRE}, "retire"},
        {{TRANSACTION_BILL_VERSION, BILL_OP_CLAIM}, "claim"},
        {{TRANSACTION_BILL_VERSION, BILL_OP_DISCOUNT}, "discount"},
        {{TRANSACTION_BILL_VERSION, BILL_OP_RECOURSE}, "recourse"},
        {{TRANSACTION_BILL_VERSION, BILL_OP_HRETIRE}, "hretire"},
        {{TRANSACTION_BILL_VERSION, BILL_OP_HCLAIM}, "hclaim"},
        {{TRANSACTION_BILL_VERSION, BILL_OP_HRETIRE_NOTES}, "hretire_notes"},
        {{TRANSACTION_BILL_VERSION, BILL_OP_HRETIRE_ESCROW}, "hretire_escrow"},
        {{TRANSACTION_BILL_VERSION, BILL_OP_HCLAIM_ESCROW}, "hclaim_escrow"},
        {{TRANSACTION_BILL_VERSION, BILL_OP_TITLE_RELEASE}, "title_release"},
        {{TRANSACTION_HOUSE_VERSION, HOUSE_OP_REGISTER}, "register"},
        {{TRANSACTION_HOUSE_VERSION, HOUSE_OP_TOPUP}, "topup"},
        {{TRANSACTION_HOUSE_VERSION, HOUSE_OP_ADMIT}, "admit"},
        {{TRANSACTION_HOUSE_VERSION, HOUSE_OP_EXIT}, "exit"},
        {{TRANSACTION_HOUSE_VERSION, HOUSE_OP_WINDDOWN}, "winddown"},
        {{TRANSACTION_HOUSE_VERSION, HOUSE_OP_RECLAIM}, "reclaim"},
        {{TRANSACTION_HOUSE_VERSION, HOUSE_OP_ATTEST}, "attest"},
        {{TRANSACTION_HOUSE_VERSION, HOUSE_OP_DEFER}, "defer"},
        {{TRANSACTION_HOUSE_VERSION, HOUSE_OP_RENEW}, "renew"},
        {{TRANSACTION_HOUSE_VERSION, HOUSE_OP_RELEASE}, "release"},
        {{TRANSACTION_HOUSE_VERSION, HOUSE_OP_ESCROW_MERGE}, "escrow_merge"},
        {{TRANSACTION_HOUSE_VERSION, HOUSE_OP_REGISTER_MO}, "register_mo"},
        {{TRANSACTION_HOUSE_VERSION, HOUSE_OP_MEMBER_ADD}, "member_add"},
        {{TRANSACTION_HOUSE_VERSION, HOUSE_OP_MEMBER_REMOVE}, "member_remove"},
        {{TRANSACTION_HOUSE_VERSION, HOUSE_OP_MEMBER_PURGE}, "member_purge"},
        {{TRANSACTION_HOUSE_VERSION, HOUSE_OP_CLOSE}, "close"},
        {{TRANSACTION_HOUSE_VERSION, HOUSE_OP_RATE}, "rate"},
        {{TRANSACTION_HOUSE_VERSION, HOUSE_OP_CHARTER}, "charter"},
        {{TRANSACTION_HOUSE_VERSION, HOUSE_OP_VAULT}, "vault"},
        {{TRANSACTION_NOTE_VERSION, NOTE_OP_MINT}, "mint"},
        {{TRANSACTION_NOTE_VERSION, NOTE_OP_TRANSFER}, "transfer"},
        {{TRANSACTION_NOTE_VERSION, NOTE_OP_REDEEM}, "redeem"},
        {{TRANSACTION_NOTE_VERSION, NOTE_OP_LOCK}, "lock"},
        {{TRANSACTION_NOTE_VERSION, NOTE_OP_UNLOCK}, "unlock"},
        {{TRANSACTION_NOTE_VERSION, NOTE_OP_CLAIM}, "claim"},
        {{TRANSACTION_NOTE_VERSION, NOTE_OP_DEMAND}, "demand"},
        {{TRANSACTION_NOTE_VERSION, NOTE_OP_PROTEST}, "protest"},
        {{TRANSACTION_NOTE_VERSION, NOTE_OP_SWAP}, "swap"},
        {{TRANSACTION_NOTE_VERSION, NOTE_OP_SWAP_DONE}, "swap_done"},
        {{TRANSACTION_NOTE_VERSION, NOTE_OP_SWAP_PAY}, "swap_pay"},
        {{TRANSACTION_NOTE_VERSION, NOTE_OP_SWAP_PROTEST}, "swap_protest"},
        {{TRANSACTION_NOTE_VERSION, NOTE_OP_SWAP_EXPIRE}, "swap_expire"},
        {{TRANSACTION_NOTE_VERSION, NOTE_OP_SWAP_CLAIM}, "swap_claim"},
        {{TRANSACTION_NOTE_VERSION, NOTE_OP_CLAIM_REGISTER}, "claim_register"},
        {{TRANSACTION_NOTE_VERSION, NOTE_OP_CLAIM_COLLECT}, "claim_collect"},
        {{TRANSACTION_DEPOSIT_VERSION, DEPOSIT_OP_ORIGINATE}, "originate"},
        {{TRANSACTION_DEPOSIT_VERSION, DEPOSIT_OP_TRANSFER}, "transfer"},
        {{TRANSACTION_DEPOSIT_VERSION, DEPOSIT_OP_WITHDRAW}, "withdraw"},
        {{TRANSACTION_DEPOSIT_VERSION, DEPOSIT_OP_CLAIM}, "claim"},
        {{TRANSACTION_DEPOSIT_VERSION, DEPOSIT_OP_DEMAND}, "demand"},
        {{TRANSACTION_DEPOSIT_VERSION, DEPOSIT_OP_PROTEST}, "protest"},
        {{TRANSACTION_DEPOSIT_VERSION, DEPOSIT_OP_DISCHARGE}, "discharge"},
        {{TRANSACTION_DEPOSIT_VERSION, DEPOSIT_OP_CLAIM_REGISTER}, "claim_register"},
        {{TRANSACTION_POOL_VERSION, POOL_OP_CREATE}, "create"},
        {{TRANSACTION_POOL_VERSION, POOL_OP_ADD_LIQ}, "add_liq"},
        {{TRANSACTION_POOL_VERSION, POOL_OP_REMOVE_LIQ}, "remove_liq"},
        {{TRANSACTION_POOL_VERSION, POOL_OP_SWAP}, "swap"},
        {{TRANSACTION_POOL_VERSION, POOL_OP_RETIRE}, "retire"},
        {{TRANSACTION_SETTLE_VERSION, SETTLE_OP_EXCHANGE}, "exchange"},
        {{TRANSACTION_SETTLE_VERSION, SETTLE_OP_NET}, "net"},
        {{TRANSACTION_TOKEN_VERSION, ISSUED_OP_CREATE}, "create"},
        {{TRANSACTION_TOKEN_VERSION, ISSUED_OP_MINT}, "mint"},
        {{TRANSACTION_TOKEN_VERSION, ISSUED_OP_BURN}, "burn"},
        {{TRANSACTION_TOKEN_VERSION, ISSUED_OP_TRANSFER}, "transfer"},
        {{TRANSACTION_TOKEN_VERSION, ISSUED_OP_FREEZE}, "freeze"},
        {{TRANSACTION_TOKEN_VERSION, ISSUED_OP_UNFREEZE}, "unfreeze"},
        {{TRANSACTION_TOKEN_VERSION, ISSUED_OP_POOL_CREATE}, "pool_create"},
        {{TRANSACTION_TOKEN_VERSION, ISSUED_OP_POOL_ADD}, "pool_add"},
        {{TRANSACTION_TOKEN_VERSION, ISSUED_OP_POOL_REMOVE}, "pool_remove"},
        {{TRANSACTION_TOKEN_VERSION, ISSUED_OP_POOL_SWAP}, "pool_swap"},
        {{TRANSACTION_TOKEN_VERSION, ISSUED_OP_CREATE_V2}, "create_v2"},
        {{TRANSACTION_TOKEN_VERSION, ISSUED_OP_BURN_V2}, "burn_v2"},
        {{TRANSACTION_TOKEN_VERSION, ISSUED_OP_ROTATE_ISSUER}, "rotate_issuer"},
        {{TRANSACTION_TOKEN_VERSION, ISSUED_OP_ROTATE_FREEZE}, "rotate_freeze"},
    };
    const auto it = mapNames.find(std::make_pair(nVersion, nOp));
    return it != mapNames.end() ? std::string(it->second) : strprintf("op_%u", (unsigned int)nOp);
}

/** The credit trailer (op byte + payload after nLockTime) of a v11-v17 tx, or
 *  nothing for any other version. Display only: consensus never reads this. */
static void CreditToUniv(const CTransaction& tx, UniValue& entry)
{
    const char* family = CreditFamilyName(tx.nVersion);
    if (!family) return;
    uint8_t nOp = 0;
    const std::vector<unsigned char>* payload = nullptr;
    switch (tx.nVersion) {
    case TRANSACTION_BILL_VERSION:    nOp = tx.nBillOp;    payload = &tx.vchBillPayload;    break;
    case TRANSACTION_HOUSE_VERSION:   nOp = tx.nHouseOp;   payload = &tx.vchHousePayload;   break;
    case TRANSACTION_NOTE_VERSION:    nOp = tx.nNoteOp;    payload = &tx.vchNotePayload;    break;
    case TRANSACTION_DEPOSIT_VERSION: nOp = tx.nDepositOp; payload = &tx.vchDepositPayload; break;
    case TRANSACTION_POOL_VERSION:    nOp = tx.nPoolOp;    payload = &tx.vchPoolPayload;    break;
    case TRANSACTION_SETTLE_VERSION:  nOp = tx.nSettleOp;  payload = &tx.vchSettlePayload;  break;
    case TRANSACTION_TOKEN_VERSION:   nOp = tx.nIssuedOp;  payload = &tx.vchIssuedPayload;  break;
    default: return;
    }
    UniValue credit(UniValue::VOBJ);
    credit.pushKV("family", family);
    credit.pushKV("op", (int)nOp);
    credit.pushKV("op_name", CreditOpName(tx.nVersion, nOp));
    credit.pushKV("payload_hex", HexStr(payload->begin(), payload->end()));
    if (!tx.vIssuedOut.empty()) {
        UniValue issued(UniValue::VARR);
        for (const CIssuedOut& o : tx.vIssuedOut) {
            UniValue e(UniValue::VOBJ);
            e.pushKV("n", (uint64_t)o.nOut);
            e.pushKV("token_id", o.tokenID.GetHex());
            e.pushKV("units", (uint64_t)o.nUnits);
            e.pushKV("frozen", (uint64_t)o.nFrozen);
            issued.push_back(e);
        }
        credit.pushKV("issued_out", issued);
    }
    entry.pushKV("credit", credit);
}

void TxToUniv(const CTransaction& tx, const uint256& hashBlock, UniValue& entry, bool include_hex, int serialize_flags)
{
    entry.pushKV("txid", tx.GetHash().GetHex());
    entry.pushKV("hash", tx.GetWitnessHash().GetHex());
    entry.pushKV("version", tx.nVersion);
    entry.pushKV("size", (int)::GetSerializeSize(tx, SER_NETWORK, PROTOCOL_VERSION));
    entry.pushKV("vsize", (GetTransactionWeight(tx) + WITNESS_SCALE_FACTOR - 1) / WITNESS_SCALE_FACTOR);
    entry.pushKV("weight", GetTransactionWeight(tx));
    entry.pushKV("locktime", (int64_t)tx.nLockTime);

    UniValue vin(UniValue::VARR);
    for (unsigned int i = 0; i < tx.vin.size(); i++) {
        const CTxIn& txin = tx.vin[i];
        UniValue in(UniValue::VOBJ);
        if (tx.IsCoinBase())
            in.pushKV("coinbase", HexStr(txin.scriptSig.begin(), txin.scriptSig.end()));
        else {
            in.pushKV("txid", txin.prevout.hash.GetHex());
            in.pushKV("vout", (int64_t)txin.prevout.n);
            UniValue o(UniValue::VOBJ);
            o.pushKV("asm", ScriptToAsmStr(txin.scriptSig, true));
            o.pushKV("hex", HexStr(txin.scriptSig.begin(), txin.scriptSig.end()));
            in.pushKV("scriptSig", o);
            if (!tx.vin[i].scriptWitness.IsNull()) {
                UniValue txinwitness(UniValue::VARR);
                for (const auto& item : tx.vin[i].scriptWitness.stack) {
                    txinwitness.push_back(HexStr(item.begin(), item.end()));
                }
                in.pushKV("txinwitness", txinwitness);
            }
        }
        in.pushKV("sequence", (int64_t)txin.nSequence);
        vin.push_back(in);
    }
    entry.pushKV("vin", vin);

    UniValue vout(UniValue::VARR);
    for (unsigned int i = 0; i < tx.vout.size(); i++) {
        const CTxOut& txout = tx.vout[i];

        UniValue out(UniValue::VOBJ);

        out.pushKV("value", ValueFromAmount(txout.nValue));
        out.pushKV("n", (int64_t)i);

        UniValue o(UniValue::VOBJ);
        ScriptPubKeyToUniv(txout.scriptPubKey, o, true);
        out.pushKV("scriptPubKey", o);
        vout.push_back(out);
    }
    entry.pushKV("vout", vout);

    CreditToUniv(tx, entry);
    // BitAsset genesis: the asset's id is this txid. Display only.
    if (tx.nVersion == TRANSACTION_BITASSET_CREATE_VERSION) {
        UniValue asset(UniValue::VOBJ);
        asset.pushKV("asset_id", tx.GetHash().GetHex());
        asset.pushKV("ticker", tx.ticker);
        asset.pushKV("headline", tx.headline);
        asset.pushKV("payload", tx.payload.IsNull() ? std::string() : tx.payload.GetHex());
        asset.pushKV("decimals", (int)tx.nDecimals);
        if (tx.vout.size() >= 2)
            asset.pushKV("supply", tx.vout[1].nValue);
        entry.pushKV("asset_genesis", asset);
    }

    if (!hashBlock.IsNull())
        entry.pushKV("blockhash", hashBlock.GetHex());

    if (include_hex) {
        entry.pushKV("hex", EncodeHexTx(tx, serialize_flags)); // the hex-encoded transaction. used the name "hex" to be consistent with the verbose output of "getrawtransaction".
    }
}
