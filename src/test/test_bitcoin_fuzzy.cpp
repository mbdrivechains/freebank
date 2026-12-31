// Copyright (c) 2009-2017 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#if defined(HAVE_CONFIG_H)
#include <config/bitcoin-config.h>
#endif

#include <consensus/merkle.h>
#include <primitives/block.h>
#include <script/script.h>
#include <addrman.h>
#include <chain.h>
#include <coins.h>
#include <compressor.h>
#include <net.h>
#include <protocol.h>
#include <streams.h>
#include <undo.h>
#include <version.h>
#include <pubkey.h>
#include <blockencodings.h>

#include <consensus/tx_verify.h>
#include <consensus/validation.h>
#include <crypto/common.h>
#include <primitives/transaction.h>

#include <asset.h>
#include <bill.h>
#include <deposit.h>
#include <house.h>
#include <houserate.h>
#include <issued.h>
#include <note.h>
#include <pool.h>
#include <settle.h>
#include <sidedb_records.h>
#include <token.h>

#include <chainparams.h>
#include <chainparamsbase.h>
#include <clientversion.h>
#include <l1client.h>
#include <mainchainaddress.h>
#include <sidechain.h>
#include <univalue.h>
#include <util.h>
#include <utilstrencodings.h>

#include <stdint.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <cassert>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <map>
#include <set>
#include <vector>

enum TEST_ID {
    CBLOCK_DESERIALIZE=0,
    CTRANSACTION_DESERIALIZE,
    CBLOCKLOCATOR_DESERIALIZE,
    CBLOCKMERKLEROOT,
    CADDRMAN_DESERIALIZE,
    CBLOCKHEADER_DESERIALIZE,
    CBANENTRY_DESERIALIZE,
    CTXUNDO_DESERIALIZE,
    CBLOCKUNDO_DESERIALIZE,
    CCOINS_DESERIALIZE,
    CNETADDR_DESERIALIZE,
    CSERVICE_DESERIALIZE,
    CMESSAGEHEADER_DESERIALIZE,
    CADDRESS_DESERIALIZE,
    CINV_DESERIALIZE,
    CBLOOMFILTER_DESERIALIZE,
    CDISKBLOCKINDEX_DESERIALIZE,
    CTXOUTCOMPRESSOR_DESERIALIZE,
    BLOCKTRANSACTIONS_DESERIALIZE,
    BLOCKTRANSACTIONSREQUEST_DESERIALIZE,
    // FreeBank (C5). Appended, never inserted: a test id is the first four bytes
    // of every corpus file, so renumbering an existing id silently repoints the
    // whole accumulated corpus at the wrong target.
    FREEBANK_BILL_TX_CHECK,
    FREEBANK_HOUSE_TX_CHECK,
    FREEBANK_NOTE_TX_CHECK,
    FREEBANK_DEPOSIT_TX_CHECK,
    FREEBANK_POOL_TX_CHECK,
    FREEBANK_SETTLE_TX_CHECK,
    FREEBANK_ORACLE_TX_CHECK,
    // testing (FB-6 layer 3, 2026-11-11): the v18 issued-token family, and one round-trip target per payload family.
    FREEBANK_TOKEN_TX_CHECK,
    FREEBANK_HOUSE_PAYLOAD_ROUNDTRIP,
    FREEBANK_NOTE_PAYLOAD_ROUNDTRIP,
    FREEBANK_BILL_PAYLOAD_ROUNDTRIP,
    FREEBANK_DEPOSIT_PAYLOAD_ROUNDTRIP,
    FREEBANK_POOL_PAYLOAD_ROUNDTRIP,
    FREEBANK_SETTLE_PAYLOAD_ROUNDTRIP,
    FREEBANK_ISSUED_PAYLOAD_ROUNDTRIP,
    // testing (L1 inputs, 2026-11-13; security's addition to the FB-6 fuzz plan): what the node reads from the L1 and
    // the enforcer. Untrusted: a parser answers false ("can't read"), never throws, never reads a bad field as "no".
    FREEBANK_L1_ENFORCER_JSON,
    FREEBANK_L1_JSONRPC_DEPOSITS,
    FREEBANK_L1_RAW_TX,
    FREEBANK_MAINCHAIN_ADDRESS,
    // testing (NX-32, 2026-11-13): the BitAssets create transaction (v10), the one CheckTransaction family no target
    // reached (members, tokens and NET are covered by 27-34)
    FREEBANK_BITASSET_TX_CHECK,
    // testing (GU-1, 2026-12-24): gold and USD on FreeBank (D-2026-12-23-3, -4, -9). Each decodes its payload, demands
    // the one encoding, runs the context-free checks twice (one verdict) and holds the verdict to the design's rules.
    // Valid seeds: FB_FUZZ_WRITE_SEEDS=<dir> (built with the real encoders, each checked accepted before it is written).
    FREEBANK_GU_ISSUED_OPS,       // 40: CREATE_V2, BURN_V2 (both forms), ROTATE_ISSUER, ROTATE_FREEZE
    FREEBANK_GU_DEMANDS,          // 41: note and deposit DEMANDs with a token choice and the bid height S
    FREEBANK_GU_DISCHARGES,       // 42: the discharges that restate choices, the deposit PROTEST, and their issued annex
    FREEBANK_GU_HOUSE_OPS,        // 43: HOUSE_OP_VAULT, the USD rate POST, native charter entries
    FREEBANK_GU_ARITH,            // 44: the 12-block bid window (ApplyHouseRatePost, HouseBidWindowHigh), the till's F
    // FR-1 DAMAGED step 3-pre (RVD-8): every side-DB record kind (sidedb_records.h) decodes what it encodes.
    FREEBANK_SIDEDB_RECORD_ROUNDTRIP,   // 45
    // FR-1 DAMAGED step 3 (security's review, 12-25): a coin, as the coins DB stores it, decodes what it encodes.
    FREEBANK_COIN_ROUNDTRIP,            // 46
    TEST_ID_END
};

/** Run the context-free FreeBank checks over an arbitrary transaction body.
 *
 * ECC: these checkers verify payload signatures, and CPubKey routes every one
 * through the global secp256k1_context_verify, which is a NULL POINTER until an
 * ECCVerifyHandle exists (pubkey.cpp:14) - so a signature-bearing input would
 * fault inside secp256k1 on a harness defect indistinguishable from a consensus
 * crash. This file's initialize() already builds that handle, and BOTH drivers
 * call it (main() directly, libFuzzer via LLVMFuzzerInitialize), so there is
 * nothing to add here - but any future driver that bypasses initialize() loses
 * the guarantee silently.
 *
 * CheckTransaction (consensus/tx_verify.cpp:166) is the single door every
 * FreeBank family comes through - it dispatches to CheckBill/House/Note/Deposit/
 * Pool/Settle/OracleTransactionShape purely on tx.nVersion - and it is what an
 * unauthenticated peer reaches before paying any cost. So this is the whole
 * attacker-reachable context-free surface behind one entry point.
 *
 * The version is FORCED rather than taken from the input. nVersion is a magic
 * gate: random bytes land on 11..17 about once in 2^29 mutations, so a target
 * that let the fuzzer choose would spend its entire budget re-testing the stock
 * Core paths and report coverage it never had. One test id per family also keeps
 * the corpus separable, so a crash tells you which consensus object owns it.
 *
 * THE VERSION IS PATCHED INTO THE STREAM, NOT ASSIGNED AFTERWARDS, and that
 * distinction is the whole target. UnserializeTransaction reads the op byte and
 * the payload blob ONLY inside `if (tx.nVersion == TRANSACTION_*_VERSION)`
 * (primitives/transaction.h:261-294), so a transaction deserialized under some
 * other version and then relabelled arrives with nBillOp == 0 and an EMPTY
 * payload. The checker would then run - and stay green forever - against a
 * payload the fuzzer never controlled, exercising nothing but the "payload
 * missing" rejection while reporting coverage of the decoder. Overwriting the
 * leading four bytes puts the fuzzer's own bytes into the op and the payload,
 * which is the surface we are actually trying to attack. */
static int freebank_check_tx(CDataStream& ds, int32_t nForcedVersion)
{
    std::vector<unsigned char> body(ds.begin(), ds.end());
    if (body.size() < sizeof(uint32_t)) return 0;
    WriteLE32(body.data(), static_cast<uint32_t>(nForcedVersion));

    CDataStream ds2(body, SER_NETWORK, ds.GetVersion());
    CMutableTransaction mtx;
    try {
        ds2 >> mtx;
    } catch (const std::ios_base::failure& e) {
        return 0;
    }

    const CTransaction tx(mtx);
    CValidationState state;
    const bool ok = CheckTransaction(tx, state);
    static const bool fStats = getenv("FB_FUZZ_STATS") != nullptr;   // testing (FB-6): the driver counts accepts
    if (fStats) fputs(ok ? "FB_FUZZ_ACCEPTED\n" : "FB_FUZZ_REJECTED\n", stderr);

    // A rejection MUST carry its reason. Several FreeBank checkers reject by
    // propagating a bare `return false` out of a helper that was handed `state`
    // (note.cpp CheckNoteOutputs, deposit.cpp CheckDepositReceiptOutputs,
    // pool.cpp), so a helper with one un-flagged failure path would reject a
    // peer's transaction while leaving the state valid - no reject reason, no
    // DoS score, and a caller that reads IsInvalid() to decide what to do
    // concludes nothing was wrong. That asymmetry is invisible to a no-crash
    // fuzzer, which is exactly why it is asserted here rather than assumed.
    assert(ok || state.IsInvalid());
    return 0;
}


/** testing (FB-6 layer 3, 2026-11-11): a payload has exactly one encoding.
 *
 * Every FreeBank payload is a byte blob inside the transaction, so it is part of the txid, while its signatures cover
 * the DECODED fields. If a decoder accepts bytes it would not write itself (a bool read from 0x02, a non-minimal
 * length, padding a field ignores), a relayer can rewrite those bytes under the same signatures: the same effects, a
 * new txid, and any unconfirmed child orphaned - the UR1-6 class, found there by reading. Here it is searched for:
 * whatever decodes must re-encode to the identical bytes. A crash or throw out of the decoder fails the target too
 * (the decoders are meant to turn every failure into `false`).
 *
 * Input after the stream version: one byte that picks the payload type (mod the family's count), then the payload. */
template <typename T, typename D>
static void freebank_roundtrip_as(const std::vector<unsigned char>& vch, D decode)
{
    T x;
    if (!decode(vch, x)) return;
    static const bool fStats = getenv("FB_FUZZ_STATS") != nullptr;   // the driver counts decodes (coverage)
    if (fStats) fputs("FB_FUZZ_DECODED\n", stderr);
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << x;
    const std::vector<unsigned char> re(ss.begin(), ss.end());
    assert(re == vch);
}

#define FB_RT(T, DEC) [](const std::vector<unsigned char>& v) { \
        freebank_roundtrip_as<T>(v, [](const std::vector<unsigned char>& w, T& t) { return DEC<T>(w, t); }); }

/** FR-1 DAMAGED step 3-pre (readview_damaged.md §3a-2, RVD-8): from step 3 a side-DB record that doesn't decode stops
 *  the node, so whatever a record kind's type decodes must encode to bytes it decodes again, unchanged. Input after the
 *  stream version: one byte that picks the kind (mod the table's size plus one: the last is a house partner record put
 *  together from its chunks), then the stored value. Bytes that don't decode at all are fine (random input); a value
 *  whose own encoding doesn't decode, or changes, fails the target. */
static int freebank_sidedb_record_roundtrip(CDataStream& ds)
{
    std::vector<unsigned char> rest(ds.begin(), ds.end());
    const std::vector<SideDBRecordKind>& vKinds = SideDBRecordKinds();
    if (rest.empty() || vKinds.empty()) return 0;
    const size_t nKind = rest[0] % (vKinds.size() + 1);
    const std::string strValue(rest.begin() + 1, rest.end());
    std::string strWhy;
    const bool fPartners = nKind == vKinds.size();
    if (fPartners ? RoundTripHousePartners(strValue, strWhy) : vKinds[nKind].fnRoundTrip(strValue, strWhy)) return 0;
    if (strWhy.compare(0, 14, "doesn't decode") == 0) return 0;   // random bytes: not a record
    fprintf(stderr, "%s: %s\n", fPartners ? "house partner record" : vKinds[nKind].pszName, strWhy.c_str());
    assert(!"a side-DB record kind doesn't decode its own encoding");
    return 0;
}

/** FR-1 DAMAGED step 3: a coin the coins DB can't decode stops the node, so whatever Coin decodes must encode to bytes it
 *  decodes again, every byte read and nothing changed: target 45's check, for the coins DB's records (CCOINS_DESERIALIZE
 *  only decodes). Input after the stream version: a coin's stored bytes. Bytes that don't decode are fine (random
 *  input), and so is a coin the node never writes: a spent one (the encoder refuses it), or one whose value is outside
 *  MoneyRange (no valid transaction has that output, and the amount compressor isn't one-to-one past MAX_MONEY). */
static bool FbDecodeCoin(const std::vector<unsigned char>& vch, Coin& coin, bool& fWhole)
{
    try {
        CDataStream ss(vch, SER_DISK, CLIENT_VERSION);
        ss >> coin;
        fWhole = ss.empty();
    } catch (const std::ios_base::failure&) {
        return false;
    }
    return true;
}

static std::vector<unsigned char> FbEncodeCoin(const Coin& coin)
{
    CDataStream ss(SER_DISK, CLIENT_VERSION);
    ss << coin;
    return std::vector<unsigned char>(ss.begin(), ss.end());
}

static int freebank_coin_roundtrip(CDataStream& ds)
{
    const std::vector<unsigned char> vchIn(ds.begin(), ds.end());
    Coin coin;
    bool fWhole = false;
    if (!FbDecodeCoin(vchIn, coin, fWhole)) return 0;
    if (coin.IsSpent() || !MoneyRange(coin.out.nValue)) return 0;
    static const bool fStats = getenv("FB_FUZZ_STATS") != nullptr;   // the driver counts decodes (coverage)
    if (fStats) fputs("FB_FUZZ_DECODED\n", stderr);
    const std::vector<unsigned char> vchOne = FbEncodeCoin(coin);
    Coin again;
    if (!FbDecodeCoin(vchOne, again, fWhole)) assert(!"a coin's own encoding doesn't decode");
    assert(fWhole);                               // the decoder reads every byte the encoder wrote
    assert(FbEncodeCoin(again) == vchOne);        // and decoding them changes nothing
    return 0;
}

static int freebank_payload_roundtrip(CDataStream& ds, const std::vector<void (*)(const std::vector<unsigned char>&)>& vTypes)
{
    std::vector<unsigned char> rest(ds.begin(), ds.end());
    if (rest.empty() || vTypes.empty()) return 0;
    const size_t nType = rest[0] % vTypes.size();
    rest.erase(rest.begin());
    vTypes[nType](rest);
    return 0;
}

static const std::vector<void (*)(const std::vector<unsigned char>&)>& HousePayloadTypes()
{
    static const std::vector<void (*)(const std::vector<unsigned char>&)> v{
        FB_RT(HouseRegister, DecodeHousePayload), FB_RT(HouseTopup, DecodeHousePayload),
        FB_RT(HouseAdmit, DecodeHousePayload), FB_RT(HouseExit, DecodeHousePayload),
        FB_RT(HouseWinddown, DecodeHousePayload), FB_RT(HouseReclaim, DecodeHousePayload),
        FB_RT(HouseAttest, DecodeHousePayload), FB_RT(HouseDefer, DecodeHousePayload),
        FB_RT(HouseRenew, DecodeHousePayload), FB_RT(HouseRelease, DecodeHousePayload),
        FB_RT(HouseRegisterMO, DecodeHousePayload), FB_RT(HouseMemberOp, DecodeHousePayload),
        FB_RT(HouseRate, DecodeHousePayload), FB_RT(HouseCharter, DecodeHousePayload),
        FB_RT(HouseClose, DecodeHousePayload)};
    return v;
}
static const std::vector<void (*)(const std::vector<unsigned char>&)>& NotePayloadTypes()
{
    static const std::vector<void (*)(const std::vector<unsigned char>&)> v{
        FB_RT(NoteMint, DecodeNotePayload), FB_RT(NoteTransfer, DecodeNotePayload),
        FB_RT(NoteRedeem, DecodeNotePayload), FB_RT(NoteClaim, DecodeNotePayload),
        FB_RT(NoteDemand, DecodeNotePayload), FB_RT(NoteProtest, DecodeNotePayload),
        FB_RT(NoteLock, DecodeNotePayload), FB_RT(NoteUnlock, DecodeNotePayload),
        FB_RT(NoteTokenKeyset, DecodeNotePayload), FB_RT(NoteTokenPost, DecodeNotePayload),
        FB_RT(NoteTokenClaim, DecodeNotePayload), FB_RT(NoteTokenCollect, DecodeNotePayload),
        FB_RT(NoteSwap, DecodeNotePayload), FB_RT(NoteSwapDone, DecodeNotePayload),
        FB_RT(NoteSwapPay, DecodeNotePayload), FB_RT(NoteSwapProtest, DecodeNotePayload),
        FB_RT(NoteSwapExpire, DecodeNotePayload), FB_RT(NoteSwapClaim, DecodeNotePayload)};
    return v;
}
static const std::vector<void (*)(const std::vector<unsigned char>&)>& BillPayloadTypes()
{
    static const std::vector<void (*)(const std::vector<unsigned char>&)> v{
        FB_RT(BillIssue, DecodeBillPayload), FB_RT(BillEndorse, DecodeBillPayload),
        FB_RT(BillRetire, DecodeBillPayload), FB_RT(BillClaim, DecodeBillPayload),
        FB_RT(BillDiscount, DecodeBillPayload), FB_RT(BillRecourse, DecodeBillPayload),
        FB_RT(BillHRetire, DecodeBillPayload), FB_RT(BillHRetireNotes, DecodeBillPayload),
        FB_RT(BillHClaimEscrow, DecodeBillPayload), FB_RT(BillHClaim, DecodeBillPayload)};
    return v;
}
static const std::vector<void (*)(const std::vector<unsigned char>&)>& DepositPayloadTypes()
{
    static const std::vector<void (*)(const std::vector<unsigned char>&)> v{
        FB_RT(DepositOriginate, DecodeDepositPayload), FB_RT(DepositTransfer, DecodeDepositPayload),
        FB_RT(DepositWithdraw, DecodeDepositPayload), FB_RT(DepositClaim, DecodeDepositPayload),
        FB_RT(DepositDemand, DecodeDepositPayload), FB_RT(DepositProtest, DecodeDepositPayload),
        FB_RT(DepositDischarge, DecodeDepositPayload)};
    return v;
}
static const std::vector<void (*)(const std::vector<unsigned char>&)>& PoolPayloadTypes()
{
    static const std::vector<void (*)(const std::vector<unsigned char>&)> v{
        FB_RT(PoolCreate, DecodePoolPayload), FB_RT(PoolAddLiq, DecodePoolPayload),
        FB_RT(PoolRemoveLiq, DecodePoolPayload), FB_RT(PoolSwap, DecodePoolPayload),
        FB_RT(PoolRetire, DecodePoolPayload)};
    return v;
}
static const std::vector<void (*)(const std::vector<unsigned char>&)>& SettlePayloadTypes()
{
    static const std::vector<void (*)(const std::vector<unsigned char>&)> v{
        FB_RT(SettleExchange, DecodeSettlePayload), FB_RT(SettleNet, DecodeSettlePayload)};
    return v;
}
static const std::vector<void (*)(const std::vector<unsigned char>&)>& IssuedPayloadTypes()
{
    static const std::vector<void (*)(const std::vector<unsigned char>&)> v{
        FB_RT(IssuedCreate, DecodeIssuedPayload), FB_RT(IssuedMint, DecodeIssuedPayload),
        FB_RT(IssuedBurn, DecodeIssuedPayload), FB_RT(IssuedFreeze, DecodeIssuedPayload),
        FB_RT(IssuedPoolCreate, DecodeIssuedPayload), FB_RT(IssuedPoolAdd, DecodeIssuedPayload),
        FB_RT(IssuedPoolRemove, DecodeIssuedPayload), FB_RT(IssuedPoolSwap, DecodeIssuedPayload)};
    return v;
}


/** testing (L1 inputs, 2026-11-13): the node's readers of L1 and enforcer answers.
 *
 * Each reader returns bool: false is "can't read this" (the caller treats it as UNKNOWN and retries). So the rules
 * checked here, beyond no crash under ASan/UBSan:
 *  - nothing throws out of a reader (a throw skips the caller's UNKNOWN handling; on a scheduler or validation thread
 *    it ends the node). FB_FUZZ_ALLOW_THROW=1 counts throws instead, to keep searching past a known one;
 *  - a present but unreadable BMM commitment is "can't tell" (false), never "none" (l1client.cpp ReadCommitmentField,
 *    layer-B review BMM L2: a "none" marks the side block invalid for good);
 *  - ParsePegEvents and BuildJsonRpcDepositEvents never hand over half an answer, and every deposit value they hand
 *    over is in MoneyRange (ParsePegEvents's own check on valueSats; the JSON-RPC reader feeds the same records);
 *  - what the wallet stores for a mainchain address (EncodeMainchainCarrier) decodes, under the withdrawal guard's and
 *    the bundle's decoder (MainchainPayoutScriptAnyFamily, peg map 5), to the very script the user gave.
 * A failed rule prints FB_ORACLE_FAIL and aborts, so libFuzzer keeps the input. */
static bool FbStats() { static const bool f = getenv("FB_FUZZ_STATS") != nullptr; return f; }
static bool FbAllowThrow() { static const bool f = getenv("FB_FUZZ_ALLOW_THROW") != nullptr; return f; }

static void FbOracleFail(const std::string& what)
{
    fprintf(stderr, "FB_ORACLE_FAIL: %s\n", what.c_str());
    abort();
}

/** Run one reader; an exception out of it fails the target (or is counted, under FB_FUZZ_ALLOW_THROW). False if it threw. */
template <typename F>
static bool FbNoThrow(const char* name, F f)
{
    try {
        f();
        return true;
    } catch (const std::exception& e) {
        if (FbAllowThrow()) {
            if (FbStats()) fprintf(stderr, "FB_FUZZ_THREW %s\n", name);
            return false;
        }
        FbOracleFail(std::string(name) + " threw: " + e.what());
    }
    return false;
}

static bool FbIsZeroCommitmentHex(const UniValue& field)
{
    const UniValue& hex = find_value(field, "hex");
    return hex.isStr() && hex.get_str().size() == 64 && IsHex(hex.get_str()) &&
           Uint256FromConsensusHex(hex.get_str()).IsNull();
}

/** Input after the stream version: one selector byte (which reader), then the reply's JSON text. */
static int freebank_l1_enforcer_json(CDataStream& ds)
{
    const std::vector<unsigned char> v(ds.begin(), ds.end());
    if (v.empty()) return 0;
    const unsigned nSel = v[0] % 10;
    UniValue r;
    if (!r.read(std::string(v.begin() + 1, v.end()))) return 0;
    if (FbStats()) fputs("FB_FUZZ_DECODED\n", stderr);

    switch (nSel) {
    case 0: {
        L1BlockHeader h;
        FbNoThrow("ParseEnforcerChainTip", [&] { ParseEnforcerChainTip(r, h); });
        break;
    }
    case 1: {
        std::vector<L1BlockHeader> vh;
        FbNoThrow("ParseEnforcerHeaderInfos", [&] { ParseEnforcerHeaderInfos(r, vh); });
        break;
    }
    case 2: {
        bool fFound = false, fHave = false, ok = false;
        uint256 h;
        if (!FbNoThrow("ParseEnforcerBmmCommitment", [&] { ok = ParseEnforcerBmmCommitment(r, fFound, fHave, h); })) break;
        if (ok && fHave && (!fFound || h.IsNull()))
            FbOracleFail("ParseEnforcerBmmCommitment: a commitment without a block, or a null one");
        if (ok && fFound && !fHave) {
            const UniValue& f = find_value(find_value(r, "commitment"), "commitment");
            if (!f.isNull() && !FbIsZeroCommitmentHex(f))
                FbOracleFail("ParseEnforcerBmmCommitment read a present, unreadable commitment as 'none'");
        }
        break;
    }
    case 3: {
        std::vector<std::pair<bool, uint256>> vc;
        bool ok = false;
        if (!FbNoThrow("ParseEnforcerBmmCommitments", [&] { ok = ParseEnforcerBmmCommitments(r, vc); })) break;
        if (!ok) break;
        if (vc.empty()) FbOracleFail("ParseEnforcerBmmCommitments: true with no entry for the block itself");
        for (const auto& c : vc)
            if (c.first == c.second.IsNull()) FbOracleFail("ParseEnforcerBmmCommitments: fHave disagrees with the hash");
        // the block's own field: present and unreadable must be false, as in the single read
        const UniValue& f = find_value(find_value(r, "commitment"), "commitment");
        if (!vc[0].first && !f.isNull() && !FbIsZeroCommitmentHex(f))
            FbOracleFail("ParseEnforcerBmmCommitments read a present, unreadable commitment as 'none'");
        // an ancestor read as "none" must be absent or zero too (the loop stops at the first unreadable one)
        const UniValue& anc = find_value(find_value(r, "commitment"), "ancestorCommitments");
        for (size_t i = 1; i < vc.size(); i++) {
            if (vc[i].first) continue;
            const UniValue& af = find_value(anc[i - 1], "commitment");
            if (!af.isNull() && !FbIsZeroCommitmentHex(af))
                FbOracleFail("ParseEnforcerBmmCommitments read a present, unreadable ancestor commitment as 'none'");
        }
        break;
    }
    case 4: {
        std::vector<uint256> vt;
        FbNoThrow("ParseEnforcerBlockDepositTxids", [&] { ParseEnforcerBlockDepositTxids(r, vt); });
        break;
    }
    case 5: {
        uint256 txid;
        uint32_t n = 0;
        FbNoThrow("ParseEnforcerCtip", [&] { ParseEnforcerCtip(r, txid, n); });
        break;
    }
    case 6: {
        std::vector<L1WithdrawalEvent> ve;
        bool ok = false;
        if (!FbNoThrow("ParseEnforcerWithdrawalEvents", [&] { ok = ParseEnforcerWithdrawalEvents(r, ve); })) break;
        if (!ok) break;
        std::vector<uint256> vPending;
        FbNoThrow("PendingM6idsFromEvents", [&] { vPending = PendingM6idsFromEvents(ve); });
        const std::set<uint256> setPending(vPending.begin(), vPending.end());
        if (setPending.size() != vPending.size()) FbOracleFail("PendingM6idsFromEvents: an m6id pending twice");
        std::vector<uint256> vHash;
        for (const L1WithdrawalEvent& e : ve) vHash.push_back(e.m6id);
        FbNoThrow("L1StillTracksWithdrawalBundle", [&] { L1StillTracksWithdrawalBundle(ve, vHash); });
        break;
    }
    case 7: {
        L1PegEvents ev;
        bool ok = false;
        if (!FbNoThrow("ParsePegEvents", [&] { ok = ParsePegEvents(r, ev); })) break;
        if (!ok && (!ev.vDeposit.empty() || !ev.vWithdrawal.empty()))
            FbOracleFail("ParsePegEvents: false but handed over part of the reply");
        for (const L1DepositEvent& d : ev.vDeposit)
            if (!MoneyRange(d.nValue)) FbOracleFail("ParsePegEvents: a deposit value outside MoneyRange");
        for (const L1WithdrawalEvent& w : ev.vWithdrawal)
            if (w.status != 'S' && w.status != 'F' && w.status != 'U') FbOracleFail("ParsePegEvents: an unknown status");
        break;
    }
    case 8: {
        EnforcerSettings st;
        bool ok = false;
        if (!FbNoThrow("ParseEnforcerChainInfo", [&] { ok = ParseEnforcerChainInfo(r, st); })) break;
        if (ok) FbNoThrow("CompareEnforcerSettings", [&] { CompareEnforcerSettings(v.size() > 1 ? v[1] * 4032 : 0, st); });
        break;
    }
    case 9: {
        FbNoThrow("ChainNameFromEnforcerChainInfo", [&] { ChainNameFromEnforcerChainInfo(r); });
        break;
    }
    }
    return 0;
}

/** Input after the stream version: one byte (bit 7 set: no start height; else the start height), then the JSON array
 *  BitcoinX's listsidechaindepositsbyblock would answer. Heights come from the block hash, so the fuzzer steers them;
 *  a hash whose low word is a multiple of 97 is "height unknown". */
static int freebank_l1_jsonrpc_deposits(CDataStream& ds)
{
    const std::vector<unsigned char> v(ds.begin(), ds.end());
    if (v.empty()) return 0;
    const int nStart = (v[0] & 0x80) ? -1 : (v[0] & 0x7f);
    UniValue r;
    if (!r.read(std::string(v.begin() + 1, v.end()))) return 0;
    if (FbStats()) fputs("FB_FUZZ_DECODED\n", stderr);
    const std::function<bool(const uint256&, int&)> fnHeight = [](const uint256& h, int& n) {
        const uint64_t w = h.GetUint64(0);
        if (w % 97 == 0 && w != 0) return false;
        n = (int)(w % 300) - 2;
        return true;
    };
    std::vector<L1DepositEvent> vOut;
    bool ok = false;
    if (!FbNoThrow("BuildJsonRpcDepositEvents", [&] { ok = BuildJsonRpcDepositEvents(r, fnHeight, nStart, vOut); })) return 0;
    if (!ok && !vOut.empty()) FbOracleFail("BuildJsonRpcDepositEvents: false but handed over part of the answer");
    for (const L1DepositEvent& d : vOut)
        if (!MoneyRange(d.nValue))
            FbOracleFail("BuildJsonRpcDepositEvents: a deposit value outside MoneyRange (ParsePegEvents refuses one)");
    return 0;
}

/** Input after the stream version: one selector byte, then a REST raw-tx body (text) or a raw L1 block. */
static int freebank_l1_raw_tx(CDataStream& ds)
{
    const std::vector<unsigned char> v(ds.begin(), ds.end());
    if (v.empty()) return 0;
    const std::vector<unsigned char> body(v.begin() + 1, v.end());
    CMutableTransaction tx;
    if (v[0] & 1) {
        FbNoThrow("ClassifyRawTxBody", [&] { ClassifyRawTxBody(std::string(body.begin(), body.end()), tx); });
    } else {
        // a null txid matches nothing, so every transaction in the block is read
        int nTx = -1;
        L1TxFetch res = L1TxFetch::OK;
        if (!FbNoThrow("FindL1TxInBlock", [&] { res = FindL1TxInBlock(body, uint256(), tx, nTx); })) return 0;
        if (res == L1TxFetch::OK) FbOracleFail("FindL1TxInBlock: found a transaction with a null txid");
    }
    return 0;
}

/** Input after the stream version: one byte (bit 0: regtest, else main), then an address as a user would type it, or
 *  as stored in a withdrawal row. */
static int freebank_mainchain_address(CDataStream& ds)
{
    const std::vector<unsigned char> v(ds.begin(), ds.end());
    if (v.empty()) return 0;
    const bool fRegtest = v[0] & 1;
    gArgs.ForceSetArg("-regtest", fRegtest ? "1" : "0");
    SelectParams(fRegtest ? CBaseChainParams::REGTEST : CBaseChainParams::MAIN);
    const std::string str(v.begin() + 1, v.end());

    // What the row guard and the bundle read from a stored destination
    CScript spkStored;
    FbNoThrow("MainchainPayoutScriptAnyFamily", [&] { spkStored = MainchainPayoutScriptAnyFamily(str); });
    FbNoThrow("MainchainDisplayAddress", [&] { MainchainDisplayAddress(str); });

    // What the wallet stores for an address the user typed: it must pay exactly that script
    CScript spk;
    std::string strError;
    bool ok = false;
    if (!FbNoThrow("ParseMainchainAddress", [&] { ok = ParseMainchainAddress(str, spk, strError); })) return 0;
    for (const CScript& s : {spk, spkStored}) {
        if (s.empty()) continue;
        std::string strCarrier;
        if (!FbNoThrow("EncodeMainchainCarrier", [&] { strCarrier = EncodeMainchainCarrier(s); })) continue;
        if (strCarrier.empty()) continue;
        if (FbStats()) fputs("FB_FUZZ_ACCEPTED\n", stderr);
        CScript spkBack;
        FbNoThrow("MainchainPayoutScriptAnyFamily", [&] { spkBack = MainchainPayoutScriptAnyFamily(strCarrier); });
        if (spkBack != s)
            FbOracleFail("the withdrawal guard/bundle decoder reads the wallet's carrier as a different script");
        if (MainchainPayoutScript(strCarrier) != s)
            FbOracleFail("MainchainPayoutScript reads the wallet's carrier as a different script");
    }

    // The consensus deposit-address grammar (GetDepositPayoutOutput, sidechain.cpp): one spelling only, exactly what
    // GenerateDepositAddress makes ("s130_" + address + "_" + 6 hex of its SHA256)
    std::string strDepAddr;
    bool fDep = false;
    if (FbNoThrow("ParseFullDepositAddress", [&] { fDep = ParseFullDepositAddress(str, strDepAddr); }) && fDep) {
        if (FbStats()) fputs("FB_FUZZ_DECODED\n", stderr);
        if (GenerateDepositAddress(strDepAddr) != str)
            FbOracleFail("ParseFullDepositAddress accepted a spelling GenerateDepositAddress does not make");
    }
    return 0;
}

// =====================================================================================================================
// testing (GU-1, 2026-12-24): gold and USD on FreeBank, ids 40-44.
//
// The rules asserted beyond "no crash" are written from the design (gateway docs/design/units/
// NATIVE_GOLD_USD_DESIGN.md, draft 4) and the decisions D-2026-12-23-3 (gold, USD and general tokens; the holder's
// choice; the vault display), -4 (key rotation) and -9 (the 12-block bid window and the demand's S), with the shapes the
// GU-1 headers document where the design leaves a size open. A limit the design states is written here as a number, not
// read from the code's constant, so a wrong constant is caught too.
//
// Every GU target:
//  1. decodes the payload (a throw out of a decoder fails the target);
//  2. demands one encoding: whatever decodes re-encodes to the same bytes (so decode(encode(x)) == x: the decoder is a
//     function of the bytes). A second encoding under the same signatures is a new txid for the same effects;
//  3. builds a transaction around the decoded payload that is valid in every other context-free respect, and runs
//     CheckTransaction on it twice: one verdict, one reason, one score, and never a refusal without a reason;
//  4. holds the verdict to the rules: both ways where the checker is all new in GU-1 (the token ops, the vault, the
//     charter and rate ops' whole shape); where GU-1 added rules to an older op (demands, discharges) differentially:
//     the op with its GU fields taken out is checked too, and the GU fields may only add the refusals the design names.
// A failed rule prints FB_ORACLE_FAIL and aborts, so a driver keeps the input.
//
// Not covered here: what needs chain state (frozen units following their coins, issued_connect.cpp; a demand's S
// against the block it lands in; charter and vault entries against the house's records). That is the FB-6 harness's.
//
// Under libFuzzer with ASan and UBSan, without reconfiguring a gcc tree (how GU-1's runs were made, 2026-12-24):
// compile this file and the GU sources (issued, issued_connect, note, deposit, house, houserate, creditbind,
// consensus/tx_verify) with clang++ -std=c++11 -O1 -g -fsanitize=fuzzer-no-link,address,undefined
// -fno-sanitize=function,vptr and the tree's -D/-I flags, then link those objects AHEAD of the tree's archives (same
// link line as this binary) with -fsanitize=fuzzer,address,undefined: the archives' copies of those files are then
// never pulled in. Run with ASAN_OPTIONS=detect_container_overflow=0 (the gcc objects' containers aren't annotated)
// and FB_FUZZ_ID=<40..44> on a corpus of FB_FUZZ_WRITE_SEEDS=<dir>'s <dir>/<id>/ files.
// =====================================================================================================================

static int g_nGuAccepted = -1;   // the primary transaction's CheckTransaction verdict (the seed self-check reads it)

struct FbVerdict {
    bool ok = false;
    std::string strReason;
    int nDoS = 0;
};
static bool operator==(const FbVerdict& a, const FbVerdict& b)
{
    return a.ok == b.ok && a.strReason == b.strReason && a.nDoS == b.nDoS;
}

static FbVerdict FbCheckTxOnce(const CMutableTransaction& mtx)
{
    const CTransaction tx(mtx);
    CValidationState state;
    FbVerdict v;
    v.ok = CheckTransaction(tx, state);
    v.strReason = state.GetRejectReason();
    state.IsInvalid(v.nDoS);
    if (!v.ok && !state.IsInvalid()) FbOracleFail("CheckTransaction refused with no reason");
    return v;
}

/** CheckTransaction twice on one transaction: one verdict, reason and score. */
static FbVerdict FbCheckTx(const CMutableTransaction& mtx, const char* what)
{
    const FbVerdict a = FbCheckTxOnce(mtx);
    const FbVerdict b = FbCheckTxOnce(mtx);
    if (!(a == b)) FbOracleFail(std::string(what) + ": two verdicts on one transaction: " + a.strReason + " / " + b.strReason);
    return a;
}

template <typename T>
static std::vector<unsigned char> FbSer(const T& x)
{
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << x;
    return std::vector<unsigned char>(ss.begin(), ss.end());
}

/** Decode with the real decoder: a throw fails the target; what decodes must re-encode to the same bytes. */
template <typename T>
static bool FbGuDecode(const std::vector<unsigned char>& vch, T& x, bool (*decode)(const std::vector<unsigned char>&, T&),
                       const char* what)
{
    bool ok = false;
    try {
        ok = decode(vch, x);
    } catch (const std::exception& e) {
        FbOracleFail(std::string(what) + ": the decoder threw: " + e.what());
    }
    if (!ok) return false;
    if (FbStats()) fputs("FB_FUZZ_DECODED\n", stderr);
    if (FbSer(x) != vch)
        FbOracleFail(std::string(what) + ": a second encoding decodes (it re-encodes to other bytes): " + HexStr(vch));
    return true;
}

static std::vector<unsigned char> FbKey(int i)
{
    static const char* const hex[3] = {
        "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",    // G
        "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5",    // 2G
        "02f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9"};   // 3G
    return ParseHex(hex[i % 3]);
}
static CScript FbP2PKH(const std::vector<unsigned char>& vchKey)
{
    const CKeyID id = CPubKey(vchKey).GetID();
    return CScript() << OP_DUP << OP_HASH160 << std::vector<unsigned char>(id.begin(), id.end()) << OP_EQUALVERIFY
                     << OP_CHECKSIG;
}
static std::vector<unsigned char> FbSig(size_t n = 71)   // a signature's size only: the shape checks never verify one
{
    std::vector<unsigned char> v(n, 0x5a);
    if (n) v[0] = 0x30;
    return v;
}
static uint256 FbId(unsigned char b)
{
    uint256 h;
    memset(h.begin(), b, 32);
    return h;
}

/** Valid in every context-free respect but its payload: nIn distinct non-null inputs, nOut P2PKH outputs of 1,000 sats. */
static CMutableTransaction FbGuSkeleton(int32_t nVersion, size_t nIn, size_t nOut)
{
    CMutableTransaction mtx;
    mtx.nVersion = nVersion;
    for (size_t i = 0; i < std::max<size_t>(nIn, 1); i++)
        mtx.vin.push_back(CTxIn(COutPoint(FbId(0xa0), (uint32_t)i)));
    const CScript spk = FbP2PKH(FbKey(0));
    for (size_t i = 0; i < std::max<size_t>(nOut, 1); i++)
        mtx.vout.push_back(CTxOut(1000, spk));
    return mtx;
}

// ---- the rules, from the design --------------------------------------------------------------------------------------

static bool FbCompressedKeyOK(const std::vector<unsigned char>& v)
{
    return v.size() == 33 && (v[0] == 0x02 || v[0] == 0x03) && CPubKey(v).IsFullyValid();
}
/** 1..nMax printable ASCII, no space at either end: shown to holders as written (issued.h). */
static bool FbPrintable(const std::string& s, size_t nMax)
{
    if (s.empty() || s.size() > nMax || s.front() == ' ' || s.back() == ' ') return false;
    for (unsigned char c : s)
        if (c < 0x20 || c > 0x7e) return false;
    return true;
}
static bool FbAllZero(const std::vector<unsigned char>& v)
{
    for (unsigned char c : v)
        if (c) return false;
    return true;
}
static bool FbUpstreamOK(const std::string& s)   // 1-32 of a-z, 0-9, '-' (as CREATE)
{
    if (s.empty() || s.size() > 32) return false;
    for (char c : s)
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-')) return false;
    return true;
}
/** Draft 4 A: gold (1) or USD (2), 1 to 8 tokens (a charter's live entries), strictly ascending as bytes (one order, and
 *  the set binary-searches), none null. */
static bool FbChoiceOK(const DemandTokenChoice& c)
{
    if (c.nKind != 1 && c.nKind != 2) return false;
    if (c.vTokenID.empty() || c.vTokenID.size() > 8) return false;
    for (size_t i = 0; i < c.vTokenID.size(); i++) {
        if (c.vTokenID[i].IsNull()) return false;
        if (i > 0 && memcmp(c.vTokenID[i - 1].begin(), c.vTokenID[i].begin(), 32) >= 0) return false;
    }
    return true;
}
/** A discharge's restated choices: one per entry, each none (kind 0, no ids) or well formed, at least one set (without
 *  one, the list would be the plain discharge's second encoding). */
static bool FbRestatedListOK(const std::vector<DemandTokenChoice>& v, size_t nEntries)
{
    if (v.size() != nEntries) return false;
    bool fAny = false;
    for (const DemandTokenChoice& c : v) {
        if (c.nKind == 0 ? !c.vTokenID.empty() : !FbChoiceOK(c)) return false;
        fAny |= c.nKind != 0;
    }
    return fAny;
}
/** D-2026-12-24-1: a key named in a payload signs when it is named (1-72 bytes; strict DER at the verify), and no
 *  signature bytes come without one. */
static bool FbNamedKeySigOK(const std::vector<unsigned char>& vchKey, const std::vector<unsigned char>& vchSig)
{
    return vchKey.empty() ? vchSig.empty() : !vchSig.empty() && vchSig.size() <= 72;
}
/** D-2026-12-23-3, design L and K; sizes the design leaves open from issued.h IssuedCreateV2. */
static bool FbCreateV2OK(const IssuedCreateV2& x)
{
    if (x.nVersion != 1) return false;                                   // L: a leading version byte
    const bool fGold = x.nKind == 1, fUsd = x.nKind == 2, fGeneral = x.nKind == 4;
    if (!fGold && !fUsd && !fGeneral) return false;                      // never LP shares (3)
    if (!IsValidAssetTicker(x.strTicker)) return false;                  // as CREATE
    if (fGeneral ? !FbPrintable(x.strUnitName, 12) || x.nDecimals > 8    // the issuer names a general unit
                 : !x.strUnitName.empty() || x.nDecimals != 0)           // the kind fixes gold's and USD's
        return false;
    if (!FbCompressedKeyOK(x.vchIssuerKey)) return false;
    if (!x.vchFreezeKey.empty() && !FbCompressedKeyOK(x.vchFreezeKey)) return false;
    if (!FbNamedKeySigOK(x.vchFreezeKey, x.vchFreezeKeySig)) return false;   // D-2026-12-24-1: a named freeze key signs
    if (x.nBackingForm == 1) {                                           // Ethereum: the contract and the account
        if (x.vchBackingContract.size() != 20 || x.vchBackingAddress.size() != 20 || !x.strBackingStatement.empty())
            return false;
    } else if (x.nBackingForm == 2) {                                    // off FreeBank: a statement, no Ethereum
        if (!x.vchBackingContract.empty() || !x.vchBackingAddress.empty() || !FbPrintable(x.strBackingStatement, 64))
            return false;
    } else {
        return false;                                                    // L: never inferred from field sizes
    }
    if (x.nBurnForms == 0 || (x.nBurnForms & ~3)) return false;          // K: a non-empty set of the two forms
    const uint64_t nFloor = fUsd ? 1000 : fGold ? 100 : 1;               // K: 1,000 cents, 100 mg, 1 base unit
    if (x.nBurnMinUnits < nFloor || x.nBurnMinUnits > (uint64_t)MAX_MONEY) return false;
    if (!FbUpstreamOK(x.strUpstream)) return false;
    return x.nIssuerHouseID == 0;                                        // no house issues yet
}
static bool FbBurnV2OK(const IssuedBurnV2& x)
{
    if (x.tokenID.IsNull() || x.nUnits == 0 || x.nUnits > (uint64_t)MAX_MONEY) return false;
    if (x.nForm != 1 && x.nForm != 2) return false;                      // Ethereum, or off FreeBank
    if (x.vchDest.size() != (x.nForm == 1 ? 20U : 32U)) return false;   // an address, or the salted 32-byte reference
    return !FbAllZero(x.vchDest);                                        // never a burn nobody can be paid for
}
/** Draft 4 G, and the annex's own shape: at most 64 entries, outputs strictly ascending and present, each a real token
 *  and 1..MAX_MONEY units, NONE FROZEN (a discharge delivers unfrozen units), at most MAX_ISSUED_TOKENS_PER_TX tokens. */
static bool FbDischargeAnnexOK(const std::vector<CIssuedOut>& v, size_t nVout)
{
    if (v.size() > 64) return false;
    std::set<uint256> setToken;
    for (size_t k = 0; k < v.size(); k++) {
        const CIssuedOut& o = v[k];
        if (k > 0 && o.nOut <= v[k - 1].nOut) return false;
        if (o.nOut >= nVout) return false;
        if (o.tokenID.IsNull() || o.nUnits == 0 || o.nUnits > (uint64_t)MAX_MONEY) return false;
        if (o.nFrozen != 0) return false;
        setToken.insert(o.tokenID);
    }
    return setToken.size() <= MAX_ISSUED_TOKENS_PER_TX;
}
static bool FbApproversOK(const std::vector<uint32_t>& vIdx, const std::vector<std::vector<unsigned char>>& vSig)
{
    if (vIdx.empty() || vIdx.size() != vSig.size() || vIdx.size() > MAX_HOUSE_PARTNERS) return false;
    for (size_t i = 0; i < vIdx.size(); i++) {
        if (i > 0 && vIdx[i] <= vIdx[i - 1]) return false;
        if (vSig[i].empty() || vSig[i].size() > 80) return false;
    }
    return true;
}
/** D-2026-12-23-3 (house.h HouseVault): ADD an Ethereum chain id (never 0), a 20-byte address (never zero) and its
 *  signature blob, size only (the chain never checks it); REMOVE names the entry and carries no blob; M-of-N approvers. */
static bool FbVaultOK(const HouseVault& x)
{
    if (x.nHouseID == 0) return false;
    const bool fAddr = x.nChainID != 0 && x.vchAddress.size() == 20 && !FbAllZero(x.vchAddress);
    if (x.nKind == 0) {
        if (!fAddr || x.vchAddressSig.size() > 1024 || x.nIndex != 0) return false;
    } else if (x.nKind == 1) {
        if (!fAddr || !x.vchAddressSig.empty()) return false;
    } else {
        return false;
    }
    return FbApproversOK(x.vApproverIndex, x.vApproverSig);
}
/** The rate op's whole shape; design M adds the USD POST (both rates, cents per gram for USD). */
static bool FbRateOK(const HouseRate& x)
{
    if (x.nHouseID == 0) return false;
    if (x.nKind == 0 || x.nKind == 2) {
        if (x.nBid == 0 || x.nAsk < x.nBid || !x.vchRatePubKey.empty() || x.vchRateSig.empty() ||
                x.vchRateSig.size() > 73 || !x.vApproverIndex.empty() || !x.vApproverSig.empty())
            return false;
        return x.nKind == 0 || (x.nUsdBid != 0 && x.nUsdAsk >= x.nUsdBid);
    }
    if (x.nKind == 1) {
        if (x.nBid != 0 || x.nAsk != 0 || !x.vchRateSig.empty() || x.vchRatePubKey.size() != 33 ||
                (x.vchRatePubKey[0] != 0x02 && x.vchRatePubKey[0] != 0x03))
            return false;
        return FbApproversOK(x.vApproverIndex, x.vApproverSig);
    }
    return false;
}
/** The charter op's whole shape; D-2026-12-23-3 adds chain id 0, a FreeBank token by its 32-byte id, whose grams come
 *  from its kind (draft 4 A: never a declared ratio). */
static bool FbCharterOK(const HouseCharter& x)
{
    if (x.nHouseID == 0) return false;
    const bool fNative = x.nChainID == 0;
    const bool fContract = x.vchContract.size() == (fNative ? 32U : 20U) && !FbAllZero(x.vchContract);
    if (x.nKind == 0) {
        const bool fAmount = fNative ? x.nDecimals == 0 && x.nGramsNum == 0 && x.nGramsDen == 0
                                     : x.nDecimals <= 36 && x.nGramsNum != 0 && x.nGramsDen != 0;
        if (!fContract || !fAmount || x.nIndex != 0 || x.nRelated == 0 || x.nRelated > 2) return false;
    } else if (x.nKind == 1 || x.nKind == 2) {
        if (!fContract || x.nDecimals != 0 || x.nGramsNum != 0 || x.nGramsDen != 0 || x.nRelated > 2) return false;
        if (x.nKind == 1 ? x.nRelated != 0 : x.nRelated == 0) return false;
    } else {
        return false;
    }
    return FbApproversOK(x.vApproverIndex, x.vApproverSig);
}
/** D-2026-12-23-9: "A demand is valid only at S <= h <= S+11"; every demand carries S from the switch, none before.
 *  The refusal names are issued.h's (DemandBidHeightRefusal). */
static const char* FbBidHeightOracle(uint32_t S, int64_t h, bool fOn)
{
    if (S == 0) return fOn ? "no-bid-height" : nullptr;
    if (!fOn) return "bid-height-not-yet";
    if (h < (int64_t)S) return "bid-height";
    if (h > (int64_t)S + 11) return "expired";
    return nullptr;
}
static void FbCheckBidHeight(uint32_t S, int32_t nH, const char* what)
{
    const int64_t vh[] = {nH, (int64_t)S - 1, (int64_t)S, (int64_t)S + 1, (int64_t)S + 11, (int64_t)S + 12, 0, -1,
                          std::numeric_limits<int32_t>::max()};
    for (const int64_t h : vh) {
        if (h < std::numeric_limits<int32_t>::min() || h > std::numeric_limits<int32_t>::max()) continue;
        for (const bool fOn : {false, true}) {
            const char* a = DemandBidHeightRefusal(S, (int)h, fOn);
            const char* e = FbBidHeightOracle(S, h, fOn);
            if ((a == nullptr) != (e == nullptr) || (a && strcmp(a, e) != 0))
                FbOracleFail(strprintf("%s: DemandBidHeightRefusal(S=%u, h=%d, switch %s) = %s; D-2026-12-23-9 says %s",
                                       what, S, (int)h, fOn ? "on" : "off", a ? a : "ok", e ? e : "ok"));
        }
        if (DemandBidWindowPassed(S, (int)h) != (S != 0 && h > (int64_t)S + 11))
            FbOracleFail(strprintf("%s: DemandBidWindowPassed(S=%u, h=%d) is not h > S + 11", what, S, (int)h));
    }
}

// ---- the transactions around a payload -------------------------------------------------------------------------------

static CMutableTransaction FbCreditTx(int32_t nVersion, uint8_t nOp, const std::vector<unsigned char>& payload, size_t nIn,
                                      size_t nOut, const std::vector<CIssuedOut>& vAnnex = {})
{
    CMutableTransaction mtx = FbGuSkeleton(nVersion, nIn, nOut);
    if (nVersion == TRANSACTION_NOTE_VERSION) { mtx.nNoteOp = nOp; mtx.vchNotePayload = payload; }
    if (nVersion == TRANSACTION_DEPOSIT_VERSION) { mtx.nDepositOp = nOp; mtx.vchDepositPayload = payload; }
    if (nVersion == TRANSACTION_HOUSE_VERSION) { mtx.nHouseOp = nOp; mtx.vchHousePayload = payload; }
    if (nVersion == TRANSACTION_TOKEN_VERSION) { mtx.nIssuedOp = nOp; mtx.vchIssuedPayload = payload; }
    mtx.vIssuedOut = vAnnex;
    return mtx;
}

/** A note DEMAND: the re-issued notes at dust, P2PKH to the holder (plain) or the custody script carrying the demand id. */
static CMutableTransaction FbNoteDemandTx(const std::vector<unsigned char>& payload, const NoteDemand* pd)
{
    const size_t nUnits = pd ? pd->vUnits.size() : 1;
    CMutableTransaction mtx = FbCreditTx(TRANSACTION_NOTE_VERSION, NOTE_OP_DEMAND, payload, 1,
                                         nUnits >= 1 && nUnits <= MAX_NOTE_OUTPUTS ? nUnits : 1);
    if (pd) {
        const uint256 id = NoteDemandId(CTransaction(mtx), pd->vUnits, pd->vchPayoutScript, pd->choice, pd->nBidHeight);
        const CScript spk = pd->fPreAuth ? NoteDemandCustodyScript(pd->vchHolderPubKey, id) : FbP2PKH(pd->vchHolderPubKey);
        for (CTxOut& o : mtx.vout) o = CTxOut(NOTE_DUST_VALUE, spk);
    }
    return mtx;
}

/** A deposit DEMAND or PROTEST: the receipt re-issued at vout[0], dust, on the custody script. */
static CMutableTransaction FbDepositReceiptTx(uint8_t nOp, const std::vector<unsigned char>& payload,
                                              const std::vector<unsigned char>& vchHolder, const uint256& id, size_t nIn = 1,
                                              const std::vector<CIssuedOut>& vAnnex = {})
{
    CMutableTransaction mtx = FbCreditTx(TRANSACTION_DEPOSIT_VERSION, nOp, payload, nIn, 1, vAnnex);
    mtx.vout[0] = CTxOut(DEPOSIT_DUST_VALUE, NoteDemandCustodyScript(vchHolder, id));
    return mtx;
}

// ---- 40: the token ops ----------------------------------------------------------------------------------------------

/** Input after the stream version: one byte picks the op (CREATE_V2, BURN_V2, ROTATE_ISSUER, ROTATE_FREEZE), then the
 *  payload. Both ways: CheckIssuedShape accepts exactly what the design's rules accept. */
static int freebank_gu_issued_ops(CDataStream& ds)
{
    const std::vector<unsigned char> v(ds.begin(), ds.end());
    if (v.empty()) return 0;
    static const uint8_t vOp[4] = {ISSUED_OP_CREATE_V2, ISSUED_OP_BURN_V2, ISSUED_OP_ROTATE_ISSUER, ISSUED_OP_ROTATE_FREEZE};
    const uint8_t nOp = vOp[v[0] % 4];
    const std::vector<unsigned char> payload(v.begin() + 1, v.end());

    bool fDecoded = false, fRules = false;
    uint256 rotateToken;
    if (nOp == ISSUED_OP_CREATE_V2) {
        IssuedCreateV2 x;
        fDecoded = FbGuDecode(payload, x, &DecodeIssuedPayload<IssuedCreateV2>, "IssuedCreateV2");
        if (fDecoded) {
            fRules = FbCreateV2OK(x);
            const uint64_t nFloor = x.nKind == 2 ? 1000 : x.nKind == 1 ? 100 : x.nKind == 4 ? 1 : 0;
            if (IssuedBurnMinFloor(x.nKind) != nFloor)
                FbOracleFail(strprintf("IssuedBurnMinFloor(%d) is not design K's floor %u", (int)x.nKind, nFloor));
        }
    } else if (nOp == ISSUED_OP_BURN_V2) {
        IssuedBurnV2 x;
        fDecoded = FbGuDecode(payload, x, &DecodeIssuedPayload<IssuedBurnV2>, "IssuedBurnV2");
        fRules = fDecoded && FbBurnV2OK(x);
    } else if (nOp == ISSUED_OP_ROTATE_ISSUER) {
        IssuedRotateIssuer x;   // D-2026-12-23-4: the issuer key names its successor (a compressed key)
        fDecoded = FbGuDecode(payload, x, &DecodeIssuedPayload<IssuedRotateIssuer>, "IssuedRotateIssuer");
        if (fDecoded) {
            fRules = !x.tokenID.IsNull() && FbCompressedKeyOK(x.vchNewKey) && FbNamedKeySigOK(x.vchNewKey, x.vchNewKeySig);
            rotateToken = x.tokenID;
        }
    } else {
        IssuedRotateFreeze x;   // D-2026-12-23-4: a new freeze key, or its removal (empty)
        fDecoded = FbGuDecode(payload, x, &DecodeIssuedPayload<IssuedRotateFreeze>, "IssuedRotateFreeze");
        if (fDecoded) {
            fRules = !x.tokenID.IsNull() && (x.vchNewKey.empty() || FbCompressedKeyOK(x.vchNewKey)) &&
                     FbNamedKeySigOK(x.vchNewKey, x.vchNewKeySig);   // none on a removal
            rotateToken = x.tokenID;
        }
    }

    const CMutableTransaction mtx = FbCreditTx(TRANSACTION_TOKEN_VERSION, nOp, payload, 1, 1);
    const CTransaction tx(mtx);
    std::string r1, r2;
    const bool s1 = CheckIssuedShape(tx, r1), s2 = CheckIssuedShape(tx, r2);
    if (s1 != s2 || r1 != r2) FbOracleFail("CheckIssuedShape: two verdicts on one token op: " + r1 + " / " + r2);
    const bool fExpect = fDecoded && fRules;   // a payload over MAX_ISSUED_PAYLOAD doesn't decode
    if (s1 != fExpect)
        FbOracleFail(strprintf("CheckIssuedShape %s token op %d (%s) where the design's rules say %s: %s",
                               s1 ? "accepts" : "refuses", (int)nOp, r1, fExpect ? "valid" : "invalid", HexStr(payload)));
    const FbVerdict vt = FbCheckTx(mtx, "token op");
    if (vt.ok != s1) FbOracleFail("CheckTransaction and CheckIssuedShape disagree on a token op: " + vt.strReason);
    if (FbStats() && vt.ok) fputs("FB_FUZZ_ACCEPTED\n", stderr);
    g_nGuAccepted = vt.ok;
    if (IssuedRotateOpToken(tx) != rotateToken) FbOracleFail("IssuedRotateOpToken names another token than the payload");
    if (vt.ok && IssuedSigHash(tx) != IssuedSigHash(tx)) FbOracleFail("IssuedSigHash: two digests for one transaction");
    return 0;
}

// ---- 41: demands -----------------------------------------------------------------------------------------------------

/** Input after the stream version: one byte (bit 0: deposit, else note), a height h (4 bytes LE) the bid-height rule is
 *  asked at, then the DEMAND payload. */
static int freebank_gu_demands(CDataStream& ds)
{
    const std::vector<unsigned char> v(ds.begin(), ds.end());
    if (v.size() < 5) return 0;
    const bool fDeposit = v[0] & 1;
    const int32_t nH = (int32_t)ReadLE32(v.data() + 1);
    const std::vector<unsigned char> payload(v.begin() + 5, v.end());

    if (!fDeposit) {
        NoteDemand d;
        const bool fDec = FbGuDecode(payload, d, &DecodeNotePayload<NoteDemand>, "NoteDemand");
        const CMutableTransaction mtx = FbNoteDemandTx(payload, fDec ? &d : nullptr);
        const FbVerdict vt = FbCheckTx(mtx, "note DEMAND");
        if (FbStats() && vt.ok) fputs("FB_FUZZ_ACCEPTED\n", stderr);
        g_nGuAccepted = vt.ok;
        uint32_t S = 0;
        if (DemandTxBidHeight(CTransaction(mtx), S) != fDec || (fDec && S != d.nBidHeight))
            FbOracleFail("DemandTxBidHeight: not the S the payload carries");
        if (!fDec) return 0;
        if (!NoteDemandModeHasChoice(d.fPreAuth) && d.choice.nKind != 0)
            FbOracleFail("NoteDemand: a choice decoded in a mode without one");
        unsigned __int128 nTotal = 0;
        for (uint64_t u : d.vUnits) nTotal += u;
        // Draft 4 A and the minimum size: modes 3 and 4 carry a well-formed choice on at least 10 g; no mode above 4.
        const bool fChoiceMode = d.fPreAuth == 3 || d.fPreAuth == 4;
        const bool fGu = d.fPreAuth <= 4 && (!fChoiceMode || (FbChoiceOK(d.choice) && nTotal >= 10000));
        if (vt.ok && !fGu) FbOracleFail(strprintf("note DEMAND mode %d accepted against draft 4 A: %s", (int)d.fPreAuth, HexStr(payload)));
        if (d.fPreAuth <= 4) {
            // Its base mode (3 is 1, 4 is 2, in every rule but the choice: note.h): the choice may only add refusals.
            NoteDemand n = d;
            n.fPreAuth = d.fPreAuth == 3 ? 1 : d.fPreAuth == 4 ? 2 : d.fPreAuth;
            n.choice = DemandTokenChoice();
            const FbVerdict vb = FbCheckTx(FbNoteDemandTx(FbSer(n), &n), "note DEMAND, base mode");
            if (vt.ok && !vb.ok) FbOracleFail("a choice demand passes where its base-mode demand is refused: " + vb.strReason);
            if (vb.ok && vt.ok != fGu)
                FbOracleFail(strprintf("note DEMAND mode %d: %s; draft 4 A says %s: %s", (int)d.fPreAuth,
                                       vt.ok ? "accepted" : vt.strReason, fGu ? "valid" : "invalid", HexStr(payload)));
        }
        // S is a contextual rule only: taking it out changes no context-free verdict.
        NoteDemand z = d;
        z.nBidHeight = 0;
        const FbVerdict vz = FbCheckTx(FbNoteDemandTx(FbSer(z), &z), "note DEMAND without S");
        if (!(vz == vt)) FbOracleFail("note DEMAND: S changed a context-free verdict: " + vt.strReason + " / " + vz.strReason);
        // A choice demand is tagged as its base mode.
        for (uint8_t m = 0; m <= 4; m++)
            if (NoteDemandTag((uint32_t)nH, m) != NoteDemandTag((uint32_t)nH, m == 3 ? 1 : m == 4 ? 2 : m))
                FbOracleFail(strprintf("NoteDemandTag: mode %d is not tagged as its base mode", (int)m));
        FbCheckBidHeight(d.nBidHeight, nH, "note DEMAND");
    } else {
        DepositDemand d;
        const bool fDec = FbGuDecode(payload, d, &DecodeDepositPayload<DepositDemand>, "DepositDemand");
        const COutPoint receipt(FbId(0xa0), 0);   // the skeleton's first input
        const CMutableTransaction mtx = FbDepositReceiptTx(DEPOSIT_OP_DEMAND, payload, fDec ? d.vchHolderPubKey : FbKey(0),
                                                           fDec ? DepositDemandId(receipt, d) : uint256());
        const FbVerdict vt = FbCheckTx(mtx, "deposit DEMAND");
        if (FbStats() && vt.ok) fputs("FB_FUZZ_ACCEPTED\n", stderr);
        g_nGuAccepted = vt.ok;
        uint32_t S = 0;
        if (DemandTxBidHeight(CTransaction(mtx), S) != fDec || (fDec && S != d.nBidHeight))
            FbOracleFail("DemandTxBidHeight: not the S the deposit payload carries");
        if (!fDec) return 0;
        if (d.choice.nKind == 0 && !d.choice.vTokenID.empty())
            FbOracleFail("DepositDemand: token ids decoded under no kind (the trailer's second encoding of none)");
        const bool fGu = d.choice.nKind == 0 || (FbChoiceOK(d.choice) && d.nPrincipal >= 10000);
        if (vt.ok && !fGu) FbOracleFail("deposit DEMAND accepted against draft 4 A: " + HexStr(payload));
        DepositDemand n = d;
        n.choice = DemandTokenChoice();
        const FbVerdict vb = FbCheckTx(FbDepositReceiptTx(DEPOSIT_OP_DEMAND, FbSer(n), n.vchHolderPubKey,
                                                          DepositDemandId(receipt, n)), "deposit DEMAND, no choice");
        if (vt.ok && !vb.ok) FbOracleFail("a deposit choice demand passes where its plain demand is refused: " + vb.strReason);
        if (vb.ok && vt.ok != fGu)
            FbOracleFail(strprintf("deposit DEMAND: %s; draft 4 A says %s: %s", vt.ok ? "accepted" : vt.strReason,
                                   fGu ? "valid" : "invalid", HexStr(payload)));
        DepositDemand z = d;
        z.nBidHeight = 0;
        const FbVerdict vz = FbCheckTx(FbDepositReceiptTx(DEPOSIT_OP_DEMAND, FbSer(z), z.vchHolderPubKey,
                                                          DepositDemandId(receipt, z)), "deposit DEMAND without S");
        if (!(vz == vt)) FbOracleFail("deposit DEMAND: S changed a context-free verdict: " + vt.strReason + " / " + vz.strReason);
        FbCheckBidHeight(d.nBidHeight, nH, "deposit DEMAND");
    }
    return 0;
}

// ---- 42: discharges, the deposit PROTEST, and the issued annex -------------------------------------------------------

/** Input after the stream version: one byte picks the payload (note REDEEM, deposit DISCHARGE, deposit PROTEST), one
 *  context byte (bit 0: the issued coins spent hold one unit more than the annex places; bit 1, with no annex: one issued
 *  coin is spent anyway), one length byte and that many bytes of annex (a serialized vector of CIssuedOut; empty if it
 *  doesn't parse), then the payload. */
static int freebank_gu_discharges(CDataStream& ds)
{
    const std::vector<unsigned char> v(ds.begin(), ds.end());
    if (v.size() < 3) return 0;
    const unsigned nSel = v[0] % 3;
    const uint8_t nCtx = v[1];
    const size_t nAnnexLen = v[2];
    if (v.size() < 3 + nAnnexLen) return 0;
    std::vector<CIssuedOut> vAnnex;
    try {
        CDataStream sa(std::vector<unsigned char>(v.begin() + 3, v.begin() + 3 + nAnnexLen), SER_NETWORK, PROTOCOL_VERSION);
        sa >> vAnnex;
        if (!sa.empty()) vAnnex.clear();
    } catch (const std::exception&) {
        vAnnex.clear();
    }
    const std::vector<unsigned char> payload(v.begin() + 3 + nAnnexLen, v.end());

    // The coins it spends: a plain one, then one issued coin per annex token holding what the annex places there.
    std::map<uint256, unsigned __int128> mapToken;
    for (const CIssuedOut& o : vAnnex) mapToken[o.tokenID] += o.nUnits;
    std::vector<Coin> vCoin(1);
    vCoin[0].out = CTxOut(1000, FbP2PKH(FbKey(1)));
    bool fUnbalanced = false, fOverMoney = false;
    for (const auto& p : mapToken) {
        unsigned __int128 n = p.second;
        if (!fUnbalanced && (nCtx & 1)) { n += 1; fUnbalanced = true; }
        if (n > (unsigned __int128)MAX_MONEY) { n = (unsigned __int128)MAX_MONEY + 1; fOverMoney = true; }
        Coin c;
        c.out = CTxOut(1000, FbP2PKH(FbKey(1)));
        c.SetIssued(p.first, (uint64_t)n, 0);
        vCoin.push_back(c);
    }
    const bool fStray = vAnnex.empty() && (nCtx & 2);
    if (fStray) {
        Coin c;
        c.out = CTxOut(1000, FbP2PKH(FbKey(1)));
        c.SetIssued(FbId(0x31), 1000, 0);
        vCoin.push_back(c);
    }

    bool fDec = false, fGu = false, fTokenDischarge = false, fNeutral = false;
    CMutableTransaction mtx, mtxN;
    if (nSel == 0) {
        NoteRedeem r;
        fDec = FbGuDecode(payload, r, &DecodeNotePayload<NoteRedeem>, "NoteRedeem");
        size_t nOut = 1;
        if (fDec) nOut = (r.fPreAuthDischarge ? std::min(r.vDischarge.size(), MAX_NOTE_DISCHARGE_ENTRIES + 1) : 1) + (r.fBrassage ? 1 : 0);
        mtx = FbCreditTx(TRANSACTION_NOTE_VERSION, NOTE_OP_REDEEM, payload, vCoin.size(), nOut, vAnnex);
        if (fDec) {
            if (r.fPreAuthDischarge != NOTE_DISCHARGE_CHOICE && !r.vDischargeChoice.empty())
                FbOracleFail("NoteRedeem: choices decoded outside the form that restates them");
            fTokenDischarge = r.fPreAuthDischarge == 2;
            fGu = r.fPreAuthDischarge <= 2 && (r.fPreAuthDischarge != 2 || FbRestatedListOK(r.vDischargeChoice, r.vDischarge.size()));
            if (r.fPreAuthDischarge <= 2) {
                NoteRedeem n = r;
                if (n.fPreAuthDischarge == 2) n.fPreAuthDischarge = 1;
                n.vDischargeChoice.clear();
                mtxN = FbCreditTx(TRANSACTION_NOTE_VERSION, NOTE_OP_REDEEM, FbSer(n), vCoin.size(), nOut);
                fNeutral = true;
            }
        }
    } else if (nSel == 1) {
        DepositDischarge d;
        fDec = FbGuDecode(payload, d, &DecodeDepositPayload<DepositDischarge>, "DepositDischarge");
        const size_t nOut = fDec ? std::min(d.vEntries.size(), MAX_DEPOSIT_DISCHARGE_ENTRIES + 1) + (d.fBrassage ? 1 : 0) : 1;
        mtx = FbCreditTx(TRANSACTION_DEPOSIT_VERSION, DEPOSIT_OP_DISCHARGE, payload, vCoin.size(), nOut, vAnnex);
        if (fDec) {
            fTokenDischarge = !d.vChoice.empty();
            fGu = d.vChoice.empty() || FbRestatedListOK(d.vChoice, d.vEntries.size());
            DepositDischarge n = d;
            n.vChoice.clear();
            mtxN = FbCreditTx(TRANSACTION_DEPOSIT_VERSION, DEPOSIT_OP_DISCHARGE, FbSer(n), vCoin.size(), nOut);
            fNeutral = true;
        }
    } else {
        DepositProtest p;
        fDec = FbGuDecode(payload, p, &DecodeDepositPayload<DepositProtest>, "DepositProtest");
        const std::vector<unsigned char> vchHolder = fDec ? p.vchHolderPubKey : FbKey(0);
        mtx = FbDepositReceiptTx(DEPOSIT_OP_PROTEST, payload, vchHolder, FbId(0x33), vCoin.size(), vAnnex);
        if (fDec) {
            if (p.choice.nKind == 0 && !p.choice.vTokenID.empty())
                FbOracleFail("DepositProtest: token ids decoded under no kind");
            fGu = p.choice.nKind == 0 || FbChoiceOK(p.choice);
            DepositProtest n = p;
            n.choice = DemandTokenChoice();
            mtxN = FbDepositReceiptTx(DEPOSIT_OP_PROTEST, FbSer(n), vchHolder, FbId(0x33), vCoin.size());
            fNeutral = true;
        }
    }
    const FbVerdict vt = FbCheckTx(mtx, "discharge");
    if (FbStats() && vt.ok) fputs("FB_FUZZ_ACCEPTED\n", stderr);
    g_nGuAccepted = vt.ok;
    if (!fDec) return 0;

    // Draft 4 G: an annex rides only a discharge that restates choices, and carries nothing frozen.
    const bool fAnnex = vAnnex.empty() || (fTokenDischarge && FbDischargeAnnexOK(vAnnex, mtx.vout.size()));
    if (vt.ok && !(fGu && fAnnex))
        FbOracleFail(strprintf("discharge (payload %u) accepted against draft 4 A/G (choices %s, annex %s): %s %s", nSel,
                               fGu ? "ok" : "bad", fAnnex ? "ok" : "bad", HexStr(v.begin() + 3, v.begin() + 3 + nAnnexLen),
                               HexStr(payload)));
    if (fNeutral) {
        const FbVerdict vn = FbCheckTx(mtxN, "discharge without choices or annex");
        if (vt.ok && !vn.ok) FbOracleFail("a discharge with choices passes where the same without them is refused: " + vn.strReason);
        if (vn.ok && vt.ok != (fGu && fAnnex))
            FbOracleFail(strprintf("discharge (payload %u): %s; draft 4 A/G say %s (choices %s, annex %s): %s %s", nSel,
                                   vt.ok ? "accepted" : vt.strReason, fGu && fAnnex ? "valid" : "invalid", fGu ? "ok" : "bad",
                                   fAnnex ? "ok" : "bad", HexStr(v.begin() + 3, v.begin() + 3 + nAnnexLen), HexStr(payload)));
    }
    // The flow (CheckIssuedFlow, once the inputs are known): only a discharge that restates choices may spend issued
    // coins, and then each token's units in equal those the annex places.
    if (vt.ok) {
        const CTransaction tx(mtx);
        std::vector<const Coin*> vSpent;
        for (const Coin& c : vCoin) vSpent.push_back(&c);
        std::string strReason;
        const bool fFlow = CheckIssuedFlow(tx, vSpent, strReason);
        const bool fIssuedIn = vCoin.size() > 1;
        const bool fExpect = !fIssuedIn || (fTokenDischarge && !fUnbalanced && !fOverMoney && !fStray);
        if (fFlow != fExpect)
            FbOracleFail(strprintf("CheckIssuedFlow %s (%s) a discharge (payload %u, token discharge %d, unbalanced %d, stray %d)",
                                   fFlow ? "accepts" : "refuses", strReason, nSel, (int)fTokenDischarge, (int)fUnbalanced, (int)fStray));
        if (fIssuedIn && !fTokenDischarge && strReason != "bad-issued-input-op")
            FbOracleFail("an issued coin in a credit op that restates no choice, refused as " + strReason);
    }
    return 0;
}

// ---- 43: house ops ---------------------------------------------------------------------------------------------------

/** Input after the stream version: one byte picks the op (VAULT, RATE, CHARTER), then the payload. Both ways. */
static int freebank_gu_house_ops(CDataStream& ds)
{
    const std::vector<unsigned char> v(ds.begin(), ds.end());
    if (v.empty()) return 0;
    const unsigned nSel = v[0] % 3;
    const std::vector<unsigned char> payload(v.begin() + 1, v.end());
    bool fDec = false, fRules = false;
    uint8_t nOp = 0;
    if (nSel == 0) {
        nOp = HOUSE_OP_VAULT;
        HouseVault x;
        fDec = FbGuDecode(payload, x, &DecodeHousePayload<HouseVault>, "HouseVault");
        fRules = fDec && FbVaultOK(x);
        if (fDec) {
            // What a vault address signs: the exact JSON eth_signTypedData_v4 takes (house.cpp; the node never checks it)
            const std::string strJson = HouseVaultTypedData(FbId(0x77), FbId(0x01), x.nChainID, x.vchAddress);
            UniValue j;
            if (!j.read(strJson)) FbOracleFail("HouseVaultTypedData is not JSON: " + strJson);
            const UniValue& msg = find_value(j, "message");
            const UniValue& dom = find_value(j, "domain");
            if (!msg.isObject() || !dom.isObject() || find_value(msg, "account").getValStr() != "0x" + HexStr(x.vchAddress) ||
                    !find_value(dom, "chainId").isNum() || find_value(dom, "chainId").getValStr() != std::to_string(x.nChainID))
                FbOracleFail("HouseVaultTypedData doesn't name the account and chain id it was given: " + strJson);
        }
    } else if (nSel == 1) {
        nOp = HOUSE_OP_RATE;
        HouseRate x;
        fDec = FbGuDecode(payload, x, &DecodeHousePayload<HouseRate>, "HouseRate");
        fRules = fDec && FbRateOK(x);
        if (fDec && x.nKind != HOUSE_RATE_POST_USD && (x.nUsdBid || x.nUsdAsk))
            FbOracleFail("HouseRate: USD fields decoded outside the USD POST");
    } else {
        nOp = HOUSE_OP_CHARTER;
        HouseCharter x;
        fDec = FbGuDecode(payload, x, &DecodeHousePayload<HouseCharter>, "HouseCharter");
        fRules = fDec && FbCharterOK(x);
    }
    const CMutableTransaction mtx = FbCreditTx(TRANSACTION_HOUSE_VERSION, nOp, payload, 1, 1);
    const FbVerdict vt = FbCheckTx(mtx, "house op");
    if (FbStats() && vt.ok) fputs("FB_FUZZ_ACCEPTED\n", stderr);
    g_nGuAccepted = vt.ok;
    const bool fExpect = payload.size() <= 16384 && fDec && fRules;
    if (vt.ok != fExpect)
        FbOracleFail(strprintf("house op %d: %s where the rules say %s: %s", (int)nOp, vt.ok ? "accepted" : vt.strReason,
                               fExpect ? "valid" : "invalid", HexStr(payload)));
    return 0;
}

// ---- 44: the bid window and the till ---------------------------------------------------------------------------------

struct FbReader {
    const std::vector<unsigned char>& v;
    size_t i;
    explicit FbReader(const std::vector<unsigned char>& vIn, size_t iIn) : v(vIn), i(iIn) {}
    bool More() const { return i < v.size(); }
    uint8_t U8() { return i < v.size() ? v[i++] : 0; }
    uint16_t U16() { const uint16_t a = U8(); return a | (uint16_t)(U8() << 8); }
    uint64_t U64() { uint64_t n = 0; for (int k = 0; k < 8; k++) n |= (uint64_t)U8() << (8 * k); return n; }
};

/** D-2026-12-23-9: the highest bid in effect at any height in [h-11, h], a posting at p in effect from p+1. */
static uint64_t FbWindowHighBrute(const std::vector<std::pair<uint32_t, uint64_t>>& vHist, uint32_t h)
{
    uint64_t nHigh = 0;
    for (int64_t x = std::max<int64_t>(0, (int64_t)h - 11); x <= (int64_t)h; x++) {
        bool fAny = false;
        uint64_t nAt = 0;
        for (const auto& e : vHist)
            if ((int64_t)e.first < x) { nAt = e.second; fAny = true; }   // ascending: the last one before x
        if (fAny) nHigh = std::max(nHigh, nAt);
    }
    return nHigh;
}

/** Postings to one house's ECX and USD series through ApplyHouseRatePost (an empty in-memory units view; each step names
 *  a series, a height step, a bid, a spread and a time step), and demands' window reads (HouseBidWindowHigh) between,
 *  against the full history the harness keeps. */
static void FbRateWindow(FbReader& r)
{
    CUnitsView units(nullptr);
    const uint32_t nHouse = 7;
    std::vector<std::pair<uint32_t, uint64_t>> vHist[2];
    UnitsValue vLast[2];
    bool fHave[2] = {false, false};
    const uint8_t nBase = r.U8();
    const uint32_t nStart = (nBase & 0x80) ? 0x7fffe000u + (nBase & 0x7f) : (nBase & 0x7f);   // near 0, or near the top
    int64_t nNow = 1700000000;
    int nAccepted = 0;
    for (int k = 0; k < 256 && r.More(); k++) {
        const uint8_t nCmd = r.U8();
        const uint8_t nSeries = nCmd & 1;
        std::vector<std::pair<uint32_t, uint64_t>>& vh = vHist[nSeries];
        if (((nCmd >> 1) & 3) == 3) {   // a demand's window, read at or after the last posting
            const uint32_t h = (vh.empty() ? nStart : vh.back().first) + r.U8() % 40;
            uint64_t nHigh = 0;
            const bool f = HouseBidWindowHigh(units, nHouse, h, nHigh, nSeries);
            const uint64_t nWant = FbWindowHighBrute(vh, h);
            if (f != (nWant > 0) || (f && nHigh != nWant))
                FbOracleFail(strprintf("HouseBidWindowHigh(h=%u, series %d) = %d/%u; D-2026-12-23-9's window high is %u",
                                       h, (int)nSeries, (int)f, nHigh, nWant));
            continue;
        }
        const uint32_t h = (vh.empty() ? nStart : vh.back().first) + r.U8() % 16;   // 0: the last posting's block
        const uint8_t m = r.U8();
        uint64_t nBid;
        if (vh.empty() || (m & 0x80)) {
            const uint64_t n = r.U64();
            nBid = std::max<uint64_t>(1, n >> (r.U8() % 64));
        } else {
            nBid = std::max<uint64_t>(1, (uint64_t)((unsigned __int128)vh.back().second * (40 + (m & 0x7f)) / 100));
        }
        const unsigned __int128 nAsk128 = (unsigned __int128)nBid + (unsigned __int128)nBid * (r.U8() % 4) / 100;   // 0-3%
        const uint64_t nAsk = (uint64_t)std::min<unsigned __int128>(nAsk128, std::numeric_limits<uint64_t>::max());
        nNow += (int64_t)r.U16() * 30;
        const UnitsKey key = HouseRateKey(nHouse, nSeries);
        UnitsValue before;
        const bool fHad = units.GetRaw(key, before);
        std::string strReject;
        const bool ok = ApplyHouseRatePost(units, nHouse, nBid, nAsk, h, nNow, Params().GetConsensus().GramAt((int)h),
                                           strReject, nNow, nSeries, true);
        // The other series is never touched.
        UnitsValue other;
        const bool fOther = units.GetRaw(HouseRateKey(nHouse, 1 - nSeries), other);
        if (fOther != fHave[1 - nSeries] || (fOther && other != vLast[1 - nSeries]))
            FbOracleFail("a posting to one rate series changed the other's record");
        if (!ok) {
            UnitsValue after;
            const bool fHas = units.GetRaw(key, after);
            if (fHas != fHad || (fHas && after != before)) FbOracleFail("a refused posting changed the rate record: " + strReject);
            continue;
        }
        if (!vh.empty() && h <= vh.back().first)
            FbOracleFail(strprintf("two postings in one series at heights %u then %u (one post per series per block)", vh.back().first, h));
        vh.emplace_back(h, nBid);
        nAccepted++;
        CHouseRate rec;
        if (!units.Get(key, rec) || rec.nPostHeight != h || rec.nBid != nBid || rec.nAsk != nAsk)
            FbOracleFail("ApplyHouseRatePost accepted a posting its record doesn't hold");
        // The earlier postings a demand's window can still reach (CHouseRate::vEarlierPost): every posting after
        // h - 12, and the latest at or before it.
        std::vector<std::pair<uint32_t, uint64_t>> vWant;
        for (size_t i = 0; i + 1 < vh.size(); i++) {
            if ((uint64_t)vh[i].first + 12 <= h) vWant.clear();
            vWant.push_back(vh[i]);
        }
        if (rec.vEarlierPost != vWant || rec.vEarlierPost.size() > 12)
            FbOracleFail(strprintf("vEarlierPost after a posting at %u holds %u postings, the window needs %u", h,
                                   rec.vEarlierPost.size(), vWant.size()));
        fHave[nSeries] = units.GetRaw(key, vLast[nSeries]);
    }
    g_nGuAccepted = nAccepted > 0;
}

/** Draft 4 F, exact: c_i = min(t_i, floor(T/2)), K = sum c_i, till = S + min(K, S). */
static void FbTillMath(FbReader& r)
{
    const size_t n = r.U8() % 10;   // up to 9 tokens, one past a charter's 8 live entries
    std::vector<uint64_t> vt;
    for (size_t i = 0; i < n; i++) {
        uint64_t t = r.U64();
        const uint8_t s = r.U8();
        if (s & 1) t %= (uint64_t)MAX_MONEY + 1;
        if (s & 2) t >>= (s >> 2);
        vt.push_back(t);
    }
    unsigned __int128 T = 0;
    for (uint64_t t : vt) T += t;
    const std::vector<uint64_t> vc = TillTokenCounted(vt);
    if (vc.size() != n) FbOracleFail("TillTokenCounted: not one figure per token");
    unsigned __int128 K = 0;
    for (size_t i = 0; i < n; i++) {
        const uint64_t c = (uint64_t)std::min<unsigned __int128>(vt[i], T / 2);
        if (vc[i] != c) FbOracleFail(strprintf("TillTokenCounted: c_%u = %u, draft 4 F says min(t_i, floor(T/2)) = %u", i, vc[i], c));
        K += c;
    }
    // TillTokenHalfSum is K, capped at MAX_MONEY (issued.h: the cap is the code's, the design's F has none; reached only
    // by token holdings above 2.1e15 mg)
    const uint64_t nK = TillTokenHalfSum(vt);
    if (nK != (uint64_t)std::min<unsigned __int128>(K, (unsigned __int128)MAX_MONEY))
        FbOracleFail(strprintf("TillTokenHalfSum = %u, draft 4 F's K = %u", nK, (uint64_t)std::min<unsigned __int128>(K, std::numeric_limits<uint64_t>::max())));
    const uint64_t S = r.U64() >> (r.U8() % 64);
    const unsigned __int128 nWant = (unsigned __int128)S + std::min(nK, S);
    if (TillWithTokensMg(S, nK) != (uint64_t)std::min<unsigned __int128>(nWant, std::numeric_limits<uint64_t>::max()))
        FbOracleFail(strprintf("TillWithTokensMg(%u, %u) is not S + min(K, S)", S, nK));
    g_nGuAccepted = 1;
}

/** Input after the stream version: one byte (bit 0: the till's F, else the bid window), then the steps. */
static int freebank_gu_arith(CDataStream& ds)
{
    const std::vector<unsigned char> v(ds.begin(), ds.end());
    if (v.empty()) return 0;
    FbReader r(v, 1);
    if (v[0] & 1)
        FbTillMath(r);
    else
        FbRateWindow(r);
    return 0;
}

bool read_stdin(std::vector<uint8_t> &data) {
    uint8_t buffer[1024];
    ssize_t length=0;
    while((length = read(STDIN_FILENO, buffer, 1024)) > 0) {
        data.insert(data.end(), buffer, buffer+length);

        if (data.size() > (1<<20)) return false;
    }
    return length==0;
}

int test_one_input(std::vector<uint8_t> buffer) {
    if (buffer.size() < sizeof(uint32_t)) return 0;

    uint32_t test_id = 0xffffffff;
    memcpy(&test_id, buffer.data(), sizeof(uint32_t));
    buffer.erase(buffer.begin(), buffer.begin() + sizeof(uint32_t));

    if (test_id >= TEST_ID_END) return 0;

    CDataStream ds(buffer, SER_NETWORK, INIT_PROTO_VERSION);
    try {
        int nVersion;
        ds >> nVersion;
        ds.SetVersion(nVersion);
    } catch (const std::ios_base::failure& e) {
        return 0;
    }

    switch(test_id) {
        case CBLOCK_DESERIALIZE:
        {
            try
            {
                CBlock block;
                ds >> block;
            } catch (const std::ios_base::failure& e) {return 0;}
            break;
        }
        case CTRANSACTION_DESERIALIZE:
        {
            try
            {
                CTransaction tx(deserialize, ds);
            } catch (const std::ios_base::failure& e) {return 0;}
            break;
        }
        case CBLOCKLOCATOR_DESERIALIZE:
        {
            try
            {
                CBlockLocator bl;
                ds >> bl;
            } catch (const std::ios_base::failure& e) {return 0;}
            break;
        }
        case CBLOCKMERKLEROOT:
        {
            try
            {
                CBlock block;
                ds >> block;
                bool mutated;
                BlockMerkleRoot(block, &mutated);
            } catch (const std::ios_base::failure& e) {return 0;}
            break;
        }
        case CADDRMAN_DESERIALIZE:
        {
            try
            {
                CAddrMan am;
                ds >> am;
            } catch (const std::ios_base::failure& e) {return 0;}
            break;
        }
        case CBLOCKHEADER_DESERIALIZE:
        {
            try
            {
                CBlockHeader bh;
                ds >> bh;
            } catch (const std::ios_base::failure& e) {return 0;}
            break;
        }
        case CBANENTRY_DESERIALIZE:
        {
            try
            {
                CBanEntry be;
                ds >> be;
            } catch (const std::ios_base::failure& e) {return 0;}
            break;
        }
        case CTXUNDO_DESERIALIZE:
        {
            try
            {
                CTxUndo tu;
                ds >> tu;
            } catch (const std::ios_base::failure& e) {return 0;}
            break;
        }
        case CBLOCKUNDO_DESERIALIZE:
        {
            try
            {
                CBlockUndo bu;
                ds >> bu;
            } catch (const std::ios_base::failure& e) {return 0;}
            break;
        }
        case CCOINS_DESERIALIZE:
        {
            try
            {
                Coin coin;
                ds >> coin;
            } catch (const std::ios_base::failure& e) {return 0;}
            break;
        }
        case CNETADDR_DESERIALIZE:
        {
            try
            {
                CNetAddr na;
                ds >> na;
            } catch (const std::ios_base::failure& e) {return 0;}
            break;
        }
        case CSERVICE_DESERIALIZE:
        {
            try
            {
                CService s;
                ds >> s;
            } catch (const std::ios_base::failure& e) {return 0;}
            break;
        }
        case CMESSAGEHEADER_DESERIALIZE:
        {
            CMessageHeader::MessageStartChars pchMessageStart = {0x00, 0x00, 0x00, 0x00};
            try
            {
                CMessageHeader mh(pchMessageStart);
                ds >> mh;
                if (!mh.IsValid(pchMessageStart)) {return 0;}
            } catch (const std::ios_base::failure& e) {return 0;}
            break;
        }
        case CADDRESS_DESERIALIZE:
        {
            try
            {
                CAddress a;
                ds >> a;
            } catch (const std::ios_base::failure& e) {return 0;}
            break;
        }
        case CINV_DESERIALIZE:
        {
            try
            {
                CInv i;
                ds >> i;
            } catch (const std::ios_base::failure& e) {return 0;}
            break;
        }
        case CBLOOMFILTER_DESERIALIZE:
        {
            try
            {
                CBloomFilter bf;
                ds >> bf;
            } catch (const std::ios_base::failure& e) {return 0;}
            break;
        }
        case CDISKBLOCKINDEX_DESERIALIZE:
        {
            try
            {
                CDiskBlockIndex dbi;
                ds >> dbi;
            } catch (const std::ios_base::failure& e) {return 0;}
            break;
        }
        case CTXOUTCOMPRESSOR_DESERIALIZE:
        {
            CTxOut to;
            CTxOutCompressor toc(to);
            try
            {
                ds >> toc;
            } catch (const std::ios_base::failure& e) {return 0;}

            break;
        }
        case BLOCKTRANSACTIONS_DESERIALIZE:
        {
            try
            {
                BlockTransactions bt;
                ds >> bt;
            } catch (const std::ios_base::failure& e) {return 0;}

            break;
        }
        case BLOCKTRANSACTIONSREQUEST_DESERIALIZE:
        {
            try
            {
                BlockTransactionsRequest btr;
                ds >> btr;
            } catch (const std::ios_base::failure& e) {return 0;}

            break;
        }
        case FREEBANK_BILL_TX_CHECK:
            return freebank_check_tx(ds, TRANSACTION_BILL_VERSION);
        case FREEBANK_HOUSE_TX_CHECK:
            return freebank_check_tx(ds, TRANSACTION_HOUSE_VERSION);
        case FREEBANK_NOTE_TX_CHECK:
            return freebank_check_tx(ds, TRANSACTION_NOTE_VERSION);
        case FREEBANK_DEPOSIT_TX_CHECK:
            return freebank_check_tx(ds, TRANSACTION_DEPOSIT_VERSION);
        case FREEBANK_POOL_TX_CHECK:
            return freebank_check_tx(ds, TRANSACTION_POOL_VERSION);
        case FREEBANK_SETTLE_TX_CHECK:
            return freebank_check_tx(ds, TRANSACTION_SETTLE_VERSION);
        case FREEBANK_ORACLE_TX_CHECK:
            return freebank_check_tx(ds, TRANSACTION_ORACLE_VERSION);
        case FREEBANK_TOKEN_TX_CHECK:
            return freebank_check_tx(ds, TRANSACTION_TOKEN_VERSION);
        case FREEBANK_HOUSE_PAYLOAD_ROUNDTRIP:   return freebank_payload_roundtrip(ds, HousePayloadTypes());
        case FREEBANK_NOTE_PAYLOAD_ROUNDTRIP:    return freebank_payload_roundtrip(ds, NotePayloadTypes());
        case FREEBANK_BILL_PAYLOAD_ROUNDTRIP:    return freebank_payload_roundtrip(ds, BillPayloadTypes());
        case FREEBANK_DEPOSIT_PAYLOAD_ROUNDTRIP: return freebank_payload_roundtrip(ds, DepositPayloadTypes());
        case FREEBANK_POOL_PAYLOAD_ROUNDTRIP:    return freebank_payload_roundtrip(ds, PoolPayloadTypes());
        case FREEBANK_SETTLE_PAYLOAD_ROUNDTRIP:  return freebank_payload_roundtrip(ds, SettlePayloadTypes());
        case FREEBANK_ISSUED_PAYLOAD_ROUNDTRIP:  return freebank_payload_roundtrip(ds, IssuedPayloadTypes());
        case FREEBANK_L1_ENFORCER_JSON:          return freebank_l1_enforcer_json(ds);
        case FREEBANK_L1_JSONRPC_DEPOSITS:       return freebank_l1_jsonrpc_deposits(ds);
        case FREEBANK_L1_RAW_TX:                 return freebank_l1_raw_tx(ds);
        case FREEBANK_MAINCHAIN_ADDRESS:         return freebank_mainchain_address(ds);
        case FREEBANK_BITASSET_TX_CHECK:         return freebank_check_tx(ds, TRANSACTION_BITASSET_CREATE_VERSION);
        case FREEBANK_GU_ISSUED_OPS:             return freebank_gu_issued_ops(ds);
        case FREEBANK_GU_DEMANDS:                return freebank_gu_demands(ds);
        case FREEBANK_GU_DISCHARGES:             return freebank_gu_discharges(ds);
        case FREEBANK_GU_HOUSE_OPS:              return freebank_gu_house_ops(ds);
        case FREEBANK_GU_ARITH:                  return freebank_gu_arith(ds);
        case FREEBANK_SIDEDB_RECORD_ROUNDTRIP:   return freebank_sidedb_record_roundtrip(ds);
        case FREEBANK_COIN_ROUNDTRIP:            return freebank_coin_roundtrip(ds);
        default:
            return 0;
    }
    return 0;
}

// ---- GU-1 seeds: valid payloads built with the real encoders (the structs' own serialization) -------------------------

struct FbSeed {
    uint32_t nId;
    std::string strName;
    std::vector<unsigned char> vch;   // the input after the id and stream version
    int nWant;                        // 1: its target must accept it; 0: must refuse it (a boundary seed, one past a limit)
};

static std::vector<unsigned char> FbCat(std::initializer_list<std::vector<unsigned char>> parts)
{
    std::vector<unsigned char> v;
    for (const auto& p : parts) v.insert(v.end(), p.begin(), p.end());
    return v;
}
static std::vector<unsigned char> FbLE(uint64_t n, size_t nBytes)
{
    std::vector<unsigned char> v;
    for (size_t k = 0; k < nBytes; k++) v.push_back((unsigned char)(n >> (8 * k)));
    return v;
}
static DemandTokenChoice FbChoice(uint8_t nKind, std::initializer_list<unsigned char> ids)
{
    DemandTokenChoice c;
    c.nKind = nKind;
    for (unsigned char b : ids) c.vTokenID.push_back(FbId(b));
    return c;
}

static std::vector<FbSeed> FbGuSeeds()
{
    std::vector<FbSeed> v;
    const std::vector<unsigned char> vchAddr(20, 0x11), vchContract(20, 0x22);
    const std::vector<unsigned char> vchPayout = ToByteVector(FbP2PKH(FbKey(2)));

    // 40: the token ops
    {
        IssuedCreateV2 x;
        x.nKind = ISSUED_KIND_GOLD_MG;
        x.strTicker = "GOLDX";
        x.vchIssuerKey = FbKey(0);
        x.vchFreezeKey = FbKey(1);
        x.nBackingForm = ISSUED_BACKING_ETHEREUM;
        x.vchBackingContract = vchContract;
        x.vchBackingAddress = vchAddr;
        x.nBurnForms = ISSUED_BURN_ETHEREUM;
        x.nBurnMinUnits = 100;
        x.strUpstream = "vault-co";
        x.vchIssuerSig = FbSig();
        x.vchFreezeKeySig = FbSig();   // D-2026-12-24-1: the named freeze key signs
        v.push_back({FREEBANK_GU_ISSUED_OPS, "create_v2_gold_ethereum", FbCat({{0}, FbSer(x)}), 1});
        IssuedCreateV2 nf = x;
        nf.vchFreezeKeySig.clear();
        v.push_back({FREEBANK_GU_ISSUED_OPS, "create_v2_freeze_key_unsigned", FbCat({{0}, FbSer(nf)}), 0});
        IssuedCreateV2 u = x;
        u.nKind = ISSUED_KIND_USD_CENTS;
        u.strTicker = "USDX";
        u.vchFreezeKey.clear();
        u.vchFreezeKeySig = FbSig();
        v.push_back({FREEBANK_GU_ISSUED_OPS, "create_v2_stray_freeze_sig", FbCat({{0}, FbSer(u)}), 0});
        u.vchFreezeKeySig.clear();
        u.nBackingForm = ISSUED_BACKING_OFFCHAIN;
        u.vchBackingContract.clear();
        u.vchBackingAddress.clear();
        u.strBackingStatement = "Held at First Bank, audited monthly";
        u.nBurnForms = ISSUED_BURN_FORMS_ALL;
        u.nBurnMinUnits = 1000;
        v.push_back({FREEBANK_GU_ISSUED_OPS, "create_v2_usd_offchain", FbCat({{0}, FbSer(u)}), 1});
        IssuedCreateV2 g = u;
        g.nKind = ISSUED_KIND_GENERAL;
        g.strTicker = "OZT";
        g.strUnitName = "troy oz";
        g.nDecimals = 3;
        g.nBurnForms = ISSUED_BURN_OFFCHAIN;
        g.nBurnMinUnits = 1;
        v.push_back({FREEBANK_GU_ISSUED_OPS, "create_v2_general", FbCat({{0}, FbSer(g)}), 1});
        IssuedBurnV2 b;
        b.tokenID = FbId(0x31);
        b.nUnits = 5000;
        b.nForm = ISSUED_BURN_ETHEREUM;
        b.vchDest = vchAddr;
        v.push_back({FREEBANK_GU_ISSUED_OPS, "burn_v2_ethereum", FbCat({{1}, FbSer(b)}), 1});
        b.nForm = ISSUED_BURN_OFFCHAIN;
        b.vchDest = std::vector<unsigned char>(ISSUED_BURN_REF_SIZE, 0x44);
        v.push_back({FREEBANK_GU_ISSUED_OPS, "burn_v2_offchain", FbCat({{1}, FbSer(b)}), 1});
        IssuedRotateIssuer ri;
        ri.tokenID = FbId(0x31);
        ri.vchNewKey = FbKey(2);
        ri.vchIssuerSig = FbSig();
        v.push_back({FREEBANK_GU_ISSUED_OPS, "rotate_issuer_unsigned_new_key", FbCat({{2}, FbSer(ri)}), 0});
        ri.vchNewKeySig = FbSig();   // D-2026-12-24-1: the successor signs
        v.push_back({FREEBANK_GU_ISSUED_OPS, "rotate_issuer", FbCat({{2}, FbSer(ri)}), 1});
        IssuedRotateFreeze rf;
        rf.tokenID = FbId(0x31);
        rf.vchNewKey = FbKey(2);
        rf.vchIssuerSig = FbSig();
        rf.vchFreezeSig = FbSig(72);
        rf.vchNewKeySig = FbSig();   // D-2026-12-24-1: the new freeze key signs
        v.push_back({FREEBANK_GU_ISSUED_OPS, "rotate_freeze_change", FbCat({{3}, FbSer(rf)}), 1});
        rf.vchNewKey.clear();
        v.push_back({FREEBANK_GU_ISSUED_OPS, "rotate_freeze_remove_stray_sig", FbCat({{3}, FbSer(rf)}), 0});
        rf.vchNewKeySig.clear();   // a removal names no key and carries no third signature
        v.push_back({FREEBANK_GU_ISSUED_OPS, "rotate_freeze_remove", FbCat({{3}, FbSer(rf)}), 1});
    }

    // 41: demands (selector, then the height the bid-height rule is asked at)
    {
        NoteDemand d;
        d.nHouseID = 1;
        d.vUnits = {6000, 5000};
        d.vchHolderPubKey = FbKey(0);
        d.vchHolderSig = FbSig();
        d.fPreAuth = NOTE_DEMAND_MODE_PREAUTH;
        d.vchPayoutScript = vchPayout;
        d.vchPreAuthSig = FbSig();
        d.nBidHeight = 1000;
        const auto note = [](uint32_t h) { return FbCat({{0}, FbLE(h, 4)}); };
        v.push_back({FREEBANK_GU_DEMANDS, "note_preauth_s", FbCat({note(1005), FbSer(d)}), 1});
        NoteDemand c = d;
        c.fPreAuth = NOTE_DEMAND_MODE_PREAUTH_CHOICE;
        c.choice = FbChoice(ISSUED_KIND_GOLD_MG, {0x31, 0x32});
        v.push_back({FREEBANK_GU_DEMANDS, "note_choice_gold_s", FbCat({note(1011), FbSer(c)}), 1});
        c.fPreAuth = NOTE_DEMAND_MODE_PREAUTH_QUEUE_CHOICE;
        c.choice = FbChoice(ISSUED_KIND_USD_CENTS, {0x41});
        v.push_back({FREEBANK_GU_DEMANDS, "note_queue_choice_usd_s", FbCat({note(1012), FbSer(c)}), 1});
        NoteDemand q = d;
        q.fPreAuth = NOTE_DEMAND_MODE_PREAUTH_QUEUE;
        q.nPriorDemandHeight = 900;
        v.push_back({FREEBANK_GU_DEMANDS, "note_queue_upgrade_s", FbCat({note(999), FbSer(q)}), 1});
        NoteDemand p = d;
        p.fPreAuth = NOTE_DEMAND_MODE_PLAIN;
        p.vchPayoutScript.clear();
        p.vchPreAuthSig.clear();
        v.push_back({FREEBANK_GU_DEMANDS, "note_plain_s", FbCat({note(1000), FbSer(p)}), 1});
        NoteDemand o = d;
        o.nBidHeight = 0;   // the form before the switch: no trailer
        v.push_back({FREEBANK_GU_DEMANDS, "note_preauth_no_s", FbCat({note(5), FbSer(o)}), 1});

        DepositDemand dd;
        dd.nHouseID = 1;
        dd.nPrincipal = 20000;
        dd.nRateBps = 300;
        dd.nMaturityHeight = 500;
        dd.nOriginationHeight = 100;
        dd.vchHolderPubKey = FbKey(1);
        dd.vchPayoutScript = vchPayout;
        dd.vchPreAuthSig = FbSig();
        const auto dep = [](uint32_t h) { return FbCat({{1}, FbLE(h, 4)}); };
        v.push_back({FREEBANK_GU_DEMANDS, "deposit_no_trailer", FbCat({dep(7), FbSer(dd)}), 1});
        dd.nBidHeight = 2000;
        v.push_back({FREEBANK_GU_DEMANDS, "deposit_s", FbCat({dep(2011), FbSer(dd)}), 1});
        dd.choice = FbChoice(ISSUED_KIND_GOLD_MG, {0x31, 0x32, 0x33});
        v.push_back({FREEBANK_GU_DEMANDS, "deposit_choice_s", FbCat({dep(2012), FbSer(dd)}), 1});
        dd.nBidHeight = 0;
        v.push_back({FREEBANK_GU_DEMANDS, "deposit_choice_no_s", FbCat({dep(2000), FbSer(dd)}), 1});
    }

    // 42: discharges and the protest (selector, context, annex length, annex, payload)
    {
        const auto annex = [](std::vector<CIssuedOut> a) { const std::vector<unsigned char> b = FbSer(a); return FbCat({{(unsigned char)b.size()}, b}); };
        CIssuedOut gold;
        gold.nOut = 0;
        gold.tokenID = FbId(0x31);
        gold.nUnits = 11000;
        NoteDischargeEntry e0, e1;
        e0.demandId = FbId(0x01);
        e0.vchHolderPubKey = FbKey(0);
        e0.vPreAuthUnits = {11000};
        e0.vchPayoutScript = vchPayout;
        e0.vchPreAuthSig = FbSig();
        e1 = e0;
        e1.demandId = FbId(0x02);
        e1.vchHolderPubKey = FbKey(1);
        e1.vPreAuthUnits = {4000, 3000};
        NoteRedeem r;
        r.nHouseID = 1;
        r.fPreAuthDischarge = NOTE_DISCHARGE_CHOICE;
        r.vDischarge = {e0, e1};
        r.nRateNamed = 50000;
        r.vDischargeChoice = {FbChoice(ISSUED_KIND_GOLD_MG, {0x31, 0x32}), DemandTokenChoice()};
        v.push_back({FREEBANK_GU_DISCHARGES, "note_discharge_choice_annex", FbCat({{0, 0}, annex({gold}), FbSer(r)}), 1});
        v.push_back({FREEBANK_GU_DISCHARGES, "note_discharge_choice", FbCat({{0, 0}, annex({}), FbSer(r)}), 1});
        NoteRedeem r1 = r;
        r1.fPreAuthDischarge = NOTE_DISCHARGE_PREAUTH;
        r1.vDischargeChoice.clear();
        v.push_back({FREEBANK_GU_DISCHARGES, "note_discharge_plain", FbCat({{0, 0}, annex({}), FbSer(r1)}), 1});

        DepositDischargeEntry de;
        de.vchHolderPubKey = FbKey(1);
        de.vchPayoutScript = vchPayout;
        de.vchPreAuthSig = FbSig();
        DepositDischarge dc;
        dc.nHouseID = 1;
        dc.vEntries = {de, de};
        dc.nRateNamed = 50000;
        dc.vChoice = {DemandTokenChoice(), FbChoice(ISSUED_KIND_USD_CENTS, {0x41})};
        CIssuedOut usd;
        usd.nOut = 1;
        usd.tokenID = FbId(0x41);
        usd.nUnits = 2000;
        v.push_back({FREEBANK_GU_DISCHARGES, "deposit_discharge_choice_annex", FbCat({{1, 0}, annex({usd}), FbSer(dc)}), 1});
        DepositDischarge dp = dc;
        dp.vChoice.clear();
        v.push_back({FREEBANK_GU_DISCHARGES, "deposit_discharge_plain", FbCat({{1, 0}, annex({}), FbSer(dp)}), 1});

        DepositProtest pr;
        pr.nHouseID = 1;
        pr.nPrincipal = 20000;
        pr.nRateBps = 300;
        pr.nMaturityHeight = 500;
        pr.nOriginationHeight = 100;
        pr.nDemandTag = NoteDemandTag(2005, NOTE_DEMAND_MODE_PREAUTH);
        pr.vchHolderPubKey = FbKey(1);
        pr.vchPayoutScript = vchPayout;
        pr.vchPreAuthSig = FbSig();
        pr.vchHolderSig = FbSig();
        pr.choice = FbChoice(ISSUED_KIND_GOLD_MG, {0x31});
        v.push_back({FREEBANK_GU_DISCHARGES, "deposit_protest_choice", FbCat({{2, 0}, annex({}), FbSer(pr)}), 1});
        pr.choice = DemandTokenChoice();
        v.push_back({FREEBANK_GU_DISCHARGES, "deposit_protest_plain", FbCat({{2, 0}, annex({}), FbSer(pr)}), 1});
    }

    // 43: house ops
    {
        HouseVault hv;
        hv.nHouseID = 1;
        hv.nKind = HOUSE_VAULT_ADD;
        hv.nChainID = 1;
        hv.vchAddress = vchAddr;
        hv.vchAddressSig = FbSig(65);
        hv.vApproverIndex = {0};
        hv.vApproverSig = {FbSig()};
        hv.houseID = FbId(0x77);
        v.push_back({FREEBANK_GU_HOUSE_OPS, "vault_add", FbCat({{0}, FbSer(hv)}), 1});
        hv.nKind = HOUSE_VAULT_REMOVE;
        hv.vchAddressSig.clear();
        hv.nIndex = 2;
        hv.nPrevSeq = 3;
        v.push_back({FREEBANK_GU_HOUSE_OPS, "vault_remove", FbCat({{0}, FbSer(hv)}), 1});

        HouseRate hr;
        hr.nHouseID = 1;
        hr.nKind = HOUSE_RATE_POST_USD;
        hr.nBid = 1000000;
        hr.nAsk = 1015000;
        hr.vchRateSig = FbSig();
        hr.houseID = FbId(0x77);
        hr.nPrevSeq = 5;
        hr.nUsdBid = 9000;
        hr.nUsdAsk = 9150;
        v.push_back({FREEBANK_GU_HOUSE_OPS, "rate_post_usd", FbCat({{1}, FbSer(hr)}), 1});
        HouseRate hp = hr;
        hp.nKind = HOUSE_RATE_POST;
        hp.nUsdBid = hp.nUsdAsk = 0;
        v.push_back({FREEBANK_GU_HOUSE_OPS, "rate_post", FbCat({{1}, FbSer(hp)}), 1});
        HouseRate hk;
        hk.nHouseID = 1;
        hk.nKind = HOUSE_RATE_SETKEY;
        hk.vchRatePubKey = FbKey(2);
        hk.vApproverIndex = {0, 1};
        hk.vApproverSig = {FbSig(), FbSig(70)};
        hk.houseID = FbId(0x77);
        v.push_back({FREEBANK_GU_HOUSE_OPS, "rate_setkey", FbCat({{1}, FbSer(hk)}), 1});

        HouseCharter ch;
        ch.nHouseID = 1;
        ch.nKind = HOUSE_CHARTER_ADD;
        ch.nChainID = CHARTER_CHAIN_NATIVE;
        const uint256 tok = FbId(0x31);
        ch.vchContract = std::vector<unsigned char>(tok.begin(), tok.end());
        ch.nRelated = HOUSE_RELATED_NO;
        ch.vApproverIndex = {0};
        ch.vApproverSig = {FbSig()};
        ch.houseID = FbId(0x77);
        v.push_back({FREEBANK_GU_HOUSE_OPS, "charter_native_add", FbCat({{2}, FbSer(ch)}), 1});
        HouseCharter cr = ch;
        cr.nKind = HOUSE_CHARTER_REMOVE;
        cr.nRelated = 0;
        cr.nIndex = 1;
        v.push_back({FREEBANK_GU_HOUSE_OPS, "charter_native_remove", FbCat({{2}, FbSer(cr)}), 1});
        cr.nKind = HOUSE_CHARTER_RELATED;
        cr.nRelated = HOUSE_RELATED_YES;
        v.push_back({FREEBANK_GU_HOUSE_OPS, "charter_native_related", FbCat({{2}, FbSer(cr)}), 1});
        HouseCharter ce = ch;
        ce.nChainID = 1;
        ce.vchContract = vchContract;
        ce.nDecimals = 18;
        ce.nGramsNum = 31103;
        ce.nGramsDen = 1000;
        v.push_back({FREEBANK_GU_HOUSE_OPS, "charter_ethereum_add", FbCat({{2}, FbSer(ce)}), 1});
    }

    // 44: the bid window (selector 0) and the till (selector 1). A posting: command (bit 0 the series, bits 1-2 not 3),
    // height step, bid byte (bit 7 or a first posting: a u64 bid and a shift follow; else 40 + its low bits, in % of
    // the last bid), spread (0-3 %), time step (u16 x 30 s). A window read: command 6 | series, then the height step.
    {
        const auto post = [](uint8_t s, uint8_t dh, uint8_t m, uint64_t nBid, uint8_t spread, uint16_t dt) {
            std::vector<unsigned char> b{s, dh, m};
            if (m & 0x80) { const std::vector<unsigned char> n = FbLE(nBid, 8); b.insert(b.end(), n.begin(), n.end()); b.push_back(0); }
            b.push_back(spread);
            const std::vector<unsigned char> t = FbLE(dt, 2);
            b.insert(b.end(), t.begin(), t.end());
            return b;
        };
        const auto read = [](uint8_t s, uint8_t q) { return std::vector<unsigned char>{(unsigned char)(6 | s), q}; };
        const std::vector<unsigned char> steps = FbCat({
            post(0, 0, 0x80, 500000, 1, 16), post(0, 1, 50, 0, 2, 16), post(0, 3, 70, 0, 1, 16),
            read(0, 0), read(0, 11), read(0, 13),
            post(1, 2, 0x80, 9000, 1, 16), post(1, 14, 30, 0, 0, 100), read(1, 5),
            post(0, 0, 40, 0, 0, 1), post(0, 15, 40, 0, 1, 200), read(0, 0), read(0, 20),
            post(0, 1, 60, 0, 1, 2880), post(0, 1, 60, 0, 1, 2880), post(0, 1, 60, 0, 1, 2880), read(0, 3)});
        v.push_back({FREEBANK_GU_ARITH, "window_low", FbCat({{0, 20}, steps}), 1});
        v.push_back({FREEBANK_GU_ARITH, "window_near_top", FbCat({{0, 0x85}, steps}), 1});
        v.push_back({FREEBANK_GU_ARITH, "window_from_zero", FbCat({{0, 0}, steps}), 1});
        const auto tok = [](uint64_t t, uint8_t s) { return FbCat({FbLE(t, 8), {s}}); };
        v.push_back({FREEBANK_GU_ARITH, "till_three", FbCat({{1, 3}, tok(5000, 0), tok(3000, 0), tok(100000, 0), FbLE(50000, 8), {0}}), 1});
        v.push_back({FREEBANK_GU_ARITH, "till_one", FbCat({{1, 1}, tok(1000000, 0), FbLE(100000, 8), {0}}), 1});
        std::vector<unsigned char> b8{1, 8};
        for (int i = 0; i < 8; i++) { const std::vector<unsigned char> t = tok((uint64_t)MAX_MONEY, 1); b8.insert(b8.end(), t.begin(), t.end()); }
        v.push_back({FREEBANK_GU_ARITH, "till_eight_max", FbCat({b8, FbLE(1ULL << 63, 8), {0}}), 1});
    }

    // Boundary seeds: each one step past a limit the design names (refused), or exactly at it (accepted), so a fuzzer
    // starts one mutation away from every edge. Built from the valid seeds above.
    const auto add = [&v](uint32_t nId, const char* name, std::vector<unsigned char> vch, int nWant) {
        v.push_back({nId, name, std::move(vch), nWant});
    };
    {
        IssuedCreateV2 x;
        x.nKind = ISSUED_KIND_GOLD_MG;
        x.strTicker = "GOLDX";
        x.vchIssuerKey = FbKey(0);
        x.nBackingForm = ISSUED_BACKING_OFFCHAIN;
        x.strBackingStatement = std::string(64, 'a');
        x.nBurnForms = ISSUED_BURN_ETHEREUM;
        x.nBurnMinUnits = 100;
        x.strUpstream = "vault-co";
        x.vchIssuerSig = FbSig();
        const auto create = [](const IssuedCreateV2& c) { return FbCat({{0}, FbSer(c)}); };
        add(FREEBANK_GU_ISSUED_OPS, "edge_create_statement_64", create(x), 1);
        IssuedCreateV2 y = x;
        y.strBackingStatement = std::string(63, 'a') + " ";
        add(FREEBANK_GU_ISSUED_OPS, "edge_create_statement_trailing_space", create(y), 0);
        y = x; y.nBurnMinUnits = 99;
        add(FREEBANK_GU_ISSUED_OPS, "edge_create_gold_burn_min_99", create(y), 0);
        y = x; y.nKind = ISSUED_KIND_USD_CENTS; y.nBurnMinUnits = 999;
        add(FREEBANK_GU_ISSUED_OPS, "edge_create_usd_burn_min_999", create(y), 0);
        y = x; y.nKind = ISSUED_KIND_USD_CENTS; y.nBurnMinUnits = 1000;
        add(FREEBANK_GU_ISSUED_OPS, "edge_create_usd_burn_min_1000", create(y), 1);
        y = x; y.nKind = ISSUED_KIND_POOL_LP;
        add(FREEBANK_GU_ISSUED_OPS, "edge_create_kind_lp", create(y), 0);
        y = x; y.nKind = ISSUED_KIND_GENERAL; y.strUnitName = "oz"; y.nDecimals = 9; y.nBurnMinUnits = 1;
        add(FREEBANK_GU_ISSUED_OPS, "edge_create_general_decimals_9", create(y), 0);
        y = x; y.nBurnMinUnits = (uint64_t)MAX_MONEY + 1;
        add(FREEBANK_GU_ISSUED_OPS, "edge_create_burn_min_over_money", create(y), 0);
        y = x; y.nIssuerHouseID = 1;
        add(FREEBANK_GU_ISSUED_OPS, "edge_create_house_issuer", create(y), 0);
        IssuedBurnV2 b;
        b.tokenID = FbId(0x31);
        b.nUnits = (uint64_t)MAX_MONEY;
        b.nForm = ISSUED_BURN_ETHEREUM;
        b.vchDest = std::vector<unsigned char>(20, 0);
        add(FREEBANK_GU_ISSUED_OPS, "edge_burn_v2_zero_destination", FbCat({{1}, FbSer(b)}), 0);
        b.vchDest[19] = 1;
        add(FREEBANK_GU_ISSUED_OPS, "edge_burn_v2_max_money", FbCat({{1}, FbSer(b)}), 1);
        b.nForm = ISSUED_BURN_OFFCHAIN;   // a 20-byte destination under the 32-byte form
        add(FREEBANK_GU_ISSUED_OPS, "edge_burn_v2_offchain_20_bytes", FbCat({{1}, FbSer(b)}), 0);
        IssuedRotateFreeze rf;
        rf.tokenID = FbId(0x31);
        rf.vchNewKey = std::vector<unsigned char>(33, 0);
        rf.vchNewKey[0] = 0x02;   // shaped like a key, not on the curve
        rf.vchIssuerSig = FbSig();
        rf.vchFreezeSig = FbSig();
        add(FREEBANK_GU_ISSUED_OPS, "edge_rotate_freeze_off_curve", FbCat({{3}, FbSer(rf)}), 0);
    }
    {
        NoteDemand c;
        c.nHouseID = 1;
        c.vUnits = {6000, 4000};   // exactly 10 g
        c.vchHolderPubKey = FbKey(0);
        c.vchHolderSig = FbSig();
        c.fPreAuth = NOTE_DEMAND_MODE_PREAUTH_CHOICE;
        c.vchPayoutScript = vchPayout;
        c.vchPreAuthSig = FbSig();
        c.nBidHeight = 1000;
        c.choice = FbChoice(ISSUED_KIND_GOLD_MG, {1, 2, 3, 4, 5, 6, 7, 8});
        const auto note = [](const NoteDemand& d) { return FbCat({{0}, FbLE(1000, 4), FbSer(d)}); };
        add(FREEBANK_GU_DEMANDS, "edge_note_choice_8_ids_10g", note(c), 1);
        NoteDemand e = c;
        e.choice = FbChoice(ISSUED_KIND_GOLD_MG, {1, 2, 3, 4, 5, 6, 7, 8, 9});
        add(FREEBANK_GU_DEMANDS, "edge_note_choice_9_ids", note(e), 0);
        e = c; e.vUnits = {6000, 3999};
        add(FREEBANK_GU_DEMANDS, "edge_note_choice_9999mg", note(e), 0);
        e = c; e.choice = FbChoice(ISSUED_KIND_GOLD_MG, {2, 1});
        add(FREEBANK_GU_DEMANDS, "edge_note_choice_descending", note(e), 0);
        e = c; e.choice = FbChoice(ISSUED_KIND_GOLD_MG, {1, 1});
        add(FREEBANK_GU_DEMANDS, "edge_note_choice_repeated", note(e), 0);
        e = c; e.choice = FbChoice(ISSUED_KIND_GOLD_MG, {0, 1});
        add(FREEBANK_GU_DEMANDS, "edge_note_choice_null_id", note(e), 0);
        e = c; e.choice = FbChoice(ISSUED_KIND_POOL_LP, {1});
        add(FREEBANK_GU_DEMANDS, "edge_note_choice_kind_lp", note(e), 0);
        DepositDemand dd;
        dd.nHouseID = 1;
        dd.nPrincipal = 9999;
        dd.nRateBps = 300;
        dd.nMaturityHeight = 500;
        dd.nOriginationHeight = 100;
        dd.vchHolderPubKey = FbKey(1);
        dd.vchPayoutScript = vchPayout;
        dd.vchPreAuthSig = FbSig();
        dd.nBidHeight = 2000;
        dd.choice = FbChoice(ISSUED_KIND_USD_CENTS, {0x41});
        add(FREEBANK_GU_DEMANDS, "edge_deposit_choice_9999", FbCat({{1}, FbLE(2000, 4), FbSer(dd)}), 0);
        dd.nPrincipal = 10000;
        add(FREEBANK_GU_DEMANDS, "edge_deposit_choice_10000", FbCat({{1}, FbLE(2011, 4), FbSer(dd)}), 1);
    }
    {
        const auto annex = [](std::vector<CIssuedOut> a) { const std::vector<unsigned char> b = FbSer(a); return FbCat({{(unsigned char)b.size()}, b}); };
        NoteDischargeEntry e0;
        e0.demandId = FbId(0x01);
        e0.vchHolderPubKey = FbKey(0);
        e0.vPreAuthUnits = {11000};
        e0.vchPayoutScript = vchPayout;
        e0.vchPreAuthSig = FbSig();
        NoteDischargeEntry e1 = e0;
        e1.demandId = FbId(0x02);
        NoteRedeem r;
        r.nHouseID = 1;
        r.fPreAuthDischarge = NOTE_DISCHARGE_CHOICE;
        r.vDischarge = {e0, e1};
        r.nRateNamed = 50000;
        DemandTokenChoice none_with_ids = FbChoice(0, {0x31});
        r.vDischargeChoice = {FbChoice(ISSUED_KIND_GOLD_MG, {0x31}), none_with_ids};
        add(FREEBANK_GU_DISCHARGES, "edge_note_restated_none_with_ids", FbCat({{0, 0}, annex({}), FbSer(r)}), 0);
        r.vDischargeChoice = {DemandTokenChoice(), DemandTokenChoice()};
        add(FREEBANK_GU_DISCHARGES, "edge_note_restated_all_none", FbCat({{0, 0}, annex({}), FbSer(r)}), 0);
        r.vDischargeChoice = {FbChoice(ISSUED_KIND_GOLD_MG, {0x31})};
        add(FREEBANK_GU_DISCHARGES, "edge_note_restated_one_short", FbCat({{0, 0}, annex({}), FbSer(r)}), 0);
        r.vDischargeChoice = {FbChoice(ISSUED_KIND_GOLD_MG, {0x31}), DemandTokenChoice()};
        CIssuedOut o;
        o.nOut = 0;
        o.tokenID = FbId(0x31);
        o.nUnits = 11000;
        o.nFrozen = 1;
        add(FREEBANK_GU_DISCHARGES, "edge_note_annex_frozen", FbCat({{0, 0}, annex({o}), FbSer(r)}), 0);
        o.nFrozen = 0;
        o.nOut = 2;   // one past the outputs (two entries)
        add(FREEBANK_GU_DISCHARGES, "edge_note_annex_past_outputs", FbCat({{0, 0}, annex({o}), FbSer(r)}), 0);
        o.nOut = 1;
        add(FREEBANK_GU_DISCHARGES, "edge_note_annex_last_output", FbCat({{0, 0}, annex({o}), FbSer(r)}), 1);
        NoteRedeem r1 = r;
        r1.fPreAuthDischarge = NOTE_DISCHARGE_PREAUTH;
        r1.vDischargeChoice.clear();
        add(FREEBANK_GU_DISCHARGES, "edge_note_annex_on_plain_discharge", FbCat({{0, 0}, annex({o}), FbSer(r1)}), 0);
        add(FREEBANK_GU_DISCHARGES, "edge_note_unbalanced_annex", FbCat({{0, 1}, annex({o}), FbSer(r)}), 1);
    }
    {
        HouseVault hv;
        hv.nHouseID = 1;
        hv.nKind = HOUSE_VAULT_ADD;
        hv.nChainID = 0;
        hv.vchAddress = std::vector<unsigned char>(20, 0x11);
        hv.vchAddressSig = FbSig(1024);
        hv.vApproverIndex = {0};
        hv.vApproverSig = {FbSig()};
        hv.houseID = FbId(0x77);
        const auto house = [](uint8_t sel, const std::vector<unsigned char>& b) { return FbCat({{sel}, b}); };
        add(FREEBANK_GU_HOUSE_OPS, "edge_vault_chain_0", house(0, FbSer(hv)), 0);
        hv.nChainID = 1;
        add(FREEBANK_GU_HOUSE_OPS, "edge_vault_sig_1024", house(0, FbSer(hv)), 1);
        hv.vchAddressSig = FbSig(1025);
        add(FREEBANK_GU_HOUSE_OPS, "edge_vault_sig_1025", house(0, FbSer(hv)), 0);
        hv.vchAddressSig = FbSig(65);
        hv.vchAddress = std::vector<unsigned char>(20, 0);
        add(FREEBANK_GU_HOUSE_OPS, "edge_vault_zero_address", house(0, FbSer(hv)), 0);
        HouseRate hr;
        hr.nHouseID = 1;
        hr.nKind = HOUSE_RATE_POST_USD;
        hr.nBid = 1000000;
        hr.nAsk = 1015000;
        hr.vchRateSig = FbSig();
        hr.houseID = FbId(0x77);
        hr.nUsdBid = 9000;
        hr.nUsdAsk = 8999;
        add(FREEBANK_GU_HOUSE_OPS, "edge_rate_usd_ask_below_bid", house(1, FbSer(hr)), 0);
        hr.nUsdAsk = 9000;
        add(FREEBANK_GU_HOUSE_OPS, "edge_rate_usd_ask_equals_bid", house(1, FbSer(hr)), 1);
        hr.nUsdBid = hr.nUsdAsk = 0;
        add(FREEBANK_GU_HOUSE_OPS, "edge_rate_usd_no_usd", house(1, FbSer(hr)), 0);
        HouseCharter ch;
        ch.nHouseID = 1;
        ch.nKind = HOUSE_CHARTER_ADD;
        ch.nChainID = CHARTER_CHAIN_NATIVE;
        ch.vchContract = std::vector<unsigned char>(20, 0x31);   // an Ethereum-sized contract under chain 0
        ch.nRelated = HOUSE_RELATED_NO;
        ch.vApproverIndex = {0};
        ch.vApproverSig = {FbSig()};
        ch.houseID = FbId(0x77);
        add(FREEBANK_GU_HOUSE_OPS, "edge_charter_native_20_bytes", house(2, FbSer(ch)), 0);
        ch.vchContract = std::vector<unsigned char>(32, 0x31);
        ch.nGramsNum = 1;
        ch.nGramsDen = 1;
        add(FREEBANK_GU_HOUSE_OPS, "edge_charter_native_declared_grams", house(2, FbSer(ch)), 0);
        ch.nGramsNum = ch.nGramsDen = 0;
        ch.vchContract = std::vector<unsigned char>(32, 0);
        add(FREEBANK_GU_HOUSE_OPS, "edge_charter_native_zero_id", house(2, FbSer(ch)), 0);
    }
    return v;
}

int test_one_input(std::vector<uint8_t> buffer);

/** FB_FUZZ_WRITE_SEEDS=<dir> (an empty value: check only): run every GU seed through its target, require the valid ones
 *  accepted, and write <dir>/<id>/<name> (no id or version in front, for FB_FUZZ_ID) and <dir>/stdin/<id>-<name> (with
 *  them, for the stdin driver). Exit 1 if a seed isn't accepted. */
static int FbWriteGuSeeds(const std::string& strDir)
{
    int nBad = 0;
    if (!strDir.empty()) {
        mkdir(strDir.c_str(), 0755);
        mkdir((strDir + "/stdin").c_str(), 0755);
    }
    for (const FbSeed& s : FbGuSeeds()) {
        std::vector<uint8_t> buf = FbCat({FbLE(s.nId, 4), FbLE((uint32_t)PROTOCOL_VERSION, 4)});
        buf.insert(buf.end(), s.vch.begin(), s.vch.end());
        g_nGuAccepted = -1;
        test_one_input(buf);
        const bool fOk = g_nGuAccepted == s.nWant;
        fprintf(stderr, "%s seed %u/%s: %s\n", fOk ? "ok " : "BAD", s.nId, s.strName.c_str(),
                g_nGuAccepted == 1 ? "accepted" : g_nGuAccepted == 0 ? "refused" : "not run");
        if (!fOk) {
            nBad++;
            continue;
        }
        if (strDir.empty()) continue;
        const std::string strSub = strDir + "/" + std::to_string(s.nId);
        mkdir(strSub.c_str(), 0755);
        std::ofstream(strSub + "/" + s.strName, std::ios::binary).write((const char*)s.vch.data(), s.vch.size());
        std::ofstream(strDir + "/stdin/" + std::to_string(s.nId) + "-" + s.strName, std::ios::binary)
            .write((const char*)buf.data(), buf.size());
    }
    return nBad ? 1 : 0;
}

static std::unique_ptr<ECCVerifyHandle> globalVerifyHandle;
void initialize() {
    globalVerifyHandle = std::unique_ptr<ECCVerifyHandle>(new ECCVerifyHandle());
    // testing (L1 inputs): the address and L1 readers consult Params(); the address target re-selects per input
    SelectParams(CBaseChainParams::MAIN);
}

// This function is used by libFuzzer
// testing (L1 inputs): FB_FUZZ_ID=<n> pins one target, so libFuzzer mutates only that target's input (the id and the
// stream version are put in front of each input); unset, the first eight bytes pick them as before.
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static const char* pszId = getenv("FB_FUZZ_ID");
    if (pszId) {
        std::vector<uint8_t> buf(8);
        const uint32_t nId = (uint32_t)atoi(pszId);
        const int32_t nVer = PROTOCOL_VERSION;
        memcpy(buf.data(), &nId, 4);
        memcpy(buf.data() + 4, &nVer, 4);
        buf.insert(buf.end(), data, data + size);
        test_one_input(buf);
        return 0;
    }
    test_one_input(std::vector<uint8_t>(data, data + size));
    return 0;
}

// This function is used by libFuzzer
extern "C" int LLVMFuzzerInitialize(int *argc, char ***argv) {
    initialize();
    return 0;
}

// Disabled under WIN32 due to clash with Cygwin's WinMain.
#ifndef WIN32
// Declare main(...) "weak" to allow for libFuzzer linking. libFuzzer provides
// the main(...) function.
__attribute__((weak))
#endif
int main(int argc, char **argv)
{
    initialize();
    if (const char* pszSeeds = getenv("FB_FUZZ_WRITE_SEEDS"))   // testing (GU-1): write and check the GU seed set
        return FbWriteGuSeeds(pszSeeds);
#ifdef __AFL_INIT
    // Enable AFL deferred forkserver mode. Requires compilation using
    // afl-clang-fast++. See fuzzing.md for details.
    __AFL_INIT();
#endif

#ifdef __AFL_LOOP
    // Enable AFL persistent mode. Requires compilation using afl-clang-fast++.
    // See fuzzing.md for details.
    int ret = 0;
    while (__AFL_LOOP(1000)) {
        std::vector<uint8_t> buffer;
        if (!read_stdin(buffer)) {
            continue;
        }
        ret = test_one_input(buffer);
    }
    return ret;
#else
    std::vector<uint8_t> buffer;
    if (!read_stdin(buffer)) {
        return 0;
    }
    return test_one_input(buffer);
#endif
}
