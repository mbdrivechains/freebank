// Copyright (c) 2026 The FreeBank developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <sidedb_records.h>

#include <bill.h>
#include <dbwrapper.h>
#include <house.h>
#include <houserate.h>
#include <issued.h>
#include <pool.h>
#include <sidechain.h>
#include <streams.h>
#include <token.h>
#include <txdb.h>
#include <units.h>
#include <util.h>
#include <utilstrencodings.h>
#include <validation.h>   // psidedbroot
#include <version.h>

#include <mutex>

UnitsTypeHookFn g_fnUnitsTypeHook = nullptr;

namespace {

template <typename T>
bool DecodeAs(const char* pBegin, const char* pEnd, T& obj, std::string& strWhy)
{
    try {
        CDataStream ss(pBegin, pEnd, SER_DISK, CLIENT_VERSION);
        ss >> obj;
    } catch (const std::ios_base::failure& e) {
        strWhy = e.what();
        return false;
    }
    return true;
}

template <typename T>
bool RoundTripAs(const std::string& strValue, std::string& strWhy)
{
    T x;
    if (!DecodeAs(strValue.data(), strValue.data() + strValue.size(), x, strWhy)) {
        strWhy = "doesn't decode: " + strWhy;
        return false;
    }
    CDataStream ssOne(SER_DISK, CLIENT_VERSION);
    ssOne << x;
    const std::string strOne(ssOne.begin(), ssOne.end());
    T y;
    if (!DecodeAs(strOne.data(), strOne.data() + strOne.size(), y, strWhy)) {
        strWhy = "its own encoding doesn't decode: " + strWhy;
        return false;
    }
    CDataStream ssTwo(SER_DISK, CLIENT_VERSION);
    ssTwo << y;
    if (std::string(ssTwo.begin(), ssTwo.end()) != strOne) {
        strWhy = "decoding its own encoding changes it";
        return false;
    }
    return true;
}

/** A units record other than the marker, the version and the undo record is a UnitsValue: the value's own bytes,
 *  stored as a byte vector (a length, then the bytes; CUnitsDB::WriteBlock, CUnitsView::Put). */
template <typename T>
bool RoundTripUnitsValue(const std::string& strValue, std::string& strWhy)
{
    std::vector<unsigned char> vPayload;
    if (!DecodeAs(strValue.data(), strValue.data() + strValue.size(), vPayload, strWhy)) {
        strWhy = "doesn't decode (as a units value): " + strWhy;
        return false;
    }
    return RoundTripAs<T>(std::string(vPayload.begin(), vPayload.end()), strWhy);
}

const char NS_ROOT = 0;

// A row: the namespace, the key prefix, the name, the largest value as stored (bytes), stored in chunks or not, what a
// block pays for it, the exemption (a kind stored whole over SIDEDB_CHUNK_BYTES: why, and its neighbour read measured
// by block_cost_exempt_kinds_neighbour_reads on disk, miner1) or null, each variable-length field with its rule cap, the
// bytes column (PER_K_UNITS, PER_K_WEIGHT or NO_BATCH_BYTES: SideDBRecordKind), then the value type.
#define FB_KIND(NS, PREFIX, NAME, MAX, CHUNKED, CHARGE, EXEMPT, FIELDS, BYTES, ...) \
    {NS, (unsigned char)(PREFIX), NAME, &typeid(__VA_ARGS__), &RoundTripAs<__VA_ARGS__>, MAX, CHUNKED, CHARGE, EXEMPT, \
     FIELDS, BYTES}
#define FB_UNITS_KIND(PREFIX, NAME, MAX, CHARGE, EXEMPT, FIELDS, BYTES, ...) \
    {SIDEDB_NS_UNITS, (unsigned char)(PREFIX), NAME, &typeid(__VA_ARGS__), &RoundTripUnitsValue<__VA_ARGS__>, MAX, \
     false, CHARGE, EXEMPT, FIELDS, BYTES}
// The bytes column (SideDBRecordKind::nBatchBytesPerKUnits, nBatchBytesPerKWeight): bytes per 1,000 walk units, per
// 1,000 weight units, both (a kind with walk-paid and weight-paid writers), or neither (no block writes the kind, or
// it's written once a block or at start-up).
#define PER_K_UNITS(N) N, 0
#define PER_K_WEIGHT(N) 0, N
#define PER_K_UNITS_WEIGHT(U, W) U, W
#define NO_BATCH_BYTES 0, 0

const bool WHOLE = false, CHUNKED = true;
const char* const NOT_WRITTEN = "none: no block, disconnect or start-up writer writes it (the tests' per-DB writers do; "
                                "a DB from an older build may hold one)";
const char* const ONE_A_BLOCK = "none: one a block, with the block's commit";
const char* const AT_START_UP = "none: written at start-up";
const char* const FIXED = "none: fixed width";
const char* const CHUNK_FIELDS = "strBytes: at most SIDEDB_CHUNK_BYTES (4,096; StageSideDBChunks splits a record, a "
                                 "chunk's decoder refuses more)";

std::vector<SideDBRecordKind> MakeKinds()
{
    // The prefixes and value types are the ones txdb.cpp, sidechain.h and units.h write (each a Write or Put site).
    return {
        // The shared root's own keys: its marker, the block undo records' chunks (each record's bytes, a
        // SideDBBlockUndo, put together by ReadSideDBUndoChunks) and the chunk format record (txdb.cpp).
        FB_KIND(NS_ROOT, 'Z', "root Z marker uint256", 32, WHOLE, ONE_A_BLOCK, nullptr, FIXED, NO_BATCH_BYTES, uint256),
        FB_KIND(NS_ROOT, 'u', "root u SideDBChunk", SIDEDB_CHUNK_BYTES, CHUNKED,
                "none of its own: a block's undo record holds the value before the block of each key it writes, paid by "
                "the op that writes the key", nullptr, CHUNK_FIELDS, NO_BATCH_BYTES, SideDBChunk),
        FB_KIND(NS_ROOT, 'V', "root V chunk format uint32", 4, WHOLE, AT_START_UP, nullptr, FIXED,
                NO_BATCH_BYTES, uint32_t),

        // 233 from the family rules' switch: strDestination and strRefundDestination each at most
        // MAX_WITHDRAWAL_ADDRESS_BYTES (90) in their own encoding (TxWithdrawalAddressesCanonical, in the mempool and
        // in a block; a deposit refund's row the node writes: a carrier and the 24-byte sentinel). A row written below
        // the switch had no length check (the tx's size bounded it).
        FB_KIND(SIDEDB_NS_SIDECHAIN, 'W', "sidechain W SidechainWithdrawal", 233, WHOLE,
                "by weight: the withdrawal's transaction carries the record", nullptr,
                "strDestination, strRefundDestination: at most MAX_WITHDRAWAL_ADDRESS_BYTES (90) each from the family "
                "switch (TxWithdrawalAddressesCanonical, in the mempool and in a block), and in a deposit refund's row "
                "the node writes, a carrier it encodes and the 24-byte sentinel", PER_K_UNITS_WEIGHT(10857, 1387),
                SidechainWithdrawal),
        FB_KIND(SIDEDB_NS_SIDECHAIN, 'P', "sidechain P SidechainWithdrawalBundle", 43074, WHOLE,
                "by weight: the bundle transaction's weight is at most MAX_WITHDRAWAL_BUNDLE_WEIGHT, and 32 bytes a "
                "withdrawal it lists",
                "one record a bundle (24,177 bytes with P2PKH payouts), one bundle pending; a block reads the pending "
                "one. A small record's read with 43,074 bytes keyed after it: 23 us, 107 the first (5 with nothing) "
                "(block_cost_exempt_kinds_neighbour_reads, on disk, miner1)",
                "tx: the node's own bundle transaction (VerifyWithdrawalBundles rebuilds it on a block's path), no "
                "witness, weight at most MAX_WITHDRAWAL_BUNDLE_WEIGHT (50,000): at most 12,500 bytes; vWithdrawalID: one "
                "id a payout output (the output count check), each output at least 13 bytes (CoreIsStandardTx: the "
                "shortest standard script, a version 1-16 witness program of 2 bytes): at most 955", NO_BATCH_BYTES,
                SidechainWithdrawalBundle),
        FB_KIND(SIDEDB_NS_SIDECHAIN, 'D', "sidechain D SidechainDeposit", 1000000, WHOLE,
                "by weight: the coinbase carries the record, the L1 deposit transaction whole",
                "not read on a block's path: a block's connect writes two keys a deposit (its object id's and its "
                "id's) with its 'x' and 'o', and its commit reads each new key once for the undo record; a disconnect "
                "erases them through that record. The 'o' index answers HaveDepositOutpoint. Read off a block's path "
                "only: GetDeposits (the L1 client's UpdateDeposits), GetLastDeposit (the GUI), BuildDepositOutpointIndex "
                "(start-up). The block's size bounds it (the L1 transaction's witness isn't checked). A small record's "
                "read with 1,000,000 bytes keyed after it: 427 us, 590 the first (4 with nothing) "
                "(block_cost_exempt_kinds_neighbour_reads, on disk, miner1)",
                "strDest, dtx: together at most the block's non-witness bytes (MAX_BLOCK_WEIGHT / WITNESS_SCALE_FACTOR, "
                "1,000,000): the record rides whole in an output of the block's coinbase", PER_K_WEIGHT(1387),
                SidechainDeposit),
        FB_KIND(SIDEDB_NS_SIDECHAIN, 'X', "sidechain X unspent index uint8", 1, WHOLE, "with its withdrawal row", nullptr, FIXED,
                PER_K_UNITS_WEIGHT(10857, 1387), uint8_t),
        FB_KIND(SIDEDB_NS_SIDECHAIN, 'x', "sidechain x last deposit uint256", 32, WHOLE, "with a deposit", nullptr, FIXED,
                NO_BATCH_BYTES, uint256),
        FB_KIND(SIDEDB_NS_SIDECHAIN, 'w', "sidechain w last bundle uint256", 32, WHOLE, "with a bundle", nullptr, FIXED, NO_BATCH_BYTES, uint256),
        FB_KIND(SIDEDB_NS_SIDECHAIN, 'o', "sidechain o deposit outpoint uint256", 32, WHOLE, "with its deposit", nullptr, FIXED,
                PER_K_WEIGHT(1387), uint256),
        FB_KIND(SIDEDB_NS_SIDECHAIN, 'k', "sidechain k shortfall CAmount", 8, WHOLE, "with the bundle event that writes it",
                nullptr, FIXED, PER_K_WEIGHT(573), CAmount),
        FB_KIND(SIDEDB_NS_SIDECHAIN, 'y', "sidechain y shortfall total pair<int64,int64>", 16, WHOLE,
                "with the bundle event that writes it", nullptr, FIXED, PER_K_WEIGHT(573), std::pair<int64_t, int64_t>),
        FB_KIND(SIDEDB_NS_SIDECHAIN, 'p', "sidechain p bundle paid L1 uint256", 32, WHOLE, "with its bundle", nullptr, FIXED,
                NO_BATCH_BYTES, uint256),
        FB_KIND(SIDEDB_NS_SIDECHAIN, 'Z', "sidechain Z marker uint256", 32, WHOLE, ONE_A_BLOCK, nullptr, FIXED, NO_BATCH_BYTES, uint256),
        FB_KIND(SIDEDB_NS_SIDECHAIN, 'u', "sidechain u SideDBChunk", 0, WHOLE, NOT_WRITTEN, nullptr, NOT_WRITTEN, NO_BATCH_BYTES, SideDBChunk),

        FB_KIND(SIDEDB_NS_ASSET, 'G', "asset G BitAsset", 343, WHOLE, "by weight: the asset op's transaction carries its "
                "fields", nullptr,
                "strTicker: at most ASSET_TICKER_MAX (12; IsValidAssetTicker); strHeadline: at most ASSET_HEADLINE_MAX "
                "(64; IsValidAssetHeadline); strController, strOwner: the node's encoding of an output's destination "
                "(EncodeDestination), at most 77 characters: a version 1-16 witness program of 40 bytes under a "
                "5-character HRP", PER_K_WEIGHT(562),
                BitAsset),

        // 11,048 from the family rules' switch: 4,424 bytes at creation (a 4,096-byte body) and 144 an endorsement, at
        // most 46 (BILL_ENDORSE_MAX_LINKS: ENDORSE and DISCOUNT refuse past it). A bill written below the switch had
        // no hard cap.
        FB_KIND(SIDEDB_NS_BILL, 'B', "bill B CBill", 11048, WHOLE,
                "a read and a rewrite: 10 + 43 walk units a KiB of the record at the block's start, at least one KiB, "
                "by the block's op on the bill (BillRecordUnits, BillReadByTx: every bill op but ISSUE); one op a bill "
                "a block (the bill slot), so the record grows in a block by one endorsement (144 bytes) at most; "
                "ISSUE pays its new record's write, 43 a KiB (BillIssueWriteUnits). A guard (BillsChargedScope) and a "
                "site list (test/refactor/bill_reads_check.py) keep every read charged",
                "hard cap 46 links, at most 11,048 bytes; read whole by each op on the bill, one bill an op. A small "
                "record's read with 11,048 bytes keyed after it: 9 us, 39 the first (4 with nothing) "
                "(block_cost_exempt_kinds_neighbour_reads, on disk, miner1)",
                "vchEncryptedBody: at most MAX_BILL_BODY_BYTES (4,096; ISSUE's shape check); vchDrawerPubKey, "
                "vchAcceptorPubKey, vchHolderPubKey: 33 bytes (IsValidBillPubKey); vEndorsement: at most 46 "
                "(BILL_ENDORSE_MAX_LINKS) from the family switch (ENDORSE, DISCOUNT); vEndorsement[].vchFrom, "
                "vEndorsement[].vchTo: 33 bytes (IsValidBillPubKey); vEndorsement[].vchSig: at most 71 bytes "
                "(FbVerifyStrict: strict DER, low S)", PER_K_UNITS(35006),
                CBill),
        FB_KIND(SIDEDB_NS_BILL, 'H', "bill H id uint32", 4, WHOLE, "with its bill", nullptr, FIXED,
                PER_K_UNITS(35006), uint32_t),
        FB_KIND(SIDEDB_NS_BILL, 'J', "bill J last id uint32", 4, WHOLE, "with a new bill", nullptr, FIXED,
                PER_K_UNITS(13141), uint32_t),
        FB_KIND(SIDEDB_NS_BILL, 'Z', "bill Z marker uint256", 32, WHOLE, ONE_A_BLOCK, nullptr, FIXED,
                NO_BATCH_BYTES, uint256),
        FB_KIND(SIDEDB_NS_BILL, 'u', "bill u SideDBChunk", 0, WHOLE, NOT_WRITTEN, nullptr, NOT_WRITTEN,
                NO_BATCH_BYTES, SideDBChunk),
        FB_KIND(SIDEDB_NS_BILL, 'r', "bill r SideDBBlockRedo", 0, WHOLE, NOT_WRITTEN, nullptr, NOT_WRITTEN, NO_BATCH_BYTES, SideDBBlockRedo),

        FB_KIND(SIDEDB_NS_HOUSE, 'D', "house D CHouseHeader", 734, WHOLE,
                "its header group's write (with 'E' and 'G'): 47 walk units once a house a block, by the first "
                "transaction whose commit may write it (HeaderWritesByTx), and by each REGISTER for its new house "
                "(HOUSE_HEADER_WRITE_UNITS); the house op's slot",
                nullptr,
                "strClassID: at most MAX_HOUSE_CLASS_ID_BYTES (16; IsValidHouseClassID); vchRedemptionDestPK: 33 bytes "
                "(IsValidHousePubKey); vAttestTokens: at most MAX_CHARTER_TOKENS (8; an ATTEST's tokens are live charter "
                "entries)", PER_K_UNITS(35104),
                CHouseHeader),
        // 'P' (partners): each house's partner record in chunks (HouseDB::WriteHouseRecords, put together by
        // ReadSideDBChunks), at most about 318,300 bytes whole: 64 partners, 4,096 tranches, 64 pledge outpoints and
        // 128 merged parts a partner.
        FB_KIND(SIDEDB_NS_HOUSE, 'P', "house P partners SideDBChunk", SIDEDB_CHUNK_BYTES, CHUNKED,
                "a read: 10 walk units a KiB of the record at the block's start, once a house a block, by the first "
                "transaction that names the house or reads it whole (HousePartnersReadUnits, PartnersReadByTx); a "
                "rewrite: 49 a KiB more, once a house a block (HousePartnersWriteUnits). Both at the block-start size: "
                "in a block the record changes only through ops on its house that pay the rewrite, and it grows only "
                "through the house's slot op (one a "
                "house a block): ADMIT adds a partner, a pledge and a tranche, 161 bytes as counted (validation_house.cpp "
                "ADMIT), TOPUP a pledge and a tranche, 52; EXIT, WINDDOWN, CLOSE, RECLAIM and the snapshot add none, and a "
                "pledge ESCROW_MERGE takes 36 for each pledge it spends and adds 12 at most. So a block writes at most "
                "one KiB more than it was charged for (49 units), once a house a block. A REGISTER's new record: its "
                "bytes at 35 a unit, on each REGISTER and REGISTER_MO (NewHousePartnersUnits)", nullptr, CHUNK_FIELDS,
                PER_K_UNITS(35073), SideDBChunk),
        FB_KIND(SIDEDB_NS_HOUSE, 'E', "house E id uint32", 4, WHOLE,
                "with its house's header group (see 'D')", nullptr, FIXED,
                PER_K_UNITS(35104), uint32_t),
        FB_KIND(SIDEDB_NS_HOUSE, 'G', "house G class id uint32", 4, WHOLE,
                "with its house's header group (see 'D')", nullptr, FIXED, PER_K_UNITS(35104), uint32_t),
        FB_KIND(SIDEDB_NS_HOUSE, 'K', "house K last id uint32", 4, WHOLE, "with a new house", nullptr, FIXED,
                PER_K_UNITS(20364), uint32_t),
        FB_KIND(SIDEDB_NS_HOUSE, 'Y', "house Y CHouseMember", 8, WHOLE, "by weight: one a member key a house op names",
                nullptr, FIXED, PER_K_UNITS(18533), CHouseMember),
        FB_KIND(SIDEDB_NS_HOUSE, 'U', "house U member count uint32", 4, WHOLE, "with its house's members", nullptr, FIXED,
                PER_K_UNITS(18533), uint32_t),
        FB_KIND(SIDEDB_NS_HOUSE, 'T', "house T CTokenKeyset", 1856, WHOLE, "by weight: the keyset op carries its keys "
                "(at most 51)", nullptr,
                "vchPostingPubKey: 33 bytes (IsValidNotePubKey); vKey: at most MAX_TOKEN_AMOUNT_EXP + 1 (51); "
                "vKey[].vchPubKey: 33 bytes (CheckNoteTransactionShape)", PER_K_UNITS(5057),
                CTokenKeyset),
        FB_KIND(SIDEDB_NS_HOUSE, 'I', "house I CTokenMark", 52, WHOLE, "by weight: one a token op", nullptr, FIXED, PER_K_UNITS(16799), CTokenMark),
        FB_KIND(SIDEDB_NS_HOUSE, 'S', "house S CTokenMark", 52, WHOLE, "by weight: one a token op", nullptr, FIXED, PER_K_UNITS(16799), CTokenMark),
        FB_KIND(SIDEDB_NS_HOUSE, 'L', "house L CTokenClaim", 88, WHOLE, "by weight: one a claim", nullptr,
                "vchPayoutScript: at most MAX_TOKEN_PAYOUT_SCRIPT (34); vchRelayerScript: at most "
                "MAX_TOKEN_RELAYER_SCRIPT (34) (CheckNoteTransactionShape)", PER_K_UNITS(34302),
                CTokenClaim),
        FB_KIND(SIDEDB_NS_HOUSE, 'Q', "house Q CFailedClaim", 97, WHOLE, "by weight: one a failed-house claim", nullptr,
                "vchPayoutScript: at most MAX_TOKEN_PAYOUT_SCRIPT (34); vchRelayerScript: at most "
                "MAX_TOKEN_RELAYER_SCRIPT (34) (CheckFailedClaimRegisterShape)", PER_K_UNITS(34211),
                CFailedClaim),
        FB_KIND(SIDEDB_NS_HOUSE, 'O', "house O escrow listed uint8", 1, WHOLE, "walk units: an entry of a list of at "
                "most HOUSE_ESCROW_LIST_MAX coins", nullptr, FIXED, PER_K_UNITS(35073), uint8_t),
        FB_KIND(SIDEDB_NS_HOUSE, 'Z', "house Z marker uint256", 32, WHOLE, ONE_A_BLOCK, nullptr, FIXED,
                NO_BATCH_BYTES, uint256),
        FB_KIND(SIDEDB_NS_HOUSE, 'u', "house u SideDBChunk", 0, WHOLE, NOT_WRITTEN, nullptr, NOT_WRITTEN,
                NO_BATCH_BYTES, SideDBChunk),

        FB_KIND(SIDEDB_NS_POOL, 'P', "pool P CPool", 109, WHOLE, "by weight: one a pool op", nullptr, FIXED,
                PER_K_UNITS(15154), CPool),
        FB_KIND(SIDEDB_NS_POOL, 'Z', "pool Z marker uint256", 32, WHOLE, ONE_A_BLOCK, nullptr, FIXED,
                NO_BATCH_BYTES, uint256),
        FB_KIND(SIDEDB_NS_POOL, 'u', "pool u SideDBChunk", 0, WHOLE, NOT_WRITTEN, nullptr, NOT_WRITTEN,
                NO_BATCH_BYTES, SideDBChunk),

        // Units (UnitsKey's first byte, units.h): the marker, the version and the undo record raw, the rest UnitsValues
        FB_KIND(SIDEDB_NS_UNITS, UNITS_BEST_BLOCK, "units Z marker uint256", 32, WHOLE, ONE_A_BLOCK, nullptr, FIXED, NO_BATCH_BYTES, uint256),
        FB_KIND(SIDEDB_NS_UNITS, UNITS_DB_VERSION, "units v version uint32", 4, WHOLE, AT_START_UP, nullptr, FIXED, NO_BATCH_BYTES, uint32_t),
        FB_KIND(SIDEDB_NS_UNITS, UNITS_BLOCK_UNDO, "units u CUnitsBlockUndo", 0, WHOLE, NOT_WRITTEN, nullptr, NOT_WRITTEN,
                NO_BATCH_BYTES, CUnitsBlockUndo),
        FB_UNITS_KIND(UNITS_ISSUED_TOKEN, "units T CIssuedToken", 281,
                      "a creation by weight; a rewrite: ISSUED_TOKEN_WRITE_UNITS (19) once a token a block, by the "
                      "first op that may rewrite it (TokensRewrittenByTx)", nullptr,
                      "strTicker: at most ISSUED_TICKER_MAX (12); vchIssuerKey: 33 bytes; vchFreezeKey: empty or 33 bytes; "
                      "vchBackingContract, vchBackingAddress: 20 bytes each in the ETH backing form, empty otherwise; "
                      "strBackingStatement: at most ISSUED_STATEMENT_MAX (64) in the OFFCHAIN form, empty otherwise (the "
                      "larger form); strUpstream: at most ISSUED_UPSTREAM_MAX (32); strUnitName: at most "
                      "ISSUED_UNIT_NAME_MAX (12) (TOKEN_CREATE's checks, issued.cpp)", PER_K_UNITS(23515),
                      CIssuedToken),
        FB_UNITS_KIND(UNITS_ISSUED_FROZEN, "units F frozen uint64", 9, "with its token's op", nullptr, FIXED,
                      PER_K_UNITS(4669), uint64_t),
        FB_UNITS_KIND(UNITS_ISSUED_BURN, "units R CIssuedBurn", 87, "by weight: one a burn", nullptr,
                      "vchDest: 20 bytes (ETH) or ISSUED_BURN_REF_SIZE (32, OFFCHAIN) (TOKEN_BURN's shape check)",
                      PER_K_UNITS(23515), CIssuedBurn),
        FB_UNITS_KIND(UNITS_TOKEN_POOL, "units L CTokenPool", 137, "by weight: one a token pool op", nullptr, FIXED, PER_K_UNITS(9000), CTokenPool),
        FB_UNITS_KIND(UNITS_DEMANDED, "units q demanded uint64", 9, "with a demand", nullptr, FIXED,
                      PER_K_WEIGHT(324), uint64_t),
        FB_UNITS_KIND(UNITS_CHAIN_CLOCK, "units c CChainClock", 21, ONE_A_BLOCK, nullptr, FIXED,
                      NO_BATCH_BYTES, CChainClock),
        FB_UNITS_KIND(UNITS_CLOCK_AT, "units H CClockAt", 17, ONE_A_BLOCK, nullptr, FIXED, NO_BATCH_BYTES, CClockAt),
        FB_UNITS_KIND(UNITS_SHORTFALL, "units M CShortfallLedger", 207384,
                      "walk units, from the record at the block's start: a read 10 a KiB of entries and 203, once a "
                      "house a block (LedgerReadUnits); a write 10 a KiB of entries and 203, each SWAP_PAY and "
                      "SWAP_CLAIM on the house (LedgerWriteUnits); its store 37 a KiB of entries and one more, once a "
                      "house a block, by the first of them (LedgerStoreUnits)",
                      "read and written whole, charged by its length; at most SHORTFALL_LEDGER_MAX_ENTRIES (12,961) "
                      "entries of 16 bytes from the family switch (merged by clock, pruned past the lapse). A small "
                      "record's read with 207,384 bytes keyed after it: 93 us, 161 the first (4 with nothing) "
                      "(block_cost_exempt_kinds_neighbour_reads, on disk, miner1); 94 us, 153 the first, in "
                      "block_cost_neighbour_reads",
                      "vEntry: at most SHORTFALL_LEDGER_MAX_ENTRIES (12,961) from the family switch: one entry a clock "
                      "value of the lapse (SwapSettle merges a block's adds at its clock and drops entries past the lapse; "
                      "merging starts at the switch and takes only the block's clock, whose entry is live; "
                      "HouseIssueFitsMoneyRange, at MINT, DISCOUNT and ORIGINATE, the slot ops that grow the book, keeps "
                      "minted, deposits, pending swaps and live shortfalls within MAX_MONEY mg, so one clock value's sum "
                      "at a house stays far below 2^64 and a merge never needs a second entry; every chain that turns "
                      "the switch on runs a release with that check)", PER_K_UNITS(35104),
                      CShortfallLedger),
        FB_UNITS_KIND(UNITS_DEMAND_BID, "units B demand bid uint64", 9, "with a demand", nullptr, FIXED,
                      PER_K_UNITS(6625), uint64_t),
        FB_UNITS_KIND(UNITS_HOUSE_RATE, "units o CHouseRate", 272, "by weight: a rate post, one a house a block", nullptr,
                      "vEarlierPost: at most DEMAND_PRICE_WINDOW_BLOCKS (12): one post a house a block (bad-house-rate-same-block), "
                      "and a post keeps only the earlier posts a demand's window can reach (ApplyHouseRatePost)",
                      PER_K_UNITS(7747), CHouseRate),
        FB_UNITS_KIND(UNITS_RATE_DAY, "units d CRateDay", 17, "with a rate post", nullptr, FIXED,
                      PER_K_UNITS(7747), CRateDay),
        FB_UNITS_KIND(UNITS_RATE_KEY, "units K rate key bytes", 35, "by weight: a rate key op", nullptr,
                      "value: 33 bytes (SETKEY's vchRatePubKey, CheckHouseTransactionShape)", PER_K_UNITS(7747),
                      std::vector<unsigned char>),
        FB_UNITS_KIND(UNITS_CHARTER, "units C CHouseCharter", 701, "by weight: a charter op, at most 8 live entries",
                      nullptr,
                      "vToken: at most MAX_CHARTER_TOKENS (8): an ADD drops lapsed entries and refuses a ninth "
                      "(ApplyHouseCharter, bad-house-charter-full); vToken[].vchContract: 20 bytes (ETH) or 32 (NATIVE) "
                      "(CheckHouseTransactionShape); vRemoveActive: one a vToken entry, at most 8", PER_K_UNITS(8532),
                      CHouseCharter),
        FB_UNITS_KIND(UNITS_SWAP, "units S CSwapRecord", 151, "by weight: one a swap", nullptr,
                      "vchContract, vchEthAddress: 20 bytes each (CheckNoteTransactionShape); vchPayoutScript: at most 34 "
                      "bytes (IsHousePayableScript: P2PKH, P2SH, P2WPKH or P2WSH)", PER_K_UNITS(35104),
                      CSwapRecord),
        FB_UNITS_KIND(UNITS_RATE_KEY_SEQ, "units Q seq uint64", 9, "with the op it numbers", nullptr, FIXED,
                      PER_K_UNITS(7747), uint64_t),
        FB_UNITS_KIND(UNITS_RATE_POST_SEQ, "units Y seq uint64", 9, "with the op it numbers", nullptr, FIXED,
                      PER_K_UNITS(7747), uint64_t),
        FB_UNITS_KIND(UNITS_CHARTER_SEQ, "units X seq uint64", 9, "with the op it numbers", nullptr, FIXED,
                      PER_K_UNITS(8532), uint64_t),
        FB_UNITS_KIND(UNITS_SWAP_PENDING, "units W pending uint64", 9, "with a swap", nullptr, FIXED,
                      PER_K_UNITS(35104), uint64_t),
        FB_UNITS_KIND(UNITS_HOUSE_RATE_USD, "units U CHouseRate", 272, "by weight: a rate post, one a house a block",
                      nullptr,
                      "vEarlierPost: at most DEMAND_PRICE_WINDOW_BLOCKS (12): one post a house a block (bad-house-rate-same-block), "
                      "and a post keeps only the earlier posts a demand's window can reach (ApplyHouseRatePost)",
                      PER_K_UNITS(7747), CHouseRate),
        FB_UNITS_KIND(UNITS_RATE_DAY_USD, "units g CRateDay", 17, "with a rate post", nullptr, FIXED,
                      PER_K_UNITS(7747), CRateDay),
        FB_UNITS_KIND(UNITS_HOUSE_VAULT, "units e CHouseVault", 8484, "by weight: a vault op, at most 8 entries",
                      "no rule reads it (the vault display); read whole only by a vault op at its house. A small "
                      "record's read with 8,484 bytes keyed after it: 8 us, 41 the first (4 with nothing) "
                      "(block_cost_exempt_kinds_neighbour_reads, on disk, miner1)",
                      "vEntry: at most MAX_HOUSE_VAULT_ENTRIES (8; ApplyHouseVault refuses a ninth); vEntry[].vchAddress: "
                      "20 bytes; vEntry[].vchAddressSig: at most MAX_HOUSE_VAULT_SIG (1,024) (CheckHouseTransactionShape)",
                      PER_K_UNITS(31394), CHouseVault),
        FB_UNITS_KIND(UNITS_HOUSE_VAULT_SEQ, "units i seq uint64", 9, "with the op it numbers", nullptr, FIXED, PER_K_UNITS(31394), uint64_t),
        FB_UNITS_KIND(UNITS_HOUSE_VAULT_REMOVED, "units x CHouseVaultRemoved", 1068, "with a vault op's removal", nullptr,
                      "entry.vchAddress: 20 bytes; entry.vchAddressSig: at most MAX_HOUSE_VAULT_SIG (1,024) "
                      "(CheckHouseTransactionShape)", PER_K_UNITS(31394),
                      CHouseVaultRemoved),
        FB_UNITS_KIND(UNITS_DEMAND_BID_USD, "units J demand bid uint64", 9, "with a demand", nullptr, FIXED,
                      PER_K_UNITS(6625), uint64_t),
    };
}

} // namespace

bool RoundTripHousePartners(const std::string& strValue, std::string& strWhy)
{
    try {
        CHouse house;
        if (!DeserializeHousePartners(strValue, house)) {
            strWhy = "doesn't decode";
            return false;
        }
        const std::string strOne = SerializeHousePartners(house);
        CHouse again;
        if (!DeserializeHousePartners(strOne, again)) {
            strWhy = "its own encoding doesn't decode";
            return false;
        }
        if (SerializeHousePartners(again) != strOne) {
            strWhy = "decoding its own encoding changes it";
            return false;
        }
    } catch (const std::ios_base::failure& e) {
        strWhy = std::string("doesn't decode: ") + e.what();
        return false;
    }
    return true;
}

const std::vector<SideDBRecordKind>& SideDBRecordKinds()
{
    static const std::vector<SideDBRecordKind> v = MakeKinds();
    return v;
}

const SideDBRecordKind* FindSideDBRecordKind(char chNamespace, unsigned char chPrefix)
{
    for (const SideDBRecordKind& k : SideDBRecordKinds())
        if (k.chNamespace == chNamespace && k.chPrefix == chPrefix)
            return &k;
    return nullptr;
}

// An undo record's chunk key: the root's undo prefix and the block hash (a serialized (char, uint256) pair,
// SideDBUndoRecordPrefix), then the chunk's index. Each chunk of SIDEDB_CHUNK_BYTES is a write entry past its bytes,
// and the block that prunes the record K blocks later erases it.
static const uint64_t UNDO_CHUNK_KEY_BYTES = 1 + 32 + 4;
static const uint64_t UNDO_CHUNK_WRITE_BYTES = 3 + UNDO_CHUNK_KEY_BYTES + 1;   // past the chunk's bytes
static const uint64_t UNDO_CHUNK_ERASE_BYTES = 2 + UNDO_CHUNK_KEY_BYTES;

uint64_t SideDBWriteBatchBytes(size_t nKey, int64_t nValue, int64_t nBefore)
{
    // CDBBatch::SizeEstimate: a write 3 + key + value (one more for each over 127 bytes), an erase 2 + key
    const uint64_t nEntry = nValue < 0 ? 2 + (nKey > 127) + nKey
                                       : 3 + (nKey > 127) + nKey + ((uint64_t)nValue > 127) + (uint64_t)nValue;
    // SideDBBlockUndo::Before: the key, the presence byte, the value
    const uint64_t nUndo = GetSizeOfCompactSize(nKey) + nKey + 1 +
                           (nBefore < 0 ? 0 : GetSizeOfCompactSize((uint64_t)nBefore) + (uint64_t)nBefore);
    const uint64_t nChunkShare =
        (nUndo * (UNDO_CHUNK_WRITE_BYTES + UNDO_CHUNK_ERASE_BYTES) + SIDEDB_CHUNK_BYTES - 1) / SIDEDB_CHUNK_BYTES;
    return nEntry + nUndo + nChunkShare;
}

const uint64_t SIDEDB_BLOCK_FIXED_BATCH_BYTES = 819327;

uint64_t SideDBBlockBatchBytesBound(uint64_t nWalkUnits, uint64_t nWeight)
{
    uint64_t nPerKUnits = 0, nPerKWeight = 0;
    for (const SideDBRecordKind& k : SideDBRecordKinds()) {
        nPerKUnits = std::max<uint64_t>(nPerKUnits, k.nBatchBytesPerKUnits);
        nPerKWeight = std::max<uint64_t>(nPerKWeight, k.nBatchBytesPerKWeight);
    }
    // A block's walk units and weight (within their budgets) times a figure fit 64 bits: no wrap
    return (nWalkUnits * nPerKUnits + 999) / 1000 + (nWeight * nPerKWeight + 999) / 1000 +
           SIDEDB_BLOCK_FIXED_BATCH_BYTES;
}

namespace {
std::mutex g_csOffTable;
std::vector<std::string> g_vOffTable;
uint64_t g_nOffTable = 0;
thread_local bool g_fBatchBoundOn = false;
thread_local uint64_t g_nBatchBoundWalkUnits = 0;
thread_local uint64_t g_nBatchBoundWeight = 0;

void KeepOffTableLine(const char* pszWhat, const std::string& strLine)
{
    LogPrintf("checkstages: %s: %s\n", pszWhat, strLine);
    std::lock_guard<std::mutex> lock(g_csOffTable);
    if (g_vOffTable.size() < 20)
        g_vOffTable.push_back(std::string(pszWhat) + ": " + strLine);
    g_nOffTable++;
}
} // namespace

SideDBBatchBoundScope::SideDBBatchBoundScope(bool fOn, uint64_t nWalkUnits, uint64_t nWeight)
    : m_fPrevOn(g_fBatchBoundOn), m_nPrevWalkUnits(g_nBatchBoundWalkUnits), m_nPrevWeight(g_nBatchBoundWeight)
{
    g_fBatchBoundOn = fOn;
    g_nBatchBoundWalkUnits = nWalkUnits;
    g_nBatchBoundWeight = nWeight;
}

SideDBBatchBoundScope::~SideDBBatchBoundScope()
{
    g_fBatchBoundOn = m_fPrevOn;
    g_nBatchBoundWalkUnits = m_nPrevWalkUnits;
    g_nBatchBoundWeight = m_nPrevWeight;
}

std::vector<std::string> SideDBWritesOffTable(const CDBBatch& batch)
{
    std::vector<std::string> v;
    for (const std::pair<std::string, size_t>& p : batch.Puts()) {
        const std::string& strKey = p.first;
        const char chNS = !strKey.empty() && strKey[0] >= SIDEDB_NS_SIDECHAIN && strKey[0] <= SIDEDB_NS_UNITS ? strKey[0] : 0;
        const size_t nOff = chNS ? 1 : 0;
        const SideDBRecordKind* pKind = strKey.size() > nOff ? FindSideDBRecordKind(chNS, strKey[nOff]) : nullptr;
        if (!pKind)
            v.push_back(strprintf("key %s: no record kind", HexStr(strKey)));
        else if (p.second > pKind->nMaxBytes)
            v.push_back(strprintf("%s, key %s: a value of %u bytes, over the kind's largest (%u)", pKind->pszName,
                                  HexStr(strKey), p.second, pKind->nMaxBytes));
        else if (p.second > SIDEDB_CHUNK_BYTES && !pKind->fChunked && !pKind->pszExempt)
            v.push_back(strprintf("%s, key %s: a value of %u bytes, over %u, stored whole with no exemption",
                                  pKind->pszName, HexStr(strKey), p.second, SIDEDB_CHUNK_BYTES));
    }
    return v;
}

void CheckSideDBWritesOnTable(const CDBWrapper& db, const CDBBatch& batch, const char* pszWhat)
{
    if (&db != psidedbroot.get())
        return;
    for (const std::string& strLine : SideDBWritesOffTable(batch))
        KeepOffTableLine(pszWhat, strLine);
    if (g_fBatchBoundOn) {
        const uint64_t nBound = SideDBBlockBatchBytesBound(g_nBatchBoundWalkUnits, g_nBatchBoundWeight);
        if (batch.SizeEstimate() > nBound)
            KeepOffTableLine(pszWhat, strprintf("a batch of %u bytes, over the bytes column's %u for %u walk units and "
                                                "%u weight", batch.SizeEstimate(), nBound, g_nBatchBoundWalkUnits,
                                                g_nBatchBoundWeight));
    }
}

uint64_t SideDBWritesOffTableTake(std::vector<std::string>& vOut)
{
    std::lock_guard<std::mutex> lock(g_csOffTable);
    vOut.swap(g_vOffTable);
    g_vOffTable.clear();
    const uint64_t n = g_nOffTable;
    g_nOffTable = 0;
    return n;
}

const std::type_info* UnitsValueTypeOf(unsigned char chPrefix)
{
    if (chPrefix == UNITS_TEST)
        return &typeid(void);
    const SideDBRecordKind* pKind = FindSideDBRecordKind(SIDEDB_NS_UNITS, chPrefix);
    return pKind ? pKind->pType : nullptr;
}
