// Copyright (c) 2026 The FreeBank developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// FR-1 package 2, FORMAT step F-1a (gateway docs/freebank/fr2/STORAGE_DESIGN.md §3.2): the golden bytes. Each record
// the node keeps on disk (every side-DB kind, the coins, block undo, the block index), each credit payload and each
// wallet-to-wallet blob is written from a fixed instance and compared byte for byte with format_golden.inc; then read
// back and written again, which must give the bytes the row records.
//
// Disk records are filled field by field, by name (the G functions below), each field with its own value, so a field
// added, dropped, resized or moved changes the bytes. Every version the node writes, and every older one it still
// reads, has a row; so does each conditional part. Payloads and blobs are read from a run of 0x01 bytes, as
// binding_fields_tests.cpp fills them, with each keyed mode set: that pins each field's presence and width, and the
// order of fields by name is binding_fields_tests.cpp's rows.
//
// The wallet's records are in wallet/test/format_golden_wallet_tests.cpp.
//
// F-1b: the disk rows' hash is the layout stamp (coins.h FREEBANK_DISK_LAYOUT_STAMP), and form 4's byte-flip test.

#include <bill.h>
#include <chain.h>
#include <coins.h>
#include <deposit.h>
#include <house.h>
#include <houserate.h>
#include <issued.h>
#include <note.h>
#include <pool.h>
#include <pubkey.h>
#include <settle.h>
#include <sidechain.h>
#include <sidedb_records.h>
#include <token.h>
#include <txdb.h>
#include <undo.h>
#include <units.h>
#include <version.h>

#include <test/format_golden.h>
#include <test/sidechain_test_util.h>
#include <test/test_bitcoin.h>

#include <limits>
#include <string.h>

#include <boost/test/unit_test.hpp>

namespace {

// -- the records' fields, by name --------------------------------------------------------------------------------

void G(Gen& g, BillEndorsement& x)
{
    G(g, x.vchFrom); G(g, x.vchTo); G(g, x.nAtHeight); G(g, x.vchSig);
}

void G(Gen& g, BitAsset& x)
{
    G(g, x.txid); G(g, x.strTicker); G(g, x.strHeadline); G(g, x.payload); G(g, x.nDecimals); G(g, x.nSupply);
    G(g, x.strController); G(g, x.strOwner); G(g, x.hashBlock); G(g, x.nHeight);
}

void G(Gen& g, SidechainWithdrawal& x)
{
    G(g, x.nSidechain); G(g, x.strDestination); G(g, x.strRefundDestination); G(g, x.amount); G(g, x.mainchainFee);
    G(g, x.status); G(g, x.hashBlindTx);
}

void G(Gen& g, SidechainWithdrawalBundle& x)
{
    G(g, x.nSidechain); G(g, x.tx); G(g, x.vWithdrawalID); G(g, x.status); G(g, x.nHeight); G(g, x.nFailHeight);
}

void G(Gen& g, SidechainDeposit& x)
{
    G(g, x.nSidechain); G(g, x.strDest); G(g, x.amtUserPayout); G(g, x.dtx); G(g, x.nBurnIndex); G(g, x.nTx);
    G(g, x.hashMainchainBlock);
}

void G(Gen& g, CBill& x)
{
    G(g, x.nBillID); G(g, x.billID); G(g, x.vchEncryptedBody); G(g, x.amount); G(g, x.amountEscrow);
    G(g, x.nIssuedHeight); G(g, x.nMaturityHeight); G(g, x.nGraceBlocks); G(g, x.vchDrawerPubKey);
    G(g, x.vchAcceptorPubKey); G(g, x.vchHolderPubKey); G(g, x.vEndorsement); G(g, x.status); G(g, x.txidIssue);
    G(g, x.outEscrow); G(g, x.outTitle); G(g, x.nOwnerHouseID); G(g, x.nRefHouseID); G(g, x.nEscrowHouseID);
    G(g, x.hclaimHouseID); G(g, x.nHClaimRecourses);
}

void G(Gen& g, CPledgePart& x)
{
    G(g, x.nHeight); G(g, x.amount);
}

/** The fields CHouse's 'P' record keeps in HousePartner's own serialization; the trailers' fields are set by mode. */
void G(Gen& g, HousePartner& x)
{
    G(g, x.vchPubKey); G(g, x.amountPledge); G(g, x.vOutPledge); G(g, x.status); G(g, x.nTailUnlockHeight);
    G(g, x.amountInsolventPledge);
}

void G(Gen& g, CEscrowTranche& x)
{
    G(g, x.nPartner); G(g, x.amount); G(g, x.nStartHeight);
}

void G(Gen& g, CHouseMember& x)
{
    G(g, x.nAddHeight); G(g, x.nRemoveHeight);
}

void G(Gen& g, TokenKey& x)
{
    G(g, x.nExp); G(g, x.vchPubKey);
}

void G(Gen& g, CTokenKeyset& x)
{
    G(g, x.nHeight); G(g, x.txid); G(g, x.vchPostingPubKey); G(g, x.vKey);
}

void G(Gen& g, CTokenMark& x)
{
    G(g, x.nHeight); G(g, x.txid); G(g, x.nKeysetID); G(g, x.nAmount);
}

void G(Gen& g, CTokenClaim& x)
{
    G(g, x.nAmount); G(g, x.vchPayoutScript); G(g, x.nFeeBps); G(g, x.vchRelayerScript); G(g, x.nHeight);
    G(g, x.nCollectHeight);
}

void G(Gen& g, CFailedClaim& x)
{
    G(g, x.nKind); G(g, x.nAmount); G(g, x.nWeight); G(g, x.vchPayoutScript); G(g, x.nFeeBps);
    G(g, x.vchRelayerScript); G(g, x.nHeight); G(g, x.nCollectHeight);
}

void G(Gen& g, CPool& x)
{
    G(g, x.nPoolID); G(g, x.nFeeBps); G(g, x.nNoteReserve); G(g, x.amountBtxReserve); G(g, x.nLpSupply);
    G(g, x.outNote); G(g, x.outBtx); G(g, x.nCreateHeight);
}

void G(Gen& g, CIssuedToken& x)
{
    G(g, x.tokenID); G(g, x.nKind); G(g, x.strTicker); G(g, x.vchIssuerKey); G(g, x.vchFreezeKey);
    G(g, x.vchBackingContract); G(g, x.vchBackingAddress); G(g, x.strUpstream); G(g, x.nIssuerHouseID);
    G(g, x.nCreateHeight); G(g, x.nSupply); G(g, x.nBurnSeq); G(g, x.strUnitName); G(g, x.nDecimals);
    G(g, x.nBackingForm); G(g, x.strBackingStatement); G(g, x.nBurnForms); G(g, x.nBurnMinUnits);
    G(g, x.nFrozenUnits); G(g, x.nIssuerKeyHeight); G(g, x.nFreezeKeyHeight);
}

void G(Gen& g, CIssuedBurn& x)
{
    G(g, x.nUnits); G(g, x.vchDest); G(g, x.nHeight); G(g, x.txid); G(g, x.nCumUnits); G(g, x.nForm);
}

void G(Gen& g, CTokenPool& x)
{
    G(g, x.tokenID); G(g, x.nFeeBps); G(g, x.nLpSupply); G(g, x.nUnits); G(g, x.nSats); G(g, x.outToken);
    G(g, x.outSats); G(g, x.nCreateHeight);
}

void G(Gen& g, CChainClock& x)
{
    G(g, x.nHeight); G(g, x.nMonoTime); G(g, x.nActiveTime);
}

void G(Gen& g, CClockAt& x)
{
    G(g, x.nActive); G(g, x.nMono);
}

void G(Gen& g, CShortfallLedger& x)
{
    G(g, x.vEntry);
}

void G(Gen& g, CHouseRate& x)
{
    G(g, x.nBid); G(g, x.nAsk); G(g, x.nPostHeight); G(g, x.nPostTime); G(g, x.nPrevBid); G(g, x.nPrevAsk);
    G(g, x.nRiseCurStart); G(g, x.nRiseCurMin); G(g, x.nRisePrevMin); G(g, x.nRestoreMax); G(g, x.nRestoreUntil);
    G(g, x.nPostActive); G(g, x.nPrevPostActive); G(g, x.nPrevPostTime); G(g, x.nPrev2Bid); G(g, x.nPrev2PostActive);
    G(g, x.vEarlierPost);
}

void G(Gen& g, CRateDay& x)
{
    G(g, x.nMaxBid); G(g, x.nMaxAsk);
}

void G(Gen& g, CCharterToken& x)
{
    G(g, x.nChainID); G(g, x.vchContract); G(g, x.nDecimals); G(g, x.nGramsNum); G(g, x.nGramsDen); G(g, x.nRelated);
    G(g, x.nAddedTime); G(g, x.nRemoveAt); G(g, x.nRelatedHeight);
}

void G(Gen& g, CSwapRecord& x)
{
    G(g, x.nHouseID); G(g, x.nUnits); G(g, x.nChainID); G(g, x.vchContract); G(g, x.vchEthAddress);
    G(g, x.vchPayoutScript); G(g, x.nBid0); G(g, x.nDemandHeight); G(g, x.nDeadlineActive); G(g, x.nStatus);
    G(g, x.nShortfallMg); G(g, x.nSettleTime); G(g, x.nBidT); G(g, x.nSettleClock);
}

void G(Gen& g, CHouseVaultEntry& x)
{
    G(g, x.nChainID); G(g, x.vchAddress); G(g, x.vchAddressSig); G(g, x.nAddedHeight);
}

void G(Gen& g, CHouseVault& x)
{
    G(g, x.vEntry);
}

void G(Gen& g, CHouseVaultRemoved& x)
{
    G(g, x.entry); G(g, x.nRemovedHeight); G(g, x.chStatus);
}

/** The house record 'D' (vPartner and vEscrowTranche are the 'P' record's). */
void G(Gen& g, CHouse& x)
{
    G(g, x.nHouseID); G(g, x.houseID); G(g, x.nTier); G(g, x.nThresholdM); G(g, x.strClassID); G(g, x.nDenomMgGold);
    G(g, x.vchRedemptionDestPK); G(g, x.status); G(g, x.nRegisteredHeight); G(g, x.txidRegister);
    G(g, x.nMintedUnits); G(g, x.nLastAttestHeight); G(g, x.amountLastAttestReserves); G(g, x.nStressSinceHeight);
    G(g, x.nInsolventHeight); G(g, x.nInsolventUnits); G(g, x.amountInsolventPot);
    G(g, x.escrowList[HOUSE_ESCROW_LIST_CHANGE].nCount); G(g, x.nDeferInvokedHeight); G(g, x.nDeferRenewals);
    G(g, x.nDeferCumBlocks); G(g, x.nDeferActivations); G(g, x.nDeferLastActivation);
    G(g, x.escrowList[HOUSE_ESCROW_LIST_RESERVE].nCount); G(g, x.nDepositUnits); G(g, x.nDepositWtMatHi);
    G(g, x.nDepositWtMatLo); G(g, x.nInsolventDepositPrincipal); G(g, x.nDeferEndedHeight); G(g, x.nLastSettleHeight);
    G(g, x.nLoanBookFace); G(g, x.nLoanWtMatHi); G(g, x.nLoanWtMatLo); G(g, x.nProtestOpen); G(g, x.nProtestHeight);
    G(g, x.nProtestDemandHeight); G(g, x.nFlags); G(g, x.nTokenUnits); G(g, x.nTokenClaimed); G(g, x.nTokenClaims);
    G(g, x.nTokenCollected); G(g, x.nTokenBase); G(g, x.nTokenBaseHeight); G(g, x.nTokenPaid); G(g, x.nTokenWriteOff);
    G(g, x.nTokenWriteOffHeight); G(g, x.nInsolventSatsPerGram); G(g, x.nInsolventGoldMg);
    G(g, x.nEquityNegativeHeight); G(g, x.nNoCureHeight); G(g, x.nCureLeft); G(g, x.nEpisodeAnchor);
    G(g, x.nEpisodeDeferBlocks); G(g, x.fEpisodeFloorUsed); G(g, x.fDeferInEpisode); G(g, x.nEpisodeEndHeight);
    G(g, x.vAttestTokens); G(g, x.nGoldChoicePaidShort); G(g, x.nUsdChoicePaidShort); G(g, x.nFailedClaimRegs);
    G(g, x.nFailedClaimPaid);
    G(g, x.nProtestLapseHeight);
}

// -- records with their own layout ------------------------------------------------------------------------------

/** A side DB's block undo: one key present before the block, one absent. */
SideDBBlockUndo GoldenSideUndo()
{
    Gen g;
    SideDBBlockUndo u;
    u.vBefore.resize(2);
    G(g, u.vBefore[0].strKey);
    u.vBefore[0].fPresent = true;
    G(g, u.vBefore[0].strValue);
    G(g, u.vBefore[1].strKey);
    return u;
}

/** The units DB's block undo: one key present before the block, one absent. */
CUnitsBlockUndo GoldenUnitsUndo()
{
    Gen g;
    CUnitsBlockUndo u;
    UnitsValue value;
    G(g, value);
    u.vBefore.emplace_back(UnitsKey(UNITS_HOUSE_RATE).U32((uint32_t)g.Next()), UnitsSlot(value));
    u.vBefore.emplace_back(UnitsKey(UNITS_CHAIN_CLOCK), UnitsSlot());
    return u;
}

SideDBBlockRedo GoldenRedo()
{
    SideDBBlockRedo r;
    r.house = GoldenSideUndo();
    r.units = GoldenUnitsUndo();
    r.pool = GoldenSideUndo();
    return r;
}

/** The bill record in the legacy layout (no house field set), or at its current version. */
CBill GoldenBill(bool fLegacy)
{
    Gen g;
    CBill b;
    G(g, b);
    if (fLegacy) {
        b.nOwnerHouseID = 0;
        b.nRefHouseID = 0;
        b.nEscrowHouseID = 0;
        b.hclaimHouseID.SetNull();
        b.nHClaimRecourses = 0;
    }
    return b;
}

/** An older sentinel version of the current bill record: its version byte, and the fields that version ends at. */
std::string BillAtVersion(uint8_t nVersion)
{
    const CBill b = GoldenBill(false);
    std::string str = Enc(b);
    BOOST_REQUIRE(str.size() > 5 && (uint8_t)str[4] == BILL_SER_VERSION && BILL_SER_VERSION == 5);
    str[4] = (char)nVersion;
    size_t nDrop = Enc(b.hclaimHouseID).size() + Enc(b.nHClaimRecourses).size();   // v5's fields
    if (nVersion < 4)
        nDrop += Enc(b.nEscrowHouseID).size();
    if (nVersion < 3)
        nDrop += Enc(b.nRefHouseID).size();
    return str.substr(0, str.size() - nDrop);
}

/** Chunk 0 of a chunked record of strRecord's bytes, as StageSideDBChunks stores it: the head (version 1, the chunk
 *  count, the record's length; little-endian) and the record's first bytes. */
SideDBChunk GoldenChunk0(const std::string& strRecord)
{
    unsigned char vchHead[SIDEDB_CHUNK_HEAD_BYTES];
    vchHead[0] = 1;
    WriteLE32(vchHead + 1, SideDBChunkCount(strRecord.size()));
    WriteLE64(vchHead + 5, strRecord.size());
    SideDBChunk c;
    c.strBytes.assign((const char*)vchHead, sizeof(vchHead));
    c.strBytes.append(strRecord, 0, SIDEDB_CHUNK_BYTES - SIDEDB_CHUNK_HEAD_BYTES);
    return c;
}

CHouse GoldenHouse()
{
    Gen g;
    CHouse h;
    G(g, h);
    return h;
}

/** An older version of the current house record: its version byte, and the fields that version ends at. */
std::string HouseAtVersion(uint8_t nVersion)
{
    const CHouse h = GoldenHouse();
    std::string str = Enc(h);
    BOOST_REQUIRE(!str.empty() && (uint8_t)str[0] == HOUSE_SER_VERSION && HOUSE_SER_VERSION == 20);
    str[0] = (char)nVersion;
    size_t nDrop = Enc(h.nProtestLapseHeight).size();   // v20's field
    if (nVersion < 19)
        nDrop += Enc(h.nFailedClaimRegs).size() + Enc(h.nFailedClaimPaid).size();
    if (nVersion < 18)
        nDrop += Enc(h.nGoldChoicePaidShort).size() + Enc(h.nUsdChoicePaidShort).size();
    if (nVersion < 17)
        nDrop += Enc(h.vAttestTokens).size();
    return str.substr(0, str.size() - nDrop);
}

/** The house partner record: two partners and their tranches; with a par amount (version 2); with a merged pledge
 *  coin (version 3). */
CHouse GoldenPartners(int nVersion)
{
    Gen g;
    CHouse h;
    for (int i = 0; i < 2; i++) {
        HousePartner p;
        G(g, p);
        h.vPartner.Add(p);
    }
    G(g, h.vEscrowTranche.Edit());
    if (nVersion >= 2)
        G(g, h.vPartner.Edit(0).amountInsolventPar);
    if (nVersion >= 3) {
        HousePartner& p = h.vPartner.Edit(1);
        p.outMerged = p.vOutPledge[0];
        G(g, p.amountMergedFounding);
        p.vMergedPart.resize(2);
        G(g, p.vMergedPart[0]);
        G(g, p.vMergedPart[1]);
        p.vMergedPart[1].nHeight = p.vMergedPart[0].nHeight + 1;   // heights rise
    }
    return h;
}

GoldenCase PartnersCase(const std::string& strMode, int nVersion)
{
    const std::string strIn = SerializeHousePartners(GoldenPartners(nVersion));
    CHouse again;
    BOOST_REQUIRE_MESSAGE(DeserializeHousePartners(strIn, again), "the golden partner record reads (" + strMode + ")");
    return GoldenCase{"house P partners", strMode, nullptr, strIn, SerializeHousePartners(again)};
}

CHouseCharter GoldenCharter(bool fDeadlines)
{
    Gen g;
    CHouseCharter c;
    G(g, c.vToken);
    if (fDeadlines)
        G(g, c.vRemoveActive);
    return c;
}

/** A coin: plain, a v10 asset coin (its id), or an issued-token coin (its id, units and frozen units). Every other
 *  field set. */
Coin GoldenCoin(int nMode)
{
    Gen g;
    Coin c;
    G(g, c.out.nValue);
    if (nMode == 0)
        G(g, c.out.scriptPubKey);   // not a template the compressor knows: written as it is
    else if (nMode == 1)
        c.out.scriptPubKey = CScript() << OP_DUP << OP_HASH160 << std::vector<unsigned char>(20, 0x5a) << OP_EQUALVERIFY
                                       << OP_CHECKSIG;
    else
        c.out.scriptPubKey = CScript() << OP_HASH160 << std::vector<unsigned char>(20, 0x6b) << OP_EQUAL;
    c.fCoinBase = true;
    c.nHeight = 1234567;
    c.fBitAsset = nMode == 1;
    c.fBitAssetControl = nMode == 1;
    if (nMode != 0)
        G(g, c.assetID);
    G(g, c.fBill); G(g, c.fBillEscrow); G(g, c.nBillID); G(g, c.fHouseEscrow); G(g, c.nHouseID); G(g, c.fNote);
    G(g, c.nNoteUnits); G(g, c.nDemandHeight); G(g, c.fDeposit); G(g, c.nDepositPrincipal); G(g, c.nDepositRateBps);
    G(g, c.nDepositMaturityHeight); G(g, c.nDepositOriginationHeight); G(g, c.fPoolEscrow); G(g, c.fLpShare);
    G(g, c.nLpUnits); G(g, c.fCustody);
    c.fIssued = nMode == 2;
    if (nMode == 2) {
        G(g, c.nIssuedUnits);
        G(g, c.nIssuedFrozen);
    }
    G(g, c.nCoinForm);
    return c;
}

/** A block-index entry: with its block and undo on disk, or a header only (no file positions). */
CDiskBlockIndex GoldenBlockIndex(bool fData)
{
    Gen g;
    CDiskBlockIndex x;
    G(g, x.nHeight);
    x.nStatus = fData ? (BLOCK_VALID_SCRIPTS | BLOCK_HAVE_DATA | BLOCK_HAVE_UNDO) : BLOCK_VALID_TREE;
    G(g, x.nTx);
    if (fData) {
        G(g, x.nFile);
        G(g, x.nDataPos);
        G(g, x.nUndoPos);
    }
    G(g, x.nVersion); G(g, x.hashPrev); G(g, x.hashMerkleRoot); G(g, x.nTime); G(g, x.hashMainBlock);
    G(g, x.hashWithdrawalBundle); G(g, x.hashLastDeposit);
    return x;
}

/** A units record: the value's own bytes inside a units value (a byte vector). */
template <typename T>
GoldenCase UnitsRecord(const std::string& strName, const std::string& strMode, const T& x)
{
    const std::string strInner = Enc(x);
    GoldenCase c{strName, strMode, &typeid(T), Enc(UnitsValue(strInner.begin(), strInner.end())), ""};
    const UnitsValue vRead = Dec<UnitsValue>(c.strIn);
    const std::string strAgain = Enc(Dec<T>(std::string(vRead.begin(), vRead.end())));
    c.strOut = Enc(UnitsValue(strAgain.begin(), strAgain.end()));
    return c;
}

template <typename T>
T Filled()
{
    Gen g;
    T x;
    G(g, x);
    return x;
}

std::vector<GoldenCase> DiskCases()
{
    std::vector<GoldenCase> v;
    auto rec = [&v](const GoldenCase& c) { v.push_back(c); };
    const std::string one = "one";
    // The shared root.
    rec(Record("root Z marker uint256", one, Filled<uint256>()));
    rec(Record("root u SideDBChunk", "chunk 0 of a block undo", GoldenChunk0(Enc(GoldenSideUndo()))));
    rec(Record("root u record SideDBBlockUndo", one, GoldenSideUndo()));
    rec(Record("root V chunk format uint32", one, Filled<uint32_t>()));
    // Sidechain.
    rec(Record("sidechain W SidechainWithdrawal", one, Filled<SidechainWithdrawal>()));
    rec(Record("sidechain P SidechainWithdrawalBundle", one, Filled<SidechainWithdrawalBundle>()));
    rec(Record("sidechain D SidechainDeposit", one, Filled<SidechainDeposit>()));
    rec(Record("sidechain X unspent index uint8", one, Filled<uint8_t>()));
    {
        // The index's keys, one per class (sidechain.h): the layout is in the key, so the stamp covers it
        sidechain_test::RegtestFamilyScope family;
        SidechainWithdrawal wt;
        wt.nSidechain = THIS_SIDECHAIN;
        wt.strDestination = sidechain_test::L1_P2PKH_REGTEST;
        wt.amount = 2 * COIN;
        wt.mainchainFee = 30000;
        wt.status = WITHDRAWAL_UNSPENT;
        wt.hashBlindTx = Filled<uint256>();
        const auto fnKey = [&rec](const std::string& strMode, const SidechainWithdrawal& w) {
            const std::string str = UnspentWithdrawalKeyBytes(w);
            rec(GoldenCase{"sidechain X unspent index key bytes", strMode, nullptr, str, str});
        };
        fnKey("user", wt);
        SidechainWithdrawal refund = wt;
        refund.strRefundDestination = DEPOSIT_REFUND_TAG + "0000000123:000004";
        fnKey("refund", refund);
        SidechainWithdrawal refused = wt;
        refused.mainchainFee = 0;
        fnKey("refused", refused);
    }
    rec(Record("sidechain x last deposit uint256", one, Filled<uint256>()));
    rec(Record("sidechain w last bundle uint256", one, Filled<uint256>()));
    rec(Record("sidechain o deposit outpoint uint256", one, Filled<uint256>()));
    rec(Record("sidechain k shortfall CAmount", one, Filled<CAmount>()));
    rec(Record("sidechain y shortfall total pair<int64,int64>", one, Filled<std::pair<int64_t, int64_t>>()));
    rec(Record("sidechain p bundle paid L1 uint256", one, Filled<uint256>()));
    rec(Record("sidechain Z marker uint256", one, Filled<uint256>()));
    rec(Record("sidechain u SideDBChunk", "chunk 0 of a block undo", GoldenChunk0(Enc(GoldenSideUndo()))));
    // Assets.
    rec(Record("asset G BitAsset", one, Filled<BitAsset>()));
    // Bills: the legacy layout, the current version, and the older sentinel versions the node still reads.
    rec(Record("bill B CBill", "legacy", GoldenBill(true)));
    rec(Record("bill B CBill", "v5", GoldenBill(false)));
    for (const uint8_t nVersion : {(uint8_t)2, (uint8_t)3, (uint8_t)4})
        rec(ReadOnly<CBill>("bill B CBill", strprintf("read v%d", nVersion), BillAtVersion(nVersion)));
    rec(Record("bill H id uint32", one, Filled<uint32_t>()));
    rec(Record("bill J last id uint32", one, Filled<uint32_t>()));
    rec(Record("bill Z marker uint256", one, Filled<uint256>()));
    rec(Record("bill u SideDBChunk", "chunk 0 of a block undo", GoldenChunk0(Enc(GoldenSideUndo()))));
    rec(Record("bill r SideDBBlockRedo", one, GoldenRedo()));
    // Houses: the header record's current version and the older ones the node still reads; the partner record's three
    // versions, and its chunk 0.
    rec(Record("house D CHouseHeader", "v20", CHouseHeader(GoldenHouse())));
    for (const uint8_t nVersion : {(uint8_t)16, (uint8_t)17, (uint8_t)18, (uint8_t)19})
        rec(ReadOnly<CHouseHeader>("house D CHouseHeader", strprintf("read v%d", nVersion), HouseAtVersion(nVersion)));
    rec(PartnersCase("v1 no par", 1));
    rec(PartnersCase("v2 par", 2));
    rec(PartnersCase("v3 merged", 3));
    rec(Record("house P partners SideDBChunk", "chunk 0 of v3",
               GoldenChunk0(SerializeHousePartners(GoldenPartners(3)))));
    rec(Record("house E id uint32", one, Filled<uint32_t>()));
    rec(Record("house G class id uint32", one, Filled<uint32_t>()));
    rec(Record("house K last id uint32", one, Filled<uint32_t>()));
    rec(Record("house Y CHouseMember", one, Filled<CHouseMember>()));
    rec(Record("house U member count uint32", one, Filled<uint32_t>()));
    rec(Record("house T CTokenKeyset", one, Filled<CTokenKeyset>()));
    rec(Record("house I CTokenMark", one, Filled<CTokenMark>()));
    rec(Record("house S CTokenMark", one, Filled<CTokenMark>()));
    rec(Record("house L CTokenClaim", one, Filled<CTokenClaim>()));
    rec(Record("house Q CFailedClaim", one, Filled<CFailedClaim>()));
    rec(Record("house O escrow listed uint8", one, Filled<uint8_t>()));
    rec(Record("house Z marker uint256", one, Filled<uint256>()));
    rec(Record("house u SideDBChunk", "chunk 0 of a block undo", GoldenChunk0(Enc(GoldenSideUndo()))));
    // Pools.
    rec(Record("pool P CPool", one, Filled<CPool>()));
    rec(Record("pool Z marker uint256", one, Filled<uint256>()));
    rec(Record("pool u SideDBChunk", "chunk 0 of a block undo", GoldenChunk0(Enc(GoldenSideUndo()))));
    // Units: the marker, the version and the undo record as they are; every other record as a units value.
    rec(Record("units Z marker uint256", one, Filled<uint256>()));
    rec(Record("units v version uint32", one, Filled<uint32_t>()));
    rec(Record("units u CUnitsBlockUndo", one, GoldenUnitsUndo()));
    rec(UnitsRecord("units T CIssuedToken", one, Filled<CIssuedToken>()));
    rec(UnitsRecord("units F frozen uint64", one, Filled<uint64_t>()));
    rec(UnitsRecord("units R CIssuedBurn", one, Filled<CIssuedBurn>()));
    rec(UnitsRecord("units L CTokenPool", one, Filled<CTokenPool>()));
    rec(UnitsRecord("units q demanded uint64", one, Filled<uint64_t>()));
    rec(UnitsRecord("units c CChainClock", one, Filled<CChainClock>()));
    rec(UnitsRecord("units H CClockAt", one, Filled<CClockAt>()));
    rec(UnitsRecord("units M CShortfallLedger", one, Filled<CShortfallLedger>()));
    rec(UnitsRecord("units B demand bid uint64", one, Filled<uint64_t>()));
    rec(UnitsRecord("units o CHouseRate", one, Filled<CHouseRate>()));
    rec(UnitsRecord("units d CRateDay", one, Filled<CRateDay>()));
    rec(UnitsRecord("units K rate key bytes", one, Filled<std::vector<unsigned char>>()));
    rec(UnitsRecord("units C CHouseCharter", "entries", GoldenCharter(false)));
    rec(UnitsRecord("units C CHouseCharter", "deadlines", GoldenCharter(true)));
    rec(UnitsRecord("units S CSwapRecord", one, Filled<CSwapRecord>()));
    rec(UnitsRecord("units Q seq uint64", one, Filled<uint64_t>()));
    rec(UnitsRecord("units Y seq uint64", one, Filled<uint64_t>()));
    rec(UnitsRecord("units X seq uint64", one, Filled<uint64_t>()));
    rec(UnitsRecord("units W pending uint64", one, Filled<uint64_t>()));
    rec(UnitsRecord("units U CHouseRate", one, Filled<CHouseRate>()));
    rec(UnitsRecord("units g CRateDay", one, Filled<CRateDay>()));
    rec(UnitsRecord("units e CHouseVault", one, Filled<CHouseVault>()));
    rec(UnitsRecord("units i seq uint64", one, Filled<uint64_t>()));
    rec(UnitsRecord("units x CHouseVaultRemoved", one, Filled<CHouseVaultRemoved>()));
    rec(UnitsRecord("units J demand bid uint64", one, Filled<uint64_t>()));
    // The coins (chainstate 'C'), block undo (rev*.dat) and the block index (blocks/index 'b', 't', 'f').
    rec(Record("coins C Coin", "plain", GoldenCoin(0)));
    rec(Record("coins C Coin", "asset", GoldenCoin(1)));
    rec(Record("coins C Coin", "issued", GoldenCoin(2)));
    {
        CBlockUndo u;
        u.vtxundo.resize(1);
        Coin genesis = GoldenCoin(0);   // height 0: no version byte in block undo
        genesis.nHeight = 0;
        genesis.fCoinBase = false;
        u.vtxundo[0].vprevout = {GoldenCoin(0), GoldenCoin(1), GoldenCoin(2), genesis};
        rec(Record("undo CBlockUndo", "plain, asset, issued, height 0", u));
    }
    rec(Record("index b CDiskBlockIndex", "block and undo", GoldenBlockIndex(true)));
    rec(Record("index b CDiskBlockIndex", "header only", GoldenBlockIndex(false)));
    {
        Gen g;
        CDiskTxPos pos;
        G(g, pos.nFile);
        G(g, pos.nPos);
        G(g, pos.nTxOffset);
        rec(Record("index t CDiskTxPos", one, pos));
    }
    {
        Gen g;
        CBlockFileInfo info;
        G(g, info.nBlocks); G(g, info.nSize); G(g, info.nUndoSize); G(g, info.nHeightFirst); G(g, info.nHeightLast);
        G(g, info.nTimeFirst); G(g, info.nTimeLast);
        rec(Record("index f CBlockFileInfo", one, info));
    }
    return v;
}

// -- payloads and blobs: read from a run of 0x01 bytes -----------------------------------------------------------

/** Reads an endless run of 0x01 bytes (every integer non-zero, every vector and string one element long, every
 *  optional trailer present), but for one byte, which reads as nKey: binding_fields_tests.cpp's reader. */
class OnesReader
{
    size_t m_pos = 0;
    const size_t m_nKeyAt;
    const uint8_t m_nKey;

public:
    explicit OnesReader(size_t nKeyAt = std::numeric_limits<size_t>::max(), uint8_t nKey = 1)
        : m_nKeyAt(nKeyAt), m_nKey(nKey) {}
    int GetType() const { return SER_NETWORK; }
    int GetVersion() const { return PROTOCOL_VERSION; }
    void read(char* dst, size_t n)
    {
        memset(dst, 0x01, n);
        if (m_nKeyAt >= m_pos && m_nKeyAt < m_pos + n)
            dst[m_nKeyAt - m_pos] = (char)m_nKey;
        m_pos += n;
    }
    bool empty() const { return false; }
    template <typename T>
    OnesReader& operator>>(T& obj)
    {
        ::Unserialize(*this, obj);
        return *this;
    }
};

/** A payload or blob read from ones, written, read back and written again. */
template <typename T>
GoldenCase OnesCase(const std::string& strName)
{
    T p;
    OnesReader reader;
    reader >> p;
    return Record(strName, "ones", p, SER_NETWORK, PROTOCOL_VERSION);
}

/** A keyed payload read from ones with its mode key read as nKey, so the parts that mode adds are read too: the key's
 *  byte is the first position at which a key byte lands in the key field. */
template <typename T>
GoldenCase KeyedOnesCase(const std::string& strName, const std::string& strMode, int (*fnKey)(const T&), uint8_t nKey)
{
    T p0;
    OnesReader reader0;
    reader0 >> p0;
    const size_t nSize = Enc(p0, SER_NETWORK, PROTOCOL_VERSION).size();
    for (size_t i = 0; i < nSize; i++) {
        T p;
        OnesReader reader(i, nKey);
        reader >> p;
        if (fnKey(p) == nKey)
            return Record(strName, strMode, p, SER_NETWORK, PROTOCOL_VERSION);
    }
    BOOST_ERROR(strName + " (" + strMode + "): no byte reads into the key field");
    return GoldenCase{strName, strMode, &typeid(T), "", ""};
}

// serializer_keys_check.py reads these two lists: every payload creditbind.cpp strips has a FB_GOLDEN_PAYLOAD, and
// every KEYED value of binding_fields_tests.cpp has a FB_GOLDEN_PAYLOAD_KEYED.
#define FB_GOLDEN_PAYLOAD(T) OnesCase<T>(#T)
#define FB_GOLDEN_PAYLOAD_KEYED(T, FIELD, KEY) \
    KeyedOnesCase<T>(#T, "ones, " #FIELD " " #KEY, [](const T& p) { return (int)p.FIELD; }, KEY)

std::vector<GoldenCase> PayloadCases()
{
    return {
        FB_GOLDEN_PAYLOAD(BillClaim), FB_GOLDEN_PAYLOAD(BillDiscount), FB_GOLDEN_PAYLOAD(BillEndorse),
        FB_GOLDEN_PAYLOAD(BillHClaim), FB_GOLDEN_PAYLOAD(BillHClaimEscrow), FB_GOLDEN_PAYLOAD(BillHRetire),
        FB_GOLDEN_PAYLOAD(BillHRetireNotes), FB_GOLDEN_PAYLOAD(BillIssue), FB_GOLDEN_PAYLOAD(BillRecourse),
        FB_GOLDEN_PAYLOAD(BillRetire), FB_GOLDEN_PAYLOAD(BillTitleRelease),
        FB_GOLDEN_PAYLOAD(DepositClaim), FB_GOLDEN_PAYLOAD(DepositDemand), FB_GOLDEN_PAYLOAD(DepositDischarge),
        FB_GOLDEN_PAYLOAD(DepositOriginate), FB_GOLDEN_PAYLOAD(DepositProtest), FB_GOLDEN_PAYLOAD(DepositTransfer),
        FB_GOLDEN_PAYLOAD(DepositWithdraw),
        FB_GOLDEN_PAYLOAD(FailedClaimCollect), FB_GOLDEN_PAYLOAD(FailedClaimRegister),
        FB_GOLDEN_PAYLOAD(HouseAdmit), FB_GOLDEN_PAYLOAD(HouseAttest), FB_GOLDEN_PAYLOAD(HouseCharter),
        FB_GOLDEN_PAYLOAD(HouseClose), FB_GOLDEN_PAYLOAD(HouseDefer), FB_GOLDEN_PAYLOAD(HouseEscrowMerge),
        FB_GOLDEN_PAYLOAD(HouseExit), FB_GOLDEN_PAYLOAD(HouseMemberOp), FB_GOLDEN_PAYLOAD(HouseRate),
        FB_GOLDEN_PAYLOAD_KEYED(HouseRate, nKind, 2),
        FB_GOLDEN_PAYLOAD(HouseReclaim), FB_GOLDEN_PAYLOAD(HouseRegister), FB_GOLDEN_PAYLOAD(HouseRegisterMO),
        FB_GOLDEN_PAYLOAD(HouseRelease), FB_GOLDEN_PAYLOAD(HouseRenew), FB_GOLDEN_PAYLOAD(HouseTopup),
        FB_GOLDEN_PAYLOAD(HouseVault), FB_GOLDEN_PAYLOAD(HouseWinddown),
        FB_GOLDEN_PAYLOAD(IssuedBurn), FB_GOLDEN_PAYLOAD(IssuedBurnV2), FB_GOLDEN_PAYLOAD(IssuedCreate),
        FB_GOLDEN_PAYLOAD(IssuedCreateV2), FB_GOLDEN_PAYLOAD(IssuedFreeze), FB_GOLDEN_PAYLOAD(IssuedMint),
        FB_GOLDEN_PAYLOAD(IssuedPoolAdd), FB_GOLDEN_PAYLOAD(IssuedPoolCreate), FB_GOLDEN_PAYLOAD(IssuedPoolRemove),
        FB_GOLDEN_PAYLOAD(IssuedPoolSwap), FB_GOLDEN_PAYLOAD(IssuedRotateFreeze), FB_GOLDEN_PAYLOAD(IssuedRotateIssuer),
        FB_GOLDEN_PAYLOAD(NoteClaim), FB_GOLDEN_PAYLOAD(NoteDemand),
        FB_GOLDEN_PAYLOAD_KEYED(NoteDemand, fPreAuth, 3), FB_GOLDEN_PAYLOAD_KEYED(NoteDemand, fPreAuth, 4),
        FB_GOLDEN_PAYLOAD(NoteLock), FB_GOLDEN_PAYLOAD(NoteMint), FB_GOLDEN_PAYLOAD(NoteProtest),
        FB_GOLDEN_PAYLOAD(NoteRedeem), FB_GOLDEN_PAYLOAD_KEYED(NoteRedeem, fPreAuthDischarge, 2),
        FB_GOLDEN_PAYLOAD(NoteSwap), FB_GOLDEN_PAYLOAD(NoteSwapClaim), FB_GOLDEN_PAYLOAD(NoteSwapDone),
        FB_GOLDEN_PAYLOAD(NoteSwapExpire), FB_GOLDEN_PAYLOAD(NoteSwapPay), FB_GOLDEN_PAYLOAD(NoteSwapProtest),
        FB_GOLDEN_PAYLOAD(NoteTokenClaim), FB_GOLDEN_PAYLOAD(NoteTokenCollect), FB_GOLDEN_PAYLOAD(NoteTokenKeyset),
        FB_GOLDEN_PAYLOAD(NoteTokenPost), FB_GOLDEN_PAYLOAD(NoteTransfer), FB_GOLDEN_PAYLOAD(NoteUnlock),
        FB_GOLDEN_PAYLOAD(PoolAddLiq), FB_GOLDEN_PAYLOAD(PoolCreate), FB_GOLDEN_PAYLOAD(PoolRemoveLiq),
        FB_GOLDEN_PAYLOAD(PoolRetire), FB_GOLDEN_PAYLOAD(PoolSwap),
        FB_GOLDEN_PAYLOAD(SettleExchange), FB_GOLDEN_PAYLOAD(SettleNet),
    };
}

/** The wallet-to-wallet blobs (one release reads another's): not consensus and not on disk. */
std::vector<GoldenCase> BlobCases()
{
    return {
        OnesCase<DiscountProposalV1>("DiscountProposalV1"),
        OnesCase<SettleProposalV1>("SettleProposalV1"),
        OnesCase<SettleNetRoundV1>("SettleNetRoundV1"),
        OnesCase<SettleNetRoundBundle>("SettleNetRoundBundle"),
        OnesCase<SettleNetRoundPart>("SettleNetRoundPart"),
    };
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(format_golden_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(disk_records)
{
    const std::vector<GoldenCase> vCase = DiskCases();
    CheckGoldenTable(vCase, "disk");
    // Every side-DB kind has a case, at the type the kind holds, and the node's own reader for the kind reads it.
    for (const SideDBRecordKind& k : SideDBRecordKinds()) {
        size_t nCases = 0;
        for (const GoldenCase& c : vCase) {
            if (c.strName != k.pszName)
                continue;
            nCases++;
            if (k.pType)
                BOOST_CHECK_MESSAGE(c.pType && *c.pType == *k.pType, strprintf("%s (%s): not the kind's type", k.pszName, c.strMode));
            std::string strWhy;
            BOOST_CHECK_MESSAGE(k.fnRoundTrip(c.strIn, strWhy), strprintf("%s (%s): %s", k.pszName, c.strMode, strWhy));
        }
        BOOST_CHECK_MESSAGE(nCases > 0, strprintf("side-DB kind %s has no golden case", k.pszName));
    }
    // The layout stamp (coins.h): the first 8 bytes of the disk rows' hash, which is what -reindex rebuilds. A
    // regeneration of the table changes it with the table; FB_GOLDEN_WRITE prints the line for coins.h.
    const uint64_t nStamp = std::stoull(GoldenHash(vCase).substr(0, 16), nullptr, 16);
    if (GoldenWriting())
        std::cout << strprintf("GOLDEN-STAMP| static const uint64_t FREEBANK_DISK_LAYOUT_STAMP = 0x%016xULL;\n", nStamp);
    BOOST_CHECK_MESSAGE(nStamp == FREEBANK_DISK_LAYOUT_STAMP,
                        strprintf("coins.h FREEBANK_DISK_LAYOUT_STAMP is %016x, the golden disk rows' stamp is %016x",
                                  FREEBANK_DISK_LAYOUT_STAMP, nStamp));
}

// Form 4 (SerializeHouseMasterV15, getsidedbhashes 4) hashes a house however it is stored, so a field it leaves out is a
// house difference no replay can see. Every byte of the golden house record (attested tokens, v18's and v19's counts
// set) and partner record (v3: a par amount and a merged pledge coin), flipped, must change form 4's bytes, unless the
// record doesn't read any more, or the flip moved only a field on the exemption list below.
BOOST_AUTO_TEST_CASE(form4_sees_every_house_byte)
{
    const std::string strRecord = Enc(GoldenHouse());
    const std::string strPartners = SerializeHousePartners(GoldenPartners(3));
    const auto read = [](const std::string& strD, const std::string& strP, CHouse& h) {
        try {
            h = Dec<CHouse>(strD);
        } catch (const std::ios_base::failure&) {
            return false;
        }
        return DeserializeHousePartners(strP, h);
    };
    CHouse base;
    BOOST_REQUIRE(read(strRecord, strPartners, base));
    BOOST_REQUIRE(!base.vAttestTokens.empty() && HousePartnersMerged(base));
    const std::string strForm4 = SerializeHouseMasterV15(base);
    // The exemption list, by name: the two escrow list counts (form 4 hashes the lists themselves).
    const auto restoreExempt = [&base](CHouse& h) {
        h.escrowList[HOUSE_ESCROW_LIST_CHANGE].nCount = base.escrowList[HOUSE_ESCROW_LIST_CHANGE].nCount;
        h.escrowList[HOUSE_ESCROW_LIST_RESERVE].nCount = base.escrowList[HOUSE_ESCROW_LIST_RESERVE].nCount;
    };
    size_t nChecked = 0, nUnread = 0, nExempt = 0;
    for (const bool fRecord : {true, false}) {
        const std::string& strBytes = fRecord ? strRecord : strPartners;
        for (size_t i = 0; i < strBytes.size(); i++) {
            std::string strFlip = strBytes;
            strFlip[i] ^= 0x01;
            CHouse h;
            if (!read(fRecord ? strFlip : strRecord, fRecord ? strPartners : strFlip, h)) {
                nUnread++;
                continue;
            }
            CHouse hRestored = h;
            restoreExempt(hRestored);
            if (Enc(hRestored) == strRecord && SerializeHousePartners(hRestored) == strPartners) {
                nExempt++;   // only an exempt field moved (or the flip spelled the same value another way)
                continue;
            }
            nChecked++;
            BOOST_CHECK_MESSAGE(SerializeHouseMasterV15(h) != strForm4,
                                strprintf("%s byte %u flipped: form 4 doesn't change", fRecord ? "house record" : "partner record", i));
        }
    }
    BOOST_TEST_MESSAGE(strprintf("form 4 byte flips: %u checked, %u unreadable, %u exempt", nChecked, nUnread, nExempt));
    BOOST_CHECK(nChecked > (strRecord.size() + strPartners.size()) / 2);
    BOOST_CHECK(nExempt >= 16);   // the two 8-byte list counts at least
}

// Form 4 moves only by its "attest-tokens" trailer, which comes last and only at a house that holds attested tokens:
// the same house without them gives the bytes with no marker, and with them those bytes, the marker and the holdings.
BOOST_AUTO_TEST_CASE(form4_attest_tokens_trailer_only)
{
    const CHouse h = GoldenHouse();
    BOOST_REQUIRE(!h.vAttestTokens.empty());
    BOOST_REQUIRE(h.nFailedClaimRegs != 0 && h.nGoldChoicePaidShort != 0);   // the other marked trailers come first
    CHouse hNone = h;
    hNone.vAttestTokens.clear();
    const std::string strWith = SerializeHouseMasterV15(h), strNone = SerializeHouseMasterV15(hNone);
    CDataStream ss(SER_DISK, CLIENT_VERSION);
    ss << std::string("attest-tokens") << h.vAttestTokens;
    const std::string strTrailer(ss.begin(), ss.end());
    const auto sha = [](const std::string& str) {
        unsigned char out[CSHA256::OUTPUT_SIZE];
        CSHA256().Write((const unsigned char*)str.data(), str.size()).Finalize(out);
        return HexStr(out, out + sizeof(out));
    };
    BOOST_TEST_MESSAGE("form 4 without tokens: " + sha(strNone) + ", with: " + sha(strWith));
    BOOST_CHECK(strNone.find("attest-tokens") == std::string::npos);
    BOOST_CHECK_EQUAL(GoldenHex(strWith), GoldenHex(strNone + strTrailer));
}

BOOST_AUTO_TEST_CASE(payloads)
{
    CheckGoldenTable(PayloadCases(), "payload");
}

BOOST_AUTO_TEST_CASE(blobs)
{
    CheckGoldenTable(BlobCases(), "blob");
}

BOOST_AUTO_TEST_SUITE_END()
