// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2017 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_COINS_H
#define BITCOIN_COINS_H

#include <asset.h>
#include <primitives/transaction.h>
#include <compressor.h>
#include <core_memusage.h>
#include <hash.h>
#include <memusage.h>
#include <serialize.h>
#include <uint256.h>

#include <assert.h>
#include <stdint.h>

#include <unordered_map>

//! On-disk record format version for BOTH Coin (chainstate/) and
//! TxInUndoSerializer (blocks/rev*.dat). Neither record carries a length or a
//! version of its own - they are flat positional field concatenations, and
//! FreeBank has only ever APPENDED (deposit terms, pool/LP tags, fCustody).
//! So a binary cannot read a record written by a binary with a different field
//! set, and the failure is not always loud: reading a NEWER record with an
//! OLDER build succeeds, ignores the trailing bytes, and silently clears the
//! custody tags. fCustody cleared leaves an anyone-can-spend bond coin with
//! nothing protecting it (tx_verify.cpp's bond guard IS its whole protection),
//! and diverges that node from a fresh sync.
//!
//! BUMP THIS whenever Coin::Serialize or TxInUndoSerializer::Serialize changes,
//! including a pure append. The byte-length pins in coins_tests
//! (disk_record_format_pin) and the golden table (format_golden_tests) fail if
//! you do not, and the layout stamp below changes with any record's bytes.
//! Bumping forces every existing datadir to -reindex on upgrade; that is the
//! intended cost, not a regression.
//!
//! v2: CDiskBlockIndex grew hashLastDeposit (chain.h) - a block-index
//! entry format change, same positional-append hazard as the records above.
//! The forced -reindex also BACK-FILLS the new field for historical blocks,
//! which is what makes the deposit-CTIP reorg revert correct for them.
//!
//! v3 (D-2026-10-03-1): a coloured coin carries its asset's full
//! genesis txid (uint256 assetID, written only when a colour flag is set) in
//! both the coin and the undo record, replacing the uint32 counter id.
//!
//! v4 (docs-local/GOLD_USD_SCOPE.md): issued-token coins
//! (fIssued; assetID = the token's id, nIssuedUnits, nIssuedFrozen), appended
//! last in both records, the rest written only when fIssued is set.
//!
//! v5: no record changed. The BMM bid commits to the header (BMMCommitment),
//! and a datadir written before it did holds blocks whose bids don't verify;
//! nothing at load re-checks them (VerifyDB runs without the BMM check). The
//! bump forces -reindex, where LoadBMMCache drops the verified-BMM entries
//! written before it (BMM_CACHE_S5X2_MIN_VERSION) and every bid is checked
//! again.
//!
//! v6 (the snapshot undo): HouseDB, BillDB and PoolDB hold one
//! undo record ('u' + block hash) per connected block. A datadir from before
//! has none for the blocks it connected, and once disconnect reads them it
//! would have nothing to undo those blocks from; the bump forces -reindex, and
//! only one undo style is ever read. No coin or index record changed.
//!
//! v7: HouseDB lists each escrow outpoint as its own key and splits the house record from its partner record (house
//! record v16). A record from before can't be read, and LevelDB's read swallows the throw, so a format-6 datadir
//! would start with every house unknown; the bump refuses it at load.
//! No coin or index record changed.
//!
//! v8 (gold and USD on FreeBank, D-2026-12-23-3, built in pieces behind NativeTokensOn): the units DB's token record
//! gains the unit name, decimals, backing form and statement, burn forms and burn minimum, and its burn record the form.
//! Records from before can't be read. Every gold and USD layout change lands under this one number until a release
//! ships it; a layout change after that release bumps again. The coin record and the undo record (blocks/rev*.dat) each
//! gain one byte, nCoinForm, written always and last, after the fIssued block: the reserved coin form, 0 on every coin
//! (Coin::nCoinForm; it rides this bump, Michael's yes 2026-12-23, so nodes reindex once). The units DB also gains the
//! house vault records ('e', 'i', 'x'), the USD rate series ('U', 'g', 'J'), and CHouseRate's earlier postings
//! (D-2026-12-23-9). The token record also gains its frozen units (nFrozenUnits) and its key heights (nIssuerKeyHeight,
//! nFreezeKeyHeight). The house record is written at v20 (v17: the attested token holdings; v18: the token-choice
//! counts; v19: the failed house's claim counts; v20: the protest's lapse), whatever the switch, so a datadir written by
//! this build is refused by a build before it (dev datadirs only: no release wrote v17 to v20). No index record changed. The block index
//! also gains the layout stamp (below): a new key, no new layout.
static const int FREEBANK_DISK_FORMAT_VERSION = 8;

//! The layout stamp: the first 8 bytes of the SHA256 of the golden disk table (test/format_golden.inc, its "disk" rows:
//! every side-DB record kind, the coin, block undo and the block index records, which is what -reindex rebuilds), read
//! as a big-endian number. format_golden_tests works it out from the table and fails until this matches, so any change
//! to those records' bytes changes it: a regeneration of the table changes the table and this constant together, and
//! nothing else. It is kept in the block index beside the format marker and checked with it at start-up: a datadir
//! with another stamp, or with none, is refused until -reindex (init.cpp). The format number stays for named, released
//! steps; the stamp catches every layout change, released or not, without anyone having to remember a bump. The wallet
//! and the transaction payloads are outside it (the golden test pins them on their own terms).
static const uint64_t FREEBANK_DISK_LAYOUT_STAMP = 0x17aea196ebf8a7cbULL;

//! The one coin form that exists: every coin is created with it. Forms 1-255 are reserved and have no meaning; spending
//! such a coin is invalid (CheckTxInputs) and a reserve proof refuses it as a tagged coin (VerifyReserveProofs).
static const uint8_t COIN_FORM_V0 = 0;

/**
 * A UTXO entry.
 *
 * Serialized format:
 * - VARINT((coinbase ? 1 : 0) | (height << 1))
 * - the non-spent CTxOut (via CTxOutCompressor)
 */
class Coin
{
public:
    //! unspent transaction output
    CTxOut out;

    //! whether containing transaction was a coinbase
    unsigned int fCoinBase : 1;

    //! at which height this containing transaction was included in the active block chain
    uint32_t nHeight : 31;

    //! Does this coin carry asset units (1 unit = 1 sat of its value)?
    bool fBitAsset;

    //! Is this an asset's control coin (carries no units)?
    bool fBitAssetControl;

    //! (D-2026-10-03-1) The asset's identity, its genesis txid, in
    //! full - a truncated id can be ground to collide with a real asset's.
    //! Null on a plain coin. Serialized only when a colour flag is set.
    uint256 assetID;

    //! Is this a bill title (ownership) output?
    bool fBill;

    //! Is this a bill escrow output?
    bool fBillEscrow;

    uint32_t nBillID;

    //! Is this a house pledge escrow output?
    bool fHouseEscrow;

    uint32_t nHouseID;

    //! Is this a note (per-house credit claim) output? Reuses nHouseID for the
    //! class; nNoteUnits carries the claim amount (NOT base-coin - the coin's
    //! nValue is dust).
    bool fNote;

    uint64_t nNoteUnits;

    //! Height at which the holder DEMANDED payment of this note (the option
    //! clause). 0 = not demanded. Interest accrues from this height -
    //! the historical rule is "5% per annum from the date of demand" - and the
    //! clock survives a TRANSFER, so a queued holder who needs out early can
    //! sell at a market discount instead of being trapped.
    uint32_t nDemandHeight;

    //! Is this a term-deposit receipt output? Reuses nHouseID for the
    //! house; the immutable receipt terms ride alongside (the coin's nValue is
    //! dust - the claim is principal + accrued, not base value).
    bool fDeposit;
    uint64_t nDepositPrincipal;
    uint32_t nDepositRateBps;
    uint32_t nDepositMaturityHeight;
    uint32_t nDepositOriginationHeight;

    //! Is this a pool escrow output (AMM)? Reuses nHouseID for the
    //! pool (nPoolID == nHouseID, one pool per house). The note-side custody
    //! coin is DUAL-tagged fNote + fPoolEscrow (its units stay a real
    //! outstanding liability); the BTX-side coin carries the sats reserve.
    bool fPoolEscrow;

    //! Is this an LP-share output? Reuses nHouseID for the pool; nLpUnits
    //! carries the share amount (the coin's nValue is dust).
    bool fLpShare;
    uint64_t nLpUnits;

    //! Is this one of a token pool's custody pair (a v18 pool op's vout[0],
    //! the token units, or vout[1], the sats, at TokenPoolScript)? That script
    //! is anyone-can-spend: this tag is the coins' whole protection, and only a
    //! pool op of the same token may spend them (CheckIssuedFlow).
    bool fCustody;

    //! (issued.h) Does this coin carry issued-token units?
    //! assetID then holds the token's id (its CREATE txid), so IsAssetColoured()
    //! is true and every guard that keeps coloured coins out of an op keeps
    //! issued coins out too, until that op opts in (the annex rule).
    bool fIssued;
    uint64_t nIssuedUnits;
    //! The frozen part of nIssuedUnits as the annex created the coin; a later
    //! FREEZE / UNFREEZE is held in the units DB by outpoint, which wins.
    uint64_t nIssuedFrozen;

    //! The coin's form, a reserved byte (disk format v8): every coin is created with COIN_FORM_V0, and no other form
    //! has a meaning yet. CheckTxInputs refuses to spend a coin of any other form, before any family's spend logic,
    //! and VerifyReserveProofs refuses one as a tagged coin; so a later fork that adds a form (the post-quantum one,
    //! in the qday single-verifier design) opens it only where it means to, with no record change and no reindex.
    //! Written always and last, in this record and in the undo record (undo.h), so a disconnect restores it. Paths
    //! that value coins without spending them (the escrow and till walks) don't read it: no coin has another form in
    //! this release, and the fork must decide what each does with one. No RPC shows it until it has a meaning.
    uint8_t nCoinForm;

    //! construct a Coin from a CTxOut and height/coinbase information.
    Coin(CTxOut&& outIn, int nHeightIn, bool fCoinBaseIn, bool fBitAssetIn, bool fBitAssetControlIn, const uint256& assetIDIn) : out(std::move(outIn)), fCoinBase(fCoinBaseIn), nHeight(nHeightIn), fBitAsset(fBitAssetIn), fBitAssetControl(fBitAssetControlIn), assetID(assetIDIn), fBill(false), fBillEscrow(false), nBillID(0), fHouseEscrow(false), nHouseID(0), fNote(false), nNoteUnits(0), nDemandHeight(0), fDeposit(false), nDepositPrincipal(0), nDepositRateBps(0), nDepositMaturityHeight(0), nDepositOriginationHeight(0), fPoolEscrow(false), fLpShare(false), nLpUnits(0), fCustody(false), fIssued(false), nIssuedUnits(0), nIssuedFrozen(0), nCoinForm(COIN_FORM_V0) {}
    Coin(const CTxOut& outIn, int nHeightIn, bool fCoinBaseIn, bool fBitAssetIn, bool fBitAssetControlIn, const uint256& assetIDIn) : out(outIn), fCoinBase(fCoinBaseIn), nHeight(nHeightIn), fBitAsset(fBitAssetIn), fBitAssetControl(fBitAssetControlIn), assetID(assetIDIn), fBill(false), fBillEscrow(false), nBillID(0), fHouseEscrow(false), nHouseID(0), fNote(false), nNoteUnits(0), nDemandHeight(0), fDeposit(false), nDepositPrincipal(0), nDepositRateBps(0), nDepositMaturityHeight(0), nDepositOriginationHeight(0), fPoolEscrow(false), fLpShare(false), nLpUnits(0), fCustody(false), fIssued(false), nIssuedUnits(0), nIssuedFrozen(0), nCoinForm(COIN_FORM_V0) {}

    void SetBill(bool fEscrowIn, uint32_t nBillIDIn) {
        fBill = !fEscrowIn;
        fBillEscrow = fEscrowIn;
        nBillID = nBillIDIn;
    }

    void SetHouseEscrow(uint32_t nHouseIDIn) {
        fHouseEscrow = true;
        nHouseID = nHouseIDIn;
    }

    void SetNote(uint32_t nHouseIDIn, uint64_t nUnitsIn, uint32_t nDemandHeightIn = 0) {
        fNote = true;
        nHouseID = nHouseIDIn;
        nNoteUnits = nUnitsIn;
        nDemandHeight = nDemandHeightIn;
    }

    void SetDeposit(uint32_t nHouseIDIn, uint64_t nPrincipalIn, uint32_t nRateBpsIn,
                    uint32_t nMaturityHeightIn, uint32_t nOriginationHeightIn) {
        fDeposit = true;
        nHouseID = nHouseIDIn;
        nDepositPrincipal = nPrincipalIn;
        nDepositRateBps = nRateBpsIn;
        nDepositMaturityHeight = nMaturityHeightIn;
        nDepositOriginationHeight = nOriginationHeightIn;
    }

    void SetPoolEscrow(uint32_t nPoolIDIn) {
        fPoolEscrow = true;
        nHouseID = nPoolIDIn;
    }

    void SetLpShare(uint32_t nPoolIDIn, uint64_t nUnitsIn) {
        fLpShare = true;
        nHouseID = nPoolIDIn;
        nLpUnits = nUnitsIn;
    }

    void SetCustody() {
        fCustody = true;
    }

    void SetIssued(const uint256& tokenID, uint64_t nUnits, uint64_t nFrozen) {
        fIssued = true;
        assetID = tokenID;
        nIssuedUnits = nUnits;
        nIssuedFrozen = nFrozen;
    }

    void Clear() {
        out.SetNull();
        fCoinBase = false;
        nHeight = 0;
        fBitAsset = false;
        fBitAssetControl = false;
        assetID.SetNull();
        fBill = false;
        fBillEscrow = false;
        nBillID = 0;
        fHouseEscrow = false;
        nHouseID = 0;
        fNote = false;
        nNoteUnits = 0;
        nDemandHeight = 0;
        fDeposit = false;
        nDepositPrincipal = 0;
        nDepositRateBps = 0;
        nDepositMaturityHeight = 0;
        nDepositOriginationHeight = 0;
        fPoolEscrow = false;
        fLpShare = false;
        nLpUnits = 0;
        fCustody = false;
        fIssued = false;
        nIssuedUnits = 0;
        nIssuedFrozen = 0;
        nCoinForm = COIN_FORM_V0;
    }

    //! empty constructor
    Coin() : fCoinBase(false), nHeight(0), fBitAsset(false), fBitAssetControl(false), assetID(), fBill(false), fBillEscrow(false), nBillID(0), fHouseEscrow(false), nHouseID(0), fNote(false), nNoteUnits(0), nDemandHeight(0), fDeposit(false), nDepositPrincipal(0), nDepositRateBps(0), nDepositMaturityHeight(0), nDepositOriginationHeight(0), fPoolEscrow(false), fLpShare(false), nLpUnits(0), fCustody(false), fIssued(false), nIssuedUnits(0), nIssuedFrozen(0), nCoinForm(COIN_FORM_V0) { }

    bool IsCoinBase() const {
        return fCoinBase;
    }

    bool IsBitAsset() const {
        return fBitAsset;
    }

    bool IsBitAssetController() const {
        return fBitAssetControl;
    }

    const uint256& GetAssetID() const {
        return assetID;
    }

    //! The one colour test: any flag or a non-null id. Every
    //! guard that keeps asset coins out of an op uses this, never one field.
    bool IsAssetColoured() const {
        return fBitAsset || fBitAssetControl || !assetID.IsNull();
    }

    //! Any credit tag but a plain note's: pool escrow, LP share, house escrow, bill title or escrow, deposit receipt,
    //! asset or issued colour, custody. The note-only input guards (settle, repay in kind) refuse a coin with one.
    bool HasNonNoteCreditTag() const {
        return fPoolEscrow || fLpShare || fHouseEscrow || fBill || fBillEscrow || fDeposit || IsAssetColoured() || fCustody;
    }

    //! A v10 asset coin (units or control), as opposed to an issued-token coin,
    //! which is coloured too: the asset rules and the asset RPCs read these.
    bool IsV10Asset() const {
        return IsAssetColoured() && !fIssued;
    }

    template<typename Stream>
    void Serialize(Stream &s) const {
        assert(!IsSpent());
        uint32_t code = nHeight * 2 + fCoinBase;
        ::Serialize(s, VARINT(code));
        ::Serialize(s, CTxOutCompressor(REF(out)));
        ::Serialize(s, fBitAsset);
        ::Serialize(s, fBitAssetControl);
        if (fBitAsset || fBitAssetControl)
            ::Serialize(s, assetID);
        ::Serialize(s, fBill);
        ::Serialize(s, fBillEscrow);
        ::Serialize(s, nBillID);
        ::Serialize(s, fHouseEscrow);
        ::Serialize(s, nHouseID);
        ::Serialize(s, fNote);
        ::Serialize(s, nNoteUnits);
        ::Serialize(s, nDemandHeight);
        ::Serialize(s, fDeposit);
        ::Serialize(s, nDepositPrincipal);
        ::Serialize(s, nDepositRateBps);
        ::Serialize(s, nDepositMaturityHeight);
        ::Serialize(s, nDepositOriginationHeight);
        ::Serialize(s, fPoolEscrow);
        ::Serialize(s, fLpShare);
        ::Serialize(s, nLpUnits);
        // Appended last (the fPoolEscrow precedent). Any append here is a disk
        // format break: bump FREEBANK_DISK_FORMAT_VERSION so the startup gate
        // demands the reindex, instead of leaving it to whoever notices.
        ::Serialize(s, fCustody);
        // v4: the issued-token units; assetID holds the token id.
        ::Serialize(s, fIssued);
        if (fIssued) {
            ::Serialize(s, assetID);
            ::Serialize(s, nIssuedUnits);
            ::Serialize(s, nIssuedFrozen);
        }
        // v8: the coin form, always, after the fIssued block.
        ::Serialize(s, nCoinForm);
    }

    template<typename Stream>
    void Unserialize(Stream &s) {
        uint32_t code = 0;
        ::Unserialize(s, VARINT(code));
        nHeight = code >> 1;
        fCoinBase = code & 1;
        ::Unserialize(s, REF(CTxOutCompressor(out)));
        ::Unserialize(s, fBitAsset);
        ::Unserialize(s, fBitAssetControl);
        if (fBitAsset || fBitAssetControl)
            ::Unserialize(s, assetID);
        else
            assetID.SetNull();
        ::Unserialize(s, fBill);
        ::Unserialize(s, fBillEscrow);
        ::Unserialize(s, nBillID);
        ::Unserialize(s, fHouseEscrow);
        ::Unserialize(s, nHouseID);
        ::Unserialize(s, fNote);
        ::Unserialize(s, nNoteUnits);
        ::Unserialize(s, nDemandHeight);
        ::Unserialize(s, fDeposit);
        ::Unserialize(s, nDepositPrincipal);
        ::Unserialize(s, nDepositRateBps);
        ::Unserialize(s, nDepositMaturityHeight);
        ::Unserialize(s, nDepositOriginationHeight);
        ::Unserialize(s, fPoolEscrow);
        ::Unserialize(s, fLpShare);
        ::Unserialize(s, nLpUnits);
        ::Unserialize(s, fCustody);
        ::Unserialize(s, fIssued);
        nIssuedUnits = 0;
        nIssuedFrozen = 0;
        if (fIssued) {
            ::Unserialize(s, assetID);
            ::Unserialize(s, nIssuedUnits);
            ::Unserialize(s, nIssuedFrozen);
        }
        ::Unserialize(s, nCoinForm);
    }

    bool IsSpent() const {
        return out.IsNull();
    }

    size_t DynamicMemoryUsage() const {
        return memusage::DynamicUsage(out.scriptPubKey);
    }
};

class SaltedOutpointHasher
{
private:
    /** Salt */
    const uint64_t k0, k1;

public:
    SaltedOutpointHasher();

    /**
     * This *must* return size_t. With Boost 1.46 on 32-bit systems the
     * unordered_map will behave unpredictably if the custom hasher returns a
     * uint64_t, resulting in failures when syncing the chain (#4634).
     */
    size_t operator()(const COutPoint& id) const {
        return SipHashUint256Extra(k0, k1, id.hash, id.n);
    }
};

struct CCoinsCacheEntry
{
    Coin coin; // The actual cached data.
    unsigned char flags;

    enum Flags {
        DIRTY = (1 << 0), // This cache entry is potentially different from the version in the parent view.
        FRESH = (1 << 1), // The parent view does not have this entry (or it is pruned).
        /* Note that FRESH is a performance optimization with which we can
         * erase coins that are fully spent if we know we do not need to
         * flush the changes to the parent cache.  It is always safe to
         * not mark FRESH if that condition is not guaranteed.
         */
    };

    CCoinsCacheEntry() : flags(0) {}
    explicit CCoinsCacheEntry(Coin&& coin_) : coin(std::move(coin_)), flags(0) {}
};

typedef std::unordered_map<COutPoint, CCoinsCacheEntry, SaltedOutpointHasher> CCoinsMap;

/** Cursor for iterating over CoinsView state */
class CCoinsViewCursor
{
public:
    CCoinsViewCursor(const uint256 &hashBlockIn): hashBlock(hashBlockIn) {}
    virtual ~CCoinsViewCursor() {}

    virtual bool GetKey(COutPoint &key) const = 0;
    virtual bool GetValue(Coin &coin) const = 0;
    virtual unsigned int GetValueSize() const = 0;

    virtual bool Valid() const = 0;
    virtual void Next() = 0;

    //! Get best block at the time this cursor was created
    const uint256 &GetBestBlock() const { return hashBlock; }
private:
    uint256 hashBlock;
};

/** Abstract view on the open txout dataset. */
class CCoinsView
{
public:
    /** Retrieve the Coin (unspent transaction output) for a given outpoint.
     *  Returns true only when an unspent coin was found, which is returned in coin.
     *  When false is returned, coin's value is unspecified.
     */
    virtual bool GetCoin(const COutPoint &outpoint, Coin &coin) const;

    //! Just check whether a given outpoint is unspent.
    virtual bool HaveCoin(const COutPoint &outpoint) const;

    //! Retrieve the block hash whose state this CCoinsView currently represents
    virtual uint256 GetBestBlock() const;

    //! Retrieve the range of blocks that may have been only partially written.
    //! If the database is in a consistent state, the result is the empty vector.
    //! Otherwise, a two-element vector is returned consisting of the new and
    //! the old block hash, in that order.
    virtual std::vector<uint256> GetHeadBlocks() const;

    //! Do a bulk modification (multiple Coin changes + BestBlock change).
    //! The passed mapCoins can be modified.
    virtual bool BatchWrite(CCoinsMap &mapCoins, const uint256 &hashBlock);

    //! Get a cursor to iterate over the whole state
    virtual CCoinsViewCursor *Cursor() const;

    //! As we use CCoinsViews polymorphically, have a virtual destructor
    virtual ~CCoinsView() {}

    //! Estimate database size (0 if not implemented)
    virtual size_t EstimateSize() const { return 0; }
};


/** CCoinsView backed by another CCoinsView */
class CCoinsViewBacked : public CCoinsView
{
protected:
    CCoinsView *base;

public:
    CCoinsViewBacked(CCoinsView *viewIn);
    bool GetCoin(const COutPoint &outpoint, Coin &coin) const override;
    bool HaveCoin(const COutPoint &outpoint) const override;
    uint256 GetBestBlock() const override;
    std::vector<uint256> GetHeadBlocks() const override;
    void SetBackend(CCoinsView &viewIn);
    bool BatchWrite(CCoinsMap &mapCoins, const uint256 &hashBlock) override;
    CCoinsViewCursor *Cursor() const override;
    size_t EstimateSize() const override;
};


/** CCoinsView that adds a memory cache for transactions to another CCoinsView */
class CCoinsViewCache : public CCoinsViewBacked
{
protected:
    /**
     * Make mutable so that we can "fill the cache" even from Get-methods
     * declared as "const".
     */
    mutable uint256 hashBlock;
    mutable CCoinsMap cacheCoins;

    /* Cached dynamic memory usage for the inner Coin objects. */
    mutable size_t cachedCoinsUsage;

public:
    CCoinsViewCache(CCoinsView *baseIn);

    /**
     * By deleting the copy constructor, we prevent accidentally using it when one intends to create a cache on top of a base cache.
     */
    CCoinsViewCache(const CCoinsViewCache &) = delete;

    // Standard CCoinsView methods
    bool GetCoin(const COutPoint &outpoint, Coin &coin) const override;
    bool HaveCoin(const COutPoint &outpoint) const override;
    uint256 GetBestBlock() const override;
    void SetBestBlock(const uint256 &hashBlock);
    bool BatchWrite(CCoinsMap &mapCoins, const uint256 &hashBlock) override;
    CCoinsViewCursor* Cursor() const override {
        throw std::logic_error("CCoinsViewCache cursor iteration not supported.");
    }

    /**
     * Check if we have the given utxo already loaded in this cache.
     * The semantics are the same as HaveCoin(), but no calls to
     * the backing CCoinsView are made.
     */
    bool HaveCoinInCache(const COutPoint &outpoint) const;

    /**
     * Return a reference to Coin in the cache, or a pruned one if not found. This is
     * more efficient than GetCoin.
     *
     * Generally, do not hold the reference returned for more than a short scope.
     * While the current implementation allows for modifications to the contents
     * of the cache while holding the reference, this behavior should not be relied
     * on! To be safe, best to not hold the returned reference through any other
     * calls to this cache.
     */
    const Coin& AccessCoin(const COutPoint &output) const;

    /**
     * Add a coin. Set potential_overwrite to true if a non-pruned version may
     * already exist.
     */
    void AddCoin(const COutPoint& outpoint, Coin&& coin, bool potential_overwrite);

    /**
     * Spend a coin. Pass moveto in order to get the deleted data.
     * If no unspent output exists for the passed outpoint, this call
     * has no effect.
     */
    bool SpendCoin(const COutPoint &outpoint, Coin* moveto = nullptr);

    /**
     * Push the modifications applied to this cache to its base.
     * Failure to call this method before destruction will cause the changes to be forgotten.
     * If false is returned, the state of this cache (and its backing view) will be undefined.
     */
    bool Flush();

    /**
     * Removes the UTXO with the given outpoint from the cache, if it is
     * not modified.
     */
    void Uncache(const COutPoint &outpoint);

    //! Calculate the size of the cache (in number of transaction outputs)
    unsigned int GetCacheSize() const;

    //! Calculate the size of the cache (in bytes)
    size_t DynamicMemoryUsage() const;

    /**
     * Amount of bitcoins coming in to a transaction
     * Note that lightweight clients may not know anything besides the hash of previous transactions,
     * so may not be able to calculate this.
     *
     * @param[in] tx	transaction for which we are checking input total
     * @return	Sum of value of all inputs (scriptSigs)
     */
    CAmount GetValueIn(const CTransaction& tx) const;

    //! Check whether all prevouts of the transaction are present in the UTXO set represented by this view
    bool HaveInputs(const CTransaction& tx) const;

private:
    CCoinsMap::iterator FetchCoin(const COutPoint &outpoint) const;
};

//! Utility function to add all of a transaction's outputs to a cache.
// When check is false, this assumes that overwrites are only possible for coinbase transactions.
// When check is true, the underlying view may be queried to determine whether an addition is
// an overwrite.
// TODO: pass in a boolean to limit these possible overwrites to known
// (pre-BIP34) cases.
// assetTags: ComputeAssetTags's result for tx (asset.h); empty for a tx that
// moves no asset. AddCoins only applies it - every colour decision is made there.
void AddCoins(CCoinsViewCache& cache, const CTransaction& tx, int nHeight, const AssetTags& assetTags = AssetTags(), uint32_t nBillID = 0, uint32_t nHouseID = 0, bool check = false);

//! The coins AddCoins makes of the outputs of tx at vPos (each below tx.vout.size()), with the tags it gives them:
//! the same per-output code, with no view written and no work for the other outputs.
std::vector<Coin> TaggedOutputCoins(const CTransaction& tx, const std::vector<uint32_t>& vPos, int nHeight,
                                    const AssetTags& assetTags = AssetTags(), uint32_t nBillID = 0,
                                    uint32_t nHouseID = 0);

//! Utility function to find any unspent output with a given txid.
// This function can be quite expensive because in the event of a transaction
// which is not found in the cache, it can cause up to MAX_OUTPUTS_PER_BLOCK
// lookups to database, so it should be used with care.
const Coin& AccessByTxid(const CCoinsViewCache& cache, const uint256& txid);

#endif // BITCOIN_COINS_H
