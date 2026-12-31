// Copyright (c) 2026 The FreeBank developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_HOUSERATE_H
#define BITCOIN_HOUSERATE_H

/** D-2026-11-07-1 (docs-local/drafts/GOLD_B.md §1): each house's own binding rate, and the chain clock.
 *
 *  There is no chain-wide gold price. A house posts a bid and an ask in sats per gram (HOUSE_OP_RATE), signed by a rate
 *  key its partners register; the bid is what its notes pay in sECX, the ask what its bills repay at. The rate takes
 *  effect from the next block. Every record lives in the units DB, so a block's changes undo with it.
 *
 *  The chain clock is a block's median time past (the median of the last 11 block times; a block's time is the
 *  header time of the L1 block that carries it, a consensus rule), so one forward-dated header can't move it
 *  (AdvanceChainClock, validation.cpp), made monotone, plus an "active" time that leaves out gaps of more than an hour
 *  between blocks (the swap deadline runs on it, so a FreeBank stall can't fail a swap whose gold was delivered). */

#include <consensus/params.h>
#include <readout.h>
#include <readview.h>
#include <serialize.h>
#include <uint256.h>
#include <units.h>

#include <functional>
#include <limits>
#include <map>
#include <set>
#include <stdint.h>
#include <string>
#include <vector>

struct CChainClock {
    uint32_t nHeight;       // the block this clock is for
    int64_t nMonoTime;      // max(the previous block's, this block's time)
    int64_t nActiveTime;    // the previous block's + min(the step in nMonoTime, the gap cap)

    CChainClock() : nHeight(0), nMonoTime(0), nActiveTime(0) {}

    ADD_SERIALIZE_METHODS
    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        READWRITE(nHeight);
        READWRITE(nMonoTime);
        READWRITE(nActiveTime);
    }
};

/** The reads HouseTokenCoinCountable (issued.h) shares across one set of coins (one house, one height;
 *  VerifyReserveProofs keeps one a call): the chain clock, read at the first coin that needs it, and each token's kind
 *  and whether the house's charter names it live, read at that token's first coin. A coin's frozen units are its own,
 *  read per coin. nClockReads and nTokenReads count the reads it made. */
struct HouseTokenCountMemo {
    struct Token {
        bool fKind = false;   // a gold or USD token
        bool fLive = false;   // a live native entry of the house's charter (read only for a gold or USD token)
    };
    bool fClock = false;        // the clock has been read
    bool fClockKnown = false;   // and was there (ChainClockAt: a missing one is damage, and no coin counts)
    CChainClock clock;
    std::map<uint256, Token> mapToken;
    uint32_t nClockReads = 0;
    uint32_t nTokenReads = 0;
};

/** A house's posted rate: the current one and the one before it (the current takes effect the block after nPostHeight),
 *  and the base the bid-rise cap counts from. */
struct CHouseRate {
    uint64_t nBid;            // sats per gram
    uint64_t nAsk;
    uint32_t nPostHeight;
    int64_t nPostTime;        // chain clock (monotone) at posting
    uint64_t nPrevBid;        // in effect until the block after nPostHeight; 0 = none (first posting)
    uint64_t nPrevAsk;
    // Switch-on: the rise bound rolls over two
    // back-to-back windows, the current one (started at most W ago) and the previous one (at least W long), which
    // between them always cover the last W; a bid may be at most (1 + rise) x the lowest bid in effect in either.
    int64_t nRiseCurStart;    // chain clock when the current rise window started
    uint64_t nRiseCurMin;     // the lowest bid in effect since nRiseCurStart
    uint64_t nRisePrevMin;    // the lowest bid in effect in the previous window
    // A partners' SETKEY (M-of-N) after a stolen rate key's cut: the first post within W may restore up to the highest
    // bid in effect over the last RATE_RESTORE_DAYS days, never above it (so repeated SETKEYs can't ratchet). One-shot.
    uint64_t nRestoreMax;
    int64_t nRestoreUntil;    // 0 = no restore pending
    int64_t nPostActive;      // chain active time at posting (the swap's bid at T_f reads it)
    int64_t nPrevPostActive;  // the same for the previous posting
    // D-2026-11-11-3: the previous posting's clock, so freshness goes with the price - a POST at h
    // refreshes the house from h+1, when its rate takes effect (HouseRateFresh), never inside its own block.
    int64_t nPrevPostTime;
    // The posting before the previous one (its bid, and the active time it took effect at), so a read at the height
    // of a POST - which counts from the next block - sees the record as it stood at the block's start, whatever the
    // order inside the block.
    uint64_t nPrev2Bid;
    int64_t nPrev2PostActive;
    // D-2026-12-23-9: the earlier postings a demand's price window can still reach, (post height, bid), oldest first.
    // A posting at h replaces the current one, which joins the list; the list then keeps every posting from after
    // h - DEMAND_PRICE_WINDOW_BLOCKS and the latest one at or before it (the bid in effect when a window ending at h or
    // later starts), and drops the rest. With the current posting that is at most DEMAND_PRICE_WINDOW_BLOCKS + 1 bids,
    // one posting per block (ApplyHouseRatePost's same-block refusal). Kept on every posting, before the gold and USD
    // switch too, so the window is complete at the switch; read only from it (HouseBidWindowHigh). Disk format 8.
    std::vector<std::pair<uint32_t, uint64_t>> vEarlierPost;

    CHouseRate() : nBid(0), nAsk(0), nPostHeight(0), nPostTime(0), nPrevBid(0), nPrevAsk(0), nRiseCurStart(0),
                   nRiseCurMin(0), nRisePrevMin(0), nRestoreMax(0), nRestoreUntil(0), nPostActive(0), nPrevPostActive(0),
                   nPrevPostTime(0), nPrev2Bid(0), nPrev2PostActive(0) {}

    ADD_SERIALIZE_METHODS
    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        READWRITE(nBid);
        READWRITE(nAsk);
        READWRITE(nPostHeight);
        READWRITE(nPostTime);
        READWRITE(nPrevBid);
        READWRITE(nPrevAsk);
        READWRITE(nRiseCurStart);
        READWRITE(nRiseCurMin);
        READWRITE(nRisePrevMin);
        READWRITE(nRestoreMax);
        READWRITE(nRestoreUntil);
        READWRITE(nPostActive);
        READWRITE(nPrevPostActive);
        READWRITE(nPrevPostTime);
        READWRITE(nPrev2Bid);          // units DB layout 6
        READWRITE(nPrev2PostActive);
        READWRITE(vEarlierPost);       // disk format 8 (D-2026-12-23-9)
    }
};

/** The highest bid and ask in effect at any time during one UTC day (day = chain time / 86400). */
struct CRateDay {
    uint64_t nMaxBid;
    uint64_t nMaxAsk;

    CRateDay() : nMaxBid(0), nMaxAsk(0) {}

    ADD_SERIALIZE_METHODS
    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        READWRITE(nMaxBid);
        READWRITE(nMaxAsk);
    }
};

static const int64_t RATE_DAY_SECONDS = 86400;
/** How far back a posting fills the day records for days the old rate stayed in effect unposted: the longest window any
 *  rule reads (the waterfall's 90 days), plus one. */
static const uint32_t RATE_DAY_FILL_MAX = 91;

/** One gold token in a house's charter (GOLD_B.md §2): an ERC-20 on chain nChainID at vchContract, nDecimals
 *  decimals, nGramsNum / nGramsDen grams per token, and the partners' related-issuer declaration (HOUSE_RELATED_*:
 *  undeclared, no, yes; a statement the chain doesn't check). Live from nAddedTime; from nRemoveAt (0 = not being
 *  removed) a demand can't name it, or, for a removal made under the family switch, from its active deadline
 *  (CHouseCharter::vRemoveActive). */
struct CCharterToken {
    uint64_t nChainID;
    std::vector<unsigned char> vchContract;
    uint8_t nDecimals;
    uint64_t nGramsNum;
    uint64_t nGramsDen;
    uint8_t nRelated;
    int64_t nAddedTime;
    int64_t nRemoveAt;
    uint32_t nRelatedHeight;   // the block of the last declaration

    CCharterToken() : nChainID(0), nDecimals(0), nGramsNum(0), nGramsDen(0), nRelated(0), nAddedTime(0), nRemoveAt(0),
                      nRelatedHeight(0) {}

    ADD_SERIALIZE_METHODS
    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        READWRITE(nChainID);
        READWRITE(vchContract);
        READWRITE(nDecimals);
        READWRITE(nGramsNum);
        READWRITE(nGramsDen);
        READWRITE(nRelated);
        READWRITE(nAddedTime);
        READWRITE(nRemoveAt);
        READWRITE(nRelatedHeight);
    }
    bool LiveAt(int64_t nTime) const { return nRemoveAt == 0 || nTime < nRemoveAt; }
};
/** A house's charter: its entries, in the order added; an entry keeps its index until it is pruned (an entry past its
 *  removal time is pruned by the house's next ADD). */
struct CHouseCharter {
    std::vector<CCharterToken> vToken;
    /** Under the family switch, a REMOVE's deadline in chain active time, parallel to vToken (0: none), so a stall
     *  can't use up the holders' notice. Stored as a trailer, written only while some entry has one: a record from
     *  below the switch has none and keeps the monotone deadline (nRemoveAt) for good, byte for byte. */
    std::vector<int64_t> vRemoveActive;

    bool HasRemoveActive() const
    {
        for (int64_t n : vRemoveActive)
            if (n != 0)
                return true;
        return false;
    }
    /** Is entry i live at clock `now`: before its active deadline if it has one, else before its monotone one. */
    bool Live(size_t i, const CChainClock& now) const
    {
        if (i < vRemoveActive.size() && vRemoveActive[i] != 0)
            return now.nActiveTime < vRemoveActive[i];
        return vToken[i].LiveAt(now.nMonoTime);
    }
    /** The first live entry for a token, by chain id and contract, into token (HouseCharterTokenAt's test). */
    bool LiveEntry(uint64_t nChainID, const std::vector<unsigned char>& vchContract, const CChainClock& now,
                   CCharterToken& token) const
    {
        for (size_t i = 0; i < vToken.size(); i++) {
            if (vToken[i].nChainID == nChainID && vToken[i].vchContract == vchContract && Live(i, now)) {
                token = vToken[i];
                return true;
            }
        }
        return false;
    }
    void SetRemoveActive(size_t i, int64_t nDeadline)
    {
        if (vRemoveActive.size() < vToken.size())
            vRemoveActive.resize(vToken.size(), 0);
        vRemoveActive[i] = nDeadline;
    }

    template <typename Stream>
    void Serialize(Stream& s) const
    {
        s << vToken;
        if (HasRemoveActive())
            s << vRemoveActive;
    }
    template <typename Stream>
    void Unserialize(Stream& s)
    {
        s >> vToken;
        vRemoveActive.clear();
        if (!s.empty())   // the trailer (a record from below the switch ends here)
            s >> vRemoveActive;
    }
};

/** One entry of a house's vault display (D-2026-12-23-3; HOUSE_OP_VAULT): an address on Ethereum chain nChainID, the
 *  address's signature blob over HouseVaultTypedData (unchecked), and the block that added it. No rule reads it. */
struct CHouseVaultEntry {
    uint64_t nChainID;
    std::vector<unsigned char> vchAddress;
    std::vector<unsigned char> vchAddressSig;
    uint32_t nAddedHeight;

    CHouseVaultEntry() : nChainID(0), nAddedHeight(0) {}

    ADD_SERIALIZE_METHODS
    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        READWRITE(nChainID);
        READWRITE(vchAddress);
        READWRITE(vchAddressSig);
        READWRITE(nAddedHeight);
    }
};
/** A house's vault display: its entries in the order added. A REMOVE erases its entry, and the later ones move down
 *  one index (each op names the vault-op count, so a signed REMOVE can't land on an entry that moved). */
/** An entry the house removed from its vault display (design 12-23, D-2026-12-23-3), kept so a removal can't hide where
 *  gold sat: the entry as it was listed, the block whose REMOVE took it out, and the house's effective status at that
 *  height on its record as the block began (HOUSE_STATUS_*, 0 if unknown). Facts only: no rule reads it. Under its own key (house, vault op sequence), so
 *  nothing grows or is rewritten; units undo takes it back on a disconnect. */
struct CHouseVaultRemoved {
    CHouseVaultEntry entry;
    uint32_t nRemovedHeight;
    char chStatus;

    CHouseVaultRemoved() : nRemovedHeight(0), chStatus(0) {}

    ADD_SERIALIZE_METHODS
    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        READWRITE(entry);
        READWRITE(nRemovedHeight);
        READWRITE(chStatus);
    }
};

struct CHouseVault {
    std::vector<CHouseVaultEntry> vEntry;

    ADD_SERIALIZE_METHODS
    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        READWRITE(vEntry);
    }
};

/** A swap (GOLD_B.md §4; NOTE_OP_SWAP and after), by its hash lock. The units stay the house's liability
 *  (pending) until DONE or PAID; a PAID swap below its bid at demand keeps a shortfall in mg, a claim at the holder's rank
 *  if the house becomes insolvent within 90 days of nSettleTime. */
static const uint8_t SWAP_PENDING = 0;
static const uint8_t SWAP_DONE = 1;
static const uint8_t SWAP_PAID = 2;
static const uint8_t SWAP_PROTESTED = 3;
static const uint8_t SWAP_CLAIMED = 4;     // claimed from a failed house's escrow pot (NOTE_OP_SWAP_CLAIM)
struct CSwapRecord {
    uint32_t nHouseID;
    uint64_t nUnits;
    uint64_t nChainID;
    std::vector<unsigned char> vchContract;
    std::vector<unsigned char> vchEthAddress;
    std::vector<unsigned char> vchPayoutScript;
    uint64_t nBid0;             // the house's bid at the demand
    uint32_t nDemandHeight;
    int64_t nDeadlineActive;    // chain active time by which s must be revealed
    uint8_t nStatus;
    uint64_t nShortfallMg;
    int64_t nSettleTime;        // monotone chain time it was done or paid
    uint64_t nBidT;             // the house's bid at the deadline, fixed by the first swap op at or after it (0 = not yet)
    int64_t nSettleClock;       // the clock (clock blocks, house.h) it was done or paid: a shortfall's lapse

    CSwapRecord() : nHouseID(0), nUnits(0), nChainID(0), nBid0(0), nDemandHeight(0), nDeadlineActive(0),
                    nStatus(SWAP_PENDING), nShortfallMg(0), nSettleTime(0), nBidT(0), nSettleClock(0) {}

    ADD_SERIALIZE_METHODS
    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        READWRITE(nHouseID);
        READWRITE(nUnits);
        READWRITE(nChainID);
        READWRITE(vchContract);
        READWRITE(vchEthAddress);
        READWRITE(vchPayoutScript);
        READWRITE(nBid0);
        READWRITE(nDemandHeight);
        READWRITE(nDeadlineActive);
        READWRITE(nStatus);
        READWRITE(nShortfallMg);
        READWRITE(nSettleTime);
        READWRITE(nBidT);
        READWRITE(nSettleClock);
    }
    bool Open() const { return nStatus == SWAP_PENDING || nStatus == SWAP_PROTESTED; }
};

inline UnitsKey SwapKey(const uint256& hashLock) { return UnitsKey(UNITS_SWAP).Hash(hashLock); }
inline UnitsKey SwapPendingKey(uint32_t nHouseID) { return UnitsKey(UNITS_SWAP_PENDING).U32(nHouseID); }

/** The failed-swap rate: before the deadline, the bid at the demand (a house that pays early pays the demand's rate);
 *  from it, the lower of the bid at the demand and the bid at the deadline (nBidT, fixed by the first swap op at or after
 *  it; when this op is that first one, nBidAtDeadline, the value it would fix: SwapBidAtDeadlineForChecks). */
inline uint64_t SwapPayRate(const CSwapRecord& r, uint64_t nBidAtDeadline, int64_t nActiveNow)
{
    if (nActiveNow < r.nDeadlineActive)
        return r.nBid0;
    return std::min(r.nBid0, r.nBidT != 0 ? r.nBidT : nBidAtDeadline);
}
/** The swap's shortfall in mg when paid at nRate below its bid at demand: units x (1 - rate / bid0), rounded up. */
inline uint64_t SwapShortfallMg(const CSwapRecord& r, uint64_t nRate)
{
    if (nRate >= r.nBid0 || r.nBid0 == 0)
        return 0;
    return (uint64_t)(((unsigned __int128)r.nUnits * (r.nBid0 - nRate) + r.nBid0 - 1) / r.nBid0);
}

inline UnitsKey ChainClockKey() { return UnitsKey(UNITS_CHAIN_CLOCK); }
inline UnitsKey ClockAtKey(uint32_t nHeight) { return UnitsKey(UNITS_CLOCK_AT).U32(nHeight); }
inline UnitsKey ShortfallLedgerKey(uint32_t nHouseID) { return UnitsKey(UNITS_SHORTFALL).U32(nHouseID); }
inline UnitsKey DemandBidKey(uint32_t nHouseID, uint32_t nHeight) { return UnitsKey(UNITS_DEMAND_BID).U32(nHouseID).U32(nHeight); }
inline UnitsKey DemandUsdBidKey(uint32_t nHouseID, uint32_t nHeight)
{
    return UnitsKey(UNITS_DEMAND_BID_USD).U32(nHouseID).U32(nHeight);
}
/** The chain clock at one block (units 'H' + height): its active time (the windows' clock) and monotone time (the rate
 *  windows', so a failed house's windows can end at its failure). */
struct CClockAt {
    int64_t nActive;
    int64_t nMono;
    CClockAt() : nActive(0), nMono(0) {}
    ADD_SERIALIZE_METHODS
    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        READWRITE(nActive);
        READWRITE(nMono);
    }
};
/** A house's failed-swap shortfalls still able to claim (GOLD_B §4/§6): (clock paid, mg), pruned past the lapse. */
struct CShortfallLedger {
    std::vector<std::pair<int64_t, uint64_t>> vEntry;
    ADD_SERIALIZE_METHODS
    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        READWRITE(vEntry);
    }
};
inline UnitsKey HouseCharterKey(uint32_t nHouseID) { return UnitsKey(UNITS_CHARTER).U32(nHouseID); }
/** A house's rate series: its ECX rate (sats per gram) and, from the gold and USD switch, its USD rate (cents per gram;
 *  D-2026-12-23-3, design M). The same rules and records, each series under its own keys. */
static const uint8_t RATE_SERIES_ECX = 0;
static const uint8_t RATE_SERIES_USD = 1;
inline UnitsKey HouseRateKey(uint32_t nHouseID, uint8_t nSeries = RATE_SERIES_ECX)
{
    return UnitsKey(nSeries == RATE_SERIES_USD ? UNITS_HOUSE_RATE_USD : UNITS_HOUSE_RATE).U32(nHouseID);
}
inline UnitsKey RateDayKey(uint32_t nHouseID, uint32_t nDay, uint8_t nSeries = RATE_SERIES_ECX)
{
    return UnitsKey(nSeries == RATE_SERIES_USD ? UNITS_RATE_DAY_USD : UNITS_RATE_DAY).U32(nHouseID).U32(nDay);
}
inline UnitsKey RateKeyKey(uint32_t nHouseID) { return UnitsKey(UNITS_RATE_KEY).U32(nHouseID); }
/** D-2026-11-27-2 (2): op counts a displaced op can't be mined after. A SETKEY names the key count (SETKEYs only), so
 *  only a newer SETKEY makes it stale - the rate key can't make the partners' recovery stale by posting.
 *  A POST names the post count (POSTs and SETKEYs), so a newer POST or a SETKEY makes it stale. Charter ops: their own. */
inline UnitsKey HouseRateKeySeqKey(uint32_t nHouseID) { return UnitsKey(UNITS_RATE_KEY_SEQ).U32(nHouseID); }
inline UnitsKey HouseRatePostSeqKey(uint32_t nHouseID) { return UnitsKey(UNITS_RATE_POST_SEQ).U32(nHouseID); }
inline UnitsKey HouseCharterSeqKey(uint32_t nHouseID) { return UnitsKey(UNITS_CHARTER_SEQ).U32(nHouseID); }
/** D-2026-12-23-3: the house's vault display, and its vault-op count (each vault op names it, as a charter op names the
 *  charter's: a newer vault op makes a pooled one stale). */
inline UnitsKey HouseVaultKey(uint32_t nHouseID) { return UnitsKey(UNITS_HOUSE_VAULT).U32(nHouseID); }
inline UnitsKey HouseVaultSeqKey(uint32_t nHouseID) { return UnitsKey(UNITS_HOUSE_VAULT_SEQ).U32(nHouseID); }
inline UnitsKey HouseVaultRemovedPrefix(uint32_t nHouseID) { return UnitsKey(UNITS_HOUSE_VAULT_REMOVED).U32(nHouseID); }
inline UnitsKey HouseVaultRemovedKey(uint32_t nHouseID, uint64_t nSeq) { return HouseVaultRemovedPrefix(nHouseID).U64(nSeq); }

inline uint32_t RateDayOf(int64_t nTime) { return nTime <= 0 ? 0 : (uint32_t)(nTime / RATE_DAY_SECONDS); }

/** Advance the chain clock to block nHeight with time nBlockTime (its median time past). Called once per connected
 *  block, AFTER its transactions, so a block's transactions see the parent's clock (the rule ClockBlocksForChecks and
 *  the mempool rely on). The first block with no clock record starts it at its own time, active time 0. */
void AdvanceChainClock(CUnitsView& units, uint32_t nHeight, int64_t nBlockTime, const Consensus::GramParams& gp);
/** The clock as the last advanced block left it; false before the first. Memoized per OpMemoScope and units view
 *  (intact values only). */
bool GetChainClock(const CUnitsView& units, CChainClock& clock);
/** The chain clock records GetChainClock has read from a units view (tests): a value served from its memo is not
 *  counted. */
uint64_t ChainClockReadsForTest();
/** Unit tests only: false turns GetChainClock's memo off (every call reads), true back on. */
void SetChainClockMemoForTest(bool fOn);
/** The chain clock 'c' as a Readout: the record; before the first block (no units block past genesis) the zero
 *  clock, as callers read a missing 'c' until now; Unknown (recorded in the open DamageScope) when 'c' is missing once
 *  the units DB has connected a block past genesis. */
FB_NODISCARD Readout<CChainClock> ChainClockAt(const CUnitsView& units);
/** For a check that refuses without the clock (the "-noclock" reasons): GetChainClock, but a miss once the units DB has
 *  connected a block past genesis is damage, recorded in the open DamageScope as ChainClockAt records it, so the path
 *  voids the refusal (the block path aborts, ATMP refuses with bad-clock-record-missing at 0). Before the first block
 *  the miss is the plain refusal. */
bool GetChainClockForRefusal(const CUnitsView& units, CChainClock& clock);

/** One read of a block's clock record ('H' + height), the one every clock reader goes through.
 *  Known: height 0 (zero), or the record is there. Unknown (recorded in the open DamageScope): the chain clock 'c'
 *  reaches the height and the record is missing, or 'c' itself is missing once the units DB has connected a block past
 *  genesis (its marker; block 1 writes both in one batch, and its undo takes both back). NotYet: the height is past 'c'
 *  (the caller extrapolates as before), or no block past genesis has connected (a view with no DB reads NotYet too). */
enum class ClockState { Known, NotYet, Unknown };
struct ClockRecordRead {
    ClockState state;
    CClockAt at;              // Known: the record
    bool fHaveChainClock;     // NotYet: 'c' was there (clock holds it)
    CChainClock clock;
    ClockRecordRead() : state(ClockState::NotYet), fHaveChainClock(false) {}
};
ClockRecordRead ClockRecordAt(const CUnitsView& units, uint32_t nHeight);

/** The rate in effect at block nHeight (a posting at nHeight takes effect at nHeight + 1). False: none yet. */
bool HouseRateAt(const CUnitsView& units, uint32_t nHouseID, uint32_t nHeight, uint64_t& nBid, uint64_t& nAsk,
                 uint8_t nSeries = RATE_SERIES_ECX);
/** D-2026-12-23-9: the highest bid in effect (HouseRateAt's meaning) at any height x in
 *  [nHeight - DEMAND_PRICE_WINDOW_BLOCKS + 1, nHeight]: the bid in effect at the window's first height and every posting
 *  that takes effect inside it. A posting at nHeight itself counts from the next block, so where it sits in the block
 *  doesn't change the answer. nHeight is at least the record's last posting height (a demand reads at its own block).
 *  False: no bid in effect anywhere in the window. */
bool HouseBidWindowHigh(const CUnitsView& units, uint32_t nHouseID, uint32_t nHeight, uint64_t& nHigh,
                        uint8_t nSeries = RATE_SERIES_ECX);
/** The highest bid and ask in effect at any time in the nDays days up to and including the day of nNow, the rate in
 *  effect at nHeight and the latest posting included. False: the house has never posted. */
bool HouseRateWindowMax(const CUnitsView& units, uint32_t nHouseID, uint32_t nHeight, int64_t nNow, uint32_t nDays,
                        uint64_t& nMaxBid, uint64_t& nMaxAsk, uint8_t nSeries = RATE_SERIES_ECX);
/** Posted within nMaxAgeSecs of nNow (the issuing refresh rule). */
bool HouseRateFresh(const CUnitsView& units, uint32_t nHouseID, uint32_t nHeight, int64_t nNow, int64_t nMaxAgeSecs);

/** The shape rule every posting meets: 0 < bid <= ask <= bid x (1 + spread). */
bool HouseRateShapeOK(uint64_t nBid, uint64_t nAsk, uint32_t nSpreadBps);
/** Apply a posting at block nHeight, clock time nNow. Checks the spread and the bid-rise cap and that the house hasn't
 *  posted in this block; on success writes the rate and the day records. On failure writes nothing. */
/** How far back a partners' SETKEY looks for the bid it may restore (the day records). */
static const uint32_t RATE_RESTORE_DAYS = 30;

/** Switch-on: a partners' SETKEY arms a one-shot restore: the house's first post within the rise window may go
 *  back up to the highest bid in effect over the last RATE_RESTORE_DAYS days. No rate record yet: nothing to restore. */
void ArmHouseRateRestore(CUnitsView& units, uint32_t nHouseID, uint32_t nHeight, int64_t nNow, const Consensus::GramParams& gp,
                         uint8_t nSeries = RATE_SERIES_ECX);

/** nSeries: the ECX or the USD rate. fWrite false: the checks only, nothing written (a POST_USD checks both series
 *  before writing either). */
bool ApplyHouseRatePost(CUnitsView& units, uint32_t nHouseID, uint64_t nBid, uint64_t nAsk, uint32_t nHeight,
                        int64_t nNow, const Consensus::GramParams& gp, std::string& strReject, int64_t nActiveNow = -1,
                        uint8_t nSeries = RATE_SERIES_ECX, bool fWrite = true);
/** The swap's bid at T_f: the highest bid in effect in the window [nActive - nWindowSecs, nActive], from the current
 *  posting and the one before it; when the window could hold an older posting, or none was in effect, nFallback (the
 *  swap passes its bid at demand, so re-posting twice after T_f gains the house nothing). */
uint64_t HouseBidAtActive(const CUnitsView& units, uint32_t nHouseID, int64_t nActive, uint64_t nFallback,
                         int64_t nWindowSecs, uint32_t nHeight = std::numeric_limits<uint32_t>::max());

struct HouseCharter;
/** Apply a HOUSE_OP_CHARTER (its approvers already checked) at block nHeight, clock time nNow: ADD (at most
 *  MAX_CHARTER_TOKENS live entries, no live duplicate of the same chain and contract; prunes entries past their removal
 *  time first), REMOVE (takes effect nCharterRemovalSecs later; never the house's last entry not being removed),
 *  RELATED (restates the declaration of a live entry). Writes only on success. */
bool ApplyHouseCharter(CUnitsView& units, const HouseCharter& op, uint32_t nHeight, const CChainClock& clock,
                       const Consensus::GramParams& gp, std::string& strReject);
/** The house's live charter entry for a token, by chain id and contract (a demand names a token this way, so pruning
 *  an old entry can never change which token a demand means). */
bool HouseCharterTokenAt(const CUnitsView& units, uint32_t nHouseID, uint64_t nChainID,
                         const std::vector<unsigned char>& vchContract, const CChainClock& now, CCharterToken& token);

struct HouseVault;
/** Apply a HOUSE_OP_VAULT (its approvers already checked, its op count matched) at block nHeight: ADD (at most
 *  MAX_HOUSE_VAULT_ENTRIES entries, no second entry with the same chain id and address), REMOVE (the entry at nIndex,
 *  which must be the chain id and address the op names). Before the gold and USD switch, refused. Writes only on
 *  success; strReject says why not. */
/** nSeq: the vault-op count this op follows (its sequence); chStatus: the house's effective status at nHeight, which a
 *  REMOVE records with the removed entry (CHouseVaultRemoved). */
bool ApplyHouseVault(CUnitsView& units, const HouseVault& op, uint32_t nHeight, uint64_t nSeq, char chStatus,
                     std::string& strReject);

/** The swap writes (ConnectIssuedTx, after CheckNoteOperation's checks): a new swap (record and pending units), DONE,
 *  PAID (shortfall at nRate), PROTESTED. fMergeClock (from the family switch): a shortfall paid at a clock value the
 *  house's ledger already holds adds to that entry. */
void SwapOpen(CUnitsView& units, const uint256& hashLock, const CSwapRecord& rec);
void SwapSettle(CUnitsView& units, const uint256& hashLock, uint8_t nStatus, uint64_t nRate, int64_t nNow,
                int64_t nClockNow = 0, int64_t nLapseClock = 0, bool fMergeClock = false);
/** The waterfall (GOLD_B §6): a failed house's swap claimed (NOTE_OP_SWAP_CLAIM): a pending one leaves the pending
 *  count. fMergeClock (from the family switch, as SwapSettle's): a shortfall leaves its clock's entries by its mg. */
void SwapClaim(CUnitsView& units, const uint256& hashLock, bool fMergeClock = false);
/** Shortfall mg the house paid within nLapseClock clock blocks up to nClockAt (its ledger, units 'M' + house). */
uint64_t HouseLiveShortfallMg(const CUnitsView& units, uint32_t nHouseID, int64_t nClockAt, int64_t nLapseClock);
uint64_t HouseLiveShortfallMgForChecks(ReadView v, uint32_t nHouseID, int64_t nClockAt, int64_t nLapseClock);
/** The serialized size of one shortfall-ledger entry (a clock, int64, and its mg, uint64). */
static const size_t SHORTFALL_LEDGER_ENTRY_BYTES = 16;
/** House nHouseID's shortfall-ledger entries in units, counted from the stored record's length (the entries' bytes
 *  over SHORTFALL_LEDGER_ENTRY_BYTES; the count in front is shorter than one entry), never decoded: the count a decode
 *  would find, for a record that decodes. 0 when none is stored. */
uint64_t ShortfallLedgerEntries(const CUnitsView& units, uint32_t nHouseID);
/** A shortfall ledger summed by clock: the live sum HouseLiveShortfallMg takes (the entries at clocks from
 *  nClockAt - nLapseClock to nClockAt, capped at MAX_MONEY) from two binary searches over the entries in clock order
 *  and their running totals, not a walk of every entry. The same value as the walk; a range the searches can't hold
 *  exactly (a negative lapse, or clocks at the int64 edge) is walked. */
class ShortfallLedgerSums
{
public:
    ShortfallLedgerSums() {}
    explicit ShortfallLedgerSums(const CShortfallLedger& led);
    uint64_t LiveMg(int64_t nClockAt, int64_t nLapseClock) const;
    size_t Entries() const { return vClock.size(); }
private:
    std::vector<int64_t> vClock;               //!< each entry's clock, ascending
    std::vector<unsigned __int128> vPrefix;    //!< vPrefix[i]: the mg of the first i entries in that order
};
/** ConnectBlock's block-start shortfall ledgers. The block-start view can't change within a block, so while one of these
 *  is open each house's ledger is read once (on its first block-start read) and every block-start read of it sums from
 *  its ShortfallLedgerSums: the same values, the ledger read once a house a block, and no read walks its entries. Kept
 *  for the scope's life only (one ConnectBlock: one block-start view, one height), keyed on the view read (a read
 *  through another view isn't served), and only intact values: a record that doesn't decode, or a read made while
 *  the innermost damage scope holds damage, is never kept, so each such read reads, and records, again. Opened beside
 *  ConnectBlock's ReadViewScope, under cs_main; never nested. */
class ShortfallLedgerBlockScope
{
public:
    ShortfallLedgerBlockScope();
    ~ShortfallLedgerBlockScope();
    ShortfallLedgerBlockScope(const ShortfallLedgerBlockScope&) = delete;
    ShortfallLedgerBlockScope& operator=(const ShortfallLedgerBlockScope&) = delete;
    /** The open scope's sums of house nHouseID's block-start ledger (read now if it holds none); null if none is open,
     *  if the block-start view isn't the one its sums were read from, or if the ledger doesn't read intact. */
    static const ShortfallLedgerSums* BlockStart(uint32_t nHouseID);
    /** The houses whose block-start ledger the open scope keeps, in house order (empty if none is open). */
    static std::vector<uint32_t> HousesRead();
private:
    friend class ShortfallLedgerChargedScope;
    const CUnitsView* pView = nullptr;   //!< the block-start view its sums were read from
    std::map<uint32_t, ShortfallLedgerSums> mapSums;
    const std::set<uint32_t>* pCharged = nullptr;   //!< the read guard's houses (ShortfallLedgerChargedScope)
    ShortfallLedgerBlockScope* const pPrev;
};
/** The block-start ledger read guard, for its life: every block-start read through the open ShortfallLedgerBlockScope
 *  must be of a house in *pCharged (the houses the block's walk units charged so far: BlockWalkMeter::Named()). A read
 *  outside it is a miss: under -checkstages (regtest and the unit tests) it asserts; otherwise it is counted and logged
 *  once a house, and served as any read (the units never depend on what was read). Null pCharged, or no block scope
 *  open: no guard. */
class ShortfallLedgerChargedScope
{
public:
    explicit ShortfallLedgerChargedScope(const std::set<uint32_t>* pCharged);
    ~ShortfallLedgerChargedScope();
    ShortfallLedgerChargedScope(const ShortfallLedgerChargedScope&) = delete;
    ShortfallLedgerChargedScope& operator=(const ShortfallLedgerChargedScope&) = delete;
private:
    const std::set<uint32_t>* pPrevCharged = nullptr;
};
/** The guard's misses since the process started (tests). */
uint64_t ShortfallLedgerChargeMisses();
void SwapMarkProtested(CUnitsView& units, const uint256& hashLock);
/** Fix the swap's bid at the deadline if it isn't fixed yet: HouseBidAtActive at the deadline. */
void SwapFixBidT(CUnitsView& units, const uint256& hashLock, uint32_t nHeight);
/** The bid at T_f a swap op at or after the deadline would fix (in view v; honours the test override). */
uint64_t SwapBidAtDeadlineForChecks(ReadView v, const CSwapRecord& r, uint32_t nHeight);
uint64_t HousePendingSwapUnits(const CUnitsView& units, uint32_t nHouseID);
bool SwapRecordForChecks(ReadView v, const uint256& hashLock, CSwapRecord& rec);
uint64_t HousePendingSwapUnitsForChecks(ReadView v, uint32_t nHouseID);
bool HouseCharterTokenForChecks(ReadView v, uint32_t nHouseID, uint64_t nChainID,
                                const std::vector<unsigned char>& vchContract, const CChainClock& now,
                                CCharterToken& token);

/** Run fn on the units in view v (readview.h): the open ReadViewScope's view, else a fresh view of the DB at the tip
 *  (miner, RPC, wallet: both views are the tip there). Every *ForChecks reader below reads through it. */
template <typename F>
bool WithUnits(ReadView v, F fn)
{
    if (const CUnitsView* pView = ReadViewScope::Units(v))
        return fn(*pView);
    CUnitsView view(ReadViewScope::TipDB());
    return fn(view);
}
/** The same for a writer's own read: outside any scope, units (the view it writes; unit tests apply ops with no
 *  scope). */
template <typename F>
bool WithUnits(ReadView v, const CUnitsView& units, F fn)
{
    const CUnitsView* pView = ReadViewScope::Units(v);
    return fn(pView ? *pView : units);
}

/** The reads above in view v (readview.h), each its first argument. Window reads take "now" from the view's chain
 *  clock. */
bool HouseRateForChecks(ReadView v, uint32_t nHouseID, int nHeight, uint64_t& nBid, uint64_t& nAsk,
                        uint8_t nSeries = RATE_SERIES_ECX);
bool HouseRateMaxForChecks(ReadView v, uint32_t nHouseID, int nHeight, uint32_t nDays, uint64_t& nMaxBid,
                           uint64_t& nMaxAsk, uint8_t nSeries = RATE_SERIES_ECX);
bool ChainClockForChecks(ReadView v, CChainClock& clock);
bool ChainClockForRefusal(ReadView v, CChainClock& clock);   // GetChainClockForRefusal in view v
/** The active time block nHeight was judged on: its parent's clock record (a block's transactions see the parent's
 *  clock, as ClockBlocksForChecks counts). 0 for the first blocks. For a connected block a missing record means a
 *  damaged units DB: Unknown, with the damage recorded in the open DamageScope, so a window is never judged on a
 *  made-up clock. */
FB_NODISCARD Readout<int64_t> ClockActiveOfBlockForChecks(ReadView v, uint32_t nHeight);
/** The house's registered rate key (HOUSE_OP_RATE SETKEY), or false when none is set. A discharge's house authorisation
 *  is checked against it at BlockStart, so a SETKEY in the same block can't make the discharge's validity depend on its
 *  place in the block. */
bool HouseRateKeyForChecks(ReadView v, uint32_t nHouseID, std::vector<unsigned char>& vchPubKey);
/** The counts at the tip (0 before the first): what a SETKEY / a POST / a charter op names. */
uint64_t HouseRateKeySeqForChecks(ReadView v, uint32_t nHouseID);
uint64_t HouseRatePostSeqForChecks(ReadView v, uint32_t nHouseID);
uint64_t HouseCharterSeqForChecks(ReadView v, uint32_t nHouseID);
uint64_t HouseVaultSeqForChecks(ReadView v, uint32_t nHouseID);
/** The window maxima as they stood at block nAnchorHeight (its monotone time): a failed house's 30/90-day windows end at
 *  its failure E, never later (an insolvent house can't post, so a window running on would only lose its highs). The
 *  anchor's clock is its parent's record; a missing one is damage (recorded; Unknown), never the tip's clock instead.
 *  Known(false): no rate (or, before the anchor's record exists, no chain clock). */
FB_NODISCARD Readout<bool> HouseRateMaxAtForChecks(ReadView v, uint32_t nHouseID, int nAnchorHeight, uint32_t nDays,
                                                   uint64_t& nMaxBid, uint64_t& nMaxAsk);
/** The bid recorded when a demand of the house connected at nDemandHeight (0 if none recorded): a formal demand fixes
 *  the rate at the demand (GOLD_B §3), so a house-alone discharge pays at least that. */
uint64_t DemandBidForChecks(ReadView v, uint32_t nHouseID, uint32_t nDemandHeight);
/** The price (sats per gram) a discharge pays one demand at: the higher of the bid in effect it names
 *  (BoundDischargeRate) and the bid recorded when that demand connected (GOLD_B §3). The wallet prices with it too. */
uint64_t DischargePriceAt(uint32_t nHouseID, uint64_t nBid, uint32_t nDemandHeight);
/** Record the bid a demand at nHeight is priced at (once per house and height): the bid in effect at nHeight; from the
 *  gold and USD switch, the highest bid in effect over the demand's window (HouseBidWindowHigh, D-2026-12-23-9), so a
 *  cut posted just before an in-flight demand confirms doesn't price it. */
void RecordDemandBid(CUnitsView& units, uint32_t nHouseID, uint32_t nHeight);
/** Draft 4 H (D-2026-12-23-3): the USD bid (cents per gram) recorded when a USD-choice demand of the house connected
 *  at nDemandHeight, 0 if none recorded; and its record, written once per house and height by such a demand (the USD
 *  series' window high, D-2026-12-23-9, as RecordDemandBid). */
uint64_t DemandUsdBidForChecks(ReadView v, uint32_t nHouseID, uint32_t nDemandHeight);
void RecordDemandUsdBid(CUnitsView& units, uint32_t nHouseID, uint32_t nHeight);
struct DemandTokenChoice;
struct CIssuedToken;
/** Draft 4 A (D-2026-12-23-3): may a demand on the house at block nHeight carry this token choice? Every id a native
 *  charter entry of the house, live at the block's start and added at least DEMAND_CHOICE_CHARTER_AGE_SECS before it
 *  (chain-clock monotone time, the clock nAddedTime is in), whose token is of the choice's kind; and for a USD choice, the
 *  house's USD bid in effect at nHeight. Every read as of the block's start (draft 4 J), so where the demand sits in its
 *  block can't change the verdict. On false strReject is "token" (not such an entry), "young" (added too recently) or
 *  "no-usd-rate". */
bool DemandChoiceAllowedForChecks(ReadView v, uint32_t nHouseID, const DemandTokenChoice& choice, int nHeight,
                                  std::string& strReject);
/** A token's record (a discharge's and a demand's choice read it at BlockStart, draft 4 J). */
bool IssuedTokenForChecks(ReadView v, const uint256& tokenID, CIssuedToken& token);
/** The frozen units a FREEZE / UNFREEZE record sets on a coin (a discharge reads it at BlockStart, draft 4 A: delivered
 *  units are unfrozen at the parent block). False: no record, so the coin's own annex figure stands. */
bool IssuedFrozenForChecks(ReadView v, const uint256& txid, uint32_t n, uint64_t& nFrozen);
class CTransaction;
class COutPoint;
class Coin;
/** What a discharge's entries have read of each token record, by id, for one op: the record is read as of the block's
 *  start, so a later entry naming the token finds what the first one did. */
struct DischargeTokenSeen {
    bool fFound = false;
    uint8_t nKind = 0;
    uint32_t nIssuerHouseID = 0;
};
typedef std::map<uint256, DischargeTokenSeen> DischargeTokenCache;
/** Draft 4 A, B, G and H (D-2026-12-23-3): the tokens a discharge that restates choices delivers to one entry, at that
 *  entry's payout output nOut, for its demand on house nHouseID made at nDemandHeight with `choice` (unset: the demand
 *  named none). An annex entry there must be a token the holder named, of the named kind, not the house's own, and
 *  delivered within DEMAND_CHOICE_TOKEN_CLOCK_BLOCKS clock blocks of the demand. nTokenMg is its value in mg: gold, its
 *  units; USD, floor(cents x 1000 / the USD bid recorded at the demand), 0 with none recorded. No annex entry there:
 *  true, nTokenMg 0. The token record is read as of the block's start (draft 4 J), once an op with pCache (the op's
 *  entries share it). On false strReject is "token-not-chosen", "token-own" or "token-late". */
bool DischargeTokenValueForChecks(const CTransaction& tx, uint32_t nOut, uint32_t nHouseID, const DemandTokenChoice& choice,
                                  uint32_t nDemandHeight, int nHeight, uint64_t& nTokenMg, std::string& strReject,
                                  DischargeTokenCache* pCache = nullptr);
/** Draft 4 A: is every issued-token coin the discharge spends unfrozen as of the block's start (its FREEZE / UNFREEZE
 *  record, else its own annex figure)? In the payment itself ConnectIssuedTx's frozen flow keeps it so: a discharge's
 *  annex carries nothing frozen (CheckIssuedShape). */
bool DischargeTokenInputsUnfrozenForChecks(const CTransaction& tx,
                                           const std::function<bool(const COutPoint&, Coin&)>& fnGetCoin);
/** Has the house posted its rate within nMaxAgeSecs of the chain's monotone time (issuing needs a fresh rate)? */
bool HouseRateFreshForChecks(ReadView v, uint32_t nHouseID, int nHeight, int64_t nMaxAgeSecs);
/** The house's rate record (its last POST: height, chain-clock time), or false when it has never posted. */
bool HouseRateRecordForChecks(ReadView v, uint32_t nHouseID, CHouseRate& rate, uint8_t nSeries = RATE_SERIES_ECX);
/** The house's charter (every entry, including those past their removal time not yet pruned). */
bool HouseCharterForChecks(ReadView v, uint32_t nHouseID, CHouseCharter& charter);
/** The house's vault display (D-2026-12-23-3), or false when it lists none. */
bool HouseVaultForChecks(ReadView v, uint32_t nHouseID, CHouseVault& vault);
/** The entries the house removed from its vault display, oldest removal first (gethousevault include_removed). */
std::vector<CHouseVaultRemoved> HouseVaultRemovedForChecks(ReadView v, uint32_t nHouseID);
/** Unit tests only: when non-zero, every house's rate (and every window's maximum) is this bid and ask. */
extern uint64_t g_nHouseRateTestOverride;
/** The clock in clock blocks (600 s of active time) at a block height, in view v: the record of height - 1, since a
 *  block is judged on its parent's clock (the chain clock advances after a block's transactions); past the scope's tip,
 *  the tip's clock plus one clock block per block beyond it. Plain heights on regtest
 *  (Consensus::Params::fClockIsHeight) and while g_fClockIsHeightForTests is set. House.h's g_fnClockAt is it at SoFar.
 *  Unknown (recorded) where a past record is missing; past the tip with no chain clock at all (before the first block),
 *  0. Memoized per OpMemoScope (intact values only). */
FB_NODISCARD Readout<int64_t> ClockBlocksForChecks(ReadView v, int nHeight);
/** The clock records ClockBlocksForChecks has read from a units view (tests): a value it found in its memo (one per
 *  OpMemoScope, keyed on the view the read goes through and the height) is not counted. */
uint64_t ClockRecordReadsForTest();
/** Unit tests only: windows count plain heights (the fixture sets it; the clock tests clear it). */
extern bool g_fClockIsHeightForTests;

#endif // BITCOIN_HOUSERATE_H
