// Copyright (c) 2026 The FreeBank developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_READVIEW_H
#define BITCOIN_READVIEW_H

#include <functional>
#include <stdint.h>

class CHouse;
struct CHouseHeader;
class CUnitsDB;
class CUnitsView;

/** Which state a check reads. Inside a block a check can read the units and house state two ways:
 *  - BlockStart: as of the block's start, the side DBs, which a block writes only at its end;
 *  - SoFar: with the effects of the block's earlier transactions.
 *  In the mempool both are the tip the checks run against; outside any scope (miner, RPC, wallet), the DB at the tip.
 *  No default anywhere: every reader says which.
 *
 *  Who takes it. A reader whose body is one units read (houserate.h's *ForChecks readers through WithUnits, and
 *  HouseDemandInterestForChecks) takes the view as its first argument; so does ReadHouse. A reader built from other
 *  readers names each inner read's view itself, because several mix views: HouseCapitalForChecks,
 *  HouseTillMgForChecks, HouseEscrowMgForChecks, DischargeTokenValueForChecks, DischargeTokenInputsUnfrozenForChecks,
 *  DischargePriceAt.
 *
 *  The block-start reads: the swap totals (HousePendingSwapUnitsForChecks, HouseLiveShortfallMgForChecks), a
 *  discharge's house key (HouseRateKeyForChecks), a demand's token choice (DemandChoiceAllowedForChecks), a token's
 *  record and a coin's frozen units for a discharge (IssuedTokenForChecks, IssuedFrozenForChecks), the house a
 *  slot-free reader reads (ReadHouse: a note or deposit DEMAND, a pool CREATE, SWAP_PAY's insolvency check, a bill's
 *  reference house, a pledge MERGE's pledge lists, parts and tranches), a CHARTER's native-token reads and a MINT's
 *  supply cap.
 *
 *  The so-far reads a transaction in the same block could write, each with the reason its place in the block can't
 *  change a verdict:
 *  (a) The slot rule rules out a same-block writer: the house reads of ops that take the house's slot (the bill, house,
 *      note and settle sections); SWAP's charter read (HouseCharterTokenForChecks: CHARTER and SWAP both take the
 *      house slot).
 *  (b) It counts from the next block by construction: HouseRateForChecks, HouseRateMaxForChecks,
 *      HouseRateFreshForChecks (a POST at the height itself counts from the next block), SwapBidAtDeadlineForChecks
 *      (HouseBidAtActive).
 *  (c) A same-block chain through spent coins: DemandBidForChecks and DemandUsdBidForChecks (a discharge spends its
 *      demand's coins, so it follows the demand), the swap record (SwapRecordForChecks), token pool ops through their
 *      custody coins.
 *  (d) First writer wins: SWAP's hash-used read (SwapRecordForChecks), POOL_CREATE's and CREATE's exists reads, the
 *      token-claim maps.
 *  (e) Written only at the block's end, so so far equals block start: the clock records (ChainClockForChecks,
 *      ClockActiveOfBlockForChecks, ClockBlocksForChecks, HouseRateMaxAtForChecks' anchor clock).
 *  No block check reads these (wallet and RPC only): HouseRateKeyForChecks at SoFar, the four seq readers,
 *  HouseRateRecordForChecks, HouseCharterForChecks, HouseVaultForChecks, HouseVaultRemovedForChecks,
 *  HouseDemandInterestForChecks.
 *  One so-far read does depend on tx order below the family switch: POOL_CREATE's freeze-key read (issued_connect.cpp
 *  ConnectIssuedTx), which a same-block key-removal ROTATE can change. Under the switch it reads the block start too,
 *  so only a token CREATEd in the same block (no block-start record) stays order-dependent. A further order-dependent
 *  read gets its own entry here; it is never switched to BlockStart without one. */
enum class ReadView { BlockStart, SoFar };

/** The views the reads above resolve to, for the scope's life: ConnectBlock opens one over the block, ATMP one over the
 *  mempool's units view. Outside any scope both views are the DB at the tip. The scope, and every read (Units), runs
 *  under cs_main: the units views are process-wide. */
class ReadViewScope
{
public:
    /** pSoFar: the units view the checks run against (the block so far, or the mempool's view of the tip).
     *  pBlockStart: ConnectBlock's view of the units DB as of the block's start; null elsewhere, where BlockStart is
     *  pSoFar (the tip is both).
     *  pfnHouseAtStart: ConnectBlock's house DB getter (the house DB is written only at the block's end); null
     *  elsewhere, where ReadHouse uses the caller's getter (ATMP reads the confirmed DB, unit tests pass their own). */
    explicit ReadViewScope(const CUnitsView* pSoFar, const CUnitsView* pBlockStart = nullptr,
                           const std::function<bool(uint32_t, CHouse&)>* pfnHouseAtStart = nullptr,
                           const std::function<bool(uint32_t, CHouseHeader&)>* pfnHouseHeaderAtStart = nullptr);
    ~ReadViewScope();
    ReadViewScope(const ReadViewScope&) = delete;
    ReadViewScope& operator=(const ReadViewScope&) = delete;
    /** The units view v reads in scope, or null outside any scope. */
    static const CUnitsView* Units(ReadView v);
    /** The units DB at the tip: what both views read outside any scope (houserate.h WithUnits). */
    static const CUnitsDB* TipDB();
private:
    const CUnitsView* pPrevSoFar;
    const CUnitsView* pPrevBlockStart;
    const std::function<bool(uint32_t, CHouse&)>* pPrevHouseAtStart;
    const std::function<bool(uint32_t, CHouseHeader&)>* pPrevHouseHeaderAtStart;
};

/** A house record in view v. SoFar: the caller's getter (the block so far, or the mempool's). BlockStart: the house DB
 *  while ConnectBlock's scope is open; elsewhere the caller's getter, which is already the block-start record there. */
bool ReadHouse(ReadView v, uint32_t nHouseID, CHouse& house, const std::function<bool(uint32_t, CHouse&)>& fnGetHouse);
/** A house's header in view v, from the same views as ReadHouse: BlockStart in ConnectBlock's scope the house DB's header
 *  (pfnHouseHeaderAtStart; with none given, the scope's full getter's header); otherwise the caller's header getter. */
bool ReadHouseHeader(ReadView v, uint32_t nHouseID, CHouseHeader& header,
                     const std::function<bool(uint32_t, CHouseHeader&)>& fnGetHeader);
/** A header getter that reads the whole house with fnGetHouse and keeps its header: the mempool's paths, whose answers
 *  stay those of the full read. */
std::function<bool(uint32_t, CHouseHeader&)> HouseHeaderVia(const std::function<bool(uint32_t, CHouse&)>& fnGetHouse);

#endif // BITCOIN_READVIEW_H
