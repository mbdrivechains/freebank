// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2017 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_VALIDATION_CREDIT_H
#define BITCOIN_VALIDATION_CREDIT_H

// Internal to validation.cpp and validation_<family>.cpp (D-2026-11-29-1): the
// declarations they share. Each includes it after validation.cpp's own include list, which supplies the types.

/** The house rate a payload names, checked against the chain (D-2026-11-07-1; GOLD_B.md §1, §3). BID = the house's
 *  bid in effect at nHeight (what its notes and deposits pay, and brassage); ASK30 = its highest ask of the last 30
 *  days (what bills repay at); ASK90 = its highest ask of the last 90 days (BoundHouseRate reads it; no op names it).
 *  A mismatch is honest (the house posted between signing and mining): no ban. */
enum class HouseRateKind { BID, ASK30, ASK90 };
/** ISSUE = MINT, DISCOUNT, ORIGINATE; PASS_ON = TRANSFER, deposit TRANSFER, a plain DEMAND's re-issue. They differ
 * only for a redeem-only house. */
enum class MembersOnlyMove { ISSUE, PASS_ON };
bool CheckHouseOperation(const CTransaction& tx, CValidationState& state, int nHeight,
                         const std::function<bool(uint32_t, CHouse&)>& fnGetHouse,
                         const std::function<bool(const uint256&)>& fnHaveHouseHash,
                         const std::function<bool(const std::string&)>& fnHaveClassID,
                         const std::function<bool(const COutPoint&, Coin&)>& fnGetProofCoin,
                         const std::function<bool(uint32_t, uint256&)>& fnGetBlockHash,
                         CHouse& houseOut, OpPath path,
                         size_t* pnPinnedPayouts = nullptr);   // the leading outputs consensus pins (MP1-13)
/** A REGISTER's identity: its declared house id and its class id must both be free in the tip's house tree (read
 *  through the caller's resolvers). One function judges both paths: CheckHouseOperation calls it, and ATMP calls it
 *  before the fee floors and any script (rulea_ban.md 3.1.4). Scored as the checker scores it; on the mempool's paths
 *  the caller's MempoolRefusalScoresZero makes it 0. */
bool CheckHouseRegisterIdentity(const HouseRegister& reg, uint8_t nFlags, CValidationState& state,
                                const std::function<bool(const uint256&)>& fnHaveHouseHash,
                                const std::function<bool(const std::string&)>& fnHaveClassID);
bool CheckHouseMemberOperation(const CTransaction& tx, CValidationState& state, int nHeight,
                                      const std::function<bool(uint32_t, CHouse&)>& fnGetHouse,
                                      const std::function<bool(uint32_t, const uint160&, CHouseMember&)>& fnGetMember,
                                      const std::function<uint32_t(uint32_t)>& fnGetCount,
                                      HouseMemberEffects& effOut, OpPath path);
// fnGetHouseHeader: the same house as fnGetHouse, its header alone (the checks that read no partner); each form without
// it reads the header through fnGetHouse (HouseHeaderVia).
bool CheckNoteOperation(const CTransaction& tx, CValidationState& state, int nHeight, uint64_t nNoteUnitsIn,
                        const std::function<bool(uint32_t, CHouse&)>& fnGetHouse,
                        const std::function<bool(uint32_t, CHouseHeader&)>& fnGetHouseHeader,
                        const std::function<bool(const COutPoint&, Coin&)>& fnGetCoin,
                        const std::function<bool(const COutPoint&, Coin&)>& fnGetProofCoin,
                        const std::function<bool(uint32_t, uint256&)>& fnGetBlockHash,
                        CHouse& houseOut, bool& fHouseChanged, OpPath path);
bool CheckNoteOperation(const CTransaction& tx, CValidationState& state, int nHeight, uint64_t nNoteUnitsIn,
                        const std::function<bool(uint32_t, CHouse&)>& fnGetHouse,
                        const std::function<bool(const COutPoint&, Coin&)>& fnGetCoin,
                        const std::function<bool(const COutPoint&, Coin&)>& fnGetProofCoin,
                        const std::function<bool(uint32_t, uint256&)>& fnGetBlockHash,
                        CHouse& houseOut, bool& fHouseChanged, OpPath path);
bool CheckTokenOperation(const CTransaction& tx, CValidationState& state, int nHeight,
                         const std::function<bool(uint32_t, CHouse&)>& fnGetHouse,
                         const std::function<bool(uint32_t, CHouseHeader&)>& fnGetHouseHeader,
                         const std::function<bool(const COutPoint&, Coin&)>& fnGetCoin,
                         const TokenView& view, TokenEffects& eff,
                         CHouse& houseOut, bool& fHouseChanged, OpPath path,   // SWEEP: only what the chain can change
                         const std::vector<CPubKey>* pvClaimY = nullptr,   // ATMP's budgeted Ys
                         TokenKeysetMemo* pKeysets = nullptr,   // ATMP and the sweep
                         size_t* pnPinnedPayouts = nullptr);   // a COLLECT's pinned outputs (policy's dust rule)
bool CheckTokenOperation(const CTransaction& tx, CValidationState& state, int nHeight,
                         const std::function<bool(uint32_t, CHouse&)>& fnGetHouse,
                         const std::function<bool(const COutPoint&, Coin&)>& fnGetCoin,
                         const TokenView& view, TokenEffects& eff,
                         CHouse& houseOut, bool& fHouseChanged, OpPath path,   // SWEEP: only what the chain can change
                         const std::vector<CPubKey>* pvClaimY = nullptr,   // ATMP's budgeted Ys
                         TokenKeysetMemo* pKeysets = nullptr,   // ATMP and the sweep
                         size_t* pnPinnedPayouts = nullptr);   // a COLLECT's pinned outputs (policy's dust rule)
bool CheckDepositOperation(const CTransaction& tx, CValidationState& state, int nHeight,
                           const std::function<bool(uint32_t, CHouse&)>& fnGetHouse,
                           const std::function<bool(uint32_t, CHouseHeader&)>& fnGetHouseHeader,
                           const std::function<bool(const COutPoint&, Coin&)>& fnGetCoin,
                           CHouse& houseOut, bool& fHouseChanged, OpPath path);
bool CheckDepositOperation(const CTransaction& tx, CValidationState& state, int nHeight,
                           const std::function<bool(uint32_t, CHouse&)>& fnGetHouse,
                           const std::function<bool(const COutPoint&, Coin&)>& fnGetCoin,
                           CHouse& houseOut, bool& fHouseChanged, OpPath path);
bool CheckPoolOperation(const CTransaction& tx, CValidationState& state, int nHeight,
                        const std::function<bool(uint32_t, CPool&)>& fnGetPool,
                        const std::function<bool(uint32_t, CHouse&)>& fnGetHouse,
                        CPool& poolOut, CHouse& houseOut, bool& fHouseChanged, bool& fPoolRetired, OpPath path);
bool CheckSettleTx(const CTransaction& tx, CValidationState& state, int nHeight,
                          const std::function<bool(uint32_t, CHouse&)>& fnGetHouse,
                          std::vector<CHouse>& vHousesOut, OpPath path);
bool CheckBillOperation(const CTransaction& tx, CValidationState& state, int nHeight, const CAmount& nTxFee,
                        const std::function<bool(uint32_t, CBill&)>& fnGetBill,
                        const std::function<bool(const uint256&)>& fnHaveBillHash,
                        const std::function<bool(uint32_t, CHouse&)>& fnGetHouse,
                        const std::function<bool(uint32_t, CHouseHeader&)>& fnGetHouseHeader,
                        const std::function<bool(const COutPoint&, Coin&)>& fnGetProofCoin,
                        const std::function<bool(uint32_t, uint256&)>& fnGetBlockHash,
                        CBill& billOut, CHouse& houseOut, bool& fHouseChanged, OpPath path);
bool CheckBillOperation(const CTransaction& tx, CValidationState& state, int nHeight, const CAmount& nTxFee,
                        const std::function<bool(uint32_t, CBill&)>& fnGetBill,
                        const std::function<bool(const uint256&)>& fnHaveBillHash,
                        const std::function<bool(uint32_t, CHouse&)>& fnGetHouse,
                        const std::function<bool(const COutPoint&, Coin&)>& fnGetProofCoin,
                        const std::function<bool(uint32_t, uint256&)>& fnGetBlockHash,
                        CBill& billOut, CHouse& houseOut, bool& fHouseChanged, OpPath path);
/** The approval expiry a WINDDOWN, RELEASE, DEFER, expelling EXIT or bill ISSUE carries (nExpiryHeight; 0 = none),
 *  at block nHeight: nullptr if it may confirm, else the refusal's tail, which the caller puts after its
 *  "bad-<family>-<op>-" (DoS 100; 0 on the mempool path). Below the family rules' switch a present expiry is
 *  "trailer-early" (a tx built for the switch, landing below it after a reorg: valid again at the switch). From the
 *  switch: "no-expiry" (none), "expired" (nHeight past it) or "expiry-far" (more than CREDIT_APPROVAL_MAX_BLOCKS
 *  ahead). */
const char* ApprovalExpiryRefusal(uint32_t nExpiryHeight, int nHeight);
bool VerifyHouseApprovers(const CHouse& house, const std::vector<uint32_t>& vIndex,
                                 const std::vector<std::vector<unsigned char>>& vSig,
                                 const uint256& sighash, uint32_t nRequired,
                                 CValidationState& state, const char* reject);

// Helpers called from more than one of these files.
uint64_t CapitalCapUnits(const CHouse& house, int nHeight);
uint64_t TillCapUnits(const CHouse& house, int nHeight, CAmount amountTillSats, const HouseTillTokens* pvTokens = nullptr);
bool BoundHouseRate(uint32_t nHouseID, uint64_t nRateNamed, int nHeight, HouseRateKind kind,
                           CValidationState& state, const std::string& strPrefix, uint64_t& nSatsPerGram,
                           int nAnchorHeight = 0, bool fBidFloor = false);
bool BoundDischargeRate(uint32_t nHouseID, uint64_t nRateNamed, int nHeight, CValidationState& state,
                        const std::string& strPrefix, uint64_t& nBidOut);
CAmount MgToSats(uint64_t nMg, uint64_t nSatsPerGram);
bool VerifyReserveProofs(const uint256& houseID, uint32_t nAsOfHeight,
    const std::vector<AttestProof>& vProofs, const std::vector<CTxIn>& vin, int nHeight,
    const std::function<bool(const COutPoint&, Coin&)>& fnGetProofCoin,
    const std::function<bool(uint32_t, uint256&)>& fnGetBlockHash,
    CAmount& amountOut, CValidationState& state, const std::string& prefix, OpPath path,
    HouseTillTokens* pvTokensOut = nullptr, uint32_t nHouseID = 0);
bool HouseIssueFitsMoneyRange(const CHouse& house, uint64_t nIssue, int nHeight);
/** May the first waterfall op take the snapshot yet? The house's pending swap units read, then
 *  HouseSwapsSettledGiven (house_clock.h) on the op's clock. */
FB_NODISCARD Readout<bool> HouseSwapsSettled(const HouseClock& clock, const CHouse& house);
/** ClockActiveOfBlockForChecks at SoFar, as house_clock.h's ActiveOfBlockFn takes it: the clock records are written
 *  only at a block's end, so so far is the block start (readview.h (e)). */
FB_NODISCARD Readout<int64_t> ClockActiveOfBlockSoFar(uint32_t nHeight);
/** On the pool's paths (ATMP, the sweep), the whole snapshot (every field it sets, or its refusal) comes from a cache per (house, tip,
 *  HouseDB write generation, height), for a record read from HouseDB with nothing staged. clock: the op's clock, made
 *  from house at nHeight before the snapshot's writes (its E and the episode start are read from it). */
bool MaterializeInsolvency(CHouse& house, const HouseClock& clock, int nHeight,
                           const std::function<bool(const COutPoint&, Coin&)>& fnGetCoin, OpPath path);
/** The same with a clock made here (the tests' and the wallet's form). */
bool MaterializeInsolvency(CHouse& house, int nHeight,
                                  const std::function<bool(const COutPoint&, Coin&)>& fnGetCoin, OpPath path);
/** The house's escrow lists after tx, by its row's escrow bits (OpRule::escrow; gateway docs/freebank/fr1/optable.md
 *  3.3a): ESC_PRUNE drops the coins tx spends from CHANGE, and from RESERVE too from the family rules' switch; then
 *  every output the taggers tag house escrow (FamilyOutputTags) joins CHANGE (ESC_ADD_CHANGE) or RESERVE
 *  (ESC_ADD_RESERVE). An added coin must carry value: "bad-escrow-change-zero", and from the switch
 *  "bad-escrow-reserve-zero" (D-2026-12-02-1, D-2026-12-02-2). From the switch a list holds at most
 *  HOUSE_ESCROW_LIST_MAX coins: "bad-escrow-list-full". Every op that lists an escrow coin lists it here, so a future
 *  op can't miss the rule. */
bool ApplyEscrowLists(CHouse& house, const CTransaction& tx, int nHeight, CValidationState& state);
/** A receipt leaves the house's deposit book (WITHDRAW, DISCHARGE, CLAIM): its principal and its clock-weighted
 *  maturity come off, or the op is refused under pszReject (its "bad-deposit-<op>-book-underflow", DoS 100) with the
 *  book untouched. Each caller checks the principal first under its own reason. ORIGINATE is the one add and the
 *  three exits take off what it added, so the weight can't fall short either; it is checked anyway, as the loan book's
 *  exit is (validation_bill.cpp), since a wrap would corrupt the book silently. */
bool DepositBookExit(CHouse& house, const Coin& receipt, CValidationState& state, const char* pszReject);
/** DepositBookExit's core: nPrincipal and the weight nPrincipal x nClockMaturity leave the deposit book together, or
 *  the op is refused under pszReject (DoS 100) with the book untouched. DepositBookExit takes a receipt's clock maturity
 *  from its coin; a failed-house claim's COLLECT, the one fixed at its registration (CFailedClaim::nWeight). */
bool DepositBookExitWeighed(CHouse& house, uint64_t nPrincipal, uint64_t nClockMaturity, CValidationState& state,
                            const char* pszReject);

/** Does tx spend every live escrow coin the house lists (pledges, change, reserve lock), and (fRefuseUnlisted,
 *  CLOSE) is every escrow coin it spends listed? The tx's own inputs are checked first (O(inputs)); the lists are then
 *  walked lazily, stopping at the first live coin tx leaves unspent. strReject: "unlisted-escrow" or "incomplete" on
 *  false; amountLive: the live coins' sum on true. fListsOnly (WINDDOWN): the two lists alone, no pledge (a pledge
 *  input is unlisted). */
bool HouseTxSpendsEveryLiveEscrow(const CHouse& house, const CTransaction& tx,
                                  const std::function<bool(const COutPoint&, Coin&)>& fnGetCoin,
                                  CAmount& amountLive, std::string& strReject, bool fRefuseUnlisted,
                                  OpPath path, bool fListsOnly = false);
TokenView ConfirmedTokenView();
bool TipCoin(const COutPoint& out, Coin& coin);
bool CheckMembersOnlyOutputs(const CTransaction& tx, CValidationState& state, int nHeight, const CHouseHeader& house,
                                    MembersOnlyMove move, const std::vector<unsigned char>* pvchSpender);
bool PoolCreateRecord(const CTransaction& tx, const PoolCreate& create, int nHeight, CPool& poolOut);

#endif // BITCOIN_VALIDATION_CREDIT_H
