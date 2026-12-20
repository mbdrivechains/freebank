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
                         CHouse& houseOut, bool fMempool = false,
                         size_t* pnPinnedPayouts = nullptr);   // the leading outputs consensus pins (MP1-13)
bool CheckHouseMemberOperation(const CTransaction& tx, CValidationState& state, int nHeight,
                                      const std::function<bool(uint32_t, CHouse&)>& fnGetHouse,
                                      const std::function<bool(uint32_t, const uint160&, CHouseMember&)>& fnGetMember,
                                      const std::function<uint32_t(uint32_t)>& fnGetCount,
                                      HouseMemberEffects& effOut, bool fMempool = false);
bool CheckNoteOperation(const CTransaction& tx, CValidationState& state, int nHeight, uint64_t nNoteUnitsIn,
                        const std::function<bool(uint32_t, CHouse&)>& fnGetHouse,
                        const std::function<bool(const COutPoint&, Coin&)>& fnGetCoin,
                        const std::function<bool(const COutPoint&, Coin&)>& fnGetProofCoin,
                        const std::function<bool(uint32_t, uint256&)>& fnGetBlockHash,
                        CHouse& houseOut, bool& fHouseChanged, bool fMempool = false);
bool CheckTokenOperation(const CTransaction& tx, CValidationState& state, int nHeight,
                         const std::function<bool(uint32_t, CHouse&)>& fnGetHouse,
                         const std::function<bool(const COutPoint&, Coin&)>& fnGetCoin,
                         const TokenView& view, TokenEffects& eff,
                         CHouse& houseOut, bool& fHouseChanged, bool fMempool = false,
                         const std::vector<CPubKey>* pvClaimY = nullptr,   // ATMP's budgeted Ys
                         bool fSkipStateFree = false);   // the sweep: only what the chain can change (MP2-5)
bool CheckDepositOperation(const CTransaction& tx, CValidationState& state, int nHeight,
                           const std::function<bool(uint32_t, CHouse&)>& fnGetHouse,
                           const std::function<bool(const COutPoint&, Coin&)>& fnGetCoin,
                           CHouse& houseOut, bool& fHouseChanged, bool fMempool = false);
bool CheckPoolOperation(const CTransaction& tx, CValidationState& state, int nHeight,
                        const std::function<bool(uint32_t, CPool&)>& fnGetPool,
                        const std::function<bool(uint32_t, CHouse&)>& fnGetHouse,
                        CPool& poolOut, CHouse& houseOut, bool& fHouseChanged, bool& fPoolRetired, bool fMempool = false);
bool CheckSettleTx(const CTransaction& tx, CValidationState& state, int nHeight,
                          const std::function<bool(uint32_t, CHouse&)>& fnGetHouse,
                          std::vector<CHouse>& vHousesOut, bool fMempool = false);
bool CheckBillOperation(const CTransaction& tx, CValidationState& state, int nHeight, const CAmount& nTxFee,
                        const std::function<bool(uint32_t, CBill&)>& fnGetBill,
                        const std::function<bool(const uint256&)>& fnHaveBillHash,
                        const std::function<bool(uint32_t, CHouse&)>& fnGetHouse,
                        const std::function<bool(const COutPoint&, Coin&)>& fnGetProofCoin,
                        const std::function<bool(uint32_t, uint256&)>& fnGetBlockHash,
                        CBill& billOut, CHouse& houseOut, bool& fHouseChanged, bool fMempool = false);
bool VerifyHouseApprovers(const CHouse& house, const std::vector<uint32_t>& vIndex,
                                 const std::vector<std::vector<unsigned char>>& vSig,
                                 const uint256& sighash, uint32_t nRequired,
                                 CValidationState& state, const char* reject);

// Helpers called from more than one of these files.
uint64_t CapitalCapUnits(const CHouse& house, int nHeight);
uint64_t TillCapUnits(const CHouse& house, int nHeight, CAmount amountTillSats);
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
    CAmount& amountOut, CValidationState& state, const std::string& prefix, bool fMempool);
bool HouseIssueFitsMoneyRange(const CHouse& house, uint64_t nIssue, int nHeight);
bool InsolvencySwapsSettled(const CHouse& house, int nHeight);
/** fMempool: at admission, the whole snapshot (every field it sets, or its refusal) comes from a cache per (house, tip,
 *  HouseDB write generation, height), for a record read from HouseDB with nothing staged. */
bool MaterializeInsolvency(CHouse& house, int nHeight,
                                  const std::function<bool(const COutPoint&, Coin&)>& fnGetCoin, bool fMempool = false);
/** D-2026-12-02-1, D-2026-12-02-2: list tx's escrow change output vout[nOut] on the house's change list,
 *  refusing (bad-escrow-change-zero) one that carries no value. Every op with an escrow change output lists it through
 *  here (note CLAIM, SWAP_CLAIM, deposit CLAIM, the token COLLECT, the brassage REDEEM's spread), so a future op can't
 *  miss the rule. */
bool ListEscrowChange(CHouse& house, const CTransaction& tx, uint32_t nOut, CValidationState& state);

/** Does tx spend every live escrow coin the house lists (pledges, change, reserve lock), and (fRefuseUnlisted,
 *  CLOSE) is every escrow coin it spends listed? The tx's own inputs are checked first (O(inputs)); the lists are then
 *  walked lazily, stopping at the first live coin tx leaves unspent. strReject: "unlisted-escrow" or "incomplete" on
 *  false; amountLive: the live coins' sum on true. */
bool HouseTxSpendsEveryLiveEscrow(const CHouse& house, const CTransaction& tx,
                                  const std::function<bool(const COutPoint&, Coin&)>& fnGetCoin,
                                  CAmount& amountLive, std::string& strReject, bool fRefuseUnlisted,
                                  bool fMempool = false);
TokenView ConfirmedTokenView();
bool TipCoin(const COutPoint& out, Coin& coin);
bool CheckMembersOnlyOutputs(const CTransaction& tx, CValidationState& state, int nHeight, const CHouse& house,
                                    MembersOnlyMove move, const std::vector<unsigned char>* pvchSpender);
bool HouseAtBlockStart(uint32_t nID, CHouse& house, const std::function<bool(uint32_t, CHouse&)>& fnGetHouse);
bool PoolCreateRecord(const CTransaction& tx, const PoolCreate& create, int nHeight, CPool& poolOut);

#endif // BITCOIN_VALIDATION_CREDIT_H
