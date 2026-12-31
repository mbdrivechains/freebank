// Copyright (c) 2017 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_RPC_BLOCKCHAIN_H
#define BITCOIN_RPC_BLOCKCHAIN_H

#include <amount.h>

#include <stdint.h>
#include <string>
#include <utility>
#include <vector>

class CBlock;
class CHouse;
class CBlockIndex;
class CTransaction;
class CTxUndo;
class UniValue;
class uint256;
struct CSwapRecord;

static constexpr int NUM_GETBLOCKSTATS_PERCENTILES = 5;

/** Callback for when block tip changed. */
void RPCNotifyBlockChange(bool ibd, const CBlockIndex *);

/** Block description to JSON */
UniValue blockToJSON(const CBlock& block, const CBlockIndex* blockindex, bool txDetails = false);

/** Mempool information to JSON */
UniValue mempoolInfoToJSON();

/** Mempool to JSON */
UniValue mempoolToJSON(bool fVerbose = false);

/** Block header to JSON */
UniValue blockheaderToJSON(const CBlockIndex* blockindex);

/** A gold swap's record (houserate.h) as getswap and listswaps show it; activeNow is the chain's active time at the
 *  tip, or null without a clock. */
UniValue SwapRecordToJSON(const uint256& hashLock, const CSwapRecord& r, const UniValue& activeNow);

/** Past this many coins on one of a house's escrow lists, gethouse and the house ops its wallet builds warn it to merge
 *  (HouseEscrowListWarning): from the family rules' switch an add to a full list (HOUSE_ESCROW_LIST_MAX) is refused. */
static const uint64_t HOUSE_ESCROW_LIST_WARN = 15000;

/** For each of house's escrow lists past HOUSE_ESCROW_LIST_WARN coins: its length and the merge that shortens it. ""
 *  when neither is. */
std::string HouseEscrowListWarning(const CHouse& house);

/** Used by getblockstats to get feerates at different percentiles by weight */
void CalculatePercentilesByWeight(CAmount result[NUM_GETBLOCKSTATS_PERCENTILES], std::vector<std::pair<CAmount, int64_t>>& scores, int64_t total_weight);

/** Fee of a non-coinbase tx from its undo record (sum of spent prevouts minus
 *  sum of outputs). False, never an assert, on a vin/undo size mismatch or an
 *  out-of-MoneyRange sum. */
bool TxFeeFromUndo(const CTransaction& tx, const CTxUndo& txundo, CAmount& fee);

#endif

