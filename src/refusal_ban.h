// Copyright (c) 2026 The FreeBank developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_REFUSAL_BAN_H
#define BITCOIN_REFUSAL_BAN_H

#include <cstdint>
#include <string>
#include <utility>
#include <vector>

/** What a refusal's reason says about the peer that sent it (the ban column, refusal_ban.cpp). ScoreRefusal
 *  (validation.h) scores a refusal from its class and its path. */
enum class BanClass : uint8_t {
    BYTES,     // decided by the tx's or block's own bytes plus records no reorg of 6 or fewer blocks can change
    STATE,     // reads a record, a connect-time coin stamp that can differ by branch, the tip (a switch), the clock or
               // the pool
    L1,        // a block refused on a definite L1 answer about a fixed L1 block
    CORE10,    // Core's own 10, kept: a block or header batch whose parent we don't have
    ZERO,      // the closed block-path-0 list, each entry tagged L1-REORG, RELAY or SELF
    NODE,      // can't tell: a missing record, the node's own release switch or clock. Never scored
    HELD,      // keeps today's score though it reads state, pending the row it names
};

/** The class of a reason, matched up to its first '(' (a strprintf'd reason). fKnown is false for a reason in no list
 *  (a test's, or a script error's), which is then given as BYTES. */
BanClass RefusalBanClass(const std::string& strReason, bool& fKnown);

/** Every listed reason with its class, in list order (for the tests). */
std::vector<std::pair<const char*, BanClass>> RefusalBanEntries();

class CValidationState;

/** The one log tag a failed self-check writes, on every network (operations alerts on it): "<tag> <reason>: <detail>". */
static const char* const SELF_CHECK_TAG = "FB-SELFCHECK-FAILED";

/** A self-check of our own code failed: its postcondition, not the block (BanClass ZERO, tagged SELF). Logs
 *  "FB-SELFCHECK-FAILED <reason>: <detail>" and refuses at 0 with REJECT_INVALID. The only way a SELF check reason is
 *  issued (refusal_table_check R7). The block is marked FAILED_VALID with BLOCK_FAILED_SELF (InvalidBlockFound), so a
 *  child's header scores 0 and reconsiderblock brings it back once the check passes. */
bool RefuseSelfCheck(CValidationState& state, const std::string& strReason, const std::string& strDetail);

/** RefuseSelfCheck's log line, refusing nothing: bad-op-table-apply off regtest, where a refusal would split versions. */
void LogSelfCheck(const std::string& strReason, const std::string& strDetail);

/** The line LogSelfCheck writes (without its newline), and how many it has written (unit suite). */
std::string SelfCheckLine(const std::string& strReason, const std::string& strDetail);
uint64_t SelfCheckLinesForTest();

/** Is strReason one of the self-check reasons RefuseSelfCheck issues (not their child, bad-prevblk-selfcheck)? Only
 *  these set BLOCK_FAILED_SELF. */
bool IsSelfCheckReason(const std::string& strReason);

/** Is strReason a noclock reason (the rate, swap and charter checks' read of the chain clock)? Above height 1 their
 *  sites record the miss as damage (GetChainClockForRefusal) and ConnectBlock aborts before the block rule; one that
 *  reaches it was issued at height <= 1, where no node has a clock record yet, so every node refuses that block the
 *  same way: ScoreRefusal scores it 100. */
bool IsNoClockReason(const std::string& strReason);

/** Unit suite only: the self-check reason whose check fires on a valid block (nullptr: none). Read at each SELF site. */
bool SelfCheckFaultForTest(const char* pszReason);
void SetSelfCheckFaultForTest(const char* pszReason);

#endif // BITCOIN_REFUSAL_BAN_H
