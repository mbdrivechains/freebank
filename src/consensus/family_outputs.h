// Copyright (c) 2026 The FreeBank developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_CONSENSUS_FAMILY_OUTPUTS_H
#define BITCOIN_CONSENSUS_FAMILY_OUTPUTS_H

#include <coins.h>

#include <stdint.h>
#include <string>
#include <vector>

class CScript;
class CTransaction;

/** FreeBank's script families: each an OP_TRUE coin whose only protection is the tag consensus gives it (house, bill and
 *  pool escrow, one shape told apart by tag; note and deposit custody; token pool custody). The mutual fund has a spend
 *  rule of its own (tx_verify) and is not one of them. */
bool IsFreeBankFamilyScript(const CScript& script);

/** The tag consensus gives each output of tx: AddCoins itself, run on a scratch view, so policy and consensus share one
 *  decision (no second list to keep in step). Placeholder dense ids stand in for the ones connect assigns. */
std::vector<Coin> FamilyOutputTags(const CTransaction& tx);

/** FamilyOutputTags for the outputs at vPos only (each below tx.vout.size()), in vPos's order: the same tags, from the
 *  per-output code AddCoins runs (TaggedOutputCoins), with no work for the other outputs. */
std::vector<Coin> FamilyOutputTagsAt(const CTransaction& tx, const std::vector<uint32_t>& vPos);

/** Each script family takes its own family's tag: a note tag on an escrow script is not escrow. House, bill and pool
 *  escrow share one shape (<32-byte push> OP_DROP OP_TRUE), which any of the three escrow tags matches. */
bool FamilyTagMatches(const CScript& script, const Coin& coin);

/** The stray-output rule: every output of a family tx (v11 to v18) on a family script carries its family's tag, so no
 *  family tx leaves an untagged anyone-can-spend coin; and a mutual-fund output only where the op's row says the fund
 *  is its own (OpRule::fFundOut: house CLOSE and RECLAIM). Bytes only. Returns at once, before any tag pass, when no
 *  output is a family script. strReject is the refusal reason; the caller scores it. The mempool's form: its two halves
 *  (below) over a scratch AddCoins of tx. */
bool CheckFamilyOutputs(const CTransaction& tx, std::string& strReject);

/** The rule's first half, from the bytes alone: the fund outputs (refused first, as above), then vFamily = the indexes
 *  of the outputs on a family script, ascending (empty: nothing for the second half, and no tag pass). */
bool CheckFamilyOutputBytes(const CTransaction& tx, std::vector<uint32_t>& vFamily, std::string& strReject);

/** The rule's second half: each output in vFamily has a coin in view (AddCoins has added tx's) with its family's tag.
 *  ConnectBlock runs it on the block's own view right after the tx's coins update, so the rule reads the tags AddCoins
 *  wrote there instead of tagging the tx a second time. The tags are the same: the placeholder ids and height move no
 *  tag bit, and every op that tags house escrow passes AddCoins its live id. */
bool CheckFamilyOutputCoins(const CTransaction& tx, const std::vector<uint32_t>& vFamily, const CCoinsViewCache& view,
                            std::string& strReject);

/** How many tag passes CheckFamilyOutputs has run in this process (the cost tests read it). */
uint64_t FamilyOutputTagPasses();

/** How many times the second half has run in this process, on a scratch view or the block's (the cost tests read
 *  it). */
uint64_t FamilyOutputTagChecks();

#endif // BITCOIN_CONSENSUS_FAMILY_OUTPUTS_H
