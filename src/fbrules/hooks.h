// Copyright (c) 2026 The FreeBank developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
//
// fbrules: the node's functions the rules program calls, defined in validation.cpp. Declared here, not in validation.h,
// so only src/fbrules sees them. The hooks themselves (ProofsHeaders, ProofsL1List) are in chain.h and bmmcache.h.
#ifndef FREEBANK_FBRULES_HOOKS_H
#define FREEBANK_FBRULES_HOOKS_H

#include <stdint.h>

class CBlock;
class CBlockHeader;
class CBlockIndex;
class CChainParams;
class CCoinsViewCache;
class CValidationState;
namespace Consensus { struct Params; }

bool ContextualCheckBlockHeader(const CBlockHeader& block, CValidationState& state, const CChainParams& params,
                                const CBlockIndex* pindexPrev, int64_t nAdjustedTime);
bool ContextualCheckBlock(const CBlock& block, CValidationState& state, const Consensus::Params& consensusParams,
                          const CBlockIndex* pindexPrev);
/** ConnectBlock as the node runs it for a block it connects, into view. Asserts the program's hooks are set. */
bool ConnectBlockForRules(const CBlock& block, CValidationState& state, CBlockIndex* pindex, CCoinsViewCache& view,
                          const CChainParams& chainparams);

#endif // FREEBANK_FBRULES_HOOKS_H
