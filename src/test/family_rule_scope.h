// Copyright (c) 2026 The FreeBank developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_TEST_FAMILY_RULE_SCOPE_H
#define BITCOIN_TEST_FAMILY_RULE_SCOPE_H

#include <chainparams.h>

/** -familyruleheight for one test (FAMILY_RULE_HEIGHT_NEVER: off), put back however the test ends. */
struct FamilyRuleScope {
    const int nBefore;
    explicit FamilyRuleScope(int nHeight) : nBefore(Params().GetConsensus().nFamilyRuleHeight)
    {
        UpdateFamilyRuleHeight(nHeight);
    }
    ~FamilyRuleScope() { UpdateFamilyRuleHeight(nBefore); }
    FamilyRuleScope(const FamilyRuleScope&) = delete;
    FamilyRuleScope& operator=(const FamilyRuleScope&) = delete;
};

#endif // BITCOIN_TEST_FAMILY_RULE_SCOPE_H
