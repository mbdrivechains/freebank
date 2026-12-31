// Copyright (c) 2026 The FreeBank developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_CONSENSUS_ARITH_H
#define BITCOIN_CONSENSUS_ARITH_H

#include <amount.h>

// The credit ops' amount primitives: one ceiling, one clamp, one signed range and one checked subtraction, so a site
// doesn't write its own. Each is used only at a site a change names; the existing helpers (MgToSats and the rest) stay.

/** n / d, rounded up. d > 0. */
inline unsigned __int128 DivUp(unsigned __int128 n, unsigned __int128 d) { return n / d + (n % d != 0); }

/** n held to MAX_MONEY. */
inline CAmount ClampMoney(unsigned __int128 n) { return n > (unsigned __int128)MAX_MONEY ? MAX_MONEY : (CAmount)n; }

/** -MAX_MONEY <= n <= MAX_MONEY. MoneyRange(std::abs(n)) says the same for every n but INT64_MIN, whose abs is
 *  undefined. */
inline bool MoneyRangeSigned(CAmount n) { return n >= -MAX_MONEY && n <= MAX_MONEY; }

/** out = a - b, unless b > a: then false, and out is untouched. */
inline bool SubNoUnderflow(unsigned __int128 a, unsigned __int128 b, unsigned __int128& out)
{
    if (a < b)
        return false;
    out = a - b;
    return true;
}

#endif // BITCOIN_CONSENSUS_ARITH_H
