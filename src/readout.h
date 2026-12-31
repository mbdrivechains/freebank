// Copyright (c) 2026 The FreeBank developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_READOUT_H
#define BITCOIN_READOUT_H

#include <assert.h>

/** A read whose answer may be "the record can't be read" (a damaged database): Known(v) or Unknown, nothing else.
 *
 *  - Readout<bool> is a tri-state predicate.
 *  - A record read is Readout<boost::optional<T>>: Known(none) means absent, Unknown means unreadable.
 *  - Only a source reader makes an Unknown, and only after DamageScope::Record (damage.h), so the path that owns the
 *    read decides what Unknown means there (an abort, a refusal at score 0, keeping a pooled tx...).
 *  - No operator bool, no operator T, no ==, no default constructor: a caller can't fold Unknown into a value without
 *    saying so (ValueOr, by name).
 *
 *  Every function that returns a Readout is FB_NODISCARD. C++11 (configure.ac): no [[nodiscard]] spelling before 17. */
#if __cplusplus >= 201703L
#  define FB_NODISCARD [[nodiscard]]
#else
#  define FB_NODISCARD __attribute__((warn_unused_result))
#endif

template <typename T>
class Readout
{
public:
    static Readout Known(const T& v) { return Readout(true, v); }
    /** Only a source reader makes one, after DamageScope::Record(). */
    static Readout Unknown() { return Readout(false, T()); }

    bool IsKnown() const { return fKnown; }
    /** The value; asserts IsKnown(). */
    const T& Value() const
    {
        assert(fKnown);
        return value;
    }
    /** An explicit, visible fold: the damage is already recorded in the open scope. */
    T ValueOr(const T& fallback) const { return fKnown ? value : fallback; }

private:
    Readout(bool fKnownIn, const T& v) : fKnown(fKnownIn), value(v) {}

    bool fKnown;
    T value;
};

#endif // BITCOIN_READOUT_H
