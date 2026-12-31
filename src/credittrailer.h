// Copyright (c) 2026 The FreeBank developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_CREDITTRAILER_H
#define BITCOIN_CREDITTRAILER_H

// A credit payload's optional trailer: a field after the payload's last one, written only when set and read only when
// bytes follow, so a payload without it keeps its old bytes, its binding form and its digests. One encoding: a trailer
// that reads as unset (a zero, an empty vector) doesn't decode. Every valid payload before a trailer's rule ends at its
// last field (the family decoders need the stream empty), so a trailer was never valid there. The stream must have
// empty() (CDataStream and the binding's reader do).

#include <serialize.h>

#include <ios>
#include <stdint.h>
#include <vector>

/** A uint32 trailer: written iff non-zero; a present 0 doesn't decode. */
template <typename Stream>
void SerU32Trailer(Stream& s, uint32_t& n, CSerActionSerialize)
{
    if (n != 0)
        ::Serialize(s, n);
}
template <typename Stream>
void SerU32Trailer(Stream& s, uint32_t& n, CSerActionUnserialize)
{
    if (s.empty())
        return;
    ::Unserialize(s, n);
    if (n == 0)
        throw std::ios_base::failure("a u32 trailer of 0");
}

/** A vector trailer: written iff non-empty; a present empty vector doesn't decode. */
template <typename Stream, typename T>
void SerVectorTrailer(Stream& s, std::vector<T>& v, CSerActionSerialize)
{
    if (!v.empty())
        ::Serialize(s, v);
}
template <typename Stream, typename T>
void SerVectorTrailer(Stream& s, std::vector<T>& v, CSerActionUnserialize)
{
    if (s.empty())
        return;
    ::Unserialize(s, v);
    if (v.empty())
        throw std::ios_base::failure("an empty vector trailer");
}

#endif // BITCOIN_CREDITTRAILER_H
