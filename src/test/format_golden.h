// Copyright (c) 2026 The FreeBank developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// The golden-bytes tests' shared parts (format_golden_tests.cpp, wallet/test/format_golden_wallet_tests.cpp): the
// table they compare with (format_golden.inc), the value generator the records are filled with, and the comparison.

#ifndef BITCOIN_TEST_FORMAT_GOLDEN_H
#define BITCOIN_TEST_FORMAT_GOLDEN_H

#include <crypto/sha256.h>
#include <primitives/transaction.h>
#include <script/script.h>
#include <serialize.h>
#include <streams.h>
#include <tinyformat.h>
#include <uint256.h>
#include <utilstrencodings.h>

#include <cstdlib>
#include <iostream>
#include <map>
#include <set>
#include <string>
#include <type_traits>
#include <typeinfo>
#include <utility>
#include <vector>

#include <boost/test/unit_test.hpp>

namespace {

/** One row of format_golden.inc: a record's bytes as written (pszIn) and as the node writes them back after reading
 *  them (pszOut; "=" when they are the same bytes). */
struct GoldenRow {
    const char* pszTable;   // "disk", "wallet", "payload" or "blob"
    const char* pszName;    // a side-DB kind's name (sidedb_records.cpp), or "<store> <key> <type>"
    const char* pszMode;    // which instance: a version, or which conditional parts it holds
    const char* pszIn;
    const char* pszOut;
};

/** The wallet records' hash at one FEATURE_LATEST (security's ST-2): a pair is never changed, so a change to a wallet
 *  record's layout fails until FEATURE_LATEST rises and a new pair is added. */
struct GoldenWalletPair {
    int nFeature;
    const char* pszHash;
};

#include <test/format_golden.inc>

/** The stream version every golden record is written and read at. Two records write the stream's version into their
 *  bytes (CDiskBlockIndex, CKeyPool), and no reader looks at it; a fixed one keeps a client version bump from moving
 *  them. It carries no transaction flag (SERIALIZE_TRANSACTION_*). */
static const int GOLDEN_STREAM_VERSION = 1000000;
static_assert((GOLDEN_STREAM_VERSION & (SERIALIZE_TRANSACTION_NO_WITNESS | SERIALIZE_TRANSACTION_L1)) == 0,
              "the golden stream version carries no transaction flag");

template <typename T>
std::string Enc(const T& x, int nType = SER_DISK, int nVersion = GOLDEN_STREAM_VERSION)
{
    CDataStream ss(nType, nVersion);
    ss << x;
    return std::string(ss.begin(), ss.end());
}

/** Reads the whole of str as a T (a byte left over is a failure). */
template <typename T>
T Dec(const std::string& str, int nType = SER_DISK, int nVersion = GOLDEN_STREAM_VERSION)
{
    CDataStream ss(str.data(), str.data() + str.size(), nType, nVersion);
    T x;
    ss >> x;
    if (!ss.empty())
        throw std::ios_base::failure("bytes left over");
    return x;
}

/** A record's instance as the test made it. */
struct GoldenCase {
    std::string strName;
    std::string strMode;
    const std::type_info* pType;   // the value's type (a units record: the type inside the units value); null: none
    std::string strIn;             // the bytes written
    std::string strOut;            // the bytes written again after reading strIn
};

/** x written, read back and written again. */
template <typename T>
GoldenCase Record(const std::string& strName, const std::string& strMode, const T& x, int nType = SER_DISK,
                  int nVersion = GOLDEN_STREAM_VERSION)
{
    GoldenCase c{strName, strMode, &typeid(T), Enc(x, nType, nVersion), ""};
    c.strOut = Enc(Dec<T>(c.strIn, nType, nVersion), nType, nVersion);
    return c;
}

/** Bytes the node still reads but no longer writes (an older version): read, and written again as it writes today. */
template <typename T>
GoldenCase ReadOnly(const std::string& strName, const std::string& strMode, const std::string& strIn)
{
    GoldenCase c{strName, strMode, &typeid(T), strIn, ""};
    c.strOut = Enc(Dec<T>(strIn));
    return c;
}

/** The value generator: every field it fills gets the next value, so two fields never hold the same one and a field
 *  that moves takes its value with it. Each record starts its own, so a record added or changed moves no other row. */
class Gen
{
    uint64_t n = 0;

public:
    uint64_t Next() { return ++n; }
};

template <typename T>
typename std::enable_if<std::is_integral<T>::value>::type G(Gen& g, T& x)
{
    const uint64_t k = g.Next();
    if (std::is_same<T, bool>::value)
        x = true;
    else if (sizeof(T) == 1)
        x = (T)(k % 120 + 1);
    else if (sizeof(T) == 2)
        x = (T)(k * 257 % 30000 + 1);
    else
        x = (T)(k * 65537 + 3);   // positive and small enough for any amount or height check
}

inline void G(Gen& g, uint256& x)
{
    const uint64_t k = g.Next();
    for (unsigned int i = 0; i < x.size(); i++)
        x.begin()[i] = (unsigned char)(k * 16 + i);
}

inline void G(Gen& g, uint160& x)
{
    const uint64_t k = g.Next();
    for (unsigned int i = 0; i < x.size(); i++)
        x.begin()[i] = (unsigned char)(k * 16 + i);
}

inline void G(Gen& g, std::string& x) { x = strprintf("g%u", (unsigned int)g.Next()); }

inline void G(Gen& g, std::vector<unsigned char>& x)
{
    const uint64_t k = g.Next();
    x = {(unsigned char)k, (unsigned char)(k + 1), (unsigned char)(k + 2)};
}

inline void G(Gen& g, COutPoint& x)
{
    G(g, x.hash);
    G(g, x.n);
}

inline void G(Gen& g, CScript& x)
{
    const unsigned char k = (unsigned char)g.Next();
    x = CScript() << OP_RETURN << std::vector<unsigned char>{k, (unsigned char)(k + 1)};
}

/** A plain transaction: one input, one output, no FreeBank op (its version, 2, carries none). */
inline void G(Gen& g, CMutableTransaction& tx)
{
    tx.nVersion = 2;
    tx.vin.resize(1);
    G(g, tx.vin[0].prevout);
    G(g, tx.vin[0].scriptSig);
    G(g, tx.vin[0].nSequence);
    tx.vout.resize(1);
    G(g, tx.vout[0].nValue);
    G(g, tx.vout[0].scriptPubKey);
    G(g, tx.nLockTime);
}

template <typename A, typename B>
void G(Gen& g, std::pair<A, B>& x)
{
    G(g, x.first);
    G(g, x.second);
}

/** Two elements, so a list's length and each element's layout both show. */
template <typename T>
void G(Gen& g, std::vector<T>& x)
{
    x.resize(2);
    for (T& e : x)
        G(g, e);
}

inline std::string GoldenHex(const std::string& str) { return HexStr(str.begin(), str.end()); }

/** The hash of a table's rows as format_golden.inc holds them (name, mode, the bytes in hex and the bytes written back,
 *  or "="), in (name, mode) order, so it can be worked out from the file alone. */
inline std::string GoldenHash(const std::vector<GoldenCase>& vCase)
{
    std::map<std::pair<std::string, std::string>, std::pair<std::string, std::string>> mapRow;
    for (const GoldenCase& c : vCase)
        mapRow[std::make_pair(c.strName, c.strMode)] =
            std::make_pair(GoldenHex(c.strIn), c.strOut == c.strIn ? std::string("=") : GoldenHex(c.strOut));
    CSHA256 h;
    for (const auto& r : mapRow) {
        for (const std::string* p : {&r.first.first, &r.first.second, &r.second.first, &r.second.second}) {
            const std::string strField = *p + std::string(1, '\0');
            h.Write((const unsigned char*)strField.data(), strField.size());
        }
    }
    unsigned char out[CSHA256::OUTPUT_SIZE];
    h.Finalize(out);
    return HexStr(out, out + sizeof(out));
}

inline bool GoldenWriting() { return std::getenv("FB_GOLDEN_WRITE") != nullptr; }

/** Compares the cases with format_golden.inc's rows of one table, both ways (a row with no case fails too). With
 *  FB_GOLDEN_WRITE set it prints each case's row, prefixed "GOLDEN| ", in the table's order. */
inline void CheckGoldenTable(const std::vector<GoldenCase>& vCase, const std::string& strTable)
{
    typedef std::pair<std::string, std::string> Key;
    std::map<Key, const GoldenRow*> mapRow;
    for (const GoldenRow* r = GOLDEN_ROWS; r->pszTable; r++) {
        if (strTable != r->pszTable)
            continue;
        BOOST_CHECK_MESSAGE(mapRow.emplace(Key(r->pszName, r->pszMode), r).second,
                            strprintf("format_golden.inc: %s %s (%s) twice", strTable, r->pszName, r->pszMode));
    }
    std::set<Key> setCase;
    for (const GoldenCase& c : vCase) {
        const Key key(c.strName, c.strMode);
        BOOST_CHECK_MESSAGE(setCase.insert(key).second, strprintf("%s (%s) is made twice", c.strName, c.strMode));
        const std::string strIn = GoldenHex(c.strIn);
        const std::string strOut = c.strOut == c.strIn ? "=" : GoldenHex(c.strOut);
        if (GoldenWriting())
            std::cout << strprintf("GOLDEN|     {\"%s\", \"%s\", \"%s\", \"%s\", \"%s\"},\n", strTable, c.strName,
                                   c.strMode, strIn, strOut);
        const std::map<Key, const GoldenRow*>::const_iterator it = mapRow.find(key);
        if (it == mapRow.end()) {
            BOOST_ERROR(strprintf("%s %s (%s) has no row in format_golden.inc", strTable, c.strName, c.strMode));
            continue;
        }
        BOOST_CHECK_MESSAGE(strIn == it->second->pszIn,
                            strprintf("%s %s (%s): its bytes moved", strTable, c.strName, c.strMode));
        BOOST_CHECK_MESSAGE(strOut == it->second->pszOut,
                            strprintf("%s %s (%s): the bytes it writes back moved", strTable, c.strName, c.strMode));
    }
    for (const std::pair<const Key, const GoldenRow*>& r : mapRow)
        BOOST_CHECK_MESSAGE(setCase.count(r.first), strprintf("format_golden.inc: %s %s (%s) has no case", strTable,
                                                              r.first.first, r.first.second));
}

} // namespace

#endif // BITCOIN_TEST_FORMAT_GOLDEN_H
