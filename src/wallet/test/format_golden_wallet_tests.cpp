// Copyright (c) 2026 The FreeBank developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// FR-1 package 2, FORMAT step F-1a (gateway docs/freebank/fr2/STORAGE_DESIGN.md §3.2): the wallet's golden bytes.
// Every wallet DB record, its key and its value, is written from a fixed instance and compared byte for byte with
// format_golden.inc's wallet rows; then read back and written again. The rows' hash at each FEATURE_LATEST is a pair
// that never changes, so a change to a wallet record's layout fails until FEATURE_LATEST rises and its pair is added.
// The disk records, payloads and blobs are in test/format_golden_tests.cpp.

#include <key.h>
#include <primitives/block.h>
#include <pubkey.h>
#include <wallet/crypter.h>
#include <wallet/wallet.h>
#include <wallet/walletdb.h>

#include <test/format_golden.h>
#include <test/test_bitcoin.h>

#include <boost/test/unit_test.hpp>

namespace {

inline void G(Gen& g, CPubKey& x)
{
    const uint64_t k = g.Next();
    std::vector<unsigned char> v(CPubKey::COMPRESSED_PUBLIC_KEY_SIZE);
    v[0] = 0x02;
    for (size_t i = 1; i < v.size(); i++)
        v[i] = (unsigned char)(k * 16 + i);
    x = CPubKey(v);
}

inline void G(Gen& g, CPrivKey& x)
{
    const uint64_t k = g.Next();
    x.assign(4, (unsigned char)k);
    x[3] = (unsigned char)(k + 1);
}

void G(Gen& g, CKeyMetadata& x)
{
    G(g, x.nCreateTime); G(g, x.hdKeypath); G(g, x.hdMasterKeyID);
}

void G(Gen& g, CHDChain& x)
{
    G(g, x.nExternalChainCounter); G(g, x.masterKeyID); G(g, x.nInternalChainCounter);
}

void G(Gen& g, CMasterKey& x)
{
    G(g, x.vchCryptedKey); G(g, x.vchSalt); G(g, x.nDerivationMethod); G(g, x.nDeriveIterations);
    G(g, x.vchOtherDerivationParameters);
}

template <typename K, typename V>
void WalletRecord(std::vector<GoldenCase>& v, const std::string& strName, const K& key, const std::string& strMode,
                  const V& value)
{
    v.push_back(Record(strName, "key", key));
    v.push_back(Record(strName, strMode, value));
}

/** The key metadata at a version: 1 (a creation time), or 10 (an HD path and master key too). */
CKeyMetadata GoldenKeyMetadata(int nVersion)
{
    Gen g;
    CKeyMetadata m;
    G(g, m);
    m.nVersion = nVersion;
    return m;
}

/** The HD chain at a version: 1 (one chain), or 2 (an internal chain too). */
CHDChain GoldenHDChain(int nVersion)
{
    Gen g;
    CHDChain c;
    G(g, c);
    c.nVersion = nVersion;
    return c;
}

CKeyPool GoldenKeyPool()
{
    Gen g;
    CKeyPool p;
    G(g, p.nTime);
    G(g, p.vchPubKey);
    p.fInternal = true;
    return p;
}

CAccountingEntry GoldenAccountingEntry()
{
    Gen g;
    CAccountingEntry e;
    G(g, e.nCreditDebit); G(g, e.nTime); G(g, e.strOtherAccount); G(g, e.strComment); G(g, e.nOrderPos);
    std::string strKey, strValue;
    G(g, strKey);
    G(g, strValue);
    e.mapValue[strKey] = strValue;
    return e;
}

/** A wallet transaction: every field it keeps, the ones it keeps in mapValue (the account, the order and the smart
 *  time) included. */
CWalletTx GoldenWalletTx()
{
    Gen g;
    CMutableTransaction mtx;
    G(g, mtx);
    CWalletTx wtx(nullptr, MakeTransactionRef(mtx));
    G(g, wtx.hashBlock); G(g, wtx.nIndex);
    std::string strKey, strValue;
    G(g, strKey);
    G(g, strValue);
    wtx.mapValue[strKey] = strValue;
    G(g, wtx.vOrderForm); G(g, wtx.fTimeReceivedIsTxTime); G(g, wtx.nTimeReceived); G(g, wtx.nTimeSmart);
    G(g, wtx.fFromMe); G(g, wtx.strFromAccount); G(g, wtx.nOrderPos); G(g, wtx.amountAssetIn); G(g, wtx.nControlN);
    G(g, wtx.nAssetID);
    return wtx;
}

/** CWalletTx has no default constructor: read into an empty one. */
GoldenCase WalletTxRecord(const std::string& strName, const std::string& strMode, const CWalletTx& wtx)
{
    GoldenCase c{strName, strMode, &typeid(CWalletTx), Enc(wtx), ""};
    CDataStream ss(c.strIn.data(), c.strIn.data() + c.strIn.size(), SER_DISK, GOLDEN_STREAM_VERSION);
    CWalletTx again(nullptr, MakeTransactionRef());
    ss >> again;
    BOOST_CHECK_MESSAGE(ss.empty(), strName + ": bytes left over");
    c.strOut = Enc(again);
    return c;
}

std::vector<GoldenCase> WalletCases()
{
    std::vector<GoldenCase> v;
    Gen g;   // the keys' values
    CPubKey pubkey;
    G(g, pubkey);
    CScript script;
    G(g, script);
    uint256 hash;
    G(g, hash);
    uint160 hash160;
    G(g, hash160);
    std::string str1, str2;
    G(g, str1);
    G(g, str2);
    const std::string one = "one";

    v.push_back(Record("wallet tx CWalletTx", "key", std::make_pair(std::string("tx"), hash)));
    v.push_back(WalletTxRecord("wallet tx CWalletTx", one, GoldenWalletTx()));
    WalletRecord(v, "wallet acentry CAccountingEntry",
                 std::make_pair(std::string("acentry"), std::make_pair(str1, (uint64_t)g.Next())), one,
                 GoldenAccountingEntry());
    {
        CAccount acc;
        Gen ga;
        G(ga, acc.vchPubKey);
        WalletRecord(v, "wallet acc CAccount", std::make_pair(std::string("acc"), str1), one, acc);
    }
    {
        Gen gk;
        CPrivKey priv;
        G(gk, priv);
        uint256 check;
        G(gk, check);
        WalletRecord(v, "wallet key CPrivKey", std::make_pair(std::string("key"), pubkey), one,
                     std::make_pair(priv, check));
    }
    {
        Gen gw;
        CWalletKey wkey;
        G(gw, wkey.vchPrivKey); G(gw, wkey.nTimeCreated); G(gw, wkey.nTimeExpires); G(gw, wkey.strComment);
        WalletRecord(v, "wallet wkey CWalletKey", std::make_pair(std::string("wkey"), pubkey), one, wkey);
    }
    {
        Gen gm;
        CMasterKey mkey;
        G(gm, mkey);
        WalletRecord(v, "wallet mkey CMasterKey", std::make_pair(std::string("mkey"), (unsigned int)g.Next()), one,
                     mkey);
    }
    {
        Gen gc;
        std::vector<unsigned char> vchCrypted;
        G(gc, vchCrypted);
        WalletRecord(v, "wallet ckey crypted key", std::make_pair(std::string("ckey"), pubkey), one, vchCrypted);
    }
    v.push_back(Record("wallet keymeta CKeyMetadata", "key", std::make_pair(std::string("keymeta"), pubkey)));
    v.push_back(Record("wallet keymeta CKeyMetadata", "v1", GoldenKeyMetadata(CKeyMetadata::VERSION_BASIC)));
    v.push_back(Record("wallet keymeta CKeyMetadata", "v10", GoldenKeyMetadata(CKeyMetadata::VERSION_WITH_HDDATA)));
    WalletRecord(v, "wallet watchmeta CKeyMetadata", std::make_pair(std::string("watchmeta"), script), "v10",
                 GoldenKeyMetadata(CKeyMetadata::VERSION_WITH_HDDATA));
    WalletRecord(v, "wallet watchs char", std::make_pair(std::string("watchs"), script), one, '1');
    {
        Gen gs;
        CScript redeem;
        G(gs, redeem);
        WalletRecord(v, "wallet cscript CScript", std::make_pair(std::string("cscript"), hash160), one, redeem);
    }
    WalletRecord(v, "wallet defaultkey CPubKey", std::string("defaultkey"), one, pubkey);
    {
        const CKeyPool pool = GoldenKeyPool();
        WalletRecord(v, "wallet pool CKeyPool", std::make_pair(std::string("pool"), (int64_t)g.Next()), one, pool);
        // A pool entry from before the HD chain split: no internal flag (read as external).
        const std::string strFull = Enc(pool);
        v.push_back(ReadOnly<CKeyPool>("wallet pool CKeyPool", "read no internal flag",
                                       strFull.substr(0, strFull.size() - 1)));
    }
    WalletRecord(v, "wallet name string", std::make_pair(std::string("name"), str1), one, str2);
    WalletRecord(v, "wallet purpose string", std::make_pair(std::string("purpose"), str1), one, str2);
    WalletRecord(v, "wallet destdata string", std::make_pair(std::string("destdata"), std::make_pair(str1, str2)), one,
                 str2);
    WalletRecord(v, "wallet orderposnext int64", std::string("orderposnext"), one, (int64_t)g.Next());
    WalletRecord(v, "wallet version int", std::string("version"), one, (int)g.Next());
    WalletRecord(v, "wallet minversion int", std::string("minversion"), one, (int)g.Next());
    v.push_back(Record("wallet hdchain CHDChain", "key", std::string("hdchain")));
    v.push_back(Record("wallet hdchain CHDChain", "v1", GoldenHDChain(CHDChain::VERSION_HD_BASE)));
    v.push_back(Record("wallet hdchain CHDChain", "v2", GoldenHDChain(CHDChain::VERSION_HD_CHAIN_SPLIT)));
    {
        Gen gl;
        CBlockLocator locator;
        G(gl, locator.vHave);
        WalletRecord(v, "wallet bestblock_nomerkle CBlockLocator", std::string("bestblock_nomerkle"), one, locator);
        WalletRecord(v, "wallet bestblock CBlockLocator", std::string("bestblock"), "empty", CBlockLocator());
    }
    return v;
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(format_golden_wallet_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(wallet_records)
{
    const std::vector<GoldenCase> vCase = WalletCases();
    CheckGoldenTable(vCase, "wallet");

    // The pairs: one per FEATURE_LATEST, rising, none above today's. The writer prints them all, and a new one for
    // today's FEATURE_LATEST if it has none; it never prints a changed one.
    const std::string strHash = GoldenHash(vCase);
    const GoldenWalletPair* pLatest = nullptr;
    int nPrev = -1;
    for (const GoldenWalletPair* p = GOLDEN_WALLET_PAIRS; p->pszHash; p++) {
        BOOST_CHECK_MESSAGE(p->nFeature > nPrev, strprintf("format_golden.inc: wallet pair %d is out of order", p->nFeature));
        nPrev = p->nFeature;
        if (p->nFeature == FEATURE_LATEST)
            pLatest = p;
        if (GoldenWriting())
            std::cout << strprintf("GOLDEN-PAIR|     {%d, \"%s\"},\n", p->nFeature, p->pszHash);
    }
    BOOST_CHECK_MESSAGE(nPrev <= FEATURE_LATEST, "format_golden.inc: a wallet pair above FEATURE_LATEST");
    if (GoldenWriting() && !pLatest)
        std::cout << strprintf("GOLDEN-PAIR|     {%d, \"%s\"},\n", (int)FEATURE_LATEST, strHash);
    BOOST_CHECK_MESSAGE(pLatest, strprintf("format_golden.inc: no wallet pair for FEATURE_LATEST %d", (int)FEATURE_LATEST));
    if (pLatest)
        BOOST_CHECK_MESSAGE(strHash == pLatest->pszHash,
                            strprintf("the wallet records' layout changed at FEATURE_LATEST %d: raise FEATURE_LATEST "
                                      "and add its pair (a pair never changes)", (int)FEATURE_LATEST));
}

BOOST_AUTO_TEST_SUITE_END()
