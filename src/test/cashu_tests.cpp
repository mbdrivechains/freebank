// Copyright (c) 2026 The FreeBank developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// Cashu token checks (cashu.h) against the Cashu specs' own test vectors: https://github.com/cashubtc/nuts,
// tests/00-tests.md (hash_to_curve) and tests/12-tests.md (hash_e, DLEQ), fetched 2026-10-08. CashuMulSecret against
// secp256k1_ec_pubkey_tweak_mul and against Wycheproof's ECDH vectors (the copy libsecp256k1 ships).

#include <cashu.h>

#include <crypto/sha256.h>
#include <test/test_bitcoin.h>
#include <utilstrencodings.h>

#include <secp256k1.h>

#include <stdlib.h>
#include <string.h>

#include <boost/test/unit_test.hpp>

#if defined(__has_include)
#if __has_include(<valgrind/memcheck.h>)
#include <valgrind/memcheck.h>
#define CASHU_TESTS_MEMCHECK 1
#endif
#endif

namespace wycheproof_ecdh {
#include <secp256k1/src/wycheproof/ecdh_secp256k1_test.h>
} // namespace wycheproof_ecdh

namespace {
CPubKey Pk(const std::string& hex) { std::vector<unsigned char> v = ParseHex(hex); return CPubKey(v.begin(), v.end()); }
CashuScalar Sc(const std::string& hex)
{
    std::vector<unsigned char> v = ParseHex(hex);
    BOOST_REQUIRE_EQUAL(v.size(), 32U);
    CashuScalar s;
    memcpy(s.data(), v.data(), 32);
    return s;
}
std::string Hex(const CPubKey& p) { return HexStr(p.begin(), p.end()); }
CashuScalar Flip(CashuScalar s) { s[31] ^= 1; return s; }

// The test's own context, for tweak_mul and k*G.
const secp256k1_context* TestCtx()
{
    static const secp256k1_context* ctx = secp256k1_context_create(SECP256K1_CONTEXT_NONE);
    return ctx;
}

// k*P by tweak_mul, compressed; false where tweak_mul fails.
bool TweakMul(const CPubKey& P, const CashuScalar& k, CPubKey& out)
{
    secp256k1_pubkey p;
    if (!P.IsValid() || !secp256k1_ec_pubkey_parse(TestCtx(), &p, P.begin(), P.size())) return false;
    if (!secp256k1_ec_pubkey_tweak_mul(TestCtx(), &p, k.data())) return false;
    unsigned char buf[33];
    size_t len = sizeof(buf);
    secp256k1_ec_pubkey_serialize(TestCtx(), buf, &len, &p, SECP256K1_EC_COMPRESSED);
    out = CPubKey(buf, buf + len);
    return true;
}

// k*G, compressed or not; false for k = 0 or k >= n.
bool MulG(const CashuScalar& k, CPubKey& out, bool fCompressed = true)
{
    secp256k1_pubkey p;
    if (!secp256k1_ec_pubkey_create(TestCtx(), &p, k.data())) return false;
    unsigned char buf[65];
    size_t len = sizeof(buf);
    secp256k1_ec_pubkey_serialize(TestCtx(), buf, &len, &p, fCompressed ? SECP256K1_EC_COMPRESSED : SECP256K1_EC_UNCOMPRESSED);
    out = CPubKey(buf, buf + len);
    return true;
}

// A fixed stream of 32-byte values: SHA256(tag || counter).
CashuScalar Stream(const std::string& tag, uint32_t i)
{
    CashuScalar v;
    unsigned char ctr[4] = {(unsigned char)(i >> 24), (unsigned char)(i >> 16), (unsigned char)(i >> 8), (unsigned char)i};
    CSHA256().Write((const unsigned char*)tag.data(), tag.size()).Write(ctr, sizeof(ctr)).Finalize(v.data());
    return v;
}

const char* N_HEX = "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141";

// The edge scalars: 0, 1, 2, n - 2, n - 1, n, n + 1, 2^255, 2^256 - 1.
std::vector<CashuScalar> EdgeScalars()
{
    std::vector<CashuScalar> v;
    v.push_back(CashuScalar{});
    for (const char* hex : {"0000000000000000000000000000000000000000000000000000000000000001",
                            "0000000000000000000000000000000000000000000000000000000000000002",
                            "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd036413f",
                            "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364140",
                            N_HEX,
                            "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364142",
                            "8000000000000000000000000000000000000000000000000000000000000000",
                            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"})
        v.push_back(Sc(hex));
    return v;
}

#ifdef CASHU_TESTS_MEMCHECK
void MarkDefined(const void* p, size_t n) { VALGRIND_MAKE_MEM_DEFINED(p, n); }
#endif
} // namespace

BOOST_FIXTURE_TEST_SUITE(cashu_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(hash_to_curve_vectors)
{
    // NUT-00 test vectors: the message is raw bytes (given in hex).
    const char* vectors[][2] = {
        {"0000000000000000000000000000000000000000000000000000000000000000",
         "024cce997d3b518f739663b757deaec95bcd9473c30a14ac2fd04023a739d1a725"},
        {"0000000000000000000000000000000000000000000000000000000000000001",
         "022e7158e11c9506f1aa4248bf531298daa7febd6194f003edcd9b93ade6253acf"},
        {"0000000000000000000000000000000000000000000000000000000000000002",   // takes a few counter steps
         "026cdbe15362df59cd1dd3c9c11de8aedac2106eca69236ecd9fbe117af897be4f"},
    };
    for (const auto& v : vectors) {
        CPubKey Y;
        BOOST_REQUIRE(CashuHashToCurve(ParseHex(v[0]), Y));
        BOOST_CHECK_EQUAL(Hex(Y), v[1]);
    }
}

BOOST_AUTO_TEST_CASE(hash_e_vector)
{
    const CPubKey one = Pk("020000000000000000000000000000000000000000000000000000000000000001");
    const CPubKey C_ = Pk("02a9acc1e48c25eeeb9289b5031cc57da9fe72f3fe2861d264bdc074209b107ba2");
    CashuScalar e;
    BOOST_REQUIRE(CashuHashE({one, one, one, C_}, e));
    BOOST_CHECK_EQUAL(HexStr(e.begin(), e.end()), "a4dc034b74338c28c6bc3ea49731f2a24440fc7c4affc08b31a93fc9fbe6401e");
}

BOOST_AUTO_TEST_CASE(dleq_on_blind_signature)
{
    // The deterministic-nonce vector (a = 2): its (e, s) MUST verify.
    {
        const CPubKey A = Pk("02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5");
        const CPubKey B_ = Pk("02a9acc1e48c25eeeb9289b5031cc57da9fe72f3fe2861d264bdc074209b107ba2");
        const CPubKey C_ = Pk("0244eccfc7a348274458bb38044c7f3c389b3c2086c7ec18b5812d2877ab937787");
        const CashuScalar e = Sc("2a16ffee280aff3c429045607f9b8e0bf8b35910c44c1b20b9dfaf01b263d7b3");
        const CashuScalar s = Sc("9df27731238334718d120d4f74611a7c668233f988e687ac3fb188f0a34a2dab");
        BOOST_CHECK(CashuVerifyDLEQ(A, B_, C_, e, s));
        BOOST_CHECK(!CashuVerifyDLEQ(A, B_, C_, Flip(e), s));
        BOOST_CHECK(!CashuVerifyDLEQ(A, B_, C_, e, Flip(s)));
        BOOST_CHECK(!CashuVerifyDLEQ(A, C_, B_, e, s));             // B_ and C_ swapped
    }
    // A BlindSignature with a valid DLEQ (A = G, so C_ = B_).
    {
        const CPubKey A = Pk("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798");
        const CPubKey B_ = Pk("02a9acc1e48c25eeeb9289b5031cc57da9fe72f3fe2861d264bdc074209b107ba2");
        const CPubKey C_ = Pk("02a9acc1e48c25eeeb9289b5031cc57da9fe72f3fe2861d264bdc074209b107ba2");
        const CashuScalar e = Sc("9818e061ee51d5c8edc3342369a554998ff7b4381c8652d724cdf46429be73d9");
        const CashuScalar s = Sc("9818e061ee51d5c8edc3342369a554998ff7b4381c8652d724cdf46429be73da");
        BOOST_CHECK(CashuVerifyDLEQ(A, B_, C_, e, s));
        BOOST_CHECK(!CashuVerifyDLEQ(A, B_, C_, s, s));
    }
}

BOOST_AUTO_TEST_CASE(dleq_on_proof)
{
    // A Proof (a token as a holder passes it on) with a valid DLEQ; the secret is hashed as its UTF-8 string.
    const CPubKey A = Pk("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798");
    const std::string secret = "daf4dd00a2b68a0858a80450f52c8a7d2ccf87d375e43e216e0c571f089f63e9";
    const std::vector<unsigned char> vSecret(secret.begin(), secret.end());
    const CPubKey C = Pk("024369d2d22a80ecf78f3937da9d5f30c1b9f74f0c32684d583cca0fa6a61cdcfc");
    const CashuScalar e = Sc("b31e58ac6527f34975ffab13e70a48b6d2b0d35abc4b03f0151f09ee1a9763d4");
    const CashuScalar s = Sc("8fbae004c59e754d71df67e392b6ae4e29293113ddc2ec86592a0431d16306d8");
    const CashuScalar r = Sc("a6d13fcd7a18442e6076f5e1e7c887ad5de40a019824bdfa9fe740d302e8d861");
    BOOST_CHECK(CashuVerifyProof(A, vSecret, C, e, s, r));

    // Anything else fails: another secret, the secret's decoded bytes, a wrong r/e/s, another mint key.
    std::vector<unsigned char> vOther = vSecret;
    vOther[0] ^= 1;
    BOOST_CHECK(!CashuVerifyProof(A, vOther, C, e, s, r));
    BOOST_CHECK(!CashuVerifyProof(A, ParseHex(secret), C, e, s, r));
    BOOST_CHECK(!CashuVerifyProof(A, vSecret, C, e, s, Flip(r)));
    BOOST_CHECK(!CashuVerifyProof(A, vSecret, C, Flip(e), s, r));
    BOOST_CHECK(!CashuVerifyProof(A, vSecret, C, e, Flip(s), r));
    BOOST_CHECK(!CashuVerifyProof(Pk("02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5"),
                                  vSecret, C, e, s, r));

    // Scalars out of range (0, and the curve order n) are refused, never wrapped.
    CashuScalar zero{};
    BOOST_CHECK(!CashuVerifyProof(A, vSecret, C, e, zero, r));
    BOOST_CHECK(!CashuVerifyProof(A, vSecret, C, e, s, Sc("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141")));
    BOOST_CHECK(!CashuVerifyProof(A, vSecret, C, e, s, zero));
}

BOOST_AUTO_TEST_CASE(mul_secret_matches_tweak_mul)
{
    // 10,000 fixed (k, P) pairs, P = j*G for a stream j, in both encodings: CashuMulSecret gives tweak_mul's product.
    int nPairs = 0, nMatch = 0;
    for (uint32_t i = 0; nPairs < 10000; i++) {
        CPubKey P;
        if (!MulG(Stream("cashu_tests mul_secret P", i), P, i % 2 == 0)) continue;
        const CashuScalar k = Stream("cashu_tests mul_secret k", i);
        CPubKey want, got;
        const bool fWant = TweakMul(P, k, want);
        const bool fGot = CashuMulSecret(P, k, got);
        nPairs++;
        if (fWant == fGot && (!fWant || got == want)) nMatch++;
        else BOOST_ERROR("pair " << i << ": tweak_mul " << fWant << " " << Hex(want) << ", CashuMulSecret " << fGot << " " << Hex(got));
    }
    BOOST_CHECK_EQUAL(nMatch, 10000);

    // The edge scalars at G, at 2G and at a stream point: the same verdict as tweak_mul, and on a refusal the output
    // is untouched (never P, never 1*P).
    CPubKey P1, P2, P3;
    BOOST_REQUIRE(MulG(Sc("0000000000000000000000000000000000000000000000000000000000000001"), P1));
    BOOST_REQUIRE(MulG(Sc("0000000000000000000000000000000000000000000000000000000000000002"), P2, false));
    BOOST_REQUIRE(MulG(Stream("cashu_tests mul_secret edge P", 0), P3));
    const CPubKey sentinel = Pk("02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5");
    int nRefused = 0;
    for (const CPubKey& P : {P1, P2, P3}) {
        for (const CashuScalar& k : EdgeScalars()) {
            CPubKey want, got = sentinel;
            const bool fWant = TweakMul(P, k, want);
            const bool fGot = CashuMulSecret(P, k, got);
            BOOST_CHECK_EQUAL(fGot, fWant);
            if (fWant) BOOST_CHECK(got == want);
            else { BOOST_CHECK(got == sentinel); nRefused++; }
        }
    }
    BOOST_CHECK_EQUAL(nRefused, 3 * 4);   // 0, n, n + 1 and 2^256 - 1 at each point

    // A P that does not parse: refused, the output untouched. The cases: empty, short, x = p + 1, and the first
    // x from 1 up that is on no point.
    std::vector<CPubKey> vBad = {Pk(""), Pk("02"), Pk("03fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc30")};
    for (unsigned char x = 1; x < 64; x++) {
        unsigned char cand[33] = {0x02};
        cand[32] = x;
        secp256k1_pubkey tmp;
        if (!secp256k1_ec_pubkey_parse(TestCtx(), &tmp, cand, sizeof(cand))) { vBad.push_back(CPubKey(cand, cand + 33)); break; }
    }
    BOOST_REQUIRE_EQUAL(vBad.size(), 4U);
    for (const CPubKey& P : vBad) {
        CPubKey got = sentinel;
        BOOST_CHECK(!CashuMulSecret(P, Sc("0000000000000000000000000000000000000000000000000000000000000003"), got));
        BOOST_CHECK(got == sentinel);
    }
}

BOOST_AUTO_TEST_CASE(mul_secret_wycheproof_ecdh)
{
    // Wycheproof's ECDH vectors as libsecp256k1's own test reads them (src/secp256k1/src/wycheproof): a public key that
    // does not parse must be an invalid case; one that parses gives k*P, whose x equals the shared value exactly in
    // the valid cases.
    using namespace wycheproof_ecdh;
    int nVectors = 0, nParsed = 0, nValid = 0, nRight = 0;
    for (const wycheproof_ecdh_testvector& t : testvectors) {
        nVectors++;
        const CPubKey P(wycheproof_ecdh_public_keys + t.pk_offset, wycheproof_ecdh_public_keys + t.pk_offset + t.pk_len);
        BOOST_REQUIRE_EQUAL(t.sk_len, 32U);
        CashuScalar k;
        memcpy(k.data(), wycheproof_ecdh_private_keys + t.sk_offset, 32);
        if (!P.IsFullyValid()) {
            CPubKey got;
            BOOST_CHECK_MESSAGE(t.expected_result == 0, "tcId " << t.wycheproof_tcid << ": a valid case does not parse");
            BOOST_CHECK(!CashuMulSecret(P, k, got));
            if (t.expected_result == 0) nRight++;
            continue;
        }
        nParsed++;
        CPubKey got;
        BOOST_REQUIRE_MESSAGE(CashuMulSecret(P, k, got), "tcId " << t.wycheproof_tcid);
        const bool fMatch = t.shared_len == 32 && memcmp(got.begin() + 1, wycheproof_ecdh_shared_secrets + t.shared_offset, 32) == 0;
        BOOST_CHECK_MESSAGE(fMatch == (t.expected_result == 1), "tcId " << t.wycheproof_tcid);
        if (t.expected_result == 1) nValid++;
        if (fMatch == (t.expected_result == 1)) nRight++;
    }
    BOOST_CHECK_EQUAL(nVectors, SECP256K1_ECDH_WYCHEPROOF_NUMBER_TESTVECTORS);
    BOOST_CHECK_EQUAL(nRight, nVectors);
    BOOST_TEST_MESSAGE("mul_secret_wycheproof_ecdh: " << nVectors << " vectors, " << nParsed << " parse, " << nValid
                       << " valid, " << nRight << " right");
}

BOOST_AUTO_TEST_CASE(mul_secret_memory_check)
{
    // Under valgrind, in a build that has valgrind/memcheck.h: k is marked undefined, g_cashu_mul_secret_hook marks
    // the library's return value and the product defined, and CashuMulSecret must then add no memcheck error. A run
    // with FB_MEMCHECK_CONTROL=1 also puts a marked k through tweak_mul, which must add errors. Elsewhere only the
    // products are checked.
    const CashuScalar kGood = Stream("cashu_tests mul_secret memcheck k", 0);
    CPubKey P;
    BOOST_REQUIRE(MulG(Stream("cashu_tests mul_secret memcheck P", 0), P));
    for (const CashuScalar& k0 : {kGood, CashuScalar{}, Sc(N_HEX)}) {
        CPubKey want, got;
        const bool fWant = TweakMul(P, k0, want);
        CashuScalar k = k0;
#ifdef CASHU_TESTS_MEMCHECK
        VALGRIND_MAKE_MEM_UNDEFINED(k.data(), k.size());
        g_cashu_mul_secret_hook = MarkDefined;
        const unsigned long nBefore = VALGRIND_COUNT_ERRORS;
#endif
        const bool fGot = CashuMulSecret(P, k, got);
#ifdef CASHU_TESTS_MEMCHECK
        const unsigned long nAfter = VALGRIND_COUNT_ERRORS;
        g_cashu_mul_secret_hook = nullptr;
        VALGRIND_MAKE_MEM_DEFINED(k.data(), k.size());
        BOOST_CHECK_EQUAL(nAfter, nBefore);
        BOOST_TEST_MESSAGE("mul_secret_memory_check: under valgrind " << (RUNNING_ON_VALGRIND ? "yes" : "no")
                           << ", memcheck errors added " << (nAfter - nBefore));
#endif
        BOOST_CHECK_EQUAL(fGot, fWant);
        if (fWant) BOOST_CHECK(got == want);
    }
#ifdef CASHU_TESTS_MEMCHECK
    const char* control = getenv("FB_MEMCHECK_CONTROL");
    if (control && std::string(control) == "1" && RUNNING_ON_VALGRIND) {
        CashuScalar k = kGood;
        CPubKey got;
        VALGRIND_MAKE_MEM_UNDEFINED(k.data(), k.size());
        const unsigned long nBefore = VALGRIND_COUNT_ERRORS;
        const bool fOk = TweakMul(P, k, got);
        const unsigned long nAfter = VALGRIND_COUNT_ERRORS;
        VALGRIND_MAKE_MEM_DEFINED(k.data(), k.size());
        BOOST_CHECK(fOk);
        BOOST_CHECK(nAfter > nBefore);
        BOOST_TEST_MESSAGE("mul_secret_memory_check control: tweak_mul added " << (nAfter - nBefore) << " memcheck errors");
    }
#else
    BOOST_TEST_MESSAGE("mul_secret_memory_check: built without valgrind/memcheck.h, products only");
#endif
}

BOOST_AUTO_TEST_SUITE_END()
