// Copyright (c) 2026 The FreeBank developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// libsecp256k1, and the code that calls it, over a fixed corpus. The results must match src/test/data/secp_equiv.json,
// which src/secp256k1.pin pins by SHA-256; contrib/devtools/secp256k1-update.md says when the file may be regenerated.
//
// A golden line is kind|name|inputs|results. A run reads each case's inputs from the file and computes its results,
// so the inputs are the same whichever library build runs them. Each case records the results of the raw library API
// (column A) and of the code that calls the library (column B: CPubKey, CKey, the FreeBank verifiers, the coins
// compressor and the Cashu functions). The test calls only library functions that every supported version has.
// Scalar arithmetic mod n and field arithmetic mod p, for building inputs, use OpenSSL's BIGNUM.
//
// Environment:
//   FB_SECP_EQUIV_WRITE=<path>  golden: write the corpus and its results to <path> instead of comparing.
//   FB_SECP_EQUIV_N=<n>         bulk: n cases in each seeded group G1-G7. FB_SECP_EQUIV_SHARD=i/K runs chunks i, i+K,
//                               ...; FB_SECP_EQUIV_OUT=<file> (default stdout) gets one SHA-256 line per 100,000 cases;
//                               FB_SECP_EQUIV_DUMP=1 writes one line per case instead, narrowed by
//                               FB_SECP_EQUIV_GROUP=<1-7> and FB_SECP_EQUIV_CHUNK=<c>. FB_SECP_EQUIV_SEED=<64 hex>
//                               replaces the default seed.

#include <cashu.h>
#include <clientversion.h>
#include <compressor.h>
#include <crypto/common.h>
#include <crypto/sha256.h>
#include <key.h>
#include <pubkey.h>
#include <script/script.h>
#include <streams.h>
#include <tinyformat.h>
#include <uint256.h>
#include <utilstrencodings.h>
#include <validation.h>

#include <test/data/secp_equiv.json.h>
#include <test/data/sighash.json.h>
#include <test/data/wycheproof_ecdsa_secp256k1_sha256_bitcoin_test.json.h>
#include <test/test_bitcoin.h>

#include <secp256k1.h>
#include <secp256k1_recovery.h>

#include <openssl/bn.h>

#include <univalue.h>

#include <algorithm>
#include <array>
#include <cassert>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <map>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

#include <boost/test/unit_test.hpp>

extern UniValue read_json(const std::string& jsondata);

namespace {

typedef std::vector<unsigned char> Bytes;
typedef std::array<unsigned char, 32> B32;   // the same type as CashuScalar

B32 B32Hex(const std::string& hex)
{
    const Bytes v = ParseHex(hex);
    if (v.size() != 32) throw std::runtime_error("secp_equiv: not 32 bytes: " + hex);
    B32 r;
    std::copy(v.begin(), v.end(), r.begin());
    return r;
}
std::string Hex(const Bytes& v) { return HexStr(v.begin(), v.end()); }
std::string Hex(const B32& v) { return HexStr(v.begin(), v.end()); }
Bytes ToBytes(const B32& v) { return Bytes(v.begin(), v.end()); }
Bytes Cat(Bytes a, const Bytes& b) { a.insert(a.end(), b.begin(), b.end()); return a; }
Bytes Cat(const B32& a, const B32& b) { return Cat(ToBytes(a), ToBytes(b)); }
uint256 U256(const B32& v) { uint256 h; memcpy(h.begin(), v.data(), 32); return h; }
B32 FromU256(const uint256& h) { B32 v; memcpy(v.data(), h.begin(), 32); return v; }
Bytes PkBytes(const CPubKey& p) { return Bytes(p.begin(), p.end()); }
CPubKey Pk(const Bytes& b) { return CPubKey(b.begin(), b.end()); }
B32 Sha(const std::string& s)
{
    B32 h;
    CSHA256().Write((const unsigned char*)s.data(), s.size()).Finalize(h.data());
    return h;
}

const B32 ZERO{};
const B32 MAX = B32Hex("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
const B32 N = B32Hex("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141");
const B32 P = B32Hex("fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f");
const B32 HALF = B32Hex("7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0");   // (n-1)/2
const B32 P_MINUS_N = B32Hex("000000000000000000000000000000014551231950b75fc4402da1722fc9baee");
const B32 LAMBDA = B32Hex("5363ad4cc05c30e0a5261c028812645a122e22ea20816678df02967c1b23bd72");   // upstream scalar_impl.h
const B32 BETA = B32Hex("7ae96a2b657c07106e64479eac3434e99cf0497512f58995c1396c28719501ee");     // upstream field.h

bool Less(const B32& a, const B32& b) { return memcmp(a.data(), b.data(), 32) < 0; }
bool IsZero(const B32& a) { return a == ZERO; }
bool IsOdd(const B32& a) { return a[31] & 1; }
B32 Small(uint32_t v) { B32 r{}; WriteBE32(r.data() + 28, v); return r; }

// a + d mod 2^256, for small d.
B32 AddSmall(B32 v, int d)
{
    if (d >= 0) {
        unsigned c = d;
        for (int i = 31; i >= 0 && c; i--) { const unsigned x = v[i] + c; v[i] = x & 0xff; c = x >> 8; }
    } else {
        unsigned b = -d;
        for (int i = 31; i >= 0 && b; i--) {
            const int x = int(v[i]) - int(b);
            if (x < 0) { v[i] = (unsigned char)(x + 256); b = 1; } else { v[i] = (unsigned char)x; b = 0; }
        }
    }
    return v;
}

// --- BIGNUM helpers (values are 32-byte big-endian) ---

BN_CTX* BnCtx()
{
    static BN_CTX* ctx = BN_CTX_new();
    return ctx;
}
class Bn {
public:
    Bn() : m_b(BN_new()) {}
    explicit Bn(const B32& v) : m_b(BN_bin2bn(v.data(), 32, nullptr)) {}
    ~Bn() { BN_free(m_b); }
    Bn(const Bn&) = delete;
    Bn& operator=(const Bn&) = delete;
    BIGNUM* get() const { return m_b; }
    B32 Get() const
    {
        B32 r{};
        const int len = BN_num_bytes(m_b);
        if (BN_is_negative(m_b) || len > 32) throw std::runtime_error("secp_equiv: BIGNUM out of range");
        BN_bn2bin(m_b, r.data() + 32 - len);
        return r;
    }
private:
    BIGNUM* m_b;
};
B32 ModAdd(const B32& a, const B32& b, const B32& m) { Bn x(a), y(b), q(m), r; BN_mod_add(r.get(), x.get(), y.get(), q.get(), BnCtx()); return r.Get(); }
B32 ModSub(const B32& a, const B32& b, const B32& m) { Bn x(a), y(b), q(m), r; BN_mod_sub(r.get(), x.get(), y.get(), q.get(), BnCtx()); return r.Get(); }
B32 ModMul(const B32& a, const B32& b, const B32& m) { Bn x(a), y(b), q(m), r; BN_mod_mul(r.get(), x.get(), y.get(), q.get(), BnCtx()); return r.Get(); }
B32 ModExp(const B32& a, const B32& e, const B32& m) { Bn x(a), y(e), q(m), r; BN_mod_exp(r.get(), x.get(), y.get(), q.get(), BnCtx()); return r.Get(); }
B32 Mod(const B32& a, const B32& m) { Bn x(a), q(m), r; BN_nnmod(r.get(), x.get(), q.get(), BnCtx()); return r.Get(); }
B32 Neg(const B32& a, const B32& m) { return ModSub(ZERO, a, m); }
B32 DivSmall(const B32& a, uint32_t d) { Bn x(a); BN_div_word(x.get(), d); return x.Get(); }

// y with y^2 = x^3 + 7 mod p (p = 3 mod 4). False if x >= p or x has no point.
bool YForX(const B32& x, B32& y)
{
    static const B32 E = DivSmall(AddSmall(P, 1), 4);
    if (!Less(x, P)) return false;
    const B32 rhs = ModAdd(ModMul(ModMul(x, x, P), x, P), Small(7), P);
    y = ModExp(rhs, E, P);
    return ModMul(y, y, P) == rhs;
}
Bytes Key33(unsigned char prefix, const B32& x) { return Cat(Bytes{prefix}, ToBytes(x)); }
Bytes Key65(unsigned char prefix, const B32& x, const B32& y) { return Cat(Cat(Bytes{prefix}, ToBytes(x)), ToBytes(y)); }
Bytes Enc33(const B32& x, const B32& y) { return Key33(IsOdd(y) ? 3 : 2, x); }

// --- the raw library ---

const secp256k1_context* Lib()
{
    static const secp256k1_context* ctx = secp256k1_context_create(SECP256K1_CONTEXT_SIGN | SECP256K1_CONTEXT_VERIFY);
    return ctx;
}
bool Parse(const Bytes& in, secp256k1_pubkey& out) { return !in.empty() && secp256k1_ec_pubkey_parse(Lib(), &out, in.data(), in.size()); }
Bytes Ser(const secp256k1_pubkey& p, bool fCompressed)
{
    unsigned char buf[65];
    size_t len = sizeof(buf);
    secp256k1_ec_pubkey_serialize(Lib(), buf, &len, &p, fCompressed ? SECP256K1_EC_COMPRESSED : SECP256K1_EC_UNCOMPRESSED);
    return Bytes(buf, buf + len);
}
std::string SerHex(const secp256k1_pubkey& p) { return Hex(Ser(p, true)); }
bool PtG(const B32& k, Bytes& out)
{
    secp256k1_pubkey p;
    if (!secp256k1_ec_pubkey_create(Lib(), &p, k.data())) return false;
    out = Ser(p, true);
    return true;
}
bool PtMul(const Bytes& a, const B32& k, Bytes& out)
{
    secp256k1_pubkey p;
    if (!Parse(a, p) || !secp256k1_ec_pubkey_tweak_mul(Lib(), &p, k.data())) return false;
    out = Ser(p, true);
    return true;
}
bool PtAdd(const Bytes& a, const Bytes& b, Bytes& out)
{
    secp256k1_pubkey pa, pb, s;
    if (!Parse(a, pa) || !Parse(b, pb)) return false;
    const secp256k1_pubkey* v[2] = {&pa, &pb};
    if (!secp256k1_ec_pubkey_combine(Lib(), &s, v, 2)) return false;
    out = Ser(s, true);
    return true;
}

// --- DER ---

Bytes DerInt(const B32& v)
{
    size_t i = 0;
    while (i < 31 && v[i] == 0) i++;
    Bytes out(v.begin() + i, v.end());
    if (out[0] & 0x80) out.insert(out.begin(), 0);
    return out;
}
// tag, length (short form unless fLong or it does not fit), body
Bytes Asn(unsigned char tag, const Bytes& body, bool fLong = false)
{
    Bytes out{tag};
    const size_t len = body.size();
    if (len < 0x80 && !fLong) out.push_back(len);
    else if (len < 0x100) { out.push_back(0x81); out.push_back(len); }
    else { out.push_back(0x82); out.push_back(len >> 8); out.push_back(len & 0xff); }
    return Cat(out, body);
}
Bytes Der(const B32& r, const B32& s) { return Asn(0x30, Cat(Asn(0x02, DerInt(r)), Asn(0x02, DerInt(s)))); }
// r || s from a DER signature with short-form lengths and integers of at most 32 bytes after leading zeros.
bool DerToCompact(const Bytes& sig, Bytes& c64)
{
    if (sig.size() < 8 || sig[0] != 0x30 || sig[1] != sig.size() - 2) return false;
    size_t pos = 2;
    B32 v[2];
    for (int i = 0; i < 2; i++) {
        if (pos + 2 > sig.size() || sig[pos] != 0x02) return false;
        const size_t len = sig[pos + 1];
        pos += 2;
        if (len == 0 || len >= 0x80 || pos + len > sig.size()) return false;
        size_t skip = 0;
        while (skip < len && sig[pos + skip] == 0) skip++;
        if (len - skip > 32) return false;
        v[i] = ZERO;
        std::copy(sig.begin() + pos + skip, sig.begin() + pos + len, v[i].begin() + 32 - (len - skip));
        pos += len;
    }
    if (pos != sig.size()) return false;
    c64 = Cat(v[0], v[1]);
    return true;
}

// --- cases ---

struct Case {
    std::string kind, name;
    std::vector<std::pair<std::string, std::string>> in;
    Case() {}
    Case(const std::string& k, const std::string& n) : kind(k), name(n) {}
    Case& Add(const std::string& k, const std::string& v) { in.emplace_back(k, v); return *this; }
    Case& Add(const std::string& k, const Bytes& v) { return Add(k, Hex(v)); }
    Case& Add(const std::string& k, const B32& v) { return Add(k, Hex(v)); }
    bool Has(const std::string& k) const
    {
        for (const auto& kv : in) if (kv.first == k) return true;
        return false;
    }
    const std::string& Get(const std::string& k) const
    {
        static const std::string empty;
        for (const auto& kv : in) if (kv.first == k) return kv.second;
        return empty;
    }
    Bytes B(const std::string& k) const { return ParseHex(Get(k)); }
    B32 S(const std::string& k) const { return B32Hex(Get(k)); }
    std::string Inputs() const
    {
        std::string s;
        for (const auto& kv : in) s += (s.empty() ? "" : " ") + kv.first + "=" + kv.second;
        return s;
    }
};
std::string Line(const Case& c, const std::string& results) { return c.kind + "|" + c.name + "|" + c.Inputs() + "|" + results; }
bool ParseLine(const std::string& line, Case& c, std::string& results)
{
    const size_t a = line.find('|');
    if (a == std::string::npos) return false;
    const size_t b = line.find('|', a + 1);
    if (b == std::string::npos) return false;
    const size_t d = line.find('|', b + 1);
    if (d == std::string::npos) return false;
    c = Case(line.substr(0, a), line.substr(a + 1, b - a - 1));
    results = line.substr(d + 1);
    const std::string in = line.substr(b + 1, d - b - 1);
    size_t pos = 0;
    while (pos < in.size()) {
        size_t sp = in.find(' ', pos);
        if (sp == std::string::npos) sp = in.size();
        const std::string kv = in.substr(pos, sp - pos);
        const size_t eq = kv.find('=');
        if (eq == std::string::npos) return false;
        c.Add(kv.substr(0, eq), kv.substr(eq + 1));
        pos = sp + 1;
    }
    return true;
}

class Rec {
public:
    void Flag(const char* k, bool v) { Put(k, std::string(v ? "1" : "0")); }
    void Put(const char* k, const std::string& v)
    {
        if (!m_s.empty()) m_s += ' ';
        m_s += k;
        m_s += '=';
        m_s += v;
    }
    void Put(const char* k, const Bytes& v) { Put(k, Hex(v)); }
    const std::string& str() const { return m_s; }
private:
    std::string m_s;
};

// --- evaluators: the results for one case ---

std::string KeyId(const CPubKey& pk)
{
    const CKeyID id = pk.GetID();
    return HexStr(id.begin(), id.end());
}

std::string EvalKey(const Bytes& k)
{
    Rec r;
    secp256k1_pubkey p;
    const bool ok = Parse(k, p);
    Bytes au;
    r.Flag("ap", ok);
    if (ok) {
        au = Ser(p, false);
        r.Put("ac", Ser(p, true));
        r.Put("au", au);
    }
    const CPubKey pk = Pk(k);
    r.Flag("v", pk.IsValid());
    r.Flag("f", pk.IsFullyValid());
    r.Put("id", KeyId(pk));
    CPubKey d = pk;
    if (!d.Decompress()) r.Put("d", std::string("0"));
    else if (ok && PkBytes(d) == au) r.Put("d", std::string("au"));
    else r.Put("d", PkBytes(d));
    // The coins compressor: the key's pay-to-pubkey script round trip, and a stored 33-byte form read back.
    CScript script;
    script << k << OP_CHECKSIG;
    CDataStream ss(SER_DISK, CLIENT_VERSION);
    ss << CScriptCompressor(script);
    const std::string first = HexStr(ss.begin(), ss.begin() + 1);
    CScript back;
    CScriptCompressor cb(back);
    ss >> cb;
    r.Put("z", first + (back == script ? std::string("=") : ":" + HexStr(back.begin(), back.end())));
    if (k.size() == 33 && (k[0] == 0x02 || k[0] == 0x03)) {
        const Bytes stored = Cat(Bytes{(unsigned char)(k[0] + 2)}, Bytes(k.begin() + 1, k.end()));
        CDataStream sd(stored, SER_DISK, CLIENT_VERSION);
        CScript dec;
        CScriptCompressor cd(dec);
        sd >> cd;
        if (ok && dec.size() == 67 && Bytes(dec.begin() + 1, dec.begin() + 66) == au) r.Put("zd", std::string("au"));
        else r.Put("zd", dec.empty() ? std::string("0") : HexStr(dec.begin(), dec.end()));
    }
    return r.str();
}

std::string EvalSig(const Bytes& k, const uint256& h, const Bytes& sig, const Bytes* c64)
{
    Rec r;
    const CPubKey pk = Pk(k);
    r.Flag("V", pk.Verify(h, sig));
    r.Flag("S", pk.VerifyStrict(h, sig));
    r.Flag("L", CPubKey::CheckLowS(sig));
    r.Flag("D", CPubKey::CheckStrictDER(sig));
    r.Flag("F", FbVerifyStrict(pk, h, sig));
    {
        FbSigCacheScope scope;
        r.Flag("C", FbVerifyStrict(pk, h, sig));
    }
    if (c64 && c64->size() == 64) {
        // A: parse_compact; normalize (h if it was high); verify as parsed and normalized ("-" if the key fails)
        std::string a;
        secp256k1_ecdsa_signature es, norm;
        if (!secp256k1_ecdsa_signature_parse_compact(Lib(), &es, c64->data())) {
            a = "0";
        } else {
            a = secp256k1_ecdsa_signature_normalize(Lib(), &norm, &es) ? "1h" : "1l";
            secp256k1_pubkey p;
            if (!Parse(k, p)) a += "-";
            else {
                a += secp256k1_ecdsa_verify(Lib(), &es, h.begin(), &p) ? "1" : "0";
                a += secp256k1_ecdsa_verify(Lib(), &norm, h.begin(), &p) ? "1" : "0";
            }
        }
        r.Put("A", a);
    }
    return r.str();
}

std::string EvalRec(const uint256& h, const Bytes& sig, bool fKey)
{
    Rec r;
    CPubKey pk;
    const bool ok = pk.RecoverCompact(h, sig);
    r.Flag("R", ok);
    if (ok) {
        if (fKey) r.Put("k", PkBytes(pk));
        r.Put("id", KeyId(pk));
    }
    if (sig.size() == 65) {
        // A, with the header byte read as RecoverCompact reads it
        const int recid = (sig[0] - 27) & 3;
        const bool fComp = ((sig[0] - 27) & 4) != 0;
        secp256k1_ecdsa_recoverable_signature rs;
        secp256k1_pubkey p;
        std::string a;
        if (!secp256k1_ecdsa_recoverable_signature_parse_compact(Lib(), &rs, &sig[1], recid)) a = "p0";
        else if (!secp256k1_ecdsa_recover(Lib(), &p, &rs, h.begin())) a = "r0";
        else {
            const Bytes kb = Ser(p, fComp);
            a = (ok && kb == PkBytes(pk)) ? "=" : Hex(kb);
        }
        r.Put("a", a);
    }
    return r.str();
}

// One result per value of a byte: a 256-character map of which distinct result each value gave, then the results.
template <typename F>
std::string Sweep(F f)
{
    static const char* const DIGITS = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
    std::vector<std::string> distinct;
    std::string map;
    for (int b = 0; b < 256; b++) {
        const std::string res = f((unsigned char)b);
        const size_t i = std::find(distinct.begin(), distinct.end(), res) - distinct.begin();
        if (i == distinct.size()) distinct.push_back(res);
        if (i >= 62) throw std::runtime_error("secp_equiv: sweep has more than 62 results");
        map += DIGITS[i];
    }
    std::string out = "map=" + map;
    for (size_t i = 0; i < distinct.size(); i++) out += strprintf("; %c: %s", DIGITS[i], distinct[i]);
    return out;
}

// x*P - y*Q (P == nullptr: x*G), compressed, or the step that failed: m1 (x*P), m2 (y*Q), ng (negate), ad (the sum)
std::string MulSub(const secp256k1_pubkey* P, const B32& x, const secp256k1_pubkey& Q, const B32& y)
{
    secp256k1_pubkey xp, yq, sum;
    if (P == nullptr) {
        if (!secp256k1_ec_pubkey_create(Lib(), &xp, x.data())) return "m1";
    } else {
        xp = *P;
        if (!secp256k1_ec_pubkey_tweak_mul(Lib(), &xp, x.data())) return "m1";
    }
    yq = Q;
    if (!secp256k1_ec_pubkey_tweak_mul(Lib(), &yq, y.data())) return "m2";
    if (!secp256k1_ec_pubkey_negate(Lib(), &yq)) return "ng";
    const secp256k1_pubkey* v[2] = {&xp, &yq};
    if (!secp256k1_ec_pubkey_combine(Lib(), &sum, v, 2)) return "ad";
    return SerHex(sum);
}

std::string EvalOps(const Case& c)
{
    Rec r;
    const Bytes pb = c.B("p");
    secp256k1_pubkey p;
    const bool ok = Parse(pb, p);
    r.Flag("ap", ok);
    if (ok) {
        secp256k1_pubkey n = p;
        r.Put("n", secp256k1_ec_pubkey_negate(Lib(), &n) ? SerHex(n) : std::string("0"));
    }
    if (c.Has("t")) {
        const B32 t = c.S("t");
        secp256k1_pubkey g, x;
        r.Flag("sv", secp256k1_ec_seckey_verify(Lib(), t.data()));
        r.Put("cr", secp256k1_ec_pubkey_create(Lib(), &g, t.data()) ? SerHex(g) : std::string("0"));
        if (ok) {
            x = p;
            r.Put("ta", secp256k1_ec_pubkey_tweak_add(Lib(), &x, t.data()) ? SerHex(x) : std::string("0"));
            x = p;
            r.Put("tm", secp256k1_ec_pubkey_tweak_mul(Lib(), &x, t.data()) ? SerHex(x) : std::string("0"));
        }
    }
    if (c.Has("q")) {
        const Bytes qb = c.B("q");
        secp256k1_pubkey q, s;
        if (ok && Parse(qb, q)) {
            const secp256k1_pubkey* v2[2] = {&p, &q};
            r.Put("c2", secp256k1_ec_pubkey_combine(Lib(), &s, v2, 2) ? SerHex(s) : std::string("0"));
            if (c.Has("r")) {
                secp256k1_pubkey t3;
                if (Parse(c.B("r"), t3)) {
                    const secp256k1_pubkey* v3[3] = {&p, &q, &t3};
                    r.Put("c3", secp256k1_ec_pubkey_combine(Lib(), &s, v3, 3) ? SerHex(s) : std::string("0"));
                } else {
                    r.Put("c3", std::string("-"));
                }
            }
        }
        CPubKey out;
        r.Put("sub", CashuPointSub(Pk(pb), Pk(qb), out) ? Hex(PkBytes(out)) : std::string("0"));
    }
    return r.str();
}

std::string EvalDleq(const Bytes& a, const Bytes& b, const Bytes& c, const B32& e, const B32& s)
{
    Rec r;
    const CPubKey A = Pk(a), B_ = Pk(b), C_ = Pk(c);
    r.Flag("dq", CashuVerifyDLEQ(A, B_, C_, e, s));
    r.Flag("fo", FbVerifyDLEQ(A, B_, C_, e, s));
    {
        FbSigCacheScope scope;
        r.Flag("fi", FbVerifyDLEQ(A, B_, C_, e, s));
    }
    // A: R1 = s*G - e*A and R2 = s*B_ - e*C_, as CashuVerifyDLEQ computes them
    secp256k1_pubkey pa, pb, pc;
    if (!Parse(a, pa) || !Parse(b, pb) || !Parse(c, pc)) {
        r.Put("r1", std::string("p"));
        return r.str();
    }
    r.Put("r1", MulSub(nullptr, s, pa, e));
    r.Put("r2", MulSub(&pb, s, pc, e));
    return r.str();
}

std::string EvalH2c(const Bytes& m)
{
    Rec r;
    CPubKey Y, Yb;
    const bool ok = CashuHashToCurve(m, Y);
    r.Put("y", ok ? Hex(PkBytes(Y)) : std::string("0"));
    uint32_t left = 65536;
    const bool okb = CashuHashToCurveBudget(m, Yb, left);
    const uint32_t used = 65536 - left;
    r.Put("used", strprintf("%u", used));
    r.Flag("same", okb == ok && (!ok || Yb == Y));
    if (ok && used > 0) {
        // the budget exactly spent, and one short
        uint32_t exact = used, less = used - 1;
        CPubKey y1, y2;
        const bool okx = CashuHashToCurveBudget(m, y1, exact);
        const bool okl = CashuHashToCurveBudget(m, y2, less);
        r.Put("bx", strprintf("%d/%u", (okx && y1 == Y) ? 1 : 0, exact));
        r.Put("bl", strprintf("%d/%u", okl ? 1 : 0, less));
    }
    return r.str();
}

std::string EvalHashE(const Case& c)
{
    Rec r;
    std::vector<CPubKey> pts;
    for (const char* k : {"p0", "p1", "p2", "p3"}) pts.push_back(Pk(c.B(k)));
    B32 e;
    const bool ok = CashuHashE(pts, e);
    r.Put("e", ok ? Hex(e) : std::string("0"));
    return r.str();
}

std::string EvalProof(const Case& c)
{
    Rec r;
    r.Flag("pf", CashuVerifyProof(Pk(c.B("a")), c.B("m"), Pk(c.B("cc")), c.S("e"), c.S("s"), c.S("r")));
    return r.str();
}

std::string EvalReblind(const Case& c)
{
    Rec r;
    CPubKey B_, C_;
    const bool ok = CashuReblind(Pk(c.B("a")), Pk(c.B("y")), Pk(c.B("cc")), c.S("r"), B_, C_);
    r.Flag("rb", ok);
    if (ok) {
        r.Put("b", PkBytes(B_));
        r.Put("c", PkBytes(C_));
    }
    return r.str();
}

// A token as a holder has it (mint key A, secret m, unblinded C, blinding r) and as the mint signed it (B_, C_, e, s).
std::string EvalToken(const Case& c)
{
    Rec r;
    const Bytes a = c.B("a"), m = c.B("m"), cc = c.B("cc"), b = c.B("b"), cb = c.B("c");
    const B32 e = c.S("e"), s = c.S("s"), rr = c.S("r");
    CPubKey Y;
    const bool yok = CashuHashToCurve(m, Y);
    r.Put("y", yok ? Hex(PkBytes(Y)) : std::string("0"));
    if (yok) {
        CPubKey B_, C_;
        const bool ok = CashuReblind(Pk(a), Y, Pk(cc), rr, B_, C_);
        r.Put("rb", !ok ? std::string("0") :
                    (PkBytes(B_) == b && PkBytes(C_) == cb) ? std::string("=") : Hex(PkBytes(B_)) + "," + Hex(PkBytes(C_)));
    }
    r.Flag("pf", CashuVerifyProof(Pk(a), m, Pk(cc), e, s, rr));
    return r.str() + " " + EvalDleq(a, b, cb, e, s);
}

std::string EvalCKey(const B32& k, bool fComp, const uint256& h)
{
    Rec r;
    r.Flag("sv", secp256k1_ec_seckey_verify(Lib(), k.data()));
    CKey key;
    key.Set(k.begin(), k.end(), fComp);
    r.Flag("kv", key.IsValid());
    if (!key.IsValid()) return r.str();
    const CPubKey pub = key.GetPubKey();
    r.Put("pub", PkBytes(pub));
    secp256k1_pubkey ap;
    if (!secp256k1_ec_pubkey_create(Lib(), &ap, k.data())) r.Put("apub", std::string("0"));
    else r.Put("apub", Ser(ap, fComp) == PkBytes(pub) ? std::string("=") : Hex(Ser(ap, fComp)));
    const CPrivKey der = key.GetPrivKey();
    uint256 dh;
    CSHA256().Write(der.data(), der.size()).Finalize(dh.begin());
    r.Put("der", strprintf("%u:%s", der.size(), HexStr(dh.begin(), dh.end())));
    CKey back;
    r.Flag("ld", back.Load(der, pub, true) && back == key && back.GetPubKey() == pub);
    if (Less(FromU256(h), N)) {   // signing is compared only for hashes below n
        Bytes sig, csig;
        r.Flag("sg", key.Sign(h, sig));
        r.Put("sig", sig);
        r.Flag("sc", key.SignCompact(h, csig));
        r.Put("csig", csig);
        secp256k1_ecdsa_signature as;
        if (!secp256k1_ecdsa_sign(Lib(), &as, h.begin(), k.data(), secp256k1_nonce_function_rfc6979, nullptr)) {
            r.Put("asig", std::string("0"));
        } else {
            unsigned char buf[72];
            size_t len = sizeof(buf);
            secp256k1_ecdsa_signature_serialize_der(Lib(), buf, &len, &as);
            const Bytes d(buf, buf + len);
            r.Put("asig", d == sig ? std::string("=") : Hex(d));
        }
        r.Flag("vf", pub.VerifyStrict(h, sig));
    }
    return r.str();
}

std::string EvalBip32(const Case& c)
{
    Rec r;
    const Bytes seed = c.B("seed");
    std::vector<uint32_t> path;
    const std::string ps = c.Get("path");
    for (size_t pos = 0; pos < ps.size();) {
        size_t comma = ps.find(',', pos);
        if (comma == std::string::npos) comma = ps.size();
        path.push_back(std::stoul(ps.substr(pos, comma - pos), nullptr, 16));
        pos = comma + 1;
    }
    auto enc = [](const CExtPubKey& p) {
        unsigned char code[BIP32_EXTKEY_SIZE];
        p.Encode(code);
        return Bytes(code, code + sizeof(code));
    };
    CExtKey key;
    key.SetMaster(seed.data(), seed.size());
    CExtPubKey pub = key.Neuter();
    r.Put("m", enc(pub));
    for (size_t i = 0; i < path.size(); i++) {
        CExtKey next;
        std::string v = "x";
        if (key.Derive(next, path[i])) {
            const CExtPubKey np = next.Neuter();
            v = Hex(enc(np)) + ":" + HexStr(next.key.begin(), next.key.end());
            if (!(path[i] >> 31)) {   // public derivation must give the same key
                CExtPubKey np2;
                v += (pub.Derive(np2, path[i]) && np2 == np) ? ":=" : ":!";
            }
            key = next;
            pub = np;
        }
        r.Put(strprintf("s%u", i).c_str(), v);
    }
    return r.str();
}

struct WpCase { Bytes key, msg, sig; std::string result; };
const std::map<int, WpCase>& Wycheproof()
{
    static const std::map<int, WpCase> cases = [] {
        std::map<int, WpCase> out;
        UniValue v;
        const std::string s(json_tests::wycheproof_ecdsa_secp256k1_sha256_bitcoin_test,
                            json_tests::wycheproof_ecdsa_secp256k1_sha256_bitcoin_test +
                                sizeof(json_tests::wycheproof_ecdsa_secp256k1_sha256_bitcoin_test));
        if (!v.read(s)) throw std::runtime_error("secp_equiv: the Wycheproof file does not parse");
        for (const UniValue& g : v["testGroups"].getValues()) {
            const Bytes key = ParseHex(g["publicKey"]["uncompressed"].get_str());
            for (const UniValue& t : g["tests"].getValues()) {
                out[t["tcId"].get_int()] = WpCase{key, ParseHex(t["msg"].get_str()), ParseHex(t["sig"].get_str()),
                                                  t["result"].get_str()};
            }
        }
        return out;
    }();
    return cases;
}

std::string EvalWp(int tc)
{
    const auto it = Wycheproof().find(tc);
    if (it == Wycheproof().end()) return "missing";
    const WpCase& w = it->second;
    uint256 h;
    CSHA256().Write(w.msg.data(), w.msg.size()).Finalize(h.begin());
    Bytes c64;
    const bool fCompact = DerToCompact(w.sig, c64);
    return "x=" + w.result.substr(0, 1) + " " + EvalSig(w.key, h, w.sig, fCompact ? &c64 : nullptr);
}

// The expected sighashes of sighash.json, each signed by one key and checked as a signature case; one SHA-256.
std::string EvalSighash(const B32& sk)
{
    const UniValue tests = read_json(std::string(json_tests::sighash, json_tests::sighash + sizeof(json_tests::sighash)));
    CKey key;
    key.Set(sk.begin(), sk.end(), true);
    const Bytes pub = PkBytes(key.GetPubKey());
    CSHA256 acc;
    unsigned n = 0;
    for (size_t i = 0; i < tests.size(); i++) {
        const UniValue& t = tests[i];
        if (t.size() < 5) continue;
        const uint256 h = uint256S(t[4].get_str());
        std::string line = "skip";
        if (Less(FromU256(h), N)) {
            Bytes sig, c64;
            key.Sign(h, sig);
            DerToCompact(sig, c64);
            line = Hex(sig) + " " + EvalSig(pub, h, sig, &c64);
        }
        line += "\n";
        acc.Write((const unsigned char*)line.data(), line.size());
        n++;
    }
    unsigned char d[32];
    acc.Finalize(d);
    return strprintf("n=%u sha=%s", n, HexStr(d, d + 32));
}

// --- the seeded groups ---

// Case i of group g reads SHA256(g || seed || i || block) for block = 0, 1, ...
class Stream {
public:
    Stream(unsigned char group, const B32& seed, uint64_t index) : m_group(group), m_seed(seed), m_index(index) {}
    unsigned char Byte()
    {
        if (m_pos == 32) Refill();
        return m_buf[m_pos++];
    }
    uint32_t U32()
    {
        uint32_t v = 0;
        for (int i = 0; i < 4; i++) v = (v << 8) | Byte();
        return v;
    }
    B32 Get()
    {
        B32 v;
        for (unsigned char& b : v) b = Byte();
        return v;
    }
private:
    void Refill()
    {
        unsigned char idx[8], blk[4];
        WriteLE64(idx, m_index);
        WriteLE32(blk, m_block++);
        CSHA256().Write(&m_group, 1).Write(m_seed.data(), 32).Write(idx, 8).Write(blk, 4).Finalize(m_buf.data());
        m_pos = 0;
    }
    unsigned char m_group;
    B32 m_seed;
    uint64_t m_index;
    uint32_t m_block = 0;
    B32 m_buf{};
    size_t m_pos = 32;
};

const std::vector<B32>& EdgeScalars()
{
    static const std::vector<B32> v = [] {
        std::vector<B32> out;
        for (int a = -2; a <= 2; a++) {
            for (int b : {-3, -1, 1, 3}) {
                const B32 al = ModMul(Small(a < 0 ? -a : a), LAMBDA, N);
                out.push_back(ModAdd(a < 0 ? Neg(al, N) : al, DivSmall(AddSmall(N, b), 2), N));
            }
        }
        for (const char* h : {
                 "d938a5667f479e3eb5b3c7faefdb37493aa0585cc5ea2367e1b660db0209e6fc",
                 "d938a5667f479e3eb5b3c7faefdb37493aa0585cc5ea2367e1b660db0209e6fd",
                 "d938a5667f479e3eb5b3c7faefdb37493aa0585cc5ea2367e1b660db0209e6fe",
                 "d938a5667f479e3eb5b3c7faefdb37493aa0585cc5ea2367e1b660db0209e6ff",
                 "2c9c52b33fa3cf1f5ad9e3fd77ed9ba5b294b8933722e9a500e698ca4cf7632d",
                 "2c9c52b33fa3cf1f5ad9e3fd77ed9ba5b294b8933722e9a500e698ca4cf7632e",
                 "2c9c52b33fa3cf1f5ad9e3fd77ed9ba5b294b8933722e9a500e698ca4cf7632f",
                 "2c9c52b33fa3cf1f5ad9e3fd77ed9ba5b294b8933722e9a500e698ca4cf76330",
                 "7fffffffffffffffffffffffffffffffd576e73557a4501ddfe92f46681b209f",
                 "7fffffffffffffffffffffffffffffffd576e73557a4501ddfe92f46681b20a0",
                 "7fffffffffffffffffffffffffffffffd576e73557a4501ddfe92f46681b20a1",
                 "7fffffffffffffffffffffffffffffffd576e73557a4501ddfe92f46681b20a2",
                 "d363ad4cc05c30e0a5261c0288126459f85915d77825b696beebc5c2833ede11",
                 "d363ad4cc05c30e0a5261c0288126459f85915d77825b696beebc5c2833ede12",
                 "d363ad4cc05c30e0a5261c0288126459f85915d77825b696beebc5c2833ede13",
                 "d363ad4cc05c30e0a5261c0288126459f85915d77825b696beebc5c2833ede14",
                 "26c75a9980b861c14a4c38051024c8b4704d760ee95e7cd3de1bfdb1ce2c5a42",
                 "26c75a9980b861c14a4c38051024c8b4704d760ee95e7cd3de1bfdb1ce2c5a43",
                 "26c75a9980b861c14a4c38051024c8b4704d760ee95e7cd3de1bfdb1ce2c5a44",
                 "26c75a9980b861c14a4c38051024c8b4704d760ee95e7cd3de1bfdb1ce2c5a45"}) {
            out.push_back(B32Hex(h));
        }
        return out;
    }();
    return v;
}

const std::vector<B32>& EdgeTable()
{
    static const std::vector<B32> v = [] {
        B32 two128{}, top{};
        two128[15] = 1;
        top[0] = 0x80;
        std::vector<B32> out = {ZERO, Small(1), Small(2), Small(3), Small(7), AddSmall(N, -2), AddSmall(N, -1), N,
                                AddSmall(N, 1), AddSmall(N, 2), HALF, AddSmall(HALF, 1), AddSmall(P, -2),
                                AddSmall(P, -1), P, AddSmall(P, 1), AddSmall(P_MINUS_N, -1), P_MINUS_N,
                                AddSmall(P_MINUS_N, 1), MAX, top, two128, AddSmall(two128, -1), LAMBDA,
                                ModMul(LAMBDA, LAMBDA, N), BETA, ModMul(BETA, BETA, P)};
        for (const B32& s : EdgeScalars()) out.push_back(s);
        return out;
    }();
    return v;
}

// A 32-byte value, biased to edges: uniform, a table value, a table value +-4, or long runs of 00 or ff.
B32 Edge(Stream& st)
{
    const std::vector<B32>& t = EdgeTable();
    const unsigned char mode = st.Byte() % 8;
    if (mode < 3) return st.Get();
    if (mode < 5) return t[st.U32() % t.size()];
    if (mode == 5) {
        const B32 base = t[st.U32() % t.size()];
        return AddSmall(base, int(st.Byte() % 9) - 4);
    }
    B32 v = st.Get();
    const size_t len = st.Byte() % 32;
    const unsigned char fill = (st.Byte() & 1) ? 0xff : 0x00;
    if (mode == 6) std::fill(v.begin(), v.begin() + len, fill);
    else std::fill(v.end() - len, v.end(), fill);
    return v;
}
B32 Scalar(Stream& st)
{
    const B32 v = Mod(Edge(st), N);
    return IsZero(v) ? Small(1) : v;
}
void RandPoint(Stream& st, B32& x, B32& y)
{
    for (int i = 0; i < 64; i++) {
        x = Edge(st);
        if (YForX(x, y)) {
            if (st.Byte() & 1) y = Neg(y, P);
            return;
        }
    }
    x = Small(1);
    YForX(x, y);
}

struct Token {
    Bytes a, m, cc, b, c;
    B32 e, s, r;
};
// The mint, outside the code under test: A = k*G, B_ = Y + r*G, C_ = k*B_, C = k*Y, R1 = nonce*G, R2 = nonce*B_,
// e = SHA256 of the hex of R1, R2, A, C_ uncompressed, s = nonce + e*k mod n.
bool MakeToken(Stream& st, Token& t)
{
    const B32 k = Scalar(st);
    const B32 r = Scalar(st);
    const B32 nonce = Scalar(st);
    t.m.resize(32);
    for (unsigned char& b : t.m) b = st.Byte();
    CPubKey Y;
    if (!CashuHashToCurve(t.m, Y)) return false;
    const Bytes y = PkBytes(Y);
    Bytes rG, R1, R2;
    if (!PtG(k, t.a) || !PtG(r, rG) || !PtAdd(y, rG, t.b) || !PtMul(t.b, k, t.c) || !PtMul(y, k, t.cc) ||
        !PtG(nonce, R1) || !PtMul(t.b, nonce, R2)) {
        return false;
    }
    std::string hex;
    for (const Bytes* pt : {&R1, &R2, &t.a, &t.c}) {
        secp256k1_pubkey p;
        if (!Parse(*pt, p)) return false;
        hex += Hex(Ser(p, false));
    }
    CSHA256().Write((const unsigned char*)hex.data(), hex.size()).Finalize(t.e.data());
    t.s = ModAdd(nonce, ModMul(t.e, k, N), N);
    t.r = r;
    return true;
}

Case GenKey(Stream& st)   // G1: keys
{
    Case c("key", "");
    const B32 x = Edge(st);
    B32 y;
    const bool on = YForX(x, y);
    if (!on || (st.Byte() & 3) == 0) y = Edge(st);
    else if (st.Byte() & 1) y = Neg(y, P);
    Bytes k;
    switch (st.Byte() % 12) {
    case 0: case 1: case 2: k = Enc33(x, y); break;
    case 3: k = Key33(2 + (st.Byte() & 1), x); break;
    case 4: case 5: k = Key65(4, x, y); break;
    case 6: k = Key65(6, x, y); break;
    case 7: k = Key65(7, x, y); break;
    case 8: k = Key33(st.Byte(), x); break;
    case 9: k = Key65(st.Byte(), x, y); break;
    default: {
        static const size_t LENS[] = {0, 1, 32, 33, 34, 64, 65, 66};
        Bytes base = Key65(st.Byte(), x, y);
        base.push_back(st.Byte());
        k.assign(base.begin(), base.begin() + LENS[st.Byte() % 8]);
    }
    }
    return c.Add("k", k);
}

Case GenVerify(Stream& st)   // G2: verify, with high-S twins, bit flips and other keys
{
    Case c("sig", "");
    const B32 sk = Scalar(st);
    const bool fComp = st.Byte() & 1;
    CKey key;
    key.Set(sk.begin(), sk.end(), fComp);
    CPubKey pub = key.GetPubKey();
    B32 h = Edge(st), r, s;
    if (Less(h, N)) {
        Bytes der, c64;
        key.Sign(U256(h), der);
        DerToCompact(der, c64);
        std::copy(c64.begin(), c64.begin() + 32, r.begin());
        std::copy(c64.begin() + 32, c64.end(), s.begin());
    } else {
        r = Edge(st);
        s = Edge(st);
    }
    bool fFlipDer = false;
    switch (st.Byte() % 8) {
    case 2: s = Neg(s, N); break;
    case 3: fFlipDer = true; break;
    case 4: { const unsigned char bit = st.Byte(); h[bit / 8] ^= 1 << (bit % 8); break; }
    case 5: r = Edge(st); s = Edge(st); break;
    case 6: {
        const B32 sk2 = Scalar(st);
        CKey k2;
        k2.Set(sk2.begin(), sk2.end(), fComp);
        pub = k2.GetPubKey();
        break;
    }
    case 7: s = Edge(st); break;
    default: break;
    }
    Bytes der = Der(r, s);
    if (fFlipDer) {
        const uint32_t bit = st.U32() % (der.size() * 8);
        der[bit / 8] ^= 1 << (bit % 8);
    }
    return c.Add("k", PkBytes(pub)).Add("h", h).Add("s", der).Add("c", Cat(r, s));
}

Case GenRecover(Stream& st)   // G3: recovery, every header byte
{
    Case c("rec", "");
    const B32 h = Edge(st);
    B32 r, s;
    unsigned char hdr;
    const unsigned char mode = st.Byte() % 4;
    if (mode < 3 && Less(h, N)) {
        const B32 sk = Scalar(st);
        const bool fComp = st.Byte() & 1;
        CKey key;
        key.Set(sk.begin(), sk.end(), fComp);
        Bytes sc;
        key.SignCompact(U256(h), sc);
        hdr = sc[0];
        std::copy(sc.begin() + 1, sc.begin() + 33, r.begin());
        std::copy(sc.begin() + 33, sc.end(), s.begin());
        if (mode == 1) s = Neg(s, N);
        if (mode == 2) hdr = st.Byte();
    } else {
        r = Edge(st);
        s = Edge(st);
        hdr = st.Byte();
    }
    return c.Add("h", h).Add("s", Cat(Bytes{hdr}, Cat(r, s)));
}

Case GenOps(Stream& st)   // G4: point operations
{
    Case c("ops", "");
    B32 x, y, qx, qy;
    RandPoint(st, x, y);
    const bool fComp = st.Byte() & 1;
    auto enc = [fComp](const B32& X, const B32& Y) { return fComp ? Enc33(X, Y) : Key65(4, X, Y); };
    c.Add("p", enc(x, y));
    qx = x;
    qy = y;
    switch (st.Byte() % 6) {
    case 0: break;
    case 1: qy = Neg(y, P); break;
    case 2: qx = ModMul(x, BETA, P); break;
    case 3: qx = ModMul(x, BETA, P); qy = Neg(y, P); break;
    default: RandPoint(st, qx, qy);
    }
    c.Add("q", enc(qx, qy));
    switch (st.Byte() % 4) {
    case 0: c.Add("r", enc(x, Neg(y, P))); break;
    case 1: c.Add("r", enc(qx, Neg(qy, P))); break;
    case 2: { B32 rx, ry; RandPoint(st, rx, ry); c.Add("r", enc(rx, ry)); break; }
    default: break;
    }
    return c.Add("t", Edge(st));
}

Case GenH2c(Stream& st)   // G5: hash to curve
{
    Bytes m(st.Byte() % 80);
    for (unsigned char& b : m) b = st.Byte();
    return Case("h2c", "").Add("m", m);
}

Case TokenCase(const std::string& name, const Token& t)
{
    return Case("token", name).Add("a", t.a).Add("m", t.m).Add("cc", t.cc).Add("b", t.b).Add("c", t.c)
                              .Add("e", t.e).Add("s", t.s).Add("r", t.r);
}

Case GenToken(Stream& st)   // G6: tokens from the mint above, some changed
{
    Token t;
    if (!MakeToken(st, t)) return GenH2c(st);
    switch (st.Byte() % 10) {
    case 4: t.e[st.Byte() % 32] ^= 1; break;
    case 5: t.s[st.Byte() % 32] ^= 1; break;
    case 6: t.s = Edge(st); break;
    case 7: std::swap(t.b, t.c); break;
    case 8: t.r = Edge(st); break;
    case 9: { B32 x, y; RandPoint(st, x, y); t.a = Enc33(x, y); break; }
    default: break;
    }
    return TokenCase("", t);
}

Case GenSign(Stream& st)   // G7: signing, hashes below n
{
    const B32 k = Edge(st);
    B32 h = Edge(st);
    if (!Less(h, N)) h = Mod(h, N);
    return Case("ckey", "").Add("k", k).Add("z", std::string((st.Byte() & 1) ? "1" : "0")).Add("h", h);
}

typedef Case (*GenFn)(Stream&);
const GenFn GROUPS[7] = {GenKey, GenVerify, GenRecover, GenOps, GenH2c, GenToken, GenSign};
const uint64_t CHUNK = 100000;

std::string Eval(const Case& c);

// SHA-256 of the lines of cases [lo, hi) of group g; with dump, each line is also written there.
std::string RunGroup(int g, const B32& seed, uint64_t lo, uint64_t hi, FILE* dump)
{
    CSHA256 acc;
    for (uint64_t i = lo; i < hi; i++) {
        Stream st(g, seed, i);
        Case c = GROUPS[g - 1](st);
        c.name = strprintf("%u", i);
        const std::string line = Line(c, Eval(c)) + "\n";
        if (dump) fprintf(dump, "G%d %s", g, line.c_str());
        acc.Write((const unsigned char*)line.data(), line.size());
    }
    unsigned char d[32];
    acc.Finalize(d);
    return HexStr(d, d + 32);
}

std::string Eval(const Case& c)
{
    const std::string& k = c.kind;
    if (k == "key") return EvalKey(c.B("k"));
    if (k == "sig") {
        const Bytes c64 = c.B("c");
        return EvalSig(c.B("k"), U256(c.S("h")), c.B("s"), c.Has("c") ? &c64 : nullptr);
    }
    if (k == "rec") return EvalRec(U256(c.S("h")), c.B("s"), c.Has("full"));
    if (k == "rsweep") {
        const uint256 h = U256(c.S("h"));
        const Bytes rs = c.B("rs");
        return Sweep([&](unsigned char b) { return EvalRec(h, Cat(Bytes{b}, rs), false); });
    }
    if (k == "ksweep") {
        const Bytes base = c.B("base");
        const size_t len = std::stoul(c.Get("len"));
        return Sweep([&](unsigned char b) {
            Bytes key(base.begin(), base.begin() + len);
            key[0] = b;
            return EvalKey(key);
        });
    }
    if (k == "ops") return EvalOps(c);
    if (k == "dleq") return EvalDleq(c.B("a"), c.B("b"), c.B("c"), c.S("e"), c.S("s"));
    if (k == "h2c") return EvalH2c(c.B("m"));
    if (k == "hashe") return EvalHashE(c);
    if (k == "proof") return EvalProof(c);
    if (k == "reblind") return EvalReblind(c);
    if (k == "token") return EvalToken(c);
    if (k == "ckey") return EvalCKey(c.S("k"), c.Get("z") == "1", U256(c.S("h")));
    if (k == "bip32") return EvalBip32(c);
    if (k == "wp") return EvalWp(std::stoi(c.Get("tc")));
    if (k == "shs") return EvalSighash(c.S("sk"));
    if (k == "bulk") return "sha=" + RunGroup(std::stoi(c.name.substr(1)), c.S("seed"), 0, std::stoull(c.Get("n")), nullptr);
    return "unknown kind";
}

const char* const HEADER = "secp_equiv 1: kind|name|inputs|results. Regenerate only as contrib/devtools/secp256k1-update.md says.";
B32 BulkSeed() { return Sha("secp_equiv bulk 1"); }

// --- the named corpus (built only when writing the golden file) ---

B32 ModInv(const B32& a, const B32& m)
{
    Bn x(a), q(m), r;
    if (!BN_mod_inverse(r.get(), x.get(), q.get(), BnCtx())) return ZERO;
    return r.Get();
}
B32 DivN(const B32& a, const B32& b) { return ModMul(a, ModInv(b, N), N); }
B32 HN(const std::string& tag) { B32 v = Mod(Sha(tag), N); return IsZero(v) ? Small(1) : v; }
bool IsHigh(const B32& s) { return Less(HALF, s); }
bool Affine(const Bytes& pt, B32& x, B32& y)
{
    secp256k1_pubkey p;
    if (!Parse(pt, p)) return false;
    const Bytes u = Ser(p, false);
    std::copy(u.begin() + 1, u.begin() + 33, x.begin());
    std::copy(u.begin() + 33, u.end(), y.begin());
    return true;
}

// A key from a fixed tag whose compressed form starts with prefix.
CKey TagKey(const std::string& tag, unsigned char prefix)
{
    for (int i = 0;; i++) {
        const B32 sk = Sha(tag + " " + std::to_string(i));
        CKey k;
        k.Set(sk.begin(), sk.end(), true);
        if (k.IsValid() && k.GetPubKey()[0] == prefix) return k;
    }
}
B32 SecretOf(const CKey& k) { B32 v; std::copy(k.begin(), k.end(), v.begin()); return v; }
Bytes Uncompressed(const CPubKey& pk) { secp256k1_pubkey p; Parse(PkBytes(pk), p); return Ser(p, false); }
void SplitRS(const Bytes& c64, B32& r, B32& s)
{
    std::copy(c64.begin(), c64.begin() + 32, r.begin());
    std::copy(c64.begin() + 32, c64.begin() + 64, s.begin());
}

struct Corpus {
    CKey k1, k2;
    Bytes K1, K2, K1u;   // K1 and K2 compressed, K1 uncompressed
    B32 h0, h1;          // h0: K1's signature over it has a padded R
    Bytes der0, c0;      // K1's signature over h0
    B32 r0, s0;
    std::vector<Case> v;
    Case& Add(const Case& c) { v.push_back(c); return v.back(); }
    void Sig(const std::string& name, const Bytes& k, const B32& h, const Bytes& sig, const Bytes* c64 = nullptr)
    {
        Case& c = Add(Case("sig", name).Add("k", k).Add("h", h).Add("s", sig));
        if (c64) c.Add("c", *c64);
    }
    void SigRS(const std::string& name, const Bytes& k, const B32& h, const B32& r, const B32& s)
    {
        const Bytes c64 = Cat(r, s);
        Sig(name, k, h, Der(r, s), &c64);
    }
};

void BuildKeys(Corpus& C)
{
    auto key = [&](const std::string& name, const Bytes& k) { C.Add(Case("key", name).Add("k", k)); };
    key("K1", C.K1);
    key("K2", C.K2);
    B32 x3 = Small(5), y;
    while (YForX(x3, y)) x3 = AddSmall(x3, 1);
    key("K3", Key33(2, x3));
    key("K4", Key33(2, P));
    for (unsigned char b : {0x00, 0x01, 0x04, 0x05, 0x06, 0x07, 0x08, 0xff}) {
        Bytes k = C.K1;
        k[0] = b;
        key(strprintf("K5.%02x", b), k);
    }
    key("K6", C.K1u);
    const bool odd = C.K1u[64] & 1;
    Bytes k7 = C.K1u, k8 = C.K1u, k9 = C.K1u, k65 = C.K1u;
    k7[0] = odd ? 7 : 6;
    k8[0] = odd ? 6 : 7;
    k9[64] ^= 1;
    k65[0] = 2;
    key("K7", k7);
    key("K8", k8);
    key("K9", k9);
    key("K10", Bytes());
    key("K11.32", Bytes(C.K1.begin(), C.K1.begin() + 32));
    key("K11.34", Cat(C.K1, Bytes{0}));
    key("K12.1", Bytes{0x02});
    key("K12.65", k65);
    key("K12.66", Cat(C.K1u, Bytes{0}));
    Bytes big = C.K1u;
    big.resize(4000, 0);
    key("K12.4000", big);
    Bytes k13(1313, 0x5a);
    k13[0] = 0x09;
    key("K13", k13);
    // x at its edges under each first byte, with both roots (y = 1 and p - 1 where x has no point)
    const B32 xs[] = {ZERO, Small(1), AddSmall(P, -1), P, AddSmall(P, 1), MAX};
    const char* const xn[] = {"0", "1", "p-1", "p", "p+1", "max"};
    for (size_t i = 0; i < 6; i++) {
        B32 yy;
        if (!YForX(xs[i], yy)) yy = Small(1);
        key(strprintf("x.%s.02", xn[i]), Key33(2, xs[i]));
        key(strprintf("x.%s.03", xn[i]), Key33(3, xs[i]));
        for (unsigned char pre : {0x04, 0x06, 0x07}) {
            key(strprintf("x.%s.%02x.y", xn[i], pre), Key65(pre, xs[i], yy));
            key(strprintf("x.%s.%02x.-y", xn[i], pre), Key65(pre, xs[i], Neg(yy, P)));
        }
    }
    // every first byte, at each length (length 0 is K10)
    const Bytes base = Cat(C.K1u, Bytes{0});
    for (int len : {1, 32, 33, 34, 64, 65, 66}) C.Add(Case("ksweep", strprintf("len%d", len)).Add("base", base).Add("len", strprintf("%d", len)));
}

void BuildSigs(Corpus& C)
{
    // S1: canonical signatures over 64 (key, hash) pairs, then K1's first signatures of DER length 68 and 69
    for (int i = 0; i < 64; i++) {
        const B32 sk = HN(strprintf("secp_equiv S1 key %d", i));
        const B32 h = Sha(strprintf("secp_equiv S1 hash %d", i));
        CKey key;
        key.Set(sk.begin(), sk.end(), i % 2 == 0);
        Bytes der, c64;
        key.Sign(U256(h), der);
        DerToCompact(der, c64);
        C.Sig(strprintf("S1.%d", i), PkBytes(key.GetPubKey()), h, der, &c64);
        if (i < 8) {   // S2 for these: the high-S twin
            B32 r, s;
            SplitRS(c64, r, s);
            C.SigRS(strprintf("S2.%d", i), PkBytes(key.GetPubKey()), h, r, Neg(s, N));
        }
    }
    bool f68 = false, f69 = false;
    for (int j = 0; j < 2000000 && !(f68 && f69); j++) {
        const B32 h = Sha(strprintf("secp_equiv S1 length %d", j));
        Bytes der, c64;
        C.k1.Sign(U256(h), der);
        if ((der.size() == 68 && !f68) || (der.size() == 69 && !f69)) {
            (der.size() == 68 ? f68 : f69) = true;
            DerToCompact(der, c64);
            C.Sig(strprintf("S1.len%u", der.size()), C.K1, h, der, &c64);
        }
    }
    const Bytes R = DerInt(C.r0), S = DerInt(C.s0), IR = Asn(0x02, R), IS = Asn(0x02, S);
    const Bytes Rraw(R.begin() + (R[0] == 0 ? 1 : 0), R.end());   // R without its sign pad
    auto sig = [&](const std::string& name, const Bytes& s) { C.Sig(name, C.K1, C.h0, s); };
    C.Sig("S1.base", C.K1, C.h0, C.der0, &C.c0);
    C.SigRS("S2.base", C.K1, C.h0, C.r0, Neg(C.s0, N));
    sig("S3.r", Asn(0x30, Cat(Asn(0x02, Cat(Bytes{0}, R)), IS)));
    sig("S3.s", Asn(0x30, Cat(IR, Asn(0x02, Cat(Bytes{0}, S)))));
    sig("S4.seq", Asn(0x30, Cat(IR, IS), true));
    sig("S4.r", Asn(0x30, Cat(Asn(0x02, R, true), IS)));
    sig("S4.s", Asn(0x30, Cat(IR, Asn(0x02, S, true))));
    sig("S5.trail", Cat(C.der0, Bytes{0x00}));
    sig("S5.hashtype", Cat(C.der0, Bytes{0x01}));
    sig("S6.seq", Asn(0x31, Cat(IR, IS)));
    sig("S6.r", Asn(0x30, Cat(Asn(0x03, R), IS)));
    sig("S6.s", Asn(0x30, Cat(IR, Asn(0x03, S))));
    Bytes d = C.der0;
    d[1]++;
    sig("S7.len+1", d);
    d = C.der0;
    d[1]--;
    sig("S7.len-1", d);
    d = C.der0;
    d[3] = d.size();
    sig("S7.rlen", d);
    sig("S8.rneg", Asn(0x30, Cat(Asn(0x02, Rraw), IS)));
    const Bytes Shigh = DerInt(Neg(C.s0, N));
    sig("S8.sneg", Asn(0x30, Cat(IR, Asn(0x02, Bytes(Shigh.begin() + (Shigh[0] == 0 ? 1 : 0), Shigh.end())))));
    sig("S8.r0len", Asn(0x30, Cat(Asn(0x02, Bytes()), IS)));
    sig("S8.s0len", Asn(0x30, Cat(IR, Asn(0x02, Bytes()))));
    C.SigRS("S9.r0", C.K1, C.h0, ZERO, C.s0);
    C.SigRS("S9.s0", C.K1, C.h0, C.r0, ZERO);
    C.SigRS("S10.rn", C.K1, C.h0, N, C.s0);
    C.SigRS("S10.sn", C.K1, C.h0, C.r0, N);
    C.SigRS("S10.rn+1", C.K1, C.h0, AddSmall(N, 1), C.s0);
    C.SigRS("S10.shalf", C.K1, C.h0, C.r0, HALF);
    C.SigRS("S10.shalf+1", C.K1, C.h0, C.r0, AddSmall(HALF, 1));
    sig("S11.0", Bytes());
    sig("S11.1", Bytes{0x30});
    sig("S11.7", Bytes{0x30, 0x05, 0x02, 0x01, 0x01, 0x02, 0x00});
    sig("S11.8", Bytes{0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01});
    for (size_t want : {73, 80, 81, 520}) {   // R padded with zeros to the length
        for (size_t z = 0; z < 600; z++) {
            const Bytes s = Asn(0x30, Cat(Asn(0x02, Cat(Bytes(z, 0), R)), IS));
            if (s.size() == want) { sig(strprintf("S11.%u", want), s); break; }
        }
    }
    sig("S12.compact", C.c0);
    Bytes sc;
    C.k1.SignCompact(U256(C.h0), sc);
    sig("S12.recoverable", sc);
    C.Sig("S1.wronghash", C.K1, C.h1, C.der0);
    C.Sig("S1.K2", C.K2, C.h0, C.der0);
    // r and s at their edges
    const B32 edges[] = {ZERO, Small(1), HALF, AddSmall(HALF, 1), AddSmall(N, -1), N, AddSmall(N, 1), MAX};
    const char* const en[] = {"0", "1", "half", "half+1", "n-1", "n", "n+1", "max"};
    for (int i = 0; i < 8; i++)
        for (int j = 0; j < 8; j++) C.SigRS(strprintf("rs.%s.%s", en[i], en[j]), C.K1, C.h0, edges[i], edges[j]);
    // the expected sighashes of sighash.json, signed by K1
    C.Add(Case("shs", "sighash").Add("sk", SecretOf(C.k1)));
    // Wycheproof, every case
    for (const auto& w : Wycheproof()) C.Add(Case("wp", strprintf("tc%d", w.first)).Add("tc", strprintf("%d", w.first)));
}

void BuildRecovery(Corpus& C)
{
    Bytes sc, scu;
    C.k1.SignCompact(U256(C.h0), sc);
    CKey k1u;
    k1u.Set(C.k1.begin(), C.k1.end(), false);
    k1u.SignCompact(U256(C.h0), scu);
    C.Add(Case("rec", "rec.c").Add("h", C.h0).Add("s", sc).Add("full", "1"));
    C.Add(Case("rec", "rec.u").Add("h", C.h0).Add("s", scu).Add("full", "1"));
    B32 r, s;
    SplitRS(Bytes(sc.begin() + 1, sc.end()), r, s);
    auto sweep = [&](const std::string& name, const B32& h, const B32& rr, const B32& ss) {
        C.Add(Case("rsweep", name).Add("h", h).Add("rs", Cat(rr, ss)));
    };
    sweep("rec.base", C.h0, r, s);
    sweep("rec.highs", C.h0, r, Neg(s, N));
    sweep("rec.wronghash", C.h1, r, s);
    sweep("rec.r0", C.h0, ZERO, s);
    sweep("rec.s0", C.h0, r, ZERO);
    sweep("rec.rn", C.h0, N, s);
    sweep("rec.sn", C.h0, r, N);
    sweep("rec.rmax", C.h0, MAX, s);
}

void BuildCashu(Corpus& C)
{
    // NUT-00 hash_to_curve vectors, then messages whose first valid counter is 5 or more
    for (const char* m : {"0000000000000000000000000000000000000000000000000000000000000000",
                          "0000000000000000000000000000000000000000000000000000000000000001",
                          "0000000000000000000000000000000000000000000000000000000000000002"}) {
        C.Add(Case("h2c", "nut00").Add("m", std::string(m)));
    }
    const uint32_t want[] = {6, 9, 13};
    size_t found = 0;
    for (uint32_t i = 0; found < 3; i++) {
        const std::string s = strprintf("secp_equiv h2c %u", i);
        const Bytes m(s.begin(), s.end());
        uint32_t left = 65536;
        CPubKey Y;
        CashuHashToCurveBudget(m, Y, left);
        if (65536 - left >= want[found]) {
            C.Add(Case("h2c", strprintf("h2c.tries%u", 65536 - left)).Add("m", m));
            found++;
        }
    }
    // NUT-12 hash_e and DLEQ vectors, with changes
    const std::string one = "020000000000000000000000000000000000000000000000000000000000000001";
    C.Add(Case("hashe", "nut12").Add("p0", one).Add("p1", one).Add("p2", one)
              .Add("p3", std::string("02a9acc1e48c25eeeb9289b5031cc57da9fe72f3fe2861d264bdc074209b107ba2")));
    const Bytes A1 = ParseHex("02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5");
    const Bytes B1 = ParseHex("02a9acc1e48c25eeeb9289b5031cc57da9fe72f3fe2861d264bdc074209b107ba2");
    const Bytes C1 = ParseHex("0244eccfc7a348274458bb38044c7f3c389b3c2086c7ec18b5812d2877ab937787");
    const B32 e1 = B32Hex("2a16ffee280aff3c429045607f9b8e0bf8b35910c44c1b20b9dfaf01b263d7b3");
    const B32 s1 = B32Hex("9df27731238334718d120d4f74611a7c668233f988e687ac3fb188f0a34a2dab");
    auto dleq = [&](const std::string& name, const Bytes& a, const Bytes& b, const Bytes& c, const B32& e, const B32& s) {
        C.Add(Case("dleq", name).Add("a", a).Add("b", b).Add("c", c).Add("e", e).Add("s", s));
    };
    B32 ef = e1, sf = s1;
    ef[31] ^= 1;
    sf[31] ^= 1;
    B32 x3 = Small(5), y;
    while (YForX(x3, y)) x3 = AddSmall(x3, 1);
    dleq("nut12.1", A1, B1, C1, e1, s1);
    dleq("nut12.1.e^1", A1, B1, C1, ef, s1);
    dleq("nut12.1.s^1", A1, B1, C1, e1, sf);
    dleq("nut12.1.swap", A1, C1, B1, e1, s1);
    dleq("nut12.1.e0", A1, B1, C1, ZERO, s1);
    dleq("nut12.1.s0", A1, B1, C1, e1, ZERO);
    dleq("nut12.1.en", A1, B1, C1, N, s1);
    dleq("nut12.1.sn", A1, B1, C1, e1, N);
    dleq("nut12.1.aoff", Key33(2, x3), B1, C1, e1, s1);
    dleq("nut12.1.coff", A1, B1, Key33(2, x3), e1, s1);
    const Bytes G = ParseHex("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798");
    const B32 e2 = B32Hex("9818e061ee51d5c8edc3342369a554998ff7b4381c8652d724cdf46429be73d9");
    const B32 s2 = B32Hex("9818e061ee51d5c8edc3342369a554998ff7b4381c8652d724cdf46429be73da");
    dleq("nut12.2", G, B1, B1, e2, s2);
    dleq("nut12.2.ss", G, B1, B1, s2, s2);
    // a NUT-12 proof, with changes
    const std::string secret = "daf4dd00a2b68a0858a80450f52c8a7d2ccf87d375e43e216e0c571f089f63e9";
    const Bytes vs(secret.begin(), secret.end());
    const Bytes Cp = ParseHex("024369d2d22a80ecf78f3937da9d5f30c1b9f74f0c32684d583cca0fa6a61cdcfc");
    const B32 ep = B32Hex("b31e58ac6527f34975ffab13e70a48b6d2b0d35abc4b03f0151f09ee1a9763d4");
    const B32 sp = B32Hex("8fbae004c59e754d71df67e392b6ae4e29293113ddc2ec86592a0431d16306d8");
    const B32 rp = B32Hex("a6d13fcd7a18442e6076f5e1e7c887ad5de40a019824bdfa9fe740d302e8d861");
    auto proof = [&](const std::string& name, const Bytes& a, const Bytes& m, const B32& e, const B32& s, const B32& r) {
        C.Add(Case("proof", name).Add("a", a).Add("m", m).Add("cc", Cp).Add("e", e).Add("s", s).Add("r", r));
    };
    Bytes vo = vs;
    vo[0] ^= 1;
    B32 rf = rp, epf = ep, spf = sp;
    rf[31] ^= 1;
    epf[31] ^= 1;
    spf[31] ^= 1;
    proof("nut12.p", G, vs, ep, sp, rp);
    proof("nut12.p.secret", G, vo, ep, sp, rp);
    proof("nut12.p.decoded", G, ParseHex(secret), ep, sp, rp);
    proof("nut12.p.r^1", G, vs, ep, sp, rf);
    proof("nut12.p.e^1", G, vs, epf, sp, rp);
    proof("nut12.p.s^1", G, vs, ep, spf, rp);
    proof("nut12.p.mint", A1, vs, ep, sp, rp);
    proof("nut12.p.r0", G, vs, ep, sp, ZERO);
    proof("nut12.p.rn", G, vs, ep, sp, N);
    CPubKey Yp;
    CashuHashToCurve(vs, Yp);
    for (const auto& r : std::vector<std::pair<std::string, B32>>{{"", rp}, {".r0", ZERO}, {".rn", N}})
        C.Add(Case("reblind", "nut12.rb" + r.first).Add("a", G).Add("y", PkBytes(Yp)).Add("cc", Cp).Add("r", r.second));
    C.Add(Case("ops", "sub.self").Add("p", A1).Add("q", A1));
    // tokens from the mint
    for (uint64_t i = 0; i < 4; i++) {
        Stream st(100, Sha("secp_equiv token"), i);
        Token t;
        if (MakeToken(st, t)) C.Add(TokenCase(strprintf("token.%u", i), t));
    }
}

void BuildCKeys(Corpus& C)
{
    const std::vector<B32>& T = EdgeScalars();
    const std::vector<std::pair<std::string, B32>> valid = {
        {"1", Small(1)}, {"2", Small(2)}, {"3", Small(3)}, {"half", HALF}, {"half+1", AddSmall(HALF, 1)},
        {"n-2", AddSmall(N, -2)}, {"n-1", AddSmall(N, -1)}, {"lambda", LAMBDA}, {"K1", SecretOf(C.k1)},
        {"t0", T[0]}, {"t8", T[8]}};
    for (const auto& k : valid)
        for (const char* z : {"1", "0"}) C.Add(Case("ckey", "ckey." + k.first + "." + z).Add("k", k.second).Add("z", std::string(z)).Add("h", C.h0));
    for (const auto& k : std::vector<std::pair<std::string, B32>>{{"0", ZERO}, {"n", N}, {"n+1", AddSmall(N, 1)}, {"max", MAX}})
        C.Add(Case("ckey", "ckey." + k.first).Add("k", k.second).Add("z", std::string("1")).Add("h", C.h0));
    C.Add(Case("bip32", "bip32.1").Add("seed", std::string("000102030405060708090a0b0c0d0e0f"))
              .Add("path", std::string("80000000,1,80000002,2,3b9aca00")));
    C.Add(Case("bip32", "bip32.2").Add("seed", std::string("fffcf9f6f3f0edeae7e4e1dedbd8d5d2cfccc9c6c3c0bdbab7b4b1aeaba8a5a29f9c999693908d8a8784817e7b7875726f6c696663605d5a5754514e4b484542"))
              .Add("path", std::string("0,ffffffff,1,fffffffe,2")));
    C.Add(Case("bip32", "bip32.3").Add("seed", std::string("4b381541583be4423346c643850da4b320e46a87ae3d2a4e6da11eba819cd4acba45d239319ac14f863b8d5ab5a0d0c64d2e8a1e7d1457df2e5a3c51c73235be"))
              .Add("path", std::string("80000000")));
}

// Edge cases of the point arithmetic.
void BuildPoints(Corpus& C)
{
    Bytes g1, g2;
    PtG(Small(1), g1);
    PtG(Small(2), g2);
    const B32 x0 = ModExp(Neg(Small(6), P), DivSmall(AddSmall(P, 2), 9), P);
    if (ModMul(ModMul(x0, x0, P), x0, P) != Neg(Small(6), P)) throw std::runtime_error("secp_equiv: cube root");
    B32 x1y;
    YForX(Small(1), x1y);

    std::vector<Bytes> pts;
    for (const B32& k : {Small(1), Small(2), LAMBDA, SecretOf(C.k1)}) {
        Bytes b;
        PtG(k, b);
        pts.push_back(b);
    }
    pts.push_back(Enc33(x0, Small(1)));
    pts.push_back(Enc33(Small(1), x1y));
    for (size_t i = 0; i < pts.size(); i++) {
        B32 x, y;
        Affine(pts[i], x, y);
        const B32 bx = ModMul(x, BETA, P), ny = Neg(y, P);
        auto op = [&](const std::string& tag, const Bytes& q) {
            return &C.Add(Case("ops", strprintf("pt.a.%u.%s", i, tag)).Add("p", pts[i]).Add("q", q));
        };
        op("pp", pts[i])->Add("t", LAMBDA);
        op("lp", Enc33(bx, y))->Add("t", LAMBDA);
        op("-lp", Enc33(bx, ny))->Add("t", LAMBDA);
        op("-p", Enc33(x, ny))->Add("t", LAMBDA);
        op("-p.q", Enc33(x, ny))->Add("r", pts[i] == g2 ? g1 : g2);
    }
    auto dleq = [&](const std::string& name, const Bytes& a, const Bytes& b, const Bytes& c, const B32& e, const B32& s) {
        C.Add(Case("dleq", name).Add("a", a).Add("b", b).Add("c", c).Add("e", e).Add("s", s));
    };
    for (int j = 0; j < 3; j++) {
        const B32 e = HN(strprintf("pt.a e %d", j)), s = HN(strprintf("pt.a s %d", j)), a = HN(strprintf("pt.a a %d", j));
        Bytes A, Bp, Cl, A1, C1, A0, C0;
        PtG(a, A);
        PtG(HN(strprintf("pt.a b %d", j)), Bp);
        PtMul(Bp, ModMul(LAMBDA, DivN(s, e), N), Cl);
        PtMul(Bp, a, C1);
        PtG(DivN(s, e), A0);
        PtMul(Bp, DivN(s, e), C0);
        dleq(strprintf("pt.a.r2.%d", j), A, Bp, Cl, e, s);
        dleq(strprintf("pt.a.r1.%d", j), A, Bp, C1, ModMul(LAMBDA, DivN(s, a), N), s);
        dleq(strprintf("pt.a.r1inf.%d", j), A0, Bp, C1, e, s);
        dleq(strprintf("pt.a.r2inf.%d", j), A, Bp, C0, e, s);
    }

    const std::vector<B32>& T = EdgeScalars();
    for (size_t i = 0; i < T.size(); i++) C.Add(Case("ops", strprintf("pt.b.op.%u", i)).Add("p", C.K1).Add("t", T[i]));
    {
        Stream st(101, Sha("secp_equiv pt.b"), 0);
        Token t;
        MakeToken(st, t);
        for (size_t i = 0; i < 20; i++) dleq(strprintf("pt.b.dq.%u", i), t.a, t.b, t.c, T[2 * i], T[(2 * i + 7) % T.size()]);
    }
    for (size_t i = 0; i < T.size(); i++) {
        const B32 t1 = T[i], t2 = T[T.size() - 1 - i];
        for (int j = 0; j < 64; j++) {
            const B32 k = HN(strprintf("pt.b k %u %d", i, j));
            Bytes R, Q;
            B32 x, y;
            PtG(k, R);
            Affine(R, x, y);
            const B32 r = Mod(x, N);
            const B32 s = DivN(r, t2);
            const B32 kt = ModSub(k, t1, N);
            if (IsZero(r) || IsHigh(s) || IsZero(kt) || !PtG(DivN(kt, t2), Q)) continue;
            C.SigRS(strprintf("pt.b.ec.%u", i), Q, ModMul(t1, s, N), r, s);
            break;
        }
    }

    const std::vector<std::pair<std::string, B32>> cs = {
        {"g", Small(1)}, {"-g", Neg(Small(1), N)}, {"2g", Small(2)}, {"-2g", Neg(Small(2), N)}, {"lg", LAMBDA}};
    for (const auto& cc : cs) {
        Bytes Q;
        PtG(cc.second, Q);
        for (int j = 0; j < 2; j++) {
            Bytes R;
            B32 x, y;
            PtG(HN(strprintf("pt.c k %s %d", cc.first, j)), R);
            Affine(R, x, y);
            const B32 r = Mod(x, N);
            B32 s = HN(strprintf("pt.c s %s %d", cc.first, j));
            if (IsHigh(s)) s = Neg(s, N);
            C.SigRS(strprintf("pt.c.%s.x%d", cc.first, j), Q, Neg(ModMul(cc.second, r, N), N), r, s);
        }
        for (int j = 0; j < 64; j++) {
            const B32 k = HN(strprintf("pt.c d %s %d", cc.first, j));
            Bytes R;
            B32 x, y;
            PtG(k, R);
            Affine(R, x, y);
            const B32 r = Mod(x, N);
            const B32 u2 = DivN(k, ModMul(Small(2), cc.second, N));
            const B32 s = DivN(r, u2);
            if (IsZero(r) || IsHigh(s)) continue;
            C.SigRS(strprintf("pt.c.%s.d", cc.first), Q, ModMul(cc.second, r, N), r, s);
            break;
        }
    }

    std::vector<std::pair<std::string, B32>> rs;
    for (B32 r = AddSmall(P_MINUS_N, -1); rs.size() < 4; r = AddSmall(r, -1)) {
        B32 y;
        if (YForX(ModAdd(r, N, P), y)) rs.emplace_back(strprintf("%u", rs.size()), r);
    }
    rs.emplace_back("pn", P_MINUS_N);
    rs.emplace_back("pn+1", AddSmall(P_MINUS_N, 1));
    for (size_t i = 0; i < rs.size(); i++) {
        const B32 r = rs[i].second;
        const B32 x = i < 4 ? ModAdd(r, N, P) : r;
        B32 s = HN(strprintf("pt.d s %u", i)), y;
        if (IsHigh(s)) s = Neg(s, N);
        const B32 m = HN(strprintf("pt.d m %u", i));
        Bytes Q = C.K1, sR, mG;
        if (YForX(x, y) && PtMul(Enc33(x, y), DivN(s, r), sR) && PtG(Neg(DivN(m, r), N), mG)) PtAdd(sR, mG, Q);
        C.SigRS("pt.d." + rs[i].first, Q, m, r, s);
        C.Add(Case("rsweep", "pt.d." + rs[i].first + ".rec").Add("h", m).Add("rs", Cat(r, s)));
    }

    const B32 yp = AddSmall(P, 1);
    for (int i = 0; i < 3; i++) {
        const B32 x = i == 0 ? x0 : i == 1 ? ModMul(x0, BETA, P) : ModMul(ModMul(x0, BETA, P), BETA, P);
        auto key = [&](const std::string& tag, const Bytes& k) { C.Add(Case("key", strprintf("pt.e.%d.%s", i, tag)).Add("k", k)); };
        key("04", Key65(4, x, Small(1)));
        key("06", Key65(6, x, Small(1)));
        key("07", Key65(7, x, Small(1)));
        key("04p", Key65(4, x, yp));
        key("06p", Key65(6, x, yp));
        key("07p", Key65(7, x, yp));
    }
    C.Add(Case("key", "pt.e.x1.04").Add("k", Key65(4, Small(1), x1y)));
    C.Add(Case("key", "pt.e.x1.04p").Add("k", Key65(4, AddSmall(P, 1), x1y)));
    C.Add(Case("key", "pt.e.x1.02p").Add("k", Enc33(AddSmall(P, 1), x1y)));
    B32 kx, ky;
    Affine(C.K1, kx, ky);
    const B32 nky = Neg(ky, P);
    C.Add(Case("key", "pt.e.k1.-y.04").Add("k", Key65(4, kx, nky)));
    C.Add(Case("key", "pt.e.k1.-y.06").Add("k", Key65(6, kx, nky)));
    C.Add(Case("key", "pt.e.k1.-y.07").Add("k", Key65(7, kx, nky)));
}

std::vector<Case> BuildCorpus()
{
    Corpus C;
    C.k1 = TagKey("secp_equiv K1", 0x02);
    C.k2 = TagKey("secp_equiv K2", 0x03);
    C.K1 = PkBytes(C.k1.GetPubKey());
    C.K2 = PkBytes(C.k2.GetPubKey());
    C.K1u = Uncompressed(C.k1.GetPubKey());
    for (int j = 0;; j++) {   // h0: one whose signature by K1 has a padded R
        C.h0 = Sha(strprintf("secp_equiv h0 %d", j));
        C.k1.Sign(U256(C.h0), C.der0);
        if (C.der0[3] == 33) break;
    }
    C.h1 = Sha("secp_equiv h1");
    DerToCompact(C.der0, C.c0);
    SplitRS(C.c0, C.r0, C.s0);
    BuildKeys(C);
    BuildSigs(C);
    BuildRecovery(C);
    BuildCashu(C);
    BuildPoints(C);
    BuildCKeys(C);
    for (int g = 1; g <= 7; g++) C.Add(Case("bulk", strprintf("G%d", g)).Add("seed", BulkSeed()).Add("n", std::string("10000")));
    return C.v;
}

void WriteGolden(const std::string& path)
{
    const std::vector<Case> cases = BuildCorpus();
    std::ofstream f(path);
    BOOST_REQUIRE_MESSAGE(f, "cannot write " << path);
    f << "[\n\"" << HEADER << "\"";
    std::map<std::string, size_t> kinds;
    size_t wpMismatch = 0;
    for (const Case& c : cases) {
        const std::string res = Eval(c);
        const std::string line = Line(c, res);
        BOOST_REQUIRE(line.find('"') == std::string::npos && line.find('\\') == std::string::npos);
        Case back;
        std::string res2;
        BOOST_REQUIRE(ParseLine(line, back, res2) && res2 == res && back.Inputs() == c.Inputs());
        if (c.kind != "bulk" && c.kind != "shs") BOOST_CHECK_MESSAGE(Eval(back) == res, "not reproducible: " << line);
        if (c.kind == "wp" && (res.compare(0, 3, "x=v") == 0) != (res.find(" S=1 ") != std::string::npos)) wpMismatch++;
        kinds[c.kind]++;
        f << ",\n\"" << line << "\"";
    }
    f << "\n]\n";
    f.close();
    std::string summary;
    for (const auto& k : kinds) summary += strprintf(" %s=%u", k.first, k.second);
    BOOST_TEST_MESSAGE("secp_equiv: wrote " << cases.size() << " cases to " << path << ":" << summary
                       << "; Wycheproof cases where VerifyStrict differs from the file's result: " << wpMismatch);
}

const char* Env(const char* name)
{
    const char* v = getenv(name);
    return (v && *v) ? v : nullptr;
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(secp_equiv_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(golden)
{
    if (const char* path = Env("FB_SECP_EQUIV_WRITE")) {
        WriteGolden(path);
        return;
    }
    const auto t0 = std::chrono::steady_clock::now();
    const UniValue lines = read_json(std::string(json_tests::secp_equiv, json_tests::secp_equiv + sizeof(json_tests::secp_equiv)));
    BOOST_REQUIRE(lines.size() > 1 && lines[0].get_str() == HEADER);
    size_t bad = 0;
    std::map<std::string, size_t> kinds;
    for (size_t i = 1; i < lines.size(); i++) {
        Case c;
        std::string expected;
        BOOST_REQUIRE_MESSAGE(ParseLine(lines[i].get_str(), c, expected), "unparsable golden line " << i);
        const std::string got = Eval(c);
        kinds[c.kind]++;
        if (got != expected && ++bad <= 20)
            BOOST_ERROR("secp_equiv " << c.kind << "|" << c.name << ": expected [" << expected << "] got [" << got << "]");
    }
    BOOST_CHECK_EQUAL(bad, 0U);
    BOOST_CHECK_EQUAL(Wycheproof().size(), 463U);
    BOOST_CHECK_EQUAL(kinds["wp"], Wycheproof().size());
    BOOST_CHECK_EQUAL(kinds["bulk"], 7U);
    const double secs = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
    BOOST_TEST_MESSAGE("secp_equiv golden: " << lines.size() - 1 << " lines, " << bad << " differ, " << secs << " s");
}

BOOST_AUTO_TEST_CASE(bulk)
{
    const char* nenv = Env("FB_SECP_EQUIV_N");
    if (!nenv) {
        BOOST_TEST_MESSAGE("secp_equiv bulk: FB_SECP_EQUIV_N is not set; nothing to run");
        return;
    }
    const uint64_t n = std::stoull(nenv);
    unsigned shard = 0, shards = 1;
    if (const char* s = Env("FB_SECP_EQUIV_SHARD")) BOOST_REQUIRE(sscanf(s, "%u/%u", &shard, &shards) == 2 && shard < shards);
    const bool dump = Env("FB_SECP_EQUIV_DUMP") && std::string(Env("FB_SECP_EQUIV_DUMP")) == "1";
    const int onlyGroup = Env("FB_SECP_EQUIV_GROUP") ? std::stoi(Env("FB_SECP_EQUIV_GROUP")) : 0;
    const long long onlyChunk = Env("FB_SECP_EQUIV_CHUNK") ? std::stoll(Env("FB_SECP_EQUIV_CHUNK")) : -1;
    const B32 seed = Env("FB_SECP_EQUIV_SEED") ? B32Hex(Env("FB_SECP_EQUIV_SEED")) : BulkSeed();
    FILE* out = stdout;
    if (const char* path = Env("FB_SECP_EQUIV_OUT")) out = fopen(path, "w");
    BOOST_REQUIRE(out);
    fprintf(out, "secp_equiv bulk seed %s n %llu shard %u/%u\n", Hex(seed).c_str(), (unsigned long long)n, shard, shards);
    const auto t0 = std::chrono::steady_clock::now();
    uint64_t done = 0;
    for (int g = 1; g <= 7; g++) {
        if (onlyGroup && g != onlyGroup) continue;
        for (uint64_t c = 0; c * CHUNK < n; c++) {
            if (c % shards != shard || (onlyChunk >= 0 && (long long)c != onlyChunk)) continue;
            const uint64_t lo = c * CHUNK, hi = std::min(n, lo + CHUNK);
            const std::string sha = RunGroup(g, seed, lo, hi, dump ? out : nullptr);
            if (!dump) fprintf(out, "G%d chunk %llu cases %llu-%llu sha256 %s\n", g, (unsigned long long)c,
                               (unsigned long long)lo, (unsigned long long)hi, sha.c_str());
            fflush(out);
            done += hi - lo;
        }
    }
    const double secs = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
    fprintf(stderr, "secp_equiv bulk: %llu cases in %.1f s (%.0f a second)\n", (unsigned long long)done, secs,
            secs > 0 ? done / secs : 0.0);
    BOOST_CHECK(out == stdout || fclose(out) == 0);
}

BOOST_AUTO_TEST_SUITE_END()
