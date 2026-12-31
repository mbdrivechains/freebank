// Copyright (c) 2026 The FreeBank developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
//
// fbrules: the ledger fingerprint (from the proofs session's spike 3).
// An ordered binary trie with one-child paths collapsed, hashed as qday's review of the state-root design sets out:
//   leaf   = SHA256(00 || CompactSize(len key) || key || SHA256(value))
//   branch = SHA256(01 || uint16 split bit, big endian || left || right)
//   empty  = 32 zero bytes
// Keys are compared as bytes. So that no key can be the start of another, each byte is read as nine bits: a 1 and then
// the byte's eight bits, with a 0 after the last byte. That keeps byte order. (The proofs session's addition; qday reviewed it 2026-12-25 and found it sound.)
//
// The same class serves both sides. A node holds the whole trie. A checker holds a part of it: the pieces it was given,
// and only the hash of everything else (a "stub"). Touching a stub throws Missing: nothing is ever guessed.
#ifndef FREEBANK_FBRULES_LEDGER_TRIE_H
#define FREEBANK_FBRULES_LEDGER_TRIE_H
#include <crypto/sha256.h>
#include <algorithm>
#include <cstdint>
#include <cstring>
#include <map>
#include <string>
#include <vector>

namespace ledger {

typedef std::string Bytes;
struct Hash { unsigned char b[32]; Hash() { memset(b, 0, 32); }
    bool operator==(const Hash& o) const { return memcmp(b, o.b, 32) == 0; } bool operator!=(const Hash& o) const { return !(*this == o); } };
struct Missing { std::string what; };
struct Bad { std::string what; };                 // evidence that doesn't parse
static const size_t MAX_KEY = 1024;               // a cap, as the design asks

inline Hash Sha(const Bytes& s) { Hash h; CSHA256().Write((const unsigned char*)s.data(), s.size()).Finalize(h.b); return h; }
inline void PutSize(Bytes& s, uint64_t n)
{
    if (n < 253) { s.push_back((char)n); return; }
    const int len = n <= 0xffff ? 2 : n <= 0xffffffffULL ? 4 : 8;
    s.push_back((char)(len == 2 ? 253 : len == 4 ? 254 : 255));
    for (int i = 0; i < len; i++) s.push_back((char)(n >> (8 * i)));
}
inline Hash LeafHash(const Bytes& key, const Hash& hv)
{
    Bytes s(1, '\0'); PutSize(s, key.size()); s += key; s.append((const char*)hv.b, 32); return Sha(s);
}
inline Hash BranchHash(uint32_t bit, const Hash& l, const Hash& r)
{
    unsigned char s[67]; s[0] = 1; s[1] = bit >> 8; s[2] = bit; memcpy(s + 3, l.b, 32); memcpy(s + 35, r.b, 32);
    Hash h; CSHA256().Write(s, 67).Finalize(h.b); return h;
}
inline int Bit(const Bytes& k, uint32_t i)
{
    const uint32_t q = i / 9, r = i % 9;
    if (q >= k.size()) return 0;
    return r == 0 ? 1 : ((unsigned char)k[q] >> (8 - r)) & 1;
}
inline uint32_t FirstDiff(const Bytes& a, const Bytes& b)   // a != b
{
    const size_t n = std::min(a.size(), b.size());
    size_t q = 0; while (q < n && a[q] == b[q]) q++;
    if (q == n) return 9 * q;                      // one ends here: its 0 against the other's 1
    unsigned char x = (unsigned char)a[q] ^ (unsigned char)b[q]; uint32_t r = 1; while (!(x & 0x80)) { x <<= 1; r++; }
    return 9 * q + r;
}

/** The root of a set of records, worked out from scratch and sharing no trie code with Trie below: the yardstick. */
inline Hash RootFromScratch(const std::vector<std::pair<const Bytes*, const Bytes*>>& v, size_t lo, size_t hi)
{
    if (lo == hi) return Hash();
    if (hi - lo == 1) return LeafHash(*v[lo].first, Sha(*v[lo].second));
    const uint32_t bit = FirstDiff(*v[lo].first, *v[hi - 1].first);   // sorted, so the ends differ first
    size_t a = lo, b = hi;                                             // the first record with that bit set
    while (a < b) { const size_t m = (a + b) / 2; if (Bit(*v[m].first, bit)) b = m; else a = m + 1; }
    return BranchHash(bit, RootFromScratch(v, lo, a), RootFromScratch(v, a, hi));
}
inline Hash RootFromScratch(const std::map<Bytes, Bytes>& m)
{
    std::vector<std::pair<const Bytes*, const Bytes*>> v;
    for (const auto& kv : m) v.push_back(std::make_pair(&kv.first, &kv.second));
    return RootFromScratch(v, 0, v.size());
}

struct Node {
    enum Kind : uint8_t { STUB, BRANCH, LEAF, LEAF_NOVALUE } kind = STUB;   // LEAF_NOVALUE: its key and its value's hash only
    uint8_t seen = 0, seenValue = 0, hashed = 0;
    uint16_t bit = 0;
    Hash h, hv;                                    // this node's hash (if hashed); a leaf's value hash
    Node* c[2] = {nullptr, nullptr};
    Bytes key, val;
};

class Trie {
public:
    Node* root = nullptr;
    Trie() {}
    ~Trie() { Free(root); }
    Trie(const Trie&) = delete; Trie& operator=(const Trie&) = delete;

    // ---- reading ----
    bool Get(const Bytes& k, Bytes* v = nullptr)
    {
        if (!root) return false;
        Node* l = Walk(k);
        if (l->key != k) return false;
        if (v) *v = Value(l);
        return true;
    }
    /** The first record at or after k (after k, if not inclusive). False: there is none. */
    bool LowerBound(const Bytes& k, bool inclusive, Bytes& out)
    {
        if (!root) return false;
        Node* l = Walk(k);
        const bool same = l->key == k;
        if (same && inclusive) { out = k; return true; }
        const uint32_t cb = same ? UINT32_MAX : FirstDiff(k, l->key);
        Node* n = root; Node* right = nullptr;     // the nearest subtree to the right of the path
        while (Open(n)->kind == Node::BRANCH && n->bit < cb) { const int b = Bit(k, n->bit); if (!b) right = n->c[1]; n = n->c[b]; }
        if (!same && Bit(k, cb) == 0) right = n;   // k comes before everything under n
        if (!right) return false;
        while (Open(right)->kind == Node::BRANCH) right = right->c[0];
        out = right->key;
        return true;
    }
    /** What writing k will need: the way to it, or to where it belongs. */
    void TouchForWrite(const Bytes& k) { if (root) Walk(k); }

    // ---- writing: put everything first, then erase (see Apply) ----
    void Put(const Bytes& k, const Bytes& v)
    {
        if (k.size() > MAX_KEY) throw Bad{"key too long"};
        Node* leaf = new Node; leaf->seen = 1; leaf->kind = Node::LEAF; leaf->key = k; leaf->val = v; leaf->hv = Sha(v);
        if (!root) { root = leaf; return; }
        Node* l;
        try { l = Walk(k); } catch (...) { delete leaf; throw; }
        if (l->key == k) { delete leaf; l->kind = Node::LEAF; l->val = v; l->hv = Sha(v); Dirty(k, UINT32_MAX); return; }
        const uint32_t cb = FirstDiff(k, l->key);
        Dirty(k, cb);
        Node** p = &root;
        while ((*p)->kind == Node::BRANCH && (*p)->bit < cb) p = &(*p)->c[Bit(k, (*p)->bit)];
        Node* b = new Node; b->seen = 1; b->kind = Node::BRANCH; b->bit = cb;
        const int side = Bit(k, cb); b->c[side] = leaf; b->c[1 - side] = *p; *p = b;
    }
    void Erase(const Bytes& k)
    {
        if (!root) return;
        Node* l = Walk(k);
        if (l->key != k) return;
        Dirty(k, UINT32_MAX);
        Node** pp = nullptr; Node** p = &root;     // pp: the link to the leaf's parent
        while ((*p)->kind == Node::BRANCH) { pp = p; p = &(*p)->c[Bit(k, (*p)->bit)]; }
        delete *p; *p = nullptr;
        if (!pp) return;                           // it was the only record
        Node* parent = *pp; Node* other = parent->c[0] ? parent->c[0] : parent->c[1];   // may be a stub: only its hash is needed
        parent->c[0] = parent->c[1] = nullptr; delete parent; *pp = other;
    }
    /** A block's writes: key -> (present, value). The order makes the ways given for each key always enough:
     *  1. put everything: a put walks only over nodes on its own way;
     *  2. settle which records to erase are there at all, while whatever shows that one isn't is still in place;
     *  3. erase those: an erase lifts its sibling without looking inside. */
    void Apply(const std::map<Bytes, std::pair<bool, Bytes>>& w)
    {
        for (const auto& kv : w) if (kv.second.first) Put(kv.first, kv.second.second);
        std::vector<const Bytes*> there;
        for (const auto& kv : w) if (!kv.second.first && Get(kv.first)) there.push_back(&kv.first);
        for (const Bytes* k : there) Erase(*k);
    }
    Hash Root() { return root ? HashOf(root) : Hash(); }

    // ---- evidence: the parts touched so far, everything else as a hash ----
    Bytes Evidence() { Bytes s; if (!root) s.push_back('\4'); else { HashOf(root); WriteNode(s, root); } return s; }
    void Forget() { Clear(root); }                 // start touching afresh
    /** Take evidence. The caller must compare Root() with the root it worked out itself before using anything here. */
    void Load(const Bytes& s)
    {
        Free(root); root = nullptr;
        size_t i = 0;
        if (s.empty()) throw Bad{"empty"};
        if (s[0] == '\4') i = 1; else root = ReadNode(s, i, -1);
        if (i != s.size()) throw Bad{"trailing bytes"};
    }
    size_t Count(int kind) const { size_t n = 0; CountIn(root, kind, n); return n; }
    /** Pieces held but never looked at. A checker with none was given nothing it didn't need. */
    size_t Unseen(Bytes* first = nullptr) const { size_t n = 0; UnseenIn(root, n, first); return n; }
    Node* Nth(int kind, size_t k) { return NthIn(root, kind, k); }
    int Depth() const { return DepthIn(root); }
    /** Tests only: take a piece away, leaving its hash. */
    void Stub(Node* n) { HashOf(root); for (Node*& c : n->c) { Free(c); c = nullptr; } n->kind = Node::STUB; n->key.clear(); n->val.clear(); }

private:
    static void Free(Node* n) { if (!n) return; Free(n->c[0]); Free(n->c[1]); delete n; }
    static void Clear(Node* n) { if (!n) return; n->seen = n->seenValue = 0; Clear(n->c[0]); Clear(n->c[1]); }
    static Node* Open(Node* n) { if (n->kind == Node::STUB) throw Missing{"a part of the ledger"}; n->seen = 1; return n; }
    static const Bytes& Value(Node* n) { if (n->kind != Node::LEAF) throw Missing{"a record's content"}; n->seenValue = 1; return n->val; }
    Node* Walk(const Bytes& k) { Node* n = root; while (Open(n)->kind == Node::BRANCH) n = n->c[Bit(k, n->bit)]; return n; }
    void Dirty(const Bytes& k, uint32_t before)
    {
        Node* n = root;
        while (true) { if (n->kind == Node::BRANCH && n->bit < before) { n->hashed = 0; n = n->c[Bit(k, n->bit)]; continue; }
            if (before == UINT32_MAX) n->hashed = 0; return; }
    }
    static const Hash& HashOf(Node* n)
    {
        if (n->kind == Node::STUB || n->hashed) return n->h;
        n->h = n->kind == Node::BRANCH ? BranchHash(n->bit, HashOf(n->c[0]), HashOf(n->c[1])) : LeafHash(n->key, n->hv);
        n->hashed = 1; return n->h;
    }
    static void WriteNode(Bytes& s, Node* n)
    {
        if (!n->seen) { s.push_back('\0'); s.append((const char*)HashOf(n).b, 32); return; }
        if (n->kind == Node::BRANCH) { s.push_back('\1'); s.push_back((char)(n->bit >> 8)); s.push_back((char)n->bit); WriteNode(s, n->c[0]); WriteNode(s, n->c[1]); return; }
        const bool value = n->seenValue && n->kind == Node::LEAF;
        s.push_back(value ? '\2' : '\3'); PutSize(s, n->key.size()); s += n->key;
        if (value) { PutSize(s, n->val.size()); s += n->val; } else s.append((const char*)n->hv.b, 32);
    }
    static Bytes Take(const Bytes& s, size_t& i, size_t n) { if (n > s.size() - i) throw Bad{"cut short"}; const Bytes r = s.substr(i, n); i += n; return r; }
    static uint64_t TakeSize(const Bytes& s, size_t& i)
    {
        const unsigned char c = Take(s, i, 1)[0]; if (c < 253) return c;
        const int len = c == 253 ? 2 : c == 254 ? 4 : 8; const Bytes b = Take(s, i, len); uint64_t n = 0;
        for (int j = 0; j < len; j++) n |= (uint64_t)(unsigned char)b[j] << (8 * j);
        if (n < 253 || (len > 2 && n <= 0xffff) || (len > 4 && n <= 0xffffffffULL)) throw Bad{"long size"};
        return n;
    }
    static Node* ReadNode(const Bytes& s, size_t& i, int parentBit)
    {
        struct Guard { Node* n; ~Guard() { Free(n); } } g{new Node}; Node* n = g.n;
        const char t = Take(s, i, 1)[0];
        if (t == '\0') { memcpy(n->h.b, Take(s, i, 32).data(), 32); }
        else if (t == '\1') {
            const Bytes b = Take(s, i, 2); n->bit = (unsigned char)b[0] << 8 | (unsigned char)b[1];
            if ((int)n->bit <= parentBit || n->bit >= 9 * (MAX_KEY + 1)) throw Bad{"split bits out of order"};   // also bounds the recursion
            n->kind = Node::BRANCH; n->c[0] = ReadNode(s, i, n->bit); n->c[1] = ReadNode(s, i, n->bit);
        } else if (t == '\2' || t == '\3') {
            const uint64_t len = TakeSize(s, i); if (len > MAX_KEY) throw Bad{"key too long"};
            n->key = Take(s, i, len);
            if (t == '\2') { n->kind = Node::LEAF; n->val = Take(s, i, TakeSize(s, i)); n->hv = Sha(n->val); }
            else { n->kind = Node::LEAF_NOVALUE; memcpy(n->hv.b, Take(s, i, 32).data(), 32); }
        } else throw Bad{"unknown piece"};
        g.n = nullptr; return n;
    }
    static void CountIn(const Node* n, int kind, size_t& r) { if (!n) return; if (n->kind == kind) r++; CountIn(n->c[0], kind, r); CountIn(n->c[1], kind, r); }
    static void UnseenIn(const Node* n, size_t& r, Bytes* first)
    {
        if (!n || n->kind == Node::STUB) return;
        if (!n->seen && r++ == 0 && first) *first = n->kind == Node::BRANCH ? "a branch" : n->key;
        UnseenIn(n->c[0], r, first); UnseenIn(n->c[1], r, first);
    }
    static Node* NthIn(Node* n, int kind, size_t& k) { if (!n) return nullptr; if (n->kind == kind && k-- == 0) return n; if (Node* r = NthIn(n->c[0], kind, k)) return r; return NthIn(n->c[1], kind, k); }
    static int DepthIn(const Node* n) { return !n ? 0 : 1 + std::max(DepthIn(n->c[0]), DepthIn(n->c[1])); }
};

} // namespace ledger
#endif // FREEBANK_FBRULES_LEDGER_TRIE_H
