// Copyright (c) 2026 The FreeBank developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// FR-1 package 1, BINDING step B1 (gateway docs/freebank/fr1/binding_arith.md s3.2): the completeness test. One row per
// payload field of every live credit op: its bytes in the populated payload, whether the input binding
// (CreditBindingHash) strips it or covers it, which field-list digests and ids it moves, and, where a signature leaves
// it out, why. It replaces creditbind_tests.cpp's per-op size pins: a field added to a payload fails here until it is
// classified, and a conditional field fails serializer_keys_check.py until each of its keys has a spec.
//
// What "covered" means. For a funder it is mechanical: every input signature of a credit version appends
// CreditBindingHash, so a BOUND field is signed. For a role signer (a drawer, an approver, a holder's pre-auth) it is
// what each spec's digests say, and for a STRIPPED field it is the reason written here: both are review checks.
// The test prints its table under --log_level=message.

#include <creditbind.h>
#include <credittrailer.h>

#include <bill.h>
#include <cashu.h>
#include <consensus_ops.h>
#include <deposit.h>
#include <hash.h>
#include <house.h>
#include <issued.h>
#include <note.h>
#include <pool.h>
#include <primitives/transaction.h>
#include <pubkey.h>
#include <script/interpreter.h>
#include <script/script_error.h>
#include <settle.h>
#include <streams.h>
#include <token.h>
#include <tinyformat.h>
#include <version.h>

#include <test/test_bitcoin.h>

#include <algorithm>
#include <functional>
#include <limits>
#include <map>
#include <set>
#include <string.h>
#include <string>
#include <type_traits>
#include <vector>

#include <boost/test/unit_test.hpp>

namespace {

// -- populating ----------------------------------------------------------------------------------------------------

/** Reads an endless run of 0x01 bytes (every integer non-zero, every vector and string one element long, every
 *  optional trailer present), but for one byte, a keyed payload's mode key, which reads as the key value. */
class KeyedOnesReader
{
    size_t m_pos = 0;
    const size_t m_nKeyAt;
    const uint8_t m_nKey;

public:
    KeyedOnesReader(size_t nKeyAt, uint8_t nKey) : m_nKeyAt(nKeyAt), m_nKey(nKey) {}
    int GetType() const { return SER_NETWORK; }
    int GetVersion() const { return PROTOCOL_VERSION; }
    void read(char* dst, size_t n)
    {
        memset(dst, 0x01, n);
        if (m_nKeyAt >= m_pos && m_nKeyAt < m_pos + n)
            dst[m_nKeyAt - m_pos] = (char)m_nKey;
        m_pos += n;
    }
    bool empty() const { return false; }
    template <typename T>
    KeyedOnesReader& operator>>(T& obj)
    {
        ::Unserialize(*this, obj);
        return *this;
    }
};

template <typename T>
std::vector<unsigned char> Enc(const T& p)
{
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << p;
    return std::vector<unsigned char>(ss.begin(), ss.end());
}

/** Decodes the whole of vch, as the families and the binding do. */
template <typename T>
bool Dec(const std::vector<unsigned char>& vch, T& p)
{
    try {
        CDataStream ss(vch, SER_NETWORK, PROTOCOL_VERSION);
        ss >> p;
        return ss.empty();
    } catch (const std::exception&) {
        return false;
    }
}

CMutableTransaction Credit(int32_t nVersion, uint8_t nOp, const std::vector<unsigned char>& vch)
{
    CMutableTransaction m;
    m.nVersion = nVersion;
    switch (nVersion) {
    case TRANSACTION_BILL_VERSION: m.nBillOp = nOp; m.vchBillPayload = vch; break;
    case TRANSACTION_HOUSE_VERSION: m.nHouseOp = nOp; m.vchHousePayload = vch; break;
    case TRANSACTION_NOTE_VERSION: m.nNoteOp = nOp; m.vchNotePayload = vch; break;
    case TRANSACTION_DEPOSIT_VERSION: m.nDepositOp = nOp; m.vchDepositPayload = vch; break;
    case TRANSACTION_POOL_VERSION: m.nPoolOp = nOp; m.vchPoolPayload = vch; break;
    case TRANSACTION_SETTLE_VERSION: m.nSettleOp = nOp; m.vchSettlePayload = vch; break;
    case TRANSACTION_TOKEN_VERSION: m.nIssuedOp = nOp; m.vchIssuedPayload = vch; break;
    }
    m.vin.push_back(CTxIn(COutPoint(uint256S("0a"), 0)));
    m.vout.push_back(CTxOut(1000, CScript() << OP_TRUE));
    return m;
}

uint256 Bind(const CMutableTransaction& m) { return CreditBindingHashUncached(CTransaction(m)); }

/** The binding's encoding: op, tag (1 decoded, 0 raw), the form, the (here empty) annex. */
uint256 Expected(uint8_t nOp, uint8_t nTag, const std::vector<unsigned char>& vchForm)
{
    CHashWriter ss(SER_GETHASH, 0);
    ss << nOp << nTag;
    if (nTag == 1)
        ss.write((const char*)vchForm.data(), vchForm.size());
    else
        ss << vchForm;
    ss << std::vector<CIssuedOut>();
    return ss.GetHash();
}

// -- one field's mutation (same layout, its own bytes only) and Strip()'s clearing ------------------------------------

// Every byte of the field flips (a vector's: its first element's), so a row whose declared size is off shows at both
// ends of its span.
template <typename X>
typename std::enable_if<std::is_integral<X>::value>::type Mutate(X& x) { x = (X)~x; }
inline void Mutate(bool& f) { f = !f; }
template <typename H>
void FlipAll(H& h) { for (unsigned char& c : h) c = ~c; }
inline void Mutate(uint160& h) { FlipAll(h); }
inline void Mutate(uint256& h) { FlipAll(h); }
inline void Mutate(COutPoint& o) { FlipAll(o.hash); o.n = ~o.n; }
inline void Mutate(std::string& s) { s.at(0) = ~s.at(0); }
template <typename X>
void Mutate(std::vector<X>& v) { Mutate(v.at(0)); }

template <typename X>
typename std::enable_if<std::is_integral<X>::value>::type Clear(X& x) { x = 0; }
inline void Clear(bool& f) { f = false; }
inline void Clear(uint160& h) { h.SetNull(); }
inline void Clear(uint256& h) { h.SetNull(); }
inline void Clear(COutPoint& o) { o.SetNull(); }
inline void Clear(std::string& s) { s.clear(); }
template <typename X>
void Clear(std::vector<X>& v) { v.clear(); }

// -- the table's shape (binding_arith.md s3.2) -------------------------------------------------------------------------

enum class Cover { STRIPPED, BOUND };   // STRIPPED: creditbind.cpp's Strip() clears it; BOUND: in the binding form

enum class DigestKind {
    ID,         // an id or challenge the field feeds; no reason follows from leaving it out
    SIG,        // a role signer's digest over a field list: a BOUND field it leaves out needs its own reason
    SIG_PART,   // a role signer's digest over a declared part: the digest says which part, and why the rest is not its
    TX,         // a digest over the whole tx (it hashes the binding): moves for every BOUND field, and for the listed
                // STRIPPED ones it adds
};

template <typename T>
struct FieldRow {
    std::string name;
    size_t nBytes;                       // its bytes in the populated form, length prefix included
    std::function<void(T&)> fnMutate;    // changes this field only (null only for a keyed spec's key, see PayloadSpec)
    std::function<void(T&)> fnClear;     // what Strip() does to it
    Cover cover;
    std::vector<std::string> vMoves;     // the field-list digests and ids it must move
    const char* strWhy;                  // required: STRIPPED, or BOUND but left out of a SIG digest
};

template <typename T>
struct Digest {
    std::string name;
    DigestKind kind;
    std::function<uint256(const T&)> fn;   // as consensus calls it, the payload's own fields from the payload, the rest
                                           // (the record's permanent ids, the tx's prevouts) fixed
    const char* strWhy;                    // required for SIG_PART
};

template <typename T>
struct PayloadSpec {
    const char* pszStruct;
    int nVersion;
    uint8_t nOp;
    const char* pszOp;                     // the op table's name
    int nKey;                              // -1: populated as is; else the key row's byte reads as this (BA-5)
    const char* pszKeyRow;
    std::vector<FieldRow<T>> vRow;         // in serializer order
    std::vector<Digest<T>> vDigest;
    const char* strReplay;                 // approver-signed ops: "expiry", "priors" or "prevouts"; else nullptr
    const char* strReplayWhy;              // required for "prevouts" unless a waiver list names the op
};

std::vector<std::string> Moves(const char* psz)
{
    std::vector<std::string> v;
    std::string s;
    for (const char* c = psz; ; c++) {
        if (*c == ',' || *c == 0) {
            if (!s.empty())
                v.push_back(s);
            s.clear();
            if (*c == 0)
                break;
        } else {
            s += *c;
        }
    }
    return v;
}

template <typename T>
PayloadSpec<T> Spec(const char* pszStruct, int nVersion, uint8_t nOp, const char* pszOp, std::vector<FieldRow<T>> vRow,
                    std::vector<Digest<T>> vDigest = {}, const char* strReplay = nullptr,
                    const char* strReplayWhy = nullptr)
{
    return PayloadSpec<T>{pszStruct, nVersion, nOp, pszOp, -1, nullptr, std::move(vRow), std::move(vDigest), strReplay,
                          strReplayWhy};
}

template <typename T>
PayloadSpec<T> Keyed(PayloadSpec<T> spec, int nKey, const char* pszKeyRow)
{
    spec.nKey = nKey;
    spec.pszKeyRow = pszKeyRow;
    return spec;
}

// Rows: BD bound, BDM bound and moving the listed digests, BDW the same with a reason, ST stripped (reason required),
// STM stripped and moving the listed digests; KEY a key row with its own layout-keeping mutation, KEYFIXED a key row
// no in-place change can keep the layout of (the other key values' specs cover it). T is the spec's payload type.
#define FB_ROW(field, n, cov, moves, why) \
    FieldRow<T>{#field, n, [](T& p) { Mutate(p.field); }, [](T& p) { Clear(p.field); }, Cover::cov, Moves(moves), why}
#define BD(field, n) FB_ROW(field, n, BOUND, "", nullptr)
#define BDM(field, n, moves) FB_ROW(field, n, BOUND, moves, nullptr)
#define BDW(field, n, moves, why) FB_ROW(field, n, BOUND, moves, why)
#define ST(field, n, why) FB_ROW(field, n, STRIPPED, "", why)
#define STM(field, n, moves, why) FB_ROW(field, n, STRIPPED, moves, why)
#define KEY(field, n, mutate) FieldRow<T>{#field, n, mutate, [](T& p) { Clear(p.field); }, Cover::BOUND, {}, nullptr}
#define KEYFIXED(field, n) FieldRow<T>{#field, n, nullptr, [](T& p) { Clear(p.field); }, Cover::BOUND, {}, nullptr}

// -- the reasons that recur ------------------------------------------------------------------------------------------

const char* const WHY_APPROVER = "an approver's index or signature, over the op's whole-tx digest (a CreditTxSigHash, "
                                 "which hashes this binding): approvers sign after the funders sign their inputs";
const char* const WHY_TXSIG = "a signature over the op's whole-tx digest (a CreditTxSigHash, which hashes this binding)";
const char* const WHY_KEYSIG = "a signature over IssuedSigHash, which covers the rest";
const char* const WHY_PROOF = "a reserve key's signature over HouseAttestChallenge (the house, the as-of height and "
                              "block, the coin): it proves control of the coin and authorises no term; the house funds "
                              "the op";
const char* const WHY_PREAUTH_DEMAND = "the holder's standing pre-auth over PreAuth; the holder also signs the inputs "
                                       "it spends, so a re-made pre-auth gives it nothing a re-signed input wouldn't";
const char* const WHY_HOUSE_NAMED = "names the house: the digest has its permanent id, from the record";
const char* const WHY_BOUND_ROLE_SIG = "a signature over the listed digest (terms, not the tx); bound, so its signer, "
                                       "who may fund nothing, can't sign again and change the txid under the funder";

// The record's permanent ids and the tx parts a field-list digest reads besides the payload: fixed.
const uint256 K_BILL_ID = uint256S("b111");
const uint256 K_HOUSE_CANON = uint256S("4005e");
const uint256 K_REF_CANON = uint256S("4ef");
const uint256 K_ASOF_BLOCK = uint256S("a50f");
const uint256 K_DEMAND_ID = uint256S("de11d");
const COutPoint K_RECEIPT(uint256S("1ec"), 1);
const CAmount K_ESCROW = 5000;      // a bill ISSUE's vout[1]
const CAmount K_PLEDGE = 100000;    // an ADMIT's vout[0]
const uint32_t K_LINK_INDEX = 2;    // the endorsement's place in the bill's chain
const uint64_t K_PRINCIPAL = 100000;   // a discharged receipt's terms (from its coin)
const uint32_t K_RATE = 500, K_MAT = 2000, K_ORIG = 1000;

const CTransaction& DemandTx()
{
    static const CTransaction tx(Credit(TRANSACTION_NOTE_VERSION, NOTE_OP_DEMAND, std::vector<unsigned char>()));
    return tx;
}

uint256 ClaimY(const std::vector<unsigned char>& vchSecret)
{
    CPubKey Y;
    return CashuHashToCurve(vchSecret, Y) ? TokenYID(Y) : uint256();
}

// -- the waivers and the keyed payloads ------------------------------------------------------------------------------

/** Approver-signed ops whose replay bound is their funding prevouts, listed by name. A sixth op with "prevouts" and
 *  no reason fails. */
const std::map<std::pair<int, uint8_t>, const char*>& ReplayWaivers()
{
    static const std::map<std::pair<int, uint8_t>, const char*> m = {
        {{TRANSACTION_DEPOSIT_VERSION, DEPOSIT_OP_ORIGINATE}, "listed"},
        {{TRANSACTION_NOTE_VERSION, NOTE_OP_LOCK}, "listed"},
        {{TRANSACTION_NOTE_VERSION, NOTE_OP_UNLOCK}, "listed"},
        {{TRANSACTION_NOTE_VERSION, NOTE_OP_TOKEN_KEYSET}, "listed"},
        {{TRANSACTION_POOL_VERSION, POOL_OP_CREATE}, "listed"},
        // (HR5-3's EXIT, WINDDOWN and RELEASE left this list in step B2: they carry an expiry from the switch.)
    };
    return m;
}

/** serializer_keys_check.py reads these lines: the payload struct, its serializer's condition as written there, and
 *  the key values that make it true, each with its own spec. A spec with no key covers the condition's false side. */
struct KeyedPayload {
    const char* pszStruct;
    const char* pszCondition;
    std::vector<int> vKey;
};
const std::vector<KeyedPayload> KEYED = {
    {"NoteDemand", "NoteDemandModeHasChoice(fPreAuth)", {3, 4}},
    {"NoteRedeem", "fPreAuthDischarge == NOTE_DISCHARGE_CHOICE", {2}},
    {"HouseRate", "nKind == HOUSE_RATE_POST_USD", {2}},
};

/** Ops whose payload never decodes as a struct: bound as their raw bytes. */
struct RawOp {
    int nVersion;
    uint8_t nOp;
    const char* strWhy;
};
const std::vector<RawOp> RAW_OPS = {
    {TRANSACTION_TOKEN_VERSION, ISSUED_OP_TRANSFER, "an empty payload, bound as its raw bytes (BindIssued's default)"},
};

// -- the checks, per spec ------------------------------------------------------------------------------------------

struct SpecInfo {
    std::string strStruct;
    int nVersion;
    uint8_t nOp;
    std::string strOp;
    int nKey;
    std::string strReplay;
};

const char* FamilyName(int nVersion)
{
    for (const OpFamilyRule& f : GetOpFamilies())
        if (f.nVersion == nVersion)
            return f.pszName;
    return "?";
}

bool IsPriorRow(const std::string& s)
{
    for (const char* p : {"nPrev", "amountPrev", "vPrev", "vPrior", "nPrior", "amountPrior", "nAsOf"})
        if (s.compare(0, strlen(p), p) == 0)
            return true;
    return false;
}

template <typename T>
T PopulatedAs(const PayloadSpec<T>& spec, size_t& nKeyAt)
{
    nKeyAt = std::numeric_limits<size_t>::max();
    if (spec.nKey >= 0) {
        size_t nOff = 0;
        for (const FieldRow<T>& r : spec.vRow) {
            if (r.name == spec.pszKeyRow) {
                nKeyAt = nOff;
                break;
            }
            nOff += r.nBytes;
        }
    }
    T p;
    KeyedOnesReader reader(nKeyAt, (uint8_t)spec.nKey);
    reader >> p;
    return p;
}

template <typename T>
void RunSpec(const PayloadSpec<T>& spec, std::vector<SpecInfo>& vInfo)
{
    const std::string strName = strprintf("%s %s%s", FamilyName(spec.nVersion), spec.pszOp,
                                          spec.nKey >= 0 ? strprintf(" (key %d)", spec.nKey) : std::string());
    size_t nKeyAt;
    const T p = PopulatedAs(spec, nKeyAt);
    const std::vector<unsigned char> vch = Enc(p);
    if (spec.nKey >= 0)
        BOOST_CHECK_MESSAGE(nKeyAt < vch.size() && vch[nKeyAt] == spec.nKey, strName + ": the key row isn't the key");

    // 2. Sizes: the rows cover the populated encoding, each field once.
    size_t nSum = 0;
    std::set<std::string> setName;
    for (const FieldRow<T>& r : spec.vRow) {
        nSum += r.nBytes;
        BOOST_CHECK_MESSAGE(r.nBytes > 0 && setName.insert(r.name).second, strName + ": row " + r.name + " twice or empty");
    }
    BOOST_CHECK_MESSAGE(nSum == vch.size(), strprintf("%s: the rows cover %u bytes, the populated payload has %u - "
                                                      "classify the new field here", strName, nSum, vch.size()));
    T back;
    BOOST_CHECK_MESSAGE(Dec(vch, back) && Enc(back) == vch, strName + ": the populated payload doesn't round-trip");

    // 4. Binding: the form is the payload with exactly the STRIPPED rows cleared, the op is bound, and refilling every
    //    STRIPPED row moves nothing.
    const uint256 h = Bind(Credit(spec.nVersion, spec.nOp, vch));
    T form = p, refill = p;
    for (const FieldRow<T>& r : spec.vRow) {
        if (r.cover != Cover::STRIPPED)
            continue;
        r.fnClear(form);
        if (r.fnMutate)
            r.fnMutate(refill);
    }
    BOOST_CHECK_MESSAGE(h == Expected(spec.nOp, 1, Enc(form)), strName + ": binding form != payload minus its STRIPPED rows");
    BOOST_CHECK_MESSAGE(Bind(Credit(spec.nVersion, spec.nOp + 1, vch)) != h, strName + ": op not bound");
    BOOST_CHECK_MESSAGE(Bind(Credit(spec.nVersion, spec.nOp, Enc(refill))) == h, strName + ": a STRIPPED row is bound");

    std::set<std::string> setDigest;
    std::vector<uint256> vBase;
    for (const Digest<T>& d : spec.vDigest) {
        BOOST_CHECK_MESSAGE(setDigest.insert(d.name).second, strName + ": digest " + d.name + " twice");
        BOOST_CHECK_MESSAGE(d.kind != DigestKind::SIG_PART || d.strWhy, strName + ": " + d.name + " needs its part");
        vBase.push_back(d.fn(p));
    }

    size_t nOff = 0;
    for (const FieldRow<T>& r : spec.vRow) {
        const size_t nBegin = nOff;
        nOff += r.nBytes;
        const std::string strRow = strName + " " + r.name;
        for (const std::string& m : r.vMoves)
            BOOST_CHECK_MESSAGE(setDigest.count(m), strRow + " lists an unknown digest " + m);
        // 6. Reasons.
        if (r.cover == Cover::STRIPPED)
            BOOST_CHECK_MESSAGE(r.strWhy, strRow + ": STRIPPED needs a reason");
        bool fLeftOut = false;
        for (const Digest<T>& d : spec.vDigest)
            if (d.kind == DigestKind::SIG && r.cover == Cover::BOUND &&
                    std::find(r.vMoves.begin(), r.vMoves.end(), d.name) == r.vMoves.end())
                fLeftOut = true;
        if (fLeftOut)
            BOOST_CHECK_MESSAGE(r.strWhy, strRow + ": BOUND but left out of a signature digest: needs a reason");

        BOOST_TEST_MESSAGE(strprintf("%-34s %-36s %3u %-8s %-44s %s", strName, r.name, r.nBytes,
                                     r.cover == Cover::BOUND ? "BOUND" : "STRIPPED",
                                     [&] { std::string s; for (const std::string& m : r.vMoves) s += (s.empty() ? "" : ",") + m; return s; }(),
                                     r.strWhy ? r.strWhy : ""));
        if (!r.fnMutate) {
            BOOST_CHECK_MESSAGE(spec.nKey >= 0 && r.name == spec.pszKeyRow, strRow + ": only a keyed spec's key is fixed");
            continue;
        }
        T m = p;
        r.fnMutate(m);
        const std::vector<unsigned char> vm = Enc(m);
        // 3. Order: the mutation changes bytes inside the row's own span only, and the result still decodes.
        bool fInside = vm.size() == vch.size(), fChanged = false;
        for (size_t i = 0; fInside && i < vch.size(); i++) {
            if (vm[i] == vch[i])
                continue;
            fChanged = true;
            if (i < nBegin || i >= nOff)
                fInside = false;
        }
        BOOST_CHECK_MESSAGE(fInside && fChanged, strprintf("%s: its change isn't inside its bytes [%u, %u)", strRow, nBegin, nOff));
        T mback;
        BOOST_CHECK_MESSAGE(Dec(vm, mback) && Enc(mback) == vm, strRow + ": changed, the payload doesn't decode");
        // 4. The binding moves iff the row is BOUND.
        const bool fMoved = Bind(Credit(spec.nVersion, spec.nOp, vm)) != h;
        BOOST_CHECK_MESSAGE(fMoved == (r.cover == Cover::BOUND),
                            strRow + (fMoved ? ": listed STRIPPED, but the binding covers it" : ": listed BOUND, but the binding strips it"));
        // 5. Each digest moves iff the row lists it (a TX digest for every BOUND row too).
        for (size_t i = 0; i < spec.vDigest.size(); i++) {
            const Digest<T>& d = spec.vDigest[i];
            const bool fListed = std::find(r.vMoves.begin(), r.vMoves.end(), d.name) != r.vMoves.end();
            const bool fExpect = fListed || (d.kind == DigestKind::TX && r.cover == Cover::BOUND);
            const bool fDigestMoved = d.fn(m) != vBase[i];
            BOOST_CHECK_MESSAGE(fDigestMoved == fExpect, strRow + (fDigestMoved ? ": moves " : ": doesn't move ") + d.name);
        }
    }
    for (const Digest<T>& d : spec.vDigest)
        if (d.strWhy)
            BOOST_TEST_MESSAGE(strprintf("%-34s digest %s: %s", strName, d.name, d.strWhy));

    // 7. Replay: each approver-signed op names its bound.
    bool fApprover = false;
    for (const FieldRow<T>& r : spec.vRow)
        if (r.name == "vApproverSig" || r.name == "vApproverSigA")
            fApprover = true;
    const std::string strReplay = spec.strReplay ? spec.strReplay : "";
    if (!fApprover) {
        BOOST_CHECK_MESSAGE(strReplay.empty(), strName + ": no approvers, no replay column");
    } else if (strReplay == "expiry") {
        BOOST_CHECK_MESSAGE(setName.count("nExpiryHeight"), strName + ": \"expiry\" without an nExpiryHeight");
    } else if (strReplay == "priors") {
        bool fPrior = false;
        for (const FieldRow<T>& r : spec.vRow)
            fPrior |= IsPriorRow(r.name);
        BOOST_CHECK_MESSAGE(fPrior, strName + ": \"priors\" without a prior");
    } else if (strReplay == "prevouts") {
        BOOST_CHECK_MESSAGE(spec.strReplayWhy || ReplayWaivers().count({spec.nVersion, spec.nOp}),
                            strName + ": \"prevouts\" needs strReplayWhy, or a waiver list naming the op");
    } else {
        BOOST_ERROR(strName + ": approver-signed: name its replay bound (expiry, priors or prevouts)");
    }
    if (fApprover) {
        const auto it = ReplayWaivers().find({spec.nVersion, spec.nOp});
        BOOST_TEST_MESSAGE(strprintf("%-34s replay: %s%s%s", strName, strReplay,
                                     spec.strReplayWhy ? std::string(" - ") + spec.strReplayWhy : std::string(),
                                     it != ReplayWaivers().end() ? std::string(" (waived: ") + it->second + ")" : std::string()));
    }
    vInfo.push_back(SpecInfo{spec.pszStruct, spec.nVersion, spec.nOp, spec.pszOp, spec.nKey, strReplay});
}

// -- the specs, per family -------------------------------------------------------------------------------------------

void RunBill(std::vector<SpecInfo>& v)
{
    const int V = TRANSACTION_BILL_VERSION;
    {
        using T = BillIssue;
        auto id = [](const T& p) { return BillIDFromBody(p.vchEncryptedBody); };
        RunSpec(Spec<T>("BillIssue", V, BILL_OP_ISSUE, "ISSUE", {
            BDM(vchEncryptedBody, 2, "BillID,BillIssueSigHash"), BDM(amount, 8, "BillIssueSigHash"),
            BDM(nMaturityHeight, 4, "BillIssueSigHash"), BDM(nGraceBlocks, 4, "BillIssueSigHash"),
            BDM(vchDrawerPubKey, 2, "BillIssueSigHash"), BDM(vchAcceptorPubKey, 2, "BillIssueSigHash"),
            BDM(vchHolderPubKey, 2, "BillIssueSigHash"), BDW(vchDrawerSig, 2, "", WHY_BOUND_ROLE_SIG),
            BDW(vchAcceptorSig, 2, "", WHY_BOUND_ROLE_SIG), BDM(nRefHouseID, 4, "BillIssueSigHash"),
            BDM(nExpiryHeight, 4, "BillIssueSigHash"),
        }, {
            {"BillID", DigestKind::ID, id, nullptr},
            // The digest the drawer and acceptor sign: BillIssueSigHashV2 with an expiry (populated, it has one).
            {"BillIssueSigHash", DigestKind::SIG, [id](const T& p) {
                return BillIssueDigest(p, id(p), K_ESCROW, K_REF_CANON);
            }, nullptr},
        }), v);
    }
    {
        using T = BillEndorse;
        RunSpec(Spec<T>("BillEndorse", V, BILL_OP_ENDORSE, "ENDORSE", {
            
            BDW(nBillID, 4, "", "names the bill: the digest has its permanent id, from the record, and the link's index"),
            BDM(endorsement.vchFrom, 2, "BillEndorseSigHash"), BDM(endorsement.vchTo, 2, "BillEndorseSigHash"),
            BDM(endorsement.nAtHeight, 4, "BillEndorseSigHash"),
            ST(endorsement.vchSig, 2, "the endorser's signature over BillEndorseSigHash (the bill, from, to, the height, "
                                      "the link's index)"),
        }, {
            {"BillEndorseSigHash", DigestKind::SIG, [](const T& p) {
                return BillEndorseSigHash(K_BILL_ID, p.endorsement.vchFrom, p.endorsement.vchTo, p.endorsement.nAtHeight,
                                          K_LINK_INDEX);
            }, nullptr},
        }), v);
    }
    {
        using T = BillRetire;
        RunSpec(Spec<T>("BillRetire", V, BILL_OP_RETIRE, "RETIRE", {
            BD(nBillID, 4), ST(vchAcceptorSig, 2, WHY_TXSIG), BD(nRateNamed, 8),
        }), v);
    }
    {
        using T = BillClaim;
        RunSpec(Spec<T>("BillClaim", V, BILL_OP_CLAIM, "CLAIM", {BD(nBillID, 4), ST(vchHolderSig, 2, WHY_TXSIG)}), v);
    }
    {
        using T = BillDiscount;
        RunSpec(Spec<T>("BillDiscount", V, BILL_OP_DISCOUNT, "DISCOUNT", {
            BD(nBillID, 4), BD(nHouseID, 4), BD(amountPrice, 8), BD(amountFace, 8), BD(nBillMaturityHeight, 4),
            BD(nNoteOutputs, 2), BD(vUnits, 9), BD(vchCustodyPubKey, 2), BD(nExpiryHeight, 4),
            BDM(nAsOfHeight, 4, "ProofChallenge"), BDM(vReserveProofs[0].outpoint, 37, "ProofChallenge"),
            BD(vReserveProofs[0].vchPubKey, 2), ST(vReserveProofs[0].vchSig, 2, WHY_PROOF), BD(nPrevMintedUnits, 8),
            BD(nPrevLoanBookFace, 8), BD(nPrevLoanWtMatHi, 8), BD(nPrevLoanWtMatLo, 8),
            BDM(endorsement.vchFrom, 2, "BillEndorseSigHash"), BDM(endorsement.vchTo, 2, "BillEndorseSigHash"),
            // Security's Stage 0 review (11-26): the seller sets the link's height in round 3, after the house signed;
            // the seller's own signature binds it, and consensus bounds it (BILL_ENDORSE_HEIGHT_SLACK).
            STM(endorsement.nAtHeight, 4, "BillEndorseSigHash,BillDiscountSellerSigHash",
                "the seller sets it in round 3, after the house signed; the seller's signature covers it and consensus "
                "bounds it (BILL_ENDORSE_HEIGHT_SLACK)"),
            STM(endorsement.vchSig, 2, "BillDiscountSellerSigHash",
                "the endorser's link signature over BillEndorseSigHash; the seller's signature covers it"),
            ST(vchSellerSig, 2, "the seller's signature over BillDiscountSellerSigHash (the whole tx, the link's height "
                                "and signature)"),
            ST(vApproverIndex, 5, WHY_APPROVER), ST(vApproverSig, 3, WHY_APPROVER),
        }, {
            {"BillEndorseSigHash", DigestKind::SIG_PART, [](const T& p) {
                return BillEndorseSigHash(K_BILL_ID, p.endorsement.vchFrom, p.endorsement.vchTo, p.endorsement.nAtHeight,
                                          K_LINK_INDEX);
            }, "the link alone, so the endorsement chain stays verifiable from the bill record; the discount's terms are "
               "in BillDiscountSigHash (the whole tx), which the quorum signs and the seller's digest extends"},
            {"BillDiscountSellerSigHash", DigestKind::TX, [V](const T& p) {
                const uint256 h = BillDiscountSigHash(CTransaction(Credit(V, BILL_OP_DISCOUNT, Enc(p))), K_BILL_ID,
                                                      K_HOUSE_CANON);
                return BillDiscountSellerSigHash(h, p.endorsement);
            }, nullptr},
            {"ProofChallenge", DigestKind::ID, [](const T& p) {
                return HouseAttestChallenge(K_HOUSE_CANON, p.nAsOfHeight, K_ASOF_BLOCK, p.vReserveProofs.at(0).outpoint);
            }, nullptr},
        }, "expiry"), v);
    }
    {
        using T = BillRecourse;
        RunSpec(Spec<T>("BillRecourse", V, BILL_OP_RECOURSE, "RECOURSE", {
            
            BD(nBillID, 4), BD(nEscrowHouseID, 4), BD(vchPayerPubKey, 2), BD(vchPrevHolderPubKey, 2), BD(nPrevStatus, 1),
            BD(amountPrevEscrow, 8), ST(vchPayerSig, 2, WHY_TXSIG), BD(nRateNamed, 8),
        }), v);
    }
    {
        using T = BillHRetire;
        RunSpec(Spec<T>("BillHRetire", V, BILL_OP_HRETIRE, "HRETIRE", {
            BD(nBillID, 4), BD(nOwnerHouseID, 4), BD(amountFace, 8), BD(nBillMaturityHeight, 4),
            BD(nPrevLoanBookFace, 8), BD(nPrevLoanWtMatHi, 8), BD(nPrevLoanWtMatLo, 8), ST(vchAcceptorSig, 2, WHY_TXSIG),
            BD(nRateNamed, 8),
        }), v);
    }
    {
        using T = BillHClaim;
        RunSpec(Spec<T>("BillHClaim", V, BILL_OP_HCLAIM, "HCLAIM", {
            BD(nBillID, 4), BD(nOwnerHouseID, 4), BD(amountFace, 8), BD(nBillMaturityHeight, 4),
            BD(nPrevLoanBookFace, 8), BD(nPrevLoanWtMatHi, 8), BD(nPrevLoanWtMatLo, 8),
            ST(vApproverIndex, 5, WHY_APPROVER), ST(vApproverSig, 3, WHY_APPROVER),
        }, {}, "priors"), v);
    }
    for (const auto& op : std::vector<std::pair<uint8_t, const char*>>{{BILL_OP_HRETIRE_NOTES, "HRETIRE_NOTES"},
                                                                       {BILL_OP_HRETIRE_ESCROW, "HRETIRE_ESCROW"}}) {
        using T = BillHRetireNotes;
        RunSpec(Spec<T>("BillHRetireNotes", V, op.first, op.second, {
            BD(nBillID, 4), BD(nOwnerHouseID, 4), BD(amountFace, 8), BD(nBillMaturityHeight, 4), BD(nUnitsBurned, 8),
            BD(nPrevMintedUnits, 8), BD(nPrevLoanBookFace, 8), BD(nPrevLoanWtMatHi, 8), BD(nPrevLoanWtMatLo, 8),
            ST(vchAcceptorSig, 2, WHY_TXSIG), BD(nRateNamed, 8),
        }), v);
    }
    {
        using T = BillHClaimEscrow;
        RunSpec(Spec<T>("BillHClaimEscrow", V, BILL_OP_HCLAIM_ESCROW, "HCLAIM_ESCROW", {
            BD(nBillID, 4), BD(nOwnerHouseID, 4), BD(amountFace, 8), BD(nBillMaturityHeight, 4),
            BD(nPrevLoanBookFace, 8), BD(nPrevLoanWtMatHi, 8), BD(nPrevLoanWtMatLo, 8),
        }), v);
    }
    {
        using T = BillTitleRelease;
        RunSpec(Spec<T>("BillTitleRelease", V, BILL_OP_TITLE_RELEASE, "TITLE_RELEASE", {BD(nBillID, 4), BD(nHClaimHouseID, 4)}), v);
    }
}

void RunHouse(std::vector<SpecInfo>& v)
{
    const int V = TRANSACTION_HOUSE_VERSION;
    const char* const WHY_FOUNDER = "each founder's signature over HouseRegisterSigHash (the declaration and its own "
                                    "pledge); bound, so a founder can't sign again and change the txid under the others";
    {
        using T = HouseRegister;
        RunSpec(Spec<T>("HouseRegister", V, HOUSE_OP_REGISTER, "REGISTER", {
            BDM(nTier, 1, "HouseID,HouseRegisterSigHash"), BDM(nThresholdM, 4, "HouseID,HouseRegisterSigHash"),
            BDM(strClassID, 2, "HouseID,HouseRegisterSigHash"), BDM(nDenomMgGold, 8, "HouseID,HouseRegisterSigHash"),
            BDM(vchRedemptionDestPK, 2, "HouseID,HouseRegisterSigHash"),
            BDM(vPartnerPubKey, 3, "HouseID,HouseRegisterSigHash"),
            BDM(vPledgeAmount, 9, "HouseID,HouseRegisterSigHash"), BDW(vPartnerSig, 3, "", WHY_FOUNDER),
        }, {
            {"HouseID", DigestKind::ID, [](const T& p) { return HouseIDFromDeclaration(p, 0); }, nullptr},
            {"HouseRegisterSigHash", DigestKind::SIG, [](const T& p) {
                return HouseRegisterSigHash(HouseDeclarationDigest(p, 0), 0, p.vPledgeAmount.at(0));
            }, nullptr},
        }), v);
    }
    {
        using T = HouseRegisterMO;
        RunSpec(Spec<T>("HouseRegisterMO", V, HOUSE_OP_REGISTER_MO, "REGISTER_MO", {
            BDM(reg.nTier, 1, "HouseID,HouseRegisterSigHash"), BDM(reg.nThresholdM, 4, "HouseID,HouseRegisterSigHash"),
            BDM(reg.strClassID, 2, "HouseID,HouseRegisterSigHash"),
            BDM(reg.nDenomMgGold, 8, "HouseID,HouseRegisterSigHash"),
            BDM(reg.vchRedemptionDestPK, 2, "HouseID,HouseRegisterSigHash"),
            BDM(reg.vPartnerPubKey, 3, "HouseID,HouseRegisterSigHash"),
            BDM(reg.vPledgeAmount, 9, "HouseID,HouseRegisterSigHash"), BDW(reg.vPartnerSig, 3, "", WHY_FOUNDER),
            BDM(nFlags, 1, "HouseID,HouseRegisterSigHash"),
        }, {
            {"HouseID", DigestKind::ID, [](const T& p) { return HouseIDFromDeclaration(p.reg, p.nFlags); }, nullptr},
            {"HouseRegisterSigHash", DigestKind::SIG, [](const T& p) {
                return HouseRegisterSigHash(HouseDeclarationDigest(p.reg, p.nFlags), 0, p.reg.vPledgeAmount.at(0));
            }, nullptr},
        }), v);
    }
    {
        using T = HouseTopup;
        RunSpec(Spec<T>("HouseTopup", V, HOUSE_OP_TOPUP, "TOPUP", {
            BD(nHouseID, 4), BD(nPartnerIndex, 4), BD(amountMergePrior, 8), BD(nMergePriorStart, 4),
            ST(vchSig, 2, WHY_TXSIG),
        }), v);
    }
    {
        using T = HouseAdmit;
        const char* const WHY_ADMIT_APPROVER = "the approvers sign HouseAdmitSigHash (the admission's terms, not the "
                                               "tx); bound, so they can't be swapped under the funder";
        RunSpec(Spec<T>("HouseAdmit", V, HOUSE_OP_ADMIT, "ADMIT", {
            BDW(nHouseID, 4, "", WHY_HOUSE_NAMED), BDM(vchNewPubKey, 2, "HouseAdmitSigHash"),
            BDW(vchNewSig, 2, "", WHY_BOUND_ROLE_SIG), BDW(vApproverIndex, 5, "", WHY_ADMIT_APPROVER),
            BDW(vApproverSig, 3, "", WHY_ADMIT_APPROVER), BDM(nExpiryHeight, 4, "HouseAdmitSigHash"),
        }, {
            {"HouseAdmitSigHash", DigestKind::SIG, [](const T& p) {
                return HouseAdmitSigHash(K_HOUSE_CANON, p.vchNewPubKey, K_PLEDGE, p.nExpiryHeight);
            }, nullptr},
        }, "expiry"), v);
    }
    {
        using T = HouseExit;
        RunSpec(Spec<T>("HouseExit", V, HOUSE_OP_EXIT, "EXIT", {
            BD(nHouseID, 4), BD(nPartnerIndex, 4), ST(vchPartnerSig, 2, WHY_TXSIG), ST(vApproverIndex, 5, WHY_APPROVER),
            ST(vApproverSig, 3, WHY_APPROVER), BD(nExpiryHeight, 4),
        }, {}, "expiry"), v);
    }
    {
        using T = HouseWinddown;
        RunSpec(Spec<T>("HouseWinddown", V, HOUSE_OP_WINDDOWN, "WINDDOWN", {
            BD(nHouseID, 4), ST(vApproverIndex, 5, WHY_APPROVER), ST(vApproverSig, 3, WHY_APPROVER), BD(nExpiryHeight, 4),
        }, {}, "expiry"), v);
    }
    {
        using T = HouseReclaim;
        RunSpec(Spec<T>("HouseReclaim", V, HOUSE_OP_RECLAIM, "RECLAIM", {
            BD(nHouseID, 4), BD(nPartnerIndex, 4), ST(vchSig, 2, WHY_TXSIG),
        }), v);
    }
    {
        using T = HouseAttest;
        RunSpec(Spec<T>("HouseAttest", V, HOUSE_OP_ATTEST, "ATTEST", {
            BD(nHouseID, 4), BD(nSchemaVersion, 1), BDM(nAsOfHeight, 4, "ProofChallenge"), BD(nPrevLastAttestHeight, 4),
            BD(nPrevStressSince, 4), BD(amountPrevReserves, 8), BD(nPrevDeferInvokedHeight, 4),
            BD(nPrevDeferRenewals, 4), BD(nPrevDeferCumBlocks, 4), BD(nPrevDeferEndedHeight, 4), BD(nPrevCureLeft, 4),
            BD(nPrevEpisodeDeferBlocks, 4), BD(nPrevEpisodeFloorUsed, 1), BD(nPrevDeferInEpisode, 1),
            BD(amountReserves, 8), BDM(vProofs[0].outpoint, 37, "ProofChallenge"), BD(vProofs[0].vchPubKey, 2),
            ST(vProofs[0].vchSig, 2, WHY_PROOF), ST(vApproverIndex, 5, WHY_APPROVER), ST(vApproverSig, 3, WHY_APPROVER),
        }, {
            {"ProofChallenge", DigestKind::ID, [](const T& p) {
                return HouseAttestChallenge(K_HOUSE_CANON, p.nAsOfHeight, K_ASOF_BLOCK, p.vProofs.at(0).outpoint);
            }, nullptr},
        }, "priors"), v);
    }
    {
        using T = HouseDefer;
        RunSpec(Spec<T>("HouseDefer", V, HOUSE_OP_DEFER, "DEFER", {
            BD(nHouseID, 4), BD(nPrevLastActivation, 4), BD(nPrevEpisodeAnchor, 4), BD(nPrevEpisodeDeferBlocks, 4),
            BD(nPrevEpisodeFloorUsed, 1), BD(nPrevDeferInEpisode, 1), ST(vApproverIndex, 5, WHY_APPROVER),
            ST(vApproverSig, 3, WHY_APPROVER), BD(nExpiryHeight, 4),
        }, {}, "expiry"), v);
    }
    {
        using T = HouseRelease;
        RunSpec(Spec<T>("HouseRelease", V, HOUSE_OP_RELEASE, "RELEASE", {
            BD(nHouseID, 4), ST(vApproverIndex, 5, WHY_APPROVER), ST(vApproverSig, 3, WHY_APPROVER), BD(nExpiryHeight, 4),
        }, {}, "expiry"), v);
    }
    for (const auto& op : std::vector<std::pair<uint8_t, const char*>>{{HOUSE_OP_MEMBER_ADD, "MEMBER_ADD"},
                                                                       {HOUSE_OP_MEMBER_REMOVE, "MEMBER_REMOVE"},
                                                                       {HOUSE_OP_MEMBER_PURGE, "MEMBER_PURGE"}}) {
        using T = HouseMemberOp;
        RunSpec(Spec<T>("HouseMemberOp", V, op.first, op.second, {
            BD(nHouseID, 4), BD(vKeyID, 21), BD(vPrior[0].fPresent, 2), BD(vPrior[0].rec.nAddHeight, 4),
            BD(vPrior[0].rec.nRemoveHeight, 4), BD(nPrevCount, 4), ST(vApproverIndex, 5, WHY_APPROVER),
            ST(vApproverSig, 3, WHY_APPROVER),
        }, {}, "priors"), v);
    }
    {
        using T = HouseClose;
        RunSpec(Spec<T>("HouseClose", V, HOUSE_OP_CLOSE, "CLOSE", {BD(nHouseID, 4)}), v);
    }
    {
        using T = HouseRate;
        RunSpec(Spec<T>("HouseRate", V, HOUSE_OP_RATE, "RATE", {
            BD(nHouseID, 4), BD(nKind, 1), BD(nBid, 8), BD(nAsk, 8), BD(vchRatePubKey, 2), ST(vchRateSig, 2, WHY_TXSIG),
            ST(vApproverIndex, 5, WHY_APPROVER), ST(vApproverSig, 3, WHY_APPROVER), BD(houseID, 32), BD(nPrevSeq, 8),
        }, {}, "priors"), v);
        RunSpec(Keyed(Spec<T>("HouseRate", V, HOUSE_OP_RATE, "RATE", {
            BD(nHouseID, 4), KEYFIXED(nKind, 1), BD(nBid, 8), BD(nAsk, 8), BD(vchRatePubKey, 2),
            ST(vchRateSig, 2, WHY_TXSIG), ST(vApproverIndex, 5, WHY_APPROVER), ST(vApproverSig, 3, WHY_APPROVER),
            BD(houseID, 32), BD(nPrevSeq, 8), BD(nUsdBid, 8), BD(nUsdAsk, 8),
        }, {}, "priors"), HOUSE_RATE_POST_USD, "nKind"), v);
    }
    {
        using T = HouseCharter;
        RunSpec(Spec<T>("HouseCharter", V, HOUSE_OP_CHARTER, "CHARTER", {
            BD(nHouseID, 4), BD(nKind, 1), BD(nChainID, 8), BD(vchContract, 2), BD(nDecimals, 1), BD(nGramsNum, 8),
            BD(nGramsDen, 8), BD(nRelated, 1), BD(nIndex, 4), ST(vApproverIndex, 5, WHY_APPROVER),
            ST(vApproverSig, 3, WHY_APPROVER), BD(houseID, 32), BD(nPrevSeq, 8),
        }, {}, "priors"), v);
    }
    {
        using T = HouseEscrowMerge;
        RunSpec(Spec<T>("HouseEscrowMerge", V, HOUSE_OP_ESCROW_MERGE, "ESCROW_MERGE", {BD(nHouseID, 4), BD(nList, 1)}), v);
    }
    {
        using T = HouseVault;
        RunSpec(Spec<T>("HouseVault", V, HOUSE_OP_VAULT, "VAULT", {
            BD(nHouseID, 4), BD(nKind, 1), BD(nChainID, 8), BD(vchAddress, 2), BD(vchAddressSig, 2), BD(nIndex, 4),
            ST(vApproverIndex, 5, WHY_APPROVER), ST(vApproverSig, 3, WHY_APPROVER), BD(houseID, 32), BD(nPrevSeq, 8),
        }, {}, "priors"), v);
    }
}

void RunNote(std::vector<SpecInfo>& v)
{
    const int V = TRANSACTION_NOTE_VERSION;
    {
        using T = NoteMint;
        RunSpec(Spec<T>("NoteMint", V, NOTE_OP_MINT, "MINT", {
            BD(nHouseID, 4), BD(vUnits, 9), BDM(nAsOfHeight, 4, "ProofChallenge"),
            BDM(vReserveProofs[0].outpoint, 37, "ProofChallenge"), BD(vReserveProofs[0].vchPubKey, 2),
            ST(vReserveProofs[0].vchSig, 2, WHY_PROOF), ST(vApproverIndex, 5, WHY_APPROVER),
            ST(vApproverSig, 3, WHY_APPROVER),
        }, {
            {"ProofChallenge", DigestKind::ID, [](const T& p) {
                return HouseAttestChallenge(K_HOUSE_CANON, p.nAsOfHeight, K_ASOF_BLOCK, p.vReserveProofs.at(0).outpoint);
            }, nullptr},
        }, "priors"), v);
    }
    {
        using T = NoteTransfer;
        RunSpec(Spec<T>("NoteTransfer", V, NOTE_OP_TRANSFER, "TRANSFER", {
            
            BD(nHouseID, 4), BD(vUnits, 9), BD(nDemandHeight, 4), BD(vchSenderPubKey, 2), ST(vchSenderSig, 2, WHY_TXSIG),
        }), v);
    }
    {
        using T = NoteRedeem;
        const char* const WHY_REDEEM_SIG = "the holder's signature, or in a discharge the house's authorisation, over the "
                                           "op's whole-tx digest (a CreditTxSigHash, which hashes this binding)";
        const char* const WHY_ENTRY_SIG = "the holder's pre-auth over PreAuth[0], made at DEMAND; bound (NT2-3), so its "
                                          "signer can't sign again and change the txid under the house";
        const char* const WHY_PART = "the holder's standing authorisation, made at DEMAND: what it is paid and where. The "
                                     "discharge's other terms are the house's, signed by its authorisation over the whole "
                                     "tx (NoteDischargeHouseSigHash)";
        auto preauth = [](const T& p) {
            const NoteDischargeEntry& e = p.vDischarge.at(0);
            return NotePreAuthSigHash(p.nHouseID, e.vPreAuthUnits, e.vchPayoutScript, e.demandId,
                                      p.fPreAuthDischarge == NOTE_DISCHARGE_CHOICE ? p.vDischargeChoice.at(0)
                                                                                   : DemandTokenChoice());
        };
        RunSpec(Spec<T>("NoteRedeem", V, NOTE_OP_REDEEM, "REDEEM", {
            
            BDM(nHouseID, 4, "PreAuth[0]"), BD(fBrassage, 1), BD(vchHolderPubKey, 2), ST(vchHolderSig, 2, WHY_REDEEM_SIG),
            BD(fPreAuthDischarge, 1), BDM(vDischarge[0].demandId, 33, "PreAuth[0]"),
            BD(vDischarge[0].vchHolderPubKey, 2), BDM(vDischarge[0].vPreAuthUnits, 9, "PreAuth[0]"),
            BDM(vDischarge[0].vchPayoutScript, 2, "PreAuth[0]"), BDW(vDischarge[0].vchPreAuthSig, 2, "", WHY_ENTRY_SIG),
            BD(nRateNamed, 8),
        }, {{"PreAuth[0]", DigestKind::SIG_PART, preauth, WHY_PART}}), v);
        RunSpec(Keyed(Spec<T>("NoteRedeem", V, NOTE_OP_REDEEM, "REDEEM", {
            
            BDM(nHouseID, 4, "PreAuth[0]"), BD(fBrassage, 1), BD(vchHolderPubKey, 2), ST(vchHolderSig, 2, WHY_REDEEM_SIG),
            KEYFIXED(fPreAuthDischarge, 1), BDM(vDischarge[0].demandId, 33, "PreAuth[0]"),
            BD(vDischarge[0].vchHolderPubKey, 2), BDM(vDischarge[0].vPreAuthUnits, 9, "PreAuth[0]"),
            BDM(vDischarge[0].vchPayoutScript, 2, "PreAuth[0]"), BDW(vDischarge[0].vchPreAuthSig, 2, "", WHY_ENTRY_SIG),
            BD(nRateNamed, 8), BDM(vDischargeChoice[0].nKind, 2, "PreAuth[0]"),
            BDM(vDischargeChoice[0].vTokenID, 33, "PreAuth[0]"),
        }, {{"PreAuth[0]", DigestKind::SIG_PART, preauth, WHY_PART}}), NOTE_DISCHARGE_CHOICE, "fPreAuthDischarge"), v);
    }
    {
        using T = NoteLock;
        RunSpec(Spec<T>("NoteLock", V, NOTE_OP_LOCK, "LOCK", {
            BD(nHouseID, 4), BD(nUnits, 8), BD(vChangeUnits, 9), BD(vchHolderPubKey, 2), ST(vchHolderSig, 2, WHY_TXSIG),
            ST(vApproverIndex, 5, WHY_APPROVER), ST(vApproverSig, 3, WHY_APPROVER),
        }, {}, "prevouts", "the holder co-signs and owns the notes it spends, so it can "
                           "cancel; the house record moves by the same units whenever it lands"), v);
    }
    {
        using T = NoteUnlock;
        RunSpec(Spec<T>("NoteUnlock", V, NOTE_OP_UNLOCK, "UNLOCK", {
            BD(nHouseID, 4), BD(vUnits, 9), ST(vApproverIndex, 5, WHY_APPROVER), ST(vApproverSig, 3, WHY_APPROVER),
        }, {}, "prevouts"), v);
    }
    {
        using T = NoteClaim;
        RunSpec(Spec<T>("NoteClaim", V, NOTE_OP_CLAIM, "CLAIM", {
            BD(nHouseID, 4), BD(fEscrowChange, 1), BD(vchHolderPubKey, 2), ST(vchHolderSig, 2, WHY_TXSIG),
        }), v);
    }
    {
        using T = NoteDemand;
        const char* const WHY_PART = "the holder's standing authorisation the house later pays against: the house, what "
                                     "is paid, where, for which demand and choice. The demand's other terms are the "
                                     "holder's own: it spends the notes, and its input signatures bind them";
        auto choice = [](const T& p) { return NoteDemandModeHasChoice(p.fPreAuth) ? p.choice : DemandTokenChoice(); };
        auto id = [choice](const T& p) {
            return NoteDemandId(DemandTx(), p.vUnits, p.vchPayoutScript, choice(p), p.nBidHeight);
        };
        const std::vector<Digest<T>> vDigest = {
            {"DemandId", DigestKind::ID, id, nullptr},
            {"PreAuth", DigestKind::SIG_PART, [id, choice](const T& p) {
                return NotePreAuthSigHash(p.nHouseID, p.vUnits, p.vchPayoutScript, id(p), choice(p));
            }, WHY_PART},
        };
        RunSpec(Spec<T>("NoteDemand", V, NOTE_OP_DEMAND, "DEMAND", {
            BDM(nHouseID, 4, "PreAuth"), BDM(vUnits, 9, "DemandId,PreAuth"), BD(vchHolderPubKey, 2),
            ST(vchHolderSig, 2, WHY_TXSIG),
            KEY(fPreAuth, 1, [](T& p) { p.fPreAuth = NOTE_DEMAND_MODE_PREAUTH_QUEUE; }),   // 1 -> 2: no choice either
            BD(nPriorDemandHeight, 4), BDM(vchPayoutScript, 2, "DemandId,PreAuth"),
            ST(vchPreAuthSig, 2, WHY_PREAUTH_DEMAND), BDM(nBidHeight, 4, "DemandId,PreAuth"),
        }, vDigest), v);
        for (const int nKey : {NOTE_DEMAND_MODE_PREAUTH_CHOICE, NOTE_DEMAND_MODE_PREAUTH_QUEUE_CHOICE}) {
            RunSpec(Keyed(Spec<T>("NoteDemand", V, NOTE_OP_DEMAND, "DEMAND", {
                BDM(nHouseID, 4, "PreAuth"), BDM(vUnits, 9, "DemandId,PreAuth"), BD(vchHolderPubKey, 2),
                ST(vchHolderSig, 2, WHY_TXSIG),
                KEY(fPreAuth, 1, [](T& p) { p.fPreAuth ^= 7; }),   // 3 <-> 4: both carry the choice
                BD(nPriorDemandHeight, 4), BDM(vchPayoutScript, 2, "DemandId,PreAuth"),
                ST(vchPreAuthSig, 2, WHY_PREAUTH_DEMAND), BDM(choice.nKind, 1, "DemandId,PreAuth"),
                BDM(choice.vTokenID, 33, "DemandId,PreAuth"), BDM(nBidHeight, 4, "DemandId,PreAuth"),
            }, vDigest), nKey, "fPreAuth"), v);
        }
    }
    {
        using T = NoteProtest;
        RunSpec(Spec<T>("NoteProtest", V, NOTE_OP_PROTEST, "PROTEST", {
            BD(nHouseID, 4), BD(vUnits, 9), BD(vchHolderPubKey, 2), ST(vchHolderSig, 2, WHY_TXSIG), BD(nDemandTag, 4),
            BD(nPrevProtestOpen, 4), BD(nPrevProtestHeight, 4), BD(nPrevProtestDemandHeight, 4),
        }), v);
    }
    {
        using T = NoteTokenKeyset;
        RunSpec(Spec<T>("NoteTokenKeyset", V, NOTE_OP_TOKEN_KEYSET, "TOKEN_KEYSET", {
            BD(nHouseID, 4), BD(vchPostingPubKey, 2), BD(vKey[0].nExp, 2), BD(vKey[0].vchPubKey, 2),
            ST(vApproverIndex, 5, WHY_APPROVER), ST(vApproverSig, 3, WHY_APPROVER),
        }, {}, "prevouts"), v);
    }
    {
        using T = NoteTokenPost;
        RunSpec(Spec<T>("NoteTokenPost", V, NOTE_OP_TOKEN_POST, "TOKEN_POST", {
            BD(nHouseID, 4), BD(nKeysetID, 8), BD(vIssued[0].vchB, 3), BD(vIssued[0].nAmount, 8), BD(vSpent, 33),
            ST(vchSig, 2, WHY_TXSIG),
        }), v);
    }
    {
        using T = NoteTokenClaim;
        RunSpec(Spec<T>("NoteTokenClaim", V, NOTE_OP_TOKEN_CLAIM, "TOKEN_CLAIM", {
            BDM(nHouseID, 4, "Claim[0]"), BD(vEntry[0].nKeysetID, 9), BD(vEntry[0].nAmount, 8),
            BDM(vEntry[0].vchSecret, 2, "Claim[0]"), BD(vEntry[0].vchB, 2), BD(vEntry[0].vchC, 2),
            BD(vEntry[0].vchE, 2), BD(vEntry[0].vchS, 2), BDM(vEntry[0].vchPayoutScript, 2, "Claim[0]"),
            BDM(vEntry[0].nFeeBps, 2, "Claim[0]"), BDM(vEntry[0].vchRelayerScript, 2, "Claim[0]"),
            BDW(vEntry[0].vchSig, 2, "", "the token holder's signature over Claim[0]; bound (NT2-3), so its signer can't "
                                         "sign again and change the txid under the relayer"),
            BD(vKeysetTxid, 33),
        }, {
            {"Claim[0]", DigestKind::SIG_PART, [](const T& p) {
                const TokenClaimEntry& e = p.vEntry.at(0);
                return TokenClaimSigHash(p.nHouseID, ClaimY(e.vchSecret), e.vchPayoutScript, e.nFeeBps, e.vchRelayerScript);
            }, "the token holder's signature under P: its payout terms (Y from the secret). The keyset, the amount and "
               "B_ are checked against the house's issued record, C_, e and s by the mint's DLEQ, which only the mint "
               "can make; the relayer funds the claim and its input signatures bind the rest"},
        }), v);
    }
    {
        using T = NoteTokenCollect;
        RunSpec(Spec<T>("NoteTokenCollect", V, NOTE_OP_TOKEN_COLLECT, "TOKEN_COLLECT", {
            BD(nHouseID, 4), BD(fEscrowChange, 1), BD(vY, 33),
        }), v);
    }
    {
        using T = NoteSwap;
        RunSpec(Spec<T>("NoteSwap", V, NOTE_OP_SWAP, "SWAP", {
            BD(nHouseID, 4), BD(nUnits, 8), BD(vchHolderPubKey, 2), ST(vchHolderSig, 2, WHY_TXSIG), BD(nChainID, 8),
            BD(vchContract, 2), BD(vchEthAddress, 2), BD(hashLock, 32), BD(nRateNamed, 8), BD(vchPayoutScript, 2),
        }), v);
    }
    {
        using T = NoteSwapDone;
        RunSpec(Spec<T>("NoteSwapDone", V, NOTE_OP_SWAP_DONE, "SWAP_DONE", {BD(nHouseID, 4), BD(hashLock, 32), BD(vchPreimage, 2)}), v);
    }
    {
        using T = NoteSwapPay;
        RunSpec(Spec<T>("NoteSwapPay", V, NOTE_OP_SWAP_PAY, "SWAP_PAY", {
            BD(nHouseID, 4), BD(hashLock, 32), BD(nRateNamed, 8), BD(fWasProtested, 1),
        }), v);
    }
    {
        using T = NoteSwapProtest;
        RunSpec(Spec<T>("NoteSwapProtest", V, NOTE_OP_SWAP_PROTEST, "SWAP_PROTEST", {
            BD(nHouseID, 4), BD(hashLock, 32), BD(nPrevProtestOpen, 4), BD(nPrevProtestHeight, 4),
            BD(nPrevProtestDemandHeight, 4),
        }), v);
    }
    {
        using T = NoteSwapExpire;
        RunSpec(Spec<T>("NoteSwapExpire", V, NOTE_OP_SWAP_EXPIRE, "SWAP_EXPIRE", {BD(nHouseID, 4), BD(hashLock, 32), BD(nRateNamed, 8)}), v);
    }
    {
        using T = NoteSwapClaim;
        RunSpec(Spec<T>("NoteSwapClaim", V, NOTE_OP_SWAP_CLAIM, "SWAP_CLAIM", {BD(nHouseID, 4), BD(hashLock, 32), BD(fEscrowChange, 1)}), v);
    }
    {
        // A failed-house claim registration (D-2026-12-24-4): the holder signs the whole tx (NoteClaimRegisterSigHash).
        using T = FailedClaimRegister;
        RunSpec(Spec<T>("NoteClaimRegister", V, NOTE_OP_CLAIM_REGISTER, "CLAIM_REGISTER", {
            BD(nHouseID, 4), BD(vchHolderPubKey, 2), BD(vchPayoutScript, 2), BD(nFeeBps, 2), BD(vchRelayerScript, 2),
            ST(vchHolderSig, 2, WHY_TXSIG),
        }), v);
    }
    {
        // A failed-house claim COLLECT: no signature, every field bound (the records fix every amount and script paid).
        using T = FailedClaimCollect;
        RunSpec(Spec<T>("NoteClaimCollect", V, NOTE_OP_CLAIM_COLLECT, "CLAIM_COLLECT", {
            BD(nHouseID, 4), BD(fEscrowChange, 1), BD(vClaim, 37),
        }), v);
    }
}

void RunDeposit(std::vector<SpecInfo>& v)
{
    const int V = TRANSACTION_DEPOSIT_VERSION;
    const char* const WHY_PART = "the holder's standing authorisation the house later pays against: the house, the "
                                 "receipt's terms, where it is paid, for which demand and choice. The op's other terms "
                                 "are the holder's own: it spends the receipt, and its input signatures bind them";
    {
        using T = DepositOriginate;
        RunSpec(Spec<T>("DepositOriginate", V, DEPOSIT_OP_ORIGINATE, "ORIGINATE", {
            BD(nHouseID, 4), BD(vPrincipal, 9), BD(vRateBps, 5), BD(vMaturityHeight, 5),
            ST(vApproverIndex, 5, WHY_APPROVER), ST(vApproverSig, 3, WHY_APPROVER),
        }, {}, "prevouts"), v);
    }
    {
        using T = DepositTransfer;
        RunSpec(Spec<T>("DepositTransfer", V, DEPOSIT_OP_TRANSFER, "TRANSFER", {
            BD(nHouseID, 4), BD(nPrincipal, 8), BD(nRateBps, 4), BD(nMaturityHeight, 4), BD(nOriginationHeight, 4),
            BD(vchSenderPubKey, 2), ST(vchSenderSig, 2, WHY_TXSIG),
        }), v);
    }
    {
        using T = DepositWithdraw;
        RunSpec(Spec<T>("DepositWithdraw", V, DEPOSIT_OP_WITHDRAW, "WITHDRAW", {
            BD(nHouseID, 4), BD(vchHolderPubKey, 2), ST(vchHolderSig, 2, WHY_TXSIG), BD(nRateNamed, 8),
        }), v);
    }
    {
        using T = DepositClaim;
        RunSpec(Spec<T>("DepositClaim", V, DEPOSIT_OP_CLAIM, "CLAIM", {
            BD(nHouseID, 4), BD(fEscrowChange, 1), BD(vchHolderPubKey, 2), ST(vchHolderSig, 2, WHY_TXSIG),
        }), v);
    }
    {
        using T = DepositDemand;
        auto id = [](const T& p) { return DepositDemandId(K_RECEIPT, p); };
        const char* const M = "DemandId,PreAuth";
        RunSpec(Spec<T>("DepositDemand", V, DEPOSIT_OP_DEMAND, "DEMAND", {
            BDM(nHouseID, 4, M), BDM(nPrincipal, 8, M), BDM(nRateBps, 4, M), BDM(nMaturityHeight, 4, M),
            BDM(nOriginationHeight, 4, M), BD(vchHolderPubKey, 2), BDM(vchPayoutScript, 2, M),
            ST(vchPreAuthSig, 2, WHY_PREAUTH_DEMAND), BDM(choice.nKind, 1, M), BDM(choice.vTokenID, 33, M),
            BDM(nBidHeight, 4, M),
        }, {
            {"DemandId", DigestKind::ID, id, nullptr},
            {"PreAuth", DigestKind::SIG_PART, [id](const T& p) {
                return DepositPreAuthSigHash(p.nHouseID, p.nPrincipal, p.nRateBps, p.nMaturityHeight, p.nOriginationHeight,
                                             p.vchPayoutScript, id(p), p.choice);
            }, WHY_PART},
        }), v);
    }
    {
        using T = DepositProtest;
        RunSpec(Spec<T>("DepositProtest", V, DEPOSIT_OP_PROTEST, "PROTEST", {
            BDM(nHouseID, 4, "PreAuth"), BDM(nPrincipal, 8, "PreAuth"), BDM(nRateBps, 4, "PreAuth"),
            BDM(nMaturityHeight, 4, "PreAuth"), BDM(nOriginationHeight, 4, "PreAuth"), BD(nDemandTag, 4),
            BD(vchHolderPubKey, 2), BD(nPrevProtestOpen, 4), BD(nPrevProtestHeight, 4), BD(nPrevProtestDemandHeight, 4),
            BDM(vchPayoutScript, 2, "PreAuth"), ST(vchPreAuthSig, 2, WHY_PREAUTH_DEMAND), ST(vchHolderSig, 2, WHY_TXSIG),
            BDM(choice.nKind, 1, "PreAuth"), BDM(choice.vTokenID, 33, "PreAuth"),
        }, {
            // The demand id is the one the spent receipt's custody carries (fixed here).
            {"PreAuth", DigestKind::SIG_PART, [](const T& p) {
                return DepositPreAuthSigHash(p.nHouseID, p.nPrincipal, p.nRateBps, p.nMaturityHeight, p.nOriginationHeight,
                                             p.vchPayoutScript, K_DEMAND_ID, p.choice);
            }, WHY_PART},
        }), v);
    }
    {
        using T = DepositDischarge;
        RunSpec(Spec<T>("DepositDischarge", V, DEPOSIT_OP_DISCHARGE, "DISCHARGE", {
            BDM(nHouseID, 4, "PreAuth[0]"), BD(vEntries[0].vchHolderPubKey, 3),
            BDM(vEntries[0].vchPayoutScript, 2, "PreAuth[0]"),
            BDW(vEntries[0].vchPreAuthSig, 2, "", "the holder's pre-auth over PreAuth[0], made at DEMAND; bound "
                                                  "(NT2-3), so its signer can't sign again and change the txid under "
                                                  "the house"),
            BD(nPrevProtestOpen, 4), BD(nRateNamed, 8), BD(fBrassage, 1), BD(vchHousePubKey, 2),
            ST(vchHouseSig, 2, "the house's authorisation over the whole tx (DepositDischargeHouseSigHash, a "
                               "CreditTxSigHash, which hashes this binding)"),
            BDM(vChoice[0].nKind, 2, "PreAuth[0]"), BDM(vChoice[0].vTokenID, 33, "PreAuth[0]"),
        }, {
            // The receipt's terms come from its coin, the demand id from its custody script (fixed here).
            {"PreAuth[0]", DigestKind::SIG_PART, [](const T& p) {
                return DepositPreAuthSigHash(p.nHouseID, K_PRINCIPAL, K_RATE, K_MAT, K_ORIG,
                                             p.vEntries.at(0).vchPayoutScript, K_DEMAND_ID,
                                             p.vChoice.empty() ? DemandTokenChoice() : p.vChoice.at(0));
            }, "the holder's standing authorisation, made at DEMAND: what it is paid and where. The discharge's other "
               "terms are the house's, signed by its authorisation over the whole tx (DepositDischargeHouseSigHash)"},
        }), v);
    }
    {
        // The deposit form of the registration: the same payload (DepositClaimRegisterSigHash).
        using T = FailedClaimRegister;
        RunSpec(Spec<T>("DepositClaimRegister", V, DEPOSIT_OP_CLAIM_REGISTER, "CLAIM_REGISTER", {
            BD(nHouseID, 4), BD(vchHolderPubKey, 2), BD(vchPayoutScript, 2), BD(nFeeBps, 2), BD(vchRelayerScript, 2),
            ST(vchHolderSig, 2, WHY_TXSIG),
        }), v);
    }
}

void RunPool(std::vector<SpecInfo>& v)
{
    const int V = TRANSACTION_POOL_VERSION;
    {
        using T = PoolCreate;
        RunSpec(Spec<T>("PoolCreate", V, POOL_OP_CREATE, "CREATE", {
            BD(nPoolID, 4), BD(nFeeBps, 4), BD(nInitNoteUnits, 8), BD(amountInitBtx, 8), BD(nNoteChangeUnits, 8),
            BD(vchCreatorPubKey, 2), ST(vchCreatorSig, 2, WHY_TXSIG), ST(vApproverIndex, 5, WHY_APPROVER),
            ST(vApproverSig, 3, WHY_APPROVER),
        }, {}, "prevouts"), v);
    }
    {
        using T = PoolAddLiq;
        RunSpec(Spec<T>("PoolAddLiq", V, POOL_OP_ADD_LIQ, "ADD_LIQ", {
            BD(nPoolID, 4), BD(nPriorNoteReserve, 8), BD(amountPriorBtxReserve, 8), BD(nPriorLpSupply, 8),
            BD(nAddNoteUnits, 8), BD(amountAddBtx, 8), BD(nLpMinted, 8), BD(nNoteChangeUnits, 8),
            BD(vchProviderPubKey, 2), ST(vchProviderSig, 2, WHY_TXSIG),
        }), v);
    }
    {
        using T = PoolRemoveLiq;
        RunSpec(Spec<T>("PoolRemoveLiq", V, POOL_OP_REMOVE_LIQ, "REMOVE_LIQ", {
            BD(nPoolID, 4), BD(nPriorNoteReserve, 8), BD(amountPriorBtxReserve, 8), BD(nPriorLpSupply, 8),
            BD(nBurnLp, 8), BD(nNoteOut, 8), BD(amountBtxOut, 8), BD(nLpChangeUnits, 8), BD(vchProviderPubKey, 2),
            ST(vchProviderSig, 2, WHY_TXSIG),
        }), v);
    }
    {
        using T = PoolSwap;
        RunSpec(Spec<T>("PoolSwap", V, POOL_OP_SWAP, "SWAP", {
            BD(nPoolID, 4), BD(nPriorNoteReserve, 8), BD(amountPriorBtxReserve, 8), BD(nPriorLpSupply, 8),
            BD(nDirection, 1), BD(nAmountIn, 8), BD(nMinOut, 8), BD(nAmountOut, 8), BD(nNoteChangeUnits, 8),
            BD(vchTraderPubKey, 2), ST(vchTraderSig, 2, WHY_TXSIG),
        }), v);
    }
    {
        using T = PoolRetire;
        RunSpec(Spec<T>("PoolRetire", V, POOL_OP_RETIRE, "RETIRE", {
            BD(nPoolID, 4), BD(nPriorNoteReserve, 8), BD(amountPriorBtxReserve, 8), BD(nPriorLpSupply, 8),
            BD(nFeeBps, 4), BD(nCreateHeight, 4), BD(nTriggerPartnerIndex, 4), ST(vchTriggerSig, 2, WHY_TXSIG),
            ST(vApproverIndex, 5, WHY_APPROVER), ST(vApproverSig, 3, WHY_APPROVER),
        }, {}, "priors"), v);
    }
}

void RunSettle(std::vector<SpecInfo>& v)
{
    const int V = TRANSACTION_SETTLE_VERSION;
    // Settle's nExpiryHeight may be 0 (none: validation_settle.cpp), so the bound every settle has is its priors.
    {
        using T = SettleExchange;
        RunSpec(Spec<T>("SettleExchange", V, SETTLE_OP_EXCHANGE, "EXCHANGE", {
            BD(nHouseA, 4), BD(nHouseB, 4), BD(nMode, 1), BD(nUnitsANotes, 8), BD(nUnitsBNotes, 8), BD(nCountANotes, 2),
            BD(nCountBNotes, 2), BD(vchPresentKeyOfANotes, 2), BD(vchPresentKeyOfBNotes, 2), BD(amountResidual, 8),
            BD(nPrevMintedUnitsA, 8), BD(nPrevMintedUnitsB, 8), BD(nPrevLastSettleHeightA, 4),
            BD(nPrevLastSettleHeightB, 4), BD(nExpiryHeight, 4), ST(vchPresentSigOfANotes, 2, WHY_TXSIG),
            ST(vchPresentSigOfBNotes, 2, WHY_TXSIG), ST(vApproverIndexA, 5, WHY_APPROVER),
            ST(vApproverSigA, 3, WHY_APPROVER), ST(vApproverIndexB, 5, WHY_APPROVER), ST(vApproverSigB, 3, WHY_APPROVER),
        }, {}, "priors"), v);
    }
    {
        using T = SettleNet;
        RunSpec(Spec<T>("SettleNet", V, SETTLE_OP_NET, "NET", {
            BD(vHouseID, 5), BD(vReceive, 9), BD(vPrevMintedUnits, 9), BD(vPrevLastSettleHeight, 5), BD(vPresentKey, 3),
            BD(vBundle[0].nPresenter, 5), BD(vBundle[0].nIssuer, 4), BD(vBundle[0].nUnits, 8), BD(vBundle[0].nCount, 2),
            BD(nExpiryHeight, 4), ST(vPresentSig, 3, WHY_TXSIG), ST(vApproverIndex, 6, WHY_APPROVER),
            ST(vApproverSig, 4, WHY_APPROVER),
        }, {}, "priors"), v);
    }
}

void RunToken(std::vector<SpecInfo>& v)
{
    const int V = TRANSACTION_TOKEN_VERSION;
    {
        using T = IssuedCreate;
        RunSpec(Spec<T>("IssuedCreate", V, ISSUED_OP_CREATE, "CREATE", {
            BD(nKind, 1), BD(strTicker, 2), BD(vchIssuerKey, 2), BD(vchFreezeKey, 2), BD(vchBackingContract, 2),
            BD(vchBackingAddress, 2), BD(strUpstream, 2), BD(nIssuerHouseID, 4), ST(vchIssuerSig, 2, WHY_KEYSIG),
        }), v);
    }
    {
        using T = IssuedMint;
        RunSpec(Spec<T>("IssuedMint", V, ISSUED_OP_MINT, "MINT", {BD(tokenID, 32), BD(nUnits, 8), ST(vchIssuerSig, 2, WHY_KEYSIG)}), v);
    }
    {
        using T = IssuedBurn;
        RunSpec(Spec<T>("IssuedBurn", V, ISSUED_OP_BURN, "BURN", {BD(tokenID, 32), BD(nUnits, 8), BD(vchEthDest, 2)}), v);
    }
    for (const auto& op : std::vector<std::pair<uint8_t, const char*>>{{ISSUED_OP_FREEZE, "FREEZE"},
                                                                       {ISSUED_OP_UNFREEZE, "UNFREEZE"}}) {
        using T = IssuedFreeze;
        RunSpec(Spec<T>("IssuedFreeze", V, op.first, op.second, {
            BD(tokenID, 32), BD(vOutpoint, 37), BD(vFrozen, 9), ST(vchFreezeSig, 2, WHY_KEYSIG),
        }), v);
    }
    {
        using T = IssuedPoolCreate;
        RunSpec(Spec<T>("IssuedPoolCreate", V, ISSUED_OP_POOL_CREATE, "POOL_CREATE", {
            BD(tokenID, 32), BD(nFeeBps, 4), BD(nInitUnits, 8), BD(nInitSats, 8), BD(nLpOut, 8),
        }), v);
    }
    {
        using T = IssuedPoolAdd;
        RunSpec(Spec<T>("IssuedPoolAdd", V, ISSUED_OP_POOL_ADD, "POOL_ADD", {
            BD(tokenID, 32), BD(nPriorLpSupply, 8), BD(nAddUnits, 8), BD(nAddSats, 8), BD(nLpMinted, 8),
        }), v);
    }
    {
        using T = IssuedPoolRemove;
        RunSpec(Spec<T>("IssuedPoolRemove", V, ISSUED_OP_POOL_REMOVE, "POOL_REMOVE", {
            BD(tokenID, 32), BD(nPriorLpSupply, 8), BD(nBurnLp, 8), BD(nUnitsOut, 8), BD(nSatsOut, 8),
        }), v);
    }
    {
        using T = IssuedPoolSwap;
        RunSpec(Spec<T>("IssuedPoolSwap", V, ISSUED_OP_POOL_SWAP, "POOL_SWAP", {
            BD(tokenID, 32), BD(fSellTokens, 1), BD(nAmountIn, 8), BD(nAmountOut, 8),
        }), v);
    }
    {
        using T = IssuedCreateV2;
        RunSpec(Spec<T>("IssuedCreateV2", V, ISSUED_OP_CREATE_V2, "CREATE_V2", {
            BD(nVersion, 1), BD(nKind, 1), BD(strTicker, 2), BD(strUnitName, 2), BD(nDecimals, 1), BD(vchIssuerKey, 2),
            BD(vchFreezeKey, 2), BD(nBackingForm, 1), BD(vchBackingContract, 2), BD(vchBackingAddress, 2),
            BD(strBackingStatement, 2), BD(nBurnForms, 1), BD(nBurnMinUnits, 8), BD(strUpstream, 2),
            BD(nIssuerHouseID, 4), ST(vchIssuerSig, 2, WHY_KEYSIG), ST(vchFreezeKeySig, 2, WHY_KEYSIG),
        }), v);
    }
    {
        using T = IssuedBurnV2;
        RunSpec(Spec<T>("IssuedBurnV2", V, ISSUED_OP_BURN_V2, "BURN_V2", {BD(tokenID, 32), BD(nUnits, 8), BD(nForm, 1), BD(vchDest, 2)}), v);
    }
    {
        using T = IssuedRotateIssuer;
        RunSpec(Spec<T>("IssuedRotateIssuer", V, ISSUED_OP_ROTATE_ISSUER, "ROTATE_ISSUER", {
            BD(tokenID, 32), BD(vchNewKey, 2), ST(vchIssuerSig, 2, WHY_KEYSIG), ST(vchNewKeySig, 2, WHY_KEYSIG),
        }), v);
    }
    {
        using T = IssuedRotateFreeze;
        RunSpec(Spec<T>("IssuedRotateFreeze", V, ISSUED_OP_ROTATE_FREEZE, "ROTATE_FREEZE", {
            BD(tokenID, 32), BD(vchNewKey, 2), ST(vchIssuerSig, 2, WHY_KEYSIG), ST(vchFreezeSig, 2, WHY_KEYSIG),
            ST(vchNewKeySig, 2, WHY_KEYSIG),
        }), v);
    }
}

/** credittrailer.h's two trailers after one byte. */
struct TrailerU32 {
    uint8_t a = 0;
    uint32_t n = 0;
    ADD_SERIALIZE_METHODS
    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) { READWRITE(a); SerU32Trailer(s, n, ser_action); }
};
struct TrailerVec {
    uint8_t a = 0;
    std::vector<uint32_t> v;
    ADD_SERIALIZE_METHODS
    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) { READWRITE(a); SerVectorTrailer(s, v, ser_action); }
};

#undef FB_ROW
#undef BD
#undef BDM
#undef BDW
#undef ST
#undef STM
#undef KEY
#undef KEYFIXED

} // namespace

BOOST_FIXTURE_TEST_SUITE(binding_fields_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(every_payload_field_is_classified)
{
    std::vector<SpecInfo> vInfo;
    RunBill(vInfo);
    RunHouse(vInfo);
    RunNote(vInfo);
    RunDeposit(vInfo);
    RunPool(vInfo);
    RunSettle(vInfo);
    RunToken(vInfo);

    // 1. Coverage: every live op of every family has a spec (one per key value) or is bound raw, and no other op has.
    auto HasSpec = [&](int nVersion, uint8_t nOp, int nKey) {
        for (const SpecInfo& s : vInfo)
            if (s.nVersion == nVersion && s.nOp == nOp && s.nKey == nKey)
                return true;
        return false;
    };
    auto IsRaw = [&](int nVersion, uint8_t nOp) {
        for (const RawOp& r : RAW_OPS)
            if (r.nVersion == nVersion && r.nOp == nOp)
                return true;
        return false;
    };
    size_t nLive = 0;
    for (const OpFamilyRule& f : GetOpFamilies()) {
        for (unsigned i = 0; i < f.nRows; i++) {
            const OpRule& r = f.pRows[i];
            const bool fCovered = HasSpec(f.nVersion, r.nOp, -1) || IsRaw(f.nVersion, r.nOp);
            if (r.status == OpStatus::LIVE) {
                nLive++;
                BOOST_CHECK_MESSAGE(fCovered, strprintf("%s %s (op %u) has no spec: classify its payload's fields here",
                                                        f.pszName, r.pszName, r.nOp));
            } else {
                BOOST_CHECK_MESSAGE(!fCovered, strprintf("%s op %u isn't live but has a spec", f.pszName, r.nOp));
            }
        }
    }
    BOOST_TEST_MESSAGE(strprintf("%u live ops, %u specs, %u raw", nLive, vInfo.size(), RAW_OPS.size()));
    for (const SpecInfo& s : vInfo) {
        BOOST_CHECK_MESSAGE(GetOpRule(s.nVersion, s.nOp).status == OpStatus::LIVE &&
                                s.strOp == GetOpRule(s.nVersion, s.nOp).pszName,
                            strprintf("v%d op %u: spec named %s, the table says %s", s.nVersion, s.nOp, s.strOp,
                                      GetOpRule(s.nVersion, s.nOp).pszName));
        if (s.nKey < 0)
            continue;
        bool fListed = false;
        for (const KeyedPayload& k : KEYED)
            if (s.strStruct == k.pszStruct && std::count(k.vKey.begin(), k.vKey.end(), s.nKey))
                fListed = true;
        BOOST_CHECK_MESSAGE(fListed, strprintf("%s key %d isn't in KEYED", s.strStruct, s.nKey));
        BOOST_CHECK_MESSAGE(HasSpec(s.nVersion, s.nOp, -1), strprintf("%s key %d without its unkeyed spec", s.strStruct, s.nKey));
    }
    for (const KeyedPayload& k : KEYED) {
        for (const int nKey : k.vKey) {
            bool fSpec = false;
            for (const SpecInfo& s : vInfo)
                fSpec |= s.strStruct == k.pszStruct && s.nKey == nKey;
            BOOST_CHECK_MESSAGE(fSpec, strprintf("%s: no spec for key %d (%s)", k.pszStruct, nKey, k.pszCondition));
        }
    }
    for (const RawOp& r : RAW_OPS) {
        BOOST_CHECK(GetOpRule(r.nVersion, r.nOp).status == OpStatus::LIVE);
        BOOST_CHECK(Bind(Credit(r.nVersion, r.nOp, {})) == Expected(r.nOp, 0, {}));
        BOOST_TEST_MESSAGE(strprintf("%s %s: raw - %s", FamilyName(r.nVersion), GetOpRule(r.nVersion, r.nOp).pszName, r.strWhy));
    }
    // 7. The waiver lists name only ops whose spec says "prevouts": a waiver can't outlive its reason quietly.
    for (const auto& w : ReplayWaivers()) {
        bool fPrevouts = false;
        for (const SpecInfo& s : vInfo)
            fPrevouts |= s.nVersion == w.first.first && s.nOp == w.first.second && s.strReplay == "prevouts";
        BOOST_CHECK_MESSAGE(fPrevouts, strprintf("%s waives v%d op %u, whose spec doesn't say \"prevouts\"", w.second,
                                                 w.first.first, w.first.second));
    }
}

BOOST_AUTO_TEST_CASE(keyed_payload_conditions)
{
    // KEYED's values make each condition true, and the unkeyed specs' populated value (1) makes it false.
    BOOST_CHECK(NoteDemandModeHasChoice(NOTE_DEMAND_MODE_PREAUTH_CHOICE) &&
                NoteDemandModeHasChoice(NOTE_DEMAND_MODE_PREAUTH_QUEUE_CHOICE));
    BOOST_CHECK(!NoteDemandModeHasChoice(1) && !NoteDemandModeHasChoice(NOTE_DEMAND_MODE_PREAUTH_QUEUE));
    BOOST_CHECK(NOTE_DEMAND_MODE_PREAUTH_CHOICE == 3 && NOTE_DEMAND_MODE_PREAUTH_QUEUE_CHOICE == 4);
    BOOST_CHECK(NOTE_DISCHARGE_CHOICE == 2 && HOUSE_RATE_POST_USD == 2);
}

// The tx-level table (binding_arith.md s3.2): what besides the payload each part of a credit tx is covered by.
BOOST_AUTO_TEST_CASE(tx_level_parts)
{
    NoteLock lock;
    {
        KeyedOnesReader r(std::numeric_limits<size_t>::max(), 0);
        r >> lock;
    }
    const CMutableTransaction base = Credit(TRANSACTION_NOTE_VERSION, NOTE_OP_LOCK, Enc(lock));
    struct Part {
        const char* name;
        std::function<void(CMutableTransaction&)> fn;
        bool fTxBind, fOutputs, fBinding;   // BillTxBindingHash, CreditHashOutputs, CreditBindingHash
    };
    NoteLock moved = lock;
    moved.nUnits += 1;
    const std::vector<Part> vPart = {
        {"prevout", [](CMutableTransaction& m) { m.vin[0].prevout.n ^= 1; }, true, false, false},
        {"an added input", [](CMutableTransaction& m) { m.vin.push_back(CTxIn(COutPoint(uint256S("0b"), 1))); }, true, false, false},
        {"nSequence", [](CMutableTransaction& m) { m.vin[0].nSequence ^= 1; }, true, false, false},
        {"nLockTime", [](CMutableTransaction& m) { m.nLockTime ^= 1; }, true, false, false},
        {"an output's value", [](CMutableTransaction& m) { m.vout[0].nValue += 1; }, false, true, false},
        {"an output's script", [](CMutableTransaction& m) { m.vout[0].scriptPubKey = CScript() << OP_FALSE; }, false, true, false},
        {"the issued annex", [](CMutableTransaction& m) {
            CIssuedOut o;
            o.tokenID = uint256S("aa");
            o.nUnits = 5;
            m.vIssuedOut = {o};
        }, false, true, true},
        {"a bound payload field", [&moved](CMutableTransaction& m) { m.vchNotePayload = Enc(moved); }, false, false, true},
        {"scriptSig", [](CMutableTransaction& m) { m.vin[0].scriptSig = CScript() << OP_TRUE << OP_DROP; }, false, false, false},
        {"witness", [](CMutableTransaction& m) { m.vin[0].scriptWitness.stack = {{0x01}}; }, false, false, false},
    };
    const CTransaction tx0(base);
    for (const Part& part : vPart) {
        CMutableTransaction m = base;
        part.fn(m);
        const CTransaction tx(m);
        BOOST_CHECK_MESSAGE((BillTxBindingHash(tx) != BillTxBindingHash(tx0)) == part.fTxBind, part.name);
        BOOST_CHECK_MESSAGE((CreditHashOutputs(tx) != CreditHashOutputs(tx0)) == part.fOutputs, part.name);
        BOOST_CHECK_MESSAGE((CreditBindingHashUncached(tx) != CreditBindingHashUncached(tx0)) == part.fBinding, part.name);
        // A role signer's whole-tx digest covers exactly the three.
        const bool fAny = part.fTxBind || part.fOutputs || part.fBinding;
        BOOST_CHECK_MESSAGE((CreditTxSigHash(tx, "t") != CreditTxSigHash(tx0, "t")) == fAny, part.name);
    }
    // scriptSig: not covered (R5-16 makes it empty by consensus on family OP_TRUE inputs, a later step). Witness: not
    // covered, and refused on a bare family script by the interpreter whenever WITNESS is on.
    CScriptWitness witness;
    witness.stack = {{0x01}};
    ScriptError err;
    const unsigned int flags = SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS;
    BOOST_CHECK(!VerifyScript(CScript(), HouseEscrowScript(uint256S("4005e")), &witness, flags, BaseSignatureChecker(), &err));
    BOOST_CHECK_EQUAL(err, SCRIPT_ERR_WITNESS_UNEXPECTED);
    BOOST_CHECK(VerifyScript(CScript(), HouseEscrowScript(uint256S("4005e")), nullptr, flags, BaseSignatureChecker(), &err));
}

// credittrailer.h: one encoding for each trailer.
BOOST_AUTO_TEST_CASE(credit_trailers)
{
    TrailerU32 u;
    u.a = 7;
    BOOST_CHECK(Enc(u) == std::vector<unsigned char>({7}));                       // unset: no bytes
    TrailerU32 ub;
    BOOST_CHECK(Dec(Enc(u), ub) && ub.n == 0);
    u.n = 0x01020304;
    BOOST_CHECK(Enc(u) == std::vector<unsigned char>({7, 4, 3, 2, 1}));
    BOOST_CHECK(Dec(Enc(u), ub) && ub.n == 0x01020304);
    BOOST_CHECK(!Dec(std::vector<unsigned char>({7, 0, 0, 0, 0}), ub));        // a present 0
    BOOST_CHECK(!Dec(std::vector<unsigned char>({7, 1, 0}), ub));              // short
    TrailerVec w;
    w.a = 7;
    BOOST_CHECK(Enc(w) == std::vector<unsigned char>({7}));
    TrailerVec wb;
    BOOST_CHECK(Dec(Enc(w), wb) && wb.v.empty());
    w.v = {5};
    BOOST_CHECK(Enc(w) == std::vector<unsigned char>({7, 1, 5, 0, 0, 0}));
    BOOST_CHECK(Dec(Enc(w), wb) && wb.v == std::vector<uint32_t>({5}));
    BOOST_CHECK(!Dec(std::vector<unsigned char>({7, 0}), wb));                 // a present empty vector
    // SerBidHeightTrailer is SerU32Trailer under its old name: the note DEMAND's bytes are unchanged.
    NoteDemand d;
    d.nBidHeight = 9;
    std::vector<unsigned char> vch = Enc(d);
    BOOST_CHECK(vch.size() >= 4 && vch[vch.size() - 4] == 9);
    NoteDemand db;
    BOOST_CHECK(Dec(vch, db) && db.nBidHeight == 9);
    vch[vch.size() - 4] = 0;
    BOOST_CHECK(!Dec(vch, db));
}

BOOST_AUTO_TEST_SUITE_END()
