// Copyright (c) 2026 The FreeBank developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <bill.h>
#include <chainparams.h>
#include <consensus/consensus.h>
#include <consensus/merkle.h>
#include <consensus/validation.h>
#include <consensus_ops.h>
#include <crypto/ripemd160.h>
#include <crypto/sha1.h>
#include <crypto/sha256.h>
#include <deposit.h>
#include <hash.h>
#include <house.h>
#include <issued.h>
#include <key.h>
#include <miner.h>
#include <note.h>
#include <policy/policy.h>
#include <pool.h>
#include <script/interpreter.h>
#include <script/sigcache.h>
#include <script/standard.h>
#include <test/block_cost_unit.h>
#include <test/sidechain_test_util.h>
#include <test/test_bitcoin.h>
#include <txmempool.h>
#include <utilstrencodings.h>
#include <validation.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <chrono>
#include <climits>
#include <functional>
#include <numeric>
#include <set>
#include <vector>

// Block cost, part 3, in units (GetTxCheckUnits): a check is CHECK_UNITS units. Each script hash op counts
// UNITS_HASH_OP, statically, in every script an input runs (both branches); each legacy signature operation counts the
// legacy digest's bytes (LegacySignatureDigestSize) and its script's bytes past SCRIPT_CODE_FREE_BYTES six times;
// each witness one its witness v0 script's bytes past SCRIPT_CODE_FREE_BYTES twice; a unit for each
// SIGNED_BYTES_PER_UNIT, rounded up once per tx. Each script an input runs counts UNITS_SCRIPT_BYTE for each byte past
// its role's allowance (a scriptSig SCRIPTSIG_FREE_BYTES, the spent script SPENT_SCRIPT_FREE_BYTES, a witness script
// WITNESS_SCRIPT_FREE_BYTES), and each OP_ROLL, OP_3DUP, OP_2OVER, OP_2DUP and OP_PICK in it its weight, statically
// as hash ops. The count's terms are held to the work scripts do (the counters in
// script/interpreter.h), its placements and edges checked, honest blocks connected, and the pool and template shown
// in units. The disabled cases at the end are measurements, run by name on the build and machine whose figures are
// wanted.

namespace {

typedef std::vector<unsigned char> Bytes;

struct UnitsSetup : public TestChain100Setup {
    sidechain_test::RegtestFamilyScope family;
    sidechain_test::SideDBScope sideDBs;
    const int nSwitchBefore;
    UnitsSetup() : nSwitchBefore(Params().GetConsensus().nFamilyRuleHeight)
    {
        UpdateVersionBitsParameters(Consensus::DEPLOYMENT_SEGWIT, Consensus::BIP9Deployment::ALWAYS_ACTIVE,
                                    Consensus::BIP9Deployment::NO_TIMEOUT);
    }
    ~UnitsSetup()
    {
        SetScriptWorkCounting(false);
        UpdateVersionBitsParameters(Consensus::DEPLOYMENT_SEGWIT, 0, Consensus::BIP9Deployment::NO_TIMEOUT);
        UpdateFamilyRuleHeight(nSwitchBefore);
        fRequireStandard = true;
    }
};

// The script flags of a block at the switch (GetBlockScriptFlags)
const unsigned int BLOCK_FLAGS = SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_DERSIG | SCRIPT_VERIFY_CHECKLOCKTIMEVERIFY |
                                 SCRIPT_VERIFY_CHECKSEQUENCEVERIFY | SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_NULLDUMMY |
                                 SCRIPT_VERIFY_CREDIT_BINDING;
const unsigned int WITNESS_FLAGS = SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS;

const opcodetype HASH_OPS[5] = {OP_RIPEMD160, OP_SHA1, OP_SHA256, OP_HASH160, OP_HASH256};

int TipHeight()
{
    LOCK(cs_main);
    return chainActive.Height();
}

// The next block at the switch (fOn) or one below it.
void SetSwitchForNextBlock(bool fOn)
{
    UpdateFamilyRuleHeight(TipHeight() + (fOn ? 1 : 2));
}

CKey CuKey(uint32_t n)
{
    const std::string s = strprintf("check units key %u", n);
    const uint256 h = Hash(s.begin(), s.end());
    CKey key;
    key.Set(h.begin(), h.end(), true);
    return key;
}

Bytes PubBytes(const CPubKey& pub) { return Bytes(pub.begin(), pub.end()); }

// A strictly DER-encoded signature (r = s = 1) that verifies against no key, with its hash type
Bytes JunkSig(int nHashType = SIGHASH_ALL)
{
    return Bytes{0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01, (unsigned char)nHashType};
}

// A coin of spk worth nValue, put straight into the UTXO set under a fresh id.
COutPoint AddCoinFor(const CScript& spk, CAmount nValue = COIN)
{
    static uint32_t nNext = 0;
    const COutPoint out(uint256S(strprintf("%064x", 0x53000000 + nNext++)), 0);
    LOCK(cs_main);
    pcoinsTip->AddCoin(out, Coin(CTxOut(nValue, spk), 1, false, false, false, uint256()), false);
    return out;
}

// A tx spending one coin of each spk (COIN each) to one OP_TRUE output, nFee left over.
CMutableTransaction SpendCoins(const std::vector<CScript>& vSpk, CAmount nFee = 10000)
{
    CMutableTransaction tx;
    for (const CScript& spk : vSpk)
        tx.vin.emplace_back(AddCoinFor(spk));
    tx.vout.emplace_back((CAmount)vSpk.size() * COIN - nFee, CScript() << OP_TRUE);
    return tx;
}

uint64_t Units(const CTransaction& tx, CheckUnitParts* pParts = nullptr, unsigned int flags = WITNESS_FLAGS)
{
    LOCK(cs_main);
    CCoinsViewCache view(pcoinsTip.get());
    return GetTxCheckUnits(tx, view, flags, pParts);
}

uint64_t BytesUnits(uint64_t nBytes) { return (nBytes + SIGNED_BYTES_PER_UNIT - 1) / SIGNED_BYTES_PER_UNIT; }

// The legacy digest's size by hand: version, inputs (prevout, empty script, sequence), outputs, locktime, a bound
// version's 32-byte binding, the 4-byte hash type
uint64_t DigestByHand(const CTransaction& tx)
{
    uint64_t n = 4 + GetSizeOfCompactSize(tx.vin.size()) + 41 * tx.vin.size() + GetSizeOfCompactSize(tx.vout.size());
    for (const CTxOut& o : tx.vout)
        n += 8 + GetSizeOfCompactSize(o.scriptPubKey.size()) + o.scriptPubKey.size();
    return n + 4 + (tx.nVersion >= TRANSACTION_BILL_VERSION && tx.nVersion <= TRANSACTION_TOKEN_VERSION ? 32 : 0) + 4;
}

// The next block from a coinbase-only template, vtx appended (its witness commitment made again over them).
CBlock NextBlock(const std::vector<CMutableTransaction>& vtx)
{
    BlockAssembler::Options opts;
    opts.blockMinFeeRate = CFeeRate(MAX_MONEY);   // leaves every pooled tx out
    CBlock block;
    std::string strError;
    BOOST_REQUIRE_MESSAGE(BlockAssembler(Params(), opts).GenerateBMMBlock(block, strError, nullptr,
        std::vector<CMutableTransaction>(), uint256(), CScript() << OP_TRUE), strError);
    BOOST_REQUIRE_EQUAL(block.vtx.size(), 1U);
    {
        LOCK(cs_main);
        block.nTime = chainActive.Tip()->GetMedianTimePast() + 1;
    }
    for (const CMutableTransaction& m : vtx)
        block.vtx.push_back(MakeTransactionRef(m));
    const int nCommit = GetWitnessCommitmentIndex(block);
    if (nCommit != -1 && block.vtx.size() > 1) {
        CMutableTransaction cb(*block.vtx[0]);
        cb.vout.erase(cb.vout.begin() + nCommit);
        block.vtx[0] = MakeTransactionRef(std::move(cb));
        LOCK(cs_main);
        GenerateCoinbaseCommitment(block, chainActive.Tip(), Params().GetConsensus());
    }
    block.hashMerkleRoot = BlockMerkleRoot(block);
    return block;
}

// ConnectBlock's verdict on block (TestBlockValidity): "" if valid, else its reason, *pnScore its score.
std::string Verdict(const CBlock& block, int* pnScore = nullptr)
{
    LOCK(cs_main);
    CValidationState state;
    const bool fValid = TestBlockValidity(state, Params(), block, chainActive.Tip(), true, false);
    int nScore = 0;
    state.IsInvalid(nScore);
    if (pnScore)
        *pnScore = nScore;
    return fValid ? "" : state.GetRejectReason();
}

std::string BlockVerdict(const std::vector<CMutableTransaction>& vtx, int* pnScore = nullptr)
{
    return Verdict(NextBlock(vtx), pnScore);
}

std::string Pool(const CMutableTransaction& tx)
{
    LOCK(cs_main);
    CValidationState state;
    const bool fAccepted = AcceptToMemoryPool(mempool, state, MakeTransactionRef(tx), nullptr, nullptr,
                                              true /* bypass_limits */, 0);
    return fAccepted ? "" : state.GetRejectReason();
}

// Shapes

// `<520-byte element> DUP H (<i> PICK H) for i in 1..n-1`: n hash ops of h on a 520-byte element, 2n ops.
CScript BurstScript(opcodetype h, unsigned int n)
{
    BOOST_REQUIRE(n >= 1 && 2 * n <= (unsigned int)MAX_OPS_PER_SCRIPT);
    CScript s;
    s << Bytes(MAX_SCRIPT_ELEMENT_SIZE, 0x5a) << OP_DUP << h;
    for (unsigned int i = 1; i < n; i++)
        s << (int64_t)i << OP_PICK << h;
    return s;
}

// `OP_0 OP_IF H x n OP_ENDIF OP_1`: n hash ops that never run (n <= 199)
CScript DeadHashScript(unsigned int n)
{
    CScript s;
    s << OP_0 << OP_IF;
    for (unsigned int i = 0; i < n; i++)
        s << OP_SHA256;
    s << OP_ENDIF << OP_1;
    return s;
}

// `<pk> OP_0 OP_IF <one-byte pushes> OP_ENDIF (OP_2DUP OP_CHECKSIG OP_DROP) x nChecks OP_2DROP OP_1`, nSize bytes:
// nChecks signature checks of one signature (the input's only stack item) against pk, each with the whole script as
// its script code, padded with one-byte pushes in a branch that never runs; passes with a stack of one item.
CScript ChecksScript(const CPubKey& pub, unsigned int nChecks, size_t nSize)
{
    CScript tail;
    for (unsigned int i = 0; i < nChecks; i++)
        tail << OP_2DUP << OP_CHECKSIG << OP_DROP;
    tail << OP_2DROP << OP_1;
    CScript s;
    s << PubBytes(pub) << OP_0 << OP_IF;
    BOOST_REQUIRE(s.size() + 1 + tail.size() <= nSize);
    while (s.size() + 1 + tail.size() < nSize)
        s << OP_1;
    s << OP_ENDIF;
    s.insert(s.end(), tail.begin(), tail.end());
    BOOST_REQUIRE_EQUAL(s.size(), nSize);
    return s;
}

// A witness script of nChecks signature operations in a branch that never runs (20 for each CHECKMULTISIG with no key
// count before it, 1 for each CHECKSIG), padded after them with one-byte pushes to nSize bytes (at least the bare
// script's size; 0 for no padding)
CScript DeadChecksScript(unsigned int nChecks, size_t nSize = 0)
{
    CScript s;
    s << OP_0 << OP_IF;
    for (unsigned int k = 0; k < nChecks / 20; k++)
        s << OP_CHECKMULTISIG;
    for (unsigned int k = 0; k < nChecks % 20; k++)
        s << OP_CHECKSIG;
    while (s.size() + 2 < nSize)
        s << OP_1;
    s << OP_ENDIF << OP_1;
    BOOST_REQUIRE(nSize == 0 || s.size() == nSize);
    return s;
}

size_t PushSize(size_t d) { return (CScript() << Bytes(d, 0x5a)).size(); }

// `<push> OP_DROP ... OP_1`, exactly nSize bytes (nSize >= 1): the largest pushes that fit (up to 520 bytes), each
// dropped, and an OP_NOP where none fits; it runs to a stack of OP_1 alone and holds no signature, hash or weighed
// stack op
CScript SizedScript(size_t nSize)
{
    CScript s;
    while (s.size() + 1 < nSize) {
        const size_t nRoom = nSize - 1 - s.size();   // before the last OP_1
        size_t d = std::min<size_t>(MAX_SCRIPT_ELEMENT_SIZE, nRoom);
        while (d > 0 && PushSize(d) + 1 > nRoom)
            d--;
        if (PushSize(d) + 1 <= nRoom)
            s << Bytes(d, 0x5a) << OP_DROP;
        else
            s << OP_NOP;
    }
    s << OP_1;
    BOOST_REQUIRE_EQUAL(s.size(), nSize);
    return s;
}

// A push-only script of exactly nSize bytes: pushes of up to 520 bytes, OP_1 where no push fits
CScript PushOnlyScript(size_t nSize)
{
    CScript s;
    while (s.size() < nSize) {
        const size_t nRoom = nSize - s.size();
        size_t d = std::min<size_t>(MAX_SCRIPT_ELEMENT_SIZE, nRoom);
        while (d > 1 && PushSize(d) > nRoom)
            d--;
        if (d <= 1)
            s << OP_1;
        else
            s << Bytes(d, 0x5a);
    }
    BOOST_REQUIRE_EQUAL(s.size(), nSize);
    return s;
}

// The weighed stack ops' units in script, op by op (the count's other walk), up to the first op that doesn't decode
uint64_t StackOpUnitsByHand(const CScript& script)
{
    uint64_t n = 0;
    CScript::const_iterator pc = script.begin();
    opcodetype opcode;
    while (pc < script.end() && script.GetOp(pc, opcode)) {
        switch (opcode) {
        case OP_ROLL: n += UNITS_OP_ROLL; break;
        case OP_3DUP: n += UNITS_OP_3DUP; break;
        case OP_2OVER: n += UNITS_OP_2OVER; break;
        case OP_2DUP: n += UNITS_OP_2DUP; break;
        case OP_PICK: n += UNITS_OP_PICK; break;
        default: break;
        }
    }
    return n;
}

uint64_t BytesPast(size_t nSize, uint64_t nFree) { return nSize > nFree ? nSize - nFree : 0; }

// One output of value 0 whose script (OP_RETURN and padding) makes tx's legacy digest exactly nDigest bytes; tx's other
// fields are final.
void PadDigestTo(CMutableTransaction& tx, uint64_t nDigest)
{
    tx.vout.emplace_back(0, CScript() << OP_RETURN);
    const uint64_t nBase = LegacySignatureDigestSize(CTransaction(tx));
    BOOST_REQUIRE(nDigest >= nBase);
    CScript& s = tx.vout.back().scriptPubKey;
    s.insert(s.end(), (size_t)(nDigest - nBase), (unsigned char)OP_0);
    // the script's CompactSize may have grown: shorten until the digest fits exactly
    while (LegacySignatureDigestSize(CTransaction(tx)) > nDigest)
        s.pop_back();
    BOOST_REQUIRE_EQUAL(LegacySignatureDigestSize(CTransaction(tx)), nDigest);
}

// The standard shapes of the design's headroom table
enum class Shape { P2PKH, P2SH_2OF3, P2SH_15OF15, P2SH_P2WPKH, P2WPKH, P2WSH_2OF3, P2WSH_15OF15 };

struct ShapeKit {
    Shape shape;
    std::string strName;
    int m = 1, n = 1;
    std::vector<CKey> vKey;
    std::vector<CPubKey> vPub;
    CScript inner;   // the redeem script (P2SH), the witness script (P2WSH), the P2WPKH program (P2SH-P2WPKH)
    CScript spk;

    explicit ShapeKit(Shape s) : shape(s)
    {
        switch (s) {
        case Shape::P2PKH: strName = "P2PKH"; break;
        case Shape::P2SH_2OF3: strName = "P2SH 2-of-3"; m = 2; n = 3; break;
        case Shape::P2SH_15OF15: strName = "P2SH 15-of-15"; m = 15; n = 15; break;
        case Shape::P2SH_P2WPKH: strName = "P2SH-P2WPKH"; break;
        case Shape::P2WPKH: strName = "P2WPKH"; break;
        case Shape::P2WSH_2OF3: strName = "P2WSH 2-of-3"; m = 2; n = 3; break;
        case Shape::P2WSH_15OF15: strName = "P2WSH 15-of-15"; m = 15; n = 15; break;
        }
        for (int i = 0; i < n; i++) {
            vKey.push_back(CuKey(1000 * (int)s + i));
            vPub.push_back(vKey.back().GetPubKey());
        }
        switch (s) {
        case Shape::P2PKH:
            spk = GetScriptForDestination(vPub[0].GetID());
            break;
        case Shape::P2SH_2OF3:
        case Shape::P2SH_15OF15:
            inner = GetScriptForMultisig(m, vPub);
            spk = GetScriptForDestination(CScriptID(inner));
            break;
        case Shape::P2SH_P2WPKH:
            inner = GetScriptForDestination(WitnessV0KeyHash(vPub[0].GetID()));
            spk = GetScriptForDestination(CScriptID(inner));
            break;
        case Shape::P2WPKH:
            spk = GetScriptForDestination(WitnessV0KeyHash(vPub[0].GetID()));
            break;
        case Shape::P2WSH_2OF3:
        case Shape::P2WSH_15OF15:
            inner = GetScriptForMultisig(m, vPub);
            spk = GetScriptForWitness(inner);
            break;
        }
    }
    bool Legacy() const { return shape == Shape::P2PKH || shape == Shape::P2SH_2OF3 || shape == Shape::P2SH_15OF15; }
    // One input's signature operations, in checks
    uint64_t Checks() const { return (uint64_t)n; }
    // One input's hash ops: P2PKH's and P2SH's HASH160 (P2WPKH's implicit one isn't counted)
    uint64_t HashOps() const
    {
        return shape == Shape::P2PKH || shape == Shape::P2SH_2OF3 || shape == Shape::P2SH_15OF15 ||
               shape == Shape::P2SH_P2WPKH;
    }
};

// A tx of nIn spends of kit's shape to nOut outputs of the same shape. fSign: real signatures, else placeholders of
// the same sizes (72-byte signatures).
CMutableTransaction ShapeTx(const ShapeKit& kit, int nIn, int nOut, bool fSign)
{
    CMutableTransaction tx;
    for (int i = 0; i < nIn; i++)
        tx.vin.emplace_back(AddCoinFor(kit.spk));
    const CAmount nOutValue = ((CAmount)nIn * COIN - 100000) / nOut;
    for (int i = 0; i < nOut; i++)
        tx.vout.emplace_back(nOutValue, kit.spk);
    const Bytes vchPlaceholder(73, 0x30);
    // BIP143's per-tx hashes leave the witnesses out: one placeholder witness readies them
    if (!kit.Legacy())
        tx.vin[0].scriptWitness.stack.assign(1, Bytes(1, 0));
    const CTransaction txSign(tx);
    const PrecomputedTransactionData txdata(txSign);
    const auto fnSig = [&](const CScript& scriptCode, int nInput, int k, SigVersion sv) -> Bytes {
        if (!fSign)
            return vchPlaceholder;
        const uint256 hash = SignatureHash(scriptCode, txSign, nInput, SIGHASH_ALL, COIN, sv, &txdata);
        Bytes vch;
        BOOST_REQUIRE(kit.vKey[k].Sign(hash, vch));
        vch.push_back((unsigned char)SIGHASH_ALL);
        return vch;
    };
    for (int i = 0; i < nIn; i++) {
        CTxIn& in = tx.vin[i];
        in.scriptWitness.SetNull();
        switch (kit.shape) {
        case Shape::P2PKH:
            in.scriptSig = CScript() << fnSig(kit.spk, i, 0, SIGVERSION_BASE) << PubBytes(kit.vPub[0]);
            break;
        case Shape::P2SH_2OF3:
        case Shape::P2SH_15OF15:
            in.scriptSig = CScript() << OP_0;
            for (int k = 0; k < kit.m; k++)
                in.scriptSig << fnSig(kit.inner, i, k, SIGVERSION_BASE);
            in.scriptSig << Bytes(kit.inner.begin(), kit.inner.end());
            break;
        case Shape::P2SH_P2WPKH:
        case Shape::P2WPKH: {
            if (kit.shape == Shape::P2SH_P2WPKH)
                in.scriptSig = CScript() << Bytes(kit.inner.begin(), kit.inner.end());
            const CScript scriptCode = GetScriptForDestination(kit.vPub[0].GetID());
            in.scriptWitness.stack = {fnSig(scriptCode, i, 0, SIGVERSION_WITNESS_V0), PubBytes(kit.vPub[0])};
            break;
        }
        case Shape::P2WSH_2OF3:
        case Shape::P2WSH_15OF15:
            in.scriptWitness.stack.emplace_back();
            for (int k = 0; k < kit.m; k++)
                in.scriptWitness.stack.push_back(fnSig(kit.inner, i, k, SIGVERSION_WITNESS_V0));
            in.scriptWitness.stack.emplace_back(kit.inner.begin(), kit.inner.end());
            break;
        }
    }
    return tx;
}

// The closed form of a shape tx's units: every standard script code is within the free bytes
uint64_t ShapeUnitsByHand(const ShapeKit& kit, const CTransaction& tx)
{
    const uint64_t nIn = tx.vin.size();
    uint64_t nUnits = nIn * (kit.Checks() * CHECK_UNITS + kit.HashOps() * UNITS_HASH_OP);
    if (kit.Legacy())
        nUnits += BytesUnits(nIn * kit.Checks() * DigestByHand(tx));
    return nUnits;
}

// The most spends of kit's shape a standard tx holds (MAX_STANDARD_TX_WEIGHT, MAX_TX_LEGACY_SIGOPS), to one output
int LargestStandardInputs(const ShapeKit& kit)
{
    const int64_t w1 = GetTransactionWeight(CTransaction(ShapeTx(kit, 1, 1, false)));
    const int64_t w2 = GetTransactionWeight(CTransaction(ShapeTx(kit, 2, 1, false)));
    int nIn = (int)((MAX_STANDARD_TX_WEIGHT - (w1 - (w2 - w1))) / (w2 - w1)) + 2;
    while (GetTransactionWeight(CTransaction(ShapeTx(kit, nIn, 1, false))) > MAX_STANDARD_TX_WEIGHT ||
           (kit.Legacy() && (uint64_t)nIn * kit.Checks() > MAX_TX_LEGACY_SIGOPS))
        nIn--;
    return nIn;
}

// The txs of a full block (MAX_BLOCK_WEIGHT less 4,000 for the header and coinbase) of shape txs of nIn inputs and
// nOut outputs each (fewer inputs for the last if that fills it more), and their total units.
std::vector<CMutableTransaction> FullBlockOf(const ShapeKit& kit, int nIn, int nOut, bool fSign, uint64_t& nUnits,
                                             uint64_t& nWeight)
{
    std::vector<CMutableTransaction> vtx;
    nUnits = 0;
    nWeight = 0;
    const int64_t w1 = GetTransactionWeight(CTransaction(ShapeTx(kit, 1, nOut, false)));
    const int64_t w2 = GetTransactionWeight(CTransaction(ShapeTx(kit, 2, nOut, false)));
    const uint64_t nRoomAll = MAX_BLOCK_WEIGHT - 4000;
    while (true) {
        const uint64_t nRoom = nRoomAll - nWeight;
        int n = nIn;
        if ((uint64_t)w1 > nRoom)
            break;
        const int nFit = (int)((nRoom - w1) / (w2 - w1)) + 1;
        n = std::min(n, nFit);
        CMutableTransaction tx = ShapeTx(kit, n, nOut, fSign);
        uint64_t w = GetTransactionWeight(CTransaction(tx));
        while (w > nRoom && n > 1) {
            tx = ShapeTx(kit, --n, nOut, fSign);
            w = GetTransactionWeight(CTransaction(tx));
        }
        if (w > nRoom)
            break;
        nWeight += w;
        nUnits += Units(CTransaction(tx));
        vtx.push_back(std::move(tx));
    }
    return vtx;
}

// The legacy scripts an input runs, as GetTxCheckUnits reads them: its scriptSig, the spent script and a P2SH redeem
// script (the last push of a push-only scriptSig)
std::vector<CScript> LegacyScripts(const CTxIn& in, const CScript& spk)
{
    std::vector<CScript> v{in.scriptSig, spk};
    if (spk.IsPayToScriptHash()) {
        CScript::const_iterator pc = in.scriptSig.begin();
        Bytes vData;
        bool fPush = true;
        while (pc < in.scriptSig.end()) {
            opcodetype opcode;
            if (!in.scriptSig.GetOp(pc, opcode, vData) || opcode > OP_16) {
                fPush = false;
                break;
            }
        }
        if (fPush)
            v.emplace_back(vData.begin(), vData.end());
    }
    return v;
}

// The work coverage: every input of tx run by VerifyScript (the block's flags, the real checker and its legacy cache)
// with the work counters on, each held to the count's terms for that input: hash ops run <= hash ops counted (P2WPKH's
// implicit one aside); legacy digest bytes hashed <= each legacy signature operation's digest and its script's
// serialised size; witness script-code bytes hashed <= each witness signature operation's script, serialised (the
// 25-byte implicit script's for P2WPKH); signature checks <= signature operations. The per-input terms, the script
// bytes past each role's allowance and the weighed stack ops among them, sum to GetTxCheckUnits' parts.
void CheckCoversWork(const std::string& strName, const CMutableTransaction& mtx)
{
    const CTransaction tx(mtx);
    LOCK(cs_main);
    CCoinsViewCache view(pcoinsTip.get());
    CheckUnitParts parts;
    const uint64_t nUnits = GetTxCheckUnits(tx, view, BLOCK_FLAGS, &parts);
    const uint64_t nDigest = LegacySignatureDigestSize(tx);
    const PrecomputedTransactionData txdata(tx);
    uint64_t nSumHash = 0, nSumLegacy = 0, nSumWitness = 0, nSumBytes = 0, nSumOpUnits = 0;
    std::string strResults;
    for (unsigned int i = 0; i < tx.vin.size(); i++) {
        const CTxIn& in = tx.vin[i];
        const CTxOut& prev = view.AccessCoin(in.prevout).out;
        uint64_t nHash = 0, nLegacySigOps = 0, nLegacyBound = 0;
        for (const CScript& x : LegacyScripts(in, prev.scriptPubKey)) {
            const uint64_t nSigOps = x.GetSigOpCount(true);
            nHash += x.GetHashOpCount();
            nSumOpUnits += StackOpUnitsByHand(x);
            nLegacySigOps += nSigOps;
            nLegacyBound += nSigOps * (nDigest + ::GetSerializeSize(x, SER_GETHASH, 0));
        }
        const uint64_t nWitness = CountWitnessSigOps(in.scriptSig, prev.scriptPubKey, &in.scriptWitness, BLOCK_FLAGS);
        CScript witnessScript;
        const bool fWitnessScript = GetWitnessV0Script(in.scriptSig, prev.scriptPubKey, &in.scriptWitness,
                                                       BLOCK_FLAGS, witnessScript);
        const bool fP2WPKH = !fWitnessScript && nWitness == 1;
        if (fWitnessScript) {
            nHash += witnessScript.GetHashOpCount();
            nSumOpUnits += StackOpUnitsByHand(witnessScript);
            nSumBytes += BytesPast(witnessScript.size(), WITNESS_SCRIPT_FREE_BYTES);
        }
        nSumBytes += BytesPast(in.scriptSig.size(), SCRIPTSIG_FREE_BYTES) +
                     BytesPast(prev.scriptPubKey.size(), SPENT_SCRIPT_FREE_BYTES);
        const uint64_t nScriptCode = fWitnessScript ? ::GetSerializeSize(witnessScript, SER_GETHASH, 0) : 26;
        nSumHash += nHash;
        nSumLegacy += nLegacySigOps;
        nSumWitness += nWitness;

        SetScriptWorkCounting(true);
        const ScriptWorkCounts before = GetScriptWorkCounts();
        const uint64_t nCallsBefore = ScriptCheckSigCalls();
        ScriptError err;
        const bool fOk = VerifyScript(in.scriptSig, prev.scriptPubKey, &in.scriptWitness, BLOCK_FLAGS,
                                      TransactionSignatureChecker(&tx, i, prev.nValue, txdata), &err);
        const ScriptWorkCounts after = GetScriptWorkCounts();
        const uint64_t nCalls = ScriptCheckSigCalls() - nCallsBefore;
        SetScriptWorkCounting(false);
        const uint64_t nHashRun = after.nHashOps - before.nHashOps;
        const uint64_t nLegacyRun = after.nLegacyDigestBytes - before.nLegacyDigestBytes;
        const uint64_t nWitnessRun = after.nWitnessScriptCodeBytes - before.nWitnessScriptCodeBytes;
        const std::string strIn = strprintf("%s, input %u", strName, i);
        BOOST_CHECK_MESSAGE(nHashRun <= nHash + (fP2WPKH ? 1 : 0),
                            strprintf("%s: %u hash ops run, %u counted", strIn, nHashRun, nHash));
        BOOST_CHECK_MESSAGE(nLegacyRun <= nLegacyBound,
                            strprintf("%s: %u legacy digest bytes hashed, above %u", strIn, nLegacyRun, nLegacyBound));
        BOOST_CHECK_MESSAGE(nWitnessRun <= nWitness * nScriptCode,
                            strprintf("%s: %u witness script-code bytes hashed, above %u", strIn, nWitnessRun,
                                      nWitness * nScriptCode));
        BOOST_CHECK_MESSAGE(nCalls <= nLegacySigOps + nWitness,
                            strprintf("%s: %u signature checks, above %u", strIn, nCalls, nLegacySigOps + nWitness));
        strResults += strprintf(" [%u: %s; hash %u/%u, legacy bytes %u/%u, witness bytes %u/%u, checks %u/%u]", i,
                                fOk ? "passes" : ScriptErrorString(err), nHashRun, nHash, nLegacyRun, nLegacyBound,
                                nWitnessRun, nWitness * nScriptCode, nCalls, nLegacySigOps + nWitness);
    }
    BOOST_CHECK_EQUAL(parts.nHashOps, nSumHash);
    BOOST_CHECK_EQUAL(parts.nLegacySigOps, nSumLegacy);
    BOOST_CHECK_EQUAL(parts.nWitnessSigOps, nSumWitness);
    BOOST_CHECK_EQUAL(parts.nScriptBytes, nSumBytes);
    BOOST_CHECK_EQUAL(parts.nOpUnits, nSumOpUnits);
    BOOST_TEST_MESSAGE("check units cover work: " << strName << ": " << FormatCheckUnits(nUnits) << " checks;"
                       << strResults);
}

// A signature of key over input nIn of tx (all its fields final) with nHashType
Bytes SignInput(const CKey& key, const CMutableTransaction& mtx, unsigned int nIn, const CScript& scriptCode,
                int nHashType, SigVersion sv = SIGVERSION_BASE, CAmount nAmount = COIN)
{
    const CTransaction tx(mtx);
    const uint256 hash = SignatureHash(scriptCode, tx, nIn, nHashType, nAmount, sv);
    Bytes vch;
    BOOST_REQUIRE(key.Sign(hash, vch));
    vch.push_back((unsigned char)nHashType);
    return vch;
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(check_units_tests, UnitsSetup)

// The count's terms against the work scripts do, over a corpus: every hash op run and in a branch that
// never runs; CODESEPARATOR chains; FindAndDelete with many matches; scriptSig signature operations; bare, P2SH, P2WPKH,
// P2WSH and P2SH-P2WSH spends with real signatures; a 20-key CHECKMULTISIG; every hash type, SINGLE's out-of-range
// "one" included; CHECKMULTISIG with mixed hash types, passing and failing; 10 KB legacy and witness script codes; a
// bound version's binding.
BOOST_AUTO_TEST_CASE(check_units_cover_work)
{
    const CKey key = CuKey(1);
    const CPubKey pub = key.GetPubKey();
    const Bytes vpub = PubBytes(pub);
    const Bytes vE(MAX_SCRIPT_ELEMENT_SIZE, 0x5a);

    // Every hash op, run on a 520-byte element; then in a branch that never runs
    {
        CScript s;
        s << vE;
        for (opcodetype h : HASH_OPS)
            s << OP_DUP << h << OP_DROP;
        s << OP_DROP << OP_1;
        CheckCoversWork("every hash op, run", SpendCoins({s}));
        CScript d;
        d << OP_0 << OP_IF;
        for (opcodetype h : HASH_OPS)
            d << h;
        d << OP_ELSE << OP_1 << OP_SHA256 << OP_DROP << OP_ENDIF << OP_1;
        CheckCoversWork("every hash op in a branch that never runs", SpendCoins({d}));
        CheckCoversWork("a burst of 100 RIPEMD-160", SpendCoins({BurstScript(OP_RIPEMD160, 100)}));
        CheckCoversWork("a burst of 100 HASH256", SpendCoins({BurstScript(OP_HASH256, 100)}));
    }
    // CODESEPARATOR chain: each CHECKSIG its own script code (20 junk signatures)
    {
        CScript s;
        for (int i = 0; i < 20; i++)
            s << OP_CODESEPARATOR << vpub << OP_CHECKSIG << OP_DROP;
        s << OP_1;
        CMutableTransaction tx = SpendCoins({s});
        for (int i = 0; i < 20; i++)
            tx.vin[0].scriptSig << JunkSig();
        CheckCoversWork("a CODESEPARATOR chain", tx);
    }
    // FindAndDelete with many matches: the signature 60 times in the script code
    {
        CScript s;
        for (int i = 0; i < 60; i++)
            s << JunkSig() << OP_DROP;
        s << vpub << OP_CHECKSIG << OP_DROP << OP_1;
        CMutableTransaction tx = SpendCoins({s});
        tx.vin[0].scriptSig << JunkSig();
        CheckCoversWork("FindAndDelete with 60 matches", tx);
    }
    // Signature operations in the scriptSig
    {
        CMutableTransaction tx = SpendCoins({CScript() << OP_1});
        tx.vin[0].scriptSig << JunkSig() << vpub << OP_CHECKSIG << OP_DROP;
        CheckCoversWork("a scriptSig signature operation", tx);
    }
    // Real spends of each standard kind
    for (Shape s : {Shape::P2PKH, Shape::P2SH_2OF3, Shape::P2SH_15OF15, Shape::P2SH_P2WPKH, Shape::P2WPKH,
                    Shape::P2WSH_2OF3, Shape::P2WSH_15OF15}) {
        const ShapeKit kit(s);
        CheckCoversWork(kit.strName + ", 2-in-2-out, signed", ShapeTx(kit, 2, 2, true));
    }
    // P2SH-P2WSH 2-of-3, signed
    {
        const ShapeKit kit(Shape::P2WSH_2OF3);
        const CScript wrapped = GetScriptForDestination(CScriptID(kit.spk));
        CMutableTransaction tx;
        tx.vin.emplace_back(AddCoinFor(wrapped));
        tx.vout.emplace_back(COIN - 10000, CScript() << OP_TRUE);
        tx.vin[0].scriptSig = CScript() << Bytes(kit.spk.begin(), kit.spk.end());
        CMutableTransaction txSign = tx;
        txSign.vin[0].scriptWitness.stack.assign(1, Bytes(1, 0));
        std::vector<Bytes>& stack = tx.vin[0].scriptWitness.stack;
        stack.emplace_back();
        for (int k = 0; k < 2; k++)
            stack.push_back(SignInput(kit.vKey[k], txSign, 0, kit.inner, SIGHASH_ALL, SIGVERSION_WITNESS_V0));
        stack.emplace_back(kit.inner.begin(), kit.inner.end());
        CheckCoversWork("P2SH-P2WSH 2-of-3, signed", tx);
    }
    // A bare 20-key CHECKMULTISIG (no key count before it: counted 20) with one junk signature: every key tried
    {
        CScript s;
        s << OP_1;
        for (int i = 0; i < 20; i++)
            s << vpub;
        s << (int64_t)20 << OP_CHECKMULTISIG << OP_DROP << OP_1;
        CMutableTransaction tx = SpendCoins({s});
        tx.vin[0].scriptSig << OP_0 << JunkSig();
        CheckCoversWork("a 20-key CHECKMULTISIG, one junk signature", tx);
    }
    // Hash types, junk signatures: three inputs and one output, so the third input's SINGLE is out of range
    {
        const CScript s = CScript() << vpub << OP_CHECKSIG << OP_DROP << OP_1;
        CMutableTransaction tx = SpendCoins({s, s, s});
        const int anType[3] = {SIGHASH_ALL | SIGHASH_ANYONECANPAY, SIGHASH_NONE, SIGHASH_SINGLE};
        for (int i = 0; i < 3; i++)
            tx.vin[i].scriptSig << JunkSig(anType[i]);
        CheckCoversWork("ALL|ANYONECANPAY, NONE, SINGLE out of range", tx);
        CMutableTransaction tx2 = SpendCoins({s, s});
        tx2.vout.push_back(tx2.vout[0]);
        tx2.vin[0].scriptSig << JunkSig(SIGHASH_SINGLE);
        tx2.vin[1].scriptSig << JunkSig(SIGHASH_NONE | SIGHASH_ANYONECANPAY);
        CheckCoversWork("SINGLE in range, NONE|ANYONECANPAY", tx2);
    }
    // CHECKMULTISIG 6-of-20 with six hash-type classes, signatures by keys 1 to 6 (checked from the last: the sixth
    // signature tries keys 20 down to 6, each earlier one its own key); then the same with the sixth junk (it fails
    // after 15 tries)
    {
        std::vector<CKey> vKey;
        CScript s;
        s << OP_6;
        for (int i = 0; i < 20; i++) {
            vKey.push_back(CuKey(500 + i));
            s << PubBytes(vKey.back().GetPubKey());
        }
        s << (int64_t)20 << OP_CHECKMULTISIG;
        const int anType[6] = {SIGHASH_ALL, SIGHASH_NONE, SIGHASH_SINGLE, SIGHASH_ALL | SIGHASH_ANYONECANPAY,
                               SIGHASH_NONE | SIGHASH_ANYONECANPAY, SIGHASH_SINGLE | SIGHASH_ANYONECANPAY};
        for (const bool fJunkLast : {false, true}) {
            CMutableTransaction tx = SpendCoins({s});
            std::vector<Bytes> vSig;
            for (int k = 0; k < 6; k++)
                vSig.push_back(fJunkLast && k == 5 ? JunkSig(anType[k]) : SignInput(vKey[k], tx, 0, s, anType[k]));
            tx.vin[0].scriptSig << OP_0;
            for (const Bytes& v : vSig)
                tx.vin[0].scriptSig << v;
            CheckCoversWork(fJunkLast ? "CHECKMULTISIG 6-of-20, mixed hash types, last junk"
                                      : "CHECKMULTISIG 6-of-20, mixed hash types, signed", tx);
        }
    }
    // 10 KB script codes, 65 checks each, junk signatures: a bare legacy script and a witness script
    {
        const CScript s = ChecksScript(pub, 65, MAX_SCRIPT_SIZE);
        CMutableTransaction tx = SpendCoins({s});
        tx.vin[0].scriptSig << JunkSig();
        CheckCoversWork("a 10 KB legacy script code, 65 checks", tx);
        CMutableTransaction tw = SpendCoins({GetScriptForWitness(s)});
        tw.vin[0].scriptWitness.stack = {JunkSig(), Bytes(s.begin(), s.end())};
        CheckCoversWork("a 10 KB witness script code, 65 checks", tw);
    }
    // A bound version's digest carries the binding, whatever the flags
    {
        const CScript s = CScript() << vpub << OP_CHECKSIG << OP_DROP << OP_1;
        CMutableTransaction tx = SpendCoins({s});
        tx.vin[0].scriptSig << JunkSig();
        const uint64_t nPlain = LegacySignatureDigestSize(CTransaction(tx));
        tx.nVersion = TRANSACTION_BILL_VERSION;
        BOOST_CHECK_EQUAL(LegacySignatureDigestSize(CTransaction(tx)), nPlain + 32);
        BOOST_CHECK_EQUAL(LegacySignatureDigestSize(CTransaction(tx)), DigestByHand(CTransaction(tx)));
        CheckCoversWork("a bound version, one legacy check", tx);
    }
}

// The one walk against the separate counts over a random corpus. Where hash ops count: each op one in the scriptSig,
// the spent script, the redeem script, the witness script and the P2SH-wrapped witness script; P2WPKH's implicit
// script none; OP_HASH160 one and OP_SHA256 OP_RIPEMD160 two; both branches, nested too; nothing after an op that
// doesn't decode; a coinbase nothing; witness scripts only with WITNESS; no redeem script from a scriptSig that isn't
// push-only.
BOOST_AUTO_TEST_CASE(check_units_hash_ops)
{
    // The one-pass count equals GetSigOpCount(true), GetHashOpCount() and a count of each weighed stack op over 20,000
    // scripts of up to 300 bytes drawn mostly from signature ops, hash ops, the weighed stack ops, OP_1..OP_16 and
    // pushes (some cut short, so the walk stops early)
    {
        const unsigned char aPool[] = {OP_CHECKSIG, OP_CHECKSIGVERIFY, OP_CHECKMULTISIG, OP_CHECKMULTISIGVERIFY,
                                       OP_RIPEMD160, OP_SHA1, OP_SHA256, OP_HASH160, OP_HASH256, OP_CODESEPARATOR,
                                       OP_ROLL, OP_PICK, OP_3DUP, OP_2DUP, OP_2OVER, OP_OVER, OP_2ROT,
                                       OP_1, OP_2, OP_16, OP_0, OP_1NEGATE, OP_IF, OP_ENDIF, OP_DUP, 0x01, 0x02, 0x4b,
                                       OP_PUSHDATA1, OP_PUSHDATA2, OP_PUSHDATA4, 0xff};
        // How many of op the script holds, op by op, up to the first op that doesn't decode
        const auto fnCountOp = [](const CScript& script, opcodetype op) {
            unsigned int n = 0;
            CScript::const_iterator pc = script.begin();
            opcodetype opcode;
            while (pc < script.end() && script.GetOp(pc, opcode))
                n += opcode == op;
            return n;
        };
        uint64_t nState = 0x5eed;
        const auto fnNext = [&nState]() {
            nState = nState * 6364136223846793005ULL + 1442695040888963407ULL;
            return (unsigned int)(nState >> 33);
        };
        uint64_t nSigOpsSeen = 0, nHashOpsSeen = 0, nStackOpsSeen = 0;
        for (int i = 0; i < 20000; i++) {
            CScript script;
            const unsigned int nLen = fnNext() % 301;
            for (unsigned int k = 0; k < nLen; k++)
                script.push_back(fnNext() % 4 ? aPool[fnNext() % sizeof(aPool)] : (unsigned char)(fnNext() & 0xff));
            const ScriptOpCounts c = script.GetOpCounts();
            BOOST_REQUIRE_EQUAL(c.nSigOps, script.GetSigOpCount(true));
            BOOST_REQUIRE_EQUAL(c.nHashOps, script.GetHashOpCount());
            BOOST_REQUIRE_EQUAL(c.nRoll, fnCountOp(script, OP_ROLL));
            BOOST_REQUIRE_EQUAL(c.nPick, fnCountOp(script, OP_PICK));
            BOOST_REQUIRE_EQUAL(c.n3Dup, fnCountOp(script, OP_3DUP));
            BOOST_REQUIRE_EQUAL(c.n2Dup, fnCountOp(script, OP_2DUP));
            BOOST_REQUIRE_EQUAL(c.n2Over, fnCountOp(script, OP_2OVER));
            nSigOpsSeen += c.nSigOps;
            nHashOpsSeen += c.nHashOps;
            nStackOpsSeen += c.nRoll + c.nPick + c.n3Dup + c.n2Dup + c.n2Over;
        }
        BOOST_CHECK(nSigOpsSeen > 20000 && nHashOpsSeen > 20000 && nStackOpsSeen > 20000);
    }
    const Bytes vX(1, 0x01);
    const auto fnHashOps = [](const CMutableTransaction& tx, unsigned int flags = WITNESS_FLAGS) {
        CheckUnitParts parts;
        const uint64_t nUnits = Units(CTransaction(tx), &parts, flags);
        BOOST_CHECK_EQUAL(parts.nSignedBytes, 0U);
        BOOST_CHECK_EQUAL(nUnits, (parts.nLegacySigOps + parts.nWitnessSigOps) * CHECK_UNITS +
                                      parts.nHashOps * UNITS_HASH_OP);
        return parts.nHashOps;
    };
    for (opcodetype h : HASH_OPS) {
        const std::string strOp = GetOpName(h);
        // the spent script
        BOOST_CHECK_MESSAGE(fnHashOps(SpendCoins({CScript() << vX << h})) == 1, strOp + " in the spent script");
        // the scriptSig
        {
            CMutableTransaction tx = SpendCoins({CScript() << OP_1});
            tx.vin[0].scriptSig << vX << h << OP_DROP;
            BOOST_CHECK_MESSAGE(fnHashOps(tx) == 1, strOp + " in the scriptSig");
        }
        // the redeem script (and the P2SH script's own HASH160)
        {
            const CScript redeem = CScript() << vX << h << OP_DROP << OP_1;
            CMutableTransaction tx = SpendCoins({GetScriptForDestination(CScriptID(redeem))});
            tx.vin[0].scriptSig << Bytes(redeem.begin(), redeem.end());
            BOOST_CHECK_MESSAGE(fnHashOps(tx) == 2, strOp + " in a redeem script");
            // a scriptSig with an op past OP_16 runs no redeem script
            tx.vin[0].scriptSig << OP_NOP;
            BOOST_CHECK_MESSAGE(fnHashOps(tx) == 1, strOp + " in a redeem script of a scriptSig that isn't push-only");
        }
        // the witness script, direct and wrapped in P2SH, and not without WITNESS
        {
            const CScript w = CScript() << vX << h << OP_DROP << OP_1;
            CMutableTransaction tx = SpendCoins({GetScriptForWitness(w)});
            tx.vin[0].scriptWitness.stack = {Bytes(w.begin(), w.end())};
            BOOST_CHECK_MESSAGE(fnHashOps(tx) == 1, strOp + " in a witness script");
            BOOST_CHECK_MESSAGE(fnHashOps(tx, SCRIPT_VERIFY_P2SH) == 0, strOp + " in a witness script, no WITNESS");
            const CScript program = GetScriptForWitness(w);
            CMutableTransaction tp = SpendCoins({GetScriptForDestination(CScriptID(program))});
            tp.vin[0].scriptSig << Bytes(program.begin(), program.end());
            tp.vin[0].scriptWitness.stack = {Bytes(w.begin(), w.end())};
            BOOST_CHECK_MESSAGE(fnHashOps(tp) == 2, strOp + " in a P2SH-wrapped witness script");
        }
    }
    // P2WPKH's implicit script counts no hash op; its one witness signature operation a check
    {
        const ShapeKit kit(Shape::P2WPKH);
        CheckUnitParts parts;
        BOOST_CHECK_EQUAL(Units(CTransaction(ShapeTx(kit, 1, 1, false)), &parts), CHECK_UNITS);
        BOOST_CHECK_EQUAL(parts.nHashOps, 0U);
    }
    // HASH160 both ways: the static count never weighs the parts below one op
    BOOST_CHECK_EQUAL(fnHashOps(SpendCoins({CScript() << vX << OP_HASH160})), 1U);
    BOOST_CHECK_EQUAL(fnHashOps(SpendCoins({CScript() << vX << OP_SHA256 << OP_RIPEMD160})), 2U);
    BOOST_CHECK_EQUAL(fnHashOps(SpendCoins({CScript() << vX << OP_SHA256 << OP_SHA256})), 2U);
    BOOST_CHECK_EQUAL(fnHashOps(SpendCoins({CScript() << vX << OP_HASH256})), 1U);
    // Both branches, nested
    BOOST_CHECK_EQUAL(fnHashOps(SpendCoins({CScript() << OP_0 << OP_IF << OP_SHA256 << OP_ELSE << vX << OP_SHA1
                                                      << OP_ENDIF})), 2U);
    BOOST_CHECK_EQUAL(fnHashOps(SpendCoins({CScript() << OP_0 << OP_IF << OP_1 << OP_IF << OP_HASH256 << OP_ENDIF
                                                      << OP_ENDIF << OP_1})), 1U);
    // Nothing after an op that doesn't decode (a PUSHDATA1 with no length byte left is the last op)
    {
        CScript s = CScript() << vX << OP_SHA256;
        s.push_back((unsigned char)OP_PUSHDATA1);
        CScript s2 = s;
        s2.pop_back();
        s2.push_back((unsigned char)OP_PUSHDATA2);
        s2.push_back(0xff);   // a length byte short
        s2.push_back((unsigned char)OP_SHA256);
        BOOST_CHECK_EQUAL(fnHashOps(SpendCoins({s})), 1U);
        BOOST_CHECK_EQUAL(fnHashOps(SpendCoins({s2})), 1U);
    }
    // A coinbase counts nothing, hash ops in its scriptSig or not
    {
        CMutableTransaction cb;
        cb.vin.resize(1);
        cb.vin[0].prevout.SetNull();
        cb.vin[0].scriptSig = CScript() << OP_1 << OP_SHA256 << OP_HASH160;
        cb.vout.emplace_back(0, CScript() << OP_TRUE);
        BOOST_REQUIRE(CTransaction(cb).IsCoinBase());
        BOOST_CHECK_EQUAL(Units(CTransaction(cb)), 0U);
    }
}

// The exact units of the design's honest shapes against the closed form (they count no script bytes or stack-op units),
// and the headroom rule's per-tx parts: the hash ops and signed bytes add at most 5% to a 1-in-2-out tx of each shape,
// and the largest standard tx of each shape counts at most half the per-tx cap, P2WSH 15-of-15's aside (its signature
// operations alone: 3,360 checks).
BOOST_AUTO_TEST_CASE(check_units_shapes)
{
    for (Shape s : {Shape::P2PKH, Shape::P2SH_2OF3, Shape::P2SH_15OF15, Shape::P2SH_P2WPKH, Shape::P2WPKH,
                    Shape::P2WSH_2OF3, Shape::P2WSH_15OF15}) {
        const ShapeKit kit(s);
        const CTransaction small(ShapeTx(kit, 1, 2, false));
        CheckUnitParts parts;
        const uint64_t nSmall = Units(small, &parts);
        BOOST_CHECK_EQUAL(nSmall, ShapeUnitsByHand(kit, small));
        BOOST_CHECK_EQUAL(parts.nScriptBytes + parts.nOpUnits, 0U);
        const uint64_t nSmallChecks = kit.Checks() * CHECK_UNITS;
        BOOST_CHECK_MESSAGE((nSmall - nSmallChecks) * 100 <= 5 * nSmallChecks,
                            strprintf("%s 1-in-2-out: %s checks, signature operations %s", kit.strName, FormatCheckUnits(nSmall),
                                      FormatCheckUnits(nSmallChecks)));
        const int nLargest = LargestStandardInputs(kit);
        const CTransaction largest(ShapeTx(kit, nLargest, 1, false));
        const uint64_t nLarge = Units(largest, &parts);
        BOOST_CHECK_EQUAL(nLarge, ShapeUnitsByHand(kit, largest));
        BOOST_CHECK_EQUAL(parts.nScriptBytes + parts.nOpUnits, 0U);
        BOOST_CHECK_EQUAL(LegacySignatureDigestSize(largest), DigestByHand(largest));
        if (s != Shape::P2WSH_15OF15)
            BOOST_CHECK_MESSAGE(2 * nLarge <= MAX_TX_CHECK_UNITS,
                                strprintf("%s, %d inputs: %s checks", kit.strName, nLargest, FormatCheckUnits(nLarge)));
        else
            BOOST_CHECK_EQUAL(nLarge, (uint64_t)nLargest * 15 * CHECK_UNITS);
        BOOST_TEST_MESSAGE(strprintf("check units shapes: %s | 1-in-2-out %s checks (signature operations %s, +%.2f%%), "
                                     "weight %u | "
                                     "largest standard %d inputs, %s checks (signature operations %s), %.1f%% of the tx cap, "
                                     "weight %u",
                                     kit.strName, FormatCheckUnits(nSmall), FormatCheckUnits(nSmallChecks),
                                     100.0 * (nSmall - nSmallChecks) / nSmallChecks, GetTransactionWeight(small), nLargest,
                                     FormatCheckUnits(nLarge), FormatCheckUnits(nLargest * kit.Checks() * CHECK_UNITS),
                                     100.0 * nLarge / MAX_TX_CHECK_UNITS, GetTransactionWeight(largest)));
    }
}

// The per-block budget through hash ops: a block of RIPEMD-160 burst inputs and one legacy check whose digest is tuned
// to reach exactly MAX_BLOCK_CHECK_UNITS is taken at the switch; one unit more (one byte more in that digest) is refused
// (bad-blk-sigchecks, 100) and taken below the switch. The per-tx cap the same: the most hash ops a tx of bursts takes
// taken and one more refused; at exactly MAX_TX_CHECK_UNITS through digest bytes taken and the digest a byte longer
// refused (bad-txns-sigchecks, 100). A burst also counts its PICKs and its bytes past SPENT_SCRIPT_FREE_BYTES.
BOOST_AUTO_TEST_CASE(check_units_burst_block)
{
    const CScript burst100 = BurstScript(OP_RIPEMD160, 100);
    BOOST_REQUIRE_EQUAL(burst100.GetHashOpCount(), 100U);
    // A tx of nOps hash ops: 100-op bursts and one of the rest
    const auto fnBurstTx = [&](uint64_t nOps) {
        std::vector<CScript> v(nOps / 100, burst100);
        if (nOps % 100)
            v.push_back(BurstScript(OP_RIPEMD160, nOps % 100));
        return SpendCoins(v);
    };
    // Its units by hand: each burst of n its hash ops, its n - 1 PICKs and its bytes
    const auto fnBurstUnits = [](uint64_t n) {
        return n * UNITS_HASH_OP + (n - 1) * UNITS_OP_PICK +
               (BurstScript(OP_RIPEMD160, n).size() - SPENT_SCRIPT_FREE_BYTES) * UNITS_SCRIPT_BYTE;
    };
    const auto fnTxUnits = [&](uint64_t nOps) {
        return nOps / 100 * fnBurstUnits(100) + (nOps % 100 ? fnBurstUnits(nOps % 100) : 0);
    };
    uint64_t nOpsTx = MAX_TX_CHECK_UNITS / UNITS_HASH_OP;   // the most a tx takes
    while (fnTxUnits(nOpsTx) > MAX_TX_CHECK_UNITS)
        nOpsTx--;
    const CKey key = CuKey(2);
    // One legacy check (a junk signature) in a tx whose digest is nDigest bytes: 1,000 + ceil(nDigest / 9) units
    const auto fnTunerTx = [&](uint64_t nDigest) {
        CMutableTransaction tx;
        tx.vin.emplace_back(AddCoinFor(CScript() << PubBytes(key.GetPubKey()) << OP_CHECKSIG << OP_DROP << OP_1));
        tx.vin[0].scriptSig << JunkSig();
        PadDigestTo(tx, nDigest);
        return tx;
    };
    // Four txs at nOpsTx, a fifth of the most hash ops that leave at least 1,100 units for the tuner
    std::vector<CMutableTransaction> vAt;
    for (int i = 0; i < 4; i++)
        vAt.push_back(fnBurstTx(nOpsTx));
    uint64_t nOps5 = (MAX_BLOCK_CHECK_UNITS - 4 * fnTxUnits(nOpsTx) - 1100) / UNITS_HASH_OP;
    while (4 * fnTxUnits(nOpsTx) + fnTxUnits(nOps5) + 1100 > MAX_BLOCK_CHECK_UNITS)
        nOps5--;
    vAt.push_back(fnBurstTx(nOps5));
    uint64_t nSum = 0;
    for (const CMutableTransaction& tx : vAt)
        nSum += Units(CTransaction(tx));
    BOOST_REQUIRE_EQUAL(nSum, 4 * fnTxUnits(nOpsTx) + fnTxUnits(nOps5));
    const uint64_t nTuner = MAX_BLOCK_CHECK_UNITS - nSum;   // a check and at least 100 units of digest bytes
    BOOST_REQUIRE(nTuner >= CHECK_UNITS + 100 && nTuner < CHECK_UNITS + 100 + fnBurstUnits(1));
    const uint64_t nDigest = (nTuner - CHECK_UNITS) * SIGNED_BYTES_PER_UNIT;
    std::vector<CMutableTransaction> vOver = vAt;
    vAt.push_back(fnTunerTx(nDigest));
    vOver.push_back(fnTunerTx(nDigest + 1));
    BOOST_REQUIRE_EQUAL(Units(CTransaction(vAt.back())), nTuner);
    BOOST_REQUIRE_EQUAL(Units(CTransaction(vOver.back())), nTuner + 1);

    int nScore = 0;
    SetSwitchForNextBlock(true);
    BOOST_CHECK_EQUAL(BlockVerdict(vOver, &nScore), "bad-blk-sigchecks");
    BOOST_CHECK_EQUAL(nScore, 100);
    BOOST_CHECK_EQUAL(BlockVerdict(vAt), "");
    SetSwitchForNextBlock(false);
    BOOST_CHECK_EQUAL(BlockVerdict(vOver), "");

    // The per-tx cap through hash ops
    {
        const CMutableTransaction at = fnBurstTx(nOpsTx), over = fnBurstTx(nOpsTx + 1);
        BOOST_REQUIRE_EQUAL(Units(CTransaction(at)), fnTxUnits(nOpsTx));
        BOOST_REQUIRE_EQUAL(Units(CTransaction(over)), fnTxUnits(nOpsTx + 1));
        BOOST_REQUIRE(fnTxUnits(nOpsTx) <= MAX_TX_CHECK_UNITS && fnTxUnits(nOpsTx + 1) > MAX_TX_CHECK_UNITS);
        SetSwitchForNextBlock(true);
        BOOST_CHECK_EQUAL(BlockVerdict({over}, &nScore), "bad-txns-sigchecks");
        BOOST_CHECK_EQUAL(nScore, 100);
        BOOST_CHECK_EQUAL(BlockVerdict({at}), "");
    }
    // The per-tx cap through digest bytes: 60 checks of one junk signature in a 302-byte script (its bytes and 2DUPs
    // counted too), a digest of 890,808 bytes
    {
        const CScript s = ChecksScript(key.GetPubKey(), 60, 302);
        const uint64_t nScriptUnits = (s.size() - SPENT_SCRIPT_FREE_BYTES) * UNITS_SCRIPT_BYTE + 60 * UNITS_OP_2DUP;
        const auto fnTx = [&](uint64_t nD) {
            CMutableTransaction tx;
            tx.vin.emplace_back(AddCoinFor(s));
            tx.vin[0].scriptSig << JunkSig();
            PadDigestTo(tx, nD);
            return tx;
        };
        const uint64_t nDigestUnits = MAX_TX_CHECK_UNITS - 60 * CHECK_UNITS - nScriptUnits;
        BOOST_REQUIRE_EQUAL(nDigestUnits * SIGNED_BYTES_PER_UNIT % 60, 0U);
        const uint64_t nD = nDigestUnits * SIGNED_BYTES_PER_UNIT / 60;   // 890,808
        const CMutableTransaction at = fnTx(nD);
        const CMutableTransaction over = fnTx(nD + 1);
        CheckUnitParts parts;
        BOOST_REQUIRE_EQUAL(Units(CTransaction(at), &parts), MAX_TX_CHECK_UNITS);
        BOOST_CHECK_EQUAL(parts.nSignedBytes, 60 * nD);
        BOOST_REQUIRE_EQUAL(Units(CTransaction(over)), MAX_TX_CHECK_UNITS + BytesUnits(60));
        SetSwitchForNextBlock(true);
        BOOST_CHECK_EQUAL(BlockVerdict({over}, &nScore), "bad-txns-sigchecks");
        BOOST_CHECK_EQUAL(nScore, 100);
        BOOST_CHECK_EQUAL(BlockVerdict({at}), "");
    }
}

// A legacy tx of about a megabyte: its digest bytes are its digest's size for each signature operation exactly; with 53
// checks it is taken at the switch, with 54 refused (bad-txns-sigchecks) and taken below. The full-weight tx of 2,500
// signature operations split by CODESEPARATOR is refused at the switch.
BOOST_AUTO_TEST_CASE(check_units_legacy_large)
{
    const CKey key = CuKey(3);
    const uint64_t nD = 993000;
    const auto fnTx = [&](unsigned int nChecks) {
        CMutableTransaction tx;
        tx.vin.emplace_back(AddCoinFor(ChecksScript(key.GetPubKey(), nChecks, 300)));
        tx.vin[0].scriptSig << JunkSig();
        PadDigestTo(tx, nD);
        return tx;
    };
    const CMutableTransaction t53 = fnTx(53), t54 = fnTx(54);
    CheckUnitParts parts;
    const uint64_t n53 = Units(CTransaction(t53), &parts);
    BOOST_CHECK_EQUAL(parts.nSignedBytes, 53 * nD);
    BOOST_CHECK_EQUAL(n53, 53 * CHECK_UNITS + BytesUnits(53 * nD) +
                               (300 - SPENT_SCRIPT_FREE_BYTES) * UNITS_SCRIPT_BYTE + 53 * UNITS_OP_2DUP);
    BOOST_CHECK(n53 <= MAX_TX_CHECK_UNITS);
    const uint64_t n54 = Units(CTransaction(t54), &parts);
    BOOST_CHECK_EQUAL(parts.nSignedBytes, 54 * nD);
    BOOST_CHECK(n54 > MAX_TX_CHECK_UNITS);
    int nScore = 0;
    SetSwitchForNextBlock(true);
    BOOST_CHECK_EQUAL(BlockVerdict({t54}, &nScore), "bad-txns-sigchecks");
    BOOST_CHECK_EQUAL(nScore, 100);
    BOOST_CHECK_EQUAL(BlockVerdict({t53}), "");
    SetSwitchForNextBlock(false);
    BOOST_CHECK_EQUAL(BlockVerdict({t54}), "");

    // 2,500 signature operations, each its own script code (CODESEPARATOR), in inputs of 66, the digest padded to the
    // block's weight
    {
        CMutableTransaction tx;
        unsigned int nLeft = MAX_TX_LEGACY_SIGOPS;
        while (nLeft > 0) {
            const unsigned int n = std::min(nLeft, 66u);
            CScript s;
            for (unsigned int i = 0; i < n; i++)
                s << PubBytes(key.GetPubKey()) << OP_CHECKSIG << OP_DROP << OP_CODESEPARATOR;
            s << OP_1;
            tx.vin.emplace_back(AddCoinFor(s));
            for (unsigned int i = 0; i < n; i++)
                tx.vin.back().scriptSig << JunkSig();
            nLeft -= n;
        }
        const uint64_t nStripped = ::GetSerializeSize(tx, SER_NETWORK, PROTOCOL_VERSION | SERIALIZE_TRANSACTION_NO_WITNESS);
        PadDigestTo(tx, LegacySignatureDigestSize(CTransaction(tx)) + (MAX_BLOCK_WEIGHT / WITNESS_SCALE_FACTOR - 2000 -
                                                                        nStripped));
        BOOST_REQUIRE(GetTransactionWeight(CTransaction(tx)) <= MAX_BLOCK_WEIGHT - 4000);
        const uint64_t nUnits = Units(CTransaction(tx), &parts);
        BOOST_TEST_MESSAGE("check units: the 2,500-CODESEPARATOR tx counts " << FormatCheckUnits(nUnits) << " checks");
        BOOST_CHECK_EQUAL(parts.nLegacySigOps, (uint64_t)MAX_TX_LEGACY_SIGOPS);
        BOOST_CHECK(nUnits > 40 * MAX_TX_CHECK_UNITS);
        SetSwitchForNextBlock(true);
        BOOST_CHECK_EQUAL(BlockVerdict({tx}, &nScore), "bad-txns-sigchecks");
        BOOST_CHECK_EQUAL(nScore, 100);
    }
}

// The free script-code bytes' edge: a legacy script of 520 bytes counts no script-code bytes and one of 521 six a
// signature operation; a witness script of 520 none and of 521 two; 10 KB script codes count 6 and 2 times their bytes
// past 520. In a block: a tx at exactly the per-tx cap with two 520-byte witness scripts of 3,000 signature operations
// each is taken at the switch; the same with 521-byte scripts is refused.
BOOST_AUTO_TEST_CASE(check_units_script_code)
{
    const CKey key = CuKey(4);
    for (const size_t nSize : {(size_t)520, (size_t)521, (size_t)MAX_SCRIPT_SIZE}) {
        const CScript s = ChecksScript(key.GetPubKey(), 1, nSize);
        const uint64_t nExcess = nSize > 520 ? nSize - 520 : 0;
        CMutableTransaction tl = SpendCoins({s});
        tl.vin[0].scriptSig << JunkSig();
        CheckUnitParts parts;
        Units(CTransaction(tl), &parts);
        BOOST_CHECK_EQUAL(parts.nSignedBytes, LegacySignatureDigestSize(CTransaction(tl)) + 6 * nExcess);
        CMutableTransaction tw = SpendCoins({GetScriptForWitness(s)});
        tw.vin[0].scriptWitness.stack = {JunkSig(), Bytes(s.begin(), s.end())};
        Units(CTransaction(tw), &parts);
        BOOST_CHECK_EQUAL(parts.nWitnessSigOps, 1U);
        BOOST_CHECK_EQUAL(parts.nSignedBytes, 2 * nExcess);
    }
    const auto fnTx = [&](size_t nSize) {
        const CScript w = DeadChecksScript(3000, nSize);
        CMutableTransaction tx = SpendCoins({GetScriptForWitness(w), GetScriptForWitness(w)});
        for (CTxIn& in : tx.vin)
            in.scriptWitness.stack = {Bytes(w.begin(), w.end())};
        return tx;
    };
    const CMutableTransaction at = fnTx(520), over = fnTx(521);
    BOOST_REQUIRE_EQUAL(Units(CTransaction(at)), MAX_TX_CHECK_UNITS);
    BOOST_REQUIRE_EQUAL(Units(CTransaction(over)), MAX_TX_CHECK_UNITS + BytesUnits(6000 * 2));
    int nScore = 0;
    SetSwitchForNextBlock(true);
    BOOST_CHECK_EQUAL(BlockVerdict({over}, &nScore), "bad-txns-sigchecks");
    BOOST_CHECK_EQUAL(nScore, 100);
    BOOST_CHECK_EQUAL(BlockVerdict({at}), "");
}

// Script bytes: each role's allowance counts nothing and one byte past it UNITS_SCRIPT_BYTE (the spent script, the
// scriptSig, a witness script direct and wrapped in P2SH under WITNESS, none without), a 520-byte redeem script nothing
// (its bytes are the scriptSig's), P2WPKH's implicit script nothing, a coinbase nothing; two inputs' bytes add. In a
// block: a tx at exactly MAX_TX_CHECK_UNITS through spent-script bytes is taken at the switch; a byte more is refused
// (bad-txns-sigchecks, 100) and taken below the switch.
BOOST_AUTO_TEST_CASE(check_units_script_bytes)
{
    const auto fnBytes = [](const CMutableTransaction& tx, unsigned int flags = WITNESS_FLAGS) {
        CheckUnitParts parts;
        const uint64_t nUnits = Units(CTransaction(tx), &parts, flags);
        BOOST_CHECK_EQUAL(parts.nOpUnits, 0U);
        BOOST_CHECK_EQUAL(nUnits, (parts.nLegacySigOps + parts.nWitnessSigOps) * CHECK_UNITS +
                                      parts.nHashOps * UNITS_HASH_OP + BytesUnits(parts.nSignedBytes) +
                                      parts.nScriptBytes * UNITS_SCRIPT_BYTE);
        return parts.nScriptBytes;
    };
    // the spent script
    for (const uint64_t n : {SPENT_SCRIPT_FREE_BYTES, SPENT_SCRIPT_FREE_BYTES + 1, (uint64_t)MAX_SCRIPT_SIZE})
        BOOST_CHECK_EQUAL(fnBytes(SpendCoins({SizedScript(n)})), n - SPENT_SCRIPT_FREE_BYTES);
    // the scriptSig
    for (const uint64_t n : {SCRIPTSIG_FREE_BYTES, SCRIPTSIG_FREE_BYTES + 1, (uint64_t)MAX_SCRIPT_SIZE}) {
        CMutableTransaction tx = SpendCoins({CScript() << OP_1});
        tx.vin[0].scriptSig = PushOnlyScript(n);
        BOOST_CHECK_EQUAL(fnBytes(tx), n - SCRIPTSIG_FREE_BYTES);
    }
    // a witness script, direct and wrapped, under WITNESS only
    for (const uint64_t n : {WITNESS_SCRIPT_FREE_BYTES, WITNESS_SCRIPT_FREE_BYTES + 1, (uint64_t)MAX_SCRIPT_SIZE}) {
        const CScript w = SizedScript(n);
        CMutableTransaction tx = SpendCoins({GetScriptForWitness(w)});
        tx.vin[0].scriptWitness.stack = {Bytes(w.begin(), w.end())};
        BOOST_CHECK_EQUAL(fnBytes(tx), n - WITNESS_SCRIPT_FREE_BYTES);
        BOOST_CHECK_EQUAL(fnBytes(tx, SCRIPT_VERIFY_P2SH), 0U);
        const CScript program = GetScriptForWitness(w);
        CMutableTransaction tp = SpendCoins({GetScriptForDestination(CScriptID(program))});
        tp.vin[0].scriptSig << Bytes(program.begin(), program.end());
        tp.vin[0].scriptWitness.stack = {Bytes(w.begin(), w.end())};
        BOOST_CHECK_EQUAL(fnBytes(tp), n - WITNESS_SCRIPT_FREE_BYTES);
    }
    // a 520-byte redeem script: nothing of its own; its push is the scriptSig's
    {
        const CScript redeem = SizedScript(MAX_SCRIPT_ELEMENT_SIZE);
        CMutableTransaction tx = SpendCoins({GetScriptForDestination(CScriptID(redeem))});
        tx.vin[0].scriptSig << Bytes(redeem.begin(), redeem.end());
        BOOST_CHECK_EQUAL(fnBytes(tx), 0U);
        CMutableTransaction tl = tx;
        tl.vin[0].scriptSig = PushOnlyScript(SCRIPTSIG_FREE_BYTES + 10 - tx.vin[0].scriptSig.size());
        tl.vin[0].scriptSig += tx.vin[0].scriptSig;
        BOOST_CHECK_EQUAL(fnBytes(tl), 10U);
    }
    // P2WPKH's implicit script, and every shape of the headroom table
    for (Shape sh : {Shape::P2PKH, Shape::P2SH_2OF3, Shape::P2SH_15OF15, Shape::P2SH_P2WPKH, Shape::P2WPKH,
                     Shape::P2WSH_2OF3, Shape::P2WSH_15OF15})
        BOOST_CHECK_MESSAGE(fnBytes(ShapeTx(ShapeKit(sh), 2, 1, false)) == 0, ShapeKit(sh).strName);
    // a coinbase
    {
        CMutableTransaction cb;
        cb.vin.resize(1);
        cb.vin[0].prevout.SetNull();
        cb.vin[0].scriptSig = PushOnlyScript(2 * SCRIPTSIG_FREE_BYTES);
        cb.vout.emplace_back(0, CScript() << OP_TRUE);
        BOOST_REQUIRE(CTransaction(cb).IsCoinBase());
        BOOST_CHECK_EQUAL(Units(CTransaction(cb)), 0U);
    }
    // two inputs
    BOOST_CHECK_EQUAL(fnBytes(SpendCoins({SizedScript(SPENT_SCRIPT_FREE_BYTES + 1),
                                          SizedScript(SPENT_SCRIPT_FREE_BYTES + 43)})), 44U);

    // The per-tx cap: 160 spent scripts of 9,432 bytes, 9,375 each past the allowance
    {
        const uint64_t nPast = MAX_TX_CHECK_UNITS / UNITS_SCRIPT_BYTE;
        BOOST_REQUIRE_EQUAL(nPast % 160, 0U);
        const size_t nSize = SPENT_SCRIPT_FREE_BYTES + nPast / 160;
        BOOST_REQUIRE(nSize < (size_t)MAX_SCRIPT_SIZE);
        const CMutableTransaction at = SpendCoins(std::vector<CScript>(160, SizedScript(nSize)));
        std::vector<CScript> vOver(159, SizedScript(nSize));
        vOver.push_back(SizedScript(nSize + 1));
        const CMutableTransaction over = SpendCoins(vOver);
        BOOST_REQUIRE_EQUAL(Units(CTransaction(at)), MAX_TX_CHECK_UNITS);
        BOOST_REQUIRE_EQUAL(Units(CTransaction(over)), MAX_TX_CHECK_UNITS + UNITS_SCRIPT_BYTE);
        int nScore = 0;
        SetSwitchForNextBlock(true);
        BOOST_CHECK_EQUAL(BlockVerdict({over}, &nScore), "bad-txns-sigchecks");
        BOOST_CHECK_EQUAL(nScore, 100);
        BOOST_CHECK_EQUAL(BlockVerdict({at}), "");
        SetSwitchForNextBlock(false);
        BOOST_CHECK_EQUAL(BlockVerdict({over}), "");
    }
}

// The weighed stack ops: each counts its weight in the scriptSig, the spent script, a redeem script, a witness script
// and a P2SH-wrapped one (the last two under WITNESS only), in a branch that never runs too, and not after an op that
// doesn't decode, nor in the redeem script of a scriptSig that isn't push-only. Every other opcode counts nothing.
BOOST_AUTO_TEST_CASE(check_units_stack_ops)
{
    const std::pair<opcodetype, uint64_t> aOp[] = {{OP_ROLL, UNITS_OP_ROLL}, {OP_3DUP, UNITS_OP_3DUP},
                                                   {OP_2OVER, UNITS_OP_2OVER}, {OP_2DUP, UNITS_OP_2DUP},
                                                   {OP_PICK, UNITS_OP_PICK}};
    const auto fnOpUnits = [](const CMutableTransaction& tx, unsigned int flags = WITNESS_FLAGS) {
        CheckUnitParts parts;
        const uint64_t nUnits = Units(CTransaction(tx), &parts, flags);
        BOOST_CHECK_EQUAL(parts.nScriptBytes, 0U);
        BOOST_CHECK_EQUAL(nUnits, parts.nHashOps * UNITS_HASH_OP + parts.nOpUnits);   // P2SH's own HASH160
        return parts.nOpUnits;
    };
    for (const auto& op : aOp) {
        const std::string strOp = GetOpName(op.first);
        const uint64_t w = op.second;
        BOOST_CHECK_MESSAGE(fnOpUnits(SpendCoins({CScript() << OP_1 << op.first << op.first})) == 2 * w,
                            strOp + " twice in the spent script");
        {
            CMutableTransaction tx = SpendCoins({CScript() << OP_1});
            tx.vin[0].scriptSig << OP_1 << op.first;
            BOOST_CHECK_MESSAGE(fnOpUnits(tx) == w, strOp + " in the scriptSig");
        }
        {
            const CScript redeem = CScript() << op.first << OP_DROP << OP_1;
            CMutableTransaction tx = SpendCoins({GetScriptForDestination(CScriptID(redeem))});
            tx.vin[0].scriptSig << Bytes(redeem.begin(), redeem.end());
            BOOST_CHECK_MESSAGE(fnOpUnits(tx) == w, strOp + " in a redeem script");
            tx.vin[0].scriptSig << OP_NOP;
            BOOST_CHECK_MESSAGE(fnOpUnits(tx) == 0, strOp + " in a redeem script of a scriptSig that isn't push-only");
        }
        {
            const CScript ws = CScript() << op.first << OP_DROP << OP_1;
            CMutableTransaction tx = SpendCoins({GetScriptForWitness(ws)});
            tx.vin[0].scriptWitness.stack = {Bytes(ws.begin(), ws.end())};
            BOOST_CHECK_MESSAGE(fnOpUnits(tx) == w, strOp + " in a witness script");
            BOOST_CHECK_MESSAGE(fnOpUnits(tx, SCRIPT_VERIFY_P2SH) == 0, strOp + " in a witness script, no WITNESS");
            const CScript program = GetScriptForWitness(ws);
            CMutableTransaction tp = SpendCoins({GetScriptForDestination(CScriptID(program))});
            tp.vin[0].scriptSig << Bytes(program.begin(), program.end());
            tp.vin[0].scriptWitness.stack = {Bytes(ws.begin(), ws.end())};
            BOOST_CHECK_MESSAGE(fnOpUnits(tp) == w, strOp + " in a P2SH-wrapped witness script");
        }
        BOOST_CHECK_MESSAGE(fnOpUnits(SpendCoins({CScript() << OP_0 << OP_IF << op.first << OP_ELSE << op.first
                                                            << OP_ENDIF << OP_1})) == 2 * w,
                            strOp + " in both branches");
        {
            CScript s = CScript() << OP_1 << op.first;
            s.push_back((unsigned char)OP_PUSHDATA2);
            s.push_back(0xff);   // a length byte short
            s.push_back((unsigned char)op.first);
            BOOST_CHECK_MESSAGE(fnOpUnits(SpendCoins({s})) == w, strOp + " after an op that doesn't decode");
        }
    }
    // Every opcode alone: only the five count
    for (unsigned int b = 0; b <= 0xff; b++) {
        CScript s;
        s.push_back((unsigned char)b);
        const ScriptOpCounts c = s.GetOpCounts();
        const unsigned int nWeighed = c.nRoll + c.n3Dup + c.n2Over + c.n2Dup + c.nPick;
        const bool fWeighed = b == OP_ROLL || b == OP_3DUP || b == OP_2OVER || b == OP_2DUP || b == OP_PICK;
        BOOST_CHECK_MESSAGE(nWeighed == (fWeighed ? 1U : 0U), strprintf("opcode 0x%02x", b));
        BOOST_CHECK_EQUAL(c.nRoll * UNITS_OP_ROLL + c.n3Dup * UNITS_OP_3DUP + c.n2Over * UNITS_OP_2OVER +
                              c.n2Dup * UNITS_OP_2DUP + c.nPick * UNITS_OP_PICK,
                          StackOpUnitsByHand(s));
    }
}

// The honest effect: the bare shapes whose spent scripts pass the allowance pay its bytes on their one input (bare
// multisig 1-of-3 compressed 48 bytes, 3-of-3 uncompressed 144, P2PK uncompressed 10); P2PK compressed pays nothing.
BOOST_AUTO_TEST_CASE(check_units_bare_shapes)
{
    std::vector<CPubKey> vCompressed, vUncompressed;
    for (uint32_t i = 0; i < 3; i++) {
        vCompressed.push_back(CuKey(700 + i).GetPubKey());
        const std::string strSeed = strprintf("check units uncompressed key %u", i);
        const uint256 h = Hash(strSeed.begin(), strSeed.end());
        CKey key;
        key.Set(h.begin(), h.end(), false);
        vUncompressed.push_back(key.GetPubKey());
    }
    struct Row {
        std::string strName;
        CScript spk;
        uint64_t nPast;
    };
    const Row aRow[] = {{"bare 1-of-3, compressed", GetScriptForMultisig(1, vCompressed), 48},
                        {"bare 3-of-3, uncompressed", GetScriptForMultisig(3, vUncompressed), 144},
                        {"P2PK, uncompressed", GetScriptForRawPubKey(vUncompressed[0]), 10},
                        {"P2PK, compressed", GetScriptForRawPubKey(vCompressed[0]), 0}};
    for (const Row& r : aRow) {
        CheckUnitParts parts;
        Units(CTransaction(SpendCoins({r.spk})), &parts);
        BOOST_CHECK_MESSAGE(parts.nScriptBytes == r.nPast,
                            strprintf("%s: %u bytes past", r.strName, parts.nScriptBytes));
        BOOST_CHECK_EQUAL(parts.nOpUnits, 0U);
        BOOST_TEST_MESSAGE(strprintf("check units bare shapes: %s, %u bytes: +%u units (+%.1f%% of a check)", r.strName,
                                     r.spk.size(), parts.nScriptBytes * UNITS_SCRIPT_BYTE,
                                     100.0 * parts.nScriptBytes * UNITS_SCRIPT_BYTE / CHECK_UNITS));
    }
}

// Every output script FreeBank's own code builds is within SPENT_SCRIPT_FREE_BYTES and holds no weighed stack op, so
// spending it counts no script bytes or stack-op units: notes (to a key, pre-authorised, demand custody, the largest,
// at exactly the allowance), bills (escrow, to a key), deposits, houses (escrow, the mutual fund), tokens (pool,
// creation burn), pools (escrow, to a key), `<32 bytes> DROP TRUE`, and the standard destinations a house pays and
// the wallet's P2PK reserve script.
BOOST_AUTO_TEST_CASE(check_units_templates_within_allowance)
{
    const CPubKey pub = CuKey(800).GetPubKey();
    const Bytes vpub = PubBytes(pub);
    const uint256 id = uint256S("5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a");
    const CScript inner = CScript() << OP_1;
    const std::vector<std::pair<std::string, CScript>> vTemplate = {
        {"NoteScriptForPubKey", NoteScriptForPubKey(vpub)},
        {"NotePreAuthScript", NotePreAuthScript(vpub)},
        {"NoteDemandCustodyScript", NoteDemandCustodyScript(vpub, id)},
        {"BillEscrowScript", BillEscrowScript(id)},
        {"BillScriptForPubKey", BillScriptForPubKey(vpub)},
        {"DepositScriptForPubKey", DepositScriptForPubKey(vpub)},
        {"HouseEscrowScript", HouseEscrowScript(id)},
        {"MutualFundScript", MutualFundScript()},
        {"TokenPoolScript", TokenPoolScript(id)},
        {"CreationBurnScript", CreationBurnScript()},
        {"PoolEscrowScript", PoolEscrowScript(0xffffffff)},
        {"PoolScriptForPubKey", PoolScriptForPubKey(vpub)},
        {"<32 bytes> DROP TRUE", CScript() << Bytes(32, 0x5a) << OP_DROP << OP_TRUE},
        {"P2PKH", GetScriptForDestination(pub.GetID())},
        {"P2SH", GetScriptForDestination(CScriptID(inner))},
        {"P2WPKH", GetScriptForDestination(WitnessV0KeyHash(pub.GetID()))},
        {"P2WSH", GetScriptForWitness(inner)},
        {"P2PK (the wallet's reserve script)", GetScriptForRawPubKey(pub)},
    };
    size_t nLargest = 0;
    for (const auto& t : vTemplate) {
        BOOST_CHECK_MESSAGE(t.second.size() <= SPENT_SCRIPT_FREE_BYTES,
                            strprintf("%s: %u bytes, past the allowance of %u", t.first, t.second.size(),
                                      SPENT_SCRIPT_FREE_BYTES));
        const ScriptOpCounts c = t.second.GetOpCounts();
        BOOST_CHECK_MESSAGE(c.nRoll + c.n3Dup + c.n2Over + c.n2Dup + c.nPick == 0, t.first + ": a weighed stack op");
        CheckUnitParts parts;
        Units(CTransaction(SpendCoins({t.second})), &parts);
        BOOST_CHECK_MESSAGE(parts.nScriptBytes + parts.nOpUnits == 0, t.first + ": spending it counts script units");
        nLargest = std::max<size_t>(nLargest, t.second.size());
    }
    BOOST_CHECK_EQUAL(NoteDemandCustodyScript(vpub, id).size(), SPENT_SCRIPT_FREE_BYTES);
    BOOST_CHECK_EQUAL(nLargest, SPENT_SCRIPT_FREE_BYTES);
}

// The per-block budget through OP_ROLL: a block of spends whose spent scripts each run 200 OP_ROLLs at depth 998 (999
// one-byte items under them: each ROLL counts UNITS_OP_ROLL, the script's 1,743 bytes past the allowance
// UNITS_SCRIPT_BYTE each), and one legacy check whose digest is tuned to reach exactly MAX_BLOCK_CHECK_UNITS, is taken
// at the switch; one unit more is refused (bad-blk-sigchecks, 100) and taken below the switch.
BOOST_AUTO_TEST_CASE(check_units_roll_block)
{
    CScript roll;
    for (int i = 0; i < 999; i++)
        roll << OP_1;
    for (int i = 0; i < 200; i++)
        roll << (int64_t)998 << OP_ROLL;
    roll << OP_DEPTH;
    BOOST_REQUIRE_EQUAL(roll.size(), 1800U);
    const uint64_t nPerInput = 200 * UNITS_OP_ROLL + (roll.size() - SPENT_SCRIPT_FREE_BYTES) * UNITS_SCRIPT_BYTE;
    BOOST_REQUIRE_EQUAL(Units(CTransaction(SpendCoins({roll}))), nPerInput);
    const unsigned int nPerTx = (unsigned int)(MAX_TX_CHECK_UNITS / nPerInput);
    // The most inputs that leave at least 1,100 units for the tuner, in txs of nPerTx
    const uint64_t nInputs = (MAX_BLOCK_CHECK_UNITS - 1100) / nPerInput;
    std::vector<CMutableTransaction> vAt;
    uint64_t nLeft = nInputs, nSum = 0;
    while (nLeft > 0) {
        const unsigned int n = (unsigned int)std::min<uint64_t>(nLeft, nPerTx);
        vAt.push_back(SpendCoins(std::vector<CScript>(n, roll)));
        nSum += Units(CTransaction(vAt.back()));
        nLeft -= n;
    }
    BOOST_REQUIRE_EQUAL(nSum, nInputs * nPerInput);
    const uint64_t nTuner = MAX_BLOCK_CHECK_UNITS - nSum;
    BOOST_REQUIRE(nTuner >= CHECK_UNITS + 100 && nTuner < CHECK_UNITS + 100 + nPerInput);
    const CKey key = CuKey(5);
    const auto fnTunerTx = [&](uint64_t nDigest) {
        CMutableTransaction tx;
        tx.vin.emplace_back(AddCoinFor(CScript() << PubBytes(key.GetPubKey()) << OP_CHECKSIG << OP_DROP << OP_1));
        tx.vin[0].scriptSig << JunkSig();
        PadDigestTo(tx, nDigest);
        return tx;
    };
    const uint64_t nDigest = (nTuner - CHECK_UNITS) * SIGNED_BYTES_PER_UNIT;
    std::vector<CMutableTransaction> vOver = vAt;
    vAt.push_back(fnTunerTx(nDigest));
    vOver.push_back(fnTunerTx(nDigest + 1));
    BOOST_REQUIRE_EQUAL(Units(CTransaction(vAt.back())), nTuner);
    BOOST_REQUIRE_EQUAL(Units(CTransaction(vOver.back())), nTuner + 1);
    BOOST_TEST_MESSAGE(strprintf("check units roll block: %u inputs of 200 ROLLs at depth 998 in %u txs, %s checks "
                                 "each", nInputs, vAt.size() - 1, FormatCheckUnits(nPerInput)));

    int nScore = 0;
    SetSwitchForNextBlock(true);
    BOOST_CHECK_EQUAL(BlockVerdict(vOver, &nScore), "bad-blk-sigchecks");
    BOOST_CHECK_EQUAL(nScore, 100);
    BOOST_CHECK_EQUAL(BlockVerdict(vAt), "");
    SetSwitchForNextBlock(false);
    BOOST_CHECK_EQUAL(BlockVerdict(vOver), "");
}

// Honest full blocks, signed and connected at the switch, each under MAX_BLOCK_CHECK_UNITS and full to the weight
// (the design's headroom table): the shapes the hash ops and signed bytes count more for (P2PKH and P2SH 2-of-3, small
// txs and the largest standard; P2SH 15-of-15's largest; the wallet's default P2SH-P2WPKH). The witness shapes, which
// they count no more for, are counted unsigned: P2WPKH and P2WSH 2-of-3 within the cap; a P2WSH 15-of-15 block of the
// largest standard txs is past it (by its signature operations alone).
BOOST_AUTO_TEST_CASE(check_units_honest_blocks)
{
    struct Row {
        Shape shape;
        bool fLargest;
        bool fConnect;
    };
    const Row aRow[] = {{Shape::P2PKH, false, true},         {Shape::P2PKH, true, true},
                        {Shape::P2SH_2OF3, false, true},     {Shape::P2SH_2OF3, true, true},
                        {Shape::P2SH_15OF15, true, true},    {Shape::P2SH_P2WPKH, false, true},
                        {Shape::P2WPKH, false, false},       {Shape::P2WPKH, true, false},
                        {Shape::P2WSH_2OF3, true, false},    {Shape::P2WSH_15OF15, false, false},
                        {Shape::P2WSH_15OF15, true, false}};
    for (const Row& r : aRow) {
        const ShapeKit kit(r.shape);
        const int nIn = r.fLargest ? LargestStandardInputs(kit) : 1;
        const int nOut = r.fLargest ? 1 : 2;
        uint64_t nUnits = 0, nWeight = 0;
        const std::vector<CMutableTransaction> vtx = FullBlockOf(kit, nIn, nOut, r.fConnect, nUnits, nWeight);
        const std::string strRow = strprintf("%s, %s", kit.strName, r.fLargest ? strprintf("%d-in-1-out", nIn)
                                                                                : std::string("1-in-2-out"));
        BOOST_TEST_MESSAGE(strprintf("check units honest blocks: %s: %u txs, weight %u, %s checks (%.1f%% of the cap)",
                                     strRow, vtx.size(), nWeight, FormatCheckUnits(nUnits),
                                     100.0 * nUnits / MAX_BLOCK_CHECK_UNITS));
        if (r.shape == Shape::P2WSH_15OF15 && r.fLargest) {
            BOOST_CHECK(nUnits > MAX_BLOCK_CHECK_UNITS);
            continue;
        }
        BOOST_CHECK_MESSAGE(nUnits <= MAX_BLOCK_CHECK_UNITS, strRow);
        if (!r.fConnect)
            continue;
        SetSwitchForNextBlock(true);
        InitSignatureCache();
        InitScriptExecutionCache();
        const CBlock block = NextBlock(vtx);
        BOOST_CHECK_MESSAGE(GetBlockWeight(block) <= MAX_BLOCK_WEIGHT, strRow);
        BOOST_CHECK_EQUAL(Verdict(block), "");
    }
}

// The pool and template in units: a tx past MAX_TX_CHECK_UNITS by hash ops refused, one within taken with its count
// recorded; a pool past the per-block budget gives templates within it (the coinbase counting none), the first
// holding the five first large txs, and two blocks mine it all.
BOOST_AUTO_TEST_CASE(check_units_pool_and_template)
{
    fRequireStandard = false;   // as on this chain's mainnet
    const CScript s = DeadHashScript(199);
    const uint64_t nPerInput = 199 * UNITS_HASH_OP + (s.size() - SPENT_SCRIPT_FREE_BYTES) * UNITS_SCRIPT_BYTE;
    const unsigned int nFit = (unsigned int)(MAX_TX_CHECK_UNITS / nPerInput);
    const auto fnTx = [&](unsigned int nIn, CAmount nFee) { return SpendCoins(std::vector<CScript>(nIn, s), nFee); };
    SetSwitchForNextBlock(true);
    BOOST_CHECK_EQUAL(Pool(fnTx(nFit + 1, 20000000)), "bad-txns-too-many-sigchecks");
    {
        const CMutableTransaction tx = fnTx(nFit, 20000000);
        BOOST_CHECK_EQUAL(Pool(tx), "");
        const uint64_t nUnitsByView = Units(CTransaction(tx));   // takes cs_main: before mempool.cs, the node's order
        LOCK(mempool.cs);
        const auto it = mempool.mapTx.find(tx.GetHash());
        BOOST_REQUIRE(it != mempool.mapTx.end());
        BOOST_CHECK_EQUAL(it->GetCheckUnits(), nFit * nPerInput);
        BOOST_CHECK_EQUAL(it->GetCheckUnits(), nUnitsByView);
    }
    mempool.clear();
    std::set<uint256> setLarge, setAll;
    for (int i = 0; i < 6; i++) {
        const CMutableTransaction tx = fnTx(nFit, 200000000);
        BOOST_REQUIRE_EQUAL(Pool(tx), "");
        setLarge.insert(tx.GetHash());
        setAll.insert(tx.GetHash());
    }
    for (int i = 0; i < 10; i++) {
        const CMutableTransaction tx = fnTx(1, 20000);
        BOOST_REQUIRE_EQUAL(Pool(tx), "");
        setAll.insert(tx.GetHash());
    }
    int nBlocks = 0;
    std::set<uint256> setMined;
    SetSwitchForNextBlock(true);
    while (mempool.size() > 0 && nBlocks < 4) {
        CBlock block;
        std::string strError;
        BOOST_REQUIRE_MESSAGE(BlockAssembler(Params()).GenerateBMMBlock(block, strError, nullptr,
            std::vector<CMutableTransaction>(), uint256(), CScript() << OP_TRUE), strError);
        uint64_t nUnits = 0;
        size_t nLargeIn = 0;
        for (const CTransactionRef& tx : block.vtx) {
            nUnits += Units(*tx);
            nLargeIn += setLarge.count(tx->GetHash());
            if (!tx->IsCoinBase())
                setMined.insert(tx->GetHash());
        }
        ++nBlocks;
        BOOST_TEST_MESSAGE("check units template: block " << nBlocks << " holds " << block.vtx.size() - 1 << " txs, "
                           << FormatCheckUnits(nUnits) << " checks");
        BOOST_CHECK(nUnits <= MAX_BLOCK_CHECK_UNITS);
        if (nBlocks == 1)
            BOOST_CHECK_EQUAL(nLargeIn, 5U);
        {
            LOCK(cs_main);
            block.nTime = chainActive.Tip()->GetMedianTimePast() + 1;
        }
        block.hashMerkleRoot = BlockMerkleRoot(block);
        const int nBefore = TipHeight();
        sidechain_test::ProcessBlockWithoutMainchain(std::make_shared<const CBlock>(block));
        BOOST_REQUIRE_MESSAGE(TipHeight() == nBefore + 1, "a template didn't connect");
    }
    BOOST_CHECK_EQUAL(nBlocks, 2);
    BOOST_CHECK(setMined == setAll);
    BOOST_CHECK_EQUAL(mempool.size(), 0U);
}

// Measurements (off by default; run by name on the build and machine whose figures are wanted).

namespace {

// A strictly DER-encoded signature with 32-byte r and s that verifies against no key (a full verification's work),
// with its hash type
Bytes FullJunkSig(int nHashType = SIGHASH_ALL)
{
    Bytes v{0x30, 0x44, 0x02, 0x20};
    for (int i = 0; i < 32; i++)
        v.push_back(i == 0 ? 0x3f : (unsigned char)(0x5a ^ i));
    v.push_back(0x02);
    v.push_back(0x20);
    for (int i = 0; i < 32; i++)
        v.push_back(i == 0 ? 0x2e : (unsigned char)(0xa5 ^ i));
    v.push_back((unsigned char)nHashType);
    return v;
}

std::vector<double> TimesNs(int n, const std::function<void()>& fn)
{
    std::vector<double> v;
    v.reserve(n);
    for (int i = 0; i < n; i++) {
        const auto t0 = std::chrono::steady_clock::now();
        fn();
        v.push_back(std::chrono::duration<double, std::nano>(std::chrono::steady_clock::now() - t0).count());
    }
    std::sort(v.begin(), v.end());
    return v;
}
double P99(const std::vector<double>& v) { return v[v.size() * 99 / 100]; }
double Median(const std::vector<double>& v) { return v[v.size() / 2]; }

// EvalScript's CHECKSIG with script as its script code (the copy, FindAndDelete for a legacy one, the checker's
// CheckSig), a fresh checker each time (an empty midstate cache), on tx's input 0
void RunOneCheck(const CScript& script, const CTransaction& tx, const PrecomputedTransactionData& txdata, SigVersion sv,
                 const Bytes& vchSig, const Bytes& vchPubKey)
{
    CScript scriptCode(script.begin(), script.end());
    if (sv == SIGVERSION_BASE)
        scriptCode.FindAndDelete(CScript(vchSig));
    TransactionSignatureChecker checker(&tx, 0, COIN, txdata);
    checker.CheckSig(vchSig, vchPubKey, scriptCode, sv);
}

// ConnectBlock's time for block through TestBlockValidity, the signature and script caches emptied before each of
// nRuns runs: the fastest, in ms; its verdict in strVerdict
// ConnectBlock's time on vtx's block in ms (TestBlockValidity), the fastest of nRuns, on one thread (script checks
// inline, as -par=1). Each run takes its own copy of the txs, their lock times raised by the run's number (every input
// final), so no run reads an earlier run's cached script results.
double ConnectMs(const std::vector<CMutableTransaction>& vtx, int nRuns, std::string& strVerdict)
{
    const int nThreadsBefore = nScriptCheckThreads;
    nScriptCheckThreads = 0;
    double dBest = 1e18;
    for (int i = 0; i < nRuns; i++) {
        std::vector<CMutableTransaction> vRun(vtx);
        for (CMutableTransaction& tx : vRun) {
            for (const CTxIn& in : tx.vin)
                BOOST_REQUIRE(in.nSequence == CTxIn::SEQUENCE_FINAL);
            tx.nLockTime += i;
        }
        const CBlock block = NextBlock(vRun);
        InitSignatureCache();
        LOCK(cs_main);
        CValidationState state;
        const auto t0 = std::chrono::steady_clock::now();
        const bool fValid = TestBlockValidity(state, Params(), block, chainActive.Tip(), true, false);
        const double d = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();
        strVerdict = fValid ? "valid" : state.GetRejectReason();
        dBest = std::min(dBest, d);
    }
    nScriptCheckThreads = nThreadsBefore;
    return dBest;
}

// tx's count (fNew), or its signature operations, column and refund requests alone, in whole checks (the count
// before the hash ops and signed bytes)
uint64_t CountFor(const CTransaction& tx, bool fNew)
{
    CheckUnitParts parts;
    const uint64_t n = Units(tx, &parts, BLOCK_FLAGS);
    if (fNew)
        return n;
    return (parts.nLegacySigOps + parts.nWitnessSigOps + parts.nColumn + parts.nRefunds * CHECKS_REFUND_REQUEST) *
           CHECK_UNITS;
}

// Txs of up to nPerTx inputs each, every input alike (a coin of spk; its scriptSig and witness from fnIn), as many as
// keep the txs' count (CountFor, fNew) within nUnitsMax and each tx's within MAX_TX_CHECK_UNITS, their weight within
// nWeightMax, and their inputs within nInputsMax.
std::vector<CMutableTransaction> FillWith(const CScript& spk, const std::function<void(CTxIn&)>& fnIn,
                                          unsigned int nPerTx, bool fNew, uint64_t nUnitsMax, uint64_t nWeightMax,
                                          uint64_t& nUnits, uint64_t& nWeight, unsigned int& nInputs,
                                          unsigned int nInputsMax = UINT_MAX)
{
    const auto fnMake = [&](unsigned int k) {
        CMutableTransaction tx;
        for (unsigned int i = 0; i < k; i++) {
            tx.vin.emplace_back(AddCoinFor(spk));
            fnIn(tx.vin.back());
        }
        tx.vout.assign(1, CTxOut((CAmount)k * COIN - 10000, CScript() << OP_TRUE));
        return tx;
    };
    const auto fnPop = [](CMutableTransaction& tx) {
        tx.vin.pop_back();
        tx.vout[0].nValue = (CAmount)tx.vin.size() * COIN - 10000;
    };
    // One input's count and weight, from txs of one and two
    const CTransaction p1(fnMake(1)), p2(fnMake(2));
    const int64_t u1 = CountFor(p1, fNew), du = CountFor(p2, fNew) - u1;
    const int64_t w1 = GetTransactionWeight(p1), dw = GetTransactionWeight(p2) - w1;
    BOOST_REQUIRE(dw > 0);
    std::vector<CMutableTransaction> vtx;
    nUnits = nWeight = 0;
    nInputs = 0;
    while (nInputs < nInputsMax) {
        const int64_t nRoomU = (int64_t)std::min<uint64_t>(nUnitsMax - nUnits, (uint64_t)INT64_MAX / 2);
        const int64_t nRoomW = (int64_t)(nWeightMax - nWeight);
        // kTx: what one tx may hold (nPerTx, the per-tx cap); kRoom: what the block's budgets leave
        int64_t kTx = nPerTx, kRoom = std::min<int64_t>(nInputsMax - nInputs, (nRoomW - (w1 - dw)) / dw);
        if (du > 0) {
            kTx = std::min<int64_t>(kTx, ((int64_t)MAX_TX_CHECK_UNITS - (u1 - du)) / du);
            kRoom = std::min<int64_t>(kRoom, (nRoomU - (u1 - du)) / du);
        }
        const int64_t k = std::min(kTx, kRoom);
        if (k < 1)
            break;
        bool fRoomBound = kRoom < kTx;
        CMutableTransaction tx = fnMake((unsigned int)k);
        uint64_t u = CountFor(CTransaction(tx), fNew), w = GetTransactionWeight(CTransaction(tx));
        while (!tx.vin.empty() && ((int64_t)u > nRoomU || (int64_t)w > nRoomW || u > MAX_TX_CHECK_UNITS)) {
            if ((int64_t)u > nRoomU || (int64_t)w > nRoomW)
                fRoomBound = true;
            fnPop(tx);
            if (tx.vin.empty())
                break;
            u = CountFor(CTransaction(tx), fNew);
            w = GetTransactionWeight(CTransaction(tx));
        }
        if (tx.vin.empty())
            break;
        nUnits += u;
        nWeight += w;
        nInputs += tx.vin.size();
        vtx.push_back(std::move(tx));
        if (fRoomBound)
            break;   // the block's budgets are spent
    }
    return vtx;
}

// The op sweep's programs, each kept in a coin (the spending input's scriptSig empty) and run on an empty stack: each
// op at its worst within the interpreter's limits (10,000-byte scripts, 201 ops, 1,000 items, 520-byte elements).
// prog is the setup, the ops measured and OP_DEPTH (the top then true); base is the same setup and OP_DEPTH. dPer is
// what prog adds over base: op executions, or for the push rows, bytes.
struct OpProgram {
    std::string strName;
    CScript prog;
    CScript base;
    double dPer;
    bool fBytes;
};

std::vector<OpProgram> OpPrograms()
{
    std::vector<OpProgram> v;
    const Bytes vE(MAX_SCRIPT_ELEMENT_SIZE, 0x5a);
    const CScriptNum N(0x01000000), N2(0x02000000);   // four-byte numbers
    const auto fnItems = [](int n, const Bytes& e) {
        CScript s;
        for (int i = 0; i < n; i++)
            s << e;
        return s;
    };
    const auto fnOnes = [](int n) {
        CScript s;
        for (int i = 0; i < n; i++)
            s << OP_1;
        return s;
    };
    // setup S, then the kernel K (nKOps ops) as many times as 200 ops allow, then OP_DEPTH
    const auto fnAdd = [&](const std::string& strName, const CScript& S, const CScript& K, int nKOps) {
        const int nReps = 200 / nKOps;
        CScript p = S, b = S;
        for (int i = 0; i < nReps; i++)
            p += K;
        p << OP_DEPTH;
        b << OP_DEPTH;
        BOOST_REQUIRE(p.size() <= MAX_SCRIPT_SIZE);
        v.push_back({strName, p, b, (double)(nReps * nKOps), false});
    };
    const CScript one = CScript() << OP_1, e1 = fnItems(1, vE), e2 = fnItems(2, vE), e3 = fnItems(3, vE),
                  e4 = fnItems(4, vE), e6 = fnItems(6, vE), n = CScript() << N;

    // Flow control
    fnAdd("OP_NOP", one, CScript() << OP_NOP, 1);
    fnAdd("OP_NOP10 (as OP_NOP1, OP_NOP4 to OP_NOP9)", one, CScript() << OP_NOP10, 1);
    fnAdd("OP_CHECKSEQUENCEVERIFY, its disable flag set", one, CScript() << CScriptNum(0x80000000LL)
                                                                         << OP_CHECKSEQUENCEVERIFY, 1);
    fnAdd("OP_IF OP_ENDIF, run", one, CScript() << OP_1 << OP_IF << OP_ENDIF, 2);
    fnAdd("OP_IF OP_ENDIF, not run", one, CScript() << OP_0 << OP_IF << OP_ENDIF, 2);
    fnAdd("OP_NOTIF OP_ENDIF, run", one, CScript() << OP_0 << OP_NOTIF << OP_ENDIF, 2);
    fnAdd("OP_IF OP_ELSE OP_ENDIF", one, CScript() << OP_1 << OP_IF << OP_ELSE << OP_ENDIF, 3);
    {
        CScript p = one, b = one;
        for (int i = 0; i < 100; i++)
            p << OP_1 << OP_IF;
        for (int i = 0; i < 100; i++)
            p << OP_ENDIF;
        p << OP_DEPTH;
        b << OP_DEPTH;
        v.push_back({"100 nested OP_IFs, run, and their OP_ENDIFs", p, b, 200, false});
    }
    fnAdd("OP_VERIFY", fnOnes(201), CScript() << OP_VERIFY, 1);
    // Stack ops; the copying ones on 520-byte items
    fnAdd("OP_TOALTSTACK OP_FROMALTSTACK, 520 B", e1, CScript() << OP_TOALTSTACK << OP_FROMALTSTACK, 2);
    fnAdd("OP_DROP", fnOnes(201), CScript() << OP_DROP, 1);
    fnAdd("OP_2DROP", fnOnes(401), CScript() << OP_2DROP, 1);
    fnAdd("OP_NIP", fnOnes(201), CScript() << OP_NIP, 1);
    fnAdd("OP_DUP, 520 B", e1, CScript() << OP_DUP, 1);
    fnAdd("OP_2DUP, 520 B", e2, CScript() << OP_2DUP, 1);
    fnAdd("OP_3DUP, 520 B", e3, CScript() << OP_3DUP, 1);
    fnAdd("OP_OVER, 520 B", e2, CScript() << OP_OVER, 1);
    fnAdd("OP_2OVER, 520 B", e4, CScript() << OP_2OVER, 1);
    fnAdd("OP_IFDUP, 520 B", e1, CScript() << OP_IFDUP, 1);
    fnAdd("OP_TUCK, 520 B", e2, CScript() << OP_TUCK, 1);
    fnAdd("OP_ROT, 520 B", e3, CScript() << OP_ROT, 1);
    fnAdd("OP_2ROT, 520 B", e6, CScript() << OP_2ROT, 1);
    fnAdd("OP_SWAP, 520 B", e2, CScript() << OP_SWAP, 1);
    fnAdd("OP_2SWAP, 520 B", e4, CScript() << OP_2SWAP, 1);
    fnAdd("OP_DEPTH", one, CScript() << OP_DEPTH, 1);
    fnAdd("OP_SIZE, 520 B", e1, CScript() << OP_SIZE, 1);
    {
        // OP_PICK of a 520-byte item at depth 798 to 997 (the stack reaching 1,000)
        CScript S = e1 + fnOnes(798), p, b;
        p = S;
        for (int i = 0; i < 200; i++)
            p << CScriptNum(798 + i) << OP_PICK;
        p << OP_DEPTH;
        b = S;
        b << OP_DEPTH;
        v.push_back({"OP_PICK, 520 B at depth 798 to 997", p, b, 200, false});
    }
    fnAdd("OP_ROLL at depth 998 of 1,000 items", fnOnes(999), CScript() << CScriptNum(998) << OP_ROLL, 1);
    // Compare and arithmetic (four-byte numbers)
    fnAdd("OP_2DUP OP_EQUALVERIFY, 520 B equal", e2, CScript() << OP_2DUP << OP_EQUALVERIFY, 2);
    fnAdd("OP_1ADD", n, CScript() << OP_1ADD, 1);
    fnAdd("OP_1SUB", n, CScript() << OP_1SUB, 1);
    fnAdd("OP_NEGATE", n, CScript() << OP_NEGATE, 1);
    fnAdd("OP_ABS", CScript() << -N, CScript() << OP_ABS, 1);
    fnAdd("OP_NOT", n, CScript() << OP_NOT, 1);
    fnAdd("OP_0NOTEQUAL", n, CScript() << OP_0NOTEQUAL, 1);
    fnAdd("OP_ADD OP_SUB", n, CScript() << N << OP_ADD << N << OP_SUB, 2);
    const opcodetype aBin[] = {OP_BOOLAND, OP_BOOLOR, OP_NUMEQUAL, OP_NUMNOTEQUAL, OP_LESSTHAN, OP_GREATERTHAN,
                               OP_LESSTHANOREQUAL, OP_GREATERTHANOREQUAL, OP_MIN, OP_MAX};
    for (opcodetype op : aBin)
        fnAdd(GetOpName(op), n, CScript() << N << op, 1);
    fnAdd("OP_NUMEQUALVERIFY", one, CScript() << N << N << OP_NUMEQUALVERIFY, 1);
    fnAdd("OP_WITHIN", n, CScript() << OP_0 << N2 << OP_WITHIN, 1);
    fnAdd("OP_CODESEPARATOR", one, CScript() << OP_CODESEPARATOR, 1);
    // Pushes, a byte: one-byte and 520-byte, run and in a branch that never runs
    {
        CScript p = fnOnes(999), b = one;
        v.push_back({"one-byte pushes, run (999 items)", p, b, (double)(p.size() - b.size()), true});
        p = fnItems(19, vE);
        v.push_back({"520-byte pushes, run (19 items)", p, b, (double)(p.size() - b.size()), true});
        p = CScript() << OP_0 << OP_IF;
        while (p.size() + 2 < MAX_SCRIPT_SIZE)
            p << OP_1;
        p << OP_ENDIF << OP_1;
        b = CScript() << OP_0 << OP_IF << OP_ENDIF << OP_1;
        v.push_back({"one-byte pushes, in a branch that never runs", p, b, (double)(p.size() - b.size()), true});
        p = CScript() << OP_0 << OP_IF;
        p += fnItems(19, vE);
        p << OP_ENDIF << OP_1;
        v.push_back({"520-byte pushes, in a branch that never runs", p, b, (double)(p.size() - b.size()), true});
        // one-byte pushes in a branch that never runs, inside 100 nested OP_IFs
        p = CScript() << OP_0;
        b = CScript() << OP_0;
        for (int i = 0; i < 100; i++) {
            p << OP_IF;
            b << OP_IF;
        }
        while (p.size() + 101 < MAX_SCRIPT_SIZE)
            p << OP_1;
        for (int i = 0; i < 100; i++) {
            p << OP_ENDIF;
            b << OP_ENDIF;
        }
        p << OP_1;
        b << OP_1;
        v.push_back({"one-byte pushes in a branch that never runs, inside 100 nested OP_IFs", p, b,
                     (double)(p.size() - b.size()), true});
    }
    return v;
}

// prog's run on an empty stack, as a coin's script with an empty scriptSig; true when it leaves a true top (any byte
// non-zero, but a last byte of 0x80 alone, as the interpreter reads a stack item)
bool RunProgram(const CScript& prog)
{
    std::vector<std::vector<unsigned char>> stack;
    ScriptError err;
    if (!EvalScript(stack, prog, BLOCK_FLAGS, BaseSignatureChecker(), SIGVERSION_BASE, &err) || stack.empty())
        return false;
    const std::vector<unsigned char>& top = stack.back();
    for (size_t i = 0; i < top.size(); i++)
        if (top[i] != 0)
            return !(i == top.size() - 1 && top[i] == 0x80);
    return false;
}

} // namespace

// The weights against this build, in units (FbVerifyStrict's work before the library swap / CHECK_UNITS, carried to
// the run by a SHA-256 sample: test/block_cost_unit.h), as the column's weights are measured: per run, the ratio of the
// means to BC_VERIFY_MEAN_NS and of the 99th percentiles to BC_VERIFY_P99_NS, each times the run's factor (each run's
// own FbVerifyStrict figures are recorded); over 20 runs, the median,
// the second highest (the 95th percentile) and the highest reported, the gates on the second highest (a single run
// disturbed by the machine shows as the highest). Measured: each hash op on 520 bytes; the legacy digest stream
// (one long write, blank inputs, minimal outputs) a byte; the legacy and witness script-code work of a CHECKSIG
// (EvalScript's copy and FindAndDelete, and CheckSig with an empty midstate cache) a byte past a small script (a 10 KB
// script code of one-byte pushes; and one of the signature's copies, for FindAndDelete). The gates: UNITS_HASH_OP >=
// 1.15 x each op's; 1 / SIGNED_BYTES_PER_UNIT >= 1.3 x each stream's; LEGACY_SCRIPT_CODE_PASSES and
// WITNESS_SCRIPT_CODE_PASSES / SIGNED_BYTES_PER_UNIT >= 1.3 x the legacy and witness script codes'.
BOOST_AUTO_TEST_CASE(check_units_weights, *boost::unit_test::disabled())
{
    const int RUNS = 20;
    const CKey key = CuKey(9001);
    const CPubKey pub = key.GetPubKey();
    const uint256 hash = Hash(BEGIN(RUNS), END(RUNS));
    Bytes vchSig;
    BOOST_REQUIRE(key.Sign(hash, vchSig));
    const Bytes vE(MAX_SCRIPT_ELEMENT_SIZE, 0x5a);
    bool fOk = true;
    unsigned char out[32];
    const char* const apszOp[5] = {"RIPEMD-160", "SHA-1", "SHA-256", "HASH160", "HASH256"};
    const std::function<void()> afnOp[5] = {
        [&]() { CRIPEMD160().Write(vE.data(), vE.size()).Finalize(out); },
        [&]() { CSHA1().Write(vE.data(), vE.size()).Finalize(out); },
        [&]() { CSHA256().Write(vE.data(), vE.size()).Finalize(out); },
        [&]() { CHash160().Write(vE.data(), vE.size()).Finalize(out); },
        [&]() { CHash256().Write(vE.data(), vE.size()).Finalize(out); },
    };
    // Digest streams: SignatureHash (no cache) on three txs of about 100 KB, per byte of their digest
    const auto fnStreamTx = [](int nShape) {
        CMutableTransaction tx;
        if (nShape == 1) {   // blank inputs
            for (int i = 0; i < 2400; i++)
                tx.vin.emplace_back(COutPoint(uint256S(strprintf("%064x", i + 1)), 0));
            tx.vout.emplace_back(0, CScript() << OP_TRUE);
        } else if (nShape == 2) {   // minimal outputs
            tx.vin.emplace_back(COutPoint(uint256S("01"), 0));
            tx.vout.assign(11000, CTxOut(0, CScript()));
        } else {   // one long output script
            tx.vin.emplace_back(COutPoint(uint256S("01"), 0));
            tx.vout.emplace_back(0, CScript() << OP_RETURN);
            tx.vout[0].scriptPubKey.insert(tx.vout[0].scriptPubKey.end(), 100000, (unsigned char)OP_0);
        }
        return CTransaction(tx);
    };
    const char* const apszStream[3] = {"one long write", "blank inputs", "minimal outputs"};
    const CTransaction atxStream[3] = {fnStreamTx(0), fnStreamTx(1), fnStreamTx(2)};
    // Script codes: a small script `<pk> CHECKSIG`, a 10 KB one of one-byte pushes in a branch that never runs, and a
    // 10 KB one of 1,000 copies of the signature (FindAndDelete's matches), each on a small tx
    CMutableTransaction mtxSmall;
    mtxSmall.vin.emplace_back(COutPoint(uint256S("01"), 0));
    mtxSmall.vin[0].scriptWitness.stack.assign(1, Bytes(1, 0));
    mtxSmall.vout.emplace_back(COIN, CScript() << OP_TRUE);
    const CTransaction txSmall(mtxSmall);
    const PrecomputedTransactionData txdata(txSmall);
    const Bytes vchJunk = JunkSig();
    const CScript sSmall = CScript() << PubBytes(pub) << OP_CHECKSIG;
    CScript sPushes;
    sPushes << OP_0 << OP_IF;
    while (sPushes.size() + 1 + sSmall.size() < MAX_SCRIPT_SIZE)
        sPushes << OP_1;
    sPushes << OP_ENDIF;
    sPushes.insert(sPushes.end(), sSmall.begin(), sSmall.end());
    CScript sMatches;
    while (sMatches.size() + vchJunk.size() + 2 + sSmall.size() <= MAX_SCRIPT_SIZE)
        sMatches << vchJunk << OP_DROP;
    sMatches.insert(sMatches.end(), sSmall.begin(), sSmall.end());
    struct CodeShape {
        const char* pszName;
        const CScript* pScript;
        SigVersion sv;
    };
    const CodeShape aCode[3] = {{"legacy, one-byte pushes", &sPushes, SIGVERSION_BASE},
                                {"legacy, FindAndDelete matches", &sMatches, SIGVERSION_BASE},
                                {"witness, one-byte pushes", &sPushes, SIGVERSION_WITNESS_V0}};

    // Ratios, per run: [0] of the means, [1] of the 99th percentiles
    std::vector<double> vVerifyMean, vOp[5][2], vStream[3][2], vCode[3][2];
    const auto fnMean = [](const std::vector<double>& v) {
        return std::accumulate(v.begin(), v.end(), 0.0) / v.size();
    };
    std::string strImpl;
    BOOST_REQUIRE_MESSAGE(BcShaImplementationOk(strImpl), "CSHA256 runs " + strImpl);
    BcLiveUnit unit;
    for (int nRun = 0; nRun < RUNS; nRun++) {
        const double dFactor = BcLiveUnit::FactorOf(unit.Sample());
        const std::vector<double> vV = TimesNs(2000, [&]() { fOk = FbVerifyStrict(pub, hash, vchSig) && fOk; });
        const double dVm = BC_VERIFY_MEAN_NS * dFactor / CHECK_UNITS;   // ns a unit
        const double dVp = BC_VERIFY_P99_NS * dFactor / CHECK_UNITS;
        vVerifyMean.push_back(fnMean(vV));
        std::string strRun = strprintf("check units weights, run %d: factor %.3f; FbVerifyStrict mean %.0f ns, p99 "
                                       "%.0f ns (%.2fx and %.2fx the carried figures);", nRun + 1, dFactor, fnMean(vV),
                                       P99(vV), fnMean(vV) / (dVm * CHECK_UNITS), P99(vV) / (dVp * CHECK_UNITS));
        for (int k = 0; k < 5; k++) {
            const std::vector<double> t = TimesNs(2000, afnOp[k]);
            vOp[k][0].push_back(fnMean(t) / dVm);
            vOp[k][1].push_back(P99(t) / dVp);
            strRun += strprintf(" %s %.2f/%.2f;", apszOp[k], vOp[k][0].back(), vOp[k][1].back());
        }
        for (int k = 0; k < 3; k++) {
            const double dBytes = (double)LegacySignatureDigestSize(atxStream[k]);
            const std::vector<double> t = TimesNs(200, [&]() {
                SignatureHash(CScript(), atxStream[k], 0, SIGHASH_ALL, 0, SIGVERSION_BASE, nullptr, true, nullptr);
            });
            vStream[k][0].push_back(fnMean(t) / dBytes / dVm);
            vStream[k][1].push_back(P99(t) / dBytes / dVp);
            strRun += strprintf(" %s %.4f/%.4f;", apszStream[k], vStream[k][0].back(), vStream[k][1].back());
        }
        for (int k = 0; k < 3; k++) {
            const CodeShape& c = aCode[k];
            const Bytes vpub = PubBytes(pub);
            const std::vector<double> tBig = TimesNs(400, [&]() {
                RunOneCheck(*c.pScript, txSmall, txdata, c.sv, vchJunk, vpub);
            });
            const std::vector<double> tLittle = TimesNs(400, [&]() {
                RunOneCheck(sSmall, txSmall, txdata, c.sv, vchJunk, vpub);
            });
            const double dBytes = (double)(c.pScript->size() - sSmall.size());
            vCode[k][0].push_back((fnMean(tBig) - fnMean(tLittle)) / dBytes / dVm);
            vCode[k][1].push_back((P99(tBig) - P99(tLittle)) / dBytes / dVp);
            strRun += strprintf(" %s %.4f/%.4f;", c.pszName, vCode[k][0].back(), vCode[k][1].back());
        }
        BOOST_TEST_MESSAGE(strRun + " (units, or units a byte: mean ratio/p99 ratio)");
    }
    BOOST_CHECK(fOk);
    std::sort(vVerifyMean.begin(), vVerifyMean.end());
    BOOST_TEST_MESSAGE(strprintf("check units weights: %s; FbVerifyStrict mean %.0f ns (median run), %.2fx that; a "
                                 "unit %.1f ns", unit.Describe(), Median(vVerifyMean),
                                 Median(vVerifyMean) / unit.VerifyMeanNs(), unit.VerifyMeanNs() / CHECK_UNITS));
    // A ratio's median, second highest and highest over the runs, each the larger of the two kinds; the gate on the
    // second highest
    const auto fnRow = [](const std::vector<double> (&v)[2], double& dMedian, double& dGate, double& dHighest) {
        dMedian = dGate = dHighest = 0;
        for (int m = 0; m < 2; m++) {
            std::vector<double> w = v[m];
            std::sort(w.begin(), w.end());
            dMedian = std::max(dMedian, Median(w));
            dGate = std::max(dGate, w[w.size() - 2]);
            dHighest = std::max(dHighest, w.back());
        }
    };
    for (int k = 0; k < 5; k++) {
        double dMedian, dGate, dHighest;
        fnRow(vOp[k], dMedian, dGate, dHighest);
        BOOST_TEST_MESSAGE(strprintf("check units weights: %s on 520 bytes, %.2f units (median run), %.2f (second "
                                     "highest), %.2f (highest); %u is %.2fx the second highest", apszOp[k], dMedian, dGate,
                                     dHighest, UNITS_HASH_OP, UNITS_HASH_OP / dGate));
        BOOST_CHECK_MESSAGE(UNITS_HASH_OP >= 1.15 * dGate, strprintf("%s: %.2f units", apszOp[k], dGate));
    }
    const double dCharged = 1.0 / SIGNED_BYTES_PER_UNIT;   // units a byte
    for (int k = 0; k < 3; k++) {
        double dMedian, dGate, dHighest;
        fnRow(vStream[k], dMedian, dGate, dHighest);
        BOOST_TEST_MESSAGE(strprintf("check units weights: digest stream, %s: %.4f units a byte (median run), %.4f "
                                     "(second highest), %.4f (highest); charged %.4f, %.2fx the second highest",
                                     apszStream[k], dMedian, dGate, dHighest, dCharged, dCharged / dGate));
        BOOST_CHECK_MESSAGE(dCharged >= 1.3 * dGate, strprintf("digest stream, %s: %.4f", apszStream[k], dGate));
    }
    for (int k = 0; k < 3; k++) {
        double dMedian, dGate, dHighest;
        fnRow(vCode[k], dMedian, dGate, dHighest);
        const double dPasses = aCode[k].sv == SIGVERSION_BASE ? LEGACY_SCRIPT_CODE_PASSES : WITNESS_SCRIPT_CODE_PASSES;
        BOOST_TEST_MESSAGE(strprintf("check units weights: script code, %s: %.4f units a byte (median run), %.4f "
                                     "(second highest), %.4f (highest); charged %.4f, %.2fx the second highest",
                                     aCode[k].pszName, dMedian, dGate, dHighest, dPasses * dCharged,
                                     dPasses * dCharged / dGate));
        BOOST_CHECK_MESSAGE(dPasses * dCharged >= 1.3 * dGate, strprintf("script code, %s: %.4f", aCode[k].pszName, dGate));
    }
}

// Real blocks, ConnectBlock timed through TestBlockValidity on one thread (ConnectMs: 3 runs, each on its own copy of the
// txs, the fastest reported), with the count's own time. "before": the block the count without hash ops and signed bytes allows, connected below the switch
// (where no count applies; its time is the same); "after": the block this count allows, connected at the switch. Every
// block fills the weight or the count.
BOOST_AUTO_TEST_CASE(check_units_real_blocks, *boost::unit_test::disabled())
{
    const int RUNS = 3;
    const uint64_t WEIGHT = MAX_BLOCK_WEIGHT - 4000;
    const CKey key = CuKey(9100);
    const CPubKey pub = key.GetPubKey();
    double dWorstAfter = 0, dVerifyOnly = 0;
    std::string strWorstAfter, strImpl;
    BOOST_REQUIRE_MESSAGE(BcShaImplementationOk(strImpl), "CSHA256 runs " + strImpl);
    BcLiveUnit unit;   // a SHA-256 sample before each row; the bar carried by the samples so far
    const auto fnRow = [&](const std::string& strRow, bool fAfter, const std::vector<CMutableTransaction>& vtx,
                           const std::string& strExpect) -> double {
        unit.Sample();
        uint64_t nUnits = 0, nUnitsChecks = 0;
        size_t nInputs = 0;
        for (const CMutableTransaction& tx : vtx) {
            nUnits += CountFor(CTransaction(tx), true);
            nUnitsChecks += CountFor(CTransaction(tx), false);
            nInputs += tx.vin.size();
        }
        SetSwitchForNextBlock(fAfter);
        const CBlock block = NextBlock(vtx);
        std::string strVerdict;
        const double d = ConnectMs(vtx, RUNS, strVerdict);
        // The count's own time over the block's txs (as ConnectBlock counts: no parts, so an over-cap tx stops early)
        double dCount = 1e18;
        std::vector<CTransactionRef> vRef;
        for (const CMutableTransaction& tx : vtx)
            vRef.push_back(MakeTransactionRef(tx));
        for (int r = 0; r < RUNS; r++) {
            LOCK(cs_main);
            CCoinsViewCache view(pcoinsTip.get());
            for (const CTransactionRef& ptx : vRef)
                for (const CTxIn& in : ptx->vin)
                    view.AccessCoin(in.prevout);
            const auto t0 = std::chrono::steady_clock::now();
            uint64_t nSum = 0;
            for (const CTransactionRef& ptx : vRef)
                nSum += GetTxCheckUnits(*ptx, view, BLOCK_FLAGS);
            dCount = std::min(dCount,
                              std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count());
            BOOST_REQUIRE(nSum > 0 || nUnits == 0);
        }
        BOOST_TEST_MESSAGE(strprintf("check units real blocks: %s, %s: %u txs, %u inputs, weight %u, %s checks "
                                     "(signature operations alone %s): %s, %.1f ms (the count %.1f ms), %.2fx the bar "
                                     "(%.0f ms here), %.2fx this run's verify-only block", strRow,
                                     fAfter ? "after" : "before", vtx.size(), nInputs, GetBlockWeight(block),
                                     FormatCheckUnits(nUnits), FormatCheckUnits(nUnitsChecks), strVerdict, d, dCount,
                                     d / unit.BarMs(), unit.BarMs(), dVerifyOnly > 0 ? d / dVerifyOnly : 1.0));
        BOOST_CHECK_MESSAGE(strVerdict == strExpect, strRow + ": " + strVerdict);
        BOOST_CHECK(GetBlockWeight(block) <= MAX_BLOCK_WEIGHT);
        if (fAfter && strVerdict == "valid" && d > dWorstAfter) {
            dWorstAfter = d;
            strWorstAfter = strRow;
        }
        return d;
    };
    uint64_t nUnits = 0, nWeight = 0;
    unsigned int nInputs = 0;
    const auto fnNoIn = [](CTxIn&) {};
    const auto fnJunkSig = [](CTxIn& in) { in.scriptSig = CScript() << FullJunkSig(); };

    // The verify-only block (the bar): the cap's checks of failing full-size signatures on small witness scripts
    {
        const CScript s = ChecksScript(pub, 66, 237);
        const CScript spk = GetScriptForWitness(s);
        const auto fnWit = [&](CTxIn& in) { in.scriptWitness.stack = {FullJunkSig(), Bytes(s.begin(), s.end())}; };
        dVerifyOnly = fnRow("the verify-only block: 66 checks an input on 237-byte witness scripts", true,
                            FillWith(spk, fnWit, 90, true, MAX_BLOCK_CHECK_UNITS, WEIGHT, nUnits, nWeight, nInputs),
                            "valid");
    }

    // Bursts of 100 hash ops on a 520-byte element, the element and program in coins funded earlier
    for (opcodetype h : HASH_OPS) {
        const CScript s = BurstScript(h, 100);
        const std::string strRow = std::string("a burst block of 100 ") + GetOpName(h);
        fnRow(strRow, false, FillWith(s, fnNoIn, 1800, false, MAX_BLOCK_CHECK_UNITS, WEIGHT, nUnits, nWeight, nInputs),
              "valid");
        fnRow(strRow, true, FillWith(s, fnNoIn, 1800, true, MAX_BLOCK_CHECK_UNITS, WEIGHT, nUnits, nWeight, nInputs),
              "valid");
    }

    // Legacy digest bytes: checks of junk signatures, each its own script code (CODESEPARATOR), in inputs of 66, the
    // digest padded to a stripped size of nStrippedTarget
    const auto fnSepScript = [&](unsigned int n) {
        CScript s;
        for (unsigned int i = 0; i < n; i++)
            s << PubBytes(pub) << OP_CHECKSIG << OP_DROP << OP_CODESEPARATOR;
        s << OP_1;
        return s;
    };
    const auto fnSepTx = [&](unsigned int nChecks, uint64_t nStrippedTarget) {
        CMutableTransaction tx;
        unsigned int nLeft = nChecks;
        while (nLeft > 0) {
            const unsigned int n = std::min(nLeft, 66u);
            tx.vin.emplace_back(AddCoinFor(fnSepScript(n)));
            for (unsigned int i = 0; i < n; i++)
                tx.vin.back().scriptSig << FullJunkSig();
            nLeft -= n;
        }
        const uint64_t nStripped =
            ::GetSerializeSize(tx, SER_NETWORK, PROTOCOL_VERSION | SERIALIZE_TRANSACTION_NO_WITNESS);
        PadDigestTo(tx, LegacySignatureDigestSize(CTransaction(tx)) + (nStrippedTarget - nStripped - 10));
        return tx;
    };
    // The most checks a tx padded to nStrippedTarget takes within the per-tx cap
    const auto fnMostChecks = [&](uint64_t nStrippedTarget) {
        unsigned int k = 1;
        while (CountFor(CTransaction(fnSepTx(k + 10, nStrippedTarget)), true) <= MAX_TX_CHECK_UNITS)
            k += 10;
        while (CountFor(CTransaction(fnSepTx(k + 1, nStrippedTarget)), true) <= MAX_TX_CHECK_UNITS)
            k++;
        return k;
    };
    {
        const uint64_t nTarget = WEIGHT / WITNESS_SCALE_FACTOR;
        const CMutableTransaction tSep = fnSepTx(MAX_TX_LEGACY_SIGOPS, nTarget);
        fnRow("the 2,500-CODESEPARATOR tx", false, {tSep}, "valid");
        fnRow("the 2,500-CODESEPARATOR tx", true, {tSep}, "bad-txns-sigchecks");
        const unsigned int n = fnMostChecks(nTarget);
        fnRow(strprintf("a 1 MB legacy tx of %u checks", n), true, {fnSepTx(n, nTarget)}, "valid");
        std::vector<CMutableTransaction> vtx;
        for (int t = 0; t < 5; t++)
            vtx.push_back(fnSepTx(fnMostChecks(nTarget / 5), nTarget / 5));
        fnRow("five legacy txs whose digest bytes fill the count", true, vtx, "valid");
    }

    // 10 KB script codes, 65 checks of one junk signature each (a valid key): witness, then legacy (before:
    // MAX_BLOCK_LEGACY_SIGOPS a block and MAX_TX_LEGACY_SIGOPS a tx)
    {
        const CScript s = ChecksScript(pub, 65, MAX_SCRIPT_SIZE);
        const CScript spk = GetScriptForWitness(s);
        const auto fnWit = [&](CTxIn& in) { in.scriptWitness.stack = {FullJunkSig(), Bytes(s.begin(), s.end())}; };
        fnRow("10 KB witness script codes", false,
              FillWith(spk, fnWit, 50, false, MAX_BLOCK_CHECK_UNITS, WEIGHT, nUnits, nWeight, nInputs), "valid");
        fnRow("10 KB witness script codes", true,
              FillWith(spk, fnWit, 25, true, MAX_BLOCK_CHECK_UNITS, WEIGHT, nUnits, nWeight, nInputs), "valid");
        fnRow("10 KB legacy script codes", false,
              FillWith(s, fnJunkSig, 38, false, MAX_BLOCK_CHECK_UNITS, WEIGHT, nUnits, nWeight, nInputs,
                       MAX_BLOCK_LEGACY_SIGOPS / 65), "valid");
        fnRow("10 KB legacy script codes", true,
              FillWith(s, fnJunkSig, 1, true, MAX_BLOCK_CHECK_UNITS, WEIGHT, nUnits, nWeight, nInputs), "valid");
    }

    // The free script-code bytes at their worst: MAX_BLOCK_LEGACY_SIGOPS legacy checks on 520-byte script codes
    // (one-byte pushes in a branch that never runs), the rest witness checks on 520-byte witness scripts
    {
        const CScript s = ChecksScript(pub, 66, 520);
        std::vector<CMutableTransaction> vtx = FillWith(s, fnJunkSig, 37, true, MAX_BLOCK_CHECK_UNITS, WEIGHT, nUnits,
                                                        nWeight, nInputs, MAX_BLOCK_LEGACY_SIGOPS / 66);
        const CScript spk = GetScriptForWitness(s);
        const auto fnWit = [&](CTxIn& in) { in.scriptWitness.stack = {FullJunkSig(), Bytes(s.begin(), s.end())}; };
        uint64_t nWitUnits = 0, nWitWeight = 0;
        unsigned int nWitIn = 0;
        const std::vector<CMutableTransaction> vWit = FillWith(spk, fnWit, 90, true, MAX_BLOCK_CHECK_UNITS - nUnits,
                                                               WEIGHT - nWeight, nWitUnits, nWitWeight, nWitIn);
        vtx.insert(vtx.end(), vWit.begin(), vWit.end());
        fnRow("the free script-code bytes at their worst", true, vtx, "valid");
    }

    // Stack ops (counted by nothing). As set: 201 OP_ROLLs at depth 998 of a 1,000-item stack a script, and 100 OP_PICK
    // OP_DROPs of a 520-byte item at depth 998, the items in the scriptSig. Then the program and its items in coins
    // funded earlier (an input of 41 bytes): the same ROLLs on 999 one-byte items, and the same PICKs on a 520-byte
    // item under 998 one-byte ones.
    {
        CScript sRoll, sPick, sigRoll, sigPick;
        for (int i = 0; i < 201; i++)
            sRoll << (int64_t)998 << OP_ROLL;
        for (int i = 0; i < 100; i++)
            sPick << (int64_t)998 << OP_PICK << OP_DROP;
        sigPick << Bytes(MAX_SCRIPT_ELEMENT_SIZE, 0x5a);
        for (int i = 0; i < 998; i++) {
            sigRoll << OP_1;
            sigPick << OP_1;
        }
        sigRoll << Bytes(MAX_SCRIPT_ELEMENT_SIZE, 0x5a);
        fnRow("a stack-op block: 201 OP_ROLLs a script on a 1,000-item stack, items in the scriptSig", true,
              FillWith(sRoll, [&](CTxIn& in) { in.scriptSig = sigRoll; }, 60, true, MAX_BLOCK_CHECK_UNITS, WEIGHT,
                       nUnits, nWeight, nInputs), "valid");
        fnRow("a stack-op block: 100 OP_PICK OP_DROPs of a 520-byte item a script, items in the scriptSig", true,
              FillWith(sPick, [&](CTxIn& in) { in.scriptSig = sigPick; }, 60, true, MAX_BLOCK_CHECK_UNITS, WEIGHT,
                       nUnits, nWeight, nInputs), "valid");
        CScript cRoll, cPick;
        for (int i = 0; i < 999; i++)
            cRoll << OP_1;
        cRoll.insert(cRoll.end(), sRoll.begin(), sRoll.end());
        cPick << Bytes(MAX_SCRIPT_ELEMENT_SIZE, 0x5a);
        for (int i = 0; i < 998; i++)
            cPick << OP_1;
        cPick.insert(cPick.end(), sPick.begin(), sPick.end());
        BOOST_REQUIRE(cRoll.size() <= MAX_SCRIPT_SIZE && cPick.size() <= MAX_SCRIPT_SIZE);
        fnRow("a stack-op block: 201 OP_ROLLs a script on a 1,000-item stack, program and items in the coin", true,
              FillWith(cRoll, fnNoIn, 2500, true, MAX_BLOCK_CHECK_UNITS, WEIGHT, nUnits, nWeight, nInputs), "valid");
        fnRow("a stack-op block: 100 OP_PICK OP_DROPs of a 520-byte item a script, program and items in the coin", true,
              FillWith(cPick, fnNoIn, 2500, true, MAX_BLOCK_CHECK_UNITS, WEIGHT, nUnits, nWeight, nInputs), "valid");
    }

    // Script walks (counted by nothing), the program in coins funded earlier: 10 KB of one-byte pushes in a branch that
    // never runs; the same inside 100 nested OP_IFs (each op reads the whole condition stack)
    {
        CScript cDead, cNested;
        cDead << OP_0 << OP_IF;
        while (cDead.size() + 2 < MAX_SCRIPT_SIZE)
            cDead << OP_1;
        cDead << OP_ENDIF << OP_1;
        cNested << OP_0;
        for (int i = 0; i < 100; i++)
            cNested << OP_IF;
        while (cNested.size() + 101 < MAX_SCRIPT_SIZE)
            cNested << OP_1;
        for (int i = 0; i < 100; i++)
            cNested << OP_ENDIF;
        cNested << OP_1;
        BOOST_REQUIRE(cDead.size() <= MAX_SCRIPT_SIZE && cNested.size() <= MAX_SCRIPT_SIZE);
        fnRow("a script-walk block: 10 KB of one-byte pushes in a branch that never runs, program in the coin", true,
              FillWith(cDead, fnNoIn, 2500, true, MAX_BLOCK_CHECK_UNITS, WEIGHT, nUnits, nWeight, nInputs), "valid");
        fnRow("a script-walk block: the same inside 100 nested OP_IFs, program in the coin", true,
              FillWith(cNested, fnNoIn, 2500, true, MAX_BLOCK_CHECK_UNITS, WEIGHT, nUnits, nWeight, nInputs), "valid");
    }
    BOOST_TEST_MESSAGE(strprintf("check units real blocks: the valid block that took longest after: %s, %.1f ms, %.2fx "
                                 "the bar (%.0f ms here); %s", strWorstAfter, dWorstAfter, dWorstAfter / unit.BarMs(),
                                 unit.BarMs(), unit.Describe()));
}

// The op sweep's blocks (off by default; run by name): each program of OpPrograms in coins funded earlier, an input of
// 41 bytes, as many as the block's weight takes; ConnectBlock on one thread, the fastest of 3, against the verify-only
// block of the same process; then the floor (coins of OP_1). Each row's coins are spent from the UTXO set after it.
BOOST_AUTO_TEST_CASE(check_units_op_blocks, *boost::unit_test::disabled())
{
    const int RUNS = 3;
    const uint64_t WEIGHT = MAX_BLOCK_WEIGHT - 4000;
    const CKey key = CuKey(9200);
    const CPubKey pub = key.GetPubKey();
    uint64_t nUnits = 0, nWeight = 0;
    unsigned int nInputs = 0;
    double dBar = 0, dWorst = 0;
    std::string strWorst, strImpl;
    BOOST_REQUIRE_MESSAGE(BcShaImplementationOk(strImpl), "CSHA256 runs " + strImpl);
    BcLiveUnit unit;   // a SHA-256 sample before each row; the bar carried by the samples so far
    const auto fnRow = [&](const std::string& strRow, const std::vector<CMutableTransaction>& vtx, size_t nProg) {
        unit.Sample();
        size_t nIn = 0;
        uint64_t nU = 0;
        for (const CMutableTransaction& tx : vtx) {
            nIn += tx.vin.size();
            nU += CountFor(CTransaction(tx), true);
        }
        SetSwitchForNextBlock(true);
        const CBlock block = NextBlock(vtx);
        std::string strVerdict;
        const double d = ConnectMs(vtx, RUNS, strVerdict);
        BOOST_TEST_MESSAGE(strprintf("check units op blocks: %s: %u txs, %u inputs, program %u B, weight %u, %s checks: "
                                     "%s, %.1f ms, %.2fx the bar (%.0f ms here), %.2fx this run's verify-only "
                                     "block", strRow, vtx.size(), nIn, nProg, GetBlockWeight(block),
                                     FormatCheckUnits(nU), strVerdict, d, d / unit.BarMs(), unit.BarMs(),
                                     dBar > 0 ? d / dBar : 1.0));
        BOOST_CHECK_MESSAGE(strVerdict == "valid", strRow + ": " + strVerdict);
        {
            LOCK(cs_main);
            for (const CMutableTransaction& tx : vtx)
                for (const CTxIn& in : tx.vin)
                    pcoinsTip->SpendCoin(in.prevout);
        }
        return d;
    };
    {
        const CScript s = ChecksScript(pub, 66, 237);
        const CScript spk = GetScriptForWitness(s);
        const auto fnWit = [&](CTxIn& in) { in.scriptWitness.stack = {FullJunkSig(), Bytes(s.begin(), s.end())}; };
        dBar = fnRow("the verify-only block: 66 checks an input on 237-byte witness scripts",
                     FillWith(spk, fnWit, 90, true, MAX_BLOCK_CHECK_UNITS, WEIGHT, nUnits, nWeight, nInputs), s.size());
    }
    const auto fnNoIn = [](CTxIn&) {};
    const CScript floor = CScript() << OP_1;
    fnRow("the floor: coins of OP_1", FillWith(floor, fnNoIn, 2500, true, MAX_BLOCK_CHECK_UNITS, WEIGHT, nUnits,
                                               nWeight, nInputs), floor.size());
    for (const OpProgram& op : OpPrograms()) {
        BOOST_REQUIRE_MESSAGE(RunProgram(op.prog) && RunProgram(op.base), op.strName);
        const double d = fnRow(op.strName, FillWith(op.prog, fnNoIn, 2500, true, MAX_BLOCK_CHECK_UNITS, WEIGHT, nUnits,
                                                    nWeight, nInputs), op.prog.size());
        if (d > dWorst) {
            dWorst = d;
            strWorst = op.strName;
        }
    }
    BOOST_TEST_MESSAGE(strprintf("check units op blocks: the longest: %s, %.1f ms, %.2fx the bar (%.2fx this run's "
                                 "verify-only block); %s", strWorst, dWorst, dWorst / unit.BarMs(), dWorst / dBar,
                                 unit.Describe()));
    // Programs of a given size at their worst (the work a free allowance of that size on the spent script would let
    // through): one-byte items copied, numbers pushed or changed, and one-byte pushes, each filling nSize bytes
    for (size_t nSize : {35, 57, 67, 105, 201}) {
        const auto fnFill = [nSize](const CScript& S, opcodetype op) {
            CScript p = S;
            while (p.size() < nSize)
                p << op;
            return p;
        };
        const CScript a1 = CScript() << OP_1, a3 = CScript() << OP_1 << OP_1 << OP_1,
                      a4 = CScript() << OP_1 << OP_1 << OP_1 << OP_1,
                      a6 = CScript() << OP_1 << OP_1 << OP_1 << OP_1 << OP_1 << OP_1, a16 = CScript() << OP_16;
        const std::pair<std::string, CScript> aProg[] = {
            {"OP_3DUP of one-byte items", fnFill(a3, OP_3DUP)}, {"OP_2OVER of one-byte items", fnFill(a4, OP_2OVER)},
            {"OP_2ROT of one-byte items", fnFill(a6, OP_2ROT)}, {"OP_DUP of a one-byte item", fnFill(a1, OP_DUP)},
            {"OP_DEPTH", fnFill(a1, OP_DEPTH)},                 {"OP_1ADD", fnFill(a16, OP_1ADD)},
            {"one-byte pushes", fnFill(a1, OP_1)},
        };
        for (const auto& pr : aProg) {
            BOOST_REQUIRE_MESSAGE(pr.second.size() == nSize && RunProgram(pr.second), pr.first);
            fnRow(strprintf("a %u-byte program: %s", nSize, pr.first),
                  FillWith(pr.second, fnNoIn, 2500, true, MAX_BLOCK_CHECK_UNITS, WEIGHT, nUnits, nWeight, nInputs),
                  pr.second.size());
        }
    }
    // A witness script of 3,600 bytes and a scriptSig of 1,650 (the largest standard ones), each at its worst with
    // the ops no weight would count: OP_OVERs of one-byte items, then for the scriptSig 600 one-byte pushes run (a
    // witness script must leave one item, so it drops its copies with OP_2DROP), the rest one-byte pushes in a branch
    // that never runs
    const auto fnMix = [](size_t nSize, bool fWitness) {
        CScript p = CScript() << OP_1 << OP_1;
        for (int i = 0; i < (fWitness ? 131 : 198); i++)
            p << OP_OVER;
        for (int i = 0; i < (fWitness ? 66 : 0); i++)
            p << OP_2DROP;
        for (int i = 0; i < (fWitness ? 0 : 600); i++)
            p << OP_1;
        p << OP_0 << OP_IF;
        while (p.size() + 1 < nSize)
            p << OP_1;
        p << OP_ENDIF;
        return p;
    };
    {
        const CScript w = fnMix(MAX_STANDARD_P2WSH_SCRIPT_SIZE, true);
        BOOST_REQUIRE(w.size() == MAX_STANDARD_P2WSH_SCRIPT_SIZE && RunProgram(w));
        const auto fnWit = [&](CTxIn& in) { in.scriptWitness.stack = {Bytes(w.begin(), w.end())}; };
        fnRow("a 3,600-byte witness script: OP_OVERs and OP_2DROPs, pushes not run",
              FillWith(GetScriptForWitness(w), fnWit, 500, true, MAX_BLOCK_CHECK_UNITS, WEIGHT, nUnits, nWeight,
                       nInputs), w.size());
        const CScript ss = fnMix(1650, false);
        BOOST_REQUIRE(ss.size() == 1650 && RunProgram(ss));
        fnRow("a 1,650-byte scriptSig: OP_OVERs, pushes run and not run",
              FillWith(CScript() << OP_1, [&](CTxIn& in) { in.scriptSig = ss; }, 500, true, MAX_BLOCK_CHECK_UNITS,
                       WEIGHT, nUnits, nWeight, nInputs), ss.size());
    }
}

// The op sweep's weights (off by default; run by name), as the hash weights are measured: per run, what each program
// adds over its base (EvalScript on an empty stack, the stack freed), an op or a byte, as the ratio of the means to
// BC_VERIFY_MEAN_NS and of the 99th percentiles to BC_VERIFY_P99_NS (FbVerifyStrict's before the library swap), each
// times the run's factor from a SHA-256 sample (test/block_cost_unit.h; each run's own FbVerifyStrict is recorded),
// the larger counted; over 20 runs, the median, the second highest and the highest, and the weight at 1.15 x the
// second highest.
BOOST_AUTO_TEST_CASE(check_units_op_weights, *boost::unit_test::disabled())
{
    const int RUNS = 20, SAMPLES = 300;
    const CKey key = CuKey(9201);
    const CPubKey pub = key.GetPubKey();
    const uint256 hash = Hash(BEGIN(RUNS), END(RUNS));
    Bytes vchSig;
    BOOST_REQUIRE(key.Sign(hash, vchSig));
    bool fOk = true;
    const std::vector<OpProgram> vProg = OpPrograms();
    for (const OpProgram& op : vProg)
        BOOST_REQUIRE_MESSAGE(RunProgram(op.prog) && RunProgram(op.base), op.strName);
    const auto fnMean = [](const std::vector<double>& v) {
        return std::accumulate(v.begin(), v.end(), 0.0) / v.size();
    };
    std::vector<std::vector<double>> vUnits(vProg.size()), vNs(vProg.size());
    std::string strImpl;
    BOOST_REQUIRE_MESSAGE(BcShaImplementationOk(strImpl), "CSHA256 runs " + strImpl);
    BcLiveUnit unit;
    for (int nRun = 0; nRun < RUNS; nRun++) {
        const double dFactor = BcLiveUnit::FactorOf(unit.Sample());
        const std::vector<double> vV = TimesNs(2000, [&]() { fOk = FbVerifyStrict(pub, hash, vchSig) && fOk; });
        const double dVm = BC_VERIFY_MEAN_NS * dFactor / CHECK_UNITS;   // ns a unit
        const double dVp = BC_VERIFY_P99_NS * dFactor / CHECK_UNITS;
        for (size_t k = 0; k < vProg.size(); k++) {
            const std::vector<double> tP = TimesNs(SAMPLES, [&]() { fOk = RunProgram(vProg[k].prog) && fOk; });
            const std::vector<double> tB = TimesNs(SAMPLES, [&]() { fOk = RunProgram(vProg[k].base) && fOk; });
            const double dMean = (fnMean(tP) - fnMean(tB)) / vProg[k].dPer;
            const double dP99 = (P99(tP) - P99(tB)) / vProg[k].dPer;
            vUnits[k].push_back(std::max(dMean / dVm, dP99 / dVp));
            vNs[k].push_back(dMean);
        }
        BOOST_TEST_MESSAGE(strprintf("check units op weights, run %d: factor %.3f; FbVerifyStrict mean %.0f ns (%.2fx "
                                     "the carried)", nRun + 1, dFactor, fnMean(vV), fnMean(vV) / (dVm * CHECK_UNITS)));
    }
    BOOST_CHECK(fOk);
    BOOST_TEST_MESSAGE("check units op weights: " + unit.Describe());
    for (size_t k = 0; k < vProg.size(); k++) {
        std::sort(vUnits[k].begin(), vUnits[k].end());
        std::sort(vNs[k].begin(), vNs[k].end());
        const double dSecond = vUnits[k][RUNS - 2];
        BOOST_TEST_MESSAGE(strprintf("check units op weights: %s, per %s: %.1f ns on the median run; units %.4f median, "
                                     "%.4f second highest, %.4f highest; 1.15x the second highest %.4f",
                                     vProg[k].strName, vProg[k].fBytes ? "byte" : "op", vNs[k][RUNS / 2],
                                     vUnits[k][RUNS / 2], dSecond, vUnits[k][RUNS - 1], 1.15 * dSecond));
    }
}

BOOST_AUTO_TEST_SUITE_END()
