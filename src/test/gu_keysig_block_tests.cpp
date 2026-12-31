// Copyright (c) 2026 The FreeBank developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// testing (2026-12-24): GU1-KEYSIG in blocks, the operator's decision D-2026-12-24-1 (an addition to D-2026-12-23-4).
// From the gold and USD switch a newly named token key signs too: CREATE_V2's freeze key (when named), ROTATE_ISSUER's
// new key, ROTATE_FREEZE's new key (not a removal), each over IssuedSigHash with every signature left out of it.
//
// The integration gate test/integration/gu_keysig_roundtrip.sh sends wallet-built ops with the new key's signature
// stripped, or replaced by the old key's, to the mempool (sendrawtransaction); the harness can't mine a given tx into a
// block, so this file does the block half: the same doctoring, mined through the node's own entry point
// (ProcessNewBlock -> CheckBlock -> ConnectBlock, as order_permutation_tests does), each verdict read from BlockChecked.
// For every op, each arm's shape verdict and block verdict are checked exactly (freebankd's strings, landed fb16b0f5): the
// new key's signature empty or 73 bytes (shape: bad-issued-rotate-new-sig / bad-issued-create-freeze-sig), the field cut
// off (format 7: bad-issued-*-payload), made by the wrong key (the token's current issuer key, its current freeze key, a
// stranger: well formed, so it passes the shape and connect refuses it); the correctly signed op connects (the control,
// so no refusal passes for a block that fails for another reason). A removal, and a CREATE_V2 naming no freeze key,
// connect with an empty field and are refused with anything in it. A pre-switch token (v1 CREATE below the switch)
// rotates only with the new key's signature; below the switch the new ops are refused whole (bad-issued-op-not-yet).
//
// The payloads are written field by field (not through the payload structs), the new signature as the last field
// (format 8, freebankd's layout: "each the last field"), so this file also builds without the fix (master f6b97b02),
// where it fails: a format-8 payload doesn't decode there (bad-issued-*-payload), and the controls don't connect.

#include <chainparams.h>
#include <coins.h>
#include <consensus/validation.h>
#include <issued.h>
#include <key.h>
#include <miner.h>
#include <streams.h>
#include <test/sidechain_test_util.h>
#include <test/sidedb_test_access.h>
#include <test/test_bitcoin.h>
#include <units.h>
#include <util.h>
#include <validation.h>

#include <boost/test/unit_test.hpp>

#include <functional>

using namespace sidechain_test;

BOOST_FIXTURE_TEST_SUITE(gu_keysig_block_tests, TestChain100Setup)

namespace {

typedef std::vector<unsigned char> Bytes;

Bytes Pub(const CKey& k) { return ToByteVector(k.GetPubKey()); }

/** The switch and the creation fee for one test, put back however it ends. */
struct KeysigScope {
    const int nNativeBefore;
    explicit KeysigScope(int nSwitch) : nNativeBefore(Params().GetConsensus().nNativeTokenHeight)
    {
        UpdateNativeTokenHeight(nSwitch);
        UpdateCreateFeeForTest(0);   // no creation burn here (issued_tests does the same)
    }
    ~KeysigScope()
    {
        UpdateNativeTokenHeight(nNativeBefore);
        UpdateCreateFeeForTest(Consensus::GramParams().nCreateFeeSats);
    }
};

struct KeysigChain {
    RegtestFamilyScope family;
    SideDBScope sideDBs;
    BlockCheckedRecorder checked;
    const CScript scriptCoinbase = CScript() << OP_TRUE;
    int nFund = 9700;

    /** One block on the tip with tx; "" = connected (and it is the tip), else the block's reject reason. */
    std::string Mine(const CMutableTransaction& mtx)
    {
        const std::shared_ptr<const CBlock> pblock = BlockWithTx(MakeTransactionRef(mtx), scriptCoinbase);
        ProcessBlockWithoutMainchain(pblock);
        const std::string r = checked.Reason(pblock->GetHash());
        if (r.empty())
            BOOST_REQUIRE(TipForTest()->GetBlockHash() == pblock->GetHash());
        else
            BOOST_REQUIRE(TipForTest()->GetBlockHash() == pblock->hashPrevBlock);
        return r;
    }

    /** A token op spending a fresh OP_TRUE coin (fee only; no annex). */
    CMutableTransaction TokenTx(uint8_t nOp)
    {
        CMutableTransaction mtx;
        mtx.nVersion = TRANSACTION_TOKEN_VERSION;
        mtx.nIssuedOp = nOp;
        mtx.vin.push_back(CTxIn(FundCoinForTest(nFund++, 1 * COIN)));
        mtx.vout.emplace_back(ISSUED_COIN_VALUE, CScript() << OP_TRUE);
        return mtx;
    }

    bool Token(const uint256& token, CIssuedToken& rec)
    {
        CUnitsView units(punitsdb.get());
        return units.Get(IssuedTokenKey(token), rec);
    }
};

template <typename... Fields>
Bytes Ser(const Fields&... fields)
{
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    (void)std::initializer_list<int>{(ss << fields, 0)...};
    return Bytes(ss.begin(), ss.end());
}

/** How the new key's field is filled after the op is signed: the new key's own signature, empty, a well-formed
 *  signature by another key (over the same hash), 73 bytes (one over the shape's bound), or no field at all (format 7). */
enum class NewSig { OWN, NONE, BY, LONG, CUT };

/** PAYLOAD (every field before the new one) with the new key's field appended as MODE says. */
Bytes WithNewSig(Bytes payload, NewSig mode, const uint256& hash, const CKey* pOwn, const CKey* pBy)
{
    if (mode == NewSig::CUT)
        return payload;
    Bytes sig;
    if (mode == NewSig::OWN)
        BOOST_REQUIRE(pOwn && pOwn->Sign(hash, sig));
    else if (mode == NewSig::BY)
        BOOST_REQUIRE(pBy && pBy->Sign(hash, sig));
    else if (mode == NewSig::LONG)
        sig.assign(73, 0x30);
    const Bytes tail = Ser(sig);
    payload.insert(payload.end(), tail.begin(), tail.end());
    return payload;
}

/** ROTATE_ISSUER: tokenID, new key, issuer sig, new key's sig. */
CMutableTransaction RotateIssuer(KeysigChain& c, const uint256& token, const CKey& issuer, const CKey& keyNew,
                                 NewSig mode, const CKey* pBy = nullptr)
{
    CMutableTransaction m = c.TokenTx(ISSUED_OP_ROTATE_ISSUER);
    const Bytes vchNew = Pub(keyNew);
    m.vchIssuedPayload = Ser(token, vchNew, Bytes(), Bytes());
    const uint256 hash = IssuedSigHash(CTransaction(m));
    Bytes sigIssuer;
    BOOST_REQUIRE(issuer.Sign(hash, sigIssuer));
    m.vchIssuedPayload = WithNewSig(Ser(token, vchNew, sigIssuer), mode, hash, &keyNew, pBy);
    return m;
}

/** ROTATE_FREEZE: tokenID, new key (empty: a removal), issuer sig, freeze sig, new key's sig. */
CMutableTransaction RotateFreeze(KeysigChain& c, const uint256& token, const CKey& issuer, const CKey& freezer,
                                 const CKey* pNew, NewSig mode, const CKey* pBy = nullptr)
{
    CMutableTransaction m = c.TokenTx(ISSUED_OP_ROTATE_FREEZE);
    const Bytes vchNew = pNew ? Pub(*pNew) : Bytes();
    m.vchIssuedPayload = Ser(token, vchNew, Bytes(), Bytes(), Bytes());
    const uint256 hash = IssuedSigHash(CTransaction(m));
    Bytes sigIssuer, sigFreeze;
    BOOST_REQUIRE(issuer.Sign(hash, sigIssuer));
    BOOST_REQUIRE(freezer.Sign(hash, sigFreeze));
    m.vchIssuedPayload = WithNewSig(Ser(token, vchNew, sigIssuer, sigFreeze), mode, hash, pNew, pBy);
    return m;
}

/** CREATE_V2 of a gold token backed off FreeBank, with an optional freeze key; its fields in order, the freeze key's
 *  signature last. */
CMutableTransaction CreateV2(KeysigChain& c, const std::string& strTicker, const CKey& issuer, const CKey* pFreeze,
                             NewSig mode, const CKey* pBy = nullptr)
{
    CMutableTransaction m = c.TokenTx(ISSUED_OP_CREATE_V2);
    const Bytes vchFreeze = pFreeze ? Pub(*pFreeze) : Bytes();
    auto fields = [&](const Bytes& sigIssuer) {
        return Ser(ISSUED_CREATE_V2_VERSION, ISSUED_KIND_GOLD_MG, strTicker, std::string(), uint8_t(0), Pub(issuer),
                   vchFreeze, ISSUED_BACKING_OFFCHAIN, Bytes(), Bytes(), std::string("Vault 3, Kelso"),
                   ISSUED_BURN_OFFCHAIN, IssuedBurnMinFloor(ISSUED_KIND_GOLD_MG), std::string("gu-keysig"), uint32_t(0),
                   sigIssuer);
    };
    m.vchIssuedPayload = WithNewSig(fields(Bytes()), NewSig::NONE, uint256(), nullptr, nullptr);
    const uint256 hash = IssuedSigHash(CTransaction(m));
    Bytes sigIssuer;
    BOOST_REQUIRE(issuer.Sign(hash, sigIssuer));
    m.vchIssuedPayload = WithNewSig(fields(sigIssuer), mode, hash, pFreeze, pBy);
    return m;
}

/** A v1 CREATE (unchanged by D-2026-12-24-1: the payload struct is the shipped one), USD cents on Ethereum. */
CMutableTransaction CreateV1(KeysigChain& c, const CKey& issuer, const CKey& freezer)
{
    CMutableTransaction m = c.TokenTx(ISSUED_OP_CREATE);
    IssuedCreate x;
    x.nKind = ISSUED_KIND_USD_CENTS;
    x.strTicker = "KSVONE";
    x.vchIssuerKey = Pub(issuer);
    x.vchFreezeKey = Pub(freezer);
    x.vchBackingContract = Bytes(20, 0xaa);
    x.vchBackingAddress = Bytes(20, 0xb5);
    x.strUpstream = "gu-keysig";
    m.vchIssuedPayload = Ser(x);
    BOOST_REQUIRE(issuer.Sign(IssuedSigHash(CTransaction(m)), x.vchIssuerSig));
    m.vchIssuedPayload = Ser(x);
    return m;
}

const std::string NEW_SIG = "bad-issued-rotate-new-sig";
const std::string FREEZE_SIG = "bad-issued-create-freeze-sig";
const std::string ROTATE_PAYLOAD = "bad-issued-rotate-payload";
const std::string CREATE_PAYLOAD = "bad-issued-create-payload";

std::string Said(const std::string& r, const char* strOk) { return r.empty() ? std::string(strOk) : r; }

/** One arm: the shape check's verdict (CheckIssuedShape, which CheckTransaction runs for the mempool and CheckBlock
 *  alike) and the block's, each exactly. A wrong key's signature must pass the shape (it is well formed) so its
 *  refusal is connect's. */
void Arm(KeysigChain& c, const std::string& strWhat, const CMutableTransaction& m, const std::string& strShape,
         const std::string& strBlock)
{
    std::string r;
    CheckIssuedShape(CTransaction(m), r);
    BOOST_CHECK_MESSAGE(r == strShape, strWhat + ": the shape check: want " + Said(strShape, "passes") + ", got " +
                                           Said(r, "passes"));
    r = c.Mine(m);
    BOOST_CHECK_MESSAGE(r == strBlock, strWhat + ": the block: want " + Said(strBlock, "connected") + ", got " +
                                           Said(r, "connected"));
}

/** Every wrong form of a rotation's new-key signature refuses the block and leaves the token's keys; then the correctly
 *  signed rotation connects. fnRot(mode, pBy) builds the op. */
void RotationArms(KeysigChain& c, const std::string& strWhat, const uint256& token,
                  const std::function<CMutableTransaction(NewSig, const CKey*)>& fnRot,
                  const std::vector<std::pair<std::string, const CKey*>>& vWrong)
{
    CIssuedToken before, after;
    BOOST_REQUIRE(c.Token(token, before));
    Arm(c, strWhat + ", the new key's signature empty", fnRot(NewSig::NONE, nullptr), NEW_SIG, NEW_SIG);
    Arm(c, strWhat + ", the new key's field 73 bytes", fnRot(NewSig::LONG, nullptr), NEW_SIG, NEW_SIG);
    Arm(c, strWhat + ", the new key's field cut off (format 7)", fnRot(NewSig::CUT, nullptr), ROTATE_PAYLOAD, ROTATE_PAYLOAD);
    for (const std::pair<std::string, const CKey*>& w : vWrong)
        Arm(c, strWhat + ", the new key's field signed by " + w.first, fnRot(NewSig::BY, w.second), "", NEW_SIG);
    BOOST_REQUIRE(c.Token(token, after));
    BOOST_CHECK_MESSAGE(after.vchIssuerKey == before.vchIssuerKey && after.vchFreezeKey == before.vchFreezeKey,
                        strWhat + ": a refused block changed the token's keys");
    Arm(c, strWhat + ", the control (signed by the new key)", fnRot(NewSig::OWN, nullptr), "", "");
}

} // namespace

// After the switch: CREATE_V2 with a freeze key, its issuer and freeze rotations, and the freeze key's removal.
BOOST_AUTO_TEST_CASE(gu_keysig_blocks_after_switch)
{
    KeysigChain c;
    KeysigScope scope(0);
    CKey issuer, issuer2, freezer, freezer2, stranger;
    for (CKey* k : {&issuer, &issuer2, &freezer, &freezer2, &stranger})
        k->MakeNewKey(true);

    // Leg 2: CREATE_V2 naming a freeze key, and one naming none.
    Arm(c, "CREATE_V2, the named freeze key's signature empty", CreateV2(c, "KSBNONE", issuer, &freezer, NewSig::NONE),
        FREEZE_SIG, FREEZE_SIG);
    Arm(c, "CREATE_V2, the freeze key's field 73 bytes", CreateV2(c, "KSBLONG", issuer, &freezer, NewSig::LONG),
        FREEZE_SIG, FREEZE_SIG);
    Arm(c, "CREATE_V2, the freeze key's field cut off (format 7)", CreateV2(c, "KSBCUT", issuer, &freezer, NewSig::CUT),
        CREATE_PAYLOAD, CREATE_PAYLOAD);
    Arm(c, "CREATE_V2, the freeze key's field signed by the issuer key",
        CreateV2(c, "KSBISS", issuer, &freezer, NewSig::BY, &issuer), "", FREEZE_SIG);
    Arm(c, "CREATE_V2, the freeze key's field signed by a stranger",
        CreateV2(c, "KSBSTR", issuer, &freezer, NewSig::BY, &stranger), "", FREEZE_SIG);
    Arm(c, "CREATE_V2 naming no freeze key, with a signature in the field",
        CreateV2(c, "KSBSTRAY", issuer, nullptr, NewSig::BY, &stranger), FREEZE_SIG, FREEZE_SIG);
    Arm(c, "CREATE_V2 naming no freeze key, the field cut off (format 7)",
        CreateV2(c, "KSBNOCUT", issuer, nullptr, NewSig::CUT), CREATE_PAYLOAD, CREATE_PAYLOAD);
    const CMutableTransaction create = CreateV2(c, "KSBOK", issuer, &freezer, NewSig::OWN);
    const uint256 token = CTransaction(create).GetHash();
    Arm(c, "CREATE_V2, the control (signed by the named freeze key)", create, "", "");
    CIssuedToken rec;
    BOOST_REQUIRE(c.Token(token, rec));
    BOOST_CHECK(rec.vchFreezeKey == Pub(freezer));
    Arm(c, "CREATE_V2 naming no freeze key, the field empty (the control)",
        CreateV2(c, "KSBNOFRZ", issuer, nullptr, NewSig::NONE), "", "");

    // Leg 1: ROTATE_ISSUER.
    RotationArms(c, "ROTATE_ISSUER", token,
                 [&](NewSig m, const CKey* pBy) { return RotateIssuer(c, token, issuer, issuer2, m, pBy); },
                 {{"the current issuer key", &issuer}, {"the current freeze key", &freezer}, {"a stranger", &stranger}});
    BOOST_REQUIRE(c.Token(token, rec));
    BOOST_CHECK(rec.vchIssuerKey == Pub(issuer2));

    // Leg 1: ROTATE_FREEZE (signed by the new issuer key and the current freeze key).
    RotationArms(c, "ROTATE_FREEZE", token,
                 [&](NewSig m, const CKey* pBy) { return RotateFreeze(c, token, issuer2, freezer, &freezer2, m, pBy); },
                 {{"the current issuer key", &issuer2}, {"the current freeze key", &freezer}, {"a stranger", &stranger}});
    BOOST_REQUIRE(c.Token(token, rec));
    BOOST_CHECK(rec.vchFreezeKey == Pub(freezer2));

    // Leg 3: a removal names no key and carries no third signature; anything in the field is refused.
    Arm(c, "removal, a signature in the new key's field",
        RotateFreeze(c, token, issuer2, freezer2, nullptr, NewSig::BY, &stranger), NEW_SIG, NEW_SIG);
    Arm(c, "removal, 73 bytes in the new key's field",
        RotateFreeze(c, token, issuer2, freezer2, nullptr, NewSig::LONG), NEW_SIG, NEW_SIG);
    Arm(c, "removal, the field cut off (format 7)",
        RotateFreeze(c, token, issuer2, freezer2, nullptr, NewSig::CUT), ROTATE_PAYLOAD, ROTATE_PAYLOAD);
    Arm(c, "removal, the field empty (the control)", RotateFreeze(c, token, issuer2, freezer2, nullptr, NewSig::NONE),
        "", "");
    BOOST_REQUIRE(c.Token(token, rec));
    BOOST_CHECK(rec.vchFreezeKey.empty());
}

// Leg 4: a token made by a v1 CREATE below the switch rotates from the switch only with the new key's signature.
BOOST_AUTO_TEST_CASE(gu_keysig_blocks_pre_switch_token)
{
    KeysigChain c;
    KeysigScope scope(2);   // block 1 is below the switch, block 2 on
    CKey issuer, issuer2, freezer, freezer2, stranger;
    for (CKey* k : {&issuer, &issuer2, &freezer, &freezer2, &stranger})
        k->MakeNewKey(true);
    const CMutableTransaction create = CreateV1(c, issuer, freezer);
    const uint256 token = CTransaction(create).GetHash();
    BOOST_REQUIRE_EQUAL(TipForTest()->nHeight, 0);
    // Below the switch the new ops are refused whole, however well signed (D-2026-12-23-4; the shape check has no
    // height, so they pass it).
    const std::string NOT_YET = "bad-issued-op-not-yet";
    Arm(c, "below the switch, a CREATE_V2 signed by its freeze key", CreateV2(c, "KSBEARLY", issuer, &freezer, NewSig::OWN),
        "", NOT_YET);
    Arm(c, "below the switch, a ROTATE_ISSUER signed by the new key",
        RotateIssuer(c, token, issuer, issuer2, NewSig::OWN), "", NOT_YET);
    Arm(c, "below the switch, a ROTATE_FREEZE signed by the new key",
        RotateFreeze(c, token, issuer, freezer, &freezer2, NewSig::OWN), "", NOT_YET);
    BOOST_REQUIRE_EQUAL(TipForTest()->nHeight, 0);
    BOOST_REQUIRE_MESSAGE(c.Mine(create).empty(), "the v1 CREATE in block 1, below the switch at 2");
    CIssuedToken rec;
    BOOST_REQUIRE(c.Token(token, rec));
    BOOST_REQUIRE_EQUAL(rec.nCreateHeight, 1);
    BOOST_CHECK_EQUAL(c.Mine(CreateV1(c, issuer, freezer)), "bad-issued-op-replaced");   // from the switch: refused

    RotationArms(c, "pre-switch token, ROTATE_ISSUER", token,
                 [&](NewSig m, const CKey* pBy) { return RotateIssuer(c, token, issuer, issuer2, m, pBy); },
                 {{"the current issuer key", &issuer}, {"a stranger", &stranger}});
    BOOST_REQUIRE(c.Token(token, rec));
    BOOST_CHECK(rec.vchIssuerKey == Pub(issuer2));
    RotationArms(c, "pre-switch token, ROTATE_FREEZE", token,
                 [&](NewSig m, const CKey* pBy) { return RotateFreeze(c, token, issuer2, freezer, &freezer2, m, pBy); },
                 {{"the current issuer key", &issuer2}, {"the current freeze key", &freezer}, {"a stranger", &stranger}});
    BOOST_REQUIRE(c.Token(token, rec));
    BOOST_CHECK(rec.vchFreezeKey == Pub(freezer2));
}

BOOST_AUTO_TEST_SUITE_END()
