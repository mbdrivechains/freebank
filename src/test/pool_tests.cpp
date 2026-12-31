// Copyright (c) 2016 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <pool.h>
#include <chainparams.h>  // UpdateLaterRuleTimes
#include <validation.h>   // LaterRuleOn, chainActive, cs_main
#include <limits>

#include <bill.h>           // BillHashOutputs
#include <coins.h>
#include <consensus/tx_verify.h>
#include <consensus/validation.h>
#include <house.h>
#include <key.h>
#include <streams.h>
#include <test/test_bitcoin.h>
#include <txdb.h>
#include <undo.h>
#include <util.h>
#include <version.h>

#include <functional>

#include <boost/test/unit_test.hpp>
#include <consensus_ops.h>   // RULE-A S6's stage counts
#include <test/sidedb_test_access.h>

// Contextual pool-op validator (validation.cpp, external linkage; not in a
// public header). Forward-declared so the priors/house/formula gates can be
// exercised directly, asserting exact reject reasons.
bool CheckPoolOperation(const CTransaction& tx, CValidationState& state, int nHeight,
                        const std::function<bool(uint32_t, CPool&)>& fnGetPool,
                        const std::function<bool(uint32_t, CHouse&)>& fnGetHouse,
                        CPool& poolOut, CHouse& houseOut, bool& fHouseChanged, bool& fPoolRetired, OpPath path);

// Gram-notes release: house note pools are closed while one producer is the only one (D-2026-10-31-8 item 9); no
// forks (D-2026-11-05-3): they open by themselves at nNotePoolTime. These tests exercise the pool rules, so they open
// the pools; pool_closed_until_time and later_rule_on_median_time check the closure itself.
static void SetNotePoolTime(int64_t t)
{
    const Consensus::Params& cp = Params().GetConsensus();
    UpdateLaterRuleTimes(t, cp.nDollarPoolTime);
}
struct NotePoolsOpenSetup : public BasicTestingSetup {
    NotePoolsOpenSetup() { SetNotePoolTime(0); }
    ~NotePoolsOpenSetup() { SetNotePoolTime(Consensus::LATER_RULE_NEVER); }
};

// Stage 0 C1 test shim: the transaction with payload p serialized into its op field (a C1 digest takes the whole tx;
// the payload's signature fields are stripped, so it may be passed before or after they are filled).
template <typename T, typename P>
static CTransaction C1With(const T& tx, std::vector<unsigned char> CMutableTransaction::*field, const P& p)
{
    CMutableTransaction m(tx);
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << p;
    (m.*field).assign(ss.begin(), ss.end());
    return CTransaction(m);
}

// Stage 0 C1: a pool tx with op nOp and payload p, whose input is hp and whose output pays a script made from ho.
template <typename P>
static CTransaction C1PoolTx(uint8_t nOp, const P& p, const uint256& hp, const uint256& ho)
{
    CMutableTransaction m;
    m.nVersion = TRANSACTION_POOL_VERSION;
    m.nPoolOp = nOp;
    m.vin.push_back(CTxIn(COutPoint(hp, 0)));
    m.vout.push_back(CTxOut(POOL_DUST_VALUE, CScript() << std::vector<unsigned char>(ho.begin(), ho.end())));
    return C1With(m, &CMutableTransaction::vchPoolPayload, p);
}

BOOST_FIXTURE_TEST_SUITE(pool_tests, NotePoolsOpenSetup)

//
// T-c1: pure math + record + DB. No tx surface yet.
//

BOOST_AUTO_TEST_CASE(pool_isqrt_product)
{
    // Exact squares and floors.
    BOOST_CHECK_EQUAL(PoolIsqrtProduct(4, 9), 6u);          // sqrt(36)
    BOOST_CHECK_EQUAL(PoolIsqrtProduct(2, 2), 2u);          // sqrt(4)
    BOOST_CHECK_EQUAL(PoolIsqrtProduct(2, 3), 2u);          // floor(sqrt(6)) = 2
    BOOST_CHECK_EQUAL(PoolIsqrtProduct(1, 1), 1u);
    BOOST_CHECK_EQUAL(PoolIsqrtProduct(1000000, 1000000), 1000000u);
    BOOST_CHECK_EQUAL(PoolIsqrtProduct(999999, 1000001), 999999u);   // floor((10^6)^2 - 1 root)

    // Zero / bounds.
    BOOST_CHECK_EQUAL(PoolIsqrtProduct(0, 5), 0u);
    BOOST_CHECK_EQUAL(PoolIsqrtProduct(5, 0), 0u);
    BOOST_CHECK_EQUAL(PoolIsqrtProduct(POOL_MAX_AMOUNT + 1, 1), 0u);
    BOOST_CHECK_EQUAL(PoolIsqrtProduct(1, POOL_MAX_AMOUNT + 1), 0u);

    // The largest legal product: root must fit comfortably (< 2^53).
    const uint64_t rootMax = PoolIsqrtProduct(POOL_MAX_AMOUNT, POOL_MAX_AMOUNT);
    BOOST_CHECK_EQUAL(rootMax, POOL_MAX_AMOUNT);
    // Floor property at the max boundary.
    const uint64_t r = PoolIsqrtProduct(POOL_MAX_AMOUNT, POOL_MAX_AMOUNT - 1);
    BOOST_CHECK((unsigned __int128)r * r <= (unsigned __int128)POOL_MAX_AMOUNT * (POOL_MAX_AMOUNT - 1));
    BOOST_CHECK((unsigned __int128)(r + 1) * (r + 1) > (unsigned __int128)POOL_MAX_AMOUNT * (POOL_MAX_AMOUNT - 1));
}

BOOST_AUTO_TEST_CASE(pool_lp_mint_initial)
{
    uint64_t toCreator = 0, supply0 = 0;

    // sqrt(2000*2000) = 2000 > MIN_LIQUIDITY(1000): creator gets 1000.
    BOOST_CHECK(PoolLpMintInitial(2000, 2000, toCreator, supply0));
    BOOST_CHECK_EQUAL(supply0, 2000u);
    BOOST_CHECK_EQUAL(toCreator, 1000u);

    // Boundary: sqrt = MIN_LIQUIDITY exactly -> creator would get 0 -> reject.
    BOOST_CHECK(!PoolLpMintInitial(1000, 1000, toCreator, supply0));
    // Just above: sqrt(1001*1002) = 1001 -> creator gets 1.
    BOOST_CHECK(PoolLpMintInitial(1001, 1002, toCreator, supply0));
    BOOST_CHECK_EQUAL(supply0, 1001u);
    BOOST_CHECK_EQUAL(toCreator, 1u);

    // Zero / negative / bounds.
    BOOST_CHECK(!PoolLpMintInitial(0, 5000, toCreator, supply0));
    BOOST_CHECK(!PoolLpMintInitial(5000, 0, toCreator, supply0));
    BOOST_CHECK(!PoolLpMintInitial(5000, -1, toCreator, supply0));
    BOOST_CHECK(!PoolLpMintInitial(POOL_MAX_AMOUNT + 1, 5000, toCreator, supply0));
}

BOOST_AUTO_TEST_CASE(pool_lp_mint_proportional)
{
    uint64_t minted = 0;

    // Balanced add: 10% of both sides -> 10% of supply.
    BOOST_CHECK(PoolLpMintProportional(100, 200, 1000, 2000, 5000, minted));
    BOOST_CHECK_EQUAL(minted, 500u);

    // Unbalanced add: the smaller ratio rules (the excess is donated).
    BOOST_CHECK(PoolLpMintProportional(100, 4000, 1000, 2000, 5000, minted));
    BOOST_CHECK_EQUAL(minted, 500u);   // note side: 10%; btx side would be 200%
    BOOST_CHECK(PoolLpMintProportional(1000, 200, 1000, 2000, 5000, minted));
    BOOST_CHECK_EQUAL(minted, 500u);   // btx side: 10%

    // Floor rounding: 1 unit into a large pool.
    BOOST_CHECK(!PoolLpMintProportional(1, 1, 1000000, 1000000, 5000, minted));  // mints 0 -> reject

    // Zero / empty-pool / bounds.
    BOOST_CHECK(!PoolLpMintProportional(0, 200, 1000, 2000, 5000, minted));
    BOOST_CHECK(!PoolLpMintProportional(100, 0, 1000, 2000, 5000, minted));
    BOOST_CHECK(!PoolLpMintProportional(100, 200, 0, 2000, 5000, minted));
    BOOST_CHECK(!PoolLpMintProportional(100, 200, 1000, 2000, 0, minted));
    BOOST_CHECK(!PoolLpMintProportional(POOL_MAX_AMOUNT, POOL_MAX_AMOUNT,
                                        POOL_MAX_AMOUNT, POOL_MAX_AMOUNT, POOL_MAX_AMOUNT, minted));
    // (post-add S and reserves would leave the envelope)
}

BOOST_AUTO_TEST_CASE(pool_lp_redeem)
{
    uint64_t noteOut = 0;
    CAmount btxOut = 0;

    // 10% burn takes 10% of each side.
    BOOST_CHECK(PoolLpRedeemAmounts(500, 1000, 2000, 5000, noteOut, btxOut));
    BOOST_CHECK_EQUAL(noteOut, 100u);
    BOOST_CHECK_EQUAL(btxOut, 200);

    // The MIN_LIQUIDITY floor is never redeemable.
    BOOST_CHECK(PoolLpRedeemAmounts(4000, 1000, 2000, 5000, noteOut, btxOut));   // leaves exactly 1000
    BOOST_CHECK(!PoolLpRedeemAmounts(4001, 1000, 2000, 5000, noteOut, btxOut));  // would leave 999
    BOOST_CHECK(!PoolLpRedeemAmounts(5000, 1000, 2000, 5000, noteOut, btxOut));  // full drain
    BOOST_CHECK(!PoolLpRedeemAmounts(5001, 1000, 2000, 5000, noteOut, btxOut));  // > supply

    // Zero-side companion: a side that floors to 0 is OMITTED (returned 0), not
    // rejected - only a burn paying NOTHING (both sides 0) is invalid.
    // Both sides floor to 0 (burn=1 into a huge, balanced supply): reject.
    BOOST_CHECK(!PoolLpRedeemAmounts(1, 1000, 2000, 5000000, noteOut, btxOut));
    // Note side floors to 0, BTX side positive: accept with noteOut == 0.
    noteOut = 7; btxOut = 7;
    BOOST_CHECK(PoolLpRedeemAmounts(1, 1000, 5000000, 5000000, noteOut, btxOut));
    BOOST_CHECK_EQUAL(noteOut, 0u);
    BOOST_CHECK_EQUAL(btxOut, 1);
    // BTX side floors to 0, note side positive: accept with btxOut == 0.
    noteOut = 7; btxOut = 7;
    BOOST_CHECK(PoolLpRedeemAmounts(1, 5000000, 1000, 5000000, noteOut, btxOut));
    BOOST_CHECK_EQUAL(noteOut, 1u);
    BOOST_CHECK_EQUAL(btxOut, 0);

    // Zero / bounds.
    BOOST_CHECK(!PoolLpRedeemAmounts(0, 1000, 2000, 5000, noteOut, btxOut));
    BOOST_CHECK(!PoolLpRedeemAmounts(500, 0, 2000, 5000, noteOut, btxOut));
    BOOST_CHECK(!PoolLpRedeemAmounts(500, 1000, 0, 5000, noteOut, btxOut));
}

BOOST_AUTO_TEST_CASE(pool_swap_out)
{
    uint64_t out = 0;

    // Known value, zero-fee impossible (fee bounds 1..100), use 30 bps:
    // in=1000 into X=100000/Y=100000: inFee = 1000*9970 = 9970000;
    // out = 9970000*100000 / (100000*10000 + 9970000) = 997000000000/1009970000 = 987.
    BOOST_CHECK(PoolSwapOut(1000, 100000, 100000, 30, out));
    BOOST_CHECK_EQUAL(out, 987u);

    // k never decreases: (X+in)(Y-out) >= X*Y across a magnitude sweep.
    const uint64_t vals[] = {1, 7, 999, 12345, 1000000, 123456789, 2100000000000000ULL};
    for (uint64_t X : vals) {
        for (uint64_t Y : vals) {
            for (uint64_t in : vals) {
                if (X < 2 || Y < 2)
                    continue;
                uint64_t o = 0;
                if (!PoolSwapOut(in, X, Y, 30, o))
                    continue;   // bounds/dust rejections are fine; only verify accepted swaps
                const unsigned __int128 kBefore = (unsigned __int128)X * Y;
                const unsigned __int128 kAfter = ((unsigned __int128)X + in) * (Y - o);
                BOOST_CHECK(kAfter >= kBefore);
                BOOST_CHECK(o < Y);
            }
        }
    }

    // Round-trip never profits: swap in, swap the proceeds back, get less.
    uint64_t fwd = 0, back = 0;
    BOOST_CHECK(PoolSwapOut(50000, 1000000, 3000000, 30, fwd));
    BOOST_CHECK(PoolSwapOut(fwd, 3000000 - fwd, 1000000 + 50000, 30, back));
    BOOST_CHECK(back < 50000u);

    // Drain protection: a huge swap cannot take the last unit of the out side.
    BOOST_CHECK(PoolSwapOut(POOL_MAX_AMOUNT / 2, 1000, 1000, 30, out));
    BOOST_CHECK(out < 1000u);

    // Fee bounds enforced.
    BOOST_CHECK(!PoolSwapOut(1000, 100000, 100000, 0, out));
    BOOST_CHECK(!PoolSwapOut(1000, 100000, 100000, 101, out));

    // Zero / magnitude bounds.
    BOOST_CHECK(!PoolSwapOut(0, 100000, 100000, 30, out));
    BOOST_CHECK(!PoolSwapOut(1000, 0, 100000, 30, out));
    BOOST_CHECK(!PoolSwapOut(1000, 100000, 0, 30, out));
    BOOST_CHECK(!PoolSwapOut(POOL_MAX_AMOUNT + 1, 100000, 100000, 30, out));
    BOOST_CHECK(!PoolSwapOut(POOL_MAX_AMOUNT, POOL_MAX_AMOUNT, 100000, 30, out));  // post-swap in-side leaves envelope

    // Dust in a lopsided pool: out floors to 0 -> reject.
    BOOST_CHECK(!PoolSwapOut(1, POOL_MAX_AMOUNT / 2, 10, 30, out));
}

BOOST_AUTO_TEST_CASE(pool_escrow_script)
{
    const CScript script1 = PoolEscrowScript(1);
    const CScript script2 = PoolEscrowScript(2);

    BOOST_CHECK(IsPoolEscrowScript(script1));
    BOOST_CHECK(IsPoolEscrowScript(script2));
    BOOST_CHECK(script1 != script2);

    // Deterministic.
    BOOST_CHECK(PoolEscrowScript(1) == script1);
    BOOST_CHECK(PoolEscrowTag(1) == PoolEscrowTag(1));
    BOOST_CHECK(PoolEscrowTag(1) != PoolEscrowTag(2));

    BOOST_CHECK(!IsPoolEscrowScript(CScript() << OP_TRUE));
}

BOOST_AUTO_TEST_CASE(pool_record_serialization)
{
    CPool pool;
    pool.nPoolID = 7;
    pool.nFeeBps = 30;
    pool.nNoteReserve = 123456789;
    pool.amountBtxReserve = 987654321;
    pool.nLpSupply = 111111;
    pool.outNote = COutPoint(uint256S("0xabc0000000000000000000000000000000000000000000000000000000000000"), 0);
    pool.outBtx = COutPoint(uint256S("0xabc0000000000000000000000000000000000000000000000000000000000000"), 1);
    pool.nCreateHeight = 42;

    CDataStream ss(SER_DISK, PROTOCOL_VERSION);
    ss << pool;

    CPool pool2;
    ss >> pool2;

    BOOST_CHECK_EQUAL(pool2.nPoolID, pool.nPoolID);
    BOOST_CHECK_EQUAL(pool2.nFeeBps, pool.nFeeBps);
    BOOST_CHECK_EQUAL(pool2.nNoteReserve, pool.nNoteReserve);
    BOOST_CHECK_EQUAL(pool2.amountBtxReserve, pool.amountBtxReserve);
    BOOST_CHECK_EQUAL(pool2.nLpSupply, pool.nLpSupply);
    BOOST_CHECK(pool2.outNote == pool.outNote);
    BOOST_CHECK(pool2.outBtx == pool.outBtx);
    BOOST_CHECK_EQUAL(pool2.nCreateHeight, pool.nCreateHeight);

    // Unknown future version rejects (forward-compat guard).
    CDataStream ssBad(SER_DISK, PROTOCOL_VERSION);
    ssBad << (uint8_t)(POOL_SER_VERSION + 1);
    BOOST_CHECK_THROW(ssBad >> pool2, std::ios_base::failure);
}

BOOST_AUTO_TEST_CASE(pool_db_roundtrip)
{
    PoolDB db(1 << 20, true, true);   // in-memory

    CPool pool;
    pool.nPoolID = 3;
    pool.nFeeBps = 30;
    pool.nNoteReserve = 5000;
    pool.amountBtxReserve = 9000;
    pool.nLpSupply = 6000;
    pool.nCreateHeight = 10;

    BOOST_CHECK(!db.HavePool(3));

    // Atomic block-effects write: pool + marker land together.
    const uint256 hashBlock = uint256S("0x1111111111111111111111111111111111111111111111111111111111111111");
    BOOST_CHECK(SideDBTestAccess::WriteBlockEffects(db, {pool}, {}, hashBlock));

    BOOST_CHECK(db.HavePool(3));
    CPool pool2;
    BOOST_CHECK(db.GetPool(3, pool2));
    BOOST_CHECK_EQUAL(pool2.nNoteReserve, 5000u);
    BOOST_CHECK_EQUAL(pool2.nLpSupply, 6000u);

    uint256 hashBest;
    BOOST_CHECK(db.GetBestBlock(hashBest));
    BOOST_CHECK(hashBest == hashBlock);

    BOOST_CHECK_EQUAL(db.GetPools().size(), 1u);

    // Disconnect path: removal + marker in one atomic batch.
    const uint256 hashPrev = uint256S("0x2222222222222222222222222222222222222222222222222222222222222222");
    BOOST_CHECK(SideDBTestAccess::WriteBlockEffects(db, {}, {3}, hashPrev));
    BOOST_CHECK(!db.HavePool(3));
    BOOST_CHECK(db.GetBestBlock(hashBest));
    BOOST_CHECK(hashBest == hashPrev);
    BOOST_CHECK_EQUAL(db.GetPools().size(), 0u);
}

//
// T-c2: tx v15 scaffolding - payload round-trips + context-free shape checks.
//

static std::vector<unsigned char> PoolFreshPubKey()
{
    CKey key;
    key.MakeNewKey(true);
    CPubKey pub = key.GetPubKey();
    return std::vector<unsigned char>(pub.begin(), pub.end());
}

template <typename T>
static std::vector<unsigned char> EncodePoolPayload(const T& payload)
{
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << payload;
    return std::vector<unsigned char>(ss.begin(), ss.end());
}

static std::vector<unsigned char> DummySig(size_t n = 71)
{
    return std::vector<unsigned char>(n, 0x30);
}

static void AddDummyInputs(CMutableTransaction& mtx, size_t n)
{
    for (size_t i = 0; i < n; i++)
        mtx.vin.emplace_back(COutPoint(uint256S(strprintf("0x%064x", i + 1)), i));
}

static std::string PoolShapeReject(const CMutableTransaction& mtx)
{
    CValidationState state;
    if (CheckPoolTransactionShape(CTransaction(mtx), state))
        return "OK";
    return state.GetRejectReason();
}

/** A shape-valid CREATE for pool 7: seed 4000 units / 4000 sats (S0 = 4000). */
static CMutableTransaction ValidCreateTx(PoolCreate& create)
{
    create.nPoolID = 7;
    create.nFeeBps = POOL_FEE_BPS_DEFAULT;
    create.nInitNoteUnits = 4000;
    create.amountInitBtx = 4000;
    create.nNoteChangeUnits = 0;
    create.vchCreatorPubKey = PoolFreshPubKey();
    create.vchCreatorSig = DummySig();
    create.vApproverIndex = {0};
    create.vApproverSig = {DummySig()};

    CMutableTransaction mtx;
    mtx.nVersion = TRANSACTION_POOL_VERSION;
    mtx.nPoolOp = POOL_OP_CREATE;
    AddDummyInputs(mtx, 2);
    mtx.vout.emplace_back(POOL_DUST_VALUE, PoolEscrowScript(7));
    mtx.vout.emplace_back(4000, PoolEscrowScript(7));
    mtx.vout.emplace_back(POOL_DUST_VALUE, PoolScriptForPubKey(create.vchCreatorPubKey));
    mtx.vchPoolPayload = EncodePoolPayload(create);
    return mtx;
}

BOOST_AUTO_TEST_CASE(pool_payload_roundtrip)
{
    PoolSwap swap;
    swap.nPoolID = 9;
    swap.nPriorNoteReserve = 111;
    swap.amountPriorBtxReserve = 222;
    swap.nPriorLpSupply = 333;
    swap.nDirection = POOL_SWAP_NOTE_TO_BTX;
    swap.nAmountIn = 444;
    swap.nMinOut = 555;
    swap.nAmountOut = 666;
    swap.nNoteChangeUnits = 777;
    swap.vchTraderPubKey = PoolFreshPubKey();
    swap.vchTraderSig = DummySig();

    PoolSwap swap2;
    BOOST_CHECK(DecodePoolPayload(EncodePoolPayload(swap), swap2));
    BOOST_CHECK_EQUAL(swap2.nPoolID, swap.nPoolID);
    BOOST_CHECK_EQUAL(swap2.nPriorNoteReserve, swap.nPriorNoteReserve);
    BOOST_CHECK_EQUAL(swap2.amountPriorBtxReserve, swap.amountPriorBtxReserve);
    BOOST_CHECK_EQUAL(swap2.nPriorLpSupply, swap.nPriorLpSupply);
    BOOST_CHECK_EQUAL(swap2.nDirection, swap.nDirection);
    BOOST_CHECK_EQUAL(swap2.nAmountIn, swap.nAmountIn);
    BOOST_CHECK_EQUAL(swap2.nMinOut, swap.nMinOut);
    BOOST_CHECK_EQUAL(swap2.nAmountOut, swap.nAmountOut);
    BOOST_CHECK_EQUAL(swap2.nNoteChangeUnits, swap.nNoteChangeUnits);
    BOOST_CHECK(swap2.vchTraderPubKey == swap.vchTraderPubKey);

    // Trailing bytes reject.
    std::vector<unsigned char> vch = EncodePoolPayload(swap);
    vch.push_back(0x00);
    BOOST_CHECK(!DecodePoolPayload(vch, swap2));

    // The other three structs: encode/decode identity on a field spot-check.
    PoolCreate create, create2;
    create.nPoolID = 3;
    create.nFeeBps = 30;
    create.nInitNoteUnits = 5000;
    create.amountInitBtx = 6000;
    create.vchCreatorPubKey = PoolFreshPubKey();
    create.vchCreatorSig = DummySig();
    create.vApproverIndex = {0, 2};
    create.vApproverSig = {DummySig(), DummySig(70)};
    BOOST_CHECK(DecodePoolPayload(EncodePoolPayload(create), create2));
    BOOST_CHECK_EQUAL(create2.nInitNoteUnits, 5000u);
    BOOST_CHECK_EQUAL(create2.vApproverIndex.size(), 2u);

    PoolAddLiq add, add2;
    add.nPoolID = 3;
    add.nPriorNoteReserve = 1000;
    add.amountPriorBtxReserve = 2000;
    add.nPriorLpSupply = 1414;
    add.nAddNoteUnits = 100;
    add.amountAddBtx = 200;
    add.nLpMinted = 141;
    add.vchProviderPubKey = PoolFreshPubKey();
    add.vchProviderSig = DummySig();
    BOOST_CHECK(DecodePoolPayload(EncodePoolPayload(add), add2));
    BOOST_CHECK_EQUAL(add2.nLpMinted, 141u);

    PoolRemoveLiq rem, rem2;
    rem.nPoolID = 3;
    rem.nPriorNoteReserve = 1000;
    rem.amountPriorBtxReserve = 2000;
    rem.nPriorLpSupply = 1414;
    rem.nBurnLp = 100;
    rem.nNoteOut = 70;
    rem.amountBtxOut = 141;
    rem.vchProviderPubKey = PoolFreshPubKey();
    rem.vchProviderSig = DummySig();
    BOOST_CHECK(DecodePoolPayload(EncodePoolPayload(rem), rem2));
    BOOST_CHECK_EQUAL(rem2.amountBtxOut, 141);

    // RETIRE - single-partner (insolvency) path.
    PoolRetire ret, ret2;
    ret.nPoolID = 3;
    ret.nPriorNoteReserve = 1000;
    ret.amountPriorBtxReserve = 2000;
    ret.nPriorLpSupply = POOL_MIN_LIQUIDITY;
    ret.nFeeBps = 30;
    ret.nCreateHeight = 12345;
    ret.nTriggerPartnerIndex = 2;
    ret.vchTriggerSig = DummySig();
    BOOST_CHECK(DecodePoolPayload(EncodePoolPayload(ret), ret2));
    BOOST_CHECK_EQUAL(ret2.nPoolID, 3u);
    BOOST_CHECK_EQUAL(ret2.nFeeBps, 30u);
    BOOST_CHECK_EQUAL(ret2.nCreateHeight, 12345);
    BOOST_CHECK_EQUAL(ret2.nTriggerPartnerIndex, 2u);
    BOOST_CHECK(ret2.vchTriggerSig == ret.vchTriggerSig);
    BOOST_CHECK(ret2.vApproverIndex.empty());

    // RETIRE - M-of-N path.
    PoolRetire retM, retM2;
    retM.nPoolID = 3;
    retM.nPriorLpSupply = POOL_MIN_LIQUIDITY;
    retM.vApproverIndex = {0, 3};
    retM.vApproverSig = {DummySig(), DummySig(70)};
    BOOST_CHECK(DecodePoolPayload(EncodePoolPayload(retM), retM2));
    BOOST_CHECK_EQUAL(retM2.vApproverIndex.size(), 2u);
    BOOST_CHECK(retM2.vchTriggerSig.empty());
}

BOOST_AUTO_TEST_CASE(pool_tx_serialization)
{
    PoolCreate create;
    CMutableTransaction mtx = ValidCreateTx(create);

    // v15 trailer survives tx ser/deser.
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << mtx;
    CMutableTransaction mtx2(deserialize, ss);
    BOOST_CHECK_EQUAL(mtx2.nVersion, TRANSACTION_POOL_VERSION);
    BOOST_CHECK_EQUAL(mtx2.nPoolOp, POOL_OP_CREATE);
    BOOST_CHECK(mtx2.vchPoolPayload == mtx.vchPoolPayload);
    BOOST_CHECK(CTransaction(mtx2).GetHash() == CTransaction(mtx).GetHash());

    // The payload is INSIDE the txid commitment.
    CMutableTransaction mtxMut = mtx;
    mtxMut.vchPoolPayload.back() ^= 0x01;
    BOOST_CHECK(CTransaction(mtxMut).GetHash() != CTransaction(mtx).GetHash());
    mtxMut = mtx;
    mtxMut.nPoolOp = POOL_OP_SWAP;
    BOOST_CHECK(CTransaction(mtxMut).GetHash() != CTransaction(mtx).GetHash());
}

BOOST_AUTO_TEST_CASE(pool_sighash_domains)
{
    const uint256 hp = uint256S("0x01");
    const uint256 ho = uint256S("0x02");

    PoolAddLiq add;
    add.nPoolID = 1;
    PoolRemoveLiq rem;
    rem.nPoolID = 1;
    PoolSwap swap;
    swap.nPoolID = 1;

    // Domain separation: identical fields, four distinct hashes.
    PoolCreate create;
    create.nPoolID = 1;
    create.nFeeBps = 30;
    // Stage 0 C1: each digest takes the whole tx (payload, inputs, outputs); same payload fields, distinct domains
    const uint256 h1 = PoolCreateSigHash(C1PoolTx(POOL_OP_CREATE, create, hp, ho), uint256S("f00d"));
    const uint256 h2 = PoolAddLiqSigHash(C1PoolTx(POOL_OP_ADD_LIQ, add, hp, ho));
    const uint256 h3 = PoolRemoveLiqSigHash(C1PoolTx(POOL_OP_REMOVE_LIQ, rem, hp, ho));
    const uint256 h4 = PoolSwapSigHash(C1PoolTx(POOL_OP_SWAP, swap, hp, ho));
    BOOST_CHECK(h1 != h2 && h1 != h3 && h1 != h4 && h2 != h3 && h2 != h4 && h3 != h4);

    // Prior-binding: any prior field change moves the swap sighash.
    PoolSwap swapMut = swap;
    swapMut.nPriorNoteReserve = 1;
    BOOST_CHECK(PoolSwapSigHash(C1PoolTx(POOL_OP_SWAP, swapMut, hp, ho)) != h4);
    swapMut = swap;
    swapMut.nMinOut = 1;
    BOOST_CHECK(PoolSwapSigHash(C1PoolTx(POOL_OP_SWAP, swapMut, hp, ho)) != h4);
    BOOST_CHECK(PoolSwapSigHash(C1PoolTx(POOL_OP_SWAP, swap, uint256S("0x03"), ho)) != h4);
    BOOST_CHECK(PoolSwapSigHash(C1PoolTx(POOL_OP_SWAP, swap, hp, uint256S("0x03"))) != h4);

    // RETIRE is a fifth distinct domain, and binds every payload field.
    PoolRetire ret;
    ret.nPoolID = 1;
    const uint256 h5 = PoolRetireSigHash(C1PoolTx(POOL_OP_RETIRE, ret, hp, ho), uint256S("f00d"));
    BOOST_CHECK(h5 != h1 && h5 != h2 && h5 != h3 && h5 != h4);
    PoolRetire retMut = ret;
    retMut.nPriorNoteReserve = 1;
    BOOST_CHECK(PoolRetireSigHash(C1PoolTx(POOL_OP_RETIRE, retMut, hp, ho), uint256S("f00d")) != h5);
    retMut = ret;
    retMut.nTriggerPartnerIndex = 1;
    BOOST_CHECK(PoolRetireSigHash(C1PoolTx(POOL_OP_RETIRE, retMut, hp, ho), uint256S("f00d")) != h5);
    retMut = ret;
    retMut.nCreateHeight = 1;
    BOOST_CHECK(PoolRetireSigHash(C1PoolTx(POOL_OP_RETIRE, retMut, hp, ho), uint256S("f00d")) != h5);
    BOOST_CHECK(PoolRetireSigHash(C1PoolTx(POOL_OP_RETIRE, ret, uint256S("0x03"), ho), uint256S("f00d")) != h5);
    BOOST_CHECK(PoolRetireSigHash(C1PoolTx(POOL_OP_RETIRE, ret, hp, uint256S("0x03")), uint256S("f00d")) != h5);
}

BOOST_AUTO_TEST_CASE(pool_shape_create)
{
    PoolCreate create;
    CMutableTransaction mtx = ValidCreateTx(create);
    BOOST_CHECK_EQUAL(PoolShapeReject(mtx), "OK");

    // Op range.
    CMutableTransaction bad = mtx;
    bad.nPoolOp = 0;
    BOOST_CHECK_EQUAL(PoolShapeReject(bad), "bad-pool-op");
    bad.nPoolOp = 6;   // POOL_OP_RETIRE(5) is now valid; 6 is the first out-of-range op
    BOOST_CHECK_EQUAL(PoolShapeReject(bad), "bad-pool-op");

    // Fee bounds.
    PoolCreate c2 = create;
    c2.nFeeBps = POOL_FEE_BPS_MAX + 1;
    bad = mtx;
    bad.vchPoolPayload = EncodePoolPayload(c2);
    BOOST_CHECK_EQUAL(PoolShapeReject(bad), "bad-pool-create-fee");

    // Seed below the MIN_LIQUIDITY floor.
    c2 = create;
    c2.nInitNoteUnits = 1000;
    c2.amountInitBtx = 1000;
    bad = mtx;
    bad.vchPoolPayload = EncodePoolPayload(c2);
    bad.vout[1].nValue = 1000;
    BOOST_CHECK_EQUAL(PoolShapeReject(bad), "bad-pool-create-seed");

    // Escrow pair: wrong script at vout[0] / wrong value at vout[1].
    bad = mtx;
    bad.vout[0].scriptPubKey = PoolEscrowScript(8);
    BOOST_CHECK_EQUAL(PoolShapeReject(bad), "bad-pool-note-escrow-output");
    bad = mtx;
    bad.vout[1].nValue = 3999;
    BOOST_CHECK_EQUAL(PoolShapeReject(bad), "bad-pool-btx-escrow-output");

    // LP output must pay the declared creator key at dust.
    bad = mtx;
    bad.vout[2] = CTxOut(POOL_DUST_VALUE, PoolScriptForPubKey(PoolFreshPubKey()));
    BOOST_CHECK_EQUAL(PoolShapeReject(bad), "bad-pool-lp-output");

    // Declared note change without the output.
    c2 = create;
    c2.nNoteChangeUnits = 50;
    bad = mtx;
    bad.vchPoolPayload = EncodePoolPayload(c2);
    BOOST_CHECK_EQUAL(PoolShapeReject(bad), "bad-pool-note-change-output");

    // Approvers: unsorted rejected.
    c2 = create;
    c2.vApproverIndex = {1, 1};
    c2.vApproverSig = {DummySig(), DummySig()};
    bad = mtx;
    bad.vchPoolPayload = EncodePoolPayload(c2);
    BOOST_CHECK_EQUAL(PoolShapeReject(bad), "bad-pool-create-approvers");

    // Garbage payload.
    bad = mtx;
    bad.vchPoolPayload = {0x01, 0x02};
    BOOST_CHECK_EQUAL(PoolShapeReject(bad), "bad-pool-create-payload");
}

BOOST_AUTO_TEST_CASE(pool_shape_add_remove)
{
    // ADD_LIQ: the min-rule formula is enforced context-free.
    PoolAddLiq add;
    add.nPoolID = 7;
    add.nPriorNoteReserve = 1000;
    add.amountPriorBtxReserve = 2000;
    add.nPriorLpSupply = 5000;
    add.nAddNoteUnits = 100;
    add.amountAddBtx = 200;
    add.nLpMinted = 500;
    add.nNoteChangeUnits = 0;
    add.vchProviderPubKey = PoolFreshPubKey();
    add.vchProviderSig = DummySig();

    CMutableTransaction mtx;
    mtx.nVersion = TRANSACTION_POOL_VERSION;
    mtx.nPoolOp = POOL_OP_ADD_LIQ;
    AddDummyInputs(mtx, 3);
    mtx.vout.emplace_back(POOL_DUST_VALUE, PoolEscrowScript(7));
    mtx.vout.emplace_back(2200, PoolEscrowScript(7));
    mtx.vout.emplace_back(POOL_DUST_VALUE, PoolScriptForPubKey(add.vchProviderPubKey));
    mtx.vchPoolPayload = EncodePoolPayload(add);
    BOOST_CHECK_EQUAL(PoolShapeReject(mtx), "OK");

    PoolAddLiq a2 = add;
    a2.nLpMinted = 501;   // formula says 500
    CMutableTransaction bad = mtx;
    bad.vchPoolPayload = EncodePoolPayload(a2);
    BOOST_CHECK_EQUAL(PoolShapeReject(bad), "bad-pool-add-amounts");

    // Escrow input pair is mandatory: fewer than 3 inputs cannot carry it + funding.
    bad = mtx;
    bad.vin.resize(2);
    BOOST_CHECK_EQUAL(PoolShapeReject(bad), "bad-pool-vin-size");

    // REMOVE_LIQ: payouts enforced against the redeem formula.
    PoolRemoveLiq rem;
    rem.nPoolID = 7;
    rem.nPriorNoteReserve = 1000;
    rem.amountPriorBtxReserve = 2000;
    rem.nPriorLpSupply = 5000;
    rem.nBurnLp = 500;
    rem.nNoteOut = 100;
    rem.amountBtxOut = 200;
    rem.nLpChangeUnits = 0;
    rem.vchProviderPubKey = PoolFreshPubKey();
    rem.vchProviderSig = DummySig();

    CMutableTransaction mtxR;
    mtxR.nVersion = TRANSACTION_POOL_VERSION;
    mtxR.nPoolOp = POOL_OP_REMOVE_LIQ;
    AddDummyInputs(mtxR, 3);
    mtxR.vout.emplace_back(POOL_DUST_VALUE, PoolEscrowScript(7));
    mtxR.vout.emplace_back(1800, PoolEscrowScript(7));
    mtxR.vout.emplace_back(POOL_DUST_VALUE, PoolScriptForPubKey(rem.vchProviderPubKey));
    mtxR.vout.emplace_back(200, PoolScriptForPubKey(rem.vchProviderPubKey));
    mtxR.vchPoolPayload = EncodePoolPayload(rem);
    BOOST_CHECK_EQUAL(PoolShapeReject(mtxR), "OK");

    PoolRemoveLiq r2 = rem;
    r2.nNoteOut = 101;   // formula says 100
    bad = mtxR;
    bad.vchPoolPayload = EncodePoolPayload(r2);
    BOOST_CHECK_EQUAL(PoolShapeReject(bad), "bad-pool-remove-amounts");

    // BTX payout must equal the formula amount to the declared key.
    bad = mtxR;
    bad.vout[3].nValue = 199;
    BOOST_CHECK_EQUAL(PoolShapeReject(bad), "bad-pool-btx-payout");
}

BOOST_AUTO_TEST_CASE(pool_shape_remove_zero_side)
{
    // Zero-side companion: a REMOVE whose note side floors to 0 OMITS the note
    // payout, so the BTX payout packs up to vout[2].
    PoolRemoveLiq rem;
    rem.nPoolID = 7;
    rem.nPriorNoteReserve = 1000;
    rem.amountPriorBtxReserve = 5000000;
    rem.nPriorLpSupply = 5000000;
    rem.nBurnLp = 1000;
    rem.nNoteOut = 0;          // floor(1000*1000/5000000) = 0 -> omitted
    rem.amountBtxOut = 1000;   // floor(1000*5000000/5000000) = 1000
    rem.nLpChangeUnits = 0;
    rem.vchProviderPubKey = PoolFreshPubKey();
    rem.vchProviderSig = DummySig();

    CMutableTransaction mtx;
    mtx.nVersion = TRANSACTION_POOL_VERSION;
    mtx.nPoolOp = POOL_OP_REMOVE_LIQ;
    AddDummyInputs(mtx, 3);
    mtx.vout.emplace_back(POOL_DUST_VALUE, PoolEscrowScript(7));               // vout[0] note escrow
    mtx.vout.emplace_back(5000000 - 1000, PoolEscrowScript(7));               // vout[1] BTX escrow (Y - btxOut)
    mtx.vout.emplace_back(1000, PoolScriptForPubKey(rem.vchProviderPubKey));  // vout[2] BTX payout (note omitted)
    mtx.vchPoolPayload = EncodePoolPayload(rem);
    BOOST_CHECK_EQUAL(PoolShapeReject(mtx), "OK");

    // The BTX payout now lives at vout[2]: mis-valuing it is caught there.
    CMutableTransaction bad = mtx;
    bad.vout[2].nValue = 999;
    BOOST_CHECK_EQUAL(PoolShapeReject(bad), "bad-pool-btx-payout");

    // Symmetric: BTX side floors to 0, note payout present at vout[2].
    PoolRemoveLiq rem2;
    rem2.nPoolID = 7;
    rem2.nPriorNoteReserve = 5000000;
    rem2.amountPriorBtxReserve = 1000;
    rem2.nPriorLpSupply = 5000000;
    rem2.nBurnLp = 1000;
    rem2.nNoteOut = 1000;      // floor(1000*5000000/5000000) = 1000
    rem2.amountBtxOut = 0;     // floor(1000*1000/5000000) = 0 -> omitted
    rem2.nLpChangeUnits = 0;
    rem2.vchProviderPubKey = PoolFreshPubKey();
    rem2.vchProviderSig = DummySig();

    CMutableTransaction mtx2;
    mtx2.nVersion = TRANSACTION_POOL_VERSION;
    mtx2.nPoolOp = POOL_OP_REMOVE_LIQ;
    AddDummyInputs(mtx2, 3);
    mtx2.vout.emplace_back(POOL_DUST_VALUE, PoolEscrowScript(7));                          // vout[0] note escrow
    mtx2.vout.emplace_back(1000, PoolEscrowScript(7));                                     // vout[1] BTX escrow (Y - 0)
    mtx2.vout.emplace_back(POOL_DUST_VALUE, PoolScriptForPubKey(rem2.vchProviderPubKey));  // vout[2] note payout (BTX omitted)
    mtx2.vchPoolPayload = EncodePoolPayload(rem2);
    BOOST_CHECK_EQUAL(PoolShapeReject(mtx2), "OK");

    // Both-zero payout is impossible (redeem rejects it): the formula guard fires.
    PoolRemoveLiq remBoth = rem;
    remBoth.nBurnLp = 1;
    remBoth.nPriorNoteReserve = 1000;
    remBoth.amountPriorBtxReserve = 2000;
    remBoth.nPriorLpSupply = 5000000;
    remBoth.nNoteOut = 0;
    remBoth.amountBtxOut = 0;
    CMutableTransaction badBoth = mtx;
    badBoth.vchPoolPayload = EncodePoolPayload(remBoth);
    BOOST_CHECK_EQUAL(PoolShapeReject(badBoth), "bad-pool-remove-amounts");
}

BOOST_AUTO_TEST_CASE(pool_shape_retire)
{
    // Valid M-of-N RETIRE at the locked floor: spends the custody pair, force-
    // pays the floor BTX (>= Y) to a P2PKH at vout[0], no escrow-shaped output.
    PoolRetire ret;
    ret.nPoolID = 7;
    ret.nPriorNoteReserve = 1000;
    ret.amountPriorBtxReserve = 2000;
    ret.nPriorLpSupply = POOL_MIN_LIQUIDITY;
    ret.nFeeBps = POOL_FEE_BPS_DEFAULT;
    ret.nCreateHeight = 5;
    ret.nTriggerPartnerIndex = 0;
    ret.vApproverIndex = {0};
    ret.vApproverSig = {DummySig()};

    CMutableTransaction mtx;
    mtx.nVersion = TRANSACTION_POOL_VERSION;
    mtx.nPoolOp = POOL_OP_RETIRE;
    AddDummyInputs(mtx, 2);
    mtx.vout.emplace_back(2000, PoolScriptForPubKey(PoolFreshPubKey()));   // vout[0] floor-BTX payout, P2PKH, == Y
    mtx.vchPoolPayload = EncodePoolPayload(ret);
    BOOST_CHECK_EQUAL(PoolShapeReject(mtx), "OK");

    // A larger payout (dust + fee sweep) is fine: value >= Y.
    CMutableTransaction okBig = mtx;
    okBig.vout[0].nValue = 3000;
    BOOST_CHECK_EQUAL(PoolShapeReject(okBig), "OK");

    // Not at the floor.
    PoolRetire r = ret;
    r.nPriorLpSupply = POOL_MIN_LIQUIDITY + 1;
    CMutableTransaction bad = mtx;
    bad.vchPoolPayload = EncodePoolPayload(r);
    BOOST_CHECK_EQUAL(PoolShapeReject(bad), "bad-pool-retire-not-floor");

    // Zero reserve.
    r = ret;
    r.nPriorNoteReserve = 0;
    bad = mtx;
    bad.vchPoolPayload = EncodePoolPayload(r);
    BOOST_CHECK_EQUAL(PoolShapeReject(bad), "bad-pool-retire-amounts");

    // Fee out of range.
    r = ret;
    r.nFeeBps = POOL_FEE_BPS_MAX + 1;
    bad = mtx;
    bad.vchPoolPayload = EncodePoolPayload(r);
    BOOST_CHECK_EQUAL(PoolShapeReject(bad), "bad-pool-retire-fee");

    // Both auth paths populated.
    r = ret;
    r.vchTriggerSig = DummySig();   // keeps the M-of-N arrays too
    bad = mtx;
    bad.vchPoolPayload = EncodePoolPayload(r);
    BOOST_CHECK_EQUAL(PoolShapeReject(bad), "bad-pool-retire-auth-shape");

    // Neither auth path populated.
    r = ret;
    r.vApproverIndex.clear();
    r.vApproverSig.clear();
    bad = mtx;
    bad.vchPoolPayload = EncodePoolPayload(r);
    BOOST_CHECK_EQUAL(PoolShapeReject(bad), "bad-pool-retire-auth-shape");

    // M-of-N path must pin nTriggerPartnerIndex to 0.
    r = ret;
    r.nTriggerPartnerIndex = 1;
    bad = mtx;
    bad.vchPoolPayload = EncodePoolPayload(r);
    BOOST_CHECK_EQUAL(PoolShapeReject(bad), "bad-pool-retire-auth-shape");

    // Approvers unsorted.
    r = ret;
    r.vApproverIndex = {1, 1};
    r.vApproverSig = {DummySig(), DummySig()};
    bad = mtx;
    bad.vchPoolPayload = EncodePoolPayload(r);
    BOOST_CHECK_EQUAL(PoolShapeReject(bad), "bad-pool-retire-approvers");

    // Floor-BTX payout below Y.
    bad = mtx;
    bad.vout[0].nValue = 1999;
    BOOST_CHECK_EQUAL(PoolShapeReject(bad), "bad-pool-retire-payout");

    // Floor-BTX payout not a P2PKH shape.
    bad = mtx;
    bad.vout[0] = CTxOut(2000, PoolEscrowScript(7));
    BOOST_CHECK_EQUAL(PoolShapeReject(bad), "bad-pool-retire-payout");

    // A stray escrow-shaped output (would enter the UTXO set untagged).
    bad = mtx;
    bad.vout.emplace_back(POOL_DUST_VALUE, PoolEscrowScript(7));
    BOOST_CHECK_EQUAL(PoolShapeReject(bad), "bad-pool-retire-stray-escrow");

    // Fewer than the two custody inputs.
    bad = mtx;
    bad.vin.resize(1);
    BOOST_CHECK_EQUAL(PoolShapeReject(bad), "bad-pool-vin-size");

    // Garbage payload.
    bad = mtx;
    bad.vchPoolPayload = {0x01, 0x02};
    BOOST_CHECK_EQUAL(PoolShapeReject(bad), "bad-pool-retire-payload");

    // Single-partner (insolvency) path is valid shape too.
    PoolRetire rs = ret;
    rs.vApproverIndex.clear();
    rs.vApproverSig.clear();
    rs.nTriggerPartnerIndex = 2;
    rs.vchTriggerSig = DummySig();
    CMutableTransaction mtxS = mtx;
    mtxS.vchPoolPayload = EncodePoolPayload(rs);
    BOOST_CHECK_EQUAL(PoolShapeReject(mtxS), "OK");

    // Single-partner path with a stray approver signature.
    PoolRetire rs2 = rs;
    rs2.vApproverSig = {DummySig()};
    CMutableTransaction badS = mtx;
    badS.vchPoolPayload = EncodePoolPayload(rs2);
    BOOST_CHECK_EQUAL(PoolShapeReject(badS), "bad-pool-retire-auth-shape");
}

BOOST_AUTO_TEST_CASE(pool_shape_swap)
{
    PoolSwap swap;
    swap.nPoolID = 7;
    swap.nPriorNoteReserve = 100000;
    swap.amountPriorBtxReserve = 100000;
    swap.nPriorLpSupply = 100000;
    swap.nDirection = POOL_SWAP_NOTE_TO_BTX;
    swap.nAmountIn = 1000;
    swap.nMinOut = 900;
    swap.nAmountOut = 987;   // formula value at 30bps (checked contextually, not here)
    swap.nNoteChangeUnits = 0;
    swap.vchTraderPubKey = PoolFreshPubKey();
    swap.vchTraderSig = DummySig();

    CMutableTransaction mtx;
    mtx.nVersion = TRANSACTION_POOL_VERSION;
    mtx.nPoolOp = POOL_OP_SWAP;
    AddDummyInputs(mtx, 3);
    mtx.vout.emplace_back(POOL_DUST_VALUE, PoolEscrowScript(7));
    mtx.vout.emplace_back(100000 - 987, PoolEscrowScript(7));
    mtx.vout.emplace_back(987, PoolScriptForPubKey(swap.vchTraderPubKey));
    mtx.vchPoolPayload = EncodePoolPayload(swap);
    BOOST_CHECK_EQUAL(PoolShapeReject(mtx), "OK");

    // The min-out slippage guard is consensus shape.
    PoolSwap s2 = swap;
    s2.nMinOut = 988;
    CMutableTransaction bad = mtx;
    bad.vchPoolPayload = EncodePoolPayload(s2);
    BOOST_CHECK_EQUAL(PoolShapeReject(bad), "bad-pool-swap-min-out");

    // Direction range.
    s2 = swap;
    s2.nDirection = 3;
    bad = mtx;
    bad.vchPoolPayload = EncodePoolPayload(s2);
    BOOST_CHECK_EQUAL(PoolShapeReject(bad), "bad-pool-swap-direction");

    // Drain: out >= Y.
    s2 = swap;
    s2.nAmountOut = 100000;
    bad = mtx;
    bad.vchPoolPayload = EncodePoolPayload(s2);
    BOOST_CHECK_EQUAL(PoolShapeReject(bad), "bad-pool-swap-amounts");

    // Payout must be the exact out amount.
    bad = mtx;
    bad.vout[2].nValue = 986;
    BOOST_CHECK_EQUAL(PoolShapeReject(bad), "bad-pool-btx-payout");

    // Direction 2: a note-change declaration is malformed (no trader note inputs).
    s2 = swap;
    s2.nDirection = POOL_SWAP_BTX_TO_NOTE;
    s2.nNoteChangeUnits = 5;
    bad = mtx;
    bad.vchPoolPayload = EncodePoolPayload(s2);
    BOOST_CHECK_EQUAL(PoolShapeReject(bad), "bad-pool-swap-change");

    // Direction 2 happy shape: note payout at vout[2], escrow grows by in.
    s2 = swap;
    s2.nDirection = POOL_SWAP_BTX_TO_NOTE;
    s2.nNoteChangeUnits = 0;
    CMutableTransaction mtx2;
    mtx2.nVersion = TRANSACTION_POOL_VERSION;
    mtx2.nPoolOp = POOL_OP_SWAP;
    AddDummyInputs(mtx2, 3);
    mtx2.vout.emplace_back(POOL_DUST_VALUE, PoolEscrowScript(7));
    mtx2.vout.emplace_back(100000 + 1000, PoolEscrowScript(7));
    mtx2.vout.emplace_back(POOL_DUST_VALUE, PoolScriptForPubKey(s2.vchTraderPubKey));
    mtx2.vchPoolPayload = EncodePoolPayload(s2);
    BOOST_CHECK_EQUAL(PoolShapeReject(mtx2), "OK");
}

//
// T-c3: coin tagging + spend guards.
//

BOOST_AUTO_TEST_CASE(pool_coin_tagging)
{
    // CREATE with note change: all four tagged positions via AddCoins.
    PoolCreate create;
    CMutableTransaction mtx = ValidCreateTx(create);
    create.nInitNoteUnits = 4000;
    create.nNoteChangeUnits = 250;
    mtx.vout.emplace_back(POOL_DUST_VALUE, PoolScriptForPubKey(create.vchCreatorPubKey));  // vout[3] note change
    mtx.vchPoolPayload = EncodePoolPayload(create);
    BOOST_CHECK_EQUAL(PoolShapeReject(mtx), "OK");

    CTransaction tx(mtx);
    CCoinsView base;
    CCoinsViewCache cache(&base);
    AddCoins(cache, tx, 100);

    const Coin& c0 = cache.AccessCoin(COutPoint(tx.GetHash(), 0));
    BOOST_CHECK(c0.fNote && c0.fPoolEscrow);                 // dual-tagged custody
    BOOST_CHECK_EQUAL(c0.nHouseID, 7);
    BOOST_CHECK_EQUAL(c0.nNoteUnits, 4000u);
    BOOST_CHECK_EQUAL(c0.nDemandHeight, 0u);

    const Coin& c1 = cache.AccessCoin(COutPoint(tx.GetHash(), 1));
    BOOST_CHECK(c1.fPoolEscrow && !c1.fNote && !c1.fLpShare);
    BOOST_CHECK_EQUAL(c1.nHouseID, 7);
    BOOST_CHECK_EQUAL(c1.out.nValue, 4000);

    const Coin& c2 = cache.AccessCoin(COutPoint(tx.GetHash(), 2));
    BOOST_CHECK(c2.fLpShare && !c2.fNote && !c2.fPoolEscrow);
    BOOST_CHECK_EQUAL(c2.nLpUnits, 4000u - POOL_MIN_LIQUIDITY);   // isqrt(4000*4000) - lock

    const Coin& c3 = cache.AccessCoin(COutPoint(tx.GetHash(), 3));
    BOOST_CHECK(c3.fNote && !c3.fPoolEscrow);
    BOOST_CHECK_EQUAL(c3.nNoteUnits, 250u);

    // SWAP dir 2: note payout tagged, escrow updated from payload alone.
    PoolSwap swap;
    swap.nPoolID = 7;
    swap.nPriorNoteReserve = 100000;
    swap.amountPriorBtxReserve = 100000;
    swap.nPriorLpSupply = 100000;
    swap.nDirection = POOL_SWAP_BTX_TO_NOTE;
    swap.nAmountIn = 1000;
    swap.nMinOut = 1;
    swap.nAmountOut = 987;
    swap.vchTraderPubKey = PoolFreshPubKey();
    swap.vchTraderSig = DummySig();
    CMutableTransaction mtxS;
    mtxS.nVersion = TRANSACTION_POOL_VERSION;
    mtxS.nPoolOp = POOL_OP_SWAP;
    AddDummyInputs(mtxS, 3);
    mtxS.vout.emplace_back(POOL_DUST_VALUE, PoolEscrowScript(7));
    mtxS.vout.emplace_back(101000, PoolEscrowScript(7));
    mtxS.vout.emplace_back(POOL_DUST_VALUE, PoolScriptForPubKey(swap.vchTraderPubKey));
    mtxS.vchPoolPayload = EncodePoolPayload(swap);
    BOOST_CHECK_EQUAL(PoolShapeReject(mtxS), "OK");

    CTransaction txS(mtxS);
    AddCoins(cache, txS, 101);
    const Coin& s0 = cache.AccessCoin(COutPoint(txS.GetHash(), 0));
    BOOST_CHECK(s0.fNote && s0.fPoolEscrow);
    BOOST_CHECK_EQUAL(s0.nNoteUnits, 100000u - 987u);
    const Coin& s2 = cache.AccessCoin(COutPoint(txS.GetHash(), 2));
    BOOST_CHECK(s2.fNote && !s2.fPoolEscrow);
    BOOST_CHECK_EQUAL(s2.nNoteUnits, 987u);
}

BOOST_AUTO_TEST_CASE(pool_coin_default_ctor_clean)
{
    // A default-constructed Coin must carry NO pool tags: wallet collectors
    // and validation resolvers probe default-constructed Coins, and an
    // uninitialized fPoolEscrow made every probed output read as pool custody
    // (the Gate-2l finding: the default ctor was missed while the two
    // parameterized ctors were extended - pin all three plus Clear()).
    Coin fresh;
    BOOST_CHECK(!fresh.fPoolEscrow);
    BOOST_CHECK(!fresh.fLpShare);
    BOOST_CHECK_EQUAL(fresh.nLpUnits, 0u);

    Coin tagged(CTxOut(POOL_DUST_VALUE, PoolEscrowScript(1)), 100, false, false, false, uint256());
    BOOST_CHECK(!tagged.fPoolEscrow && !tagged.fLpShare);
    tagged.SetLpShare(1, 5);
    tagged.Clear();
    BOOST_CHECK(!tagged.fPoolEscrow && !tagged.fLpShare);
    BOOST_CHECK_EQUAL(tagged.nLpUnits, 0u);
}

BOOST_AUTO_TEST_CASE(pool_coin_undo_roundtrip)
{
    // The pool tags must survive the undo format, or a reorg-restored escrow
    // coin re-enters the UTXO set anyone-can-spend.
    Coin coin(CTxOut(POOL_DUST_VALUE, PoolEscrowScript(7)), 100, false, false, false, uint256());
    coin.SetNote(7, 123456);
    coin.SetPoolEscrow(7);

    CDataStream ss(SER_DISK, PROTOCOL_VERSION);
    ss << TxInUndoSerializer(&coin);
    Coin coin2;
    TxInUndoDeserializer deser(&coin2);
    ss >> deser;
    BOOST_CHECK(coin2.fPoolEscrow);
    BOOST_CHECK(coin2.fNote);
    BOOST_CHECK_EQUAL(coin2.nNoteUnits, 123456u);
    BOOST_CHECK_EQUAL(coin2.nHouseID, 7);

    Coin lp(CTxOut(POOL_DUST_VALUE, PoolScriptForPubKey(PoolFreshPubKey())), 100, false, false, false, uint256());
    lp.SetLpShare(9, 777);
    CDataStream ss2(SER_DISK, PROTOCOL_VERSION);
    ss2 << TxInUndoSerializer(&lp);
    Coin lp2;
    TxInUndoDeserializer deser2(&lp2);
    ss2 >> deser2;
    BOOST_CHECK(lp2.fLpShare);
    BOOST_CHECK_EQUAL(lp2.nLpUnits, 777u);
    BOOST_CHECK_EQUAL(lp2.nHouseID, 9);

    // Chainstate (Coin) serialization round-trip too.
    CDataStream ss3(SER_DISK, PROTOCOL_VERSION);
    ss3 << coin;
    Coin coin3;
    ss3 >> coin3;
    BOOST_CHECK(coin3.fPoolEscrow && coin3.fNote);
    BOOST_CHECK_EQUAL(coin3.nNoteUnits, 123456u);
}

// Build a spendable coins view + a structurally valid dir-1 SWAP on pool 7:
// vin[0] = note escrow (X=100000), vin[1] = BTX escrow (Y=100000 sats),
// vin[2] = the trader's 1000-unit note, vin[3] = a plain fee coin.
static CMutableTransaction MakeSwapSetup(CCoinsViewCache& cache, PoolSwap& swap,
                                         const std::vector<unsigned char>& traderPub,
                                         uint32_t nTraderDemandHeight = 0)
{
    swap.nPoolID = 7;
    swap.nPriorNoteReserve = 100000;
    swap.amountPriorBtxReserve = 100000;
    swap.nPriorLpSupply = 100000;
    swap.nDirection = POOL_SWAP_NOTE_TO_BTX;
    swap.nAmountIn = 1000;
    swap.nMinOut = 900;
    swap.nAmountOut = 987;
    swap.nNoteChangeUnits = 0;
    swap.vchTraderPubKey = traderPub;
    swap.vchTraderSig = DummySig();

    Coin escrowNote(CTxOut(POOL_DUST_VALUE, PoolEscrowScript(7)), 100, false, false, false, uint256());
    escrowNote.SetNote(7, 100000);
    escrowNote.SetPoolEscrow(7);
    cache.AddCoin(COutPoint(uint256S("0xe0"), 0), std::move(escrowNote), false);

    Coin escrowBtx(CTxOut(100000, PoolEscrowScript(7)), 100, false, false, false, uint256());
    escrowBtx.SetPoolEscrow(7);
    cache.AddCoin(COutPoint(uint256S("0xe1"), 0), std::move(escrowBtx), false);

    Coin traderNote(CTxOut(POOL_DUST_VALUE, PoolScriptForPubKey(traderPub)), 100, false, false, false, uint256());
    traderNote.SetNote(7, 1000, nTraderDemandHeight);
    cache.AddCoin(COutPoint(uint256S("0xf0"), 0), std::move(traderNote), false);

    Coin feeCoin(CTxOut(10000, PoolScriptForPubKey(traderPub)), 100, false, false, false, uint256());
    cache.AddCoin(COutPoint(uint256S("0xf1"), 0), std::move(feeCoin), false);

    CMutableTransaction mtx;
    mtx.nVersion = TRANSACTION_POOL_VERSION;
    mtx.nPoolOp = POOL_OP_SWAP;
    mtx.vin.push_back(CTxIn(COutPoint(uint256S("0xe0"), 0)));
    mtx.vin.push_back(CTxIn(COutPoint(uint256S("0xe1"), 0)));
    mtx.vin.push_back(CTxIn(COutPoint(uint256S("0xf0"), 0)));
    mtx.vin.push_back(CTxIn(COutPoint(uint256S("0xf1"), 0)));
    mtx.vout.emplace_back(POOL_DUST_VALUE, PoolEscrowScript(7));
    mtx.vout.emplace_back(100000 - 987, PoolEscrowScript(7));
    mtx.vout.emplace_back(987, PoolScriptForPubKey(traderPub));
    mtx.vchPoolPayload = EncodePoolPayload(swap);
    return mtx;
}

static std::string PoolInputsReject(const CMutableTransaction& mtx, const CCoinsViewCache& cache)
{
    CValidationState state;
    CAmount fee = 0;
    if (Consensus::CheckTxInputs(CTransaction(mtx), state, cache, 200, fee))
        return "OK";
    return state.GetRejectReason();
}

BOOST_AUTO_TEST_CASE(pool_spend_guard)
{
    const std::vector<unsigned char> traderPub = PoolFreshPubKey();

    // Happy path: the structurally valid swap clears CheckTxInputs.
    {
        CCoinsView base; CCoinsViewCache cache(&base);
        PoolSwap swap;
        CMutableTransaction mtx = MakeSwapSetup(cache, swap, traderPub);
        BOOST_CHECK_EQUAL(PoolShapeReject(mtx), "OK");
        BOOST_CHECK_EQUAL(PoolInputsReject(mtx, cache), "OK");
    }

    // A plain tx cannot sweep the anyone-can-spend pool escrow (reserve drain).
    {
        CCoinsView base; CCoinsViewCache cache(&base);
        PoolSwap swap;
        MakeSwapSetup(cache, swap, traderPub);
        CMutableTransaction drain;
        drain.vin.push_back(CTxIn(COutPoint(uint256S("0xe1"), 0)));
        drain.vout.emplace_back(99000, PoolScriptForPubKey(PoolFreshPubKey()));
        BOOST_CHECK_EQUAL(PoolInputsReject(drain, cache), "bad-txns-spend-pool-coin");
    }

    // A plain tx cannot spend an LP coin.
    {
        CCoinsView base; CCoinsViewCache cache(&base);
        Coin lp(CTxOut(POOL_DUST_VALUE, PoolScriptForPubKey(traderPub)), 100, false, false, false, uint256());
        lp.SetLpShare(7, 500);
        cache.AddCoin(COutPoint(uint256S("0xaa"), 0), std::move(lp), false);
        CMutableTransaction drain;
        drain.vin.push_back(CTxIn(COutPoint(uint256S("0xaa"), 0)));
        drain.vout.emplace_back(500, PoolScriptForPubKey(PoolFreshPubKey()));
        BOOST_CHECK_EQUAL(PoolInputsReject(drain, cache), "bad-txns-spend-lp-coin");
    }

    // Only UNDEMANDED notes enter a pool (operator decision 4).
    {
        CCoinsView base; CCoinsViewCache cache(&base);
        PoolSwap swap;
        CMutableTransaction mtx = MakeSwapSetup(cache, swap, traderPub, 150 /* demanded */);
        BOOST_CHECK_EQUAL(PoolInputsReject(mtx, cache), "bad-pool-demanded-note");
    }

    // Conservation: trader note units must equal amountIn + change exactly.
    {
        CCoinsView base; CCoinsViewCache cache(&base);
        PoolSwap swap;
        CMutableTransaction mtx = MakeSwapSetup(cache, swap, traderPub);
        swap.nAmountIn = 999;   // inputs carry 1000
        // Keep the escrow output consistent with the lie so only conservation trips.
        mtx.vchPoolPayload = EncodePoolPayload(swap);
        BOOST_CHECK_EQUAL(PoolInputsReject(mtx, cache), "bad-pool-swap-conservation");
    }

    // The escrow pair is positional: note side at vin[0], BTX side at vin[1].
    {
        CCoinsView base; CCoinsViewCache cache(&base);
        PoolSwap swap;
        CMutableTransaction mtx = MakeSwapSetup(cache, swap, traderPub);
        std::swap(mtx.vin[0], mtx.vin[1]);
        BOOST_CHECK_EQUAL(PoolInputsReject(mtx, cache), "bad-pool-escrow-position");
    }

    // The spent custody coin must carry the declared prior X byte-exact.
    {
        CCoinsView base; CCoinsViewCache cache(&base);
        PoolSwap swap;
        CMutableTransaction mtx = MakeSwapSetup(cache, swap, traderPub);
        swap.nPriorNoteReserve = 99999;
        swap.nAmountOut = 987;
        mtx.vchPoolPayload = EncodePoolPayload(swap);
        BOOST_CHECK_EQUAL(PoolInputsReject(mtx, cache), "bad-pool-prior-mismatch");
    }

    // Trader notes must be P2PKH of the DECLARED trader.
    {
        CCoinsView base; CCoinsViewCache cache(&base);
        PoolSwap swap;
        CMutableTransaction mtx = MakeSwapSetup(cache, swap, traderPub);
        swap.vchTraderPubKey = PoolFreshPubKey();   // not the note owner
        mtx.vout[2] = CTxOut(987, PoolScriptForPubKey(swap.vchTraderPubKey));
        mtx.vchPoolPayload = EncodePoolPayload(swap);
        BOOST_CHECK_EQUAL(PoolInputsReject(mtx, cache), "bad-pool-note-input-not-owner");
    }

    // REMOVE_LIQ: LP conservation (burn + change == spent units).
    {
        CCoinsView base; CCoinsViewCache cache(&base);
        Coin escrowNote(CTxOut(POOL_DUST_VALUE, PoolEscrowScript(7)), 100, false, false, false, uint256());
        escrowNote.SetNote(7, 100000);
        escrowNote.SetPoolEscrow(7);
        cache.AddCoin(COutPoint(uint256S("0xe0"), 0), std::move(escrowNote), false);
        Coin escrowBtx(CTxOut(100000, PoolEscrowScript(7)), 100, false, false, false, uint256());
        escrowBtx.SetPoolEscrow(7);
        cache.AddCoin(COutPoint(uint256S("0xe1"), 0), std::move(escrowBtx), false);
        Coin lp(CTxOut(POOL_DUST_VALUE, PoolScriptForPubKey(traderPub)), 100, false, false, false, uint256());
        lp.SetLpShare(7, 5000);
        cache.AddCoin(COutPoint(uint256S("0xaa"), 0), std::move(lp), false);
        Coin feeCoin(CTxOut(10000, PoolScriptForPubKey(traderPub)), 100, false, false, false, uint256());
        cache.AddCoin(COutPoint(uint256S("0xac"), 0), std::move(feeCoin), false);

        PoolRemoveLiq rem;
        rem.nPoolID = 7;
        rem.nPriorNoteReserve = 100000;
        rem.amountPriorBtxReserve = 100000;
        rem.nPriorLpSupply = 100000;
        rem.nBurnLp = 4000;                          // spent 5000, change says 0 -> mismatch
        uint64_t noteOut = 0; CAmount btxOut = 0;
        BOOST_CHECK(PoolLpRedeemAmounts(4000, 100000, 100000, 100000, noteOut, btxOut));
        rem.nNoteOut = noteOut;
        rem.amountBtxOut = btxOut;
        rem.nLpChangeUnits = 0;
        rem.vchProviderPubKey = traderPub;
        rem.vchProviderSig = DummySig();

        CMutableTransaction mtx;
        mtx.nVersion = TRANSACTION_POOL_VERSION;
        mtx.nPoolOp = POOL_OP_REMOVE_LIQ;
        mtx.vin.push_back(CTxIn(COutPoint(uint256S("0xe0"), 0)));
        mtx.vin.push_back(CTxIn(COutPoint(uint256S("0xe1"), 0)));
        mtx.vin.push_back(CTxIn(COutPoint(uint256S("0xaa"), 0)));
        mtx.vin.push_back(CTxIn(COutPoint(uint256S("0xac"), 0)));   // plain funding for the change dust
        mtx.vout.emplace_back(POOL_DUST_VALUE, PoolEscrowScript(7));
        mtx.vout.emplace_back(100000 - btxOut, PoolEscrowScript(7));
        mtx.vout.emplace_back(POOL_DUST_VALUE, PoolScriptForPubKey(traderPub));
        mtx.vout.emplace_back(btxOut, PoolScriptForPubKey(traderPub));
        mtx.vchPoolPayload = EncodePoolPayload(rem);
        BOOST_CHECK_EQUAL(PoolShapeReject(mtx), "OK");
        BOOST_CHECK_EQUAL(PoolInputsReject(mtx, cache), "bad-pool-remove-lp-conservation");

        // Fix the change declaration (needs the LP-change output) -> clears.
        rem.nLpChangeUnits = 1000;
        mtx.vout.emplace_back(POOL_DUST_VALUE, PoolScriptForPubKey(traderPub));
        mtx.vchPoolPayload = EncodePoolPayload(rem);
        BOOST_CHECK_EQUAL(PoolShapeReject(mtx), "OK");
        BOOST_CHECK_EQUAL(PoolInputsReject(mtx, cache), "OK");
    }

    // An asset-colored coin cannot enter a pool op (AddCoins' asset branch
    // would mis-tag the outputs).
    {
        CCoinsView base; CCoinsViewCache cache(&base);
        PoolSwap swap;
        CMutableTransaction mtx = MakeSwapSetup(cache, swap, traderPub);
        Coin asset(CTxOut(5000, PoolScriptForPubKey(traderPub)), 100, false, true, false, uint256S("03"));
        cache.AddCoin(COutPoint(uint256S("0xab"), 0), std::move(asset), false);
        mtx.vin.push_back(CTxIn(COutPoint(uint256S("0xab"), 0)));
        BOOST_CHECK_EQUAL(PoolInputsReject(mtx, cache), "bad-pool-colored-input");
    }

    // RETIRE spends the custody pair (op 5 is now an allowed pool-escrow spender)
    // and nothing else; an LP input is rejected (op 5 is not in the fLpShare set).
    {
        CCoinsView base; CCoinsViewCache cache(&base);
        Coin escrowNote(CTxOut(POOL_DUST_VALUE, PoolEscrowScript(7)), 100, false, false, false, uint256());
        escrowNote.SetNote(7, 100000);
        escrowNote.SetPoolEscrow(7);
        cache.AddCoin(COutPoint(uint256S("0xe0"), 0), std::move(escrowNote), false);
        Coin escrowBtx(CTxOut(100000, PoolEscrowScript(7)), 100, false, false, false, uint256());
        escrowBtx.SetPoolEscrow(7);
        cache.AddCoin(COutPoint(uint256S("0xe1"), 0), std::move(escrowBtx), false);
        Coin feeCoin(CTxOut(20000, PoolScriptForPubKey(traderPub)), 100, false, false, false, uint256());
        cache.AddCoin(COutPoint(uint256S("0xac"), 0), std::move(feeCoin), false);

        PoolRetire ret;
        ret.nPoolID = 7;
        ret.nPriorNoteReserve = 100000;
        ret.amountPriorBtxReserve = 100000;
        ret.nPriorLpSupply = POOL_MIN_LIQUIDITY;
        ret.nFeeBps = POOL_FEE_BPS_DEFAULT;
        ret.nCreateHeight = 5;
        ret.vApproverIndex = {0};
        ret.vApproverSig = {DummySig()};

        CMutableTransaction mtx;
        mtx.nVersion = TRANSACTION_POOL_VERSION;
        mtx.nPoolOp = POOL_OP_RETIRE;
        mtx.vin.push_back(CTxIn(COutPoint(uint256S("0xe0"), 0)));
        mtx.vin.push_back(CTxIn(COutPoint(uint256S("0xe1"), 0)));
        mtx.vin.push_back(CTxIn(COutPoint(uint256S("0xac"), 0)));
        mtx.vout.emplace_back(100000, PoolScriptForPubKey(PoolFreshPubKey()));  // floor-BTX payout == Y
        mtx.vchPoolPayload = EncodePoolPayload(ret);
        BOOST_CHECK_EQUAL(PoolShapeReject(mtx), "OK");
        BOOST_CHECK_EQUAL(PoolInputsReject(mtx, cache), "OK");

        // Add an LP coin as an extra input: the fLpShare guard rejects it.
        Coin lp(CTxOut(POOL_DUST_VALUE, PoolScriptForPubKey(traderPub)), 100, false, false, false, uint256());
        lp.SetLpShare(7, 500);
        cache.AddCoin(COutPoint(uint256S("0xaa"), 0), std::move(lp), false);
        CMutableTransaction badLp = mtx;
        badLp.vin.push_back(CTxIn(COutPoint(uint256S("0xaa"), 0)));
        BOOST_CHECK_EQUAL(PoolInputsReject(badLp, cache), "bad-txns-spend-lp-coin");
    }
}

//
// T-c4/T-c5: contextual ops (priors, house charter, custody identity, formula).
//

// An effectively-Open house whose single partner holds `key` (threshold 1),
// attested recently enough to be Open at test heights ~1100.
static CHouse MakeOpenPoolHouse(uint32_t nHouseID, const CKey& key)
{
    CHouse house;
    house.nHouseID = nHouseID;
    house.houseID = uint256S("f00d");
    house.nTier = HOUSE_TIER_MULTI_PARTNER;
    house.nThresholdM = 1;
    house.status = HOUSE_STATUS_OPEN;
    house.nRegisteredHeight = 1000;
    house.nLastAttestHeight = 1000;
    HousePartner p;
    const CPubKey pub = key.GetPubKey();
    p.vchPubKey = std::vector<unsigned char>(pub.begin(), pub.end());
    p.amountPledge = 100 * COIN;
    p.status = HOUSE_PARTNER_ACTIVE;
    house.vPartner.Add(p);
    return house;
}

static std::vector<unsigned char> SignHash(const CKey& key, const uint256& hash)
{
    std::vector<unsigned char> vchSig;
    BOOST_REQUIRE(key.Sign(hash, vchSig));
    return vchSig;
}

// UF4-1 (security 11-23: pin the pool cases on both paths): the same refusal scores 100 in a block and 0 on the
// mempool path (a house's effective status can change between blocks with nothing confirmed).
static void CheckPoolRefusalScores(const CMutableTransaction& mtx, int nHeight,
                                   const std::function<bool(uint32_t, CPool&)>& fnGetPool,
                                   const std::function<bool(uint32_t, CHouse&)>& fnGetHouse,
                                   const std::string& strReason)
{
    for (const bool fMempool : {false, true}) {
        CValidationState state; CPool poolOut; CHouse houseOut;
        bool fHouseChanged = false, fPoolRetired = false;
        BOOST_CHECK(!CheckPoolOperation(CTransaction(mtx), state, nHeight, fnGetPool, fnGetHouse, poolOut, houseOut,
                                        fHouseChanged, fPoolRetired, fMempool ? OpPath::ATMP : OpPath::BLOCK));
        BOOST_CHECK_EQUAL(state.GetRejectReason(), strReason);
        int nDoS = -1;
        BOOST_CHECK(state.IsInvalid(nDoS));
        BOOST_CHECK_MESSAGE(nDoS == (fMempool ? 0 : 100), strReason << (fMempool ? " on the mempool path" : " in a block")
                                                                 << " scores " << nDoS << " (UF4-1)");
    }
}

static std::string PoolCtxReject(const CMutableTransaction& mtx, int nHeight,
                                 const std::function<bool(uint32_t, CPool&)>& fnGetPool,
                                 const std::function<bool(uint32_t, CHouse&)>& fnGetHouse,
                                 CPool& poolOut)
{
    CValidationState state;
    CHouse houseOut;
    bool fHouseChanged = false, fPoolRetired = false;
    if (CheckPoolOperation(CTransaction(mtx), state, nHeight, fnGetPool, fnGetHouse,
                           poolOut, houseOut, fHouseChanged, fPoolRetired, OpPath::BLOCK))
        return "OK";
    return state.GetRejectReason();
}

/** RETIRE-aware variant: exposes the burned house + fPoolRetired for the
 * contextual retire tests. */
static std::string PoolCtxRetire(const CMutableTransaction& mtx, int nHeight,
                                 const std::function<bool(uint32_t, CPool&)>& fnGetPool,
                                 const std::function<bool(uint32_t, CHouse&)>& fnGetHouse,
                                 CHouse& houseOut, bool& fPoolRetired)
{
    CValidationState state;
    CPool poolOut;
    bool fHouseChanged = false;
    fPoolRetired = false;
    if (CheckPoolOperation(CTransaction(mtx), state, nHeight, fnGetPool, fnGetHouse,
                           poolOut, houseOut, fHouseChanged, fPoolRetired, OpPath::BLOCK))
        return "OK";
    return state.GetRejectReason();
}

BOOST_AUTO_TEST_CASE(pool_closed_until_time)
{
    // Every house note pool op is refused before nNotePoolTime, before any payload or DB check.
    const auto fnNoPool = [](uint32_t, CPool&) { return false; };
    const auto fnNoHouse = [](uint32_t, CHouse&) { return false; };
    for (uint8_t op : {POOL_OP_CREATE, POOL_OP_ADD_LIQ, POOL_OP_REMOVE_LIQ, POOL_OP_SWAP, POOL_OP_RETIRE}) {
        CMutableTransaction mtx;
        mtx.nVersion = TRANSACTION_POOL_VERSION;
        mtx.nPoolOp = op;
        CPool poolOut;
        SetNotePoolTime(Consensus::LATER_RULE_NEVER);
        BOOST_CHECK_EQUAL(PoolCtxReject(mtx, 1000000, fnNoPool, fnNoHouse, poolOut), "bad-pool-closed");
        // Open: the closure no longer applies, and the op fails on its own checks instead.
        SetNotePoolTime(0);
        BOOST_CHECK(PoolCtxReject(mtx, 1, fnNoPool, fnNoHouse, poolOut) != "bad-pool-closed");
    }
}

BOOST_AUTO_TEST_CASE(pool_contextual_create)
{
    CKey partnerKey, creatorKey;
    partnerKey.MakeNewKey(true);
    creatorKey.MakeNewKey(true);
    const CPubKey creatorPub = creatorKey.GetPubKey();

    const CHouse houseOpen = MakeOpenPoolHouse(7, partnerKey);
    auto fnGetHouse = [&](uint32_t nID, CHouse& h) {
        if (nID != 7) return false;
        h = houseOpen;
        return true;
    };
    auto fnNoPool = [](uint32_t, CPool&) { return false; };

    PoolCreate create;
    create.nPoolID = 7;
    create.nFeeBps = POOL_FEE_BPS_DEFAULT;
    create.nInitNoteUnits = 4000;
    create.amountInitBtx = 4000;
    create.nNoteChangeUnits = 0;
    create.vchCreatorPubKey = std::vector<unsigned char>(creatorPub.begin(), creatorPub.end());

    CMutableTransaction mtx;
    mtx.nVersion = TRANSACTION_POOL_VERSION;
    mtx.nPoolOp = POOL_OP_CREATE;
    AddDummyInputs(mtx, 2);
    mtx.vout.emplace_back(POOL_DUST_VALUE, PoolEscrowScript(7));
    mtx.vout.emplace_back(4000, PoolEscrowScript(7));
    mtx.vout.emplace_back(POOL_DUST_VALUE, PoolScriptForPubKey(create.vchCreatorPubKey));

    // Sign over the REAL prevouts/outputs (payload is outside both hashes).
    const uint256 sighash = PoolCreateSigHash(C1With(mtx, &CMutableTransaction::vchPoolPayload, create), uint256S("f00d"));
    create.vchCreatorSig = SignHash(creatorKey, sighash);
    create.vApproverIndex = {0};
    create.vApproverSig = {SignHash(partnerKey, sighash)};
    mtx.vchPoolPayload = EncodePoolPayload(create);

    CPool poolOut;
    BOOST_CHECK_EQUAL(PoolCtxReject(mtx, 1100, fnNoPool, fnGetHouse, poolOut), "OK");
    BOOST_CHECK_EQUAL(poolOut.nPoolID, 7);
    BOOST_CHECK_EQUAL(poolOut.nFeeBps, POOL_FEE_BPS_DEFAULT);
    BOOST_CHECK_EQUAL(poolOut.nNoteReserve, 4000u);
    BOOST_CHECK_EQUAL(poolOut.amountBtxReserve, 4000);
    BOOST_CHECK_EQUAL(poolOut.nLpSupply, 4000u);
    BOOST_CHECK(poolOut.outNote == COutPoint(CTransaction(mtx).GetHash(), 0));
    BOOST_CHECK(poolOut.outBtx == COutPoint(CTransaction(mtx).GetHash(), 1));
    BOOST_CHECK_EQUAL(poolOut.nCreateHeight, 1100);

    // One pool per house, forever.
    auto fnHavePool = [&](uint32_t nID, CPool& p) {
        if (nID != 7) return false;
        p = poolOut;
        return true;
    };
    BOOST_CHECK_EQUAL(PoolCtxReject(mtx, 1100, fnHavePool, fnGetHouse, poolOut), "bad-pool-already-exists");

    // Unknown house.
    auto fnNoHouse = [](uint32_t, CHouse&) { return false; };
    BOOST_CHECK_EQUAL(PoolCtxReject(mtx, 1100, fnNoPool, fnNoHouse, poolOut), "bad-pool-unknown-house");

    // Not effectively Open (gram-notes release: a live protest - an unpaid demand - is what stresses a house now).
    CHouse houseStale = houseOpen;
    houseStale.nProtestOpen = 1;
    houseStale.nProtestHeight = 1000;
    auto fnGetStale = [&](uint32_t nID, CHouse& h) {
        if (nID != 7) return false;
        h = houseStale;
        return true;
    };
    BOOST_CHECK_EQUAL(PoolCtxReject(mtx, 1100, fnNoPool, fnGetStale, poolOut), "bad-pool-create-house-not-open");
    CheckPoolRefusalScores(mtx, 1100, fnNoPool, fnGetStale, "bad-pool-create-house-not-open");

    // A non-partner approver signature is refused (the charter is M-of-N).
    PoolCreate cBad = create;
    cBad.vApproverSig = {SignHash(creatorKey, sighash)};
    CMutableTransaction mtxBad = mtx;
    mtxBad.vchPoolPayload = EncodePoolPayload(cBad);
    BOOST_CHECK_EQUAL(PoolCtxReject(mtxBad, 1100, fnNoPool, fnGetHouse, poolOut), "bad-pool-create-approver");

    // A creator sig over different prevouts is refused (R-i6 binding).
    CMutableTransaction mtxMoved = mtx;
    mtxMoved.vin[1] = CTxIn(COutPoint(uint256S("0xdead"), 3));
    BOOST_CHECK_EQUAL(PoolCtxReject(mtxMoved, 1100, fnNoPool, fnGetHouse, poolOut), "bad-pool-create-approver");
}

BOOST_AUTO_TEST_CASE(pool_contextual_add_remove_swap)
{
    CKey userKey;
    userKey.MakeNewKey(true);
    const CPubKey userPub = userKey.GetPubKey();
    const std::vector<unsigned char> userPubV(userPub.begin(), userPub.end());

    CPool pool;
    pool.nPoolID = 7;
    pool.nFeeBps = 30;
    pool.nNoteReserve = 100000;
    pool.amountBtxReserve = 100000;
    pool.nLpSupply = 100000;
    pool.outNote = COutPoint(uint256S("0xe0"), 0);
    pool.outBtx = COutPoint(uint256S("0xe1"), 0);
    pool.nCreateHeight = 500;

    auto fnGetPool = [&](uint32_t nID, CPool& p) {
        if (nID != 7) return false;
        p = pool;
        return true;
    };
    auto fnNoHouse = [](uint32_t, CHouse&) { return false; };   // only CREATE reads the house

    // --- ADD_LIQ happy path ---
    PoolAddLiq add;
    add.nPoolID = 7;
    add.nPriorNoteReserve = 100000;
    add.amountPriorBtxReserve = 100000;
    add.nPriorLpSupply = 100000;
    add.nAddNoteUnits = 100;
    add.amountAddBtx = 100;
    add.nLpMinted = 100;
    add.nNoteChangeUnits = 0;
    add.vchProviderPubKey = userPubV;

    CMutableTransaction mtxA;
    mtxA.nVersion = TRANSACTION_POOL_VERSION;
    mtxA.nPoolOp = POOL_OP_ADD_LIQ;
    mtxA.vin.push_back(CTxIn(pool.outNote));
    mtxA.vin.push_back(CTxIn(pool.outBtx));
    mtxA.vin.push_back(CTxIn(COutPoint(uint256S("0xf0"), 0)));
    mtxA.vout.emplace_back(POOL_DUST_VALUE, PoolEscrowScript(7));
    mtxA.vout.emplace_back(100100, PoolEscrowScript(7));
    mtxA.vout.emplace_back(POOL_DUST_VALUE, PoolScriptForPubKey(userPubV));
    add.vchProviderSig = SignHash(userKey, PoolAddLiqSigHash(C1With(mtxA, &CMutableTransaction::vchPoolPayload, add)));
    mtxA.vchPoolPayload = EncodePoolPayload(add);

    CPool poolOut;
    BOOST_CHECK_EQUAL(PoolCtxReject(mtxA, 1100, fnGetPool, fnNoHouse, poolOut), "OK");
    BOOST_CHECK_EQUAL(poolOut.nNoteReserve, 100100u);
    BOOST_CHECK_EQUAL(poolOut.amountBtxReserve, 100100);
    BOOST_CHECK_EQUAL(poolOut.nLpSupply, 100100u);
    BOOST_CHECK(poolOut.outNote == COutPoint(CTransaction(mtxA).GetHash(), 0));
    BOOST_CHECK_EQUAL(poolOut.nFeeBps, 30);          // immutable
    BOOST_CHECK_EQUAL(poolOut.nCreateHeight, 500);   // immutable

    // Stale priors: the pool moved since this op was signed.
    CPool poolMoved = pool;
    poolMoved.nNoteReserve = 100001;
    auto fnGetMoved = [&](uint32_t nID, CPool& p) {
        if (nID != 7) return false;
        p = poolMoved;
        return true;
    };
    BOOST_CHECK_EQUAL(PoolCtxReject(mtxA, 1100, fnGetMoved, fnNoHouse, poolOut), "bad-pool-priors-mismatch");

    // Wrong custody outpoint: same tags, not THE canonical coin (signed over it: RULE-A S6 checks the signature
    // first).
    CMutableTransaction mtxWrong = mtxA;
    mtxWrong.vin[0] = CTxIn(COutPoint(uint256S("0xbeef"), 0));
    {
        PoolAddLiq a = add;
        a.vchProviderSig =
            SignHash(userKey, PoolAddLiqSigHash(C1With(mtxWrong, &CMutableTransaction::vchPoolPayload, a)));
        mtxWrong.vchPoolPayload = EncodePoolPayload(a);
    }
    BOOST_CHECK_EQUAL(PoolCtxReject(mtxWrong, 1100, fnGetPool, fnNoHouse, poolOut), "bad-pool-wrong-escrow-outpoint");

    // Provider sig must bind the payload (flip a field after signing).
    PoolAddLiq addLie = add;
    addLie.nLpMinted = 99;   // the signature is checked first (RULE-A S6), before the priors and the outpoints
    CMutableTransaction mtxLie = mtxA;
    mtxLie.vchPoolPayload = EncodePoolPayload(addLie);
    BOOST_CHECK_EQUAL(PoolCtxReject(mtxLie, 1100, fnGetPool, fnNoHouse, poolOut), "bad-pool-add-sig");

    // Unknown pool.
    auto fnNoPool = [](uint32_t, CPool&) { return false; };
    BOOST_CHECK_EQUAL(PoolCtxReject(mtxA, 1100, fnNoPool, fnNoHouse, poolOut), "bad-pool-unknown-pool");

    // --- SWAP: the formula runs with the STORED fee ---
    PoolSwap swap;
    swap.nPoolID = 7;
    swap.nPriorNoteReserve = 100000;
    swap.amountPriorBtxReserve = 100000;
    swap.nPriorLpSupply = 100000;
    swap.nDirection = POOL_SWAP_NOTE_TO_BTX;
    swap.nAmountIn = 1000;
    swap.nMinOut = 900;
    swap.nAmountOut = 987;   // PoolSwapOut(1000, 100000, 100000, 30)
    swap.nNoteChangeUnits = 0;
    swap.vchTraderPubKey = userPubV;

    CMutableTransaction mtxS;
    mtxS.nVersion = TRANSACTION_POOL_VERSION;
    mtxS.nPoolOp = POOL_OP_SWAP;
    mtxS.vin.push_back(CTxIn(pool.outNote));
    mtxS.vin.push_back(CTxIn(pool.outBtx));
    mtxS.vin.push_back(CTxIn(COutPoint(uint256S("0xf0"), 0)));
    mtxS.vout.emplace_back(POOL_DUST_VALUE, PoolEscrowScript(7));
    mtxS.vout.emplace_back(100000 - 987, PoolEscrowScript(7));
    mtxS.vout.emplace_back(987, PoolScriptForPubKey(userPubV));
    swap.vchTraderSig = SignHash(userKey, PoolSwapSigHash(C1With(mtxS, &CMutableTransaction::vchPoolPayload, swap)));
    mtxS.vchPoolPayload = EncodePoolPayload(swap);

    BOOST_CHECK_EQUAL(PoolCtxReject(mtxS, 1100, fnGetPool, fnNoHouse, poolOut), "OK");
    BOOST_CHECK_EQUAL(poolOut.nNoteReserve, 101000u);
    BOOST_CHECK_EQUAL(poolOut.amountBtxReserve, 100000 - 987);
    BOOST_CHECK_EQUAL(poolOut.nLpSupply, 100000u);   // swaps never mint shares

    // A wrong out amount fails the formula (sig re-done so ONLY the formula trips).
    PoolSwap swapBad = swap;
    swapBad.nAmountOut = 986;
    CMutableTransaction mtxSBad = mtxS;
    mtxSBad.vout[1] = CTxOut(100000 - 986, PoolEscrowScript(7));
    mtxSBad.vout[2] = CTxOut(986, PoolScriptForPubKey(userPubV));
    swapBad.vchTraderSig = SignHash(userKey, PoolSwapSigHash(C1With(mtxSBad, &CMutableTransaction::vchPoolPayload, swapBad)));
    mtxSBad.vchPoolPayload = EncodePoolPayload(swapBad);
    BOOST_CHECK_EQUAL(PoolCtxReject(mtxSBad, 1100, fnGetPool, fnNoHouse, poolOut), "bad-pool-swap-formula");

    // Direction 2 happy path: sats in, notes out, same formula both ways.
    PoolSwap swap2;
    swap2.nPoolID = 7;
    swap2.nPriorNoteReserve = 100000;
    swap2.amountPriorBtxReserve = 100000;
    swap2.nPriorLpSupply = 100000;
    swap2.nDirection = POOL_SWAP_BTX_TO_NOTE;
    swap2.nAmountIn = 1000;
    swap2.nMinOut = 900;
    swap2.nAmountOut = 987;
    swap2.nNoteChangeUnits = 0;
    swap2.vchTraderPubKey = userPubV;

    CMutableTransaction mtxS2;
    mtxS2.nVersion = TRANSACTION_POOL_VERSION;
    mtxS2.nPoolOp = POOL_OP_SWAP;
    mtxS2.vin.push_back(CTxIn(pool.outNote));
    mtxS2.vin.push_back(CTxIn(pool.outBtx));
    mtxS2.vin.push_back(CTxIn(COutPoint(uint256S("0xf1"), 0)));
    mtxS2.vout.emplace_back(POOL_DUST_VALUE, PoolEscrowScript(7));
    mtxS2.vout.emplace_back(101000, PoolEscrowScript(7));
    mtxS2.vout.emplace_back(POOL_DUST_VALUE, PoolScriptForPubKey(userPubV));
    swap2.vchTraderSig = SignHash(userKey, PoolSwapSigHash(C1With(mtxS2, &CMutableTransaction::vchPoolPayload, swap2)));
    mtxS2.vchPoolPayload = EncodePoolPayload(swap2);

    BOOST_CHECK_EQUAL(PoolCtxReject(mtxS2, 1100, fnGetPool, fnNoHouse, poolOut), "OK");
    BOOST_CHECK_EQUAL(poolOut.nNoteReserve, 100000u - 987u);
    BOOST_CHECK_EQUAL(poolOut.amountBtxReserve, 101000);

    // --- REMOVE_LIQ happy path ---
    PoolRemoveLiq rem;
    rem.nPoolID = 7;
    rem.nPriorNoteReserve = 100000;
    rem.amountPriorBtxReserve = 100000;
    rem.nPriorLpSupply = 100000;
    rem.nBurnLp = 5000;
    rem.nNoteOut = 5000;
    rem.amountBtxOut = 5000;
    rem.nLpChangeUnits = 0;
    rem.vchProviderPubKey = userPubV;

    CMutableTransaction mtxR;
    mtxR.nVersion = TRANSACTION_POOL_VERSION;
    mtxR.nPoolOp = POOL_OP_REMOVE_LIQ;
    mtxR.vin.push_back(CTxIn(pool.outNote));
    mtxR.vin.push_back(CTxIn(pool.outBtx));
    mtxR.vin.push_back(CTxIn(COutPoint(uint256S("0xaa"), 0)));
    mtxR.vout.emplace_back(POOL_DUST_VALUE, PoolEscrowScript(7));
    mtxR.vout.emplace_back(95000, PoolEscrowScript(7));
    mtxR.vout.emplace_back(POOL_DUST_VALUE, PoolScriptForPubKey(userPubV));
    mtxR.vout.emplace_back(5000, PoolScriptForPubKey(userPubV));
    rem.vchProviderSig = SignHash(userKey, PoolRemoveLiqSigHash(C1With(mtxR, &CMutableTransaction::vchPoolPayload, rem)));
    mtxR.vchPoolPayload = EncodePoolPayload(rem);

    BOOST_CHECK_EQUAL(PoolCtxReject(mtxR, 1100, fnGetPool, fnNoHouse, poolOut), "OK");
    BOOST_CHECK_EQUAL(poolOut.nNoteReserve, 95000u);
    BOOST_CHECK_EQUAL(poolOut.amountBtxReserve, 95000);
    BOOST_CHECK_EQUAL(poolOut.nLpSupply, 95000u);
}

BOOST_AUTO_TEST_CASE(pool_contextual_retire)
{
    CKey partnerKey, redeemKey;
    partnerKey.MakeNewKey(true);
    redeemKey.MakeNewKey(true);
    const CPubKey redeemPub = redeemKey.GetPubKey();
    const std::vector<unsigned char> redeemPubV(redeemPub.begin(), redeemPub.end());

    // A floored pool: all issued LP removed, only the never-issued locked floor
    // (S == POOL_MIN_LIQUIDITY) remains. Its residual X + Y back nobody.
    CPool pool;
    pool.nPoolID = 7;
    pool.nFeeBps = 30;
    pool.nNoteReserve = 5000;
    pool.amountBtxReserve = 5000;
    pool.nLpSupply = POOL_MIN_LIQUIDITY;
    pool.outNote = COutPoint(uint256S("0xe0"), 0);
    pool.outBtx = COutPoint(uint256S("0xe1"), 0);
    pool.nCreateHeight = 500;
    auto fnGetPool = [&](uint32_t nID, CPool& p) {
        if (nID != 7) return false;
        p = pool; return true;
    };

    CHouse houseOpen = MakeOpenPoolHouse(7, partnerKey);
    houseOpen.nMintedUnits = 5000;                 // exactly the residual -> burns to 0
    houseOpen.vchRedemptionDestPK = redeemPubV;
    auto fnGetHouse = [&](uint32_t nID, CHouse& h) {
        if (nID != 7) return false;
        h = houseOpen; return true;
    };

    // Every RETIRE tx here shares the custody pair + a plain fee input + the
    // forced floor-BTX payout (P2PKH(redeemPubV), value == Y). Only the payload
    // differs, and neither hashPrevouts nor hashOutputs depends on the payload.
    auto buildRetire = [&](const PoolRetire& payload) {
        CMutableTransaction mtx;
        mtx.nVersion = TRANSACTION_POOL_VERSION;
        mtx.nPoolOp = POOL_OP_RETIRE;
        mtx.vin.push_back(CTxIn(pool.outNote));
        mtx.vin.push_back(CTxIn(pool.outBtx));
        mtx.vin.push_back(CTxIn(COutPoint(uint256S("0xf0"), 0)));
        mtx.vout.emplace_back(5000, PoolScriptForPubKey(redeemPubV));
        mtx.vchPoolPayload = EncodePoolPayload(payload);
        return mtx;
    };

    PoolRetire tmpl;
    tmpl.nPoolID = 7;
    tmpl.nPriorNoteReserve = 5000;
    tmpl.amountPriorBtxReserve = 5000;
    tmpl.nPriorLpSupply = POOL_MIN_LIQUIDITY;
    tmpl.nFeeBps = 30;
    tmpl.nCreateHeight = 500;

    const CMutableTransaction mtxTmpl = buildRetire(tmpl);
    const uint256 sighash = PoolRetireSigHash(C1With(mtxTmpl, &CMutableTransaction::vchPoolPayload, tmpl), uint256S("f00d"));

    // --- M-of-N happy path (valid at effective Open) ---
    PoolRetire mn = tmpl;
    mn.vApproverIndex = {0};
    mn.vApproverSig = {SignHash(partnerKey, sighash)};
    const CMutableTransaction mtx = buildRetire(mn);

    CHouse houseOut;
    bool fRetired = false;
    BOOST_CHECK_EQUAL(PoolCtxRetire(mtx, 1100, fnGetPool, fnGetHouse, houseOut, fRetired), "OK");
    BOOST_CHECK(fRetired);
    BOOST_CHECK_EQUAL(houseOut.nMintedUnits, 0u);   // liabilities reach 0 -> WINDDOWN/settle reachable

    // Unknown pool.
    auto fnNoPool = [](uint32_t, CPool&) { return false; };
    BOOST_CHECK_EQUAL(PoolCtxRetire(mtx, 1100, fnNoPool, fnGetHouse, houseOut, fRetired), "bad-pool-unknown-pool");

    // Priors mismatch (fee differs from the record - the payload carries the full
    // prior record so undo is payload-only).
    {
        PoolRetire r = mn; r.nFeeBps = 31;
        CMutableTransaction bad = buildRetire(r);
        r.vApproverSig = {SignHash(partnerKey, PoolRetireSigHash(C1With(bad, &CMutableTransaction::vchPoolPayload, r),
                                                                 uint256S("f00d")))};
        bad.vchPoolPayload = EncodePoolPayload(r);
        BOOST_CHECK_EQUAL(PoolCtxRetire(bad, 1100, fnGetPool, fnGetHouse, houseOut, fRetired), "bad-pool-retire-priors-mismatch");
    }

    // Not at the floor: record AND payload agree on S = MIN+1 (priors match), so
    // the dedicated floor gate rejects.
    {
        CPool poolAbove = pool; poolAbove.nLpSupply = POOL_MIN_LIQUIDITY + 1;
        auto fnAbove = [&](uint32_t nID, CPool& p){ if (nID != 7) return false; p = poolAbove; return true; };
        PoolRetire r = mn; r.nPriorLpSupply = POOL_MIN_LIQUIDITY + 1;
        CMutableTransaction bad = buildRetire(r);
        r.vApproverSig = {SignHash(partnerKey, PoolRetireSigHash(C1With(bad, &CMutableTransaction::vchPoolPayload, r),
                                                                 uint256S("f00d")))};
        bad.vchPoolPayload = EncodePoolPayload(r);
        BOOST_CHECK_EQUAL(PoolCtxRetire(bad, 1100, fnAbove, fnGetHouse, houseOut, fRetired), "bad-pool-retire-not-floor");
    }

    // Custody outpoint mismatch (vin[0] is not the record's outNote), signed over it: the outpoint check runs after
    // the approvers (RULE-A S6).
    {
        CMutableTransaction bad = mtx;
        bad.vin[0] = CTxIn(COutPoint(uint256S("0xbeef"), 1));
        PoolRetire r = mn;
        r.vApproverSig = {SignHash(partnerKey, PoolRetireSigHash(C1With(bad, &CMutableTransaction::vchPoolPayload, r),
                                                                 uint256S("f00d")))};
        bad.vchPoolPayload = EncodePoolPayload(r);
        BOOST_CHECK_EQUAL(PoolCtxRetire(bad, 1100, fnGetPool, fnGetHouse, houseOut, fRetired), "bad-pool-wrong-escrow-outpoint");
    }

    // Underflow: house.nMintedUnits < X.
    {
        CHouse houseLow = houseOpen; houseLow.nMintedUnits = 4999;
        auto fnLow = [&](uint32_t nID, CHouse& h){ if (nID != 7) return false; h = houseLow; return true; };
        BOOST_CHECK_EQUAL(PoolCtxRetire(mtx, 1100, fnGetPool, fnLow, houseOut, fRetired), "bad-pool-retire-underflow");
    }

    // M-of-N approver signature by a non-partner key.
    {
        PoolRetire r = mn;
        r.vApproverSig = {SignHash(redeemKey, sighash)};
        CMutableTransaction bad = buildRetire(r);
        BOOST_CHECK_EQUAL(PoolCtxRetire(bad, 1100, fnGetPool, fnGetHouse, houseOut, fRetired), "bad-pool-retire-approver");
    }

    // Wrong payout destination (auth valid, but vout[0] is not P2PKH(destPK)).
    {
        CMutableTransaction bad = buildRetire(mn);
        bad.vout[0] = CTxOut(5000, PoolScriptForPubKey(PoolFreshPubKey()));
        PoolRetire r = mn;
        r.vApproverSig = {SignHash(partnerKey, PoolRetireSigHash(C1With(bad, &CMutableTransaction::vchPoolPayload, r), uint256S("f00d")))};
        bad.vchPoolPayload = EncodePoolPayload(r);
        BOOST_CHECK_EQUAL(PoolCtxRetire(bad, 1100, fnGetPool, fnGetHouse, houseOut, fRetired), "bad-pool-retire-payout");
    }

    // --- Single-partner path: rejected at effective Open, accepted at Insolvent ---
    PoolRetire sp = tmpl;
    sp.nTriggerPartnerIndex = 0;
    sp.vchTriggerSig = SignHash(partnerKey, PoolRetireSigHash(C1With(mtxTmpl, &CMutableTransaction::vchPoolPayload, sp), uint256S("f00d")));
    const CMutableTransaction spTx = buildRetire(sp);
    BOOST_CHECK_EQUAL(PoolCtxRetire(spTx, 1100, fnGetPool, fnGetHouse, houseOut, fRetired),
                      "bad-pool-retire-trigger-not-insolvent");
    CheckPoolRefusalScores(spTx, 1100, fnGetPool, fnGetHouse, "bad-pool-retire-trigger-not-insolvent");

    CHouse houseInsolvent = houseOpen;
    houseInsolvent.status = HOUSE_STATUS_INSOLVENT;   // materialized -> effective Insolvent
    auto fnInsolvent = [&](uint32_t nID, CHouse& h){ if (nID != 7) return false; h = houseInsolvent; return true; };
    BOOST_CHECK_EQUAL(PoolCtxRetire(spTx, 1100, fnGetPool, fnInsolvent, houseOut, fRetired), "OK");
    BOOST_CHECK(fRetired);
    BOOST_CHECK_EQUAL(houseOut.nMintedUnits, 0u);

    // A SETTLED trigger partner may not fire the single-partner path.
    {
        CHouse h = houseInsolvent;
        h.vPartner.Edit(0).status = HOUSE_PARTNER_SETTLED;
        auto fnSettled = [&](uint32_t nID, CHouse& hh){ if (nID != 7) return false; hh = h; return true; };
        BOOST_CHECK_EQUAL(PoolCtxRetire(spTx, 1100, fnGetPool, fnSettled, houseOut, fRetired), "bad-pool-retire-trigger-settled");
    }
}

BOOST_FIXTURE_TEST_CASE(later_rule_on_median_time, TestingSetup)
{
    // No forks (D-2026-11-05-3): a later rule is on for the block at nHeight once its parent's median time past has
    // reached the switch time. TestingSetup's active chain is the genesis block alone.
    LOCK(cs_main);
    const int64_t nMtp = chainActive[0]->GetMedianTimePast();
    BOOST_CHECK(LaterRuleOn(nMtp, 1));                         // at the time: on
    BOOST_CHECK(LaterRuleOn(nMtp - 1, 1));                     // after it: on
    BOOST_CHECK(!LaterRuleOn(nMtp + 1, 1));                    // before it: off
    BOOST_CHECK(!LaterRuleOn(nMtp, 2));                        // no parent on the active chain: off
    BOOST_CHECK(LaterRuleOn(0, 1000000));                      // 0: from genesis, any height
    BOOST_CHECK(!LaterRuleOn(Consensus::LATER_RULE_NEVER, 1)); // never
    // Main's time is the end of Michael's bidding.
    BOOST_CHECK_EQUAL(Consensus::LATER_RULES_TIME_MAIN, 1824940800);
}

// RULE-A S9 (TR1-6): ApplyPoolCoinTags takes a per-tx cache, so AddCoins and the mempool view's tagging at admission
// decode a pool tx's payload once for all its outputs, not once per output; the tags are the uncached ones. Each op the
// tagger decodes (CREATE, ADD_LIQ, REMOVE_LIQ, both SWAP directions), padded with 200 plain outputs.
BOOST_AUTO_TEST_CASE(rulea_s9_pool_tags_decode_once_per_tx)
{
    const std::vector<unsigned char> vchPub = PoolFreshPubKey();
    auto fnOp = [](uint8_t nOp, const std::vector<unsigned char>& vchPayload) {
        CMutableTransaction m;
        m.nVersion = TRANSACTION_POOL_VERSION;
        m.nPoolOp = nOp;
        AddDummyInputs(m, 2);
        m.vchPoolPayload = vchPayload;
        return m;
    };
    std::vector<CMutableTransaction> vTx;
    {
        PoolCreate c;
        CMutableTransaction m = ValidCreateTx(c);
        c.nNoteChangeUnits = 250;
        m.vchPoolPayload = EncodePoolPayload(c);
        vTx.push_back(m);
    }
    {
        PoolAddLiq a;
        a.nPoolID = 7;
        a.nPriorNoteReserve = 4000;
        a.nAddNoteUnits = 100;
        a.nLpMinted = 90;
        a.nNoteChangeUnits = 3;
        vTx.push_back(fnOp(POOL_OP_ADD_LIQ, EncodePoolPayload(a)));
    }
    {
        PoolRemoveLiq r;
        r.nPoolID = 7;
        r.nPriorNoteReserve = 4000;
        r.nNoteOut = 100;
        r.amountBtxOut = 100;
        r.nLpChangeUnits = 5;
        vTx.push_back(fnOp(POOL_OP_REMOVE_LIQ, EncodePoolPayload(r)));
    }
    for (const uint8_t nDir : {POOL_SWAP_NOTE_TO_BTX, POOL_SWAP_BTX_TO_NOTE}) {
        PoolSwap w;
        w.nPoolID = 7;
        w.nDirection = nDir;
        w.nPriorNoteReserve = 4000;
        w.nAmountIn = 10;
        w.nAmountOut = 9;
        w.nNoteChangeUnits = nDir == POOL_SWAP_NOTE_TO_BTX ? 2 : 0;
        vTx.push_back(fnOp(POOL_OP_SWAP, EncodePoolPayload(w)));
    }
    for (CMutableTransaction& m : vTx) {
        while (m.vout.size() < 5)
            m.vout.emplace_back(POOL_DUST_VALUE, PoolScriptForPubKey(vchPub));
        for (int k = 0; k < 200; k++)
            m.vout.emplace_back(1000, PoolScriptForPubKey(vchPub));
        const CTransaction tx(m);
        BOOST_TEST_MESSAGE("pool op " << (int)tx.nPoolOp);

        // Uncached (the default, as before): one decode per output.
        uint64_t n0 = PoolTagDecodesForTest();
        std::vector<Coin> vPlain(tx.vout.size());
        for (uint32_t n = 0; n < tx.vout.size(); n++)
            ApplyPoolCoinTags(tx, n, vPlain[n]);
        BOOST_CHECK_EQUAL(PoolTagDecodesForTest() - n0, tx.vout.size());

        // AddCoins: one.
        CCoinsView base;
        CCoinsViewCache cache(&base);
        n0 = PoolTagDecodesForTest();
        AddCoins(cache, tx, 100);
        BOOST_CHECK_EQUAL(PoolTagDecodesForTest() - n0, 1u);

        // The mempool tags a FreeBank tx's outputs once, at admission: one.
        CTxMemPool pool;
        TestMemPoolEntryHelper entry;
        n0 = PoolTagDecodesForTest();
        {
            LOCK(pool.cs);
            pool.addUnchecked(tx.GetHash(), entry.FromTx(tx));
        }
        BOOST_CHECK_EQUAL(PoolTagDecodesForTest() - n0, 1u);
        CCoinsViewMemPool viewPool(&base, pool);

        size_t nTagged = 0;
        for (uint32_t n = 0; n < tx.vout.size(); n++) {
            const Coin& cConnect = cache.AccessCoin(COutPoint(tx.GetHash(), n));
            Coin cPool;
            BOOST_REQUIRE(viewPool.GetCoin(COutPoint(tx.GetHash(), n), cPool));
            for (const Coin* c : {&cConnect, (const Coin*)&cPool}) {
                BOOST_CHECK_EQUAL(c->fNote, vPlain[n].fNote);
                BOOST_CHECK_EQUAL(c->nNoteUnits, vPlain[n].nNoteUnits);
                BOOST_CHECK_EQUAL(c->nHouseID, vPlain[n].nHouseID);
                BOOST_CHECK_EQUAL(c->fPoolEscrow, vPlain[n].fPoolEscrow);
                BOOST_CHECK_EQUAL(c->fLpShare, vPlain[n].fLpShare);
                BOOST_CHECK_EQUAL(c->nLpUnits, vPlain[n].nLpUnits);
            }
            if (vPlain[n].fNote || vPlain[n].fPoolEscrow || vPlain[n].fLpShare)
                nTagged++;
        }
        BOOST_CHECK_MESSAGE(nTagged >= 3, "the payload decoded: the custody pair and a payout at least, got " << nTagged);
        BOOST_CHECK(nTagged <= 5);   // no padding output tagged
    }
}

// ===========================================================================
// RULE-A S6 (gateway docs/freebank/fr1/rulea_ban.md 3.1.6): a pool op verifies its authorizer before it reads the
// pool record or its house's status. Each pair fails two checks: the authorizer's, reported now, and the moved check,
// which still refuses alone. The resolvers tag their reads as the dispatch sites' do, so the stage counts are a node's.
namespace {
struct S6PoolScene {
    const CMutableTransaction* pTx;
    const CPool* pPool;     // nullptr: no pool
    const CHouse* pHouse;   // nullptr: no house
};
struct S6PoolVerdict {
    std::string strReason;
    int nDoS = -1;
    OpStageCounts counts{};
};
S6PoolVerdict S6RunPool(const S6PoolScene& sc, int nHeight, OpPath path)
{
    auto fnGetPool = [&](uint32_t nID, CPool& p) {
        OpRead(OpReadKind::INDEX, "fnGetPool");
        if (!sc.pPool || nID != sc.pPool->nPoolID)
            return false;
        p = *sc.pPool;
        return true;
    };
    auto fnGetHouse = [&](uint32_t nID, CHouse& h) {
        OpRead(OpReadKind::KEY, "fnGetHouse");
        if (!sc.pHouse || nID != sc.pHouse->nHouseID)
            return false;
        h = *sc.pHouse;
        return true;
    };
    CValidationState state;
    CPool poolOut;
    CHouse houseOut;
    bool fHouseChanged = false, fPoolRetired = false;
    S6PoolVerdict v;
    const bool fOk = CheckPoolOperation(CTransaction(*sc.pTx), state, nHeight, fnGetPool, fnGetHouse, poolOut,
                                        houseOut, fHouseChanged, fPoolRetired, path);
    v.strReason = fOk ? "" : state.GetRejectReason();
    state.IsInvalid(v.nDoS);
    v.counts = OpStageLast();
    return v;
}
bool S6PoolNoEarlyReads(const OpStageCounts& c)
{
    for (const OpStage st : {OpStage::BYTES, OpStage::AUTH})
        for (const OpReadKind k : {OpReadKind::INDEX, OpReadKind::SCAN})
            if (c.n[(int)st][(int)k] != 0)
                return false;
    return true;
}
void S6PoolPair(const std::string& strCase, const S6PoolScene& both, const S6PoolScene& second,
                const std::string& strFirst, const std::string& strDisplaced, OpStage stageFirst = OpStage::AUTH)
{
    for (const OpPath path : {OpPath::BLOCK, OpPath::ATMP}) {
        const S6PoolVerdict v = S6RunPool(both, 1100, path);
        const std::string strWhat = "S6 " + strCase + (path == OpPath::BLOCK ? " (block)" : " (mempool)");
        BOOST_CHECK_MESSAGE(v.strReason == strFirst, strWhat + ": refused " + v.strReason + ", want " + strFirst +
                            " (before S6: " + strDisplaced + ")");
        BOOST_CHECK_MESSAGE(v.counts.refusedAt == stageFirst, strWhat + ": not refused in its stage");
        BOOST_CHECK_MESSAGE(v.nDoS == (path == OpPath::BLOCK ? 100 : 0),
                            strWhat + ": scores " + std::to_string(v.nDoS));
        BOOST_CHECK_MESSAGE(S6PoolNoEarlyReads(v.counts), strWhat + ": an index or scan read before AUTH ended");
    }
    const S6PoolVerdict v2 = S6RunPool(second, 1100, OpPath::BLOCK);
    BOOST_CHECK_MESSAGE(v2.strReason == strDisplaced, "S6 " + strCase + ": the moved check alone must refuse " +
                        strDisplaced + ", got " + v2.strReason);
}
} // namespace

BOOST_AUTO_TEST_CASE(rulea_s6_pool_reasons_follow_the_authorizer)
{
    CKey partnerKey, otherKey, userKey, redeemKey;
    partnerKey.MakeNewKey(true);
    otherKey.MakeNewKey(true);
    userKey.MakeNewKey(true);
    redeemKey.MakeNewKey(true);
    const CPubKey userPub = userKey.GetPubKey(), redeemPub = redeemKey.GetPubKey();
    const std::vector<unsigned char> userPubV(userPub.begin(), userPub.end());
    const std::vector<unsigned char> redeemPubV(redeemPub.begin(), redeemPub.end());

    // CREATE at house 7: approvers, then the creator's signature, before one-pool-per-house and the house's status.
    const CHouse houseOpen = MakeOpenPoolHouse(7, partnerKey);
    CHouse houseStressed = houseOpen;
    houseStressed.nProtestOpen = 1;     // a live protest stresses it
    houseStressed.nProtestHeight = 1000;
    PoolCreate create;
    create.nPoolID = 7;
    create.nFeeBps = POOL_FEE_BPS_DEFAULT;
    create.nInitNoteUnits = 4000;
    create.amountInitBtx = 4000;
    create.vchCreatorPubKey = userPubV;
    CMutableTransaction mtxCreate;
    mtxCreate.nVersion = TRANSACTION_POOL_VERSION;
    mtxCreate.nPoolOp = POOL_OP_CREATE;
    AddDummyInputs(mtxCreate, 2);
    mtxCreate.vout.emplace_back(POOL_DUST_VALUE, PoolEscrowScript(7));
    mtxCreate.vout.emplace_back(4000, PoolEscrowScript(7));
    mtxCreate.vout.emplace_back(POOL_DUST_VALUE, PoolScriptForPubKey(userPubV));
    const uint256 sighashCreate =
        PoolCreateSigHash(C1With(mtxCreate, &CMutableTransaction::vchPoolPayload, create), houseOpen.houseID);
    create.vchCreatorSig = SignHash(userKey, sighashCreate);
    create.vApproverIndex = {0};
    create.vApproverSig = {SignHash(partnerKey, sighashCreate)};
    mtxCreate.vchPoolPayload = EncodePoolPayload(create);
    CMutableTransaction mtxCreateBadApprover = mtxCreate, mtxCreateBadCreator = mtxCreate;
    {
        PoolCreate c = create;
        c.vApproverSig = {SignHash(otherKey, sighashCreate)};
        mtxCreateBadApprover.vchPoolPayload = EncodePoolPayload(c);
        c = create;
        c.vchCreatorSig = SignHash(otherKey, sighashCreate);
        mtxCreateBadCreator.vchPoolPayload = EncodePoolPayload(c);
    }
    CPool poolThere;
    poolThere.nPoolID = 7;
    BOOST_CHECK_EQUAL(S6RunPool({&mtxCreate, nullptr, &houseOpen}, 1100, OpPath::BLOCK).strReason, "");
    S6PoolPair("CREATE approvers / pool exists", {&mtxCreateBadApprover, &poolThere, &houseOpen},
               {&mtxCreate, &poolThere, &houseOpen}, "bad-pool-create-approver", "bad-pool-already-exists");
    S6PoolPair("CREATE creator / pool exists", {&mtxCreateBadCreator, &poolThere, &houseOpen},
               {&mtxCreate, &poolThere, &houseOpen}, "bad-pool-create-creator-sig", "bad-pool-already-exists");
    S6PoolPair("CREATE approvers / house stressed", {&mtxCreateBadApprover, nullptr, &houseStressed},
               {&mtxCreate, nullptr, &houseStressed}, "bad-pool-create-approver", "bad-pool-create-house-not-open");

    // RETIRE of a pool at house 7: the house, the underflow and the authorizer, then the trigger's status and the
    // pool.
    CPool poolFloor;
    poolFloor.nPoolID = 7;
    poolFloor.nFeeBps = 30;
    poolFloor.nNoteReserve = 5000;
    poolFloor.amountBtxReserve = 5000;
    poolFloor.nLpSupply = POOL_MIN_LIQUIDITY;
    poolFloor.outNote = COutPoint(uint256S("0xe0"), 0);
    poolFloor.outBtx = COutPoint(uint256S("0xe1"), 0);
    poolFloor.nCreateHeight = 500;
    CPool poolAbove = poolFloor;   // one issued LP share still out
    poolAbove.nLpSupply = POOL_MIN_LIQUIDITY + 1;
    CHouse houseRetire = houseOpen;
    houseRetire.nMintedUnits = 5000;
    houseRetire.vchRedemptionDestPK = redeemPubV;
    auto buildRetire = [&](const PoolRetire& r) {
        CMutableTransaction mtx;
        mtx.nVersion = TRANSACTION_POOL_VERSION;
        mtx.nPoolOp = POOL_OP_RETIRE;
        mtx.vin.push_back(CTxIn(poolFloor.outNote));
        mtx.vin.push_back(CTxIn(poolFloor.outBtx));
        mtx.vin.push_back(CTxIn(COutPoint(uint256S("0xf0"), 0)));
        mtx.vout.emplace_back(5000, PoolScriptForPubKey(redeemPubV));
        mtx.vchPoolPayload = EncodePoolPayload(r);
        return mtx;
    };
    auto signedRetire = [&](PoolRetire r, const CKey& key, bool fTrigger) {
        const uint256 sighash = PoolRetireSigHash(C1With(buildRetire(r), &CMutableTransaction::vchPoolPayload, r),
                                                  houseRetire.houseID);
        if (fTrigger) {
            r.nTriggerPartnerIndex = 0;
            r.vchTriggerSig = SignHash(key, sighash);
        } else {
            r.vApproverIndex = {0};
            r.vApproverSig = {SignHash(key, sighash)};
        }
        return buildRetire(r);
    };
    PoolRetire ret;
    ret.nPoolID = 7;
    ret.nPriorNoteReserve = 5000;
    ret.amountPriorBtxReserve = 5000;
    ret.nPriorLpSupply = POOL_MIN_LIQUIDITY + 1;   // the record's: priors match, the floor doesn't
    ret.nFeeBps = 30;
    ret.nCreateHeight = 500;
    const CMutableTransaction mtxRetireGood = signedRetire(ret, partnerKey, false);
    const CMutableTransaction mtxRetireBad = signedRetire(ret, otherKey, false);
    S6PoolPair("RETIRE approvers / not at the floor", {&mtxRetireBad, &poolAbove, &houseRetire},
               {&mtxRetireGood, &poolAbove, &houseRetire}, "bad-pool-retire-approver", "bad-pool-retire-not-floor");
    S6PoolPair("RETIRE approvers / no pool", {&mtxRetireBad, nullptr, &houseRetire},
               {&mtxRetireGood, nullptr, &houseRetire}, "bad-pool-retire-approver", "bad-pool-unknown-pool");
    ret.nPriorLpSupply = POOL_MIN_LIQUIDITY;
    const CMutableTransaction mtxTriggerGood = signedRetire(ret, partnerKey, true);
    const CMutableTransaction mtxTriggerBad = signedRetire(ret, otherKey, true);
    S6PoolPair("RETIRE trigger signature / house not insolvent", {&mtxTriggerBad, &poolFloor, &houseRetire},
               {&mtxTriggerGood, &poolFloor, &houseRetire}, "bad-pool-retire-trigger-sig",
               "bad-pool-retire-trigger-not-insolvent");
    CHouse houseInsolvent = houseRetire;
    houseInsolvent.status = HOUSE_STATUS_INSOLVENT;
    BOOST_CHECK_EQUAL(S6RunPool({&mtxTriggerGood, &poolFloor, &houseInsolvent}, 1100, OpPath::BLOCK).strReason, "");

    // ADD_LIQ and SWAP: the provider's or trader's signature (it reads nothing) before the pool's priors.
    CPool pool;
    pool.nPoolID = 7;
    pool.nFeeBps = 30;
    pool.nNoteReserve = 100000;
    pool.amountBtxReserve = 100000;
    pool.nLpSupply = 100000;
    pool.outNote = COutPoint(uint256S("0xe0"), 0);
    pool.outBtx = COutPoint(uint256S("0xe1"), 0);
    pool.nCreateHeight = 500;
    CPool poolMoved = pool;
    poolMoved.nNoteReserve = 100001;
    PoolAddLiq add;
    add.nPoolID = 7;
    add.nPriorNoteReserve = 100000;
    add.amountPriorBtxReserve = 100000;
    add.nPriorLpSupply = 100000;
    add.nAddNoteUnits = 100;
    add.amountAddBtx = 100;
    add.nLpMinted = 100;
    add.vchProviderPubKey = userPubV;
    CMutableTransaction mtxAdd;
    mtxAdd.nVersion = TRANSACTION_POOL_VERSION;
    mtxAdd.nPoolOp = POOL_OP_ADD_LIQ;
    mtxAdd.vin.push_back(CTxIn(pool.outNote));
    mtxAdd.vin.push_back(CTxIn(pool.outBtx));
    mtxAdd.vin.push_back(CTxIn(COutPoint(uint256S("0xf0"), 0)));
    mtxAdd.vout.emplace_back(POOL_DUST_VALUE, PoolEscrowScript(7));
    mtxAdd.vout.emplace_back(100100, PoolEscrowScript(7));
    mtxAdd.vout.emplace_back(POOL_DUST_VALUE, PoolScriptForPubKey(userPubV));
    const uint256 sighashAdd = PoolAddLiqSigHash(C1With(mtxAdd, &CMutableTransaction::vchPoolPayload, add));
    CMutableTransaction mtxAddBad = mtxAdd;
    add.vchProviderSig = SignHash(otherKey, sighashAdd);
    mtxAddBad.vchPoolPayload = EncodePoolPayload(add);
    add.vchProviderSig = SignHash(userKey, sighashAdd);
    mtxAdd.vchPoolPayload = EncodePoolPayload(add);
    BOOST_CHECK_EQUAL(S6RunPool({&mtxAdd, &pool, nullptr}, 1100, OpPath::BLOCK).strReason, "");
    S6PoolPair("ADD_LIQ signature / priors", {&mtxAddBad, &poolMoved, nullptr}, {&mtxAdd, &poolMoved, nullptr},
               "bad-pool-add-sig", "bad-pool-priors-mismatch");
    S6PoolPair("ADD_LIQ signature / no pool", {&mtxAddBad, nullptr, nullptr}, {&mtxAdd, nullptr, nullptr},
               "bad-pool-add-sig", "bad-pool-unknown-pool");
    PoolSwap swap;
    swap.nPoolID = 7;
    swap.nPriorNoteReserve = 100000;
    swap.amountPriorBtxReserve = 100000;
    swap.nPriorLpSupply = 100000;
    swap.nDirection = POOL_SWAP_NOTE_TO_BTX;
    swap.nAmountIn = 1000;
    BOOST_REQUIRE(PoolSwapOut(swap.nAmountIn, pool.nNoteReserve, (uint64_t)pool.amountBtxReserve, pool.nFeeBps,
                              swap.nAmountOut));
    swap.nMinOut = swap.nAmountOut;
    swap.vchTraderPubKey = userPubV;
    CMutableTransaction mtxSwap;
    mtxSwap.nVersion = TRANSACTION_POOL_VERSION;
    mtxSwap.nPoolOp = POOL_OP_SWAP;
    mtxSwap.vin.push_back(CTxIn(pool.outNote));
    mtxSwap.vin.push_back(CTxIn(pool.outBtx));
    mtxSwap.vin.push_back(CTxIn(COutPoint(uint256S("0xf1"), 0)));
    mtxSwap.vout.emplace_back(POOL_DUST_VALUE, PoolEscrowScript(7));
    mtxSwap.vout.emplace_back(100000 - (CAmount)swap.nAmountOut, PoolEscrowScript(7));
    mtxSwap.vout.emplace_back((CAmount)swap.nAmountOut, PoolScriptForPubKey(userPubV));
    const uint256 sighashSwap = PoolSwapSigHash(C1With(mtxSwap, &CMutableTransaction::vchPoolPayload, swap));
    CMutableTransaction mtxSwapBad = mtxSwap;
    swap.vchTraderSig = SignHash(otherKey, sighashSwap);
    mtxSwapBad.vchPoolPayload = EncodePoolPayload(swap);
    swap.vchTraderSig = SignHash(userKey, sighashSwap);
    mtxSwap.vchPoolPayload = EncodePoolPayload(swap);
    BOOST_CHECK_EQUAL(S6RunPool({&mtxSwap, &pool, nullptr}, 1100, OpPath::BLOCK).strReason, "");
    S6PoolPair("SWAP signature / priors", {&mtxSwapBad, &poolMoved, nullptr}, {&mtxSwap, &poolMoved, nullptr},
               "bad-pool-swap-sig", "bad-pool-priors-mismatch");

    // S6's declared rows the pairs above leave out (s6-s4-declared.txt names this case on every pool row).
    // CREATE: the house's own checks before one-pool-per-house; the creator before the house's status.
    CHouse houseMembers = houseOpen;
    houseMembers.nFlags |= HOUSE_FLAG_MEMBERS_ONLY;
    S6PoolPair("CREATE no house / pool exists", {&mtxCreate, &poolThere, nullptr}, {&mtxCreate, &poolThere, &houseOpen},
               "bad-pool-unknown-house", "bad-pool-already-exists");
    S6PoolPair("CREATE members-only house / pool exists", {&mtxCreate, &poolThere, &houseMembers},
               {&mtxCreate, &poolThere, &houseOpen}, "bad-pool-members-only-house", "bad-pool-already-exists");
    S6PoolPair("CREATE creator / house stressed", {&mtxCreateBadCreator, nullptr, &houseStressed},
               {&mtxCreate, nullptr, &houseStressed}, "bad-pool-create-creator-sig", "bad-pool-create-house-not-open");
    // ADD_LIQ, REMOVE_LIQ and SWAP: the signature before each of the pool's three checks.
    CPool poolElsewhere = pool;   // the record's custody pair is another one
    poolElsewhere.outNote = COutPoint(uint256S("0xe9"), 0);
    PoolRemoveLiq rem;
    rem.nPoolID = 7;
    rem.nPriorNoteReserve = 100000;
    rem.amountPriorBtxReserve = 100000;
    rem.nPriorLpSupply = 100000;
    rem.nBurnLp = 100;
    rem.nNoteOut = 100;
    rem.amountBtxOut = 100;
    rem.vchProviderPubKey = userPubV;
    CMutableTransaction mtxRemove;
    mtxRemove.nVersion = TRANSACTION_POOL_VERSION;
    mtxRemove.nPoolOp = POOL_OP_REMOVE_LIQ;
    mtxRemove.vin.push_back(CTxIn(pool.outNote));
    mtxRemove.vin.push_back(CTxIn(pool.outBtx));
    mtxRemove.vin.push_back(CTxIn(COutPoint(uint256S("0xf2"), 0)));
    mtxRemove.vout.emplace_back(POOL_DUST_VALUE, PoolEscrowScript(7));
    mtxRemove.vout.emplace_back(99900, PoolEscrowScript(7));
    mtxRemove.vout.emplace_back(POOL_DUST_VALUE, PoolScriptForPubKey(userPubV));
    mtxRemove.vout.emplace_back(100, PoolScriptForPubKey(userPubV));
    const uint256 sighashRemove = PoolRemoveLiqSigHash(C1With(mtxRemove, &CMutableTransaction::vchPoolPayload, rem));
    CMutableTransaction mtxRemoveBad = mtxRemove;
    rem.vchProviderSig = SignHash(otherKey, sighashRemove);
    mtxRemoveBad.vchPoolPayload = EncodePoolPayload(rem);
    rem.vchProviderSig = SignHash(userKey, sighashRemove);
    mtxRemove.vchPoolPayload = EncodePoolPayload(rem);
    const struct {
        const char* pszOp;
        const CMutableTransaction* pGood;
        const CMutableTransaction* pBad;
        const char* pszSig;
    } vSigned[] = {{"ADD_LIQ", &mtxAdd, &mtxAddBad, "bad-pool-add-sig"},
                     {"REMOVE_LIQ", &mtxRemove, &mtxRemoveBad, "bad-pool-remove-sig"},
                     {"SWAP", &mtxSwap, &mtxSwapBad, "bad-pool-swap-sig"}};
    const struct { const char* pszWhat; const CPool* pPool; const char* pszReason; } vPoolFault[] = {
        {"no pool", nullptr, "bad-pool-unknown-pool"},
        {"priors", &poolMoved, "bad-pool-priors-mismatch"},
        {"custody pair", &poolElsewhere, "bad-pool-wrong-escrow-outpoint"}};
    for (const auto& op : vSigned)
        for (const auto& f : vPoolFault)
            S6PoolPair(std::string(op.pszOp) + " signature / " + f.pszWhat, {op.pBad, f.pPool, nullptr},
                       {op.pGood, f.pPool, nullptr}, op.pszSig, f.pszReason);

    // RETIRE: every declared row, one tx each. A case is the pool, the house and the payload's form; each mutation
    // fails one check alone; a row's tx carries both of its mutations.
    struct RetireCase {
        CPool pool;
        bool fPool = true;
        CHouse house;
        bool fHouse = true;
        PoolRetire ret;
        bool fTrigger = false;
        uint32_t nTriggerIndex = 0;
        bool fOtherKey = false;
    };
    RetireCase base;
    base.pool = poolFloor;
    base.house = houseRetire;
    base.ret = ret;   // the floor's priors (POOL_MIN_LIQUIDITY)
    auto buildCase = [&](const RetireCase& c) {
        PoolRetire r = c.ret;
        const uint256 sighash = PoolRetireSigHash(C1With(buildRetire(r), &CMutableTransaction::vchPoolPayload, r),
                                                  houseRetire.houseID);
        const CKey& key = c.fOtherKey ? otherKey : partnerKey;
        if (c.fTrigger) {
            r.nTriggerPartnerIndex = c.nTriggerIndex;
            r.vchTriggerSig = SignHash(key, sighash);
        } else {
            r.vApproverIndex = {0};
            r.vApproverSig = {SignHash(key, sighash)};
        }
        return buildRetire(r);
    };
    struct RetireMut {
        std::string strReason;
        std::function<void(RetireCase&)> fn;
        OpStage stage;
    };
    const std::vector<RetireMut> vRetireMut = {
        {"bad-pool-unknown-pool", [](RetireCase& c) { c.fPool = false; }, OpStage::GUARD},
        {"bad-pool-retire-priors-mismatch", [](RetireCase& c) { c.pool.nFeeBps = 31; }, OpStage::GUARD},
        {"bad-pool-retire-not-floor", [](RetireCase& c) {
             c.pool.nLpSupply = POOL_MIN_LIQUIDITY + 1;   // an issued share still out, the priors naming it
             c.ret.nPriorLpSupply = POOL_MIN_LIQUIDITY + 1; }, OpStage::GUARD},
        {"bad-pool-wrong-escrow-outpoint", [](RetireCase& c) { c.pool.outNote = COutPoint(uint256S("0xe9"), 0); },
         OpStage::GUARD},
        {"bad-pool-retire-trigger-not-insolvent", [](RetireCase& c) { c.fTrigger = true; }, OpStage::GUARD},
        {"bad-pool-unknown-house", [](RetireCase& c) { c.fHouse = false; }, OpStage::AUTH},
        {"bad-pool-retire-underflow", [](RetireCase& c) { c.house.nMintedUnits = 4999; }, OpStage::AUTH},
        {"bad-pool-retire-trigger-partner", [](RetireCase& c) { c.fTrigger = true; c.nTriggerIndex = 5; },
         OpStage::AUTH},
        {"bad-pool-retire-trigger-settled", [](RetireCase& c) {
             c.fTrigger = true;
             c.house.vPartner.Edit(0).status = HOUSE_PARTNER_SETTLED; }, OpStage::AUTH},
        {"bad-pool-retire-trigger-sig", [](RetireCase& c) { c.fTrigger = true; c.fOtherKey = true; }, OpStage::AUTH},
        {"bad-pool-retire-approver", [](RetireCase& c) { c.fOtherKey = true; }, OpStage::AUTH},
    };
    auto findMut = [&](const std::string& str) -> const RetireMut& {
        for (const RetireMut& m : vRetireMut)
            if (m.strReason == str)
                return m;
        BOOST_FAIL("no RETIRE mutation " + str);
        return vRetireMut[0];
    };
    const CMutableTransaction mtxBase = buildCase(base);   // the base connects
    BOOST_CHECK_EQUAL(S6RunPool({&mtxBase, &base.pool, &base.house}, 1100, OpPath::BLOCK).strReason, "");
    for (const RetireMut& m : vRetireMut) {
        RetireCase c = base;
        m.fn(c);
        const CMutableTransaction mtx = buildCase(c);
        BOOST_CHECK_MESSAGE(S6RunPool({&mtx, c.fPool ? &c.pool : nullptr, c.fHouse ? &c.house : nullptr}, 1100,
                                      OpPath::BLOCK).strReason == m.strReason, "S6 RETIRE mutation " + m.strReason +
                            " alone");
    }
    auto retireRow = [&](const std::string& strFirst, const std::string& strSecond) {
        const RetireMut& mOld = findMut(strFirst);
        const RetireMut& mNew = findMut(strSecond);
        RetireCase both = base, alone = base;
        mOld.fn(both);
        mNew.fn(both);
        mOld.fn(alone);
        const CMutableTransaction mtxBoth = buildCase(both), mtxAlone = buildCase(alone);
        S6PoolPair("RETIRE row " + strFirst + " -> " + strSecond,
                   {&mtxBoth, both.fPool ? &both.pool : nullptr, both.fHouse ? &both.house : nullptr},
                   {&mtxAlone, alone.fPool ? &alone.pool : nullptr, alone.fHouse ? &alone.house : nullptr}, strSecond,
                   strFirst, mNew.stage);
    };
    for (const char* pszOld : {"bad-pool-unknown-pool", "bad-pool-retire-priors-mismatch", "bad-pool-retire-not-floor",
                               "bad-pool-wrong-escrow-outpoint"})
        for (const char* pszNew : {"bad-pool-unknown-house", "bad-pool-retire-underflow",
                                   "bad-pool-retire-trigger-not-insolvent", "bad-pool-retire-trigger-partner",
                                   "bad-pool-retire-trigger-settled", "bad-pool-retire-trigger-sig",
                                   "bad-pool-retire-approver"})
            retireRow(pszOld, pszNew);
    for (const char* pszNew : {"bad-pool-retire-trigger-partner", "bad-pool-retire-trigger-settled",
                               "bad-pool-retire-trigger-sig"})
        retireRow("bad-pool-retire-trigger-not-insolvent", pszNew);
}

BOOST_AUTO_TEST_SUITE_END()
