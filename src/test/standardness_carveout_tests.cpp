// Copyright (c) 2026 The FreeBank developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// FR-1 RULE-A S11, NX-LOW-18 (gateway docs/freebank/fr1/rulea_ban.md, the NX-LOW-18 row): the standardness carve-outs of
// AreInputsStandard (policy/policy.cpp), frozen. Every family custody spend the app makes is standard with
// RequireStandard on (MM-1: main and easynet run it, and FB_STD=1 runs every gate node on it), and nothing else is: an
// OP_TRUE coin the carve-outs don't name stays non-standard to spend.
//
// The test is a matrix: every prevout script shape the families use (and the controls) x every coin tag x every tx
// version, each cell's verdict computed by AreInputsStandard and compared with the rows below. A carve-out added,
// widened or dropped changes some cell, so it fails here until a row says what it allows and why.

#include <bill.h>
#include <coins.h>
#include <house.h>
#include <issued.h>
#include <key.h>
#include <note.h>
#include <policy/policy.h>
#include <pool.h>
#include <primitives/transaction.h>
#include <script/script.h>
#include <script/standard.h>
#include <test/test_bitcoin.h>
#include <uint256.h>

#include <boost/test/unit_test.hpp>

#include <string>
#include <vector>

namespace {

enum class Shape { P2PKH, OP_TRUE_BARE, P2SH_OP_TRUE, ESCROW, PREAUTH, DEMAND_CUSTODY, TOKEN_POOL, MUTUAL_FUND };
enum class Tag { NONE, BILL, BILL_ESCROW, HOUSE_ESCROW, POOL_ESCROW, NOTE, NOTE_DEMANDED, NOTE_PREAUTH, DEPOSIT,
                 DEPOSIT_DEMANDED, CUSTODY, LP_SHARE, ISSUED };

const Shape SHAPES[] = {Shape::P2PKH, Shape::OP_TRUE_BARE, Shape::P2SH_OP_TRUE, Shape::ESCROW, Shape::PREAUTH,
                        Shape::DEMAND_CUSTODY, Shape::TOKEN_POOL, Shape::MUTUAL_FUND};
const Tag TAGS[] = {Tag::NONE, Tag::BILL, Tag::BILL_ESCROW, Tag::HOUSE_ESCROW, Tag::POOL_ESCROW, Tag::NOTE,
                    Tag::NOTE_DEMANDED, Tag::NOTE_PREAUTH, Tag::DEPOSIT, Tag::DEPOSIT_DEMANDED, Tag::CUSTODY,
                    Tag::LP_SHARE, Tag::ISSUED};
const int VERSIONS[] = {2, TRANSACTION_BITASSET_CREATE_VERSION, TRANSACTION_BILL_VERSION, TRANSACTION_HOUSE_VERSION,
                        TRANSACTION_NOTE_VERSION, TRANSACTION_DEPOSIT_VERSION, TRANSACTION_POOL_VERSION,
                        TRANSACTION_SETTLE_VERSION, TRANSACTION_TOKEN_VERSION};

const char* ShapeName(Shape s)
{
    switch (s) {
    case Shape::P2PKH: return "P2PKH";
    case Shape::OP_TRUE_BARE: return "OP_TRUE";
    case Shape::P2SH_OP_TRUE: return "P2SH(OP_TRUE)";
    case Shape::ESCROW: return "escrow (<32> DROP TRUE)";
    case Shape::PREAUTH: return "pre-auth (<20> DROP TRUE)";
    case Shape::DEMAND_CUSTODY: return "demand custody";
    case Shape::TOKEN_POOL: return "token pool";
    case Shape::MUTUAL_FUND: return "mutual fund";
    }
    return "?";
}

const char* TagName(Tag t)
{
    switch (t) {
    case Tag::NONE: return "none";
    case Tag::BILL: return "bill";
    case Tag::BILL_ESCROW: return "bill escrow";
    case Tag::HOUSE_ESCROW: return "house escrow";
    case Tag::POOL_ESCROW: return "pool escrow";
    case Tag::NOTE: return "note";
    case Tag::NOTE_DEMANDED: return "note, demanded (queue)";
    case Tag::NOTE_PREAUTH: return "note, demanded (pre-auth)";
    case Tag::DEPOSIT: return "deposit";
    case Tag::DEPOSIT_DEMANDED: return "deposit, demanded";
    case Tag::CUSTODY: return "custody";
    case Tag::LP_SHARE: return "lp share";
    case Tag::ISSUED: return "issued token";
    }
    return "?";
}

std::vector<unsigned char> V(const CPubKey& p) { return std::vector<unsigned char>(p.begin(), p.end()); }

/** The prevout script, and the scriptSig its spend carries (P2SH needs its redeem script; the rest spend empty, as
 *  the families' custody spends do: their consensus rules check payload signatures). */
void MakeShape(Shape s, const CPubKey& pub, CScript& spk, CScript& sig)
{
    sig = CScript();
    switch (s) {
    case Shape::P2PKH: spk = GetScriptForDestination(pub.GetID()); break;
    case Shape::OP_TRUE_BARE: spk = CScript() << OP_TRUE; break;
    case Shape::P2SH_OP_TRUE: {
        const CScript redeem = CScript() << OP_TRUE;
        spk = GetScriptForDestination(CScriptID(redeem));
        sig = CScript() << std::vector<unsigned char>(redeem.begin(), redeem.end());
        break;
    }
    case Shape::ESCROW: spk = HouseEscrowScript(uint256S("e5c0")); break;
    case Shape::PREAUTH: spk = NotePreAuthScript(V(pub)); break;
    case Shape::DEMAND_CUSTODY: spk = NoteDemandCustodyScript(V(pub), uint256S("de3a")); break;
    case Shape::TOKEN_POOL: spk = TokenPoolScript(uint256S("70c0")); break;
    case Shape::MUTUAL_FUND: spk = MutualFundScript(); break;
    }
}

Coin MakeCoin(const CScript& spk, Tag t)
{
    Coin coin(CTxOut(COIN, spk), 10, false, false, false, uint256());
    switch (t) {
    case Tag::NONE: break;
    case Tag::BILL: coin.SetBill(false, 1); break;
    case Tag::BILL_ESCROW: coin.SetBill(true, 1); break;
    case Tag::HOUSE_ESCROW: coin.SetHouseEscrow(1); break;
    case Tag::POOL_ESCROW: coin.SetPoolEscrow(1); break;
    case Tag::NOTE: coin.SetNote(1, 100); break;
    case Tag::NOTE_DEMANDED: coin.SetNote(1, 100, NoteDemandTag(5, false)); break;
    case Tag::NOTE_PREAUTH: coin.SetNote(1, 100, NoteDemandTag(5, true)); break;
    case Tag::DEPOSIT: coin.SetDeposit(1, COIN, 100, 50, 1); break;
    case Tag::DEPOSIT_DEMANDED:
        coin.SetDeposit(1, COIN, 100, 50, 1);
        coin.nDemandHeight = NoteDemandTag(6, true);   // the receipt re-issued onto pre-auth custody by its DEMAND
        break;
    case Tag::CUSTODY: coin.SetCustody(); break;
    case Tag::LP_SHARE: coin.SetLpShare(1, 100); break;
    case Tag::ISSUED: coin.SetIssued(uint256S("70c0"), 100, 0); break;
    }
    return coin;
}

/** The rows: the carve-outs, each a spend the families make, restated here (not read from the code). A cell is
 *  standard iff one of these says so; otherwise only Core's own rule applies (a solvable prevout, and a P2SH redeem
 *  script of at most 15 sigops). */
const char* Carveout(Shape s, Tag t, int nVersion)
{
    // 1. A family script carrying its own family's tag: consensus's rules for that tag govern the spend, whatever the
    //    spending tx's version (a note CLAIM or a SETTLE spending escrow). The three escrows share one shape.
    if (s == Shape::ESCROW && (t == Tag::HOUSE_ESCROW || t == Tag::BILL_ESCROW || t == Tag::POOL_ESCROW))
        return "family script, its own tag (escrow)";
    if ((s == Shape::PREAUTH || s == Shape::DEMAND_CUSTODY) &&
            (t == Tag::NOTE || t == Tag::NOTE_DEMANDED || t == Tag::NOTE_PREAUTH || t == Tag::DEPOSIT ||
             t == Tag::DEPOSIT_DEMANDED))
        return "family script, its own tag (pre-auth custody)";
    if (s == Shape::TOKEN_POOL && t == Tag::CUSTODY)
        return "family script, its own tag (token pool custody)";
    // 2. The mutual fund: no tag, a spend rule of its own (house CLOSE's fund).
    if (s == Shape::MUTUAL_FUND)
        return "mutual fund";
    // 3. Bill titles and escrow, spent by a bill op.
    if (nVersion == TRANSACTION_BILL_VERSION && (t == Tag::BILL || t == Tag::BILL_ESCROW))
        return "bill title or escrow, bill op";
    // 4. House pledges, spent by a house op (RECLAIM).
    if (nVersion == TRANSACTION_HOUSE_VERSION && t == Tag::HOUSE_ESCROW)
        return "house pledge, house op";
    // 5. A demanded deposit receipt in pre-auth custody (PROTEST, DISCHARGE, CLAIM).
    if (nVersion == TRANSACTION_DEPOSIT_VERSION && t == Tag::DEPOSIT_DEMANDED)
        return "demanded deposit receipt, deposit op";
    // 6. A pre-auth demanded note in custody (PROTEST, a discharge, a voluntary REDEEM, CLAIM).
    if (nVersion == TRANSACTION_NOTE_VERSION && t == Tag::NOTE_PREAUTH)
        return "pre-auth demanded note, note op";
    return nullptr;
}

/** Core's rule for a cell no carve-out covers. */
bool CoreStandard(Shape s)
{
    switch (s) {
    case Shape::P2PKH: return true;
    case Shape::P2SH_OP_TRUE: return true;   // a P2SH redeem script with no sigops: Core's rule allows it
    default: return false;                   // OP_TRUE and every family shape: unsolvable, so non-standard
    }
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(standardness_carveout_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(nx_low_18_carveouts_frozen)
{
    CKey key;
    key.MakeNewKey(true);
    const CPubKey pub = key.GetPubKey();
    int nCells = 0, nStandard = 0;
    std::map<std::string, int> mapRowCells;
    for (const Shape s : SHAPES) {
        CScript spk, sig;
        MakeShape(s, pub, spk, sig);
        for (const Tag t : TAGS) {
            for (const int nVersion : VERSIONS) {
                CCoinsView base;
                CCoinsViewCache view(&base);
                CMutableTransaction mtx;
                mtx.nVersion = nVersion;
                mtx.vin.emplace_back(COutPoint(uint256S("ca5e"), 0), sig);
                mtx.vout.emplace_back(COIN / 2, GetScriptForDestination(pub.GetID()));
                view.AddCoin(mtx.vin[0].prevout, MakeCoin(spk, t), false);
                const bool fGot = AreInputsStandard(CTransaction(mtx), view);
                const char* pszRow = Carveout(s, t, nVersion);
                const bool fWant = pszRow ? true : CoreStandard(s);
                BOOST_CHECK_MESSAGE(fGot == fWant,
                    strprintf("AreInputsStandard(%s prevout, tag %s, tx version %d) = %d, the rows say %d (%s): a carve-out "
                              "changed; add or change its row here, with the spend it allows", ShapeName(s), TagName(t),
                              nVersion, fGot, fWant, pszRow ? pszRow : "no carve-out, Core's rule"));
                nCells++;
                nStandard += fGot;
                if (pszRow)
                    mapRowCells[pszRow]++;
            }
        }
    }
    BOOST_TEST_MESSAGE(strprintf("NX-LOW-18: %d cells, %d standard", nCells, nStandard));
    // Each row is reached by the matrix (a row no cell reaches proves nothing)
    for (const char* pszRow : {"family script, its own tag (escrow)", "family script, its own tag (pre-auth custody)",
                               "family script, its own tag (token pool custody)", "mutual fund",
                               "bill title or escrow, bill op", "house pledge, house op",
                               "demanded deposit receipt, deposit op", "pre-auth demanded note, note op"})
        BOOST_CHECK_MESSAGE(mapRowCells[pszRow] > 0, std::string("NX-LOW-18: no cell reaches the row ") + pszRow);
}

// The controls on their own: OP_TRUE coins the carve-outs don't name stay non-standard to spend on every version, and
// a family script with another family's tag (or none) is not its family's spend.
BOOST_AUTO_TEST_CASE(nx_low_18_controls)
{
    CKey key;
    key.MakeNewKey(true);
    const CPubKey pub = key.GetPubKey();
    for (const int nVersion : VERSIONS) {
        for (const Shape s : {Shape::OP_TRUE_BARE, Shape::ESCROW, Shape::PREAUTH, Shape::TOKEN_POOL}) {
            CScript spk, sig;
            MakeShape(s, pub, spk, sig);
            for (const Tag t : {Tag::NONE, Tag::LP_SHARE, Tag::ISSUED}) {
                CCoinsView base;
                CCoinsViewCache view(&base);
                CMutableTransaction mtx;
                mtx.nVersion = nVersion;
                mtx.vin.emplace_back(COutPoint(uint256S("c0de"), 0), sig);
                mtx.vout.emplace_back(COIN / 2, GetScriptForDestination(pub.GetID()));
                view.AddCoin(mtx.vin[0].prevout, MakeCoin(spk, t), false);
                BOOST_CHECK_MESSAGE(!AreInputsStandard(CTransaction(mtx), view),
                                    strprintf("%s prevout, tag %s, version %d: standard", ShapeName(s), TagName(t), nVersion));
            }
        }
    }
}

BOOST_AUTO_TEST_SUITE_END()
