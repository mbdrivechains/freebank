// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2017 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <crypto/common.h>   // ReadLE32
#include <validation.h>
#include <miner.h>   // the inclusion log (7j)

#include <arith_uint256.h>
#include <memory>
#include <mutex>   // the admission caches
#include <set>
#include <unordered_set>
#include <asset.h>
#include <base58.h>
#include <bmmcache.h>
#include <chain.h>
#include <chainparams.h>
#include <checkpoints.h>
#include <checkqueue.h>
#include <creditbind.h>
#include <consensus/consensus.h>
#include <consensus/merkle.h>
#include <consensus/params.h>
#include <consensus/tx_verify.h>
#include <consensus/validation.h>
#include <core_io.h>
#include <cuckoocache.h>
#include <hash.h>
#include <init.h>
#include <net.h>
#include <policy/fees.h>
#include <policy/policy.h>
#include <policy/rbf.h>
#include <policy/withdrawalbundle.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <random.h>
#include <reverse_iterator.h>
#include <script/script.h>
#include <script/sigcache.h>
#include <mainchainaddress.h>
#include <script/standard.h>
#include <bill.h>
#include <houserate.h>
#include <crypto/sha256.h>
#include <house.h>
#include <note.h>
#include <token.h>
#include <cashu.h>
#include <deposit.h>
#include <pool.h>
#include <settle.h>
#include <sidechainclient.h>
#include <l1client.h>

#include <functional>
#include <timedata.h>
#include <tinyformat.h>
#include <txdb.h>
#include <units.h>
#include <issued.h>
#include <txmempool.h>
#include <ui_interface.h>
#include <undo.h>
#include <util.h>
#include <utilmoneystr.h>
#include <utilstrencodings.h>
#include <validationinterface.h>
#include <warnings.h>

#include <future>
#include <unistd.h>   // _exit (-testcrashpoint)
#include <sstream>

#include <boost/algorithm/string/replace.hpp>
#include <boost/algorithm/string/join.hpp>
#include <boost/thread.hpp>
#include <boost/bind/placeholders.hpp>
#include <validation_credit.h>

/** The issuing caps from the house's sECX in mg at its 30-day highest ask (D-2026-11-07-1; GOLD_B.md §5). Notes and
 *  deposits <= the ramped escrow capacity (each escrow tranche at its ramp multiple, over nCapitalMinBps); notes <=
 *  till / nTillMinBps, where the till is sECX the house proved it controls (amountTillSats). Each cap is then reduced
 *  by what the house owes outside its notes (HouseOwedOutsideNotesMg: pending swaps and live shortfalls), floored at 0.
 *  Below either the house simply can't issue (never a stress origin). A house that has posted no rate has caps of 0. */
uint64_t CapitalCapUnits(const CHouse& house, int nHeight)
{
    CHouseCapital cap;
    if (!HouseCapitalForChecks(house, nHeight, 0, cap))
        return 0;
    const uint64_t nCap = cap.nCapacityMg;   // the ramp (GOLD_B §5): each escrow tranche at its multiple, at most the floor's
    const unsigned __int128 nOwed = HouseOwedOutsideNotesMg(house, nHeight);
    return (unsigned __int128)nCap > nOwed ? nCap - (uint64_t)nOwed : 0;
}
uint64_t TillCapUnits(const CHouse& house, int nHeight, CAmount amountTillSats)
{
    uint64_t nTillMg = 0;   // the till alone (D-2026-11-29-1), so MINT and DISCOUNT walk the tranches once
    if (!HouseTillMgForChecks(house, nHeight, amountTillSats, nTillMg))
        return 0;
    const Consensus::GramParams& gp = Params().GetConsensus().GramAt(nHeight);
    const uint64_t nCap = (uint64_t)((unsigned __int128)nTillMg * 10000 / gp.nTillMinBps);
    const unsigned __int128 nOwed = HouseOwedOutsideNotesMg(house, nHeight);
    return (unsigned __int128)nCap > nOwed ? nCap - (uint64_t)nOwed : 0;
}
bool BoundHouseRate(uint32_t nHouseID, uint64_t nRateNamed, int nHeight, HouseRateKind kind,
                           CValidationState& state, const std::string& strPrefix, uint64_t& nSatsPerGram,
                           int nAnchorHeight, bool fBidFloor)
{
    // nAnchorHeight: the house has failed at that height (E) - its windows end there (an insolvent house can't post, so
    // a window running on would only lose its highs).
    uint64_t nBid = 0, nAsk = 0;
    const uint32_t nDays = kind == HouseRateKind::ASK90 ? 90 : 30;
    const bool fHave = kind == HouseRateKind::BID ? HouseRateForChecks(nHouseID, nHeight, nBid, nAsk)
                     : nAnchorHeight > 0 ? HouseRateMaxAtForChecks(nHouseID, nAnchorHeight, nDays, nBid, nAsk)
                                         : HouseRateMaxForChecks(nHouseID, nHeight, nDays, nBid, nAsk);
    nSatsPerGram = kind == HouseRateKind::BID ? nBid : nAsk;
    if (!fHave || nSatsPerGram == 0)
        return state.DoS(0, false, REJECT_INVALID, strPrefix + "-no-rate");   // chain state: no ban
    if (g_nHouseRateTestOverride && nRateNamed == 0)
        nRateNamed = nSatsPerGram;   // unit tests only (see houserate.h)
    // An ask is what a payer (a drawee) pays at: naming a higher one only pays more, and lets a cautious payer get past
    // a house that raises its ask in the same block. A bid binds exactly.
    if (kind != HouseRateKind::BID && nRateNamed > nSatsPerGram) {
        nSatsPerGram = nRateNamed;
        return true;
    }
    // D-2026-11-27-2 (7): a holder's op names a floor on the bid, never an exact value the house can move each
    // block: valid while the bid in effect is at least the named one (the op uses the bid in effect, e.g. a SWAP's
    // nBid0).
    if (fBidFloor && kind == HouseRateKind::BID && nRateNamed <= nSatsPerGram)
        return true;
    if (nRateNamed != nSatsPerGram)
        return state.DoS(0, false, REJECT_INVALID, strPrefix + "-rate");
    return true;
}
/** GOLD_B §3: a formal demand fixes the rate at the demand. A house-alone discharge (note pre-auth, deposit) pays each
 *  demand at the higher of the bid now and the bid recorded when that demand connected (DischargePriceAt), so a bid
 *  cut can't shrink what it owes. One discharge retires demands of different heights, so the rate it names is the bid
 *  in effect, the part they share: any move of it refuses the op (DoS 0) rather than leave an entry underpaid. */
bool BoundDischargeRate(uint32_t nHouseID, uint64_t nRateNamed, int nHeight, CValidationState& state,
                        const std::string& strPrefix, uint64_t& nBidOut)
{
    uint64_t nBid = 0, nAsk = 0;
    if (!HouseRateForChecks(nHouseID, nHeight, nBid, nAsk) || nBid == 0)
        return state.DoS(0, false, REJECT_INVALID, strPrefix + "-no-rate");
    if (g_nHouseRateTestOverride && nRateNamed == 0)
        nRateNamed = nBid;
    if (nRateNamed != nBid)
        return state.DoS(0, false, REJECT_INVALID, strPrefix + "-rate");
    nBidOut = nBid;
    return true;
}
/** mg -> sats at a price, rounded up (the payer's side). */
CAmount MgToSats(uint64_t nMg, uint64_t nSatsPerGram)
{
    return (CAmount)std::min<unsigned __int128>(((unsigned __int128)nMg * nSatsPerGram + 999) / 1000, (unsigned __int128)MAX_MONEY);
}

/** Verify a reserve proof set (declared outpoints + per-coin recency signatures)
 * against the live UTXO state, summing the proven liquid value into amountOut.
 * This is the "prove you own N liquid base-coin sats as of nAsOfHeight" primitive
 * shared by HOUSE_OP_ATTEST (the health report), NOTE_OP_MINT and
 * BILL_OP_DISCOUNT (the till-at-mint LIVENESS gate - an issue proves its reserves
 * are still unspent AT ISSUE TIME rather than trusting a stored snapshot the house
 * may have spent out from under). Every caller's proofs are as of at most
 * HOUSE_ATTEST_STALENESS blocks back (checked here; ATTEST checks it first with
 * its own reasons, and adds future and monotone bounds); the caller decides what
 * it does with the sum. `prefix` namespaces the reject reasons (ATTEST's are
 * "bad-house-attest-*"). */
bool VerifyReserveProofs(const uint256& houseID, uint32_t nAsOfHeight,
    const std::vector<AttestProof>& vProofs, const std::vector<CTxIn>& vin, int nHeight,
    const std::function<bool(const COutPoint&, Coin&)>& fnGetProofCoin,
    const std::function<bool(uint32_t, uint256&)>& fnGetBlockHash,
    CAmount& amountOut, CValidationState& state, const std::string& prefix, bool fMempool)
{
    // The proving tx must not consume the reserves it proves.
    std::set<COutPoint> setProof;
    for (const AttestProof& p : vProofs)
        setProof.insert(p.outpoint);
    // Hardening: a coin counts once. Every caller's shape check already refuses duplicate
    // outpoints (ATTEST, MINT, DISCOUNT), so this never fires on a valid tx; it keeps the sum below safe on its own.
    if (setProof.size() != vProofs.size())
        return state.DoS(100, false, REJECT_INVALID, prefix + "-dup-outpoint");
    for (const CTxIn& in : vin) {
        if (setProof.count(in.prevout))
            return state.DoS(100, false, REJECT_INVALID, prefix + "-spends-reserve");
    }
    // Reserves proved too long ago say nothing about the till now: the same bound as ATTEST's, and the same scores (a
    // timing reject: 0 in the mempool, where a peer one block ahead is honest, 100 at connect).
    if (nAsOfHeight < (uint32_t)nHeight && (uint32_t)nHeight - nAsOfHeight > HOUSE_ATTEST_STALENESS)
        return state.DoS(fMempool ? 0 : 100, false, REJECT_INVALID, prefix + "-stale");

    uint256 hashAsOf;
    if (!fnGetBlockHash(nAsOfHeight, hashAsOf))
        return state.DoS(fMempool ? 0 : 100, false, REJECT_INVALID, prefix + "-asof-unknown");

    CAmount amountSum = 0;
    for (const AttestProof& p : vProofs) {
        Coin coin;
        if (!fnGetProofCoin(p.outpoint, coin) || coin.IsSpent())
            return state.DoS(10, false, REJECT_INVALID, prefix + "-coin-missing");
        // Owned as of nAsOfHeight: the coin must have existed then...
        if (coin.nHeight > nAsOfHeight)
            return state.DoS(100, false, REJECT_INVALID, prefix + "-coin-fresh");
        // ...be spendable NOW (coinbase maturity)...
        if (coin.IsCoinBase() && nHeight - (int)coin.nHeight < COINBASE_MATURITY)
            return state.DoS(100, false, REJECT_INVALID, prefix + "-coin-immature");
        // ...and be PLAIN liquid value: consensus-tagged coins (escrow, bills,
        // notes, deposit receipts, LP shares, pool custody, assets) are either
        // already counted in the cap math or not base value at all. The P2PKH
        // script check below incidentally blocks the OP_DROP-OP_TRUE escrow
        // coins, but a P2PKH LP-share / deposit-receipt dust coin would slip
        // through and inflate the proven liquid till - so reject every tag
        // here rather than rely on the script coincidence.
        if (coin.IsAssetColoured() || coin.fBill ||
                coin.fBillEscrow || coin.fHouseEscrow || coin.fNote ||
                coin.fDeposit || coin.fPoolEscrow || coin.fLpShare ||
                coin.fCustody)
            return state.DoS(100, false, REJECT_INVALID, prefix + "-coin-tagged");

        // v1 script restriction: single-key P2PKH / P2WPKH matching the declared
        // key, which must sign the recency challenge.
        const CPubKey pub(p.vchPubKey);
        const CKeyID keyid = pub.GetID();
        if (coin.out.scriptPubKey != GetScriptForDestination(keyid) &&
                coin.out.scriptPubKey != GetScriptForDestination(WitnessV0KeyHash(keyid)))
            return state.DoS(100, false, REJECT_INVALID, prefix + "-coin-script");

        const uint256 challenge = HouseAttestChallenge(houseID, nAsOfHeight, hashAsOf, p.outpoint);
        if (!FbVerifyStrict(pub, challenge, p.vchSig))
            return state.DoS(100, false, REJECT_INVALID, prefix + "-proof-sig");

        amountSum += coin.out.nValue;
    }
    amountOut = amountSum;
    return true;
}

/** The live escrow pot of a house: the sum of every still-unspent pledge
 * outpoint's value (fnGetCoin resolves against the caller's view). The CHouse
 * record's amountPledge fields are each partner's cumulative pledge and survive
 * coin reclaims, so record sums would OVERSTATE the pot - the waterfall
 * snapshot must count actual lockable coins. */
/** Every outpoint that could hold this house's escrow: the partner pledge
 * lists plus the escrow-change outpoints created by waterfall claims. */
std::vector<COutPoint> HouseEscrowOutpoints(const CHouse& house)
{
    std::vector<COutPoint> vOut;
    for (const HousePartner& p : house.vPartner)
        vOut.insert(vOut.end(), p.vOutPledge.begin(), p.vOutPledge.end());
    const std::vector<COutPoint> vChange = house.EscrowListLoad(HOUSE_ESCROW_LIST_CHANGE);   // the whole-set loader
    vOut.insert(vOut.end(), vChange.begin(), vChange.end());
    // The TILL locked at DEFER is part of the pot: that is the whole
    // point - a suspended house's reserves must be reachable by the holders it
    // has stopped paying, so the pot holds the escrow and the till together.
    const std::vector<COutPoint> vReserve = house.EscrowListLoad(HOUSE_ESCROW_LIST_RESERVE);
    vOut.insert(vOut.end(), vReserve.begin(), vReserve.end());
    return vOut;
}

bool ListEscrowChange(CHouse& house, const CTransaction& tx, uint32_t nOut, CValidationState& state)
{
    // The change must carry value (D-2026-12-02-1, D-2026-12-02-2): a 0-value escrow change coin would grow the change
    // list (+1 a block for a third party's zero-input claim) with nothing in it, so CLOSE and the settle, which must
    // spend every listed coin, could be pushed past a standard tx.
    if (nOut >= tx.vout.size() || tx.vout[nOut].nValue <= 0)
        return state.DoS(100, false, REJECT_INVALID, "bad-escrow-change-zero");
    house.EscrowListAdd(HOUSE_ESCROW_LIST_CHANGE, COutPoint(tx.GetHash(), nOut));
    return true;
}

/** At an insolvent house whose only live escrow is pledges, a CLOSE spending nothing would walk up to 64 x 64 pledge
 *  outpoints (claims spend pledges and the lists keep the originals) before its refusal, ~0.73 us a miss. At admission
 *  the pledge outpoints, which of them are live and their values read only the tip (the record is the tip's, pledge
 *  coins are confirmed, and the mempool view doesn't hide pooled spends), so they are cached per (house, tip, HouseDB
 *  write generation) and reused by every probe until the tip moves: the first probe per tip pays the walk once. Only a
 *  record read from HouseDB with nothing staged uses it. Connect is uncached. */
namespace {
struct AdmissionPledges {
    uint256 hashTip;
    const HouseEscrowListSource* pSource = nullptr;
    uint64_t nGeneration = 0;
    std::unordered_set<COutPoint, SaltedOutpointHasher> setAll;   // every pledge outpoint (the input check: O(1))
    std::vector<std::pair<COutPoint, CAmount>> vLive;            // the live ones, in walk order, with their values
    std::unordered_set<COutPoint, SaltedOutpointHasher> setDead;  // the spent ones (carried to a descendant tip)
    // Every outpoint on the two escrow lists, so the input check needs no
    // HouseDB point read per escrow input (~1.3 us each from table files). Admission only (fListed); built by one
    // sequential scan of the lists' keys on the first probe per tip.
    bool fListed = false;
    std::unordered_set<COutPoint, SaltedOutpointHasher> setListed;
};
std::mutex g_csAdmissionPledges;
std::map<uint32_t, std::shared_ptr<const AdmissionPledges>> g_mapAdmissionPledges;
/** Is the block hashAncestor the tip pindexTip or one of its ancestors? Looked up by hash, so an entry outlives
 *  the block index it was made from (the unit tests unload it between cases). */
bool TipHasAncestor(const CBlockIndex* pindexTip, const uint256& hashAncestor)
{
    AssertLockHeld(cs_main);
    if (!pindexTip)
        return false;
    const BlockMap::const_iterator mi = mapBlockIndex.find(hashAncestor);
    return mi != mapBlockIndex.end() && mi->second && pindexTip->GetAncestor(mi->second->nHeight) == mi->second;
}
/** At most this many pledge outpoints held across the cache (an entry holds up to ~3 x 4,096). */
static const size_t ADMISSION_PLEDGES_MAX_OUTPOINTS = 1000000;
bool HouseRecordIsTips(const CHouse& house)
{
    if (!house.pEscrowSource)
        return false;
    for (const HouseEscrowList& l : house.escrowList)
        if (!l.setAdded.empty() || !l.setRemoved.empty())
            return false;
    return true;
}
std::shared_ptr<const AdmissionPledges> HousePledgesAt(const CHouse& house,
                                                       const std::function<bool(const COutPoint&, Coin&)>& fnGetCoin,
                                                       bool fMempool)
{
    auto p = std::make_shared<AdmissionPledges>();
    // HR2-4: not while the side DBs stand ahead of the coins tip (a crash's catch-up): the house record lists pledges
    // the coins tip doesn't hold yet, which the walk below would mark spent and carry to every later tip, so this
    // node's pool would refuse the house's honest CLOSEs and settles until a restart
    const bool fCache = fMempool && HouseRecordIsTips(house) && !g_fSideDBsAheadOfCoins;
    const CBlockIndex* pindexTip = nullptr;
    if (fCache) {
        // Every admission caller holds cs_main (ATMP; EvictStaleHouseNoteOps asserts it), so the tip read here is the
        // tip the caller's coins view is at, and stays it while the entry is labelled and stored.
        AssertLockHeld(cs_main);
        pindexTip = chainActive.Tip();
        if (pindexTip)
            p->hashTip = pindexTip->GetBlockHash();
    }
    const bool fCacheable = fCache && !p->hashTip.IsNull();
    std::shared_ptr<const AdmissionPledges> pPrev;   // this house's entry at an ancestor of the tip, if any
    if (fCacheable) {
        p->pSource = house.pEscrowSource;
        p->nGeneration = house.pEscrowSource->WriteGeneration();
        std::shared_ptr<const AdmissionPledges> pOlder;
        {
            std::lock_guard<std::mutex> lock(g_csAdmissionPledges);
            const auto it = g_mapAdmissionPledges.find(house.nHouseID);
            if (it != g_mapAdmissionPledges.end()) {
                if (it->second->hashTip == p->hashTip && it->second->pSource == p->pSource &&
                        it->second->nGeneration == p->nGeneration)
                    return it->second;
                if (it->second->hashTip != p->hashTip && it->second->pSource == p->pSource)
                    pOlder = it->second;
            }
        }
        // cs_main (held) comes before g_csAdmissionPledges, never after
        if (pOlder && TipHasAncestor(pindexTip, pOlder->hashTip))
            pPrev = pOlder;
    }
    // An outpoint spent at an ancestor of the tip is spent at the tip (nothing recreates an outpoint), so that tip's
    // spent set is carried forward and only the rest is looked up; a prober who skipped blocks keeps it. Full walk
    // after a reorg (the entry's tip off the tip's chain).
    for (const HousePartner& partner : house.vPartner)
        for (const COutPoint& out : partner.vOutPledge) {
            p->setAll.insert(out);
            if (pPrev && pPrev->setDead.count(out)) {
                p->setDead.insert(out);
                continue;
            }
            Coin coin;
            const bool fUnspent = fnGetCoin(out, coin) && !coin.IsSpent();
            if (fUnspent && coin.fHouseEscrow && coin.nHouseID == house.nHouseID)
                p->vLive.emplace_back(out, coin.out.nValue);
            else if (!fUnspent)
                p->setDead.insert(out);   // only a spent coin is carried forward (an output once spent never returns)
        }
    if (fCacheable) {
        for (uint8_t nList = HOUSE_ESCROW_LIST_CHANGE; nList <= HOUSE_ESCROW_LIST_RESERVE; nList++)
            house.EscrowListForEach(nList, [&p](const COutPoint& out) { p->setListed.insert(out); return true; });
        p->fListed = true;
    }
    if (fCacheable) {
        std::lock_guard<std::mutex> lock(g_csAdmissionPledges);
        // Bounded: entries from tips off this tip's chain go first (entries at its ancestors stay, since they can be
        // carried; one entry a house either way), then everything if the outpoints held still pass the cap.
        size_t nHeld = 0;
        for (auto it = g_mapAdmissionPledges.begin(); it != g_mapAdmissionPledges.end();) {
            if (it->second->hashTip != p->hashTip && !TipHasAncestor(pindexTip, it->second->hashTip)) {
                it = g_mapAdmissionPledges.erase(it);
            } else {
                nHeld += it->second->setAll.size() + it->second->setDead.size() + it->second->vLive.size() +
                         it->second->setListed.size();
                ++it;
            }
        }
        if (nHeld + p->setAll.size() * 2 + p->setListed.size() > ADMISSION_PLEDGES_MAX_OUTPOINTS)
            g_mapAdmissionPledges.clear();
        g_mapAdmissionPledges[house.nHouseID] = p;
    }
    return p;
}
} // namespace

bool HouseTxSpendsEveryLiveEscrow(const CHouse& house, const CTransaction& tx,
                                  const std::function<bool(const COutPoint&, Coin&)>& fnGetCoin,
                                  CAmount& amountLive, std::string& strReject, bool fRefuseUnlisted, bool fMempool)
{
    // The pledge lists are bounded (MAX_HOUSE_PARTNERS x MAX_HOUSE_PLEDGE_OUTPOINTS); the escrow lists are keys. At
    // admission the pledges come from the per-tip cache (above).
    const std::shared_ptr<const AdmissionPledges> pPledges = HousePledgesAt(house, fnGetCoin, fMempool);
    std::set<COutPoint> setVin;
    for (const CTxIn& in : tx.vin) {
        setVin.insert(in.prevout);
        Coin coin;
        if (fRefuseUnlisted && fnGetCoin(in.prevout, coin) && coin.fHouseEscrow && !pPledges->setAll.count(in.prevout) &&
                (pPledges->fListed ? !pPledges->setListed.count(in.prevout)
                                   : !house.EscrowListed(HOUSE_ESCROW_LIST_CHANGE, in.prevout) &&
                                     !house.EscrowListed(HOUSE_ESCROW_LIST_RESERVE, in.prevout))) {
            strReject = "unlisted-escrow";   // its value would count toward nothing and leave as change
            return false;
        }
    }
    amountLive = 0;
    // Live: unspent in the view and still this house's escrow. Each one must be an input of tx.
    const auto fnLiveSpent = [&](const COutPoint& out) {
        Coin coin;
        if (fnGetCoin(out, coin) && !coin.IsSpent() && coin.fHouseEscrow && coin.nHouseID == house.nHouseID) {
            if (!setVin.count(out))
                return false;
            amountLive += coin.out.nValue;
        }
        return true;
    };
    // The escrow lists first: they hold live coins, so a CLOSE that leaves one stops at its first key;
    // the pledge lists keep spent originals at a materialized house. Same result in any order.
    for (uint8_t nList = HOUSE_ESCROW_LIST_CHANGE; nList <= HOUSE_ESCROW_LIST_RESERVE; nList++)
        if (!house.EscrowListForEach(nList, fnLiveSpent)) {
            strReject = "incomplete";
            return false;
        }
    for (const std::pair<COutPoint, CAmount>& p : pPledges->vLive) {
        if (!setVin.count(p.first)) {
            strReject = "incomplete";
            return false;
        }
        amountLive += p.second;
    }
    return true;
}

static CAmount HouseLiveEscrowPot(const CHouse& house,
                                  const std::function<bool(const COutPoint&, Coin&)>& fnGetCoin)
{
    CAmount pot = 0;
    for (const COutPoint& out : HouseEscrowOutpoints(house)) {
        Coin coin;
        if (fnGetCoin(out, coin) && !coin.IsSpent() &&
                coin.fHouseEscrow && coin.nHouseID == house.nHouseID)
            pot += coin.out.nValue;
    }
    return pot;
}

/** Switch-on: issuing must keep everything a failure snapshot counts inside the money range. The snapshot below values
 *  nMintedUnits + pending swaps + live shortfalls and clamps the sum at MAX_MONEY, so a book above MAX_MONEY would make
 *  the clamp under-count the claim denominator and over-pay early claimants; capping minted + deposits alone can't stop
 *  that. Shortfall units were minted once, so they count too. Summed in 128 bits.
 *  The invariant this relies on: minted + pending swaps + live shortfall grows ONLY through
 *  MINT and DISCOUNT, which check here. Every other path moves units between the terms (a SWAP takes notes out of
 *  nMintedUnits into pending; a settled-short swap moves pending into the shortfall ledger) or shrinks them (REDEEM,
 *  retirements, a shortfall ageing past its lapse), never adds.
 *  A future op that adds to any term must check here too. */
bool HouseIssueFitsMoneyRange(const CHouse& house, uint64_t nIssue, int nHeight)
{
    const Consensus::GramParams& gp = Params().GetConsensus().GramAt(nHeight);
    const unsigned __int128 nSum = (unsigned __int128)house.nMintedUnits + nIssue + house.nDepositUnits +
        HousePendingSwapUnitsForChecks(house.nHouseID) +
        HouseLiveShortfallMgForChecks(house.nHouseID, ClockAtHeight(nHeight), (int64_t)gp.nShortfallLapseSecs / 600);
    return nSum <= (unsigned __int128)MAX_MONEY;
}

/** May the first waterfall op take the snapshot yet? A SWAP_DONE after MaterializeInsolvency would leave the swap's
 *  units in nInsolventUnits with no claimant (SwapSettle drops it from pending, the snapshot keeps it, SWAP_CLAIM
 *  refuses it as settled), so the order of a claim and a SWAP_DONE would set the noteholders' recovery. No swap opens
 *  after the failure E (SWAP refuses an insolvent house), so every swap pending then has its deadline within
 *  nSwapDeadlineSecs of E's active time. Hold the snapshot until none is pending or that span has passed (rounded up to
 *  clock blocks: ClockAtHeight floors active time to 600 s); past it SWAP_DONE refuses (bad-note-swap-late) and only
 *  SWAP_CLAIM remains, so the snapshot is order-free. E = 0 (only an "unreachable" branch of HouseInsolventSince at the
 *  snapshot sites) fails open: holding would freeze the pot for good, since SWAP_CLAIM is held too. Called only where
 *  the snapshot is taken (status not yet INSOLVENT). */
bool InsolvencySwapsSettled(const CHouse& house, int nHeight)
{
    if (HousePendingSwapUnitsForChecks(house.nHouseID) == 0)
        return true;
    const uint32_t nE = HouseInsolventSince(house, nHeight);
    if (nE == 0)
        return true;
    // E's entry covers every swap pending at E only while no later entry shortened the deadline; the schedule
    // never does (a creditbind unit test pins it per network).
    const Consensus::GramParams& gp = Params().GetConsensus().GramAt((int)nE);
    const int64_t nDeadlineClock = ((int64_t)gp.nSwapDeadlineSecs + 599) / 600;
    return ClockSince(nE, nHeight) > nDeadlineClock;
}

/** Materialize insolvency on the house record (called by the FIRST waterfall
 * op - a note CLAIM, or a residual settle for a zero-liability house). The
 * pot/units snapshot fixes the pro-rata denominator forever; the height stamp
 * records the block that took it (the failure windows' E when the derivation
 * no longer yields one: HouseWindowE). */
/** At admission, a free CLAIM probe at an insolvent house whose snapshot isn't taken yet would run
 *  MaterializeInsolvency: every listed escrow coin walked, up to 91 rate-day reads, the whole shortfall ledger. At
 *  admission all of it reads only the tip: the lists are the tip's keys, every listed coin is confirmed, the mempool
 *  view doesn't hide pooled spends, and the rates, swaps and ledger are the tip's units DB. So the whole snapshot
 *  (every field MaterializeInsolvency sets, or its refusal) is the same for every probe until the tip moves: computed
 *  once per (house, tip, HouseDB write generation, height) and looked up before any read. Only a record read from
 *  HouseDB with nothing staged uses it. Connect computes it once per house. */
namespace {
struct AdmissionSnapshot {
    uint256 hashTip;
    const HouseEscrowListSource* pSource = nullptr;
    uint64_t nGeneration = 0;
    int nHeight = 0;
    bool fOk = false;
    uint64_t nSatsPerGram = 0, nGoldMg = 0, nUnits = 0, nDepositPrincipal = 0;
    char status = 0;
    uint32_t nInsolventHeight = 0;
    CAmount pot = 0;
    std::vector<CAmount> vPledgeLive;   // per partner, parallel to vPartner
    std::vector<CAmount> vParLive;      // HR3-2: per partner, the late money (amountInsolventPar)
};
std::mutex g_csAdmissionSnapshot;
std::map<uint32_t, AdmissionSnapshot> g_mapAdmissionSnapshot;
bool HouseHasStagedEscrow(const CHouse& house)
{
    for (const HouseEscrowList& l : house.escrowList)
        if (!l.setAdded.empty() || !l.setRemoved.empty())
            return true;
    return false;
}
} // namespace

static bool MaterializeInsolvencyUncached(CHouse& house, int nHeight,
                                         const std::function<bool(const COutPoint&, Coin&)>& fnGetCoin);

bool MaterializeInsolvency(CHouse& house, int nHeight,
                                  const std::function<bool(const COutPoint&, Coin&)>& fnGetCoin, bool fMempool)
{
    if (!fMempool || !house.pEscrowSource || HouseHasStagedEscrow(house))
        return MaterializeInsolvencyUncached(house, nHeight, fnGetCoin);
    uint256 hashTip;
    {
        LOCK(cs_main);
        if (chainActive.Tip())
            hashTip = chainActive.Tip()->GetBlockHash();
    }
    if (hashTip.IsNull())
        return MaterializeInsolvencyUncached(house, nHeight, fnGetCoin);
    const uint64_t nGeneration = house.pEscrowSource->WriteGeneration();
    {
        std::lock_guard<std::mutex> lock(g_csAdmissionSnapshot);
        const auto it = g_mapAdmissionSnapshot.find(house.nHouseID);
        if (it != g_mapAdmissionSnapshot.end()) {
            const AdmissionSnapshot& e = it->second;
            if (e.hashTip == hashTip && e.pSource == house.pEscrowSource && e.nGeneration == nGeneration &&
                    e.nHeight == nHeight && e.vPledgeLive.size() == house.vPartner.size() &&
                    e.vParLive.size() == house.vPartner.size()) {
                if (!e.fOk)
                    return false;
                house.nInsolventSatsPerGram = e.nSatsPerGram;
                house.nInsolventGoldMg = e.nGoldMg;
                house.status = e.status;
                house.nInsolventHeight = e.nInsolventHeight;
                house.nInsolventUnits = e.nUnits;
                house.amountInsolventPot = e.pot;
                house.nInsolventDepositPrincipal = e.nDepositPrincipal;
                for (size_t i = 0; i < house.vPartner.size(); i++) {
                    house.vPartner[i].amountInsolventPledge = e.vPledgeLive[i];
                    house.vPartner[i].amountInsolventPar = e.vParLive[i];
                }
                return true;
            }
        }
    }
    AdmissionSnapshot e;
    e.hashTip = hashTip;
    e.pSource = house.pEscrowSource;
    e.nGeneration = nGeneration;
    e.nHeight = nHeight;
    e.fOk = MaterializeInsolvencyUncached(house, nHeight, fnGetCoin);
    e.nSatsPerGram = house.nInsolventSatsPerGram;
    e.nGoldMg = house.nInsolventGoldMg;
    e.status = house.status;
    e.nInsolventHeight = house.nInsolventHeight;
    e.nUnits = house.nInsolventUnits;
    e.pot = house.amountInsolventPot;
    e.nDepositPrincipal = house.nInsolventDepositPrincipal;
    for (const HousePartner& p : house.vPartner) {
        e.vPledgeLive.push_back(p.amountInsolventPledge);
        e.vParLive.push_back(p.amountInsolventPar);
    }
    std::lock_guard<std::mutex> lock(g_csAdmissionSnapshot);
    // Bounded: entries from other tips go, then everything past 4,096 houses (each entry holds at
    // most MAX_HOUSE_PARTNERS amounts).
    for (auto it = g_mapAdmissionSnapshot.begin(); it != g_mapAdmissionSnapshot.end();)
        it = it->second.hashTip != hashTip ? g_mapAdmissionSnapshot.erase(it) : std::next(it);
    if (g_mapAdmissionSnapshot.size() > 4096)
        g_mapAdmissionSnapshot.clear();
    g_mapAdmissionSnapshot[house.nHouseID] = e;
    return e.fOk;
}

static bool MaterializeInsolvencyUncached(CHouse& house, int nHeight,
                                         const std::function<bool(const COutPoint&, Coin&)>& fnGetCoin)
{
    // The snapshot values every gram claim at the house's highest bid of the 90 days before failure (D-2026-11-07-1;
    // GOLD_B.md §6) (not 30: an insider would only need to lowball for a month to shrink every claim). A house that
    // never posted a rate never issued (issuing needs a fresh rate), so there is always one.
    const uint32_t nE = HouseInsolventSince(house, nHeight);   // before the status changes (E, the failure)
    const uint32_t nEpisodeStart = HouseFailingEpisodeStart(house, nHeight);   // HR3-2's S, from stored fields
    // The 90 days end at the failure E, not at the first claim (a window running on past E would lose the highs and
    // could fall to a cut bid).
    uint64_t nSatsPerGram = 0, nAskUnused = 0;
    if (nHeight < 1 || !HouseRateMaxAtForChecks(house.nHouseID, nE ? (int)nE : nHeight, 90, nSatsPerGram, nAskUnused) ||
            nSatsPerGram == 0)
        return false;
    house.nInsolventSatsPerGram = nSatsPerGram;
    house.nInsolventGoldMg = 0;   // no gold on FreeBank (the field stays in the record layout, always 0)
    house.status = HOUSE_STATUS_INSOLVENT;
    house.nInsolventHeight = (uint32_t)nHeight;
    // The waterfall (GOLD_B.md §6): the noteholders' rank also holds the house's pending swaps (their notes left
    // circulation, the house still owes them) and the shortfalls it paid within the lapse before it failed (E).
    {
        const Consensus::GramParams& gpW = Params().GetConsensus().GramAt(nHeight);
        const uint64_t nPending = HousePendingSwapUnitsForChecks(house.nHouseID);
        const uint64_t nShortfall = HouseLiveShortfallMgForChecks(house.nHouseID, ClockAtHeight(nE ? (int)nE : nHeight),
                                                                  (int64_t)gpW.nShortfallLapseSecs / 600);
        house.nInsolventUnits = (uint64_t)std::min<unsigned __int128>(
            (unsigned __int128)house.nMintedUnits + nPending + nShortfall, (unsigned __int128)MAX_MONEY);
    }
    house.amountInsolventPot = HouseLiveEscrowPot(house, fnGetCoin);
    // Freeze the JUNIOR deposit tranche denominator. The deposit pot
    // is DERIVED at claim time as max(0, pot - nInsolventUnits) - the residual the
    // note par-cap leaves - so deposits are strictly junior to notes and provably
    // cannot touch the senior note par tranche, and partners are junior to both.
    house.nInsolventDepositPrincipal = house.nDepositUnits;

    // Freeze each partner's LIVE escrow contribution as their residual weight:
    // a partner who legitimately reclaimed (tail expired, cap
    // consistent) has an empty vOutPledge and therefore weighs zero - their
    // capital is not in the pot, so they take no residual from it. The first
    // waterfall op runs before any claim change exists, so the per-partner
    // sum here equals amountInsolventPot exactly.
    // HR3-2: split into the older money (the weight) and the late money (paid at par, HouseResidualShares).
    for (HousePartner& p : house.vPartner)
        HousePartnerLiveSplit(house, p, nEpisodeStart, fnGetCoin, p.amountInsolventPledge, p.amountInsolventPar);
    return true;
}

void HousePartnerLiveSplit(const CHouse& house, const HousePartner& p, uint32_t nEpisodeStart,
                           const std::function<bool(const COutPoint&, Coin&)>& fnGetCoin,
                           CAmount& amountWeight, CAmount& amountPar)
{
    // Every pledge coin is created by its REGISTER, ADMIT or TOPUP and nothing re-creates one (MERGE gathers only the
    // change and reserve lists; RECLAIM, CLOSE and the settle only spend), so a coin's height is when its money came in.
    // The REGISTER's own pledges (the founding capital) are never late: every founding partner signs the whole
    // declaration (bad-house-register-sig), so no one of them can time it against the others. Without this, every
    // house younger than the lookback (all of them, for L's first ~6 months on a chain) would have only late money,
    // and the split would fall back to pro rata by live pledge - HR3-2's dilution again.
    const uint64_t nLookback = nEpisodeStart != 0 ? HouseLateMoneyLookback(nEpisodeStart) : 0;
    amountWeight = 0;
    amountPar = 0;
    for (const COutPoint& out : p.vOutPledge) {
        Coin coin;
        if (fnGetCoin(out, coin) && !coin.IsSpent() && coin.fHouseEscrow && coin.nHouseID == house.nHouseID) {
            if (out.hash != house.txidRegister && HousePledgeCoinIsLate(coin.nHeight, nEpisodeStart, nLookback))
                amountPar += coin.out.nValue;
            else
                amountWeight += coin.out.nValue;
        }
    }
}

/** Members-only houses: is keyid an active member of house nHouseID at nHeight? Reads only the CONFIRMED
 * member records, so the answer for a height does not depend on the order of transactions within a block:
 * a record staged by a member op at height c only takes effect from c + 1 anyway. */
static bool IsActiveHouseMember(uint32_t nHouseID, const uint160& keyid, int nHeight)
{
    CHouseMember rec;
    return phousetree && phousetree->GetHouseMember(nHouseID, keyid, rec) && rec.IsActiveAt((uint32_t)nHeight);
}

/** Members-only houses, "the one rule". Every output tx tags as a note or a term-deposit receipt
 * of house must pay a P2PKH to a keyid the house allows at nHeight:
 *  - an active member, or one of the house's own keys (implicit members), or
 *  - the spender's own key, the one pinned to the spent coins (exception 1; pvchSpender is null for ISSUE ops).
 * A redeem-only house allows only the spender's own key and its own keys when notes are passed on, so members can
 * split coins and hand them back but never pay each other.
 * One pass over the outputs through the shared taggers (ApplyNoteCoinTags, ApplyBillCoinTags, the deposit receipt
 * layout), so any op that creates such outputs is covered by calling this. Pre-auth DEMAND and PROTEST re-issue into
 * custody pinned to the holder (exception 2) and do not call it; REDEEM, CLAIM and settle only burn. */
bool CheckMembersOnlyOutputs(const CTransaction& tx, CValidationState& state, int nHeight, const CHouse& house,
                                    MembersOnlyMove move, const std::vector<unsigned char>* pvchSpender)
{
    if (!house.IsMembersOnly())
        return true;
    const std::vector<uint160> vOwn = HouseOwnKeyIDs(house);
    const bool fSpender = pvchSpender != nullptr;
    const uint160 keySpender = fSpender ? uint160(CPubKey(*pvchSpender).GetID()) : uint160();
    const bool fPassOnRedeemOnly = house.IsRedeemOnly() && move == MembersOnlyMove::PASS_ON;

    size_t nReceipts = 0;
    if (tx.nVersion == TRANSACTION_DEPOSIT_VERSION) {
        if (tx.nDepositOp == DEPOSIT_OP_ORIGINATE) {
            DepositOriginate o;
            if (DecodeDepositPayload(tx.vchDepositPayload, o) && o.nHouseID == house.nHouseID)
                nReceipts = o.vPrincipal.size();
        } else if (tx.nDepositOp == DEPOSIT_OP_TRANSFER) {
            DepositTransfer x;
            if (DecodeDepositPayload(tx.vchDepositPayload, x) && x.nHouseID == house.nHouseID)
                nReceipts = 1;
        }
    }

    // Only the payload's tagged range can hold this house's notes (the taggers decode the payload per output, so
    // scanning every output of a large tx would be unbounded work before any signature check).
    size_t nScan = 0;
    if (tx.nVersion == TRANSACTION_NOTE_VERSION) {
        NoteMint m; NoteTransfer x; NoteDemand d; NoteProtest pr; NoteLock lk; NoteUnlock ul;
        if (tx.nNoteOp == NOTE_OP_MINT && DecodeNotePayload(tx.vchNotePayload, m)) nScan = m.vUnits.size();
        else if (tx.nNoteOp == NOTE_OP_LOCK && DecodeNotePayload(tx.vchNotePayload, lk)) nScan = lk.vChangeUnits.size();
        else if (tx.nNoteOp == NOTE_OP_UNLOCK && DecodeNotePayload(tx.vchNotePayload, ul)) nScan = ul.vUnits.size();
        else if (tx.nNoteOp == NOTE_OP_TRANSFER && DecodeNotePayload(tx.vchNotePayload, x)) nScan = x.vUnits.size();
        else if (tx.nNoteOp == NOTE_OP_DEMAND && DecodeNotePayload(tx.vchNotePayload, d)) nScan = d.vUnits.size();
        else if (tx.nNoteOp == NOTE_OP_PROTEST && DecodeNotePayload(tx.vchNotePayload, pr)) nScan = pr.vUnits.size();
    } else if (tx.nVersion == TRANSACTION_BILL_VERSION && tx.nBillOp == BILL_OP_DISCOUNT) {
        BillDiscount bd;
        if (DecodeBillPayload(tx.vchBillPayload, bd)) nScan = 1 + (size_t)bd.nNoteOutputs;
    }
    nScan = std::min(std::max(nScan, nReceipts), tx.vout.size());

    BillTagCache billTagCache;   // one decode for the scan
    NoteTagCache noteTagCache;
    for (uint32_t n = 0; n < nScan; n++) {
        Coin coin(tx.vout[n], nHeight, false, false, false, uint256());
        ApplyNoteCoinTags(tx, n, coin, true /* fConnected */, (uint32_t)nHeight, &noteTagCache);
        ApplyBillCoinTags(tx, n, coin, &billTagCache);
        const bool fTagged = (coin.fNote && coin.nHouseID == house.nHouseID) || n < nReceipts;
        if (!fTagged)
            continue;
        // Exactly P2PKH (P2PK also yields a key id)
        CTxDestination dest;
        const CKeyID* pKey = ExtractDestination(tx.vout[n].scriptPubKey, dest) ? boost::get<CKeyID>(&dest) : nullptr;
        if (!pKey || tx.vout[n].scriptPubKey != GetScriptForDestination(*pKey))
            return state.DoS(100, false, REJECT_INVALID, "bad-house-members-only-script");
        const uint160 key = *pKey;
        bool fAllowed = (fSpender && key == keySpender) || std::find(vOwn.begin(), vOwn.end(), key) != vOwn.end();
        if (!fAllowed && !fPassOnRedeemOnly)
            fAllowed = IsActiveHouseMember(house.nHouseID, key, nHeight);
        // DoS 10, not 100: membership changes with height (an add counts from the next block, a
        // removal after its delay), so an honest peer can relay a payment that crossed a boundary
        if (!fAllowed)
            return state.DoS(10, false, REJECT_INVALID, fPassOnRedeemOnly ? "bad-house-redeem-only" : "bad-house-not-member");
    }
    return true;
}


/** Verify exactly nRequired approver signatures from ACTIVE partners over
 * sighash. Indices are strictly-ascending (shape-checked) and must point at
 * active members of the CURRENT partner set. */
bool VerifyHouseApprovers(const CHouse& house, const std::vector<uint32_t>& vIndex,
                                 const std::vector<std::vector<unsigned char>>& vSig,
                                 const uint256& sighash, uint32_t nRequired,
                                 CValidationState& state, const char* reject)
{
    // Independent of CheckApproverShape (defense-in-depth): the "M distinct
    // signers" guarantee must not rest solely on the shape gate running first.
    // Require exactly nRequired (indices, sigs) and strictly-ascending indices
    // here too, so a future refactor can't silently open a single-signer forge.
    if (vIndex.size() != nRequired || vSig.size() != nRequired)
        return state.DoS(100, false, REJECT_INVALID, reject);

    for (size_t i = 0; i < vIndex.size(); i++) {
        if (i > 0 && vIndex[i] <= vIndex[i - 1])
            return state.DoS(100, false, REJECT_INVALID, reject);
        if (vIndex[i] >= house.vPartner.size())
            return state.DoS(100, false, REJECT_INVALID, reject);
        const HousePartner& p = house.vPartner[vIndex[i]];
        if (p.status != HOUSE_PARTNER_ACTIVE)
            return state.DoS(100, false, REJECT_INVALID, reject);
        if (!FbVerifyStrict(CPubKey(p.vchPubKey), sighash, vSig[i]))
            return state.DoS(100, false, REJECT_INVALID, reject);
    }
    return true;
}
