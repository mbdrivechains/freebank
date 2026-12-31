// Copyright (c) 2026 The FreeBank developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// Issued tokens against the units state (server side; issued.cpp holds the context-free rules).

#include <issued.h>

#include <arith_uint256.h>
#include <chainparams.h>
#include <chainparamsbase.h>
#include <consensus_ops.h>
#include <hash.h>
#include <script/standard.h>
#include <coins.h>
#include <consensus/validation.h>
#include <pubkey.h>
#include <txmempool.h>   // MEMPOOL_HEIGHT
#include <house.h>
#include <houserate.h>
#include <note.h>
#include <deposit.h>   // DepositDemand (the bid at a demand)
#include <pool.h>
#include <refusal_ban.h>   // RefuseSelfCheck, LogSelfCheck (the op table's apply check)
#include <units.h>
#include <txdb.h>
#include <validation.h>   // punitsdb
#include <utilstrencodings.h>

#include <algorithm>
#include <limits>
#include <memory>

#include <map>
#include <tuple>
#include <set>


/** A USD-series refusal's text: "bad-house-rate-X" becomes "bad-house-rate-usd-X". */
static std::string UsdRateReject(const std::string& strReject)
{
    static const std::string strPrefix = "bad-house-rate-";
    return strReject.compare(0, strPrefix.size(), strPrefix) == 0 ? "bad-house-rate-usd-" + strReject.substr(strPrefix.size())
                                                                   : strReject;
}

bool HouseRatePostStillValid(const CTransaction& tx, int nHeight, std::string& strReject)
{
    if (tx.nVersion != TRANSACTION_HOUSE_VERSION || tx.nHouseOp != HOUSE_OP_RATE)
        return true;
    if (!CheckOpSwitch(tx, nHeight, strReject))   // the gold-and-USD switch first (a POST_USD before it)
        return false;
    HouseRate rate;
    if (!DecodeHousePayload(tx.vchHousePayload, rate) || !IsHouseRatePostKind(rate.nKind))
        return true;
    CUnitsView units(punitsdb.get());   // scratch: written to, then dropped
    uint64_t nSeq = 0;
    units.Get(HouseRatePostSeqKey(rate.nHouseID), nSeq);
    if (rate.nPrevSeq != nSeq) {   // behind: a newer POST or a SETKEY connected; ahead: a reorg took one back
        strReject = rate.nPrevSeq < nSeq ? "bad-house-rate-stale" : "bad-house-rate-ahead";
        return false;
    }
    std::vector<unsigned char> vchKey;
    if (!units.Get(RateKeyKey(rate.nHouseID), vchKey)) {
        strReject = "bad-house-rate-nokey";
        return false;
    }
    if (!FbVerifyStrict(CPubKey(vchKey), HouseRateSigHash(tx), rate.vchRateSig)) {
        strReject = "bad-house-rate-sig";   // e.g. the SETKEY that made this key the rate key was disconnected
        return false;
    }
    CChainClock clock;
    if (!GetChainClock(units, clock)) {
        strReject = "bad-house-rate-noclock";
        return false;
    }
    if (rate.nKind == HOUSE_RATE_POST_USD) {
        if (!NativeTokensOn(nHeight)) {
            strReject = "bad-house-rate-not-yet";
            return false;
        }
        if (!ApplyHouseRatePost(units, rate.nHouseID, rate.nUsdBid, rate.nUsdAsk, (uint32_t)nHeight, clock.nMonoTime,
                                Params().GetConsensus().GramAt(nHeight), strReject, clock.nActiveTime, RATE_SERIES_USD,
                                false)) {
            strReject = UsdRateReject(strReject);
            return false;
        }
    }
    return ApplyHouseRatePost(units, rate.nHouseID, rate.nBid, rate.nAsk, (uint32_t)nHeight, clock.nMonoTime,
                              Params().GetConsensus().GramAt(nHeight), strReject, clock.nActiveTime);
}

bool HouseRateOpStaleCountable(const CTransaction& tx)
{
    return tx.nVersion == TRANSACTION_HOUSE_VERSION &&
           (tx.nHouseOp == HOUSE_OP_RATE || tx.nHouseOp == HOUSE_OP_CHARTER || tx.nHouseOp == HOUSE_OP_VAULT);
}

bool HouseRateOpCountStale(const CTransaction& tx, std::string& strReject)
{
    // A pooled SETKEY, charter or vault op a newer one has made stale would hold its slot until dropped. One whose
    // count is ahead of the house's (a reorg took back the op it follows) goes too, as "-ahead": it may come back.
    // The stale rate sweep reaches only the ops in the mempool's rate-walk index (IsRateWalkOp): a kind added here
    // goes in HouseRateOpStaleCountable, which CTxMemPool::check() holds to the index.
    if (!HouseRateOpStaleCountable(tx))
        return false;
    CUnitsView units(punitsdb.get());
    if (tx.nHouseOp == HOUSE_OP_RATE) {
        HouseRate rate;
        if (!DecodeHousePayload(tx.vchHousePayload, rate) || rate.nKind != HOUSE_RATE_SETKEY)
            return false;
        uint64_t n = 0;
        units.Get(HouseRateKeySeqKey(rate.nHouseID), n);
        if (rate.nPrevSeq == n)
            return false;
        strReject = rate.nPrevSeq < n ? "bad-house-rate-stale" : "bad-house-rate-ahead";
        return true;
    }
    if (tx.nHouseOp == HOUSE_OP_CHARTER) {
        HouseCharter ch;
        if (!DecodeHousePayload(tx.vchHousePayload, ch))
            return false;
        uint64_t n = 0;
        units.Get(HouseCharterSeqKey(ch.nHouseID), n);
        if (ch.nPrevSeq == n)
            return false;
        strReject = ch.nPrevSeq < n ? "bad-house-charter-stale" : "bad-house-charter-ahead";
        return true;
    }
    if (tx.nHouseOp == HOUSE_OP_VAULT) {   // D-2026-12-23-3: its own count, as the charter's
        HouseVault v;
        if (!DecodeHousePayload(tx.vchHousePayload, v))
            return false;
        uint64_t n = 0;
        units.Get(HouseVaultSeqKey(v.nHouseID), n);
        if (v.nPrevSeq == n)
            return false;
        strReject = v.nPrevSeq < n ? "bad-house-vault-stale" : "bad-house-vault-ahead";
        return true;
    }
    return false;
}

/** A pool op's token custody (vout[0], CheckPoolCustodyShape) carries exactly ISSUED_COIN_VALUE from the family rules'
 *  switch. Nothing else pins its sats, so a swap could take its fee from the custody coin's carrier with no coin of
 *  its own. The shape check is context-free and can't read the height, so every pool op that writes vout[0] checks
 *  it here. */
static bool PoolCustodyValueOK(const CTransaction& tx, int nHeight, CValidationState& state)
{
    if (FamilyRulesOn(nHeight) && tx.vout[0].nValue != ISSUED_COIN_VALUE)
        return state.DoS(100, false, REJECT_INVALID, "bad-issued-pool-custody-value");
    return true;
}

bool ConnectIssuedTx(const CTransaction& tx, const CCoinsViewCache& view, CUnitsView& units, int nHeight,
                     CValidationState& state, OpPath path)
{
    const MempoolRefusalScoresZero scoreZero(state, path);   // no ban on the mempool's paths
    // Frozen units: what the spent coins carry (the annex's at creation, or a later FREEZE's) must go where this
    // transaction's annex puts them, token by token; the spent coins' FREEZE records go with them.
    // Nothing is written until every check has passed, so a refused transaction leaves `units` as it found it.
    std::map<uint256, uint64_t> mapFrozenIn;
    std::vector<UnitsKey> vFrozenErase;
    for (const CTxIn& in : tx.vin) {
        const Coin& coin = view.AccessCoin(in.prevout);
        if (coin.IsSpent() || !coin.fIssued)
            continue;
        uint64_t nFrozen = coin.nIssuedFrozen;
        const UnitsKey key = IssuedFrozenKey(in.prevout.hash, in.prevout.n);
        if (units.Get(key, nFrozen))
            vFrozenErase.push_back(key);
        mapFrozenIn[coin.assetID] += nFrozen;
    }
    std::map<uint256, uint64_t> mapUnitsOut, mapFrozenOut;
    if (HasIssuedAnnex(tx.nVersion) && !IssuedSumAnnex(tx, mapUnitsOut, mapFrozenOut))
        return state.DoS(100, false, REJECT_INVALID, "bad-issued-annex-units");
    // A burn of frozen units is refused: they stay frozen, wherever they go.
    for (const auto& p : mapFrozenIn)
        if (p.second && (!mapFrozenOut.count(p.first) || mapFrozenOut[p.first] != p.second))
            return state.DoS(100, false, REJECT_INVALID, "bad-issued-frozen-flow");
    for (const auto& p : mapFrozenOut)
        if (p.second && (!mapFrozenIn.count(p.first) || mapFrozenIn[p.first] != p.second))
            return state.DoS(100, false, REJECT_INVALID, "bad-issued-frozen-flow");

    const auto fnEraseSpentFrozen = [&]() {
        for (const UnitsKey& key : vFrozenErase)
            units.Erase(key);
    };
    // Refactor step 3c (gateway docs/freebank/REFACTOR_STEP3C_DESIGN.md 3): the op table's APPLY_RATE and APPLY_UNITS
    // bits say which ops write units records here. Each per-op branch below that writes them marks itself; at the end a
    // row and the code that disagree are a bug: the self-check tag on every network, and a refusal on regtest only,
    // where the gates and the replay corpus run (a refusal on a public network would split versions). The branches are
    // chosen as before, by the op, after the frozen-units flow above, which every transaction runs.
    bool fUnitsApplied = false;
    const auto fnAppliedAsDeclared = [&]() {
        const OpRule& rule = GetOpRule(tx);
        const bool fDeclared = (rule.apply & (APPLY_RATE | APPLY_UNITS)) != 0;
        if (fDeclared == fUnitsApplied && !SelfCheckFaultForTest("bad-op-table-apply"))
            return true;
        const std::string strDetail = strprintf("ConnectIssuedTx: %s (version %d, op %s) %s units records, but its op "
                                                "table row says it %s", tx.GetHash().ToString(), tx.nVersion,
                                                rule.pszName, fUnitsApplied ? "wrote" : "wrote no",
                                                fDeclared ? "does" : "doesn't");
        if (Params().NetworkIDString() == CBaseChainParams::REGTEST)
            return RefuseSelfCheck(state, "bad-op-table-apply", strDetail);
        LogSelfCheck("bad-op-table-apply", strDetail);
        return true;
    };
    // The gold-and-USD switch, from bytes and height (the op table's sw column), first of the per-op branches: a token
    // op on the wrong side, a house VAULT, a POST_USD rate or a charter entry naming a FreeBank token before it. The
    // mempool runs this before CheckHouseOperation, so both give a house op the same reason.
    {
        std::string strSwitch;
        if (!CheckOpSwitch(tx, nHeight, strSwitch))
            return state.DoS(100, false, REJECT_INVALID, strSwitch);
    }
    // D-2026-11-07-1 (houserate.h): HOUSE_OP_RATE. SETKEY's approvers were checked by CheckHouseOperation; here the
    // key is written, or a POST's rate-key signature checked and the rate applied (spread, rise cap, day records) at this
    // block's clock. Last of the checks: ApplyHouseRatePost writes only on success, and nothing after it can fail.
    if (tx.nVersion == TRANSACTION_HOUSE_VERSION && tx.nHouseOp == HOUSE_OP_RATE) {
        fUnitsApplied = true;
        HouseRate rate;
        if (!DecodeHousePayload(tx.vchHousePayload, rate))
            return state.DoS(100, false, REJECT_INVALID, "bad-house-rate-payload");
        // D-2026-11-27-2 (2): a SETKEY names the key count, a POST the post count (houserate.h); stale if newer, ahead
        // if the op it follows isn't on this branch (a reorg took it back, or it is still to come).
        uint64_t nKeySeq = 0, nPostSeq = 0;
        units.Get(HouseRateKeySeqKey(rate.nHouseID), nKeySeq);
        units.Get(HouseRatePostSeqKey(rate.nHouseID), nPostSeq);
        const uint64_t nRateSeq = rate.nKind == HOUSE_RATE_SETKEY ? nKeySeq : nPostSeq;
        if (rate.nPrevSeq < nRateSeq)
            return state.DoS(0, false, REJECT_INVALID, "bad-house-rate-stale");
        if (rate.nPrevSeq > nRateSeq)
            return state.DoS(0, false, REJECT_INVALID, "bad-house-rate-ahead");
        if (rate.nKind == HOUSE_RATE_SETKEY) {
            units.Put(RateKeyKey(rate.nHouseID), rate.vchRatePubKey);
            units.Put(HouseRateKeySeqKey(rate.nHouseID), nKeySeq + 1);
            units.Put(HouseRatePostSeqKey(rate.nHouseID), nPostSeq + 1);   // a pending POST under the old key goes stale
            // Switch-on: the partners' new key may restore the house's recent high once (houserate.h)
            CChainClock clock;
            if (GetChainClock(units, clock)) {
                ArmHouseRateRestore(units, rate.nHouseID, (uint32_t)nHeight, clock.nMonoTime, Params().GetConsensus().GramAt(nHeight));
                // The USD rate too (D-2026-12-23-3, design M); a house that never posted one has nothing to restore.
                ArmHouseRateRestore(units, rate.nHouseID, (uint32_t)nHeight, clock.nMonoTime, Params().GetConsensus().GramAt(nHeight),
                                    RATE_SERIES_USD);
            }
        } else {
            std::vector<unsigned char> vchKey;
            if (!units.Get(RateKeyKey(rate.nHouseID), vchKey))
                return state.DoS(0, false, REJECT_INVALID, "bad-house-rate-nokey");
            if (!FbVerifyStrict(CPubKey(vchKey), HouseRateSigHash(tx), rate.vchRateSig))
                return state.DoS(100, false, REJECT_INVALID, "bad-house-rate-sig");
            CChainClock clock;
            if (!GetChainClockForRefusal(units, clock))   // a miss once a block has connected: damage, recorded
                return state.DoS(0, false, REJECT_INVALID, "bad-house-rate-noclock");
            const Consensus::GramParams& gpRate = Params().GetConsensus().GramAt(nHeight);
            std::string strReject;
            // D-2026-12-23-3 (design M): a POST_USD posts the USD rate with the ECX rate, from the switch. Both series
            // pass their checks before either is written.
            const bool fUsd = rate.nKind == HOUSE_RATE_POST_USD;
            if (fUsd) {
                if (!NativeTokensOn(nHeight))
                    return state.DoS(100, false, REJECT_INVALID, "bad-house-rate-not-yet");
                if (!ApplyHouseRatePost(units, rate.nHouseID, rate.nBid, rate.nAsk, (uint32_t)nHeight, clock.nMonoTime,
                                        gpRate, strReject, clock.nActiveTime, RATE_SERIES_ECX, false))
                    return state.DoS(strReject == "bad-house-rate-spread" ? 100 : 0, false, REJECT_INVALID, strReject);
                if (!ApplyHouseRatePost(units, rate.nHouseID, rate.nUsdBid, rate.nUsdAsk, (uint32_t)nHeight, clock.nMonoTime,
                                        gpRate, strReject, clock.nActiveTime, RATE_SERIES_USD, false))
                    return state.DoS(strReject == "bad-house-rate-spread" ? 100 : 0, false, REJECT_INVALID,
                                     UsdRateReject(strReject));
            }
            if (!ApplyHouseRatePost(units, rate.nHouseID, rate.nBid, rate.nAsk, (uint32_t)nHeight, clock.nMonoTime,
                                    gpRate, strReject, clock.nActiveTime))
                return state.DoS(strReject == "bad-house-rate-spread" ? 100 : 0, false, REJECT_INVALID, strReject);
            if (fUsd && !ApplyHouseRatePost(units, rate.nHouseID, rate.nUsdBid, rate.nUsdAsk, (uint32_t)nHeight,
                                            clock.nMonoTime, gpRate, strReject, clock.nActiveTime, RATE_SERIES_USD))
                return state.DoS(0, false, REJECT_INVALID, UsdRateReject(strReject));   // unreachable: checked above
            units.Put(HouseRatePostSeqKey(rate.nHouseID), nPostSeq + 1);
        }
    }

    // GOLD_B.md §3: a formal demand fixes the rate at the demand - record the bid in effect
    // at its block (from the gold and USD switch, the highest over its window, D-2026-12-23-9), which a house-alone
    // discharge must pay at least.
    // Draft 4 H (D-2026-12-23-3): a USD-choice demand records the house's USD bid too, which values the USD tokens a
    // discharge delivers for it.
    if (tx.nVersion == TRANSACTION_NOTE_VERSION && tx.nNoteOp == NOTE_OP_DEMAND) {
        fUnitsApplied = true;
        NoteDemand dm;
        if (DecodeNotePayload(tx.vchNotePayload, dm) && dm.nHouseID != 0) {
            RecordDemandBid(units, dm.nHouseID, (uint32_t)nHeight);
            if (NoteDemandModeHasChoice(dm.fPreAuth) && dm.choice.nKind == ISSUED_KIND_USD_CENTS)
                RecordDemandUsdBid(units, dm.nHouseID, (uint32_t)nHeight);
        }
    }
    if (tx.nVersion == TRANSACTION_DEPOSIT_VERSION && tx.nDepositOp == DEPOSIT_OP_DEMAND) {
        fUnitsApplied = true;
        DepositDemand dd;
        if (DecodeDepositPayload(tx.vchDepositPayload, dd) && dd.nHouseID != 0) {
            RecordDemandBid(units, dd.nHouseID, (uint32_t)nHeight);
            if (dd.choice.nKind == ISSUED_KIND_USD_CENTS)
                RecordDemandUsdBid(units, dd.nHouseID, (uint32_t)nHeight);
        }
    }

    // GOLD_B.md §4: the swap records, after CheckNoteOperation's checks (against this same view).
    if (tx.nVersion == TRANSACTION_NOTE_VERSION && IsNoteSwapOp(tx.nNoteOp)) {
        fUnitsApplied = true;
        CChainClock clock;
        if (!GetChainClockForRefusal(units, clock))   // a miss once a block has connected: damage, recorded
            return state.DoS(0, false, REJECT_INVALID, "bad-note-swap-noclock");
        const Consensus::GramParams& gpSwap = Params().GetConsensus().GramAt(nHeight);
        const int64_t nClockNow = ClockAtHeight(nHeight).ValueOr(CLOCK_IF_UNKNOWN);   // a shortfall's lapse runs on the clock
        const int64_t nLapseClock = (int64_t)gpSwap.nShortfallLapseSecs / 600;
        const bool fMergeClock = FamilyRulesOn(nHeight);   // the shortfall ledger: one entry a clock value
        if (tx.nNoteOp == NOTE_OP_SWAP) {
            NoteSwap sw;
            if (!DecodeNotePayload(tx.vchNotePayload, sw))
                return state.DoS(100, false, REJECT_INVALID, "bad-note-swap-payload");
            uint64_t nBid = 0, nAsk = 0;
            if (!HouseRateForChecks(ReadView::SoFar, sw.nHouseID, nHeight, nBid, nAsk) || nBid == 0)
                return state.DoS(0, false, REJECT_INVALID, "bad-note-swap-no-rate");
            CSwapRecord rec;
            rec.nHouseID = sw.nHouseID;
            rec.nUnits = sw.nUnits;
            rec.nChainID = sw.nChainID;
            rec.vchContract = sw.vchContract;
            rec.vchEthAddress = sw.vchEthAddress;
            rec.vchPayoutScript = sw.vchPayoutScript;
            rec.nBid0 = nBid;
            rec.nDemandHeight = (uint32_t)nHeight;
            rec.nDeadlineActive = clock.nActiveTime + (int64_t)gpSwap.nSwapDeadlineSecs;
            SwapOpen(units, sw.hashLock, rec);
        } else if (tx.nNoteOp == NOTE_OP_SWAP_DONE) {
            NoteSwapDone d;
            if (!DecodeNotePayload(tx.vchNotePayload, d))
                return state.DoS(100, false, REJECT_INVALID, "bad-note-swap-done-payload");
            SwapSettle(units, d.hashLock, SWAP_DONE, 0, clock.nMonoTime, nClockNow, nLapseClock, fMergeClock);
        } else if (tx.nNoteOp == NOTE_OP_SWAP_PAY) {
            NoteSwapPay p;
            CSwapRecord r;
            if (!DecodeNotePayload(tx.vchNotePayload, p) || !units.Get(SwapKey(p.hashLock), r))
                return state.DoS(100, false, REJECT_INVALID, "bad-note-swap-pay-payload");
            const uint64_t nBidT = SwapBidAtDeadlineForChecks(ReadView::SoFar, r, (uint32_t)nHeight);
            if (clock.nActiveTime >= r.nDeadlineActive)
                SwapFixBidT(units, p.hashLock, (uint32_t)nHeight);
            // The shortfall counts what was actually paid: a payment built at the bid at demand that
            // confirms just past the deadline owes no shortfall.
            uint64_t nRate = SwapPayRate(r, nBidT, clock.nActiveTime);
            {
                const CScript scriptPayout(r.vchPayoutScript.begin(), r.vchPayoutScript.end());
                unsigned __int128 nPaid = 0;
                for (const CTxOut& o : tx.vout)
                    if (o.scriptPubKey == scriptPayout)
                        nPaid += (uint64_t)o.nValue;
                if (r.nUnits > 0) {
                    const unsigned __int128 nPaidRate = nPaid * 1000 / r.nUnits;
                    const uint64_t nEff = (uint64_t)std::min<unsigned __int128>(nPaidRate, (unsigned __int128)r.nBid0);
                    nRate = std::max(nRate, nEff);
                }
            }
            SwapSettle(units, p.hashLock, SWAP_PAID, nRate, clock.nMonoTime, nClockNow, nLapseClock, fMergeClock);
        } else if (tx.nNoteOp == NOTE_OP_SWAP_CLAIM) {
            NoteSwapClaim c;
            if (!DecodeNotePayload(tx.vchNotePayload, c))
                return state.DoS(100, false, REJECT_INVALID, "bad-note-swap-claim-payload");
            SwapClaim(units, c.hashLock, fMergeClock);
        } else if (tx.nNoteOp == NOTE_OP_SWAP_EXPIRE) {
            NoteSwapExpire e;
            if (!DecodeNotePayload(tx.vchNotePayload, e))
                return state.DoS(100, false, REJECT_INVALID, "bad-note-swap-expire-payload");
            SwapFixBidT(units, e.hashLock, (uint32_t)nHeight);
        } else {
            NoteSwapProtest pro;
            if (!DecodeNotePayload(tx.vchNotePayload, pro))
                return state.DoS(100, false, REJECT_INVALID, "bad-note-swap-protest-payload");
            SwapFixBidT(units, pro.hashLock, (uint32_t)nHeight);
            SwapMarkProtested(units, pro.hashLock);
        }
    }

    // GOLD_B.md §2: HOUSE_OP_CHARTER, its approvers checked by CheckHouseOperation; the rules and the write here.
    if (tx.nVersion == TRANSACTION_HOUSE_VERSION && tx.nHouseOp == HOUSE_OP_CHARTER) {
        fUnitsApplied = true;
        HouseCharter ch;
        if (!DecodeHousePayload(tx.vchHousePayload, ch))
            return state.DoS(100, false, REJECT_INVALID, "bad-house-charter-payload");
        uint64_t nCharterSeq = 0;   // the charter-op count it follows
        units.Get(HouseCharterSeqKey(ch.nHouseID), nCharterSeq);
        if (ch.nPrevSeq < nCharterSeq)
            return state.DoS(0, false, REJECT_INVALID, "bad-house-charter-stale");
        if (ch.nPrevSeq > nCharterSeq)   // the op it follows isn't on this branch
            return state.DoS(0, false, REJECT_INVALID, "bad-house-charter-ahead");
        CChainClock clock;
        if (!GetChainClockForRefusal(units, clock))   // a miss once a block has connected: damage, recorded
            return state.DoS(0, false, REJECT_INVALID, "bad-house-charter-noclock");
        std::string strReject;
        if (!ApplyHouseCharter(units, ch, (uint32_t)nHeight, clock, Params().GetConsensus().GramAt(nHeight), strReject))
            return state.DoS(0, false, REJECT_INVALID, strReject);
        units.Put(HouseCharterSeqKey(ch.nHouseID), nCharterSeq + 1);
    }

    // D-2026-12-23-3: HOUSE_OP_VAULT, approved by CheckHouseOperation (as the charter, the switch first there:
    // CheckOpSwitch); the list's rules and the write here. Facts only: nothing else reads these records.
    if (tx.nVersion == TRANSACTION_HOUSE_VERSION && tx.nHouseOp == HOUSE_OP_VAULT) {
        fUnitsApplied = true;
        HouseVault v;
        if (!DecodeHousePayload(tx.vchHousePayload, v))
            return state.DoS(100, false, REJECT_INVALID, "bad-house-vault-payload");
        uint64_t nVaultSeq = 0;   // the vault-op count it follows
        units.Get(HouseVaultSeqKey(v.nHouseID), nVaultSeq);
        if (v.nPrevSeq < nVaultSeq)
            return state.DoS(0, false, REJECT_INVALID, "bad-house-vault-stale");
        if (v.nPrevSeq > nVaultSeq)   // the op it follows isn't on this branch
            return state.DoS(0, false, REJECT_INVALID, "bad-house-vault-ahead");
        // A REMOVE keeps the entry with the house's status at this block (design 12-23): HouseEffectiveStatus at this
        // height of the record as the block began (house writes are staged until the block's end, so every node reads the
        // same record here, whatever else the block holds). No rule reads it; a house the DB can't give records 0.
        char chStatus = 0;
        if (v.nKind == HOUSE_VAULT_REMOVE) {
            CHouseHeader houseNow;   // its header alone
            if (phousetree && phousetree->GetHouseHeader(v.nHouseID, houseNow))
                chStatus = HouseEffectiveStatus(houseNow, nHeight);
        }
        std::string strReject;
        if (!ApplyHouseVault(units, v, (uint32_t)nHeight, nVaultSeq, chStatus, strReject))
            return state.DoS(100, false, REJECT_INVALID, strReject);
        units.Put(HouseVaultSeqKey(v.nHouseID), nVaultSeq + 1);
    }

    if (tx.nVersion != TRANSACTION_TOKEN_VERSION) {
        if (!fnAppliedAsDeclared())
            return false;
        fnEraseSpentFrozen();
        return true;
    }

    // D-2026-11-04-1 (3b): creating a token or a pool burns nCreateFeeSats of sECX to CreationBurnScript
    // outputs: spam can't grow the per-block scans for free. Burned, never paid to a producer.
    // A fixed amount: no price is needed. A creation carries no withdrawal: its burn could otherwise back the withdrawal
    // too (ClaimWithdrawalBurn takes any OP_RETURN of the amount).
    // Gold and USD (D-2026-12-23-3): from the switch, CREATE and BURN take their second forms and the first are
    // refused; before it, the second are, and so are the key rotations (D-2026-12-23-4): CheckOpSwitch, above the
    // per-op branches.

    if (tx.nIssuedOp == ISSUED_OP_CREATE || tx.nIssuedOp == ISSUED_OP_CREATE_V2 || tx.nIssuedOp == ISSUED_OP_POOL_CREATE) {
        const Consensus::GramParams& gpFee = Params().GetConsensus().GramAt(nHeight);
        if (gpFee.nCreateFeeSats > 0) {
            const CScript scriptBurn = CreationBurnScript();
            CAmount nBurned = 0;
            for (const CTxOut& o : tx.vout) {
                std::vector<unsigned char> vchObj;
                if (o.scriptPubKey.IsSidechainObj(vchObj))
                    return state.DoS(100, false, REJECT_INVALID, "bad-issued-create-sidechain-obj");
                if (o.scriptPubKey == scriptBurn)
                    nBurned += o.nValue;
            }
            if (nBurned < gpFee.nCreateFeeSats)
                return state.DoS(0, false, REJECT_INVALID, "bad-issued-create-fee");
        }
    }

    switch (tx.nIssuedOp) {
    case ISSUED_OP_CREATE: {
        fUnitsApplied = true;
        IssuedCreate x;
        DecodeIssuedPayload(tx.vchIssuedPayload, x);   // shape checked
        if (!FbVerifyStrict(CPubKey(x.vchIssuerKey), IssuedSigHash(tx), x.vchIssuerSig))
            return state.DoS(100, false, REJECT_INVALID, "bad-issued-create-sig");
        CIssuedToken token;
        token.tokenID = tx.GetHash();
        if (units.Have(IssuedTokenKey(token.tokenID)))
            return state.DoS(100, false, REJECT_INVALID, "bad-issued-create-exists");
        token.nKind = x.nKind;
        token.strTicker = x.strTicker;
        token.vchIssuerKey = x.vchIssuerKey;
        token.vchFreezeKey = x.vchFreezeKey;
        token.vchBackingContract = x.vchBackingContract;
        token.vchBackingAddress = x.vchBackingAddress;
        token.strUpstream = x.strUpstream;
        token.nIssuerHouseID = x.nIssuerHouseID;
        token.nCreateHeight = nHeight;
        token.nIssuerKeyHeight = token.nFreezeKeyHeight = nHeight;
        token.nBackingForm = ISSUED_BACKING_ETHEREUM;
        token.nBurnForms = ISSUED_BURN_ETHEREUM;
        token.nBurnMinUnits = ISSUED_BURN_MIN_UNITS;
        units.Put(IssuedTokenKey(token.tokenID), token);
        break;
    }
    case ISSUED_OP_CREATE_V2: {
        fUnitsApplied = true;
        IssuedCreateV2 x;
        DecodeIssuedPayload(tx.vchIssuedPayload, x);   // shape checked
        if (!FbVerifyStrict(CPubKey(x.vchIssuerKey), IssuedSigHash(tx), x.vchIssuerSig))
            return state.DoS(100, false, REJECT_INVALID, "bad-issued-create-sig");
        // D-2026-12-24-1: a named freeze key signs too (the shape check holds its signature empty when none is named).
        if (!x.vchFreezeKey.empty() && !FbVerifyStrict(CPubKey(x.vchFreezeKey), IssuedSigHash(tx), x.vchFreezeKeySig))
            return state.DoS(100, false, REJECT_INVALID, "bad-issued-create-freeze-sig");
        CIssuedToken token;
        token.tokenID = tx.GetHash();
        if (units.Have(IssuedTokenKey(token.tokenID)))
            return state.DoS(100, false, REJECT_INVALID, "bad-issued-create-exists");
        token.nKind = x.nKind;
        token.strTicker = x.strTicker;
        token.vchIssuerKey = x.vchIssuerKey;
        token.vchFreezeKey = x.vchFreezeKey;
        token.vchBackingContract = x.vchBackingContract;
        token.vchBackingAddress = x.vchBackingAddress;
        token.strUpstream = x.strUpstream;
        token.nIssuerHouseID = x.nIssuerHouseID;
        token.nCreateHeight = nHeight;
        token.nIssuerKeyHeight = token.nFreezeKeyHeight = nHeight;
        token.strUnitName = x.strUnitName;
        token.nDecimals = x.nDecimals;
        token.nBackingForm = x.nBackingForm;
        token.strBackingStatement = x.strBackingStatement;
        token.nBurnForms = x.nBurnForms;
        token.nBurnMinUnits = x.nBurnMinUnits;
        units.Put(IssuedTokenKey(token.tokenID), token);
        break;
    }
    case ISSUED_OP_MINT: {
        fUnitsApplied = true;
        IssuedMint x;
        DecodeIssuedPayload(tx.vchIssuedPayload, x);
        CIssuedToken token;
        if (!units.Get(IssuedTokenKey(x.tokenID), token))
            return state.DoS(100, false, REJECT_INVALID, "bad-issued-mint-token");
        if (!FbVerifyStrict(CPubKey(token.vchIssuerKey), IssuedSigHash(tx), x.vchIssuerSig))
            return state.DoS(100, false, REJECT_INVALID, "bad-issued-mint-sig");
        // The cap reads the supply as of the block's start, so a same-block BURN (which
        // takes no slot) can't change this MINT's verdict; a block holds one MINT of a token (the issuer's slot), so the
        // start's supply is at least the block-so-far's, the stricter read. A token created in this block: the so-far
        // record.
        uint64_t nSupplyForCap = token.nSupply;
        WithUnits(ReadView::BlockStart, units, [&](const CUnitsView& unitsStart) {
            CIssuedToken tokenStart;
            if (unitsStart.Get(IssuedTokenKey(x.tokenID), tokenStart))
                nSupplyForCap = std::max(nSupplyForCap, tokenStart.nSupply);
            return true;
        });
        if (nSupplyForCap > (uint64_t)MAX_MONEY - x.nUnits)
            return state.DoS(100, false, REJECT_INVALID, "bad-issued-mint-supply");
        token.nSupply += x.nUnits;
        units.Put(IssuedTokenKey(x.tokenID), token);
        break;
    }
    case ISSUED_OP_BURN:
    case ISSUED_OP_BURN_V2: {
        fUnitsApplied = true;
        // BURN: the Ethereum form, its minimum checked by shape (ISSUED_BURN_MIN_UNITS). BURN_V2: the form and the
        // minimum the token declared (D-2026-12-23-3).
        IssuedBurnV2 x;
        if (tx.nIssuedOp == ISSUED_OP_BURN) {
            IssuedBurn b;
            DecodeIssuedPayload(tx.vchIssuedPayload, b);
            x.tokenID = b.tokenID;
            x.nUnits = b.nUnits;
            x.nForm = ISSUED_BURN_ETHEREUM;
            x.vchDest = b.vchEthDest;
        } else {
            DecodeIssuedPayload(tx.vchIssuedPayload, x);
        }
        CIssuedToken token;
        if (!units.Get(IssuedTokenKey(x.tokenID), token))
            return state.DoS(100, false, REJECT_INVALID, "bad-issued-burn-token");
        // Switch-on: a token pool's LP shares are not burnable. The pool counts its own
        // LP supply (CTokenPool::nLpSupply), so a BURN would drop the token record's supply but not the pool's, strand
        // the burner's share of the reserves, and desync the two counts. LP shares leave only through the pool's REMOVE.
        if (token.nKind == ISSUED_KIND_POOL_LP)
            return state.DoS(100, false, REJECT_INVALID, "bad-issued-burn-lp");
        if (tx.nIssuedOp == ISSUED_OP_BURN_V2) {
            if (!(token.nBurnForms & x.nForm))
                return state.DoS(100, false, REJECT_INVALID, "bad-issued-burn-form-refused");
            if (x.nUnits < token.nBurnMinUnits)
                return state.DoS(100, false, REJECT_INVALID, "bad-issued-burn-small");
        }
        if (token.nSupply < x.nUnits)
            return state.DoS(100, false, REJECT_INVALID, "bad-issued-burn-supply");   // unreachable: supply covers every coin
        CIssuedBurn burn;
        burn.nUnits = x.nUnits;
        burn.vchDest = x.vchDest;
        burn.nForm = x.nForm;
        burn.nHeight = nHeight;
        burn.txid = tx.GetHash();
        burn.nCumUnits = x.nUnits;
        if (token.nBurnSeq > 0) {
            CIssuedBurn prev;
            // Saturating: a wrapped total would let an issuer mint and burn its way to "nothing owed";
            // saturated, the check fails closed and only the issuer's own token suffers.
            if (units.Get(IssuedBurnKey(x.tokenID, token.nBurnSeq - 1), prev))
                burn.nCumUnits = prev.nCumUnits > std::numeric_limits<uint64_t>::max() - x.nUnits
                                     ? std::numeric_limits<uint64_t>::max() : prev.nCumUnits + x.nUnits;
        }
        units.Put(IssuedBurnKey(x.tokenID, token.nBurnSeq), burn);
        token.nBurnSeq++;
        token.nSupply -= x.nUnits;
        units.Put(IssuedTokenKey(x.tokenID), token);
        break;
    }
    case ISSUED_OP_TRANSFER:
        break;
    case ISSUED_OP_FREEZE:
    case ISSUED_OP_UNFREEZE: {
        fUnitsApplied = true;
        IssuedFreeze x;
        DecodeIssuedPayload(tx.vchIssuedPayload, x);
        CIssuedToken token;
        if (!units.Get(IssuedTokenKey(x.tokenID), token))
            return state.DoS(100, false, REJECT_INVALID, "bad-issued-freeze-token");
        if (token.vchFreezeKey.empty())
            return state.DoS(100, false, REJECT_INVALID, "bad-issued-freeze-no-key");
        if (!FbVerifyStrict(CPubKey(token.vchFreezeKey), IssuedSigHash(tx), x.vchFreezeSig))
            return state.DoS(100, false, REJECT_INVALID, "bad-issued-freeze-sig");
        std::set<COutPoint> setSpent;
        for (const CTxIn& in : tx.vin)
            setSpent.insert(in.prevout);
        std::vector<std::pair<UnitsKey, uint64_t>> vFrozenWrite;
        for (size_t k = 0; k < x.vOutpoint.size(); k++) {
            const COutPoint& o = x.vOutpoint[k];
            if (setSpent.count(o))   // its record would outlive the coin
                return state.DoS(100, false, REJECT_INVALID, "bad-issued-freeze-spent");
            const Coin& coin = view.AccessCoin(o);
            // A coin of this token, confirmed (an unconfirmed coin's state is its annex's until it connects).
            if (coin.IsSpent() || !coin.fIssued || coin.assetID != x.tokenID || coin.nHeight == MEMPOOL_HEIGHT)
                return state.DoS(100, false, REJECT_INVALID, "bad-issued-freeze-coin");
            if (x.vFrozen[k] > coin.nIssuedUnits)
                return state.DoS(100, false, REJECT_INVALID, "bad-issued-freeze-units");
            const UnitsKey key = IssuedFrozenKey(o.hash, o.n);
            uint64_t nNow = coin.nIssuedFrozen;
            units.Get(key, nNow);
            if (tx.nIssuedOp == ISSUED_OP_FREEZE ? x.vFrozen[k] <= nNow : x.vFrozen[k] >= nNow)
                return state.DoS(100, false, REJECT_INVALID, "bad-issued-freeze-direction");
            vFrozenWrite.emplace_back(key, x.vFrozen[k]);
            // The token's frozen total (ROTATE_FREEZE's removal reads it). Each coin's frozen units are at most its
            // units, and the coins' units at most the supply (<= MAX_MONEY), so neither step wraps; a duplicate
            // outpoint (shape refuses it) would be caught by the lowering's floor below.
            if (tx.nIssuedOp == ISSUED_OP_FREEZE)
                token.nFrozenUnits += x.vFrozen[k] - nNow;
            else if (token.nFrozenUnits >= nNow - x.vFrozen[k])
                token.nFrozenUnits -= nNow - x.vFrozen[k];
            else
                return state.DoS(100, false, REJECT_INVALID, "bad-issued-freeze-total");   // unreachable: the total covers each coin
        }
        for (const std::pair<UnitsKey, uint64_t>& w : vFrozenWrite)
            units.Put(w.first, w.second);
        units.Put(IssuedTokenKey(x.tokenID), token);
        break;
    }
    case ISSUED_OP_ROTATE_ISSUER:
    case ISSUED_OP_ROTATE_FREEZE: {
        // D-2026-12-23-4. The op takes the token's issuer slot (TokenSlotKeys), so no MINT, FREEZE, UNFREEZE or other
        // rotation of the token shares its block: the new key signs from the next block. Pooled ops signed by the old
        // key fail the sweep's re-check once this connects.
        fUnitsApplied = true;
        const bool fIssuer = tx.nIssuedOp == ISSUED_OP_ROTATE_ISSUER;
        IssuedRotateIssuer ri;
        IssuedRotateFreeze rf;
        if (fIssuer)
            DecodeIssuedPayload(tx.vchIssuedPayload, ri);   // shape checked
        else
            DecodeIssuedPayload(tx.vchIssuedPayload, rf);
        const uint256& tokenID = fIssuer ? ri.tokenID : rf.tokenID;
        CIssuedToken token;
        if (!units.Get(IssuedTokenKey(tokenID), token))
            return state.DoS(100, false, REJECT_INVALID, "bad-issued-rotate-token");
        if (token.nKind == ISSUED_KIND_POOL_LP)   // the pool's shares: no keys to rotate
            return state.DoS(100, false, REJECT_INVALID, "bad-issued-rotate-lp");
        if (!FbVerifyStrict(CPubKey(token.vchIssuerKey), IssuedSigHash(tx), fIssuer ? ri.vchIssuerSig : rf.vchIssuerSig))
            return state.DoS(100, false, REJECT_INVALID, "bad-issued-rotate-sig");
        if (fIssuer) {
            if (ri.vchNewKey == token.vchIssuerKey)
                return state.DoS(100, false, REJECT_INVALID, "bad-issued-rotate-same");
            // D-2026-12-24-1: the successor signs too, so no key becomes an issuer without its holder's act.
            if (!FbVerifyStrict(CPubKey(ri.vchNewKey), IssuedSigHash(tx), ri.vchNewKeySig))
                return state.DoS(100, false, REJECT_INVALID, "bad-issued-rotate-new-sig");
            token.vchIssuerKey = ri.vchNewKey;
            token.nIssuerKeyHeight = nHeight;
        } else {
            // Never added where none was declared (nor again after a removal).
            if (token.vchFreezeKey.empty())
                return state.DoS(100, false, REJECT_INVALID, "bad-issued-rotate-no-freeze-key");
            if (!FbVerifyStrict(CPubKey(token.vchFreezeKey), IssuedSigHash(tx), rf.vchFreezeSig))
                return state.DoS(100, false, REJECT_INVALID, "bad-issued-rotate-freeze-sig");
            if (rf.vchNewKey == token.vchFreezeKey)
                return state.DoS(100, false, REJECT_INVALID, "bad-issued-rotate-same");
            // D-2026-12-24-1: a new freeze key signs too; a removal names none (the shape check holds its signature empty).
            if (!rf.vchNewKey.empty() && !FbVerifyStrict(CPubKey(rf.vchNewKey), IssuedSigHash(tx), rf.vchNewKeySig))
                return state.DoS(100, false, REJECT_INVALID, "bad-issued-rotate-new-sig");
            // A removal leaves no key to unfreeze with, and frozen units can't be burnt: refused while any are frozen.
            if (rf.vchNewKey.empty() && token.nFrozenUnits > 0)
                return state.DoS(100, false, REJECT_INVALID, "bad-issued-rotate-frozen");
            token.vchFreezeKey = rf.vchNewKey;
            token.nFreezeKeyHeight = nHeight;
        }
        units.Put(IssuedTokenKey(tokenID), token);
        break;
    }
    case ISSUED_OP_POOL_CREATE: {
        fUnitsApplied = true;
        if (!PoolCustodyValueOK(tx, nHeight, state))
            return false;
        IssuedPoolCreate x;
        DecodeIssuedPayload(tx.vchIssuedPayload, x);
        CIssuedToken token;
        if (!units.Get(IssuedTokenKey(x.tokenID), token))
            return state.DoS(100, false, REJECT_INVALID, "bad-issued-pool-token");
        // Dollar tokens from nDollarPoolTime (no forks, D-2026-11-05-3); gold tokens (CREATE_V2) from the gold and USD
        // switch, the launch (D-2026-12-23-3, design section 6); general tokens and LP shares never; never a freeze-keyed
        // token. A pool never feeds a figure consensus counts.
        const Consensus::Params& cp = Params().GetConsensus();
        const bool fPoolKind = token.nKind == ISSUED_KIND_GOLD_MG ? NativeTokensOn(nHeight)
                             : token.nKind == ISSUED_KIND_USD_CENTS && LaterRuleOn(cp.nDollarPoolTime, nHeight);
        if (!fPoolKind)
            return state.DoS(100, false, REJECT_INVALID, "bad-issued-pool-kind");
        // The freeze key as of the block so far; under the family switch, at the block's start as well, so a key a
        // ROTATE_FREEZE removes earlier in this block still counts: the verdict no longer depends on where that
        // ROTATE sits (it holds the issuer slot, which a POOL_CREATE doesn't take). A ROTATE never keys a token that
        // had no key, so an unkeyed token stays accepted in either order. Residual: a token CREATEd in this block has
        // no block-start record, so only its so-far key counts (the mempool can't relay that order:
        // bad-issued-pool-token above).
        bool fFreezeKeyed = !token.vchFreezeKey.empty();
        if (FamilyRulesOn(nHeight)) {
            CIssuedToken tokenStart;
            if (IssuedTokenForChecks(ReadView::BlockStart, x.tokenID, tokenStart) && !tokenStart.vchFreezeKey.empty())
                fFreezeKeyed = true;
        }
        if (fFreezeKeyed)
            return state.DoS(100, false, REJECT_INVALID, "bad-issued-pool-freeze-key");
        if (units.Have(TokenPoolKey(x.tokenID)))
            return state.DoS(100, false, REJECT_INVALID, "bad-issued-pool-exists");
        uint64_t nLpToCreator = 0, nLpSupply = 0;
        if (!PoolLpMintInitial(x.nInitUnits, x.nInitSats, nLpToCreator, nLpSupply) || nLpToCreator != x.nLpOut)
            return state.DoS(100, false, REJECT_INVALID, "bad-issued-pool-lp-amount");
        CTokenPool pool;
        pool.tokenID = x.tokenID;
        pool.nFeeBps = x.nFeeBps;
        pool.nLpSupply = nLpSupply;
        pool.nUnits = x.nInitUnits;
        pool.nSats = x.nInitSats;
        pool.outToken = COutPoint(tx.GetHash(), 0);
        pool.outSats = COutPoint(tx.GetHash(), 1);
        pool.nCreateHeight = nHeight;
        CIssuedToken lp;
        lp.tokenID = LpTokenID(x.tokenID);
        lp.nKind = ISSUED_KIND_POOL_LP;
        lp.strTicker = "LP";
        lp.nCreateHeight = nHeight;
        lp.nSupply = nLpToCreator;
        units.Put(TokenPoolKey(x.tokenID), pool);
        units.Put(IssuedTokenKey(lp.tokenID), lp);
        break;
    }
    case ISSUED_OP_POOL_ADD:
    case ISSUED_OP_POOL_REMOVE:
    case ISSUED_OP_POOL_SWAP: {
        fUnitsApplied = true;
        if (!PoolCustodyValueOK(tx, nHeight, state))
            return false;
        const uint256 tokenID = IssuedPoolOpToken(tx);
        CTokenPool pool;
        if (!units.Get(TokenPoolKey(tokenID), pool))
            return state.DoS(100, false, REJECT_INVALID, "bad-issued-pool-unknown");
        // The reserves are the custody pair the transaction spends (tx_verify pinned them to this pool's tagged
        // coins at vin[0] / vin[1]); in a block they are the record's.
        if (tx.vin.size() < 2)
            return state.DoS(100, false, REJECT_INVALID, "bad-issued-pool-custody-in");
        const Coin& cToken = view.AccessCoin(tx.vin[0].prevout);
        const Coin& cSats = view.AccessCoin(tx.vin[1].prevout);
        if (cToken.IsSpent() || cSats.IsSpent() || !cToken.fIssued || cToken.assetID != tokenID ||
                cToken.out.scriptPubKey != TokenPoolScript(tokenID) || cSats.out.scriptPubKey != TokenPoolScript(tokenID) ||
                !cToken.fCustody || !cSats.fCustody)
            return state.DoS(100, false, REJECT_INVALID, "bad-issued-pool-custody-in");
        const uint64_t nUnits = cToken.nIssuedUnits;
        const CAmount nSats = cSats.out.nValue;
        const uint64_t nUnitsNew = FindIssuedOut(tx, 0)->nUnits;
        const CAmount nSatsNew = tx.vout[1].nValue;
        // The pool's share record: ADD and REMOVE move its supply. A SWAP leaves it alone, so it isn't read for one.
        CIssuedToken lp;
        if (tx.nIssuedOp != ISSUED_OP_POOL_SWAP)
            units.Get(IssuedTokenKey(LpTokenID(tokenID)), lp);
        if (tx.nIssuedOp == ISSUED_OP_POOL_ADD) {
            IssuedPoolAdd x;
            DecodeIssuedPayload(tx.vchIssuedPayload, x);
            if (x.nPriorLpSupply != pool.nLpSupply)
                return state.DoS(0, false, REJECT_INVALID, "bad-issued-pool-lp-prior");
            uint64_t nMinted = 0;
            if (!PoolLpMintProportional(x.nAddUnits, x.nAddSats, nUnits, nSats, pool.nLpSupply, nMinted) ||
                    nMinted != x.nLpMinted)
                return state.DoS(100, false, REJECT_INVALID, "bad-issued-pool-lp-amount");
            if (nUnitsNew != nUnits + x.nAddUnits || nSatsNew != nSats + x.nAddSats)
                return state.DoS(100, false, REJECT_INVALID, "bad-issued-pool-reserves");
            pool.nLpSupply += nMinted;
            lp.nSupply += nMinted;
        } else if (tx.nIssuedOp == ISSUED_OP_POOL_REMOVE) {
            IssuedPoolRemove x;
            DecodeIssuedPayload(tx.vchIssuedPayload, x);
            if (x.nPriorLpSupply != pool.nLpSupply)
                return state.DoS(0, false, REJECT_INVALID, "bad-issued-pool-lp-prior");
            uint64_t nUnitsOut = 0;
            CAmount nSatsOut = 0;
            if (!PoolLpRedeemAmounts(x.nBurnLp, nUnits, nSats, pool.nLpSupply, nUnitsOut, nSatsOut) ||
                    nUnitsOut != x.nUnitsOut || nSatsOut != x.nSatsOut)
                return state.DoS(100, false, REJECT_INVALID, "bad-issued-pool-lp-amount");
            if (nUnitsNew != nUnits - nUnitsOut || nSatsNew != nSats - nSatsOut)
                return state.DoS(100, false, REJECT_INVALID, "bad-issued-pool-reserves");
            pool.nLpSupply -= x.nBurnLp;
            lp.nSupply -= x.nBurnLp;
        } else {
            IssuedPoolSwap x;
            DecodeIssuedPayload(tx.vchIssuedPayload, x);
            uint64_t nOut = 0;
            const bool fOk = x.fSellTokens ? PoolSwapOut(x.nAmountIn, nUnits, (uint64_t)nSats, pool.nFeeBps, nOut)
                                           : PoolSwapOut(x.nAmountIn, (uint64_t)nSats, nUnits, pool.nFeeBps, nOut);
            if (!fOk || nOut != x.nAmountOut)
                return state.DoS(100, false, REJECT_INVALID, "bad-issued-pool-swap-amount");
            const bool fReserves = x.fSellTokens
                ? (nUnitsNew == nUnits + x.nAmountIn && nSatsNew == nSats - (CAmount)nOut)
                : (nUnitsNew == nUnits - nOut && nSatsNew == nSats + (CAmount)x.nAmountIn);
            if (!fReserves)
                return state.DoS(100, false, REJECT_INVALID, "bad-issued-pool-reserves");
        }
        pool.nUnits = nUnitsNew;
        pool.nSats = nSatsNew;
        pool.outToken = COutPoint(tx.GetHash(), 0);
        pool.outSats = COutPoint(tx.GetHash(), 1);
        units.Put(TokenPoolKey(tokenID), pool);
        if (tx.nIssuedOp != ISSUED_OP_POOL_SWAP)
            units.Put(IssuedTokenKey(lp.tokenID), lp);
        break;
    }
    default:
        return state.DoS(100, false, REJECT_INVALID, "bad-issued-op");
    }
    if (!fnAppliedAsDeclared())
        return false;
    fnEraseSpentFrozen();
    return true;
}

// The views readview.h's ReadViewScope sets: the units views process-wide and the house getter per thread, as the two
// scopes it replaced (the units check scope and the house block-start scope) kept them. Process-wide views are safe
// only under cs_main: a reader on another thread without it would read whatever block's view is open. The scope and
// every read through it assert the lock, so the debug lock checks (DEBUG_LOCKORDER) stop such a reader at its call.
static const CUnitsView* g_pReadSoFar = nullptr;
static const CUnitsView* g_pReadBlockStart = nullptr;   // the units as of the block's start
static thread_local const std::function<bool(uint32_t, CHouse&)>* g_pfnReadHouseAtStart = nullptr;
static thread_local const std::function<bool(uint32_t, CHouseHeader&)>* g_pfnReadHouseHeaderAtStart = nullptr;

ReadViewScope::ReadViewScope(const CUnitsView* pSoFar, const CUnitsView* pBlockStart,
                             const std::function<bool(uint32_t, CHouse&)>* pfnHouseAtStart,
                             const std::function<bool(uint32_t, CHouseHeader&)>* pfnHouseHeaderAtStart)
    : pPrevSoFar(g_pReadSoFar), pPrevBlockStart(g_pReadBlockStart), pPrevHouseAtStart(g_pfnReadHouseAtStart),
      pPrevHouseHeaderAtStart(g_pfnReadHouseHeaderAtStart)
{
    AssertLockHeld(cs_main);
    g_pReadSoFar = pSoFar;
    g_pReadBlockStart = pBlockStart;
    g_pfnReadHouseAtStart = pfnHouseAtStart;
    g_pfnReadHouseHeaderAtStart = pfnHouseHeaderAtStart;
}
ReadViewScope::~ReadViewScope()
{
    AssertLockHeld(cs_main);
    g_pReadSoFar = pPrevSoFar;
    g_pReadBlockStart = pPrevBlockStart;
    g_pfnReadHouseAtStart = pPrevHouseAtStart;
    g_pfnReadHouseHeaderAtStart = pPrevHouseHeaderAtStart;
}
const CUnitsView* ReadViewScope::Units(ReadView v)
{
    AssertLockHeld(cs_main);
    if (v == ReadView::BlockStart && g_pReadBlockStart)
        return g_pReadBlockStart;
    return g_pReadSoFar;   // BlockStart with no block-start view: the mempool's tip, which is both
}

extern std::unique_ptr<CUnitsDB> punitsdb;

const CUnitsDB* ReadViewScope::TipDB() { return punitsdb.get(); }

bool ReadHouse(ReadView v, uint32_t nHouseID, CHouse& house, const std::function<bool(uint32_t, CHouse&)>& fnGetHouse)
{
    if (v == ReadView::BlockStart && g_pfnReadHouseAtStart) {
        OpRead(OpReadKind::KEY, "ReadHouse");
        return (*g_pfnReadHouseAtStart)(nHouseID, house);
    }
    return fnGetHouse(nHouseID, house);   // the resolver tags its own read
}

bool ReadHouseHeader(ReadView v, uint32_t nHouseID, CHouseHeader& header,
                     const std::function<bool(uint32_t, CHouseHeader&)>& fnGetHeader)
{
    if (v == ReadView::BlockStart && g_pfnReadHouseAtStart) {
        OpRead(OpReadKind::KEY, "ReadHouse");
        if (g_pfnReadHouseHeaderAtStart)
            return (*g_pfnReadHouseHeaderAtStart)(nHouseID, header);
        CHouse house;   // a scope with no header getter: the full read's header
        if (!(*g_pfnReadHouseAtStart)(nHouseID, house))
            return false;
        header = house;
        return true;
    }
    return fnGetHeader(nHouseID, header);   // the resolver tags its own read
}

std::function<bool(uint32_t, CHouseHeader&)> HouseHeaderVia(const std::function<bool(uint32_t, CHouse&)>& fnGetHouse)
{
    return [fnGetHouse](uint32_t nHouseID, CHouseHeader& header) {
        CHouse house;
        if (!fnGetHouse(nHouseID, house))
            return false;
        header = house;
        return true;
    };
}

namespace {
bool NoteCoinDemanded(const Coin& coin)
{
    // D-2026-11-04-1 (3c): every demanded note, plain or pre-auth: each accrues interest the house owes.
    return !coin.IsSpent() && coin.fNote && NoteDemandHeightOf(coin.nDemandHeight) != 0;
}
void KeyAdd(CUnitsView& units, const UnitsKey& key, uint64_t nUnits, bool fAdd)
{
    uint64_t n = 0;
    units.Get(key, n);
    n = fAdd ? n + nUnits : n - std::min(n, nUnits);   // never below zero (deterministic either way)
    if (n == 0)
        units.Erase(key);
    else
        units.Put(key, n);
}
} // namespace

void UnitsQueueSpend(CUnitsView& units, const CTransaction& tx, const CCoinsViewCache& view)
{
    if (tx.IsCoinBase())
        return;
    for (const CTxIn& in : tx.vin) {
        const Coin& coin = view.AccessCoin(in.prevout);
        if (NoteCoinDemanded(coin))
            KeyAdd(units, DemandedKey(coin.nHouseID, coin.nDemandHeight), coin.nNoteUnits, false);
    }
}

void UnitsQueueCreate(CUnitsView& units, const CTransaction& tx, const CCoinsViewCache& view)
{
    const uint256 txid = tx.GetHash();
    for (uint32_t o = 0; o < tx.vout.size(); o++) {
        const Coin& coin = view.AccessCoin(COutPoint(txid, o));
        if (NoteCoinDemanded(coin))
            KeyAdd(units, DemandedKey(coin.nHouseID, coin.nDemandHeight), coin.nNoteUnits, true);
    }
}

uint64_t HouseDemandInterestForChecks(ReadView v, const CHouse& house, int nHeight)
{
    OpRead(OpReadKind::SCAN, "HouseDemandInterestForChecks");
    // D-2026-11-04-1 (3c): the interest a house's demanded notes have accrued by nHeight, each tag's units together
    // (one floor per tag: at most a milligram per tag above the per-coin sum, against the house).
    const Consensus::Params& consensus = Params().GetConsensus();
    unsigned __int128 nTotal = 0;
    const auto fnScan = [&](const CUnitsView& view) {
        for (const std::pair<UnitsKey, UnitsValue>& p : view.Scan(UnitsKey(UNITS_DEMANDED).U32(house.nHouseID), UnitsKey(), SIZE_MAX)) {
            const std::vector<unsigned char>& k = p.first.v;
            if (k.size() != 9)
                continue;
            const uint32_t nTag = ((uint32_t)k[5] << 24) | ((uint32_t)k[6] << 16) | ((uint32_t)k[7] << 8) | (uint32_t)k[8];
            uint64_t n = 0;
            if (!DecodeUnitsValue(p.first, p.second, n))
                continue;   // recorded as damage: the caller's scope turns the read into Unknown
            const CAmount nInterest = NoteDemandInterest(house, nTag, n, (uint32_t)std::max(nHeight, 0), consensus);
            if (nInterest > 0)
                nTotal += (uint64_t)nInterest;
        }
    };
    WithUnits(v, [&](const CUnitsView& view) { fnScan(view); return true; });
    return nTotal > std::numeric_limits<uint64_t>::max() ? std::numeric_limits<uint64_t>::max() : (uint64_t)nTotal;
}

CAmount HouseAttestedTillSats(const CHouseHeader& house, int nHeight)
{
    if (house.nLastAttestHeight == 0 || (int64_t)nHeight <= (int64_t)house.nLastAttestHeight ||
            ClockSince(house.nLastAttestHeight, nHeight).ValueOr(CLOCK_IF_UNKNOWN) >
                (int64_t)HOUSE_ATTEST_STALENESS)   // clock time (GOLD_B §6)
        return 0;
    return house.amountLastAttestReserves;
}

std::function<void(const CHouse&, int, CHouseCapital&)> g_fnCapitalForChecksTestOverride;

static uint64_t SatsToMgAt(CAmount nSats, uint64_t nSatsPerGram)
{
    if (nSats <= 0 || nSatsPerGram == 0)
        return 0;
    const unsigned __int128 n = (unsigned __int128)(uint64_t)nSats * 1000 / nSatsPerGram;   // rounded down: the house's side
    return n > (unsigned __int128)MAX_MONEY ? (uint64_t)MAX_MONEY : (uint64_t)n;
}

bool HouseCapitalForChecks(const CHouse& house, int nHeight, CAmount amountTillSats, CHouseCapital& cap)
{
    OpRead(OpReadKind::INDEX, "HouseCapitalForChecks");
    cap = CHouseCapital();
    const Consensus::GramParams& gp = Params().GetConsensus().GramAt(nHeight);
    const uint64_t nMaxMultiple = std::max<uint64_t>(1, 10000 / std::max<uint32_t>(1, gp.nCapitalMinBps));
    if (g_fnCapitalForChecksTestOverride) {
        g_fnCapitalForChecksTestOverride(house, nHeight, cap);
        if (cap.nCapacityMg == 0)
            cap.nCapacityMg = (uint64_t)std::min<unsigned __int128>((unsigned __int128)cap.nEscrowMg * nMaxMultiple,
                                                                    std::numeric_limits<uint64_t>::max());
        return true;
    }
    uint64_t nBidMax = 0, nAskMax = 0;
    if (!HouseRateMaxForChecks(ReadView::SoFar, house.nHouseID, nHeight, 30, nBidMax, nAskMax) || nAskMax == 0)
        return false;
    cap.nEscrowMg = SatsToMgAt(house.ActiveEscrow(), nAskMax);
    cap.nTillMg = SatsToMgAt(amountTillSats, nAskMax);
    // The ramp (GOLD_B §5): each tranche of an active partner's escrow counts at m = 2^(clean periods), up to the floor's
    // limit; a period is nRampPeriodBlocks clock blocks since the latest of the tranche's arrival, the house's last
    // protest (every cure starts with one) and the end of its last suspension, so an unclean event resets every tranche
    // to 1x (without the suspension's end, a suspension of up to a year would count as clean time).
    unsigned __int128 nCapacity = 0;
    // D-2026-11-29-1: ClockSince(nClean, nHeight) with its two reads shared - the clock at nHeight read once, and each
    // distinct clean height once per call, not both per tranche (up to 64 x 64 tranches). The same values, the same
    // damage recorded: a read happens only where ClockSince would make it. The memo lives for this call only, so it may
    // hold an Unknown.
    bool fHaveNow = false;
    Readout<int64_t> rNow = Readout<int64_t>::Known(0);
    std::map<uint32_t, Readout<int64_t>> mapCleanClock;
    auto fnClockSince = [&](uint32_t nClean) -> Readout<int64_t> {
        if ((int64_t)nHeight <= (int64_t)nClean)
            return Readout<int64_t>::Known(0);
        std::map<uint32_t, Readout<int64_t>>::iterator it = mapCleanClock.find(nClean);
        if (it == mapCleanClock.end())
            it = mapCleanClock.emplace(nClean, ClockAtHeight((int)nClean)).first;
        if (!fHaveNow) {
            rNow = ClockAtHeight(nHeight);
            fHaveNow = true;
        }
        if (!it->second.IsKnown() || !rNow.IsKnown())
            return Readout<int64_t>::Unknown();   // a missing record, as ClockSince
        const int64_t n = rNow.Value() - it->second.Value();
        return Readout<int64_t>::Known(n > 0 ? n : 0);
    };
    auto fnAdd = [&](CAmount amount, uint32_t nStart) {
        if (amount <= 0)
            return;
        const uint32_t nClean = std::max(nStart, HouseCleanSince(house));
        // A missing clock record (Unknown) counts as no clean time (1x): on a one-block period a -1 would shift by -1
        // (undefined). The result is discarded on that path anyway (the read recorded the damage, and the scope's owner
        // fails it closed).
        const int64_t nPeriods = gp.nRampPeriodBlocks
                                     ? fnClockSince(nClean).ValueOr(0) / (int64_t)gp.nRampPeriodBlocks
                                     : 63;
        const uint64_t m = nPeriods >= 16 ? nMaxMultiple : std::min<uint64_t>(nMaxMultiple, (uint64_t)1 << nPeriods);
        nCapacity += (unsigned __int128)SatsToMgAt(amount, nAskMax) * m;
    };
    // One pass over the tranches, not partners x tranches. Each partner's tranches are taken in vector order against
    // its own covered sum; only the order of the additions to nCapacity differs, and integer addition doesn't care.
    std::vector<CAmount> vCovered(house.vPartner.size(), 0);
    for (const CEscrowTranche& tr : house.vEscrowTranche) {
        if (tr.nPartner >= house.vPartner.size())
            continue;
        const HousePartner& p = house.vPartner[tr.nPartner];
        if (p.status != HOUSE_PARTNER_ACTIVE || vCovered[tr.nPartner] + tr.amount > p.amountPledge)
            continue;
        vCovered[tr.nPartner] += tr.amount;
        fnAdd(tr.amount, tr.nStartHeight);
    }
    for (uint32_t i = 0; i < house.vPartner.size(); i++) {
        const HousePartner& p = house.vPartner[i];
        if (p.status != HOUSE_PARTNER_ACTIVE)
            continue;
        fnAdd(p.amountPledge - vCovered[i], house.nRegisteredHeight);   // a record from before the tranches: from registration
    }
    cap.nCapacityMg = (uint64_t)std::min<unsigned __int128>(nCapacity, std::numeric_limits<uint64_t>::max());
    return true;
}

bool HouseTillMgForChecks(const CHouse& house, int nHeight, CAmount amountTillSats, uint64_t& nTillMgOut,
                          const HouseTillTokens* pvTokens)
{
    OpRead(OpReadKind::INDEX, "HouseTillMgForChecks");
    nTillMgOut = 0;
    if (g_fnCapitalForChecksTestOverride) {
        CHouseCapital cap;
        if (!HouseCapitalForChecks(house, nHeight, amountTillSats, cap))
            return false;
        nTillMgOut = cap.nTillMg;
    } else {
        uint64_t nBidMax = 0, nAskMax = 0;
        if (!HouseRateMaxForChecks(ReadView::SoFar, house.nHouseID, nHeight, 30, nBidMax, nAskMax) || nAskMax == 0)
            return false;   // HouseCapitalForChecks' own refusal, the same test
        nTillMgOut = SatsToMgAt(amountTillSats, nAskMax);
    }
    if (pvTokens && !pvTokens->empty())
        nTillMgOut = TillWithTokensMg(nTillMgOut, HouseTokenTillMg(house, nHeight, *pvTokens));
    return true;
}

std::vector<uint64_t> TillTokenCounted(const std::vector<uint64_t>& vValueMg)
{
    unsigned __int128 nTotal = 0;
    for (uint64_t v : vValueMg)
        nTotal += v;
    const unsigned __int128 nHalf = nTotal / 2;
    std::vector<uint64_t> vOut;
    vOut.reserve(vValueMg.size());
    for (uint64_t v : vValueMg)
        vOut.push_back((uint64_t)std::min<unsigned __int128>(v, nHalf));   // <= v, so it fits
    return vOut;
}

uint64_t TillTokenHalfSum(const std::vector<uint64_t>& vValueMg)
{
    unsigned __int128 nSum = 0;
    for (uint64_t c : TillTokenCounted(vValueMg))
        nSum += c;
    return (uint64_t)std::min<unsigned __int128>(nSum, (unsigned __int128)MAX_MONEY);
}

uint64_t TillWithTokensMg(uint64_t nSecxMg, uint64_t nTokenMg)
{
    return (uint64_t)std::min<unsigned __int128>((unsigned __int128)nSecxMg + std::min(nTokenMg, nSecxMg),
                                                 std::numeric_limits<uint64_t>::max());
}

/** Is tokenID a live native entry (CHARTER_CHAIN_NATIVE) of the house's charter at clock `now`? */
static bool HouseNativeEntryLive(const CUnitsView& units, uint32_t nHouseID, const uint256& tokenID,
                                 const CChainClock& now)
{
    CCharterToken entry;
    return HouseCharterTokenAt(units, nHouseID, CHARTER_CHAIN_NATIVE,
                               std::vector<unsigned char>(tokenID.begin(), tokenID.end()), now, entry);
}

uint64_t HouseTokenTillMg(const CHouseHeader& house, int nHeight, const HouseTillTokens& vTokens)
{
    if (vTokens.empty() || !NativeTokensOn(nHeight))
        return 0;
    return TillTokenHalfSum(HouseTokenTillValues(house, nHeight, vTokens));
}

std::vector<uint64_t> HouseTokenTillValues(const CHouseHeader& house, int nHeight, const HouseTillTokens& vTokens)
{
    if (vTokens.empty() || !NativeTokensOn(nHeight))
        return std::vector<uint64_t>(vTokens.size(), 0);
    // A30usd: the house's 30-day highest USD ask, cents per gram (the lower it sets it, the more its USD tokens count;
    // draft 4 E states the bound). Its window read doesn't depend on block order (houserate.h); it is read at the first
    // USD token, so a till of gold tokens alone never reads it.
    uint64_t nUsdBid = 0, nUsdAsk = 0;
    bool fUsdRead = false, fUsd = false;
    std::vector<uint64_t> vValue;
    WithUnits(ReadView::BlockStart, [&](const CUnitsView& units) {
        // The block start's chain clock (the zero clock before the first block). A missing one once a block has connected
        // is damage (recorded): no entry is judged live on a made-up time 0, so no token counts.
        const Readout<CChainClock> rClock = ChainClockAt(units);
        // The charter is read once, where the first token found would have read it, and kept for the rest: the view is
        // the block start's, so each token would read the same record.
        CHouseCharter charter;
        bool fCharterRead = false, fCharter = false;
        auto fnCharter = [&]() {
            if (!fCharterRead) {
                fCharter = units.Get(HouseCharterKey(house.nHouseID), charter);
                fCharterRead = true;
            }
            return fCharter;
        };
        for (const auto& p : vTokens) {
            CIssuedToken token;
            uint64_t nMg = 0;
            CCharterToken entry;
            if (rClock.IsKnown() && units.Get(IssuedTokenKey(p.first), token) && fnCharter() &&
                    charter.LiveEntry(CHARTER_CHAIN_NATIVE, std::vector<unsigned char>(p.first.begin(), p.first.end()),
                                      rClock.Value(), entry)) {
                if (token.nKind == ISSUED_KIND_GOLD_MG) {
                    nMg = p.second;
                } else if (token.nKind == ISSUED_KIND_USD_CENTS) {
                    if (!fUsdRead) {
                        fUsd = HouseRateMaxForChecks(ReadView::SoFar, house.nHouseID, nHeight, 30, nUsdBid, nUsdAsk,
                                                     RATE_SERIES_USD) && nUsdAsk > 0;
                        fUsdRead = true;
                    }
                    if (fUsd)
                        nMg = (uint64_t)std::min<unsigned __int128>((unsigned __int128)p.second * 1000 / nUsdAsk,
                                                                    (unsigned __int128)MAX_MONEY);
                }
            }
            vValue.push_back(nMg);
        }
        return true;
    });
    return vValue;
}

bool HouseTokenCoinCountable(uint32_t nHouseID, const COutPoint& out, const Coin& coin, int nHeight, uint64_t& nUnitsOut,
                             std::string& strWhy, HouseTokenCountMemo* pMemo)
{
    nUnitsOut = 0;
    if (!NativeTokensOn(nHeight) || !coin.fIssued) {
        strWhy = "-coin-tagged";
        return false;
    }
    HouseTokenCountMemo memoOwn;
    HouseTokenCountMemo& memo = pMemo ? *pMemo : memoOwn;
    return WithUnits(ReadView::BlockStart, [&](const CUnitsView& units) {
        auto it = memo.mapToken.find(coin.assetID);
        if (it == memo.mapToken.end()) {   // this token's first coin: its kind, then its charter entry at the clock
            HouseTokenCountMemo::Token t;
            CIssuedToken token;
            t.fKind = units.Get(IssuedTokenKey(coin.assetID), token) &&
                      (token.nKind == ISSUED_KIND_GOLD_MG || token.nKind == ISSUED_KIND_USD_CENTS);
            if (t.fKind) {
                // As HouseTokenTillValues: a missing chain clock once a block has connected is damage (recorded), and
                // no coin is counted on a made-up time 0 (the scope's owner discards the verdict).
                if (!memo.fClock) {
                    const Readout<CChainClock> rClock = ChainClockAt(units);
                    memo.fClockKnown = rClock.IsKnown();
                    if (memo.fClockKnown)
                        memo.clock = rClock.Value();
                    memo.fClock = true;
                    memo.nClockReads++;
                }
                t.fLive = memo.fClockKnown && HouseNativeEntryLive(units, nHouseID, coin.assetID, memo.clock);
            }
            memo.nTokenReads++;
            it = memo.mapToken.emplace(coin.assetID, t).first;
        }
        if (!it->second.fKind) {
            strWhy = "-coin-token-kind";   // a general token counts nowhere; LP shares are no asset
            return false;
        }
        if (!it->second.fLive) {
            strWhy = "-coin-token-charter";
            return false;
        }
        // Unfrozen units only (draft 4 F): the coin's own frozen units, or a FREEZE's record, at the block's start.
        uint64_t nFrozen = coin.nIssuedFrozen;
        units.Get(IssuedFrozenKey(out.hash, out.n), nFrozen);
        nUnitsOut = coin.nIssuedUnits > nFrozen ? coin.nIssuedUnits - nFrozen : 0;
        return true;
    });
}

HouseTillTokens HouseAttestedTillTokens(const CHouseHeader& house, int nHeight)
{
    // Fresh as HouseAttestedTillSats counts it.
    if (house.nLastAttestHeight == 0 || (int64_t)nHeight <= (int64_t)house.nLastAttestHeight ||
            ClockSince(house.nLastAttestHeight, nHeight).ValueOr(CLOCK_IF_UNKNOWN) > (int64_t)HOUSE_ATTEST_STALENESS)
        return HouseTillTokens();
    return house.vAttestTokens;
}

CAmount HouseDeferLockSats(const CHouseHeader& house, int nHeight)
{
    OpRead(OpReadKind::SCAN, "HouseDeferLockSats");
    CAmount amountLock = house.amountLastAttestReserves;
    if (house.vAttestTokens.empty() || !NativeTokensOn(nHeight))
        return amountLock;
    uint64_t nBidMax = 0, nAskMax = 0;
    if (!HouseRateMaxForChecks(ReadView::SoFar, house.nHouseID, nHeight, 30, nBidMax, nAskMax) || nAskMax == 0)
        return amountLock;   // no rate: S is 0, so the tokens count for nothing
    const uint64_t nSecxMg = SatsToMgAt(house.amountLastAttestReserves, nAskMax);
    const uint64_t nTokenMg = std::min(HouseTokenTillMg(house, nHeight, house.vAttestTokens), nSecxMg);
    const unsigned __int128 nTokenSats = ((unsigned __int128)nTokenMg * nAskMax + 999) / 1000;   // rounded up
    return (CAmount)std::min<unsigned __int128>((unsigned __int128)amountLock + nTokenSats, (unsigned __int128)MAX_MONEY);
}

std::string HouseCapsLogFields(const CHouse& house, int nHeight, CAmount amountTillSats)
{
    // A test harness recomputes the caps from these inputs with its own model (comparing consensus's cap with
    // consensus's owed would pass a wrong formula). The inputs below are the ones
    // HouseCapitalForChecks and HouseOwedOutsideNotesMg read; the results are theirs (and CapitalCapUnits' and
    // TillCapUnits' gross figures), so the two can be compared exactly.
    const Consensus::GramParams& gp = Params().GetConsensus().GramAt(nHeight);
    const uint64_t nMaxMultiple = std::max<uint64_t>(1, 10000 / std::max<uint32_t>(1, gp.nCapitalMinBps));
    CChainClock clock;
    const bool fClock = ChainClockForChecks(ReadView::SoFar, clock);
    uint64_t nBidMax = 0, nAskMax = 0;
    const bool fRate = HouseRateMaxForChecks(ReadView::SoFar, house.nHouseID, nHeight, 30, nBidMax, nAskMax);
    const uint32_t nToday = fClock ? RateDayOf(clock.nMonoTime) : 0;
    std::string strTranches;
    auto fnTranche = [&](uint32_t nPartner, CAmount amount, uint32_t nStart) {
        if (amount <= 0)
            return;
        const uint32_t nClean = std::max(nStart, HouseCleanSince(house));
        // A missing clock record logs as -1 and counts no clean periods (1x), as HouseCapitalForChecks counts it: never
        // a shift by -1 on a one-block period.
        const Readout<int64_t> rSince = ClockSince(nClean, nHeight);
        const int64_t nSince = rSince.ValueOr(CLOCK_IF_UNKNOWN);
        const int64_t nPeriods = !rSince.IsKnown() ? 0 : gp.nRampPeriodBlocks ? nSince / (int64_t)gp.nRampPeriodBlocks : 63;
        const uint64_t m = nPeriods >= 16 ? nMaxMultiple : std::min<uint64_t>(nMaxMultiple, (uint64_t)1 << nPeriods);
        strTranches += strprintf("%s%u:%d:%u:%u:%d:%u", strTranches.empty() ? "" : ",", nPartner, amount, nStart, nClean,
                                 nSince, m);
    };
    for (uint32_t i = 0; i < house.vPartner.size(); i++) {
        const HousePartner& p = house.vPartner[i];
        if (p.status != HOUSE_PARTNER_ACTIVE)
            continue;
        CAmount covered = 0;
        for (const CEscrowTranche& tr : house.vEscrowTranche) {
            if (tr.nPartner != i || covered + tr.amount > p.amountPledge)
                continue;
            covered += tr.amount;
            fnTranche(i, tr.amount, tr.nStartHeight);
        }
        fnTranche(i, p.amountPledge - covered, house.nRegisteredHeight);
    }
    const int64_t nLapse = (int64_t)gp.nShortfallLapseSecs / 600;
    const uint64_t nW = HousePendingSwapUnitsForChecks(ReadView::BlockStart, house.nHouseID);
    const uint64_t nM = HouseLiveShortfallMgForChecks(ReadView::BlockStart, house.nHouseID,
                                                      ClockAtHeight(nHeight).ValueOr(CLOCK_IF_UNKNOWN), nLapse);
    const unsigned __int128 nOwedOut = HouseOwedOutsideNotesMg(house, nHeight);
    CHouseCapital capC, capT;
    const bool fC = HouseCapitalForChecks(house, nHeight, 0, capC);
    const bool fT = HouseCapitalForChecks(house, nHeight, amountTillSats, capT);
    auto fnU128 = [](unsigned __int128 v) {
        std::string str;
        do { str.insert(str.begin(), (char)('0' + (int)(v % 10))); v /= 10; } while (v != 0);
        return str;
    };
    return strprintf("clock=%d rate_ok=%d ask30=%u bid30=%u rate_day_first=%u rate_day_last=%u capital_min_bps=%u "
                     "till_min_bps=%u ramp_period_blocks=%u max_multiple=%u protest_h=%u defer_end_h=%u registered_h=%u "
                     "tranches=%s minted_mg=%u deposits_mg=%u pending_swaps_mg=%u live_shortfall_mg=%u "
                     "lapse_clock=%d owed_outside_notes_mg=%s till_sats=%d escrow_mg=%u till_mg=%u "
                     "capital_capacity_mg=%s capital_owed_mg=%s till_cap_gross_mg=%s till_owed_mg=%s",
                     fClock ? clock.nMonoTime : -1, fRate ? 1 : 0, nAskMax, nBidMax, nToday >= 30 ? nToday - 30 : 0, nToday,
                     gp.nCapitalMinBps, gp.nTillMinBps, gp.nRampPeriodBlocks, nMaxMultiple, house.nProtestHeight,
                     house.nDeferEndedHeight, house.nRegisteredHeight, strTranches.empty() ? "-" : strTranches,
                     house.nMintedUnits, house.nDepositUnits, nW, nM, nLapse, fnU128(nOwedOut), amountTillSats,
                     capC.nEscrowMg, capT.nTillMg,
                     fC ? strprintf("%u", capC.nCapacityMg) : std::string("none"),
                     fnU128((unsigned __int128)house.nMintedUnits + house.nDepositUnits + nOwedOut),
                     fT ? strprintf("%u", (uint64_t)((unsigned __int128)capT.nTillMg * 10000 / gp.nTillMinBps)) : std::string("none"),
                     fnU128((unsigned __int128)house.nMintedUnits + nOwedOut));
}

bool HouseEscrowMgForChecks(const CHouse& house, int nHeight, uint64_t& nEscrowMg)
{
    OpRead(OpReadKind::INDEX, "HouseEscrowMgForChecks");
    // The same value as HouseCapitalForChecks' nEscrowMg on the real path: the active escrow at the house's highest ask
    // of the last 30 days. Not the ramped capacity, and never the unit tests' capital override.
    nEscrowMg = 0;
    uint64_t nBidMax = 0, nAskMax = 0;
    if (!HouseRateMaxForChecks(ReadView::SoFar, house.nHouseID, nHeight, 30, nBidMax, nAskMax) || nAskMax == 0)
        return false;
    nEscrowMg = SatsToMgAt(house.ActiveEscrow(), nAskMax);
    return true;
}

uint64_t HouseLoanBookExcess(const CHouse& house, int nHeight)
{
    // The book is in mg (bill.amount), so the permanent capital it is measured against is too: the active escrow in
    // mg at the house's highest ask of the last 30 days (escrow in sats would dwarf the book at any real rate, and
    // match funding would never bind). A house with no rate has no capital here (it can't have issued: issuing needs a
    // fresh rate). Unsigned throughout: never a bare L - E (house.h).
    uint64_t nEscrowMg = 0;
    HouseEscrowMgForChecks(house, nHeight, nEscrowMg);
    return house.nLoanBookFace > nEscrowMg ? house.nLoanBookFace - nEscrowMg : 0;
}

uint64_t HouseLoanBookSlice(const CHouse& house, int nHeight)
{
    const uint64_t nExcess = HouseLoanBookExcess(house, nHeight);
    return nExcess < house.nDepositUnits ? nExcess : house.nDepositUnits;
}

bool HouseMatchFundingOK(const CHouse& house, int nHeight)
{
    const uint64_t nSlice = HouseLoanBookSlice(house, nHeight);
    if (nSlice == 0)
        return true;   // no deposits, or a book inside permanent capital
    // Cross-multiplied to avoid division. Ceilings (house.h): L < 2^51 and
    // DepositDuration < 2^73 give a left side < 2^124; slice < 2^51 and
    // BookDuration < 2^71 give a right side < 2^122. Both fit u128.
    const unsigned __int128 lhs = (unsigned __int128)house.nLoanBookFace * HouseDepositDuration(house, nHeight);
    const unsigned __int128 rhs = (unsigned __int128)nSlice * HouseLoanBookDuration(house, nHeight);
    return lhs >= rhs;
}


/** What the house still owes at the noteholders' rank beyond its notes (GOLD_B.md §4): pending swaps (their notes left
 *  circulation, the house still owes them) and the live shortfalls of swaps it paid short, within the lapse
 *  MaterializeInsolvency counts them over. Both use up issuing room as the notes they were; a short payment frees
 *  nothing until its shortfall lapses. In 128 bits: the ledger is bounded only by HouseIssueFitsMoneyRange. The same
 *  amount joins the minted units in the deferred house's recovery floor, GoldParEligible and GoldTillRatioBps. */
unsigned __int128 HouseOwedOutsideNotesMg(const CHouse& house, int nHeight)
{
    const Consensus::GramParams& gp = Params().GetConsensus().GramAt(nHeight);
    return (unsigned __int128)HousePendingSwapUnitsForChecks(ReadView::BlockStart, house.nHouseID) +
        HouseLiveShortfallMgForChecks(ReadView::BlockStart, house.nHouseID,
                                      ClockAtHeight(nHeight).ValueOr(CLOCK_IF_UNKNOWN),
                                      (int64_t)gp.nShortfallLapseSecs / 600);
}
bool GoldParEligible(const CHouse& house, int nHeight)
{
    if (HouseEffectiveStatus(house, nHeight) != HOUSE_STATUS_OPEN)
        return false;
    uint64_t nTillMg = 0;   // the till alone, without the tranche walk
    const HouseTillTokens vTokens = HouseAttestedTillTokens(house, nHeight);
    if (!HouseTillMgForChecks(house, nHeight, HouseAttestedTillSats(house, nHeight), nTillMg, &vTokens))
        return false;
    const Consensus::GramParams& gp = Params().GetConsensus().GramAt(nHeight);
    // Owed = notes + pending swaps + live shortfalls.
    return (unsigned __int128)nTillMg * 10000 >=
           ((unsigned __int128)house.nMintedUnits + HouseOwedOutsideNotesMg(house, nHeight)) * gp.nTillMinBps;
}

uint32_t GoldTillRatioBps(const CHouse& house, int nHeight)
{
    // The till against everything owed at the noteholders' rank, not the notes alone.
    const unsigned __int128 nOwed = (unsigned __int128)house.nMintedUnits + HouseOwedOutsideNotesMg(house, nHeight);
    if (nOwed == 0)
        return 10000;
    uint64_t nTillMg = 0;   // the till alone, without the tranche walk
    const HouseTillTokens vTokens = HouseAttestedTillTokens(house, nHeight);
    if (!HouseTillMgForChecks(house, nHeight, HouseAttestedTillSats(house, nHeight), nTillMg, &vTokens))
        return 0;
    const unsigned __int128 bps = (unsigned __int128)nTillMg * 10000 / nOwed;
    return bps > 10000 ? 10000 : (uint32_t)bps;
}

CAmount GoldBrassageAmount(const CHouse& house, int nHeight, uint64_t nUnits)
{
    std::vector<CAmount> vSpread;
    GoldBrassageAmounts(house, nHeight, std::vector<uint64_t>{nUnits}, vSpread);
    return vSpread[0];
}

void GoldBrassageAmounts(const CHouse& house, int nHeight, const std::vector<uint64_t>& vUnits,
                         std::vector<CAmount>& vSpread, std::vector<CAmount>* pvSpreadDown)
{
    // GoldBrassageBps's cases, each amount rounded up once over the exact curve (and down, when asked).
    vSpread.assign(vUnits.size(), 0);
    if (pvSpreadDown)
        pvSpreadDown->assign(vUnits.size(), 0);
    if (house.nMintedUnits == 0)
        return;
    if (HouseEffectiveStatus(house, nHeight) == HOUSE_STATUS_OPEN)
        return;
    const Consensus::GramParams& gp = Params().GetConsensus().GramAt(nHeight);
    bool fRatio = false;   // read on the first nonzero amount, as GoldBrassageAmount reads it only then
    uint32_t nRatio = 0;
    for (size_t i = 0; i < vUnits.size(); i++) {
        if (vUnits[i] == 0)
            continue;
        if (!fRatio) {
            nRatio = GoldTillRatioBps(house, nHeight);
            fRatio = true;
        }
        vSpread[i] = BrassageAmountAt(vUnits[i], nRatio, gp.nTillMinBps);
        if (pvSpreadDown)
            (*pvSpreadDown)[i] = BrassageAmountAt(vUnits[i], nRatio, gp.nTillMinBps, /*fUp=*/false);
    }
}

uint32_t GoldBrassageBps(const CHouse& house, int nHeight)
{
    if (house.nMintedUnits == 0)
        return 0;
    // D-2026-11-05-1 (option A): an Open house always redeems at par. A thin till only stops issuing, so
    // without this a paying house would charge its holders for keeping a thin till.
    if (HouseEffectiveStatus(house, nHeight) == HOUSE_STATUS_OPEN)
        return 0;
    const Consensus::GramParams& gp = Params().GetConsensus().GramAt(nHeight);
    return BrassageBpsAt(GoldTillRatioBps(house, nHeight), gp.nTillMinBps);
}
