// Copyright (c) 2016 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <note.h>
#include <bill.h>
#include <token.h>

#include <house.h>   // BLOCKS_PER_YEAR (deferral interest)
#include <issued.h>  // IsGoldUnpayableScript

#include <chainparams.h>   // the family rules' switch height (a token claim's keyset txids at shape)
#include <consensus/arith.h>   // DivUp, ClampMoney (the interest owed from the family rules' switch)
#include <coins.h>   // Coin, for the shared payload-pure output tagger
#include <consensus/validation.h>
#include <algorithm>
#include <hash.h>
#include <set>
#include <pubkey.h>
#include <script/standard.h>
#include <streams.h>
#include <version.h>

CScript NoteScriptForPubKey(const std::vector<unsigned char>& vchPubKey)
{
    CPubKey pubkey(vchPubKey);
    return GetScriptForDestination(pubkey.GetID());
}

static bool IsNoteP2PKH(const CScript& script)
{
    // OP_DUP OP_HASH160 <20-byte push> OP_EQUALVERIFY OP_CHECKSIG
    return script.size() == 25 && script[0] == OP_DUP && script[1] == OP_HASH160 &&
           script[2] == 0x14 && script[23] == OP_EQUALVERIFY && script[24] == OP_CHECKSIG;
}

CScript NotePreAuthScript(const std::vector<unsigned char>& vchPubKey)
{
    const CKeyID keyid = CPubKey(vchPubKey).GetID();
    return CScript() << std::vector<unsigned char>(keyid.begin(), keyid.end()) << OP_DROP << OP_TRUE;
}

bool IsNotePreAuthScript(const CScript& script)
{
    // <20-byte push> OP_DROP OP_TRUE - the escrow family with a keyid-sized
    // push (the escrows push 32). Shape only; WHICH keyid is contextual.
    // Or the demand form, which carries its demand id.
    return (script.size() == 23 && script[0] == 0x14 &&
            script[21] == OP_DROP && script[22] == OP_TRUE) ||
           IsNoteDemandCustodyScript(script);
}

CScript NoteDemandCustodyScript(const std::vector<unsigned char>& vchPubKey, const uint256& demandId)
{
    const CKeyID keyid = CPubKey(vchPubKey).GetID();
    return CScript() << std::vector<unsigned char>(keyid.begin(), keyid.end()) << OP_DROP
                     << std::vector<unsigned char>(demandId.begin(), demandId.end()) << OP_DROP << OP_TRUE;
}

bool IsNoteDemandCustodyScript(const CScript& script)
{
    return script.size() == 57 && script[0] == 0x14 && script[21] == OP_DROP && script[22] == 0x20 &&
           script[55] == OP_DROP && script[56] == OP_TRUE;
}

bool NoteCustodyDemandId(const CScript& script, uint256& demandId)
{
    if (!IsNoteDemandCustodyScript(script))
        return false;
    memcpy(demandId.begin(), script.data() + 23, 32);
    return true;
}

bool NoteCustodyKeyIs(const CScript& script, const std::vector<unsigned char>& vchPubKey)
{
    return NoteCustodyKeyIDIs(script, CPubKey(vchPubKey).GetID());
}

bool NoteCustodyKeyIDIs(const CScript& script, const CKeyID& keyid)
{
    if (!IsNotePreAuthScript(script))
        return false;
    return memcmp(script.data() + 1, keyid.begin(), 20) == 0;
}

uint256 NoteHashPrevouts(const CTransaction& tx)
{
    CHashWriter ss(SER_GETHASH, 0);
    for (const CTxIn& in : tx.vin)
        ss << in.prevout;
    return ss.GetHash();
}

uint256 NoteDemandId(const CTransaction& tx, const std::vector<uint64_t>& vUnits,
                     const std::vector<unsigned char>& vchPayoutScript, const DemandTokenChoice& choice,
                     uint32_t nBidHeight)
{
    CHashWriter ss(SER_GETHASH, 0);
    ss << std::string("FreeBankNote/demandid");
    ss << NoteHashPrevouts(tx);
    ss << vUnits;
    ss << vchPayoutScript;
    if (choice.IsSet())   // draft 4 A: a choice demand's id commits to its kind and set; one without keeps its old id
        ss << choice;
    if (nBidHeight != 0)   // D-2026-12-23-9: S, so a relayer can't re-date it (the pre-auth signs the id); none, the old id
        ss << nBidHeight;
    return ss.GetHash();
}

uint256 NoteMintSigHash(const CTransaction& tx, const uint256& houseID)
{
    // The whole transaction except the signatures (issued.h CreditTxSigHash).
    return CreditTxSigHash(tx, "FreeBankNote/mint", houseID);   // D-2026-11-27-2 (1): binds the house's permanent id
}

uint256 NoteTransferSigHash(const CTransaction& tx)
{
    // The whole transaction except the signatures (issued.h CreditTxSigHash).
    return CreditTxSigHash(tx, "FreeBankNote/transfer");
}

uint256 NoteRedeemSigHash(const CTransaction& tx)
{
    // The whole transaction except the signatures (issued.h CreditTxSigHash).
    return CreditTxSigHash(tx, "FreeBankNote/redeem");
}

uint256 NoteDischargeHouseSigHash(const CTransaction& tx, const uint256& houseID)
{
    // The whole transaction except the signatures (issued.h CreditTxSigHash), for this house.
    return CreditTxSigHash(tx, "FreeBankNote/discharge-house", houseID);
}

uint256 NoteClaimSigHash(const CTransaction& tx)
{
    // The whole transaction except the signatures (issued.h CreditTxSigHash).
    return CreditTxSigHash(tx, "FreeBankNote/claim");
}

uint256 NoteClaimRegisterSigHash(const CTransaction& tx)
{
    // The whole transaction except the signatures (issued.h CreditTxSigHash): the burned coins, the payout script, the
    // fee terms and every output.
    return CreditTxSigHash(tx, "FreeBankNote/claim-register");
}

bool NoteSwapOpHashLock(const CTransaction& tx, uint256& hashLock)
{
    if (tx.nVersion != TRANSACTION_NOTE_VERSION || !IsNoteSwapOp(tx.nNoteOp))
        return false;
    switch (tx.nNoteOp) {
    case NOTE_OP_SWAP: { NoteSwap p; if (!DecodeNotePayload(tx.vchNotePayload, p)) return false; hashLock = p.hashLock; return true; }
    case NOTE_OP_SWAP_DONE: { NoteSwapDone p; if (!DecodeNotePayload(tx.vchNotePayload, p)) return false; hashLock = p.hashLock; return true; }
    case NOTE_OP_SWAP_PAY: { NoteSwapPay p; if (!DecodeNotePayload(tx.vchNotePayload, p)) return false; hashLock = p.hashLock; return true; }
    case NOTE_OP_SWAP_PROTEST: { NoteSwapProtest p; if (!DecodeNotePayload(tx.vchNotePayload, p)) return false; hashLock = p.hashLock; return true; }
    case NOTE_OP_SWAP_EXPIRE: { NoteSwapExpire p; if (!DecodeNotePayload(tx.vchNotePayload, p)) return false; hashLock = p.hashLock; return true; }
    case NOTE_OP_SWAP_CLAIM: { NoteSwapClaim p; if (!DecodeNotePayload(tx.vchNotePayload, p)) return false; hashLock = p.hashLock; return true; }
    }
    return false;
}

uint256 NoteSwapSigHash(const CTransaction& tx)
{
    // The whole transaction except the signatures (issued.h CreditTxSigHash).
    return CreditTxSigHash(tx, "FreeBankNote/swap");
}

uint256 NoteDemandSigHash(const CTransaction& tx)
{
    // The whole transaction except the signatures (issued.h CreditTxSigHash).
    return CreditTxSigHash(tx, "FreeBankNote/demand");
}

uint256 NotePreAuthSigHash(uint32_t nHouseID, const std::vector<uint64_t>& vUnits,
                           const std::vector<unsigned char>& vchPayoutScript, const uint256& demandId,
                           const DemandTokenChoice& choice)
{
    CHashWriter ss(SER_GETHASH, 0);
    ss << std::string("FreeBankNote/preauth");   // domain-separated: NOT the demand digest
    HashNetworkTag(ss);   // the network: a pre-auth signed on one chain never verifies on another
    ss << nHouseID;
    ss << vUnits;
    ss << vchPayoutScript;
    ss << demandId;   // this one demand (NoteDemandId of its DEMAND), never a later one by the same key
    // Draft 4 A: the holder's choice, signed, so a discharge that restates another kind or set doesn't verify (the
    // discharge can't recompute the id: it doesn't spend the DEMAND's inputs). Absent: the old digest.
    if (choice.IsSet())
        ss << choice;
    return ss.GetHash();
}

uint256 NoteProtestSigHash(const CTransaction& tx)
{
    // The whole transaction except the signatures (issued.h CreditTxSigHash).
    return CreditTxSigHash(tx, "FreeBankNote/protest");
}

uint256 NoteLockSigHash(const CTransaction& tx, const uint256& houseID)
{
    // The whole transaction except the signatures (issued.h CreditTxSigHash).
    return CreditTxSigHash(tx, "FreeBankNote/lock", houseID);   // D-2026-11-27-2 (1): binds the house's permanent id
}

uint256 NoteUnlockSigHash(const CTransaction& tx, const uint256& houseID)
{
    // The whole transaction except the signatures (issued.h CreditTxSigHash).
    return CreditTxSigHash(tx, "FreeBankNote/unlock", houseID);   // D-2026-11-27-2 (1): binds the house's permanent id
}

uint32_t DeferInterestBpsAt(const std::vector<Consensus::DeferInterestStep>& vSchedule, uint32_t nHeight)
{
    uint32_t nBps = 0;
    for (const Consensus::DeferInterestStep& step : vSchedule) {
        if (step.nHeight > nHeight)
            break;
        nBps = step.nBps;
    }
    return nBps;
}

unsigned __int128 NoteDeferralBpsBlocks(uint32_t nFrom, uint32_t nTo,
                                        const std::vector<Consensus::DeferInterestStep>& vSchedule)
{
    // nFrom, nTo and the schedule's step heights are all clock blocks (600 s of chain active time each): the callers
    // map their heights through the clock (NoteDemandInterest), so a step's nHeight is the clock block it starts at,
    // not a block height. Every network has the single step {0, 1000}, where the two agree.
    // Sum bps*blocks over the schedule segments that overlap [nFrom, nTo).
    // Segment i covers [step_i.nHeight, step_{i+1}.nHeight) (the last one is
    // open-ended). Blocks before the first step accrue nothing (the schedule
    // starts at 0 on every network, so that range is empty in practice).
    unsigned __int128 bpsBlocks = 0;
    for (size_t i = 0; i < vSchedule.size(); i++) {
        const uint64_t nSegFrom = vSchedule[i].nHeight;
        const uint64_t nSegTo = (i + 1 < vSchedule.size()) ? (uint64_t)vSchedule[i + 1].nHeight
                                                            : (uint64_t)nTo;
        const uint64_t a = std::max<uint64_t>(nSegFrom, nFrom);
        const uint64_t b = std::min<uint64_t>(nSegTo, nTo);
        if (b > a)
            bpsBlocks += (unsigned __int128)vSchedule[i].nBps * (unsigned __int128)(b - a);
    }
    return bpsBlocks;
}

CAmount NoteDeferralInterest(uint64_t nUnits, uint32_t nFrom, uint32_t nTo,
                             const std::vector<Consensus::DeferInterestStep>& vSchedule)
{
    if (nUnits == 0 || nTo <= nFrom)
        return 0;
    // units * sum(bps*blocks) / (10000 * blocks_per_year); 128-bit throughout
    // (units <= 2^64, sum <= 2^32 * 2^32 -> product < 2^128).
    const unsigned __int128 num = (unsigned __int128)nUnits * NoteDeferralBpsBlocks(nFrom, nTo, vSchedule);
    const unsigned __int128 den = (unsigned __int128)10000 * (unsigned __int128)BLOCKS_PER_YEAR;
    unsigned __int128 interest = num / den;
    // Never let interest alone leave the money range (a pathological block
    // count would otherwise wrap the payout arithmetic).
    if (interest > (unsigned __int128)MAX_MONEY)
        interest = (unsigned __int128)MAX_MONEY;
    return (CAmount)interest;
}

CAmount ClaimSatsEntitlement(uint64_t nUnits, uint64_t nGoldMg, const CAmount& amountPot, uint64_t nSnapshotUnits,
                             uint64_t nSatsPerGram)
{
    if (nSatsPerGram == 0 || nGoldMg >= nUnits || nSnapshotUnits == 0 || amountPot <= 0)
        return 0;
    const unsigned __int128 prorata =
        (unsigned __int128)nUnits * (unsigned __int128)amountPot / (unsigned __int128)nSnapshotUnits;
    const unsigned __int128 par = (unsigned __int128)(nUnits - nGoldMg) * nSatsPerGram / 1000;
    const unsigned __int128 take = prorata < par ? prorata : par;
    return (CAmount)std::min<unsigned __int128>(take, (unsigned __int128)MAX_MONEY);
}

CAmount SeniorSatsReserved(uint64_t nSeniorMg, uint64_t nGoldMg, const CAmount& amountPot, uint64_t nSatsPerGram)
{
    if (amountPot <= 0 || nSeniorMg <= nGoldMg)
        return 0;
    const unsigned __int128 need = ((unsigned __int128)(nSeniorMg - nGoldMg) * nSatsPerGram + 999) / 1000;
    return need < (unsigned __int128)amountPot ? (CAmount)need : amountPot;
}

CAmount FailedClaimEntitlement(const CHouseHeader& house, const CFailedClaim& rec)
{
    const uint64_t nClaimGoldMg = 0;   // no gold on FreeBank; claims are paid in sECX only
    if (rec.nKind == FAILED_CLAIM_NOTE)   // the note CLAIM's (validation_note.cpp)
        return ClaimSatsEntitlement(rec.nAmount, nClaimGoldMg, house.amountInsolventPot, house.nInsolventUnits,
                                    house.nInsolventSatsPerGram);
    if (rec.nKind == FAILED_CLAIM_DEPOSIT) {   // the deposit CLAIM's (validation_deposit.cpp): the junior tranche
        const CAmount amountDepositPot = house.amountInsolventPot -
            SeniorSatsReserved(house.nInsolventUnits, house.nInsolventGoldMg, house.amountInsolventPot,
                               house.nInsolventSatsPerGram);
        return ClaimSatsEntitlement(rec.nAmount, nClaimGoldMg, amountDepositPot, house.nInsolventDepositPrincipal,
                                    house.nInsolventSatsPerGram);
    }
    return 0;
}

CAmount HouseResidualShare(const CAmount& amountPledge, const CAmount& amountResidual, const CAmount& amountPledgeSum)
{
    if (amountPledgeSum <= 0 || amountResidual <= 0 || amountPledge <= 0)
        return 0;
    return (CAmount)((unsigned __int128)amountPledge * (unsigned __int128)amountResidual
                     / (unsigned __int128)amountPledgeSum);
}

void HouseResidualShares(const CHouse& house, const CAmount& amountResidual,
                         std::vector<std::pair<size_t, CAmount>>& vShare, CAmount& amountShareSum)
{
    vShare.clear();
    amountShareSum = 0;
    CAmount amountPledgeSum = 0, amountParSum = 0;
    for (const HousePartner& p : house.vPartner)
        if (p.status != HOUSE_PARTNER_SETTLED) {
            amountPledgeSum += p.amountInsolventPledge;
            amountParSum += p.amountInsolventPar;
        }
    if (amountResidual <= 0)
        return;
    // HR3-2: the late money first, back at par (pro rata if the residual is short of it); the rest by the older money's
    // weights, or (security (c)) by the late amounts when no older money is left, so the rest never strands. With no
    // late money this is the split as before; with only late money it is one pro-rata split by live pledge, as before.
    const CAmount amountParPaid = std::min(amountResidual, amountParSum);
    const CAmount amountRest = amountResidual - amountParPaid;
    const bool fRestByPar = amountPledgeSum <= 0;
    for (size_t j = 0; j < house.vPartner.size(); j++) {
        const HousePartner& p = house.vPartner[j];
        if (p.status == HOUSE_PARTNER_SETTLED)
            continue;
        CAmount s;
        if (fRestByPar) {
            // Every weight is 0: one split of the whole residual by the par amounts - one floor, so with only late money
            // the shares are exactly the pro-rata split by live pledge from before HR3-2 (security's nit)
            s = HouseResidualShare(p.amountInsolventPar, amountResidual, amountParSum);
        } else {
            s = HouseResidualShare(p.amountInsolventPar, amountParPaid, amountParSum);
            if (amountRest > 0)
                s += HouseResidualShare(p.amountInsolventPledge, amountRest, amountPledgeSum);
        }
        if (s > 0) {
            vShare.push_back(std::make_pair(j, s));
            amountShareSum += s;
        }
    }
}

bool SumNoteUnits(const std::vector<uint64_t>& vUnits, uint64_t& total)
{
    total = 0;
    if (vUnits.empty())
        return false;
    for (const uint64_t u : vUnits) {
        if (u == 0)
            return false;
        // Overflow-safe; also keep the total inside the money range so it can
        // never wrap when combined with nMintedUnits / the escrow cap.
        if (u > (uint64_t)MAX_MONEY || total > (uint64_t)MAX_MONEY - u)
            return false;
        total += u;
    }
    return true;
}

template <typename T>
bool DecodeNotePayload(const std::vector<unsigned char>& vch, T& payload)
{
    try {
        CDataStream ss(vch, SER_NETWORK, PROTOCOL_VERSION);
        ss >> payload;
        if (!ss.empty())
            return false;
    } catch (const std::exception&) {
        return false;
    }
    return true;
}

template bool DecodeNotePayload<NoteMint>(const std::vector<unsigned char>&, NoteMint&);
template bool DecodeNotePayload<NoteTransfer>(const std::vector<unsigned char>&, NoteTransfer&);
template bool DecodeNotePayload<NoteRedeem>(const std::vector<unsigned char>&, NoteRedeem&);
template bool DecodeNotePayload<NoteClaim>(const std::vector<unsigned char>&, NoteClaim&);
template bool DecodeNotePayload<NoteDemand>(const std::vector<unsigned char>&, NoteDemand&);
template bool DecodeNotePayload<NoteProtest>(const std::vector<unsigned char>&, NoteProtest&);
template bool DecodeNotePayload<NoteLock>(const std::vector<unsigned char>&, NoteLock&);
template bool DecodeNotePayload<NoteUnlock>(const std::vector<unsigned char>&, NoteUnlock&);
template bool DecodeNotePayload<NoteTokenKeyset>(const std::vector<unsigned char>&, NoteTokenKeyset&);
template bool DecodeNotePayload<NoteTokenPost>(const std::vector<unsigned char>&, NoteTokenPost&);
template bool DecodeNotePayload<NoteTokenClaim>(const std::vector<unsigned char>&, NoteTokenClaim&);
template bool DecodeNotePayload<NoteTokenCollect>(const std::vector<unsigned char>&, NoteTokenCollect&);
template bool DecodeNotePayload<NoteSwap>(const std::vector<unsigned char>&, NoteSwap&);
template bool DecodeNotePayload<NoteSwapDone>(const std::vector<unsigned char>&, NoteSwapDone&);
template bool DecodeNotePayload<NoteSwapPay>(const std::vector<unsigned char>&, NoteSwapPay&);
template bool DecodeNotePayload<NoteSwapProtest>(const std::vector<unsigned char>&, NoteSwapProtest&);
template bool DecodeNotePayload<NoteSwapExpire>(const std::vector<unsigned char>&, NoteSwapExpire&);
template bool DecodeNotePayload<NoteSwapClaim>(const std::vector<unsigned char>&, NoteSwapClaim&);   // used elsewhere
template bool DecodeNotePayload<FailedClaimRegister>(const std::vector<unsigned char>&, FailedClaimRegister&);
template bool DecodeNotePayload<FailedClaimCollect>(const std::vector<unsigned char>&, FailedClaimCollect&);

/** The op's payload, decoded once per transaction when the caller passes a cache (AddCoins: one call per output),
 *  else decoded into `local`. Null if it doesn't decode. */
template <typename T>
static const T* NoteTagPayload(const CTransaction& tx, NoteTagCache* pCache, T NoteTagCache::*pField, T& local)
{
    if (!pCache)
        return DecodeNotePayload(tx.vchNotePayload, local) ? &local : nullptr;
    if (!pCache->fTried) {
        pCache->fOk = DecodeNotePayload(tx.vchNotePayload, pCache->*pField);
        pCache->fTried = true;
    }
    return pCache->fOk ? &(pCache->*pField) : nullptr;
}

void ApplyNoteCoinTags(const CTransaction& tx, uint32_t n, Coin& coin, bool fConnected, uint32_t nHeight, NoteTagCache* pCache)
{
    if (tx.nVersion != TRANSACTION_NOTE_VERSION)
        return;

    // A note carries its house and unit split in the PAYLOAD, so the tag needs
    // no threaded id and connect == rollforward == mempool. MINT, TRANSFER,
    // DEMAND and PROTEST create note outputs at vout[0..vUnits-1].
    if (tx.nNoteOp == NOTE_OP_MINT) {
        NoteMint mLocal;
        const NoteMint* m = NoteTagPayload(tx, pCache, &NoteTagCache::m, mLocal);
        if (m && m->nHouseID != 0 && n < m->vUnits.size())
            coin.SetNote(m->nHouseID, m->vUnits[n], 0);
    } else if (tx.nNoteOp == NOTE_OP_TRANSFER) {
        // Carries the payload's demand height forward (tx_verify has forced it
        // to equal the spent notes'), so a demanded note keeps its interest
        // clock when it changes hands.
        NoteTransfer xLocal;
        const NoteTransfer* x = NoteTagPayload(tx, pCache, &NoteTagCache::x, xLocal);
        if (x && x->nHouseID != 0 && n < x->vUnits.size())
            coin.SetNote(x->nHouseID, x->vUnits[n], x->nDemandHeight);
    } else if (tx.nNoteOp == NOTE_OP_DEMAND) {
        // A fresh demand stamps the height it confirms at; an upgrade of a
        // plain demand re-stamps the PRIOR height (tx_verify has forced it to equal
        // the spent coins'), so the clock is preserved rather than reset. The
        // pre-auth bit rides in the same field - see NOTE_DEMAND_PREAUTH_BIT
        // (no Coin format change, so no -reindex). Unconfirmed, a
        // fresh demand's stamp is unknown: tag 0, and spending it is refused.
        NoteDemand dLocal;
        const NoteDemand* d = NoteTagPayload(tx, pCache, &NoteTagCache::d, dLocal);
        if (d && d->nHouseID != 0 && n < d->vUnits.size()) {
            uint32_t nTag = 0;
            if (d->nPriorDemandHeight != 0)
                nTag = NoteDemandTag(d->nPriorDemandHeight, d->fPreAuth);
            else if (fConnected)
                nTag = NoteDemandTag(nHeight, d->fPreAuth);
            coin.SetNote(d->nHouseID, d->vUnits[n], nTag);
        }
    } else if (tx.nNoteOp == NOTE_OP_PROTEST) {
        // Re-issued UNCHANGED: same units, same tag. A protest asserts a claim;
        // it must not alter it.
        NoteProtest proLocal;
        const NoteProtest* pro = NoteTagPayload(tx, pCache, &NoteTagCache::pro, proLocal);
        if (pro && pro->nHouseID != 0 && n < pro->vUnits.size())
            coin.SetNote(pro->nHouseID, pro->vUnits[n], pro->nDemandTag);
    } else if (tx.nNoteOp == NOTE_OP_LOCK) {
        // A lock's change notes go back to the holder, undemanded
        // (only undemanded notes can be locked).
        NoteLock lLocal;
        const NoteLock* l = NoteTagPayload(tx, pCache, &NoteTagCache::l, lLocal);
        if (l && l->nHouseID != 0 && n < l->vChangeUnits.size())
            coin.SetNote(l->nHouseID, l->vChangeUnits[n], 0);
    } else if (tx.nNoteOp == NOTE_OP_UNLOCK) {
        // Released backing becomes ordinary undemanded notes.
        NoteUnlock uLocal;
        const NoteUnlock* u = NoteTagPayload(tx, pCache, &NoteTagCache::u, uLocal);
        if (u && u->nHouseID != 0 && n < u->vUnits.size())
            coin.SetNote(u->nHouseID, u->vUnits[n], 0);
    } else if (tx.nNoteOp == NOTE_OP_REDEEM && n == 1) {
        // The dynamic-brassage spread is an escrow output at vout[1].
        NoteRedeem r;
        if (DecodeNotePayload(tx.vchNotePayload, r) && r.fBrassage)
            coin.SetHouseEscrow(fConnected ? r.nHouseID : 0);
    } else if (tx.nNoteOp == NOTE_OP_CLAIM && n == 1) {
        // An insolvency claim may return escrow change at vout[1]; the
        // contextual check pinned its script to the canonical escrow script
        // before this coin can exist.
        NoteClaim c;
        if (DecodeNotePayload(tx.vchNotePayload, c) && c.fEscrowChange)
            coin.SetHouseEscrow(fConnected ? c.nHouseID : 0);
    } else if (tx.nNoteOp == NOTE_OP_SWAP_CLAIM && n == 1) {
        // A swap claim may return escrow change at vout[1]; the contextual check pinned its script.
        NoteSwapClaim c;
        if (DecodeNotePayload(tx.vchNotePayload, c) && c.fEscrowChange)
            coin.SetHouseEscrow(fConnected ? c.nHouseID : 0);
    } else if (tx.nNoteOp == NOTE_OP_TOKEN_COLLECT && n == 0) {
        // A token collect may return escrow change at vout[0]; the contextual check pinned its script.
        NoteTokenCollect c;
        if (DecodeNotePayload(tx.vchNotePayload, c) && c.fEscrowChange)
            coin.SetHouseEscrow(fConnected ? c.nHouseID : 0);
    } else if (tx.nNoteOp == NOTE_OP_CLAIM_COLLECT && n == 0) {
        // A failed-house COLLECT may return escrow change at vout[0], as a token collect; its check pinned the script.
        FailedClaimCollect c;
        if (DecodeNotePayload(tx.vchNotePayload, c) && c.fEscrowChange)
            coin.SetHouseEscrow(fConnected ? c.nHouseID : 0);
    }
}

static bool IsValidNotePubKey(const std::vector<unsigned char>& vch)
{
    if (vch.size() != CPubKey::COMPRESSED_PUBLIC_KEY_SIZE)
        return false;
    CPubKey pubkey(vch);
    return pubkey.IsFullyValid();
}

/** A compressed key's bytes only (33 bytes, 0x02/0x03) - no curve work. For lists a peer can fill for free
 *  inside CheckTransaction; the point itself is parsed in the contextual check, after the signature that pays for it. */
static bool IsNotePubKeyShape(const std::vector<unsigned char>& vch)
{
    return vch.size() == CPubKey::COMPRESSED_PUBLIC_KEY_SIZE && (vch[0] == 0x02 || vch[0] == 0x03);
}

/** vout[0..nUnits-1] must each be a dust-valued note output: P2PKH normally,
 * or (fCustody) the consensus-custody shape a pre-auth re-issue moves the
 * coins onto: the form that carries the demand id, the only one the contextual
 * checks accept. Shape only; the exact keyid and id inside a custody script are
 * contextual (they must be the demanding holder's and the demand's -
 * CheckNoteOperation). */
static bool CheckNoteOutputs(const CTransaction& tx, size_t nUnits, CValidationState& state,
                             bool fCustody = false)
{
    if (nUnits == 0 || nUnits > MAX_NOTE_OUTPUTS)
        return state.DoS(100, false, REJECT_INVALID, "bad-note-units-count");
    if (tx.vout.size() < nUnits)
        return state.DoS(100, false, REJECT_INVALID, "bad-note-vout-size");
    for (size_t i = 0; i < nUnits; i++) {
        if (tx.vout[i].nValue != NOTE_DUST_VALUE)
            return state.DoS(100, false, REJECT_INVALID, "bad-note-output-value");
        if (fCustody ? !IsNoteDemandCustodyScript(tx.vout[i].scriptPubKey)
                     : !IsNoteP2PKH(tx.vout[i].scriptPubKey))
            return state.DoS(100, false, REJECT_INVALID, "bad-note-output-script");
    }
    return true;
}

/** The approver-array shape MINT checks inline (non-empty, sized, strictly
 * ascending, sanely bounded sigs), for LOCK and UNLOCK. Index ranges against the
 * partner set and the ECDSA are contextual (VerifyHouseApprovers). */
static bool CheckNoteApproverShape(const std::vector<uint32_t>& vIndex, const std::vector<std::vector<unsigned char>>& vSig)
{
    // Switch-on: no more approvers than a house can have partners, as the house, bill and settle copies bound it (the
    // contextual check catches it too).
    if (vIndex.empty() || vIndex.size() != vSig.size() || vIndex.size() > MAX_HOUSE_PARTNERS)
        return false;
    for (size_t i = 0; i < vIndex.size(); i++) {
        if (i > 0 && vIndex[i] <= vIndex[i - 1])
            return false;
        if (vSig[i].empty() || vSig[i].size() > 80)
            return false;
    }
    return true;
}

bool CheckFailedClaimRegisterShape(const CTransaction& tx, const FailedClaimRegister& reg, bool fNote,
                                   CValidationState& state)
{
    // D-2026-12-24-4. The scripts: COLLECT pays the payout script, and the relayer script when there is a fee, so each
    // must be one every stock node relays and a house can pay (IsHousePayableScript), as a token claim's are. A
    // pre-auth or fund script fits in 34 bytes but no COLLECT could pay it, and the house can't close while a
    // registered claim is unpaid.
    if (reg.nHouseID == 0)
        return state.DoS(100, false, REJECT_INVALID, fNote ? "bad-claim-register-payload" : "bad-deposit-claim-register-payload");
    if (!IsValidNotePubKey(reg.vchHolderPubKey) || reg.vchHolderSig.empty() || reg.vchHolderSig.size() > 80)
        return state.DoS(100, false, REJECT_INVALID, fNote ? "bad-claim-register-auth" : "bad-deposit-claim-register-auth");
    if (reg.vchPayoutScript.empty() || reg.vchPayoutScript.size() > MAX_TOKEN_PAYOUT_SCRIPT ||
            !IsHousePayableScript(CScript(reg.vchPayoutScript.begin(), reg.vchPayoutScript.end())))
        return state.DoS(100, false, REJECT_INVALID, fNote ? "bad-claim-register-payout" : "bad-deposit-claim-register-payout");
    if (reg.nFeeBps > TOKEN_FEE_BPS_MAX || (reg.nFeeBps == 0) != reg.vchRelayerScript.empty() ||
            reg.vchRelayerScript.size() > MAX_TOKEN_RELAYER_SCRIPT)
        return state.DoS(100, false, REJECT_INVALID, fNote ? "bad-claim-register-fee" : "bad-deposit-claim-register-fee");
    if (!reg.vchRelayerScript.empty() &&
            !IsHousePayableScript(CScript(reg.vchRelayerScript.begin(), reg.vchRelayerScript.end())))
        return state.DoS(100, false, REJECT_INVALID,
                         fNote ? "bad-claim-register-relayer-script" : "bad-deposit-claim-register-relayer-script");
    // The price (a dust registration delays CLOSE): vout[0] burns at least FAILED_CLAIM_REGISTER_BURN to a bare
    // OP_RETURN, so no block producer gets it back; the fee floor is CheckTxInputs'.
    if (tx.vout.empty() || tx.vout[0].scriptPubKey != (CScript() << OP_RETURN) ||
            tx.vout[0].nValue < FAILED_CLAIM_REGISTER_BURN)
        return state.DoS(100, false, REJECT_INVALID, fNote ? "bad-claim-register-burn" : "bad-deposit-claim-register-burn");
    // Every other output is the payer's change: no second OP_RETURN, nothing unspendable, and no escrow, pre-auth,
    // pool or fund script (a registration tags no output, so such a coin would be anyone's).
    for (size_t o = 1; o < tx.vout.size(); o++) {
        if (IsGoldUnpayableScript(tx.vout[o].scriptPubKey))
            return state.DoS(100, false, REJECT_INVALID, fNote ? "bad-claim-register-output" : "bad-deposit-claim-register-output");
    }
    return true;
}

bool CheckNoteTransactionShape(const CTransaction& tx, CValidationState& state)
{
    if (tx.IsCoinBase())
        return state.DoS(100, false, REJECT_INVALID, "bad-note-coinbase");

    // LOCK (4) and UNLOCK (5) are the token mint and burn record (D-2026-10-08-1);
    // 9-12 are the token holders' claim at a failed house (token.h).
    // 19 registers a failed-house claim and 20 collects registered ones (D-2026-12-24-4).
    if (tx.nNoteOp < NOTE_OP_MINT || (tx.nNoteOp > NOTE_OP_PROTEST && !IsTokenClaimOp(tx.nNoteOp) &&
                                      !IsNoteSwapOp(tx.nNoteOp) && tx.nNoteOp != NOTE_OP_CLAIM_REGISTER &&
                                      tx.nNoteOp != NOTE_OP_CLAIM_COLLECT))
        return state.DoS(100, false, REJECT_INVALID, "bad-note-op");

    // GOLD_B.md §4: the swap ops' shapes. A SWAP hands notes in (no note outputs); the others carry no notes.
    if (IsNoteSwapOp(tx.nNoteOp)) {
        if (!tx.vIssuedOut.empty())
            return state.DoS(100, false, REJECT_INVALID, "bad-note-swap-units");
        if (tx.nNoteOp == NOTE_OP_SWAP) {
            NoteSwap sw;
            if (!DecodeNotePayload(tx.vchNotePayload, sw) || sw.nHouseID == 0)
                return state.DoS(100, false, REJECT_INVALID, "bad-note-swap-payload");
            const bool fZeroAddr = std::all_of(sw.vchEthAddress.begin(), sw.vchEthAddress.end(), [](unsigned char c) { return c == 0; });
            if (sw.nUnits < NOTE_SWAP_MIN_MG || sw.nUnits > (uint64_t)MAX_MONEY || sw.nChainID == 0 ||
                    sw.vchContract.size() != 20 || sw.vchEthAddress.size() != 20 || fZeroAddr || sw.hashLock.IsNull() ||
                    sw.vchHolderPubKey.size() != CPubKey::COMPRESSED_PUBLIC_KEY_SIZE || sw.vchHolderSig.empty() ||
                    sw.vchHolderSig.size() > 80 || sw.vchPayoutScript.empty() || sw.vchPayoutScript.size() > 128)
                return state.DoS(100, false, REJECT_INVALID, "bad-note-swap-payload");
        } else if (tx.nNoteOp == NOTE_OP_SWAP_DONE) {
            NoteSwapDone d;
            if (!DecodeNotePayload(tx.vchNotePayload, d) || d.nHouseID == 0 || d.hashLock.IsNull() || d.vchPreimage.size() != 32)
                return state.DoS(100, false, REJECT_INVALID, "bad-note-swap-done-payload");
        } else if (tx.nNoteOp == NOTE_OP_SWAP_PAY) {
            NoteSwapPay p;
            if (!DecodeNotePayload(tx.vchNotePayload, p) || p.nHouseID == 0 || p.hashLock.IsNull() || p.fWasProtested > 1)
                return state.DoS(100, false, REJECT_INVALID, "bad-note-swap-pay-payload");
        } else if (tx.nNoteOp == NOTE_OP_SWAP_EXPIRE) {
            NoteSwapExpire p;
            if (!DecodeNotePayload(tx.vchNotePayload, p) || p.nHouseID == 0 || p.hashLock.IsNull())
                return state.DoS(100, false, REJECT_INVALID, "bad-note-swap-expire-payload");
        } else if (tx.nNoteOp == NOTE_OP_SWAP_CLAIM) {
            NoteSwapClaim c;
            if (!DecodeNotePayload(tx.vchNotePayload, c) || c.nHouseID == 0 || c.hashLock.IsNull() || c.fEscrowChange > 1 ||
                    tx.vout.empty() || (c.fEscrowChange && tx.vout.size() < 2))
                return state.DoS(100, false, REJECT_INVALID, "bad-note-swap-claim-payload");
        } else {
            NoteSwapProtest p;
            if (!DecodeNotePayload(tx.vchNotePayload, p) || p.nHouseID == 0 || p.hashLock.IsNull())
                return state.DoS(100, false, REJECT_INVALID, "bad-note-swap-protest-payload");
        }
        return true;
    }

    // 100 outputs x u64 + M approver sigs + (MINT) up to 64 reserve proofs
    // (~145 B each); bounded well above the worst case.
    // A token POST (2,000 entries of up to 42 bytes) and CLAIM (64 tokens) are larger by design.
    // A REDEEM may be a discharge of up to MAX_NOTE_DISCHARGE_ENTRIES demands (~175 bytes each for the smallest).
    const size_t nMaxPayload = (tx.nNoteOp == NOTE_OP_TOKEN_POST || tx.nNoteOp == NOTE_OP_TOKEN_CLAIM ||
                                tx.nNoteOp == NOTE_OP_REDEEM) ? 100000 : 32768;
    if (tx.vchNotePayload.size() > nMaxPayload)
        return state.DoS(100, false, REJECT_INVALID, "bad-note-payload-oversize");

    if (tx.nNoteOp == NOTE_OP_MINT) {
        NoteMint mint;
        if (!DecodeNotePayload(tx.vchNotePayload, mint))
            return state.DoS(100, false, REJECT_INVALID, "bad-note-mint-payload");

        uint64_t total = 0;
        if (!SumNoteUnits(mint.vUnits, total))
            return state.DoS(100, false, REJECT_INVALID, "bad-note-mint-units");
        if (!CheckNoteOutputs(tx, mint.vUnits.size(), state))
            return false;

        // Approver arrays: non-empty, ascending, sized, sanely bounded. Index
        // ranges vs the current partner set are contextual; ECDSA is contextual.
        if (mint.vApproverIndex.empty() || mint.vApproverIndex.size() != mint.vApproverSig.size() ||
                mint.vApproverIndex.size() > MAX_HOUSE_PARTNERS)   // switch-on
            return state.DoS(100, false, REJECT_INVALID, "bad-note-mint-approvers");
        for (size_t i = 0; i < mint.vApproverIndex.size(); i++) {
            if (i > 0 && mint.vApproverIndex[i] <= mint.vApproverIndex[i - 1])
                return state.DoS(100, false, REJECT_INVALID, "bad-note-mint-approvers");
            if (mint.vApproverSig[i].empty() || mint.vApproverSig[i].size() > 80)
                return state.DoS(100, false, REJECT_INVALID, "bad-note-mint-approvers");
        }

        // The reserve proofs (context-free shape only; ECDSA + liveness are
        // contextual). Bound the set and each proof's key/sig, and require
        // unique outpoints - mirrors the HOUSE_OP_ATTEST proof shape checks.
        if (mint.vReserveProofs.size() > MAX_ATTEST_PROOFS)
            return state.DoS(100, false, REJECT_INVALID, "bad-note-mint-reserve-count");
        std::set<COutPoint> setProof;
        for (const AttestProof& p : mint.vReserveProofs) {
            if (p.vchPubKey.size() != 33)
                return state.DoS(100, false, REJECT_INVALID, "bad-note-mint-reserve-pubkey");
            if (p.vchSig.empty() || p.vchSig.size() > 80)
                return state.DoS(100, false, REJECT_INVALID, "bad-note-mint-reserve-sig");
            if (!setProof.insert(p.outpoint).second)
                return state.DoS(100, false, REJECT_INVALID, "bad-note-mint-reserve-dup");
        }
    }
    else if (tx.nNoteOp == NOTE_OP_TRANSFER) {
        NoteTransfer xfer;
        if (!DecodeNotePayload(tx.vchNotePayload, xfer))
            return state.DoS(100, false, REJECT_INVALID, "bad-note-transfer-payload");

        uint64_t total = 0;
        if (!SumNoteUnits(xfer.vUnits, total))
            return state.DoS(100, false, REJECT_INVALID, "bad-note-transfer-units");
        if (!CheckNoteOutputs(tx, xfer.vUnits.size(), state))
            return false;
        if (!IsValidNotePubKey(xfer.vchSenderPubKey) ||
                xfer.vchSenderSig.empty() || xfer.vchSenderSig.size() > 80)
            return state.DoS(100, false, REJECT_INVALID, "bad-note-transfer-auth");
    }
    else if (tx.nNoteOp == NOTE_OP_REDEEM) {
        NoteRedeem redeem;
        if (!DecodeNotePayload(tx.vchNotePayload, redeem))
            return state.DoS(100, false, REJECT_INVALID, "bad-note-redeem-payload");

        if (redeem.fBrassage > 1)
            return state.DoS(100, false, REJECT_INVALID, "bad-note-redeem-flag");
        if (redeem.fPreAuthDischarge > NOTE_DISCHARGE_CHOICE)
            return state.DoS(100, false, REJECT_INVALID, "bad-note-redeem-discharge-flag");
        if (!redeem.fPreAuthDischarge) {
            // The plain form: the holder's key and fresh signature; no discharge entries.
            if (!IsValidNotePubKey(redeem.vchHolderPubKey) ||
                    redeem.vchHolderSig.empty() || redeem.vchHolderSig.size() > 80)
                return state.DoS(100, false, REJECT_INVALID, "bad-note-redeem-auth");
            if (!redeem.vDischarge.empty())
                return state.DoS(100, false, REJECT_INVALID, "bad-note-redeem-discharge-unexpected");
            // vout[0] = holder payout; vout[1] = the brassage escrow output when flagged. The spread AMOUNT, the
            // escrow script and the >= U payout are contextual (they need the house record and the spent inputs'
            // units).
            if (tx.vout.empty() || (redeem.fBrassage && tx.vout.size() < 2))
                return state.DoS(100, false, REJECT_INVALID, "bad-note-redeem-vout");
        } else {
            // A DISCHARGE carries no holder signature - that is its entire point - and no top-level holder: each
            // entry names its own. Everything here is a bound on the payload alone, checked before any coin or
            // record is read: the entry count first, then the ids strictly ascending (no demand twice, and the
            // input mapping can binary-search them), then each entry's fields. Every entry costs one signature
            // check at connect, and is held to at least one burned coin and its own payout output there, so each
            // check carries an entry's bytes plus an input and an output. Each entry key is checked here as bytes only
            // (up to 400 of them, free to a peer inside CheckTransaction); the point is parsed by the entry's signature
            // check at connect, and everything before it uses only the key's hash.
            // The holder fields: both empty, or the house's authorisation (its rate key's bytes and a signature,
            // checked at connect against the house's key).
            if (redeem.vchHolderPubKey.empty() != redeem.vchHolderSig.empty() ||
                    (!redeem.vchHolderPubKey.empty() &&
                     (!IsNotePubKeyShape(redeem.vchHolderPubKey) || redeem.vchHolderSig.size() > 80)))
                return state.DoS(100, false, REJECT_INVALID, "bad-note-redeem-discharge-house-auth");
            const size_t nEntries = redeem.vDischarge.size();
            if (nEntries == 0 || nEntries > MAX_NOTE_DISCHARGE_ENTRIES)
                return state.DoS(100, false, REJECT_INVALID, "bad-note-redeem-discharge-count");
            for (size_t i = 1; i < nEntries; i++) {
                if (!(redeem.vDischarge[i - 1].demandId < redeem.vDischarge[i].demandId))
                    return state.DoS(100, false, REJECT_INVALID, "bad-note-redeem-discharge-order");
            }
            for (const NoteDischargeEntry& e : redeem.vDischarge) {
                if (!IsNotePubKeyShape(e.vchHolderPubKey))
                    return state.DoS(100, false, REJECT_INVALID, "bad-note-redeem-auth");
                uint64_t nAuthTotal = 0;
                if (e.vPreAuthUnits.size() > MAX_NOTE_OUTPUTS || !SumNoteUnits(e.vPreAuthUnits, nAuthTotal))
                    return state.DoS(100, false, REJECT_INVALID, "bad-note-redeem-discharge-units");
                if (e.vchPayoutScript.empty() || e.vchPayoutScript.size() > MAX_NOTE_PAYOUT_SCRIPT)
                    return state.DoS(100, false, REJECT_INVALID, "bad-note-redeem-discharge-script");
                if (e.vchPreAuthSig.empty() || e.vchPreAuthSig.size() > 80)
                    return state.DoS(100, false, REJECT_INVALID, "bad-note-redeem-discharge-sig");
            }
            // Draft 4 A: the form that restates each entry's token choice has one per entry, each none (kind 0, no
            // ids) or a well-formed choice, and at least one set: without one it is the plain discharge's other
            // encoding.
            if (redeem.fPreAuthDischarge == NOTE_DISCHARGE_CHOICE) {
                if (redeem.vDischargeChoice.size() != nEntries)
                    return state.DoS(100, false, REJECT_INVALID, "bad-note-redeem-discharge-choice");
                bool fAnySet = false;
                for (const DemandTokenChoice& c : redeem.vDischargeChoice) {
                    if (c.IsSet() ? !DemandTokenChoiceShapeOK(c) : !c.vTokenID.empty())
                        return state.DoS(100, false, REJECT_INVALID, "bad-note-redeem-discharge-choice");
                    fAnySet |= c.IsSet();
                }
                if (!fAnySet)
                    return state.DoS(100, false, REJECT_INVALID, "bad-note-redeem-discharge-choice");
            }
            // Entry i pays vout[NoteDischargePayoutVout(i)]; the brassage output, when flagged, is vout[1].
            if (tx.vout.size() < nEntries + (redeem.fBrassage ? 1 : 0))
                return state.DoS(100, false, REJECT_INVALID, "bad-note-redeem-vout");
        }
    }
    else if (tx.nNoteOp == NOTE_OP_DEMAND) {
        NoteDemand dem;
        if (!DecodeNotePayload(tx.vchNotePayload, dem))
            return state.DoS(100, false, REJECT_INVALID, "bad-note-demand-payload");

        uint64_t total = 0;
        if (!SumNoteUnits(dem.vUnits, total))
            return state.DoS(100, false, REJECT_INVALID, "bad-note-demand-units");
        // The notes are RE-ISSUED, not surrendered. A plain (Deferred-era)
        // demand keeps the dust-P2PKH transfer shape; a PRE-AUTH demand moves
        // the coins onto the consensus-custody script - the holder signed away
        // unilateral control, and the house must be able to discharge alone.
        if (!CheckNoteOutputs(tx, dem.vUnits.size(), state, dem.fPreAuth != 0))
            return false;
        if (!IsValidNotePubKey(dem.vchHolderPubKey) ||
                dem.vchHolderSig.empty() || dem.vchHolderSig.size() > 80)
            return state.DoS(100, false, REJECT_INVALID, "bad-note-demand-auth");
        // The PRE-AUTH leg. Shape only - WHICH house states require or
        // forbid it is contextual, because it depends on the house
        // record. Here we pin that the flag is a real boolean and that the two
        // pre-auth fields are present exactly when it is set: a payload
        // carrying a payout script with fPreAuth clear would be a standing
        // authorisation consensus never checks, and fPreAuth set with no script
        // would be a discharge target that cannot exist.
        if (dem.fPreAuth > NOTE_DEMAND_MODE_PREAUTH_QUEUE_CHOICE)
            return state.DoS(100, false, REJECT_INVALID, "bad-note-demand-flag");
        // Draft 4 A: a choice (modes 3 and 4) is well formed, and the demand is at least the swap's 10 g: tiny choice
        // demands would force sECX payments and raise the public count cheaply (design, minimum size).
        if (NoteDemandModeHasChoice(dem.fPreAuth)) {
            if (!DemandTokenChoiceShapeOK(dem.choice))
                return state.DoS(100, false, REJECT_INVALID, "bad-note-demand-choice");
            if (total < NOTE_SWAP_MIN_MG)
                return state.DoS(100, false, REJECT_INVALID, "bad-note-demand-choice-small");
        }
        if (dem.fPreAuth) {
            // A payout script must be a plausible standard script - it is what
            // the house is forced to pay, and consensus compares it literally.
            if (dem.vchPayoutScript.empty() || dem.vchPayoutScript.size() > MAX_NOTE_PAYOUT_SCRIPT)
                return state.DoS(100, false, REJECT_INVALID, "bad-note-demand-preauth-script");
            if (dem.vchPreAuthSig.empty() || dem.vchPreAuthSig.size() > 80)
                return state.DoS(100, false, REJECT_INVALID, "bad-note-demand-preauth-sig");
        } else if (!dem.vchPayoutScript.empty() || !dem.vchPreAuthSig.empty()) {
            return state.DoS(100, false, REJECT_INVALID, "bad-note-demand-preauth-unexpected");
        }
    }
    else if (tx.nNoteOp == NOTE_OP_PROTEST) {
        NoteProtest pro;
        if (!DecodeNotePayload(tx.vchNotePayload, pro))
            return state.DoS(100, false, REJECT_INVALID, "bad-note-protest-payload");

        uint64_t total = 0;
        if (!SumNoteUnits(pro.vUnits, total))
            return state.DoS(100, false, REJECT_INVALID, "bad-note-protest-units");
        // Same spend-and-re-issue shape as a pre-auth DEMAND: the coins stay in
        // consensus custody (only pre-auth coins can be protested), re-issued
        // to the same holder's custody script. Standing is proven by the
        // holder's payload signature - the custody script is script-level open,
        // so the scriptSig proves nothing here.
        if (!CheckNoteOutputs(tx, pro.vUnits.size(), state, /*fCustody=*/true))
            return false;
        if (!IsValidNotePubKey(pro.vchHolderPubKey) ||
                pro.vchHolderSig.empty() || pro.vchHolderSig.size() > 80)
            return state.DoS(100, false, REJECT_INVALID, "bad-note-protest-auth");
    }
    else if (tx.nNoteOp == NOTE_OP_CLAIM) {
        NoteClaim claim;
        if (!DecodeNotePayload(tx.vchNotePayload, claim))
            return state.DoS(100, false, REJECT_INVALID, "bad-note-claim-payload");

        if (!IsValidNotePubKey(claim.vchHolderPubKey) ||
                claim.vchHolderSig.empty() || claim.vchHolderSig.size() > 80)
            return state.DoS(100, false, REJECT_INVALID, "bad-note-claim-auth");
        if (claim.fEscrowChange > 1)
            return state.DoS(100, false, REJECT_INVALID, "bad-note-claim-flag");
        // vout[0] = payout; escrow change (if flagged) lives at vout[1] with
        // the canonical escrow script (script + entitlement are contextual -
        // they need the house record and the insolvency snapshot).
        if (tx.vout.empty() || (claim.fEscrowChange && tx.vout.size() < 2))
            return state.DoS(100, false, REJECT_INVALID, "bad-note-claim-vout");
    }
    else if (tx.nNoteOp == NOTE_OP_CLAIM_REGISTER) {
        // D-2026-12-24-4: no note output (it burns its note inputs; the tagger tags none of its outputs).
        FailedClaimRegister reg;
        if (!DecodeNotePayload(tx.vchNotePayload, reg))
            return state.DoS(100, false, REJECT_INVALID, "bad-claim-register-payload");
        if (!CheckFailedClaimRegisterShape(tx, reg, /*fNote=*/true, state))
            return false;
    }
    else if (tx.nNoteOp == NOTE_OP_CLAIM_COLLECT) {
        // D-2026-12-24-4: 1 to 100 claims; no note output (the tagger tags only the escrow change at vout[0]).
        FailedClaimCollect col;
        if (!DecodeNotePayload(tx.vchNotePayload, col))
            return state.DoS(100, false, REJECT_INVALID, "bad-note-collect-payload");
        if (col.vClaim.empty() || col.vClaim.size() > MAX_FAILED_CLAIM_COLLECT_ENTRIES || col.fEscrowChange > 1)
            return state.DoS(100, false, REJECT_INVALID, "bad-note-collect-shape");
    }
    else if (tx.nNoteOp == NOTE_OP_LOCK) {
        NoteLock lock;
        if (!DecodeNotePayload(tx.vchNotePayload, lock))
            return state.DoS(100, false, REJECT_INVALID, "bad-note-lock-payload");
        if (lock.nUnits == 0 || lock.nUnits > (uint64_t)MAX_MONEY)
            return state.DoS(100, false, REJECT_INVALID, "bad-note-lock-units");
        // Change is optional; when present it is note outputs at vout[0..] and
        // the lock + change total stays in the money range.
        if (!lock.vChangeUnits.empty()) {
            uint64_t nChange = 0;
            if (!SumNoteUnits(lock.vChangeUnits, nChange) || nChange > (uint64_t)MAX_MONEY - lock.nUnits)
                return state.DoS(100, false, REJECT_INVALID, "bad-note-lock-change-units");
            if (!CheckNoteOutputs(tx, lock.vChangeUnits.size(), state))
                return false;
        }
        if (!IsValidNotePubKey(lock.vchHolderPubKey) ||
                lock.vchHolderSig.empty() || lock.vchHolderSig.size() > 80)
            return state.DoS(100, false, REJECT_INVALID, "bad-note-lock-auth");
        if (!CheckNoteApproverShape(lock.vApproverIndex, lock.vApproverSig))
            return state.DoS(100, false, REJECT_INVALID, "bad-note-lock-approvers");
    }
    else if (tx.nNoteOp == NOTE_OP_UNLOCK) {
        NoteUnlock unlock;
        if (!DecodeNotePayload(tx.vchNotePayload, unlock))
            return state.DoS(100, false, REJECT_INVALID, "bad-note-unlock-payload");
        uint64_t total = 0;
        if (!SumNoteUnits(unlock.vUnits, total))
            return state.DoS(100, false, REJECT_INVALID, "bad-note-unlock-units");
        if (!CheckNoteOutputs(tx, unlock.vUnits.size(), state))
            return false;
        if (!CheckNoteApproverShape(unlock.vApproverIndex, unlock.vApproverSig))
            return state.DoS(100, false, REJECT_INVALID, "bad-note-unlock-approvers");
    }
    else if (tx.nNoteOp == NOTE_OP_TOKEN_KEYSET) {
        NoteTokenKeyset ks;
        if (!DecodeNotePayload(tx.vchNotePayload, ks))
            return state.DoS(100, false, REJECT_INVALID, "bad-token-keyset-payload");
        if (!IsValidNotePubKey(ks.vchPostingPubKey))
            return state.DoS(100, false, REJECT_INVALID, "bad-token-keyset-posting-key");
        if (ks.vKey.empty() || ks.vKey.size() > (size_t)MAX_TOKEN_AMOUNT_EXP + 1)
            return state.DoS(100, false, REJECT_INVALID, "bad-token-keyset-size");
        std::set<std::vector<unsigned char>> setKey;
        for (size_t i = 0; i < ks.vKey.size(); i++) {
            const TokenKey& k = ks.vKey[i];
            if (k.nExp > MAX_TOKEN_AMOUNT_EXP || (i > 0 && k.nExp <= ks.vKey[i - 1].nExp))
                return state.DoS(100, false, REJECT_INVALID, "bad-token-keyset-amounts");
            // One key per amount: a key listed twice would let a small token claim as a large one. The cheaper check
            // first: bytes only here; each point is parsed after the approvers' signatures.
            if (!IsNotePubKeyShape(k.vchPubKey) || !setKey.insert(k.vchPubKey).second)
                return state.DoS(100, false, REJECT_INVALID, "bad-token-keyset-key");
        }
        if (!CheckNoteApproverShape(ks.vApproverIndex, ks.vApproverSig))
            return state.DoS(100, false, REJECT_INVALID, "bad-token-keyset-approvers");
    }
    else if (tx.nNoteOp == NOTE_OP_TOKEN_POST) {
        NoteTokenPost post;
        if (!DecodeNotePayload(tx.vchNotePayload, post))
            return state.DoS(100, false, REJECT_INVALID, "bad-token-post-payload");
        const size_t n = post.vIssued.size() + post.vSpent.size();
        if (n == 0 || n > MAX_TOKEN_POST_ENTRIES)
            return state.DoS(100, false, REJECT_INVALID, "bad-token-post-size");
        // Bytes only here - up to MAX_TOKEN_POST_ENTRIES full point parses (~13 ms) would run inside CheckTransaction
        // before any input or fee check. Each B is parsed in CheckNoteOperation, after the posting key's signature (the
        // same transactions are refused, only later).
        std::set<std::vector<unsigned char>> setB;
        for (const TokenIssued& iss : post.vIssued) {
            if (!IsNotePubKeyShape(iss.vchB) || iss.nAmount == 0 || !setB.insert(iss.vchB).second)
                return state.DoS(100, false, REJECT_INVALID, "bad-token-post-issued");
        }
        std::set<uint256> setY;
        for (const uint256& y : post.vSpent) {
            if (!setY.insert(y).second)
                return state.DoS(100, false, REJECT_INVALID, "bad-token-post-spent");
        }
        if (post.vchSig.empty() || post.vchSig.size() > 80)
            return state.DoS(100, false, REJECT_INVALID, "bad-token-post-sig");
    }
    else if (tx.nNoteOp == NOTE_OP_TOKEN_CLAIM) {
        NoteTokenClaim claim;
        // The keyset txids, when present, are one per entry. While the family rules' switch is never, none is valid
        // (today's refusal of trailing bytes); once a height is configured the contextual check judges it.
        if (!DecodeNotePayload(tx.vchNotePayload, claim) ||
                (!claim.vKeysetTxid.empty() &&
                 (claim.vKeysetTxid.size() != claim.vEntry.size() ||
                  Params().GetConsensus().nFamilyRuleHeight == Consensus::FAMILY_RULE_HEIGHT_NEVER)))
            return state.DoS(100, false, REJECT_INVALID, "bad-token-claim-payload");
        if (claim.vEntry.empty() || claim.vEntry.size() > MAX_TOKEN_CLAIM_ENTRIES)
            return state.DoS(100, false, REJECT_INVALID, "bad-token-claim-size");
        for (const TokenClaimEntry& e : claim.vEntry) {
            if (e.vchSecret.empty() || e.vchSecret.size() > MAX_TOKEN_SECRET_SIZE)
                return state.DoS(100, false, REJECT_INVALID, "bad-token-claim-secret");
            // The cheaper check first: bytes only; B and C are parsed in the contextual check, after the fee floor.
            if (!IsNotePubKeyShape(e.vchB) || !IsNotePubKeyShape(e.vchC) ||
                    e.vchE.size() != 32 || e.vchS.size() != 32)
                return state.DoS(100, false, REJECT_INVALID, "bad-token-claim-proof");
            if (e.vchPayoutScript.empty() || e.vchPayoutScript.size() > MAX_TOKEN_PAYOUT_SCRIPT)
                return state.DoS(100, false, REJECT_INVALID, "bad-token-claim-payout");
            // A payout script the collect couldn't pay gold to (unspendable, or another family's tagged script) would
            // block every collect of the house for good. D-2026-11-27-2 (6), the whitelist on every payout a
            // counterparty names: a script every stock node relays (IsHousePayableScript), for the payout and any
            // relayer, or the house's COLLECT can't be sent.
            {
                const CScript scriptPay(e.vchPayoutScript.begin(), e.vchPayoutScript.end());
                if (!IsHousePayableScript(scriptPay))
                    return state.DoS(100, false, REJECT_INVALID, "bad-token-claim-payout");
            }
            if (e.nFeeBps > TOKEN_FEE_BPS_MAX || (e.nFeeBps == 0) != e.vchRelayerScript.empty() ||
                    e.vchRelayerScript.size() > MAX_TOKEN_RELAYER_SCRIPT)
                return state.DoS(100, false, REJECT_INVALID, "bad-token-claim-fee");
            if (!e.vchRelayerScript.empty() &&
                    !IsHousePayableScript(CScript(e.vchRelayerScript.begin(), e.vchRelayerScript.end())))
                return state.DoS(100, false, REJECT_INVALID, "bad-token-claim-relayer-script");
            if (e.vchSig.empty() || e.vchSig.size() > 80)
                return state.DoS(100, false, REJECT_INVALID, "bad-token-claim-sig");
        }
    }
    else if (tx.nNoteOp == NOTE_OP_TOKEN_COLLECT) {
        NoteTokenCollect col;
        if (!DecodeNotePayload(tx.vchNotePayload, col))
            return state.DoS(100, false, REJECT_INVALID, "bad-token-collect-payload");
        if (col.vY.size() > MAX_TOKEN_COLLECT_ENTRIES || col.fEscrowChange > 1)
            return state.DoS(100, false, REJECT_INVALID, "bad-token-collect-shape");
    }

    return true;
}
