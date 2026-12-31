// Copyright (c) 2016 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <house.h>
#include <issued.h>   // CreditTxSigHash

#include <algorithm>

#include <bill.h>
#include <chainparams.h>
#include <consensus_ops.h>
#include <consensus/validation.h>
#include <hash.h>
#include <pubkey.h>
#include <script/standard.h>
#include <streams.h>
#include <version.h>
#include <clientversion.h>   // the 'P' record's bytes, as HouseDB writes them
#include <utilstrencodings.h>   // HexStr (the vault typed data)
#include <refusal_ban.h>     // RefuseSelfCheck (HouseBlockStage's self-check)
#include <util.h>            // strprintf

#include <atomic>
#include <limits>
#include <set>

// Consensus defaults; regtest-only init.cpp overrides (integration gates).
uint32_t HOUSE_ATTEST_CADENCE = 144;
uint32_t HOUSE_STRESSED_WINDOW = 1008;

uint256 HouseDeclarationDigest(const HouseRegister& reg, uint8_t nFlags)
{
    CHashWriter ss(SER_GETHASH, 0);
    // A REGISTER_MO declaration has its own tag and ends with its flags; an open house's digest has neither.
    ss << std::string(nFlags ? "FreeBankHouse/declaration-mo" : "FreeBankHouse/declaration");
    ss << reg.nTier;
    ss << reg.nThresholdM;
    ss << reg.strClassID;
    ss << reg.nDenomMgGold;
    ss << reg.vchRedemptionDestPK;
    ss << reg.vPartnerPubKey;
    ss << reg.vPledgeAmount;
    if (nFlags)
        ss << nFlags;
    return ss.GetHash();
}

bool DecodeHouseRegisterAny(const CTransaction& tx, HouseRegister& reg, uint8_t& nFlags)
{
    nFlags = 0;
    if (tx.nHouseOp == HOUSE_OP_REGISTER)
        return DecodeHousePayload(tx.vchHousePayload, reg);
    if (tx.nHouseOp == HOUSE_OP_REGISTER_MO) {
        HouseRegisterMO mo;
        if (!DecodeHousePayload(tx.vchHousePayload, mo))
            return false;
        reg = mo.reg;
        nFlags = mo.nFlags;
        return true;
    }
    return false;
}

/** Switch-on: every payload signature names its network - the genesis block's hash - right after its domain string.
 *  An op signed on easynet or regtest then never verifies on main, even where the same ids and keys exist on both (the
 *  app derives the same seed on every network). One helper, shared by every payload sighash (CreditTxSigHash and the
 *  rest), so none can be left out by accident; the wallet signs through the same functions. */
void HashNetworkTag(CHashWriter& ss)
{
    ss << Params().GenesisBlock().GetHash();
}

uint256 HouseMemberSigHash(const CTransaction& tx, const uint256& houseID)
{
    // The whole transaction except the signatures, and the house's canonical id.
    return CreditTxSigHash(tx, "FreeBankHouse/member", houseID);
}

bool HouseMemberNext(uint8_t nHouseOp, const HouseMemberPrior& cur, uint32_t nH, HouseMemberPrior& next, std::string& strReject)
{
    next = HouseMemberPrior();
    next.fPresent = 1;
    if (nHouseOp == HOUSE_OP_MEMBER_ADD) {
        if (!cur.fPresent)
            next.rec = CHouseMember(nH, 0);
        else if (cur.rec.nRemoveHeight == 0) {
            strReject = "bad-house-member-already";
            return false;
        } else if (cur.rec.nRemoveHeight > nH)
            next.rec = CHouseMember(cur.rec.nAddHeight, 0);   // a re-add cancels a pending removal
        else
            next.rec = CHouseMember(nH, 0);                   // the removal is final: a fresh add
        return true;
    }
    if (nHouseOp == HOUSE_OP_MEMBER_REMOVE) {
        if (!cur.fPresent || cur.rec.nRemoveHeight != 0) {
            strReject = "bad-house-member-not-active";
            return false;
        }
        next.rec = CHouseMember(cur.rec.nAddHeight, nH + MEMBER_REMOVE_DELAY);
        return true;
    }
    if (nHouseOp == HOUSE_OP_MEMBER_PURGE) {
        if (!cur.fPresent || cur.rec.nRemoveHeight == 0 || cur.rec.nRemoveHeight > nH) {
            strReject = "bad-house-member-not-final";
            return false;
        }
        next = HouseMemberPrior();   // erased
        return true;
    }
    strReject = "bad-house-member-op";
    return false;
}

std::vector<uint160> HouseOwnKeyIDs(const CHouseHeader& house)
{
    // Only the redemption destination: it is fixed at registration, so the answer cannot change inside a block or
    // keep an exited partner's key a member forever. A partner who should hold notes is added with
    // MEMBER_ADD, and can be removed.
    return std::vector<uint160>(1, uint160(CPubKey(house.vchRedemptionDestPK).GetID()));
}

uint256 HouseIDFromDeclaration(const HouseRegister& reg, uint8_t nFlags)
{
    // Content-derived identity (the register txid cannot appear inside its own
    // outputs). Two registrations with identical declarations collide, but the
    // class-id uniqueness index rejects the second one anyway.
    return HouseDeclarationDigest(reg, nFlags);
}

uint256 HouseRegisterSigHash(const uint256& declDigest, uint32_t nPartnerIndex, const CAmount& amountPledge)
{
    CHashWriter ss(SER_GETHASH, 0);
    ss << std::string("FreeBankHouse/register");
    HashNetworkTag(ss);   // the network
    ss << declDigest;
    ss << nPartnerIndex;
    ss << amountPledge;   // binds the posted bond (Bills-ISSUE pattern)
    return ss.GetHash();
}

uint256 HouseTopupSigHash(const CTransaction& tx, const uint256& houseID)
{
    // The whole transaction except the signatures, and the house's canonical id.
    return CreditTxSigHash(tx, "FreeBankHouse/topup", houseID);
}

uint256 HouseAdmitSigHash(const uint256& houseID, const std::vector<unsigned char>& vchNewPubKey, const CAmount& amountPledge,
                          uint32_t nExpiryHeight)
{
    CHashWriter ss(SER_GETHASH, 0);
    ss << std::string("FreeBankHouse/admit");
    HashNetworkTag(ss);   // the network
    ss << houseID;
    ss << vchNewPubKey;
    ss << amountPledge;
    ss << nExpiryHeight;  // an approval the partners gave expires
    return ss.GetHash();
}

uint256 HouseExitSigHash(const CTransaction& tx, const uint256& houseID)
{
    // The whole transaction except the signatures, and the house's canonical id.
    return CreditTxSigHash(tx, "FreeBankHouse/exit", houseID);
}

uint256 HouseWinddownSigHash(const CTransaction& tx, const uint256& houseID)
{
    // The whole transaction except the signatures, and the house's canonical id.
    return CreditTxSigHash(tx, "FreeBankHouse/winddown", houseID);
}

uint256 HouseReclaimSigHash(const CTransaction& tx, const uint256& houseID)
{
    // The whole transaction except the signatures, and the house's canonical id.
    return CreditTxSigHash(tx, "FreeBankHouse/reclaim", houseID);
}

uint256 HouseDeferSigHash(const CTransaction& tx, const uint256& houseID)
{
    // The whole transaction except the signatures, and the house's canonical id.
    return CreditTxSigHash(tx, "FreeBankHouse/defer", houseID);
}

uint256 HouseRateSigHash(const CTransaction& tx)
{
    // The whole transaction except the signatures (the payload carries the house's canonical id).
    return CreditTxSigHash(tx, "FreeBankHouse/rate");
}

uint256 HouseCharterSigHash(const CTransaction& tx)
{
    // The whole transaction except the signatures (the payload carries the house's canonical id).
    return CreditTxSigHash(tx, "FreeBankHouse/charter");
}

uint256 HouseVaultSigHash(const CTransaction& tx)
{
    // The whole transaction except the approvers' signatures (the payload carries the house's canonical id); the
    // address's signature blob is part of what the approvers sign.
    return CreditTxSigHash(tx, "FreeBankHouse/vault");
}

std::string HouseVaultTypedData(const uint256& houseID, const uint256& hashGenesis, uint64_t nChainID,
                                const std::vector<unsigned char>& vchAddress)
{
    // D-2026-12-23-3, the format agreed by freebankd, freebank (the app), qday and security on 2026-12-23: the EIP-712
    // typed data a vault address signs, as the exact JSON eth_signTypedData_v4 takes. Domain {name "FreeBank", version
    // "1", chainId: the entry's Ethereum chain id}, no verifyingContract; primary type HouseAddress(bytes32
    // freebankGenesis, bytes32 houseId, address account).
    // - freebankGenesis: FreeBank's genesis hash as getblockhash 0 prints it, read as 32 big-endian bytes (0x + that
    //   hex); it keeps one signature to one FreeBank network.
    // - houseId: the house's permanent id as gethouse's "househash" prints it, read the same way; never the dense id,
    //   which a reorg can renumber (D-2026-11-27-2), and not the house's keys, so a key rotation needs no re-signing.
    // - account: the address itself, so one owner's signature can't stand for another account of a contract wallet.
    // Hex is lower case with 0x, the address too (no EIP-55 checksum: the node has no keccak); chainId is a JSON number.
    // The node returns this and never checks the blob: an ordinary key signs with eth_signTypedData_v4, a contract
    // wallet answers EIP-1271 for the digest (or the blob is empty for a digest it approved on-chain), and the app
    // verifies. A later FreeBank EIP-712 message takes another primary type name; this one changes only with a new
    // version.
    return std::string(
        "{\"types\":{\"EIP712Domain\":[{\"name\":\"name\",\"type\":\"string\"},{\"name\":\"version\",\"type\":\"string\"},"
        "{\"name\":\"chainId\",\"type\":\"uint256\"}],\"HouseAddress\":[{\"name\":\"freebankGenesis\",\"type\":\"bytes32\"},"
        "{\"name\":\"houseId\",\"type\":\"bytes32\"},{\"name\":\"account\",\"type\":\"address\"}]},"
        "\"primaryType\":\"HouseAddress\",\"domain\":{\"name\":\"FreeBank\",\"version\":\"1\",\"chainId\":") +
        std::to_string(nChainID) + "},\"message\":{\"freebankGenesis\":\"0x" + hashGenesis.GetHex() + "\",\"houseId\":\"0x" +
        houseID.GetHex() + "\",\"account\":\"0x" + HexStr(vchAddress) + "\"}}";
}

uint256 HouseReleaseSigHash(const CTransaction& tx, const uint256& houseID)
{
    // The whole transaction except the signatures, and the house's canonical id.
    return CreditTxSigHash(tx, "FreeBankHouse/release", houseID);
}

uint256 HouseAttestChallenge(const uint256& houseID, uint32_t nAsOfHeight,
                             const uint256& hashAsOfBlock, const COutPoint& outpoint)
{
    CHashWriter ss(SER_GETHASH, 0);
    ss << std::string("FreeBankReserveProof");
    HashNetworkTag(ss);    // like every other FreeBank digest; the as-of block hash binds it already
    ss << houseID;         // cross-house proof replay bar
    ss << nAsOfHeight;
    ss << hashAsOfBlock;   // recency: reorg past nAsOfHeight kills every proof
    ss << outpoint;
    return ss.GetHash();
}

uint256 HouseAttestProofSetHash(const std::vector<AttestProof>& vProofs)
{
    CHashWriter ss(SER_GETHASH, 0);
    ss << std::string("FreeBankHouse/proofset");
    HashNetworkTag(ss);    // the network
    for (const AttestProof& p : vProofs) {
        ss << p.outpoint;
        ss << p.vchPubKey;   // deliberately NOT vchSig - sigs gathered after the set is fixed
    }
    return ss.GetHash();
}

uint256 HouseAttestSigHash(const CTransaction& tx, const uint256& houseID)
{
    // The whole transaction except the signatures, and the house's canonical id.
    return CreditTxSigHash(tx, "FreeBankHouse/attest", houseID);
}

CScript HouseEscrowScript(const uint256& houseID)
{
    return CScript() << std::vector<unsigned char>(houseID.begin(), houseID.end()) << OP_DROP << OP_TRUE;
}

bool IsHouseEscrowScript(const CScript& script)
{
    // <32-byte push> OP_DROP OP_TRUE - same family as the bill escrow; the
    // two are distinguished by the coin tags (fHouseEscrow vs fBillEscrow),
    // never by script inspection.
    return script.size() == 35 && script[0] == 0x20 &&
           script[33] == OP_DROP && script[34] == OP_TRUE;
}

CScript MutualFundScript()
{
    static const std::string strTag = "FreeBank mutual fund v1";
    return CScript() << std::vector<unsigned char>(strTag.begin(), strTag.end()) << OP_DROP << OP_TRUE;
}

bool IsMutualFundScript(const CScript& script)
{
    return script == MutualFundScript();
}

bool IsValidHouseClassID(const std::string& strClassID)
{
    if (strClassID.empty() || strClassID.size() > MAX_HOUSE_CLASS_ID_BYTES)
        return false;

    for (const char c : strClassID) {
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')))
            return false;
    }
    return true;
}

ClockAtFn g_fnClockAt = nullptr;

Readout<int64_t> ClockAtHeight(int nHeight)
{
    OpRead(OpReadKind::INDEX, "ClockAtHeight");
    if (nHeight <= 0)
        return Readout<int64_t>::Known(0);
    return g_fnClockAt ? g_fnClockAt(nHeight) : Readout<int64_t>::Known(nHeight);
}

Readout<int64_t> ClockSince(uint32_t nStart, int nNow)
{
    if (nNow <= (int64_t)nStart)
        return Readout<int64_t>::Known(0);
    const Readout<int64_t> c0 = ClockAtHeight((int)nStart), c1 = ClockAtHeight(nNow);
    if (!c0.IsKnown() || !c1.IsKnown())
        return Readout<int64_t>::Unknown();   // a missing past clock record (the read recorded the damage)
    const int64_t n = c1.Value() - c0.Value();
    return Readout<int64_t>::Known(n > 0 ? n : 0);
}

bool HouseTopupMergeRequired(const CHouse& house, uint32_t nPartner, int nHeight, size_t& nNewestOut)
{
    nNewestOut = house.vEscrowTranche.size();
    for (size_t t = house.vEscrowTranche.size(); t-- > 0;) {
        if (house.vEscrowTranche[t].nPartner == nPartner) {
            nNewestOut = t;
            break;
        }
    }
    if (nNewestOut == house.vEscrowTranche.size())
        return false;
    const uint32_t nPeriod = Params().GetConsensus().GramAt(nHeight).nRampPeriodBlocks;
    if (nPeriod == 0)
        return false;   // no ramp: every tranche counts in full at once, so a new one costs no more than a merge
    // On the tranche's own start, in clock blocks: "under one period" in the ramp's units, whatever the protest state;
    // the ramp itself still applies max(start, protest, suspension end) afterwards. A missing clock record (Unknown)
    // reads as young; the read recorded the damage and the scope's owner discards the result.
    return ClockSince(house.vEscrowTranche[nNewestOut].nStartHeight, nHeight)
            .ValueOr(CLOCK_IF_UNKNOWN) < (int64_t)nPeriod;
}

bool HouseFoldRampedTranches(const CHouse& houseStart, CHouse& house, uint32_t nPartner, int nHeight)
{
    const Consensus::Params& consensus = Params().GetConsensus();
    if (consensus.vGramSchedule.size() != 1 || nPartner >= houseStart.vPartner.size())
        return false;
    const uint32_t nPeriod = consensus.GramAt(nHeight).nRampPeriodBlocks;
    std::vector<size_t> vFold;
    CAmount nPartnerSum = 0, nFoldSum = 0;
    uint32_t nFoldStart = 0;
    for (size_t t = 0; t < houseStart.vEscrowTranche.size(); t++) {
        const CEscrowTranche& tr = houseStart.vEscrowTranche[t];
        if (tr.nPartner != nPartner)
            continue;
        nPartnerSum += tr.amount;
        if (tr.amount < 0 || !MoneyRange(nPartnerSum))
            return false;
        // nPeriod 0: no ramp, every tranche counts at the largest multiple (the capacity read's 63 periods)
        bool fFull = nPeriod == 0;
        if (!fFull) {
            const uint32_t nClean = std::max({tr.nStartHeight, houseStart.nProtestHeight, houseStart.nDeferEndedHeight});
            const Readout<int64_t> rSince = ClockSince(nClean, nHeight);
            if (!rSince.IsKnown())
                return false;   // a missing clock record (the read recorded the damage)
            fFull = rSince.Value() / (int64_t)nPeriod >= HOUSE_RAMP_FULL_PERIODS;
        }
        if (fFull) {
            vFold.push_back(t);
            nFoldSum += tr.amount;
            nFoldStart = std::max(nFoldStart, tr.nStartHeight);
        }
    }
    if (vFold.size() < 2 || nPartnerSum > houseStart.vPartner[nPartner].amountPledge)
        return false;
    for (size_t t : vFold) {
        if (t >= house.vEscrowTranche.size() || house.vEscrowTranche[t].nPartner != nPartner ||
                house.vEscrowTranche[t].amount != houseStart.vEscrowTranche[t].amount ||
                house.vEscrowTranche[t].nStartHeight != houseStart.vEscrowTranche[t].nStartHeight)
            return false;
    }
    std::vector<CEscrowTranche>& vTranche = house.vEscrowTranche.Edit();
    vTranche[vFold.front()] = CEscrowTranche(nPartner, nFoldSum, nFoldStart);
    for (size_t k = vFold.size(); k-- > 1;)
        vTranche.erase(vTranche.begin() + vFold[k]);
    return true;
}

bool HouseTopupMergedStart(CAmount amountOld, uint32_t nStartOld, CAmount amountNew, uint32_t nStartNew, uint32_t& nMergedOut)
{
    nMergedOut = 0;
    if (amountOld <= 0 || amountNew <= 0 || nStartOld > nStartNew || !MoneyRange(amountOld) || !MoneyRange(amountNew) ||
            !MoneyRange(amountOld + amountNew))
        return false;
    const unsigned __int128 nSum = (unsigned __int128)(uint64_t)amountOld + (uint64_t)amountNew;
    const unsigned __int128 nWeighted = (unsigned __int128)(uint64_t)amountOld * nStartOld +
                                        (unsigned __int128)(uint64_t)amountNew * nStartNew;
    const unsigned __int128 nMerged = (nWeighted + nSum - 1) / nSum;   // ceil
    if (nMerged < nStartOld || nMerged > nStartNew)
        return false;   // can't happen for these inputs; fail closed
    nMergedOut = (uint32_t)nMerged;
    return true;
}

Readout<uint32_t> ClockDeadlineHeight(uint32_t nStart, uint64_t nSpan, int nNow)
{
    const int64_t nFrom = nStart;
    const int64_t nTo = nNow < nFrom ? nFrom : nNow;
    const Readout<int64_t> rFrom = ClockAtHeight((int)nFrom);
    const Readout<int64_t> rTo = ClockAtHeight((int)nTo);
    if (!rFrom.IsKnown() || !rTo.IsKnown())
        return Readout<uint32_t>::Unknown();   // a missing past clock record (the read recorded the damage)
    const int64_t c0 = rFrom.Value();
    const int64_t nElapsed = rTo.Value() - c0;
    if (nElapsed < 0 || (uint64_t)nElapsed < nSpan) {
        // Not run yet by nTo: the clock blocks still to run, one per block from here (exact when the clock is the height).
        const uint64_t n = (uint64_t)nTo + (nSpan - (uint64_t)std::max<int64_t>(nElapsed, 0));
        return Readout<uint32_t>::Known(n > std::numeric_limits<uint32_t>::max() ? std::numeric_limits<uint32_t>::max()
                                                                                  : (uint32_t)n);
    }
    // Run by nTo: the first height in [nFrom, nTo] where it had (the clock never goes backwards).
    int64_t lo = nFrom, hi = nTo;
    while (lo < hi) {
        const int64_t mid = lo + (hi - lo) / 2;
        const Readout<int64_t> rMid = ClockAtHeight((int)mid);
        if (!rMid.IsKnown())
            return Readout<uint32_t>::Unknown();   // a missing record inside the span: Unknown, never "not run yet"
        if ((uint64_t)std::max<int64_t>(rMid.Value() - c0, 0) >= nSpan)
            hi = mid;
        else
            lo = mid + 1;
    }
    return Readout<uint32_t>::Known((uint32_t)lo);
}

Readout<uint32_t> TermDeadlineHeight(uint32_t nStart, uint32_t nTarget, uint64_t nAfter, int nNow)
{
    const uint32_t nFrom = (nStart != 0 && nStart <= nTarget) ? nStart : nTarget;
    return ClockDeadlineHeight(nFrom, (uint64_t)(nTarget - nFrom) + nAfter, nNow);
}

Readout<uint64_t> TermClockMaturity(uint32_t nStart, uint32_t nTarget)
{
    if (nStart == 0 || nStart > nTarget)
        return Readout<uint64_t>::Known(nTarget);
    const Readout<int64_t> c0 = ClockAtHeight((int)nStart);
    if (!c0.IsKnown())
        return Readout<uint64_t>::Unknown();   // a missing past clock record (the read recorded the damage)
    return Readout<uint64_t>::Known((uint64_t)std::max<int64_t>(c0.Value(), 0) + (uint64_t)(nTarget - nStart));
}

uint64_t HouseCapitalCapUnits(const CHouse& house)
{
    const uint32_t nTierIdx = house.nTier <= MAX_HOUSE_TIER ? house.nTier : 0;
    // lambdaX10 * E <= 30 * 2.1e15, inside u64
    return ((uint64_t)HOUSE_LAMBDA_X10[nTierIdx] * (uint64_t)house.ActiveEscrow()) / 10;
}

uint64_t HouseReserveCapUnits(const CHouse& house)
{
    // R * 100 <= MAX_MONEY * 100 = 2.1e17, inside u64
    return ((uint64_t)house.amountLastAttestReserves * 100) / HOUSE_RESERVE_FLOOR_PCT;
}

uint64_t HouseMintCapUnits(const CHouse& house)
{
    const uint64_t nCapital = HouseCapitalCapUnits(house);
    const uint64_t nReserve = HouseReserveCapUnits(house);
    return nCapital < nReserve ? nCapital : nReserve;
}

uint32_t HouseAttestedRatioBps(const CHouse& house)
{
    if (house.nMintedUnits == 0)
        return 10000;   // no liabilities -> fully covered by definition
    // R * 10000 <= MAX_MONEY * 10000 = 2.1e19 - that WOULD overflow u64
    // (1.8e19), so take the 128-bit path.
    const unsigned __int128 num = (unsigned __int128)(uint64_t)house.amountLastAttestReserves * 10000;
    const unsigned __int128 bps = num / (unsigned __int128)house.nMintedUnits;
    return bps > 10000 ? 10000 : (uint32_t)bps;
}

uint32_t BrassageBpsAt(uint32_t nRatio, uint32_t nRho)
{
    const uint32_t nTheta = nRho / 4;
    // At or above the floor: exact PAR.
    if (nRatio >= nRho)
        return 0;
    // At or below theta: the full spread.
    if (nRatio <= nTheta)
        return HOUSE_BRASSAGE_MAX_BPS;

    // Between: quadratic in proximity (the sim's prox^2 - zero first derivative
    // at rho, so the fee opens gently instead of with a cliff at the floor).
    const uint64_t nNum = nRho - nRatio;                   // 0 .. (rho - theta)
    const uint64_t nDen = nRho - nTheta;                   // rho - theta
    return (uint32_t)(((uint64_t)HOUSE_BRASSAGE_MAX_BPS * nNum * nNum) / (nDen * nDen));
}

uint32_t HouseBrassageBps(const CHouse& house)
{
    // The pre-gram curve on the attested ECX ratio against rho = 10% (theta = rho/4 = HOUSE_THETA_BPS). Consensus
    // doesn't read it (GoldBrassageAmount); kept for the unit tests of the curve.
    return BrassageBpsAt(HouseAttestedRatioBps(house), HOUSE_RESERVE_FLOOR_PCT * 100);
}

CAmount BrassageAmountAt(uint64_t nUnits, uint32_t nRatio, uint32_t nRho, bool fUp)
{
    // ONE ceiling division over the exact curve. Flooring the bps (BrassageBpsAt) and then the amount would let a
    // redemption under 25 mg, or one just under the floor, owe nothing, so splitting a redemption would avoid the
    // spread. Here any redemption below the floor owes at least 1 mg.
    if (nUnits == 0 || nRatio >= nRho)
        return 0;
    const uint32_t nTheta = nRho / 4;
    unsigned __int128 nNum, nDen;
    if (nRatio <= nTheta) {
        nNum = (unsigned __int128)nUnits * HOUSE_BRASSAGE_MAX_BPS;
        nDen = 10000;
    } else {
        const unsigned __int128 p = nRho - nRatio, q = nRho - nTheta;   // proximity and span, as BrassageBpsAt
        nNum = (unsigned __int128)nUnits * HOUSE_BRASSAGE_MAX_BPS * p * p;   // < 2^51 * 2^14 * 2^28 * ... fits 128 bits
        nDen = (unsigned __int128)10000 * q * q;
    }
    const unsigned __int128 amt = fUp ? (nNum + nDen - 1) / nDen : nNum / nDen;
    return amt > (unsigned __int128)MAX_MONEY ? (CAmount)MAX_MONEY : (CAmount)amt;
}

CAmount HouseBrassageAmount(uint64_t nUnits, uint32_t nBps)
{
    if (nUnits == 0 || nBps == 0)
        return 0;
    const unsigned __int128 amt = (unsigned __int128)nUnits * (unsigned __int128)nBps / 10000;
    return amt > (unsigned __int128)MAX_MONEY ? (CAmount)MAX_MONEY : (CAmount)amt;
}

bool HouseParEligible(const CHouse& house, int nHeight)
{
    if (HouseEffectiveStatus(house, nHeight) != HOUSE_STATUS_OPEN)
        return false;
    if (HouseAttestedRatioBps(house) < HOUSE_RESERVE_FLOOR_PCT * 100)
        return false;
    // Recency conjunct: a never-attested house (nLastAttestHeight == 0 with no
    // reserves) fails the ratio check above unless it has zero liabilities; the
    // recency test additionally bars any house coasting inside Open's
    // missed-cadence tolerance from par-clearing on stale numbers.
    if (nHeight < 0 || (uint32_t)nHeight < house.nLastAttestHeight)
        return false;
    if ((uint32_t)nHeight - house.nLastAttestHeight > HOUSE_ATTEST_CADENCE)
        return false;
    return true;
}

uint32_t HouseDepositWAM(const CHouse& house, int nHeight)
{
    if (house.nDepositUnits == 0)
        return 0;
    // Weighted-average maturity on the clock = Sigma(principal * clock maturity) / Sigma(principal), less the clock
    // now: the clock blocks left on average (the height on regtest, where the clock is the height).
    const unsigned __int128 wtHeight = house.DepositWtMaturity() / (unsigned __int128)house.nDepositUnits;
    const unsigned __int128 h = (unsigned __int128)std::max<int64_t>(ClockAtHeight(nHeight)
            .ValueOr(CLOCK_IF_UNKNOWN), 0);
    if (wtHeight <= h)
        return 0;   // all deposits already matured on average
    const unsigned __int128 remaining = wtHeight - h;
    return remaining > (unsigned __int128)0xffffffffULL ? 0xffffffffU : (uint32_t)remaining;
}

// HouseLoanBookExcess, HouseLoanBookSlice and HouseMatchFundingOK live in issued_connect.cpp: they value the
// escrow in mg at the house's rate, which only the server can read.

unsigned __int128 HouseLoanBookDuration(const CHouse& house, int nHeight)
{
    if (house.nLoanBookFace == 0)
        return 0;   // zero-book guard (the sibling HouseDepositWAM's discipline)
    const unsigned __int128 wt = house.LoanWtMaturity();
    const uint64_t h = (uint64_t)std::max<int64_t>(ClockAtHeight(nHeight)
            .ValueOr(CLOCK_IF_UNKNOWN), 0);   // the clock the terms run on
    const unsigned __int128 hf = (unsigned __int128)h * (unsigned __int128)house.nLoanBookFace;
    // Matured-but-unexited bills carry a negative per-bill term; the SUM is
    // clamped rather than each term, which is a documented (lenient)
    // approximation - see PHASE3_9_DISCOUNT.md s3.1 approximation (ii).
    return wt > hf ? wt - hf : 0;
}

unsigned __int128 HouseDepositDuration(const CHouse& house, int nHeight)
{
    if (house.nDepositUnits == 0)
        return 0;
    const unsigned __int128 wt = house.DepositWtMaturity();
    const uint64_t h = (uint64_t)std::max<int64_t>(ClockAtHeight(nHeight)
            .ValueOr(CLOCK_IF_UNKNOWN), 0);   // the clock the terms run on
    const unsigned __int128 hp = (unsigned __int128)h * (unsigned __int128)house.nDepositUnits;
    return wt > hp ? wt - hp : 0;
}

uint32_t HouseAttestNewStressOrigin(const CHouse& house, const CAmount& amountReserves, int nHeight)
{
    // All quantities are far inside uint64: R*100 <= MAX_MONEY*100 and
    // pct*N <= 15 * MAX_MONEY (MINT and DISCOUNT keep nMintedUnits within
    // MAX_MONEY: HouseIssueFitsMoneyRange).
    const uint64_t nR100 = (uint64_t)amountReserves * 100;
    const uint64_t nFloorTarget = (uint64_t)HOUSE_RESERVE_FLOOR_PCT * house.nMintedUnits;
    const uint64_t nBufferTarget = (uint64_t)(HOUSE_RESERVE_FLOOR_PCT + HOUSE_RESTORE_BUFFER_PCT) * house.nMintedUnits;

    // Effective origin BEFORE this attestation moves the cadence clock: a
    // below-floor or in-band attestation must MATERIALIZE a lazy missed-
    // cadence origin (writing nLastAttestHeight would otherwise erase it).
    // ATTEST-FAMILY ONLY: the protest origin must never enter this
    // value - it is not ATTEST's to materialize (a later T4 would clear
    // it) nor ATTEST's to block (the caller's recovery test nNewStress==0
    // lifts a deferral, which must stay reachable under a live protest).
    const uint32_t nEffStress = AttestFamilyStressOrigin(house, nHeight);
    if (nR100 < nFloorTarget)
        return nEffStress ? nEffStress : (uint32_t)nHeight;    // T2: below floor
    if (nR100 >= nBufferTarget)
        return 0;                                              // T4: recovery (hysteresis)
    return nEffStress;                                         // in-band: preserve state
}

template <typename T>
bool DecodeHousePayload(const std::vector<unsigned char>& vch, T& payload)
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

template bool DecodeHousePayload<HouseRegister>(const std::vector<unsigned char>&, HouseRegister&);
template bool DecodeHousePayload<HouseTopup>(const std::vector<unsigned char>&, HouseTopup&);
template bool DecodeHousePayload<HouseAdmit>(const std::vector<unsigned char>&, HouseAdmit&);
template bool DecodeHousePayload<HouseExit>(const std::vector<unsigned char>&, HouseExit&);
template bool DecodeHousePayload<HouseWinddown>(const std::vector<unsigned char>&, HouseWinddown&);
template bool DecodeHousePayload<HouseReclaim>(const std::vector<unsigned char>&, HouseReclaim&);
template bool DecodeHousePayload<HouseAttest>(const std::vector<unsigned char>&, HouseAttest&);
template bool DecodeHousePayload<HouseDefer>(const std::vector<unsigned char>&, HouseDefer&);
template bool DecodeHousePayload<HouseRenew>(const std::vector<unsigned char>&, HouseRenew&);
template bool DecodeHousePayload<HouseRelease>(const std::vector<unsigned char>&, HouseRelease&);
template bool DecodeHousePayload<HouseRegisterMO>(const std::vector<unsigned char>&, HouseRegisterMO&);
template bool DecodeHousePayload<HouseMemberOp>(const std::vector<unsigned char>&, HouseMemberOp&);
template bool DecodeHousePayload<HouseRate>(const std::vector<unsigned char>&, HouseRate&);
template bool DecodeHousePayload<HouseCharter>(const std::vector<unsigned char>&, HouseCharter&);
template bool DecodeHousePayload<HouseVault>(const std::vector<unsigned char>&, HouseVault&);
template bool DecodeHousePayload<HouseClose>(const std::vector<unsigned char>&, HouseClose&);   // used elsewhere
template bool DecodeHousePayload<HouseEscrowMerge>(const std::vector<unsigned char>&, HouseEscrowMerge&);

bool IsHouseEscrowOutput(const CTransaction& tx, uint32_t n, HouseTagCache* pCache)
{
    if (tx.nVersion != TRANSACTION_HOUSE_VERSION)
        return false;
    switch (GetOpRule(tx).coinTag) {
    case OpCoinTag::HOUSE_PLEDGES: {
        HouseTagCache local;
        HouseTagCache& cache = pCache ? *pCache : local;
        if (!cache.fTried) {
            HouseRegister reg;
            uint8_t nFlags = 0;
            cache.nPledges = DecodeHouseRegisterAny(tx, reg, nFlags) ? reg.vPartnerPubKey.size() : 0;
            cache.fTried = true;
        }
        return n < cache.nPledges;
    }
    case OpCoinTag::HOUSE_VOUT0:
        return n == 0;
    default:
        return false;
    }
}

/** The shape check's key test reads bytes only (Stage 0 rule A): a compressed key's length and prefix. That
 *  each is a real point (a parse with a square root, up to 65 of them in a REGISTER) is checked in CheckHouseOperation,
 *  after the mempool's fee floors, in the op's own arm (REGISTER, ADMIT, ATTEST, RATE SETKEY). */
static bool IsValidHousePubKey(const std::vector<unsigned char>& vch)
{
    return vch.size() == CPubKey::COMPRESSED_PUBLIC_KEY_SIZE && (vch[0] == 0x02 || vch[0] == 0x03);
}

/** Approver lists must be strictly ascending (no duplicates), sized exactly M,
 * with one signature per index. Index bounds against the CURRENT partner set
 * are contextual (CheckHouseOperation); this checks internal coherence only. */
static bool CheckApproverShape(const std::vector<uint32_t>& vIndex,
                               const std::vector<std::vector<unsigned char>>& vSig)
{
    if (vIndex.size() != vSig.size())
        return false;
    if (vIndex.size() > MAX_HOUSE_PARTNERS)
        return false;

    for (size_t i = 0; i < vIndex.size(); i++) {
        if (i > 0 && vIndex[i] <= vIndex[i - 1])
            return false;
        if (vSig[i].empty() || vSig[i].size() > 80)
            return false;
    }
    return true;
}

/** The REGISTER declaration rules, for both register ops. The escrow script binds the house id, which for
 * a REGISTER_MO house covers its flags. */
static bool CheckHouseRegisterShape(const CTransaction& tx, const HouseRegister& reg, uint8_t nFlags, CValidationState& state)
{
    if (reg.nTier > MAX_HOUSE_TIER)
        return state.DoS(100, false, REJECT_INVALID, "bad-house-register-tier");
    if (!IsValidHouseClassID(reg.strClassID))
        return state.DoS(100, false, REJECT_INVALID, "bad-house-register-classid");
    if (reg.nDenomMgGold == 0)
        return state.DoS(100, false, REJECT_INVALID, "bad-house-register-denom");
    if (!IsValidHousePubKey(reg.vchRedemptionDestPK))
        return state.DoS(100, false, REJECT_INVALID, "bad-house-register-redemptionpk");

    const size_t nPartners = reg.vPartnerPubKey.size();
    if (nPartners == 0 || nPartners > MAX_HOUSE_PARTNERS)
        return state.DoS(100, false, REJECT_INVALID, "bad-house-register-partner-count");
    if (reg.vPledgeAmount.size() != nPartners || reg.vPartnerSig.size() != nPartners)
        return state.DoS(100, false, REJECT_INVALID, "bad-house-register-parallel-arrays");

    // Tier / set-size / threshold coherence
    const bool fSolo = (reg.nTier == HOUSE_TIER_BONDED_SOLO || reg.nTier == HOUSE_TIER_ENCUMBERED_SOLO);
    if (fSolo && (nPartners != 1 || reg.nThresholdM != 1))
        return state.DoS(100, false, REJECT_INVALID, "bad-house-register-solo-shape");
    if (!fSolo && nPartners < 2)
        return state.DoS(100, false, REJECT_INVALID, "bad-house-register-multi-size");
    if (reg.nThresholdM < 1 || reg.nThresholdM > nPartners)
        return state.DoS(100, false, REJECT_INVALID, "bad-house-register-threshold");
    // Multi-partner tiers need a real quorum: M==1 is single-point control
    // (one partner could unilaterally admit/expel/wind down), which defeats
    // the co-liability the tier exists for.
    if (!fSolo && reg.nThresholdM < 2)
        return state.DoS(100, false, REJECT_INVALID, "bad-house-register-multi-threshold");
    // Switch-on: an approval set is up to ~78 bytes per approver, and a settle EXCHANGE carries BOTH houses' sets in
    // one MAX_SETTLE_PAYLOAD (4096): at 25 it no longer fits (4,133 bytes), so such a house could never settle
    // bilaterally, and above ~50 its escrow could never be claimed (HCLAIM, 4096).
    // REGISTER is the only op that sets the threshold; ADMIT adds partners, never approvers needed.
    if (reg.nThresholdM > MAX_HOUSE_THRESHOLD)
        return state.DoS(100, false, REJECT_INVALID, "bad-house-register-threshold-too-high");

    // Per-partner: valid distinct keys, pledge floor, pledge output at vout[i]
    if (tx.vout.size() < nPartners)
        return state.DoS(100, false, REJECT_INVALID, "bad-house-register-vout-size");

    const uint256 houseID = HouseIDFromDeclaration(reg, nFlags);
    const CScript escrowScript = HouseEscrowScript(houseID);
    for (size_t i = 0; i < nPartners; i++) {
        if (!IsValidHousePubKey(reg.vPartnerPubKey[i]))
            return state.DoS(100, false, REJECT_INVALID, "bad-house-register-pubkey");
        for (size_t j = 0; j < i; j++) {
            if (reg.vPartnerPubKey[j] == reg.vPartnerPubKey[i])
                return state.DoS(100, false, REJECT_INVALID, "bad-house-register-dup-key");
        }
        if (reg.vPledgeAmount[i] < HOUSE_MIN_PLEDGE || reg.vPledgeAmount[i] > MAX_MONEY)
            return state.DoS(100, false, REJECT_INVALID, "bad-house-register-pledge");
        if (tx.vout[i].nValue != reg.vPledgeAmount[i] ||
                tx.vout[i].scriptPubKey != escrowScript)
            return state.DoS(100, false, REJECT_INVALID, "bad-house-register-escrow");
    }
    return true;
}

bool ApprovalExpiryShapeOK(uint32_t nExpiryHeight)
{
    return nExpiryHeight == 0 ||
           Params().GetConsensus().nFamilyRuleHeight != Consensus::FAMILY_RULE_HEIGHT_NEVER;
}

bool CheckHouseTransactionShape(const CTransaction& tx, CValidationState& state)
{
    if (tx.IsCoinBase())
        return state.DoS(100, false, REJECT_INVALID, "bad-house-coinbase");

    if (tx.nHouseOp < HOUSE_OP_REGISTER || tx.nHouseOp > HOUSE_OP_MAX)
        return state.DoS(100, false, REJECT_INVALID, "bad-house-op");
    if (tx.nHouseOp == HOUSE_OP_RETIRED_TILL || tx.nHouseOp == HOUSE_OP_RETIRED_TILL_DECLARE)
        return state.DoS(100, false, REJECT_INVALID, "bad-house-op-retired");   // no gold vaults (D-2026-11-07-1)
    if (tx.nHouseOp == HOUSE_OP_RETIRED_EQUITY)
        return state.DoS(100, false, REJECT_INVALID, "bad-house-op-retired");   // D-2026-11-07-3: no closure on losses

    // Register: 64 partners x (33B key + 72B sig + amount) + declaration
    if (tx.vchHousePayload.size() > 16384)
        return state.DoS(100, false, REJECT_INVALID, "bad-house-payload-oversize");

    if (IsHouseRegisterOp(tx.nHouseOp)) {
        HouseRegister reg;
        uint8_t nFlags = 0;
        if (!DecodeHouseRegisterAny(tx, reg, nFlags))
            return state.DoS(100, false, REJECT_INVALID, "bad-house-register-payload");
        // A REGISTER_MO house is members-only, optionally redeem-only; no other bits
        if (tx.nHouseOp == HOUSE_OP_REGISTER_MO &&
                (!(nFlags & HOUSE_FLAG_MEMBERS_ONLY) || (nFlags & ~HOUSE_FLAGS_KNOWN)))
            return state.DoS(100, false, REJECT_INVALID, "bad-house-register-flags");
        if (!CheckHouseRegisterShape(tx, reg, nFlags, state))
            return false;
        // Partner ECDSA verifies run contextually (CheckHouseOperation, after
        // CheckTxInputs) - same DoS pricing rationale as Bills ISSUE.
    }
    else
    if (tx.nHouseOp == HOUSE_OP_TOPUP) {
        HouseTopup topup;
        if (!DecodeHousePayload(tx.vchHousePayload, topup))
            return state.DoS(100, false, REJECT_INVALID, "bad-house-topup-payload");

        // vout[0] must exist to carry the added pledge; the script is checked
        // contextually (needs the house record for houseID).
        // D-2026-11-29-1: the pledge minimum REGISTER and ADMIT have - each TOPUP can add an escrow tranche that every
        // capital check walks, and dust top-ups would make 64 x 64 of them nearly free.
        if (tx.vout.empty() || tx.vout[0].nValue < HOUSE_MIN_PLEDGE)
            return state.DoS(100, false, REJECT_INVALID, "bad-house-topup-vout");
        if (topup.amountMergePrior < 0 || topup.amountMergePrior > MAX_MONEY ||
                (topup.amountMergePrior == 0 && topup.nMergePriorStart != 0))
            return state.DoS(100, false, REJECT_INVALID, "bad-house-topup-merge-prior");
    }
    else
    if (tx.nHouseOp == HOUSE_OP_ADMIT) {
        HouseAdmit admit;
        if (!DecodeHousePayload(tx.vchHousePayload, admit))
            return state.DoS(100, false, REJECT_INVALID, "bad-house-admit-payload");

        if (!IsValidHousePubKey(admit.vchNewPubKey))
            return state.DoS(100, false, REJECT_INVALID, "bad-house-admit-pubkey");
        if (!CheckApproverShape(admit.vApproverIndex, admit.vApproverSig) || admit.vApproverIndex.empty())
            return state.DoS(100, false, REJECT_INVALID, "bad-house-admit-approvers");
        if (tx.vout.empty() || tx.vout[0].nValue < HOUSE_MIN_PLEDGE)
            return state.DoS(100, false, REJECT_INVALID, "bad-house-admit-vout");
    }
    else
    if (tx.nHouseOp == HOUSE_OP_EXIT) {
        HouseExit ex;
        // A voluntary exit (the partner's own signature) carries no expiry at any height: one encoding.
        if (!DecodeHousePayload(tx.vchHousePayload, ex) || !ApprovalExpiryShapeOK(ex.nExpiryHeight) ||
                (!ex.vchPartnerSig.empty() && ex.nExpiryHeight != 0))
            return state.DoS(100, false, REJECT_INVALID, "bad-house-exit-payload");

        // Either the partner's own signature (voluntary) or an approver set
        // (expulsion) must be present - exactly one (with both, junk approver entries beside a valid partner signature
        // would make a new txid with the same effects).
        if (ex.vchPartnerSig.empty() && ex.vApproverIndex.empty())
            return state.DoS(100, false, REJECT_INVALID, "bad-house-exit-noauth");
        if (!ex.vchPartnerSig.empty() && !(ex.vApproverIndex.empty() && ex.vApproverSig.empty()))
            return state.DoS(100, false, REJECT_INVALID, "bad-house-exit-twoauth");
        if (!CheckApproverShape(ex.vApproverIndex, ex.vApproverSig))
            return state.DoS(100, false, REJECT_INVALID, "bad-house-exit-approvers");
    }
    else
    if (tx.nHouseOp == HOUSE_OP_WINDDOWN) {
        HouseWinddown wd;
        if (!DecodeHousePayload(tx.vchHousePayload, wd) || !ApprovalExpiryShapeOK(wd.nExpiryHeight))
            return state.DoS(100, false, REJECT_INVALID, "bad-house-winddown-payload");

        if (!CheckApproverShape(wd.vApproverIndex, wd.vApproverSig) || wd.vApproverIndex.empty())
            return state.DoS(100, false, REJECT_INVALID, "bad-house-winddown-approvers");
    }
    else
    if (tx.nHouseOp == HOUSE_OP_CLOSE) {
        HouseClose cl;
        if (!DecodeHousePayload(tx.vchHousePayload, cl) || cl.nHouseID == 0)
            return state.DoS(100, false, REJECT_INVALID, "bad-house-close-payload");
    }
    else
    if (tx.nHouseOp == HOUSE_OP_RATE) {
        HouseRate rate;
        if (!DecodeHousePayload(tx.vchHousePayload, rate) || rate.nHouseID == 0)
            return state.DoS(100, false, REJECT_INVALID, "bad-house-rate-payload");
        if (IsHouseRatePostKind(rate.nKind)) {
            if (rate.nBid == 0 || rate.nAsk < rate.nBid || !rate.vchRatePubKey.empty() ||
                    rate.vchRateSig.empty() || rate.vchRateSig.size() > 73 ||
                    !rate.vApproverIndex.empty() || !rate.vApproverSig.empty() ||
                    (rate.nKind == HOUSE_RATE_POST_USD && (rate.nUsdBid == 0 || rate.nUsdAsk < rate.nUsdBid)))
                return state.DoS(100, false, REJECT_INVALID, "bad-house-rate-post");
        } else if (rate.nKind == HOUSE_RATE_SETKEY) {
            if (rate.nBid != 0 || rate.nAsk != 0 || !rate.vchRateSig.empty() ||
                    !IsValidHousePubKey(rate.vchRatePubKey))   // on the curve: CheckHouseOperation
                return state.DoS(100, false, REJECT_INVALID, "bad-house-rate-setkey");
            if (!CheckApproverShape(rate.vApproverIndex, rate.vApproverSig) || rate.vApproverIndex.empty())
                return state.DoS(100, false, REJECT_INVALID, "bad-house-rate-approvers");
        } else {
            return state.DoS(100, false, REJECT_INVALID, "bad-house-rate-kind");
        }
        if (!tx.vIssuedOut.empty())
            return state.DoS(100, false, REJECT_INVALID, "bad-house-rate-units");
    }
    else
    if (tx.nHouseOp == HOUSE_OP_CHARTER) {
        HouseCharter ch;
        if (!DecodeHousePayload(tx.vchHousePayload, ch) || ch.nHouseID == 0)
            return state.DoS(100, false, REJECT_INVALID, "bad-house-charter-payload");
        // An entry names an Ethereum token (chain id and 20-byte contract) or, from the gold and USD switch
        // (D-2026-12-23-3; ApplyHouseCharter checks the switch and the token), a FreeBank token (CHARTER_CHAIN_NATIVE and
        // its 32-byte id).
        const bool fNative = ch.nChainID == CHARTER_CHAIN_NATIVE;
        if (ch.nKind == HOUSE_CHARTER_ADD) {
            const bool fZeroContract = std::all_of(ch.vchContract.begin(), ch.vchContract.end(),
                                                   [](unsigned char c) { return c == 0; });
            const bool fBadAmount = fNative ? (ch.nDecimals != 0 || ch.nGramsNum != 0 || ch.nGramsDen != 0)   // from its kind
                                            : (ch.nDecimals > 36 || ch.nGramsNum == 0 || ch.nGramsDen == 0);
            if (ch.vchContract.size() != (fNative ? 32U : 20U) || fZeroContract || fBadAmount || ch.nIndex != 0 ||
                    ch.nRelated == HOUSE_RELATED_UNDECLARED || ch.nRelated > HOUSE_RELATED_YES)   // 0 is never declared
                return state.DoS(100, false, REJECT_INVALID, "bad-house-charter-add");
        } else if (ch.nKind == HOUSE_CHARTER_REMOVE || ch.nKind == HOUSE_CHARTER_RELATED) {
            // Switch-on: the op names the token it means (chain id + contract), checked against nIndex in
            // ApplyHouseCharter; the add-only fields stay zero.
            const bool fZeroContract = std::all_of(ch.vchContract.begin(), ch.vchContract.end(),
                                                   [](unsigned char c) { return c == 0; });
            if (ch.vchContract.size() != (fNative ? 32U : 20U) || fZeroContract || ch.nDecimals != 0 ||
                    ch.nGramsNum != 0 || ch.nGramsDen != 0 || ch.nRelated > HOUSE_RELATED_YES ||
                    (ch.nKind == HOUSE_CHARTER_REMOVE && ch.nRelated != 0) ||
                    (ch.nKind == HOUSE_CHARTER_RELATED && ch.nRelated == HOUSE_RELATED_UNDECLARED))   // never 0
                return state.DoS(100, false, REJECT_INVALID, "bad-house-charter-index-op");
        } else {
            return state.DoS(100, false, REJECT_INVALID, "bad-house-charter-kind");
        }
        if (!CheckApproverShape(ch.vApproverIndex, ch.vApproverSig) || ch.vApproverIndex.empty())
            return state.DoS(100, false, REJECT_INVALID, "bad-house-charter-approvers");
        if (!tx.vIssuedOut.empty())
            return state.DoS(100, false, REJECT_INVALID, "bad-house-charter-units");
    }
    else
    if (tx.nHouseOp == HOUSE_OP_VAULT) {
        // D-2026-12-23-3: an entry is an Ethereum chain id (never 0), a 20-byte address (never all zero) and the
        // address's signature blob, checked for size only. The switch, the approvers, the count and duplicates are
        // contextual (CheckHouseOperation, ApplyHouseVault).
        HouseVault v;
        if (!DecodeHousePayload(tx.vchHousePayload, v) || v.nHouseID == 0)
            return state.DoS(100, false, REJECT_INVALID, "bad-house-vault-payload");
        const bool fZeroAddress =
            std::all_of(v.vchAddress.begin(), v.vchAddress.end(), [](unsigned char c) { return c == 0; });
        const bool fBadAddress = v.nChainID == 0 || v.vchAddress.size() != 20 || fZeroAddress;
        if (v.nKind == HOUSE_VAULT_ADD) {
            if (fBadAddress || v.vchAddressSig.size() > MAX_HOUSE_VAULT_SIG || v.nIndex != 0)
                return state.DoS(100, false, REJECT_INVALID, "bad-house-vault-add");
        } else if (v.nKind == HOUSE_VAULT_REMOVE) {
            // The op names the entry it removes (checked against nIndex in ApplyHouseVault); it carries no blob.
            if (fBadAddress || !v.vchAddressSig.empty())
                return state.DoS(100, false, REJECT_INVALID, "bad-house-vault-remove");
        } else {
            return state.DoS(100, false, REJECT_INVALID, "bad-house-vault-kind");
        }
        if (!CheckApproverShape(v.vApproverIndex, v.vApproverSig) || v.vApproverIndex.empty())
            return state.DoS(100, false, REJECT_INVALID, "bad-house-vault-approvers");
        if (!tx.vIssuedOut.empty())
            return state.DoS(100, false, REJECT_INVALID, "bad-house-vault-units");
    }
    else
    if (tx.nHouseOp == HOUSE_OP_RECLAIM) {
        HouseReclaim rec;
        if (!DecodeHousePayload(tx.vchHousePayload, rec))
            return state.DoS(100, false, REJECT_INVALID, "bad-house-reclaim-payload");

        if (rec.vchSig.empty() || rec.vchSig.size() > 80)
            return state.DoS(100, false, REJECT_INVALID, "bad-house-reclaim-sig");
    }
    else
    if (tx.nHouseOp == HOUSE_OP_ATTEST) {
        HouseAttest att;
        if (!DecodeHousePayload(tx.vchHousePayload, att))
            return state.DoS(100, false, REJECT_INVALID, "bad-house-attest-payload");

        if (att.nSchemaVersion != 1)
            return state.DoS(100, false, REJECT_INVALID, "bad-house-attest-schema");
        if (att.amountReserves < 0 || att.amountReserves > MAX_MONEY ||
                att.amountPrevReserves < 0 || att.amountPrevReserves > MAX_MONEY)
            return state.DoS(100, false, REJECT_INVALID, "bad-house-attest-amount");
        if (att.vProofs.size() > MAX_ATTEST_PROOFS)
            return state.DoS(100, false, REJECT_INVALID, "bad-house-attest-proof-count");
        // A positive claim needs at least one proof (their value sum is checked contextually). A zero-reserve
        // attestation carries none, except a till of tokens alone from the gold and USD switch (CheckHouseOperation).
        if (att.vProofs.empty() && att.amountReserves != 0)
            return state.DoS(100, false, REJECT_INVALID, "bad-house-attest-proof-count");

        // Outpoints must be non-null and UNIQUE - a duplicate proof would
        // double-count its coin toward the reserve sum.
        for (size_t i = 0; i < att.vProofs.size(); i++) {
            const AttestProof& p = att.vProofs[i];
            if (p.outpoint.IsNull())
                return state.DoS(100, false, REJECT_INVALID, "bad-house-attest-outpoint");
            if (!IsValidHousePubKey(p.vchPubKey))
                return state.DoS(100, false, REJECT_INVALID, "bad-house-attest-proof-pubkey");
            if (p.vchSig.empty() || p.vchSig.size() > 80)
                return state.DoS(100, false, REJECT_INVALID, "bad-house-attest-proof-sig");
            for (size_t j = 0; j < i; j++) {
                if (att.vProofs[j].outpoint == p.outpoint)
                    return state.DoS(100, false, REJECT_INVALID, "bad-house-attest-dup-outpoint");
            }
        }

        if (!CheckApproverShape(att.vApproverIndex, att.vApproverSig) || att.vApproverIndex.empty())
            return state.DoS(100, false, REJECT_INVALID, "bad-house-attest-approvers");
        // Proof + approver ECDSA runs contextually (CheckHouseOperation, after
        // CheckTxInputs) - Bills DoS pricing.
    }
    else
    if (tx.nHouseOp == HOUSE_OP_DEFER) {
        HouseDefer def;
        if (!DecodeHousePayload(tx.vchHousePayload, def) || !ApprovalExpiryShapeOK(def.nExpiryHeight))
            return state.DoS(100, false, REJECT_INVALID, "bad-house-defer-payload");

        if (!CheckApproverShape(def.vApproverIndex, def.vApproverSig) || def.vApproverIndex.empty())
            return state.DoS(100, false, REJECT_INVALID, "bad-house-defer-approvers");
        // vout[0] carries the till lock; its script/value are contextual (they
        // need the house record and its attested reserves).
        if (tx.vout.empty() || tx.vout[0].nValue <= 0)
            return state.DoS(100, false, REJECT_INVALID, "bad-house-defer-vout");
    }
    else
    if (tx.nHouseOp == HOUSE_OP_RENEW) {
        // RENEW is retired from block 0 - a suspension
        // has no end date, so there is nothing to extend. Rejected here,
        // context-free, so it never reaches the mempool or a block.
        return state.DoS(100, false, REJECT_INVALID, "bad-house-renew-retired");
    }
    else
    if (tx.nHouseOp == HOUSE_OP_ESCROW_MERGE) {
        // The house, the list, and vout[0] escrow-shaped (its exact script and value are contextual); any other
        // output plain (no stray escrow: it would enter the UTXO set untagged).
        HouseEscrowMerge m;
        if (!DecodeHousePayload(tx.vchHousePayload, m) || m.nHouseID == 0 ||
                (m.nList != HOUSE_ESCROW_LIST_CHANGE && m.nList != HOUSE_ESCROW_LIST_RESERVE &&
                 m.nList != HOUSE_ESCROW_LIST_PLEDGE))   // the pledge list from the switch (the contextual check)
            return state.DoS(100, false, REJECT_INVALID, "bad-house-merge-payload");
        if (tx.vout.empty() || !IsHouseEscrowScript(tx.vout[0].scriptPubKey))
            return state.DoS(100, false, REJECT_INVALID, "bad-house-merge-vout");
        if (!tx.vIssuedOut.empty())   // no annex - the merge moves escrow sECX only
            return state.DoS(100, false, REJECT_INVALID, "bad-house-merge-annex");
        for (size_t o = 1; o < tx.vout.size(); o++) {
            if (IsHouseEscrowScript(tx.vout[o].scriptPubKey))
                return state.DoS(100, false, REJECT_INVALID, "bad-house-merge-stray-escrow");
        }
    }
    else
    if (tx.nHouseOp == HOUSE_OP_RELEASE) {
        HouseRelease rel;
        if (!DecodeHousePayload(tx.vchHousePayload, rel) || !ApprovalExpiryShapeOK(rel.nExpiryHeight))
            return state.DoS(100, false, REJECT_INVALID, "bad-house-release-payload");

        if (!CheckApproverShape(rel.vApproverIndex, rel.vApproverSig) || rel.vApproverIndex.empty())
            return state.DoS(100, false, REJECT_INVALID, "bad-house-release-approvers");
    }
    else
    if (IsHouseMemberOp(tx.nHouseOp)) {
        // Member-list ops (spec 4.4): 1..256 distinct keyids, one prior each, an approver set. The house's
        // flags, the priors and the approvals are contextual.
        HouseMemberOp op;
        if (!DecodeHousePayload(tx.vchHousePayload, op))
            return state.DoS(100, false, REJECT_INVALID, "bad-house-member-payload");
        if (op.nHouseID == 0)
            return state.DoS(100, false, REJECT_INVALID, "bad-house-member-house");
        if (op.vKeyID.empty() || op.vKeyID.size() > MAX_HOUSE_MEMBER_BATCH || op.vPrior.size() != op.vKeyID.size())
            return state.DoS(100, false, REJECT_INVALID, "bad-house-member-count");
        std::set<uint160> setKey;
        for (const uint160& k : op.vKeyID) {
            if (k.IsNull() || !setKey.insert(k).second)
                return state.DoS(100, false, REJECT_INVALID, "bad-house-member-dup-key");
        }
        for (const HouseMemberPrior& prior : op.vPrior) {
            if (prior.fPresent > 1)
                return state.DoS(100, false, REJECT_INVALID, "bad-house-member-prior");
        }
        if (!CheckApproverShape(op.vApproverIndex, op.vApproverSig) || op.vApproverIndex.empty())
            return state.DoS(100, false, REJECT_INVALID, "bad-house-member-approvers");
    }

    return true;
}

// The escrow lists (house.h). Each list is a set (every add is an output of the connecting tx).
bool CHouseHeader::EscrowListed(uint8_t nList, const COutPoint& out) const
{
    const HouseEscrowList& l = escrowList[nList];
    if (l.setAdded.count(out))
        return true;
    if (l.setRemoved.count(out))
        return false;
    return pEscrowSource && pEscrowSource->IsEscrowListed(nHouseID, nList, out);
}

void CHouseHeader::EscrowListAdd(uint8_t nList, const COutPoint& out)
{
    if (EscrowListed(nList, out))
        return;   // unreachable (an add is a new output); a set never counts one twice
    HouseEscrowList& l = escrowList[nList];
    if (!l.setRemoved.erase(out))
        l.setAdded.insert(out);
    l.nCount++;
}

bool CHouseHeader::EscrowListRemove(uint8_t nList, const COutPoint& out)
{
    if (!EscrowListed(nList, out))
        return false;
    HouseEscrowList& l = escrowList[nList];
    if (!l.setAdded.erase(out))
        l.setRemoved.insert(out);
    l.nCount--;
    return true;
}

void CHouseHeader::EscrowListRemoveSpent(uint8_t nList, const CTransaction& tx)
{
    for (const CTxIn& in : tx.vin)
        EscrowListRemove(nList, in.prevout);
}

std::vector<COutPoint> CHouseHeader::EscrowListLoad(uint8_t nList) const
{
    const HouseEscrowList& l = escrowList[nList];
    std::vector<COutPoint> vOut;
    if (pEscrowSource) {
        for (const COutPoint& out : pEscrowSource->GetEscrowList(nHouseID, nList))
            if (!l.setRemoved.count(out))
                vOut.push_back(out);
    }
    vOut.insert(vOut.end(), l.setAdded.begin(), l.setAdded.end());
    std::sort(vOut.begin(), vOut.end());
    return vOut;
}

/** HR3-2: each partner's par amount in partner order, and whether any is non-zero. */
static bool HousePartnersPar(const CHouse& house, std::vector<CAmount>& vPar)
{
    vPar.clear();
    bool fAny = false;
    for (const HousePartner& p : house.vPartner) {
        vPar.push_back(p.amountInsolventPar);
        fAny |= p.amountInsolventPar != 0;
    }
    return fAny;
}

bool HousePartnersMerged(const CHouse& house)
{
    for (const HousePartner& p : house.vPartner)
        if (!p.outMerged.IsNull())
            return true;
    return false;
}

bool HousePledgePartsValid(const HousePartner& p)
{
    if (p.outMerged.IsNull())
        return p.amountMergedFounding == 0 && p.vMergedPart.empty();
    if (std::find(p.vOutPledge.begin(), p.vOutPledge.end(), p.outMerged) == p.vOutPledge.end())
        return false;
    if (p.vMergedPart.size() > MAX_HOUSE_PLEDGE_PARTS || !MoneyRange(p.amountMergedFounding))
        return false;
    CAmount nSum = p.amountMergedFounding;
    for (size_t i = 0; i < p.vMergedPart.size(); i++) {
        const CPledgePart& part = p.vMergedPart[i];
        if (part.amount < 1 || part.amount > MAX_MONEY)
            return false;
        if (i > 0 && part.nHeight <= p.vMergedPart[i - 1].nHeight)
            return false;
        nSum += part.amount;
        if (!MoneyRange(nSum))
            return false;
    }
    return true;
}

/** The merged pledge coins, partner by partner: each outMerged and, for a non-null one, its money. */
static void SerializeHousePledgeParts(CDataStream& ss, const CHouse& house)
{
    for (const HousePartner& p : house.vPartner) {
        ss << p.outMerged;
        if (!p.outMerged.IsNull())
            ss << p.amountMergedFounding << p.vMergedPart;
    }
}

std::string SerializeHousePartners(const CHouse& house)
{
    CDataStream ss(SER_DISK, CLIENT_VERSION);
    std::vector<CAmount> vPar;
    const bool fPar = HousePartnersPar(house, vPar);
    if (HousePartnersMerged(house)) {
        ss << HOUSE_PARTNERS_SER_VERSION_MERGED << house.vPartner << house.vEscrowTranche << vPar;
        SerializeHousePledgeParts(ss, house);
    } else if (fPar) {
        ss << HOUSE_PARTNERS_SER_VERSION << house.vPartner << house.vEscrowTranche << vPar;
    } else {
        ss << HOUSE_PARTNERS_SER_VERSION_NO_PAR << house.vPartner << house.vEscrowTranche;
    }
    return std::string(ss.begin(), ss.end());
}

bool DeserializeHousePartners(const std::string& strBytes, CHouse& house)
{
    try {
        CDataStream ss(strBytes.data(), strBytes.data() + strBytes.size(), SER_DISK, CLIENT_VERSION);
        uint8_t nVersion = 0;
        ss >> nVersion;
        if (nVersion != HOUSE_PARTNERS_SER_VERSION && nVersion != HOUSE_PARTNERS_SER_VERSION_NO_PAR &&
                nVersion != HOUSE_PARTNERS_SER_VERSION_MERGED)
            return false;
        std::vector<HousePartner> vPartner;   // each partner read fresh: no merged coin until version 3's
        std::vector<CEscrowTranche> vTranche;
        ss >> vPartner >> vTranche;
        if (nVersion != HOUSE_PARTNERS_SER_VERSION_NO_PAR) {
            // HR3-2's trailer: one amount per partner, written only when one is non-zero (one encoding per state);
            // always present in version 3, zeros allowed
            std::vector<CAmount> vPar;
            ss >> vPar;
            if (vPar.size() != vPartner.size())
                return false;
            bool fAny = false;
            for (size_t i = 0; i < vPar.size(); i++) {
                if (!MoneyRange(vPar[i]))
                    return false;
                vPartner[i].amountInsolventPar = vPar[i];
                fAny |= vPar[i] != 0;
            }
            if (nVersion == HOUSE_PARTNERS_SER_VERSION && !fAny)
                return false;
        }
        if (nVersion == HOUSE_PARTNERS_SER_VERSION_MERGED) {
            // The merged pledge coins: written only when some partner has one (one encoding per state)
            bool fAnyMerged = false;
            for (HousePartner& p : vPartner) {
                ss >> p.outMerged;
                if (!p.outMerged.IsNull()) {
                    ss >> p.amountMergedFounding >> p.vMergedPart;
                    fAnyMerged = true;
                }
                if (!HousePledgePartsValid(p))
                    return false;
            }
            if (!fAnyMerged)
                return false;
        }
        house.vPartner.Adopt(std::move(vPartner));
        house.vEscrowTranche.Adopt(std::move(vTranche));
        return ss.empty();
    } catch (const std::exception&) {
        return false;
    }
}

void BlockNewHouses::Add(const CHouse& house)
{
    m_mapID.emplace(house.nHouseID, m_v.size());   // the first house with the id stays
    m_setHash.insert(house.houseID);
    m_setClass.insert(house.strClassID);
    m_v.push_back(house);
}

const CHouse* BlockNewHouses::Find(uint32_t nID) const
{
    const std::map<uint32_t, size_t>::const_iterator it = m_mapID.find(nID);
    return it == m_mapID.end() ? nullptr : &m_v[it->second];
}

bool CHouseHeader::EscrowListForEach(uint8_t nList, const std::function<bool(const COutPoint&)>& fn) const
{
    const HouseEscrowList& l = escrowList[nList];
    for (const COutPoint& out : l.setAdded)
        if (!fn(out))
            return false;
    if (!pEscrowSource)
        return true;
    return pEscrowSource->ForEachEscrowListed(nHouseID, nList, [&](const COutPoint& out) {
        return l.setRemoved.count(out) ? true : fn(out);
    });
}

std::string SerializeHouseMasterV15(const CHouse& h)
{
    // CHouse::SerializationOp at v15, field by field (every version block present).
    CDataStream ss(SER_DISK, CLIENT_VERSION);
    const uint8_t nVersion = 15;
    ss << nVersion << h.nHouseID << h.houseID << h.nTier << h.nThresholdM << h.vPartner << h.strClassID << h.nDenomMgGold
       << h.vchRedemptionDestPK << h.status << h.nRegisteredHeight << h.txidRegister << h.nMintedUnits
       << h.nLastAttestHeight << h.amountLastAttestReserves << h.nStressSinceHeight << h.nInsolventHeight
       << h.nInsolventUnits << h.amountInsolventPot << h.EscrowListLoad(HOUSE_ESCROW_LIST_CHANGE)
       << h.nDeferInvokedHeight << h.nDeferRenewals << h.nDeferCumBlocks << h.nDeferActivations
       << h.nDeferLastActivation << h.EscrowListLoad(HOUSE_ESCROW_LIST_RESERVE)
       << h.nDepositUnits << h.nDepositWtMatHi << h.nDepositWtMatLo << h.nInsolventDepositPrincipal   // v5
       << h.nDeferEndedHeight                                                                       // v6
       << h.nLastSettleHeight                                                                       // v7
       << h.nLoanBookFace << h.nLoanWtMatHi << h.nLoanWtMatLo                                       // v8
       << h.nProtestOpen << h.nProtestHeight << h.nProtestDemandHeight                              // v9
       << h.nFlags                                                                                  // v10
       << h.nTokenUnits                                                                             // v11
       << h.nTokenClaimed << h.nTokenClaims << h.nTokenCollected << h.nTokenBase << h.nTokenBaseHeight
       << h.nTokenPaid << h.nTokenWriteOff << h.nTokenWriteOffHeight                                // v12
       << h.nInsolventSatsPerGram << h.nInsolventGoldMg << h.nEquityNegativeHeight                  // v13
       << h.nNoCureHeight << h.vEscrowTranche << h.nCureLeft                                        // v14
       << h.nEpisodeAnchor << h.nEpisodeDeferBlocks << h.fEpisodeFloorUsed << h.fDeferInEpisode
       << h.nEpisodeEndHeight;                                                                      // v15
    // HR3-2: the partners' par amounts, only when one is non-zero, so a house that never failed with late money hashes
    // as it did before the field.
    std::vector<CAmount> vPar;
    if (HousePartnersPar(h, vPar))
        ss << vPar;
    // v18 (draft 4 B): the token-choice counts, marked, only when one is non-zero, so every other house hashes as before.
    if (h.nGoldChoicePaidShort != 0 || h.nUsdChoicePaidShort != 0)
        ss << std::string("choice-paid-short") << h.nGoldChoicePaidShort << h.nUsdChoicePaidShort;
    // The merged pledge coins, marked, only when some partner has one, so a house that never merged hashes as before.
    if (HousePartnersMerged(h)) {
        ss << std::string("merged-pledge");
        SerializeHousePledgeParts(ss, h);
    }
    // v19 (D-2026-12-24-4): the failed house's claim counts, marked, only when one is non-zero, the same way.
    if (h.nFailedClaimRegs != 0 || h.nFailedClaimPaid != 0)
        ss << std::string("failed-claims") << h.nFailedClaimRegs << h.nFailedClaimPaid;
    // v20: the protest's lapse, marked, only when non-zero, the same way.
    if (h.nProtestLapseHeight != 0)
        ss << std::string("protest-lapse") << h.nProtestLapseHeight;
    // v17: the token holdings the last ATTEST proved, marked, only when there are any, so a house that never attested
    // tokens hashes as before.
    if (!h.vAttestTokens.empty())
        ss << std::string("attest-tokens") << h.vAttestTokens;
    return std::string(ss.begin(), ss.end());
}

// Each stage's source answers with its own generation, unique in the process (an admission cache keyed by a source's
// address and generation never takes one stage's answer for a later stage's at the same address).
static std::atomic<uint64_t> g_nHouseStageGeneration{0};

HouseBlockStage::HouseBlockStage() : source(*this), nGeneration(++g_nHouseStageGeneration) {}

bool HouseBlockStage::Source::IsEscrowListed(uint32_t nHouseID, uint8_t nList, const COutPoint& out) const
{
    const auto it = stage.mapLists.find(nHouseID);
    if (it == stage.mapLists.end())
        return false;   // unreachable: only a staged record reads through here
    const StagedLists& l = it->second;
    if (l.setAdded[nList].count(out))
        return true;
    if (l.setRemoved[nList].count(out))
        return false;
    return l.pBase && l.pBase->IsEscrowListed(nHouseID, nList, out);
}

std::vector<COutPoint> HouseBlockStage::Source::GetEscrowList(uint32_t nHouseID, uint8_t nList) const
{
    std::vector<COutPoint> vOut;
    const auto it = stage.mapLists.find(nHouseID);
    if (it == stage.mapLists.end())
        return vOut;
    const StagedLists& l = it->second;
    if (l.pBase) {
        for (const COutPoint& out : l.pBase->GetEscrowList(nHouseID, nList))
            if (!l.setRemoved[nList].count(out))
                vOut.push_back(out);
    }
    vOut.insert(vOut.end(), l.setAdded[nList].begin(), l.setAdded[nList].end());
    std::sort(vOut.begin(), vOut.end());
    return vOut;
}

bool HouseBlockStage::Source::ForEachEscrowListed(uint32_t nHouseID, uint8_t nList,
                                                  const std::function<bool(const COutPoint&)>& fn) const
{
    const auto it = stage.mapLists.find(nHouseID);
    if (it == stage.mapLists.end())
        return true;
    const StagedLists& l = it->second;
    for (const COutPoint& out : l.setAdded[nList])   // the block's adds first, as a record holding them walks them
        if (!fn(out))
            return false;
    if (!l.pBase)
        return true;
    return l.pBase->ForEachEscrowListed(nHouseID, nList, [&](const COutPoint& out) {
        return l.setRemoved[nList].count(out) ? true : fn(out);
    });
}

uint64_t HouseBlockStage::Source::WriteGeneration() const
{
    return stage.nGeneration;
}

bool HouseBlockStage::Get(uint32_t nID, CHouse& house) const
{
    const auto it = mapHouse.find(nID);
    if (it == mapHouse.end())
        return false;
    house = it->second;
    return true;
}

bool HouseBlockStage::GetHeader(uint32_t nID, CHouseHeader& header) const
{
    const auto it = mapHouse.find(nID);
    if (it != mapHouse.end()) {
        header = it->second;
        return true;
    }
    const auto itH = mapHeader.find(nID);
    if (itH == mapHeader.end())
        return false;
    header = itH->second;
    return true;
}

bool HouseBlockStage::Stage(const CHouse& house, const uint256& txid, CValidationState& state)
{
    if (mapHeader.count(house.nHouseID)) {
        return RefuseSelfCheck(state, "bad-house-stale-base",
                               strprintf("house %u staged whole after its header alone, tx %s", house.nHouseID,
                                         txid.IsNull() ? std::string("(the block's end)") : txid.ToString()));
    }
    const auto it = mapHouse.find(house.nHouseID);
    const uint32_t nCurrent = it == mapHouse.end() ? 0 : it->second.nStageBase;
    if (!StageCommon(house, nCurrent, txid, state))
        return false;
    CHouse& staged = mapHouse[house.nHouseID];
    staged = house;
    StageStamp(staged, nCurrent);
    return true;
}

bool HouseBlockStage::StageHeader(const CHouseHeader& header, const uint256& txid, CValidationState& state)
{
    if (mapHouse.count(header.nHouseID)) {
        return RefuseSelfCheck(state, "bad-house-stale-base",
                               strprintf("house %u's header staged alone after its whole record, tx %s",
                                         header.nHouseID,
                                         txid.IsNull() ? std::string("(the block's end)") : txid.ToString()));
    }
    const auto it = mapHeader.find(header.nHouseID);
    const uint32_t nCurrent = it == mapHeader.end() ? 0 : it->second.nStageBase;
    if (!StageCommon(header, nCurrent, txid, state))
        return false;
    CHouseHeader& staged = mapHeader[header.nHouseID];
    staged = header;
    StageStamp(staged, nCurrent);
    return true;
}

void HouseBlockStage::StageStamp(CHouseHeader& staged, uint32_t nCurrent)
{
    staged.nStageBase = nCurrent + 1;
    for (HouseEscrowList& l : staged.escrowList) {
        l.setAdded.clear();
        l.setRemoved.clear();
    }
    staged.pEscrowSource = &source;
    nGeneration = ++g_nHouseStageGeneration;
}

bool HouseBlockStage::StageCommon(const CHouseHeader& house, uint32_t nCurrent, const uint256& txid,
                                  CValidationState& state)
{
    if (house.nStageBase != nCurrent || SelfCheckFaultForTest("bad-house-stale-base")) {
        return RefuseSelfCheck(state, "bad-house-stale-base",
                               strprintf("house %u staged from a stale copy (base %u, staged %u), tx %s", house.nHouseID,
                                         house.nStageBase, nCurrent,
                                         txid.IsNull() ? std::string("(the block's end)") : txid.ToString()));
    }
    // The record's list changes, relative to its own source: on a staged record (Get's copy) this stage's view, which
    // they join; on the house's first record (a database read, or a house this block registered) its base.
    StagedLists& lists = mapLists[house.nHouseID];
    for (uint8_t nList = HOUSE_ESCROW_LIST_CHANGE; nList <= HOUSE_ESCROW_LIST_RESERVE; nList++) {
        const HouseEscrowList& l = house.escrowList[nList];
        if (house.pEscrowSource != &source) {
            lists.pBase = house.pEscrowSource;
            lists.setAdded[nList] = l.setAdded;
            lists.setRemoved[nList] = l.setRemoved;
            continue;
        }
        for (const COutPoint& out : l.setAdded)   // not listed in this stage's view (EscrowListAdd)
            if (!lists.setRemoved[nList].erase(out))
                lists.setAdded[nList].insert(out);
        for (const COutPoint& out : l.setRemoved)   // listed in this stage's view (EscrowListRemove)
            if (!lists.setAdded[nList].erase(out))
                lists.setRemoved[nList].insert(out);
    }
    return true;
}

template <typename Record>
std::vector<Record> HouseBlockStage::StagedRecords(const std::map<uint32_t, Record>& mapRecord) const
{
    std::vector<Record> vRecord;
    vRecord.reserve(mapRecord.size());
    for (const std::pair<const uint32_t, Record>& p : mapRecord) {
        vRecord.push_back(p.second);
        Record& h = vRecord.back();
        const auto it = mapLists.find(p.first);
        if (it == mapLists.end())
            continue;   // unreachable: every staged record has its lists
        h.pEscrowSource = it->second.pBase;
        for (uint8_t nList = HOUSE_ESCROW_LIST_CHANGE; nList <= HOUSE_ESCROW_LIST_RESERVE; nList++) {
            h.escrowList[nList].setAdded = it->second.setAdded[nList];
            h.escrowList[nList].setRemoved = it->second.setRemoved[nList];
        }
    }
    return vRecord;
}

std::vector<CHouse> HouseBlockStage::Records() const
{
    return StagedRecords(mapHouse);
}

std::vector<CHouseHeader> HouseBlockStage::HeaderRecords() const
{
    return StagedRecords(mapHeader);
}
