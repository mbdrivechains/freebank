// Copyright (c) 2026 The FreeBank developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// FR-1 package 1, DAMAGED-RECORD step 3-pre (readview_damaged.md §3a-2 "Intact never reads Unknown", §5 step 3-pre;
// RVD-8): before the side-DB reads record damage (step 3), an intact DB must be shown never to read Unknown, or every
// node would halt at the same block. Three checks: a round-trip fuzz target per record kind (test_bitcoin_fuzzy.cpp
// FREEBANK_SIDEDB_RECORD_ROUNDTRIP), the units key-type table (every typed units read and write in every unit test is
// checked against it, test_bitcoin.cpp), and a read-only pass over a copy of a node's side DBs (sidedb_copy_check).
//
// The pass over a copy: with the node stopped, copy its datadir's blocks/sidedb and chainstate to <dir>, then
//   FB_SIDEDB_COPY=<dir> src/test/test_bitcoin --run_test=sidedb_records_tests/sidedb_copy_check
// It refuses a directory with a .lock or a pid file (a node's datadir, not a copy). It writes nothing but LevelDB's own
// log and manifest files into the copy.

#include <bech32.h>
#include <bill.h>
#include <chainparams.h>
#include <coins.h>
#include <consensus/consensus.h>
#include <consensus/validation.h>
#include <consensus_ops.h>
#include <house.h>
#include <houserate.h>
#include <issued.h>
#include <mainchainaddress.h>
#include <note.h>
#include <policy/corepolicy.h>
#include <policy/policy.h>
#include <policy/withdrawalbundle.h>
#include <pool.h>
#include <settle.h>
#include <sidechain.h>
#include <sidedb_records.h>
#include <token.h>
#include <test/sidedb_test_access.h>
#include <test/test_bitcoin.h>
#include <txdb.h>
#include <units.h>
#include <util.h>
#include <utilstrencodings.h>
#include <validation.h>

#include <boost/test/unit_test.hpp>

#include <cmath>
#include <functional>
#include <iostream>
#include <set>

namespace {

/** Is a value of kind k stored as a units value (its bytes wrapped as a byte vector)? */
bool UnitsWrapped(const SideDBRecordKind& k)
{
    return k.chNamespace == SIDEDB_NS_UNITS && k.chPrefix != UNITS_BEST_BLOCK && k.chPrefix != UNITS_DB_VERSION &&
           k.chPrefix != UNITS_BLOCK_UNDO;
}

/** value as a side DB stores it under kind k. */
template <typename T>
std::string StoredAs(const SideDBRecordKind& k, const T& value)
{
    CDataStream ss(SER_DISK, CLIENT_VERSION);
    ss << value;
    if (!UnitsWrapped(k))
        return std::string(ss.begin(), ss.end());
    CDataStream ssWrapped(SER_DISK, CLIENT_VERSION);
    ssWrapped << std::vector<unsigned char>(ss.begin(), ss.end());
    return std::string(ssWrapped.begin(), ssWrapped.end());
}

std::vector<unsigned char> Bytes(size_t n)
{
    return std::vector<unsigned char>(n, 0x5a);
}

/** A withdrawal bundle record at its caps: a transaction of weight at most MAX_WITHDRAWAL_BUNDLE_WEIGHT, its data
 *  outputs in the network's format (fCUSF: the fee output alone; else the marker and the fee output) at their final
 *  size, then as many payouts of the shortest standard script as fit, each listed by id. */
SidechainWithdrawalBundle LargestBundle(bool fCUSF)
{
    SidechainWithdrawalBundle bundle;
    CMutableTransaction mtx;
    mtx.nVersion = 2;
    mtx.vin.resize(1);
    mtx.vin[0].scriptSig = CScript() << OP_0;
    if (fCUSF) {
        mtx.vout.emplace_back(0, EncodeWithdrawalFeesCUSF(MAX_MONEY));
    } else {
        mtx.vout.emplace_back(0, CScript() << OP_RETURN << ParseHex(HexStr(SIDECHAIN_WITHDRAWAL_BUNDLE_RETURN_DEST)));
        mtx.vout.emplace_back(0, EncodeWithdrawalFees(MAX_MONEY));
    }
    const CScript scriptShortest = CScript() << OP_1 << std::vector<unsigned char>(2, 0x51);
    for (;;) {
        mtx.vout.emplace_back(1000, scriptShortest);
        if (GetTransactionWeight(CTransaction(mtx)) > MAX_WITHDRAWAL_BUNDLE_WEIGHT) {
            mtx.vout.pop_back();
            break;
        }
        bundle.vWithdrawalID.push_back(uint256S(strprintf("%x", bundle.vWithdrawalID.size() + 1)));
    }
    bundle.tx = mtx;
    return bundle;
}

/** The longest address EncodeDestination gives: a version 1 witness program of 40 bytes under the longest HRP. */
std::string LongestAddress()
{
    std::vector<unsigned char> values{1};
    const std::vector<unsigned char> program(40, 0x33);
    ConvertBits<8, 5, true>(values, program.begin(), program.end());
    return bech32::EncodeM("fbkrt", values);
}

/** Each kind's value with every field at its rule cap (the row's pszFields), as stored; a fixed-width kind's any
 *  value. Keyed by the row's name. */
std::map<std::string, std::function<std::string(const SideDBRecordKind&)>> LargestRecords()
{
    typedef std::function<std::string(const SideDBRecordKind&)> Fn;
    std::map<std::string, Fn> map;
    map["sidechain W SidechainWithdrawal"] = [](const SideDBRecordKind& k) {
        SidechainWithdrawal w;
        w.strDestination = std::string(MAX_WITHDRAWAL_ADDRESS_BYTES, 'a');
        w.strRefundDestination = std::string(MAX_WITHDRAWAL_ADDRESS_BYTES, 'a');
        return StoredAs(k, w);
    };
    map["sidechain P SidechainWithdrawalBundle"] = [](const SideDBRecordKind& k) {
        const std::string strCUSF = StoredAs(k, LargestBundle(true)), strLegacy = StoredAs(k, LargestBundle(false));
        return strCUSF.size() > strLegacy.size() ? strCUSF : strLegacy;
    };
    map["sidechain D SidechainDeposit"] = [](const SideDBRecordKind& k) {
        // Padded to the block's non-witness bytes: the coinbase output that carries it can't be larger
        const size_t nWant = MAX_BLOCK_WEIGHT / WITNESS_SCALE_FACTOR;
        SidechainDeposit d;
        d.strDest = "a";
        d.dtx.vout.emplace_back(0, CScript());
        std::string str = StoredAs(k, d);
        for (int i = 0; i < 4 && str.size() != nWant; i++) {
            const size_t nPad = d.dtx.vout[0].scriptPubKey.size() + nWant - str.size();
            const std::vector<unsigned char> vchPad(nPad, 0x00);
            d.dtx.vout[0].scriptPubKey = CScript(vchPad.begin(), vchPad.end());
            str = StoredAs(k, d);
        }
        return str;
    };
    map["sidechain y shortfall total pair<int64,int64>"] = [](const SideDBRecordKind& k) {
        return StoredAs(k, std::pair<int64_t, int64_t>(1, 1));
    };
    map["asset G BitAsset"] = [](const SideDBRecordKind& k) {
        BitAsset a;
        a.strTicker = std::string(ASSET_TICKER_MAX, 'A');
        a.strHeadline = std::string(ASSET_HEADLINE_MAX, 'h');
        a.strController = LongestAddress();
        a.strOwner = LongestAddress();
        return StoredAs(k, a);
    };
    map["bill B CBill"] = [](const SideDBRecordKind& k) {
        // The bill chain's cap from the family switch: BILL_ENDORSE_MAX_LINKS (bill.h)
        const size_t nLinksAtCap = 46;
        CBill bill;
        bill.vchEncryptedBody = Bytes(MAX_BILL_BODY_BYTES);
        bill.vchDrawerPubKey = bill.vchAcceptorPubKey = bill.vchHolderPubKey = Bytes(33);
        for (size_t i = 0; i < nLinksAtCap; i++) {
            BillEndorsement e;
            e.vchFrom = e.vchTo = Bytes(33);
            e.vchSig = Bytes(71);
            bill.vEndorsement.push_back(e);
        }
        bill.nOwnerHouseID = bill.nRefHouseID = bill.nEscrowHouseID = 1;   // the newest layout
        bill.hclaimHouseID = uint256S("1");
        return StoredAs(k, bill);
    };
    map["house D CHouseHeader"] = [](const SideDBRecordKind& k) {
        CHouseHeader h;
        h.strClassID = std::string(MAX_HOUSE_CLASS_ID_BYTES, 'c');
        h.vchRedemptionDestPK = Bytes(33);
        for (size_t t = 0; t < MAX_CHARTER_TOKENS; t++)
            h.vAttestTokens.emplace_back(uint256S(strprintf("%x", t + 1)), t + 1);
        return StoredAs(k, h);
    };
    map["house Y CHouseMember"] = [](const SideDBRecordKind& k) { return StoredAs(k, CHouseMember()); };
    map["house T CTokenKeyset"] = [](const SideDBRecordKind& k) {
        CTokenKeyset ks;
        ks.vchPostingPubKey = Bytes(33);
        for (uint8_t n = 0; n <= MAX_TOKEN_AMOUNT_EXP; n++)
            ks.vKey.emplace_back(n, Bytes(33));
        return StoredAs(k, ks);
    };
    map["house I CTokenMark"] = [](const SideDBRecordKind& k) { return StoredAs(k, CTokenMark()); };
    map["house S CTokenMark"] = [](const SideDBRecordKind& k) { return StoredAs(k, CTokenMark()); };
    map["house L CTokenClaim"] = [](const SideDBRecordKind& k) {
        CTokenClaim c;
        c.vchPayoutScript = Bytes(MAX_TOKEN_PAYOUT_SCRIPT);
        c.vchRelayerScript = Bytes(MAX_TOKEN_RELAYER_SCRIPT);
        return StoredAs(k, c);
    };
    map["house Q CFailedClaim"] = [](const SideDBRecordKind& k) {
        CFailedClaim c;
        c.vchPayoutScript = Bytes(MAX_TOKEN_PAYOUT_SCRIPT);
        c.vchRelayerScript = Bytes(MAX_TOKEN_RELAYER_SCRIPT);
        return StoredAs(k, c);
    };
    map["pool P CPool"] = [](const SideDBRecordKind& k) { return StoredAs(k, CPool()); };
    map["units T CIssuedToken"] = [](const SideDBRecordKind& k) {
        CIssuedToken t;   // the OFFCHAIN backing form: a statement, no contract or address
        t.strTicker = std::string(ISSUED_TICKER_MAX, 'T');
        t.vchIssuerKey = t.vchFreezeKey = Bytes(33);
        t.strUpstream = std::string(ISSUED_UPSTREAM_MAX, 'u');
        t.strUnitName = std::string(ISSUED_UNIT_NAME_MAX, 'n');
        t.strBackingStatement = std::string(ISSUED_STATEMENT_MAX, 's');
        return StoredAs(k, t);
    };
    map["units R CIssuedBurn"] = [](const SideDBRecordKind& k) {
        CIssuedBurn b;
        b.vchDest = Bytes(ISSUED_BURN_REF_SIZE);
        return StoredAs(k, b);
    };
    map["units L CTokenPool"] = [](const SideDBRecordKind& k) { return StoredAs(k, CTokenPool()); };
    map["units c CChainClock"] = [](const SideDBRecordKind& k) { return StoredAs(k, CChainClock()); };
    map["units H CClockAt"] = [](const SideDBRecordKind& k) { return StoredAs(k, CClockAt()); };
    map["units M CShortfallLedger"] = [](const SideDBRecordKind& k) {
        CShortfallLedger led;
        for (uint64_t i = 0; i < SHORTFALL_LEDGER_MAX_ENTRIES; i++)
            led.vEntry.emplace_back((int64_t)i, 1);
        return StoredAs(k, led);
    };
    const Fn fnRate = [](const SideDBRecordKind& k) {
        CHouseRate r;
        for (uint32_t i = 0; i < DEMAND_PRICE_WINDOW_BLOCKS; i++)
            r.vEarlierPost.emplace_back(i + 1, 1);
        return StoredAs(k, r);
    };
    map["units o CHouseRate"] = fnRate;
    map["units U CHouseRate"] = fnRate;
    map["units d CRateDay"] = [](const SideDBRecordKind& k) { return StoredAs(k, CRateDay()); };
    map["units g CRateDay"] = [](const SideDBRecordKind& k) { return StoredAs(k, CRateDay()); };
    map["units K rate key bytes"] = [](const SideDBRecordKind& k) { return StoredAs(k, Bytes(33)); };
    map["units C CHouseCharter"] = [](const SideDBRecordKind& k) {
        CHouseCharter charter;
        for (size_t i = 0; i < MAX_CHARTER_TOKENS; i++) {
            CCharterToken t;
            t.vchContract = Bytes(32);   // NATIVE
            charter.vToken.push_back(t);
            charter.vRemoveActive.push_back(1);   // the trailer written
        }
        return StoredAs(k, charter);
    };
    map["units S CSwapRecord"] = [](const SideDBRecordKind& k) {
        CSwapRecord r;
        r.vchContract = r.vchEthAddress = Bytes(20);
        r.vchPayoutScript = Bytes(34);
        return StoredAs(k, r);
    };
    const auto fnVaultEntry = [] {
        CHouseVaultEntry e;
        e.vchAddress = Bytes(20);
        e.vchAddressSig = Bytes(MAX_HOUSE_VAULT_SIG);
        return e;
    };
    map["units e CHouseVault"] = [fnVaultEntry](const SideDBRecordKind& k) {
        CHouseVault v;
        for (size_t i = 0; i < MAX_HOUSE_VAULT_ENTRIES; i++)
            v.vEntry.push_back(fnVaultEntry());
        return StoredAs(k, v);
    };
    map["units x CHouseVaultRemoved"] = [fnVaultEntry](const SideDBRecordKind& k) {
        CHouseVaultRemoved r;
        r.entry = fnVaultEntry();
        return StoredAs(k, r);
    };
    return map;
}

/** What a pass over a side DB root found. */
struct SideDBCopyReport {
    std::map<std::string, uint64_t> mapCount;   // records per kind
    std::vector<std::string> vProblem;           // the first 200
    uint64_t nProblems = 0;
    uint64_t nCoins = 0;

    void Problem(const std::string& str)
    {
        nProblems++;
        if (vProblem.size() < 200)
            vProblem.push_back(str);
    }
    bool HasProblem(const std::string& strPart) const
    {
        for (const std::string& s : vProblem)
            if (s.find(strPart) != std::string::npos)
                return true;
        return false;
    }
};

template <typename T>
bool DecodeBytes(const std::string& str, size_t nOff, T& obj)
{
    if (nOff > str.size())
        return false;
    try {
        CDataStream ss(str.data() + nOff, str.data() + str.size(), SER_DISK, CLIENT_VERSION);
        ss >> obj;
    } catch (const std::ios_base::failure&) {
        return false;
    }
    return true;
}

/** A units record's value bytes (a UnitsValue is stored as a byte vector: a length, then the bytes). */
bool UnitsPayload(const std::string& strValue, std::string& strPayload)
{
    std::vector<unsigned char> v;
    if (!DecodeBytes(strValue, 0, v))
        return false;
    strPayload.assign(v.begin(), v.end());
    return true;
}

uint32_t BigEndian32(const std::string& str, size_t nOff)
{
    uint32_t n = 0;
    for (size_t i = 0; i < 4; i++)
        n = (n << 8) | (unsigned char)str[nOff + i];
    return n;
}

/** Every record in the shared side DB root decodes as its kind's type and round-trips, and the must-exist rules hold
 *  (readview_damaged.md §3a-2): the house partner record beside each house, the last-ID keys once house or bill 1
 *  exists, the hash indexes of houses and bills, the withdrawal row behind each unspent-index entry, the pending bundle
 *  the 'w' pointer names and each withdrawal row it lists, and the chain clock with a record at every height up to it
 *  once the units marker is past genesis. */
void CheckSideDBRoot(CDBWrapper& root, SideDBCopyReport& r)
{
    std::set<uint32_t> setHouse, setPartners, setBill;
    std::map<uint256, uint32_t> mapHouseHash, mapBillHash;               // 'E' and bill 'H'
    std::vector<std::pair<uint32_t, uint256>> vHouseHash, vBillHash;     // from the records
    bool fHouseLast = false, fBillLast = false;
    std::set<uint256> setWithdrawal, setUnspent;
    std::map<uint256, std::string> mapBundle;                            // 'P' key -> value
    uint256 hashLastBundle;
    bool fClock = false, fUnitsMarker = false;
    CChainClock clock;
    uint256 hashUnitsMarker;
    std::set<uint32_t> setClockAt;

    std::unique_ptr<CDBIterator> it(root.NewIterator());
    for (it->SeekToFirst(); it->Valid(); it->Next()) {
        std::string strKey, strValue;
        it->GetRawKeyValue(strKey, strValue);
        const char chNS = !strKey.empty() && strKey[0] >= SIDEDB_NS_SIDECHAIN && strKey[0] <= SIDEDB_NS_UNITS ? strKey[0] : 0;
        const size_t nOff = chNS ? 1 : 0;
        if (strKey.size() <= nOff) {
            r.Problem("an empty key in namespace " + std::to_string((int)chNS));
            continue;
        }
        const unsigned char chPrefix = strKey[nOff];
        const SideDBRecordKind* pKind = FindSideDBRecordKind(chNS, chPrefix);
        if (!pKind) {
            r.Problem(strprintf("no record kind for namespace %d prefix 0x%02x (key %s)", (int)chNS, chPrefix,
                                HexStr(strKey)));
            continue;
        }
        r.mapCount[pKind->pszName]++;
        std::string strWhy;
        if (!pKind->fnRoundTrip(strValue, strWhy)) {
            r.Problem(strprintf("%s, key %s: %s", pKind->pszName, HexStr(strKey), strWhy));
            continue;
        }
        const size_t nRest = nOff + 1;   // the key after its prefix
        if (chNS == 0 && chPrefix == 'u') {
            // A block undo record's chunk: of the record's key and an index; at chunk 0 the record, put together from
            // its chunks, decodes as a SideDBBlockUndo and round-trips
            if (strKey.size() != 1 + 32 + 4) {
                r.Problem("an undo record key of " + std::to_string(strKey.size()) + " bytes (not a chunk's)");
                continue;
            }
            if (strKey.compare(33, 4, std::string(4, '\0')) == 0) {
                uint256 hashBlock;
                memcpy(hashBlock.begin(), strKey.data() + 1, 32);
                std::string strRecord, strWhy;
                if (ReadSideDBUndoRecordBytes(root, hashBlock, strRecord, strWhy) != ReadResult::Found) {
                    r.Problem("the undo record of " + hashBlock.ToString() + " " + strWhy);
                    continue;
                }
                try {
                    CDataStream ss(strRecord.data(), strRecord.data() + strRecord.size(), SER_DISK, CLIENT_VERSION);
                    SideDBBlockUndo undo;
                    ss >> undo;
                    CDataStream ssAgain(SER_DISK, CLIENT_VERSION);
                    ssAgain << undo;
                    if (!ss.empty() || std::string(ssAgain.begin(), ssAgain.end()) != strRecord)
                        r.Problem("the undo record of " + hashBlock.ToString() + " doesn't round-trip");
                } catch (const std::ios_base::failure& e) {
                    r.Problem("the undo record of " + hashBlock.ToString() + " doesn't decode: " + e.what());
                }
            }
        }
        if (chNS == SIDEDB_NS_HOUSE) {
            uint32_t nID = 0;
            uint256 hash;
            if (chPrefix == 'D' && DecodeBytes(strKey, nRest, nID)) {
                setHouse.insert(nID);
                CHouse house;
                if (DecodeBytes(strValue, 0, house))
                    vHouseHash.emplace_back(nID, house.houseID);
            } else if (chPrefix == 'P') {
                // A partner record's chunk: of the record's key and an index; at chunk 0 the record, put together
                // from its chunks, decodes and round-trips
                if (strKey.size() != nRest + 4 + 4 || !DecodeBytes(strKey, nRest, nID)) {
                    r.Problem("a partner record key of " + std::to_string(strKey.size()) + " bytes (not a chunk's)");
                    continue;
                }
                if (strKey.compare(nRest + 4, 4, std::string(4, '\0')) == 0) {
                    std::string strRecord, strWhy;
                    if (ReadSideDBChunks(root, strKey.substr(0, nRest + 4), strRecord, strWhy) != ReadResult::Found) {
                        r.Problem("the partner record of house " + std::to_string(nID) + " " + strWhy);
                        continue;
                    }
                    if (!RoundTripHousePartners(strRecord, strWhy)) {
                        r.Problem("the partner record of house " + std::to_string(nID) + ": " + strWhy);
                        continue;
                    }
                    setPartners.insert(nID);
                }
            } else if (chPrefix == 'E' && DecodeBytes(strKey, nRest, hash) && DecodeBytes(strValue, 0, nID)) {
                mapHouseHash[hash] = nID;
            } else if (chPrefix == 'K') {
                fHouseLast = true;
            }
        } else if (chNS == SIDEDB_NS_BILL) {
            uint32_t nID = 0;
            uint256 hash;
            if (chPrefix == 'B' && DecodeBytes(strKey, nRest, nID)) {
                setBill.insert(nID);
                CBill bill;
                if (DecodeBytes(strValue, 0, bill))
                    vBillHash.emplace_back(nID, bill.billID);
            } else if (chPrefix == 'H' && DecodeBytes(strKey, nRest, hash) && DecodeBytes(strValue, 0, nID)) {
                mapBillHash[hash] = nID;
            } else if (chPrefix == 'J') {
                fBillLast = true;
            }
        } else if (chNS == SIDEDB_NS_SIDECHAIN) {
            uint256 id;
            if (chPrefix == 'W' && DecodeBytes(strKey, nRest, id))
                setWithdrawal.insert(id);
            else if (chPrefix == 'X' && strKey.size() >= nRest + 32 && DecodeBytes(strKey, strKey.size() - 32, id))
                setUnspent.insert(id);   // the unspent index: its key ends with the row's id
            else if (chPrefix == 'P' && DecodeBytes(strKey, nRest, id))
                mapBundle[id] = strValue;
            else if (chPrefix == 'w')
                DecodeBytes(strValue, 0, hashLastBundle);
        } else if (chNS == SIDEDB_NS_UNITS) {
            std::string strPayload;
            if (chPrefix == UNITS_CHAIN_CLOCK)
                fClock = UnitsPayload(strValue, strPayload) && DecodeBytes(strPayload, 0, clock);
            else if (chPrefix == UNITS_CLOCK_AT && strKey.size() == nRest + 4)
                setClockAt.insert(BigEndian32(strKey, nRest));
            else if (chPrefix == UNITS_BEST_BLOCK)
                fUnitsMarker = DecodeBytes(strValue, 0, hashUnitsMarker);
        }
    }

    for (uint32_t nID : setHouse)
        if (!setPartners.count(nID))
            r.Problem(strprintf("house %u has no partner record (P)", nID));
    for (const auto& p : vHouseHash) {
        const auto itHash = mapHouseHash.find(p.second);
        if (itHash == mapHouseHash.end() || itHash->second != p.first)
            r.Problem(strprintf("house %u: its hash index (E) doesn't name it", p.first));
    }
    if (setHouse.count(1) && !fHouseLast)
        r.Problem("house 1 exists but the last house id (K) is missing");
    for (const auto& p : vBillHash) {
        const auto itHash = mapBillHash.find(p.second);
        if (itHash == mapBillHash.end() || itHash->second != p.first)
            r.Problem(strprintf("bill %u: its hash index (H) doesn't name it", p.first));
    }
    if (setBill.count(1) && !fBillLast)
        r.Problem("bill 1 exists but the last bill id (J) is missing");
    for (const uint256& id : setUnspent)
        if (!setWithdrawal.count(id))
            r.Problem("the unspent-withdrawal index (X) names a missing withdrawal row: " + id.ToString());
    if (!hashLastBundle.IsNull()) {
        const auto itBundle = mapBundle.find(hashLastBundle);
        SidechainWithdrawalBundle bundle;
        if (itBundle == mapBundle.end() || !DecodeBytes(itBundle->second, 0, bundle)) {
            r.Problem("the last-bundle pointer (w) names a missing bundle: " + hashLastBundle.ToString());
        } else {
            for (const uint256& id : bundle.vWithdrawalID)
                if (!setWithdrawal.count(id))
                    r.Problem("the pending bundle lists a missing withdrawal row: " + id.ToString());
        }
    }
    if (fUnitsMarker && !hashUnitsMarker.IsNull() && hashUnitsMarker != Params().GenesisBlock().GetHash()) {
        if (!fClock) {
            r.Problem("the units marker is past genesis but the chain clock (c) is missing");
        } else {
            for (uint32_t h = 1; h <= clock.nHeight; h++)
                if (!setClockAt.count(h))
                    r.Problem(strprintf("the clock record of height %u (H) is missing (chain clock at %u)", h,
                                        clock.nHeight));
        }
    }
}

/** Every coin in a chainstate decodes (DR-CORE: from step 3 a coin that won't decode stops the node). */
void CheckCoins(CDBWrapper& chainstate, SideDBCopyReport& r)
{
    std::unique_ptr<CDBIterator> it(chainstate.NewIterator());
    for (it->SeekToFirst(); it->Valid(); it->Next()) {
        std::pair<char, uint256> key;
        if (!it->GetKey(key) || key.first != 'C')
            continue;
        Coin coin;
        if (!it->GetValue(coin)) {
            std::string strKey, strValue;
            it->GetRawKeyValue(strKey, strValue);
            r.Problem("a coin that doesn't decode, key " + HexStr(strKey));
            continue;
        }
        r.nCoins++;
    }
}

void PrintReport(const SideDBCopyReport& r)
{
    uint64_t nRecords = 0;
    for (const auto& p : r.mapCount)
        nRecords += p.second;
    std::cout << strprintf("sidedb copy check: %u records in %u kinds, %u coins, %u problems\n", nRecords,
                           r.mapCount.size(), r.nCoins, r.nProblems);
    for (const auto& p : r.mapCount)
        std::cout << strprintf("  %s: %u\n", p.first, p.second);
    for (const std::string& s : r.vProblem)
        std::cout << "  PROBLEM: " << s << "\n";
}

/** A units record's stored form: the value's bytes as a UnitsValue (CUnitsView::Put). */
template <typename T>
UnitsValue AsUnitsValue(const T& obj)
{
    CDataStream ss(SER_DISK, CLIENT_VERSION);
    ss << obj;
    return UnitsValue(ss.begin(), ss.end());
}

/** A value whose bytes are written as they are (a damaged record). */
struct RawBytes {
    std::string str;
    template <typename Stream>
    void Serialize(Stream& s) const { s.write(str.data(), str.size()); }
};

} // namespace

BOOST_FIXTURE_TEST_SUITE(sidedb_records_tests, BasicTestingSetup)

// The table: every units prefix units.h names has its one type, and a units read at another type is caught.
BOOST_AUTO_TEST_CASE(units_key_types_are_checked)
{
    for (unsigned char ch : {UNITS_BEST_BLOCK, UNITS_DB_VERSION, UNITS_BLOCK_UNDO, UNITS_ISSUED_TOKEN, UNITS_ISSUED_FROZEN,
                             UNITS_ISSUED_BURN, UNITS_TOKEN_POOL, UNITS_DEMANDED, UNITS_CHAIN_CLOCK, UNITS_CLOCK_AT,
                             UNITS_SHORTFALL, UNITS_DEMAND_BID, UNITS_HOUSE_RATE, UNITS_RATE_DAY, UNITS_RATE_KEY,
                             UNITS_CHARTER, UNITS_SWAP, UNITS_RATE_KEY_SEQ, UNITS_RATE_POST_SEQ, UNITS_CHARTER_SEQ,
                             UNITS_SWAP_PENDING, UNITS_HOUSE_RATE_USD, UNITS_RATE_DAY_USD, UNITS_HOUSE_VAULT,
                             UNITS_HOUSE_VAULT_SEQ, UNITS_HOUSE_VAULT_REMOVED, UNITS_DEMAND_BID_USD}) {
        BOOST_CHECK_MESSAGE(UnitsValueTypeOf(ch) != nullptr, strprintf("units prefix 0x%02x has no type", ch));
        BOOST_CHECK_MESSAGE(FindSideDBRecordKind(SIDEDB_NS_UNITS, ch) != nullptr,
                            strprintf("units prefix 0x%02x has no record kind", ch));
    }
    BOOST_CHECK(UnitsValueTypeOf('!') == nullptr);
    BOOST_REQUIRE(g_fnUnitsTypeHook != nullptr);   // the fixture checks every typed read and write
    std::vector<std::string> vSeen;
    UnitsTypeMismatchesTake(vSeen);
    BOOST_CHECK(vSeen.empty());
    CUnitsView units(nullptr);
    units.Put(IssuedFrozenKey(uint256S("01"), 0), (uint64_t)5);
    uint32_t nWrong = 0;
    BOOST_CHECK(units.Get(IssuedFrozenKey(uint256S("01"), 0), nWrong));   // the bytes happen to decode
    BOOST_REQUIRE(UnitsTypeMismatchesTake(vSeen));
    BOOST_CHECK_EQUAL(vSeen.size(), 1U);
}

// The pass over a copy, on a side DB root built here: a house with its partner record and last id, a bill with its
// hash index and last id, and a units block with the chain clock at height 3 and a clock record at each height up to
// it. Then one record of each kind of problem damaged or removed.
// The record kinds' table's own rows: each kind's charge is given; a chunked kind's largest value is one chunk; a kind
// stored whole has an exemption exactly when its largest value is over a chunk; a fixed-width kind's largest is its
// value's size as stored (a units value wrapped as a byte vector, one length byte more).
BOOST_AUTO_TEST_CASE(record_kinds_table_rows)
{
    const auto fnStored = [](const SideDBRecordKind& k, size_t nBytes) { return nBytes + (UnitsWrapped(k) ? 1 : 0); };
    for (const SideDBRecordKind& k : SideDBRecordKinds()) {
        const std::string strName = k.pszName;
        BOOST_CHECK_MESSAGE(k.pszCharge && *k.pszCharge, strName + ": no charge given");
        if (k.fChunked)
            BOOST_CHECK_MESSAGE(k.nMaxBytes == SIDEDB_CHUNK_BYTES && !k.pszExempt, strName + ": a chunked kind's row");
        else
            BOOST_CHECK_MESSAGE((k.nMaxBytes > SIDEDB_CHUNK_BYTES) == (k.pszExempt != nullptr && *k.pszExempt),
                                strName + ": an exemption exactly when stored whole over a chunk");
        if (*k.pType == typeid(uint256))
            BOOST_CHECK_MESSAGE(k.nMaxBytes == fnStored(k, 32), strName);
        else if (*k.pType == typeid(uint32_t))
            BOOST_CHECK_MESSAGE(k.nMaxBytes == fnStored(k, 4), strName);
        else if (*k.pType == typeid(uint64_t) || *k.pType == typeid(CAmount))
            BOOST_CHECK_MESSAGE(k.nMaxBytes == fnStored(k, 8), strName);
        else if (*k.pType == typeid(uint8_t))
            BOOST_CHECK_MESSAGE(k.nMaxBytes == fnStored(k, 1), strName);
    }
}

// Each kind a block's commit, a disconnect or a start-up writer writes, stored whole and not a fixed-width number: its
// value with every field at its rule cap (the row's pszFields) is the row's largest, as stored, and reads back. A kind
// none of them writes gives why in its fields; a chunked kind's fields are its chunk's bytes. The withdrawal bundle at
// its caps is the larger of the two formats; the shortest standard script is a version 1 witness program of 2 bytes.
BOOST_AUTO_TEST_CASE(record_kinds_largest_records)
{
    const std::map<std::string, std::function<std::string(const SideDBRecordKind&)>> mapLargest = LargestRecords();
    std::set<std::string> setBuilt;
    for (const SideDBRecordKind& k : SideDBRecordKinds()) {
        const std::string strName = k.pszName;
        BOOST_CHECK_MESSAGE(k.pszFields && *k.pszFields, strName + ": no fields given");
        if (!k.pszFields)
            continue;
        const std::string strFields = k.pszFields;
        if (k.nMaxBytes == 0) {
            BOOST_CHECK_MESSAGE(strFields.compare(0, 6, "none: ") == 0, strName + ": a kind none writes: " + strFields);
            continue;
        }
        if (k.fChunked) {
            BOOST_CHECK_MESSAGE(strFields.compare(0, 9, "strBytes:") == 0, strName + ": a chunk's fields: " + strFields);
            continue;
        }
        if (*k.pType == typeid(uint256) || *k.pType == typeid(uint32_t) || *k.pType == typeid(uint64_t) ||
                *k.pType == typeid(CAmount) || *k.pType == typeid(uint8_t))
            continue;   // record_kinds_table_rows
        const auto it = mapLargest.find(strName);
        if (it == mapLargest.end()) {
            BOOST_ERROR(strName + ": no record at its caps built");
            continue;
        }
        setBuilt.insert(strName);
        const std::string strValue = it->second(k);
        BOOST_CHECK_MESSAGE(strValue.size() == k.nMaxBytes, strprintf("%s: %u bytes with every field at its cap, the "
                                                                      "row's largest %u", strName, strValue.size(),
                                                                      k.nMaxBytes));
        std::string strWhy;
        BOOST_CHECK_MESSAGE(k.fnRoundTrip(strValue, strWhy), strName + ": " + strWhy);
    }
    for (const auto& kv : mapLargest)
        BOOST_CHECK_MESSAGE(setBuilt.count(kv.first), kv.first + ": built, but no such row");

    // The bounds the rows cite
    BOOST_CHECK_EQUAL(LongestAddress().size(), 77U);
    txnouttype which;
    std::string strReason;
    BOOST_CHECK(CoreIsStandard(CScript() << OP_1 << std::vector<unsigned char>(2, 0x51), which, strReason));
    BOOST_CHECK_EQUAL(LargestBundle(true).vWithdrawalID.size(), 955U);
    BOOST_CHECK_EQUAL(LargestBundle(false).vWithdrawalID.size(), 955U);
    BOOST_CHECK_EQUAL(::GetSerializeSize(LargestBundle(false).tx, SER_DISK, CLIENT_VERSION),
                      MAX_WITHDRAWAL_BUNDLE_WEIGHT / WITNESS_SCALE_FACTOR);
}

// The check -checkstages makes of each side DB write (SideDBWritesOffTable): writes on the table give no line; a key of
// no kind, a chunk over SIDEDB_CHUNK_BYTES, and a value over its kind's largest each give one; erases aren't checked.
// On the node's side DB a block's commit is checked (each line kept for SideDBWritesOffTableTake), another DB's isn't.
BOOST_FIXTURE_TEST_CASE(record_kinds_check_each_write, TestingSetup)
{
    CDBWrapper root(fs::path("sidedb-kinds-test"), 1 << 20, true /* fMemory */);
    const auto fnKey = [](char chNS, unsigned char chPrefix) {
        std::string str;
        if (chNS)
            str.push_back(chNS);
        str.push_back((char)chPrefix);
        return str + std::string("\x00\x00\x00\x01", 4);
    };
    const auto fnLines = [&](const std::vector<std::pair<std::string, size_t>>& vWrite) {
        CDBBatch batch(root);
        for (const std::pair<std::string, size_t>& w : vWrite)
            batch.WriteSerialized(w.first, std::string(w.second, '\x22'));
        batch.EraseSerialized(fnKey(SIDEDB_NS_HOUSE, '!'));
        return SideDBWritesOffTable(batch);
    };
    const SideDBRecordKind* pLedger = FindSideDBRecordKind(SIDEDB_NS_UNITS, UNITS_SHORTFALL);
    const SideDBRecordKind* pHouse = FindSideDBRecordKind(SIDEDB_NS_HOUSE, 'D');
    BOOST_REQUIRE(pLedger && pLedger->pszExempt && pHouse && !pHouse->pszExempt);
    const std::string strChunk = fnKey(SIDEDB_NS_HOUSE, 'P') + std::string(4, '\0');
    BOOST_CHECK(fnLines({{fnKey(SIDEDB_NS_HOUSE, 'Y'), 8}, {strChunk, SIDEDB_CHUNK_BYTES},
                         {fnKey(SIDEDB_NS_UNITS, UNITS_SHORTFALL), pLedger->nMaxBytes},
                         {fnKey(SIDEDB_NS_HOUSE, 'D'), pHouse->nMaxBytes}, {std::string("Z"), 32}}).empty());
    const auto fnOne = [&](const std::string& strKey, size_t nBytes, const std::string& strWant) {
        const std::vector<std::string> v = fnLines({{strKey, nBytes}});
        BOOST_CHECK_MESSAGE(v.size() == 1 && v[0].find(strWant) != std::string::npos,
                            HexStr(strKey) + ": " + (v.empty() ? std::string("no line") : v[0]));
    };
    fnOne(fnKey(SIDEDB_NS_HOUSE, '!'), 8, "no record kind");
    fnOne(fnKey(0, '!'), 8, "no record kind");
    fnOne(strChunk, SIDEDB_CHUNK_BYTES + 1, "over the kind's largest");
    fnOne(fnKey(SIDEDB_NS_UNITS, UNITS_SHORTFALL), pLedger->nMaxBytes + 1, "over the kind's largest");
    fnOne(fnKey(SIDEDB_NS_HOUSE, 'D'), pHouse->nMaxBytes + 1, "over the kind's largest");
    BOOST_CHECK_EQUAL(fnLines({{fnKey(SIDEDB_NS_HOUSE, '!'), 1}, {fnKey(SIDEDB_NS_POOL, '!'), 1}}).size(), 2U);

    // Through a block's commit: on the node's side DB, kept; on another DB, not checked
    LOCK(cs_main);
    std::vector<std::string> vLines;
    for (CDBWrapper* pdb : {&root, psidedbroot.get()}) {
        UndoRecordingBatch batch(*pdb);
        batch.WriteSerialized(fnKey(SIDEDB_NS_HOUSE, '!'), std::string(8, '\x22'));
        BOOST_REQUIRE(CommitSharedSideDBBatch(batch, *pdb, {}, {}, uint256S("0x0b"), nullptr));
        const uint64_t n = SideDBWritesOffTableTake(vLines);
        BOOST_CHECK_EQUAL(n, pdb == &root ? 0U : 1U);
    }
    BOOST_CHECK(vLines.size() == 1 && vLines[0].find("no record kind") != std::string::npos);

    // The batch's bytes against the bound for the block's walk units and weight (SideDBBatchBoundScope): a batch over
    // it is kept as a line, one within it isn't, and with the scope off nothing is checked
    const SideDBRecordKind* pBill = FindSideDBRecordKind(SIDEDB_NS_BILL, 'B');
    BOOST_REQUIRE(pBill);
    const auto fnBoundLines = [&](bool fOn, uint64_t nWalkUnits) {
        const SideDBBatchBoundScope bound(fOn, nWalkUnits, 0);
        UndoRecordingBatch batch(*psidedbroot);
        for (uint32_t i = 0; i < 256; i++) {   // past every block's fixed bytes
            std::string strKey = fnKey(SIDEDB_NS_BILL, 'B');
            strKey[strKey.size() - 1] = (char)i;
            batch.WriteSerialized(strKey, std::string(pBill->nMaxBytes, '\x22'));
        }
        BOOST_REQUIRE(CommitSharedSideDBBatch(batch, *psidedbroot, {}, {}, uint256S("0x0c"), nullptr));
        std::vector<std::string> v;
        SideDBWritesOffTableTake(v);
        return v;
    };
    const std::vector<std::string> vOver = fnBoundLines(true, 0);
    BOOST_CHECK(vOver.size() == 1 && vOver[0].find("over the bytes column's") != std::string::npos);
    BOOST_CHECK(fnBoundLines(true, MAX_BLOCK_WALK_UNITS).empty());
    BOOST_CHECK(fnBoundLines(false, 0).empty());
}

BOOST_AUTO_TEST_CASE(sidedb_copy_check_finds_damage)
{
    CDBWrapper root(fs::path("sidedb-copy-test"), 1 << 20, true /* fMemory */);
    HouseDB house(root);
    BillDB bill(root);
    CUnitsDB units(root);
    {
        CHouse h;
        h.nHouseID = 1;
        h.houseID = uint256S("a1");
        HousePartner partner;
        partner.amountPledge = 1000;
        h.vPartner.Add(partner);
        BOOST_REQUIRE(SideDBTestAccess::WriteHouse(house, h));
        BOOST_REQUIRE(SideDBTestAccess::WriteLastHouseID(house, 1));
        CBill b;
        b.nBillID = 1;
        b.billID = uint256S("b1");
        BOOST_REQUIRE(SideDBTestAccess::WriteBills(bill, {b}));
        BOOST_REQUIRE(SideDBTestAccess::WriteLastBillID(bill, 1));
        CUnitsView view(&units);
        CChainClock clock;
        clock.nHeight = 3;
        for (uint32_t nHeight = 1; nHeight <= 3; nHeight++)
            view.Put(ClockAtKey(nHeight), CClockAt());
        view.Put(ChainClockKey(), clock);
        std::map<UnitsKey, UnitsSlot> mapChange, mapBefore;
        view.GetChanges(mapChange, mapBefore);
        BOOST_REQUIRE(SideDBTestAccess::WriteBlock(units, mapChange, mapBefore, uint256S("c3")));   // the marker
    }
    {
        SideDBCopyReport r;
        CheckSideDBRoot(root, r);
        PrintReport(r);
        BOOST_CHECK_EQUAL(r.nProblems, 0U);
        BOOST_CHECK_EQUAL(r.mapCount["units H CClockAt"], 3U);
        BOOST_CHECK_EQUAL(r.mapCount["units c CChainClock"], 1U);
        BOOST_CHECK_EQUAL(r.mapCount["units Z marker uint256"], 1U);
        BOOST_CHECK_EQUAL(r.mapCount["house D CHouseHeader"], 1U);
        BOOST_CHECK_EQUAL(r.mapCount["house P partners SideDBChunk"], 1U);
        BOOST_CHECK_EQUAL(r.mapCount["bill B CBill"], 1U);
        BOOST_CHECK_EQUAL(r.mapCount["bill H id uint32"], 1U);
    }
    // A record overwritten by bytes that don't decode, the partner record and the last bill id removed, a key of a
    // prefix no code writes.
    BOOST_REQUIRE(SideDBTestAccess::Write(units, ChainClockKey(), RawBytes{std::string("\x01", 1)}));
    BOOST_REQUIRE(SideDBTestAccess::ErasePartners(house, 1));
    BOOST_REQUIRE(SideDBTestAccess::Erase(bill, 'J'));
    BOOST_REQUIRE(SideDBTestAccess::Write(house, std::make_pair('!', (uint32_t)1), (uint8_t)1));
    SideDBCopyReport r;
    CheckSideDBRoot(root, r);
    PrintReport(r);
    BOOST_CHECK(r.HasProblem("units c CChainClock"));
    BOOST_CHECK(r.HasProblem("the chain clock (c) is missing"));   // undecodable counts as missing for the rules
    BOOST_CHECK(r.HasProblem("house 1 has no partner record"));
    BOOST_CHECK(r.HasProblem("bill 1 exists but the last bill id (J) is missing"));
    BOOST_CHECK(r.HasProblem("no record kind for namespace 4 prefix 0x21"));
    BOOST_CHECK_EQUAL(r.nProblems, 5U);
    // The clock record rule, with 'c' readable again.
    CChainClock clock;
    clock.nHeight = 3;
    BOOST_REQUIRE(SideDBTestAccess::Write(units, ChainClockKey(), AsUnitsValue(clock)));
    BOOST_REQUIRE(SideDBTestAccess::Erase(units, ClockAtKey(2)));
    SideDBCopyReport r2;
    CheckSideDBRoot(root, r2);
    BOOST_CHECK(r2.HasProblem("the clock record of height 2 (H) is missing"));
}

// The coins check: a chainstate's coins decode; one that doesn't is a problem.
BOOST_AUTO_TEST_CASE(sidedb_copy_check_coins)
{
    CDBWrapper chainstate(fs::path("coins-copy-test"), 1 << 20, true /* fMemory */, false, true /* obfuscate */);
    Coin coin(CTxOut(1000, CScript() << OP_TRUE), 7, false, false, false, uint256());
    BOOST_REQUIRE(chainstate.Write(std::make_pair('C', uint256S("c1")), coin));
    BOOST_REQUIRE(chainstate.Write(std::make_pair('B', uint256S("c2")), uint256S("c3")));   // not a coin: not read
    SideDBCopyReport r;
    CheckCoins(chainstate, r);
    BOOST_CHECK_EQUAL(r.nCoins, 1U);
    BOOST_CHECK_EQUAL(r.nProblems, 0U);
    BOOST_REQUIRE(chainstate.Write(std::make_pair('C', uint256S("c4")), RawBytes{std::string("\xff", 1)}));
    SideDBCopyReport r2;
    CheckCoins(chainstate, r2);
    BOOST_CHECK_EQUAL(r2.nCoins, 1U);
    BOOST_CHECK_EQUAL(r2.nProblems, 1U);
}

// The pass over a live node's copy (readview_damaged.md §5 step 3-pre). Off unless run by name with FB_SIDEDB_COPY.
BOOST_AUTO_TEST_CASE(sidedb_copy_check, *boost::unit_test::disabled())
{
    const char* pszDir = getenv("FB_SIDEDB_COPY");
    if (!pszDir || !*pszDir) {   // Boost runs a disabled case when its suite is named: not a failure then
        std::cout << "sidedb copy check: skipped (set FB_SIDEDB_COPY to a stopped node's datadir copy)\n";
        return;
    }
    const fs::path dir(pszDir);
    BOOST_REQUIRE_MESSAGE(!fs::exists(dir / ".lock") && !fs::exists(dir / "freebankd.pid"),
                          "refused: " + dir.string() + " is a node's datadir, not a copy");
    BOOST_REQUIRE_MESSAGE(fs::is_directory(dir / "blocks" / "sidedb"), "no blocks/sidedb in " + dir.string());
    SideDBCopyReport r;
    {
        CDBWrapper root(dir / "blocks" / "sidedb", 64 << 20, false, false, false);
        CheckSideDBRoot(root, r);
    }
    if (fs::is_directory(dir / "chainstate")) {
        CDBWrapper chainstate(dir / "chainstate", 64 << 20, false, false, true);
        CheckCoins(chainstate, r);
    } else {
        std::cout << "sidedb copy check: no chainstate in the copy, coins not checked\n";
    }
    PrintReport(r);
    BOOST_CHECK_EQUAL(r.nProblems, 0U);
}

// ---- The bytes column: the most bytes a block's side-DB batch holds per walk unit or weight unit ----

namespace {

/** A record a writer puts in the block's batch. */
enum class BbHow { NEW, REWRITE, ERASE, GROW };
/** What BbWrite and the figures built on it count: a block's side-DB batch bytes (the bytes column), those bytes with
 *  SIDEDB_MEMTABLE_ENTRY_BYTES for each memtable entry they make, or the entries alone, in thousandths
 *  (block_memtable_growth_bound). */
enum class BbCount { BYTES, BOUND, MILLI_ENTRIES };
BbCount g_bbCount = BbCount::BYTES;
/** Counts BbWrite and the figures in c while it lives. */
struct BbCountScope {
    explicit BbCountScope(BbCount c) { g_bbCount = c; }
    ~BbCountScope() { g_bbCount = BbCount::BYTES; }
};
/** One key's write in a block's batch (SideDBWriteBatchBytes) as g_bbCount counts it: its entry, and its share of the
 *  undo record's chunk entries (each chunk written, and erased when a later block prunes it). */
uint64_t BbWrite(size_t nKey, int64_t nValue, int64_t nBefore)
{
    const uint64_t nBytes = SideDBWriteBatchBytes(nKey, nValue, nBefore);
    const uint64_t nUndo = GetSizeOfCompactSize(nKey) + nKey + 1 +
                           (nBefore < 0 ? 0 : GetSizeOfCompactSize((uint64_t)nBefore) + (uint64_t)nBefore);
    switch (g_bbCount) {
    case BbCount::BYTES: return nBytes;
    case BbCount::BOUND:
        return nBytes + SIDEDB_MEMTABLE_ENTRY_BYTES +
               (2 * SIDEDB_MEMTABLE_ENTRY_BYTES * nUndo + SIDEDB_CHUNK_BYTES - 1) / SIDEDB_CHUNK_BYTES;
    case BbCount::MILLI_ENTRIES: return 1000 + (2000 * nUndo + SIDEDB_CHUNK_BYTES - 1) / SIDEDB_CHUNK_BYTES;
    }
    return nBytes;
}
/** n entries a figure counts past its BbWrite ones, at nBytes, as g_bbCount counts them. */
uint64_t BbOthers(uint64_t nBytes, uint64_t n)
{
    switch (g_bbCount) {
    case BbCount::BYTES: return nBytes;
    case BbCount::BOUND: return nBytes + n * SIDEDB_MEMTABLE_ENTRY_BYTES;
    case BbCount::MILLI_ENTRIES: return 1000 * n;
    }
    return nBytes;
}

struct BbRec {
    char chNS;
    unsigned char chPrefix;
    size_t nKey;        // the key's bytes as stored, the namespace byte included
    BbHow how;          // GROW: a record the store charges rewrite, grown by nValue bytes past its block-start size
    uint32_t nCount;    // the records one op writes (nItemBytes 0), or the records one item writes
    uint32_t nItemBytes;   // an item's payload bytes: one record set an item past the row's fixed bytes (0: none)
    size_t nValue;      // the value's bytes as stored (0: the kind's largest)
};

const SideDBRecordKind& BbKind(char chNS, unsigned char chPrefix)
{
    const SideDBRecordKind* p = FindSideDBRecordKind(chNS, chPrefix);
    BOOST_REQUIRE_MESSAGE(p, strprintf("no record kind 0x%02x '%c'", (unsigned)(unsigned char)chNS, chPrefix));
    return *p;
}

uint64_t BbRecBytes(const BbRec& r)
{
    const SideDBRecordKind& k = BbKind(r.chNS, r.chPrefix);
    const int64_t nValue = r.nValue ? (int64_t)r.nValue : (int64_t)k.nMaxBytes;
    switch (r.how) {
    case BbHow::NEW: return BbWrite(r.nKey, nValue, -1);
    case BbHow::REWRITE: return BbWrite(r.nKey, nValue, nValue);
    case BbHow::ERASE: return BbWrite(r.nKey, -1, nValue);
    case BbHow::GROW: return BbOthers((uint64_t)nValue + 2, 0);   // the written value only (its length may take two
                                                                  // bytes more), in an entry counted already
    }
    return 0;
}

const char NS_H = SIDEDB_NS_HOUSE, NS_U = SIDEDB_NS_UNITS, NS_B = SIDEDB_NS_BILL, NS_S = SIDEDB_NS_SIDECHAIN,
           NS_P = SIDEDB_NS_POOL;
// Keys as stored: a house id key (the namespace, a prefix byte and 4 bytes), a 32-byte hash key, a house id and a key
// id, hash, point (with its length byte) or outpoint (at most 42), a house id with a list byte and an outpoint, a house
// id and an 8-byte sequence, the namespace and a prefix byte alone
const size_t K_ID = 6, K_HASH = 34, K_PUB = 48, K_OUT = 43, K_SEQ = 14, K_PREFIX = 2;
// The unspent index's keys (sidechain.h): a user withdrawal's (its class, fee and id; a refused row's is shorter) and a
// deposit refund's (its class, sentinel text and id)
const size_t K_UNSPENT_USER = 2 + 1 + 8 + 32, K_UNSPENT_REFUND = 2 + 1 + 17 + 32;

/** The house header group a block writes once for each house it changes: 'D' and the id and class indexes
 *  (HouseDB::WriteHouseHeaderRecords), each over its value before the block. */
const std::vector<BbRec> BB_HEADER = {{NS_H, 'D', K_ID, BbHow::REWRITE, 1, 0, 0},
                                      {NS_H, 'E', K_HASH, BbHow::REWRITE, 1, 0, 0},
                                      {NS_H, 'G', 3 + MAX_HOUSE_CLASS_ID_BYTES, BbHow::REWRITE, 1, 0, 0}};

/** What each live op writes past the stores' block-start rewrites (the shortfall ledger, the partner record and a
 *  bill's record, which their own charges pay), past its houses' header groups (apply bit APPLY_HOUSE_SET or
 *  APPLY_HOUSE_NEW, and a settlement: one group a house it names, written once a block, here charged to the op that
 *  names the house first), and past what its row's escrow bits and tranche units give (BbRowRecs). The class sweep in
 *  the hand-over gives each entry's write sites. */
struct BbOp {
    const char* pszFamily;
    const char* pszOp;
    std::vector<BbRec> vRec;
};

std::vector<BbOp> BbOps()
{
    const BbRec HEADER_D = {NS_H, 'D', K_ID, BbHow::REWRITE, 1, 0, 0};             // a house it doesn't name
    const BbRec HEADER_E = {NS_H, 'E', K_HASH, BbHow::REWRITE, 1, 0, 0};
    const BbRec HEADER_G = {NS_H, 'G', 3 + MAX_HOUSE_CLASS_ID_BYTES, BbHow::REWRITE, 1, 0, 0};
    const BbRec ENDORSEMENT = {NS_B, 'B', 0, BbHow::GROW, 1, 0, 1 + 34 + 34 + 72 + 8};   // a link the bill gains
    const BbRec SWAP = {NS_U, UNITS_SWAP, K_HASH, BbHow::REWRITE, 1, 0, 0};
    const BbRec PENDING = {NS_U, UNITS_SWAP_PENDING, K_ID, BbHow::REWRITE, 1, 0, 0};
    const BbRec BIDS[] = {{NS_U, UNITS_DEMAND_BID, K_SEQ, BbHow::REWRITE, 1, 0, 0},
                          {NS_U, UNITS_DEMAND_BID_USD, K_SEQ, BbHow::REWRITE, 1, 0, 0}};
    const BbRec TOKEN = {NS_U, UNITS_ISSUED_TOKEN, K_HASH, BbHow::REWRITE, 1, 0, 0};
    const BbRec TOKEN_POOL = {NS_U, UNITS_TOKEN_POOL, K_HASH, BbHow::REWRITE, 1, 0, 0};
    const BbRec POOL = {NS_P, 'P', K_ID, BbHow::REWRITE, 1, 0, 0};
    return {
        {"bill", "ISSUE", {{NS_B, 'H', K_HASH, BbHow::NEW, 1, 0, 0}, {NS_B, 'J', K_PREFIX, BbHow::REWRITE, 1, 0, 0}}},
        {"bill", "ENDORSE", {ENDORSEMENT}},
        {"bill", "RETIRE", {}},
        {"bill", "CLAIM", {}},
        {"bill", "DISCOUNT", {ENDORSEMENT}},
        {"bill", "RECOURSE", {}},
        {"bill", "HRETIRE", {}},
        {"bill", "HCLAIM", {}},
        {"bill", "HRETIRE_NOTES", {}},
        {"bill", "HRETIRE_ESCROW", {}},
        {"bill", "HCLAIM_ESCROW", {}},
        {"bill", "TITLE_RELEASE", {}},
        // REGISTER: the new house's header group, its partner record (its bytes at each count of founding partners in
        // BbClasses, a partner each 34 payload bytes at most) and the last id
        {"house", "REGISTER", {{NS_H, 'D', K_ID, BbHow::NEW, 1, 0, 0}, {NS_H, 'E', K_HASH, BbHow::NEW, 1, 0, 0},
                               {NS_H, 'G', 3 + MAX_HOUSE_CLASS_ID_BYTES, BbHow::NEW, 1, 0, 0},
                               {NS_H, 'K', K_PREFIX, BbHow::REWRITE, 1, 0, 0},
                               {NS_H, 'P', 10, BbHow::GROW, 1, 34, HOUSE_PARTNERS_PARTNER_BYTES + 41}}},
        {"house", "REGISTER_MO", {{NS_H, 'D', K_ID, BbHow::NEW, 1, 0, 0}, {NS_H, 'E', K_HASH, BbHow::NEW, 1, 0, 0},
                                  {NS_H, 'G', 3 + MAX_HOUSE_CLASS_ID_BYTES, BbHow::NEW, 1, 0, 0},
                                  {NS_H, 'K', K_PREFIX, BbHow::REWRITE, 1, 0, 0},
                                  {NS_H, 'P', 10, BbHow::GROW, 1, 34, HOUSE_PARTNERS_PARTNER_BYTES + 41}}},
        {"house", "TOPUP", {{NS_H, 'P', 10, BbHow::GROW, 1, 0, HOUSE_PARTNERS_PLEDGE_BYTES}}},
        {"house", "ADMIT",
         {{NS_H, 'P', 10, BbHow::GROW, 1, 0, HOUSE_PARTNERS_PARTNER_BYTES + HOUSE_PARTNERS_PLEDGE_BYTES}}},
        {"house", "EXIT", {}},
        {"house", "WINDDOWN", {}},
        {"house", "RECLAIM", {}},
        {"house", "ATTEST", {}},
        {"house", "DEFER", {}},
        {"house", "RELEASE", {}},
        {"house", "MEMBER_ADD", {{NS_H, 'Y', K_PUB, BbHow::NEW, 1, 29, 0}, {NS_H, 'U', K_ID, BbHow::REWRITE, 1, 0, 0}}},
        {"house", "MEMBER_REMOVE",
         {{NS_H, 'Y', K_PUB, BbHow::ERASE, 1, 29, 0}, {NS_H, 'U', K_ID, BbHow::REWRITE, 1, 0, 0}}},
        {"house", "MEMBER_PURGE",
         {{NS_H, 'Y', K_PUB, BbHow::ERASE, 1, 29, 0}, {NS_H, 'U', K_ID, BbHow::REWRITE, 1, 0, 0}}},
        {"house", "CLOSE", {}},
        // RATE: a POST's rate and up to RATE_DAY_FILL_MAX + 1 day records in each series, a SETKEY's key, and the
        // sequences
        {"house", "RATE", {{NS_U, UNITS_HOUSE_RATE, K_ID, BbHow::REWRITE, 1, 0, 0},
                           {NS_U, UNITS_HOUSE_RATE_USD, K_ID, BbHow::REWRITE, 1, 0, 0},
                           {NS_U, UNITS_RATE_DAY, K_SEQ, BbHow::NEW, RATE_DAY_FILL_MAX + 2, 0, 0},
                           {NS_U, UNITS_RATE_DAY_USD, K_SEQ, BbHow::NEW, RATE_DAY_FILL_MAX + 2, 0, 0},
                           {NS_U, UNITS_RATE_KEY, K_ID, BbHow::REWRITE, 1, 0, 0},
                           {NS_U, UNITS_RATE_KEY_SEQ, K_ID, BbHow::REWRITE, 1, 0, 0},
                           {NS_U, UNITS_RATE_POST_SEQ, K_ID, BbHow::REWRITE, 1, 0, 0}}},
        {"house", "CHARTER", {{NS_U, UNITS_CHARTER, K_ID, BbHow::REWRITE, 1, 0, 0},
                              {NS_U, UNITS_CHARTER_SEQ, K_ID, BbHow::REWRITE, 1, 0, 0}}},
        {"house", "ESCROW_MERGE", {{NS_H, 'P', 10, BbHow::GROW, 1, 0, HOUSE_PARTNERS_TRANCHE_BYTES}}},
        {"house", "VAULT", {{NS_U, UNITS_HOUSE_VAULT, K_ID, BbHow::REWRITE, 1, 0, 0},
                            {NS_U, UNITS_HOUSE_VAULT_REMOVED, K_SEQ, BbHow::NEW, 1, 0, 0},
                            {NS_U, UNITS_HOUSE_VAULT_SEQ, K_ID, BbHow::REWRITE, 1, 0, 0}}},
        {"note", "MINT", {}},
        {"note", "TRANSFER", {}},
        {"note", "REDEEM", {}},
        {"note", "LOCK", {}},
        {"note", "UNLOCK", {}},
        {"note", "CLAIM", {}},
        {"note", "DEMAND", {BIDS[0], BIDS[1]}},
        {"note", "PROTEST", {}},
        {"note", "TOKEN_KEYSET", {{NS_H, 'T', K_SEQ, BbHow::NEW, 1, 0, 0}}},
        // TOKEN_POST: one mark an entry, issued ('I') or spent ('S'), each of the same size
        {"note", "TOKEN_POST", {{NS_H, 'I', K_PUB, BbHow::NEW, 1, 32, 0}, {NS_H, 'S', K_PUB, BbHow::NEW, 0, 32, 0}}},
        {"note", "TOKEN_CLAIM", {{NS_H, 'L', K_PUB, BbHow::NEW, 1, 1 + 33 + 33 + 32 + 32 + 23 + 23 + 2, 0}, HEADER_D,
                                 HEADER_E, HEADER_G}},
        {"note", "TOKEN_COLLECT", {{NS_H, 'L', K_PUB, BbHow::REWRITE, 1, 32, 0}}},
        {"note", "SWAP", {{NS_U, UNITS_SWAP, K_HASH, BbHow::NEW, 1, 0, 0}, PENDING}},
        {"note", "SWAP_DONE", {SWAP, PENDING}},
        {"note", "SWAP_PAY", {SWAP, PENDING, {NS_U, UNITS_SHORTFALL, K_ID, BbHow::NEW, 1, 0, 1 + 1 + 16},
                              {NS_U, UNITS_SHORTFALL, K_ID, BbHow::GROW, 1, 0, SHORTFALL_LEDGER_ENTRY_BYTES}}},
        {"note", "SWAP_PROTEST", {SWAP}},
        {"note", "SWAP_EXPIRE", {SWAP, PENDING}},
        {"note", "SWAP_CLAIM", {SWAP, PENDING}},
        {"note", "CLAIM_REGISTER", {{NS_H, 'Q', K_PUB, BbHow::NEW, 1, 0, 0}, HEADER_D, HEADER_E, HEADER_G}},
        {"note", "CLAIM_COLLECT", {{NS_H, 'Q', K_PUB, BbHow::REWRITE, 1, 32, 0}}},
        {"deposit", "ORIGINATE", {}},
        {"deposit", "TRANSFER", {}},
        {"deposit", "WITHDRAW", {{NS_S, 'W', K_HASH, BbHow::NEW, 1, 0, 0}, {NS_S, 'X', K_UNSPENT_USER, BbHow::NEW, 1, 0, 0}}},
        {"deposit", "CLAIM", {}},
        {"deposit", "DEMAND", {BIDS[0], BIDS[1]}},
        {"deposit", "PROTEST", {}},
        {"deposit", "DISCHARGE", {}},
        {"deposit", "CLAIM_REGISTER", {{NS_H, 'Q', K_PUB, BbHow::NEW, 1, 0, 0}, HEADER_D, HEADER_E, HEADER_G}},
        {"pool", "CREATE", {{NS_P, 'P', K_ID, BbHow::NEW, 1, 0, 0}}},
        {"pool", "ADD_LIQ", {POOL}},
        {"pool", "REMOVE_LIQ", {POOL}},
        {"pool", "SWAP", {POOL}},
        {"pool", "RETIRE", {POOL}},
        {"settle", "EXCHANGE", {}},
        {"settle", "NET", {}},
        {"token", "CREATE", {{NS_U, UNITS_ISSUED_TOKEN, K_HASH, BbHow::NEW, 1, 0, 0}}},
        {"token", "CREATE_V2", {{NS_U, UNITS_ISSUED_TOKEN, K_HASH, BbHow::NEW, 1, 0, 0}}},
        {"token", "MINT", {TOKEN}},
        {"token", "BURN", {{NS_U, UNITS_ISSUED_BURN, 42, BbHow::NEW, 1, 0, 0}, TOKEN}},
        {"token", "BURN_V2", {{NS_U, UNITS_ISSUED_BURN, 42, BbHow::NEW, 1, 0, 0}, TOKEN}},
        {"token", "TRANSFER", {}},
        {"token", "FREEZE", {{NS_U, UNITS_ISSUED_FROZEN, 38, BbHow::REWRITE, 1, 36 + 8, 0}, TOKEN}},
        {"token", "UNFREEZE", {{NS_U, UNITS_ISSUED_FROZEN, 38, BbHow::REWRITE, 1, 36 + 8, 0}, TOKEN}},
        {"token", "POOL_CREATE", {{NS_U, UNITS_TOKEN_POOL, K_HASH, BbHow::NEW, 1, 0, 0},
                                  {NS_U, UNITS_ISSUED_TOKEN, K_HASH, BbHow::NEW, 1, 0, 0}}},
        {"token", "POOL_ADD", {TOKEN_POOL, TOKEN}},
        {"token", "POOL_REMOVE", {TOKEN_POOL, TOKEN}},
        {"token", "POOL_SWAP", {TOKEN_POOL}},
        {"token", "ROTATE_ISSUER", {TOKEN}},
        {"token", "ROTATE_FREEZE", {TOKEN}},
    };
}

/** The records an op's row gives: the listed escrow outputs it adds (ESC_ADD_CHANGE / ESC_ADD_RESERVE: at most
 *  ESC_ADD_VOUTS), the listed coin each input spends erased (ESC_PRUNE; ESCROW_LIST_COIN_UNITS an input: one input
 *  here), ESCROW_MERGE's own edit (one of each), and a tranche its partner record may gain (a row with tranche walk
 *  units). */
std::vector<BbRec> BbRowRecs(const OpRule& rule)
{
    std::vector<BbRec> v;
    if (rule.escrow & (ESC_ADD_CHANGE | ESC_ADD_RESERVE | ESC_MERGE))
        v.push_back({NS_H, 'O', K_OUT, BbHow::NEW, ESC_ADD_VOUTS, 0, 0});
    if (rule.escrow & (ESC_PRUNE | ESC_MERGE))
        v.push_back({NS_H, 'O', K_OUT, BbHow::ERASE, 1, 0, 0});
    if (rule.nTrancheWalkUnits != 0)
        v.push_back({NS_H, 'P', 10, BbHow::GROW, 1, 0, HOUSE_PARTNERS_TRANCHE_BYTES});
    return v;
}

/** An op of version nVersion and op byte nOp with payload vchPayload, one input and one output (the fewest a
 *  transaction has): the meter's view of it. */
CTransaction BbTx(int nVersion, uint8_t nOp, const std::vector<unsigned char>& vchPayload)
{
    CMutableTransaction mtx;
    mtx.nVersion = nVersion;
    mtx.vin.resize(1);
    mtx.vout.resize(1);
    switch (nVersion) {
    case TRANSACTION_BILL_VERSION: mtx.nBillOp = nOp; mtx.vchBillPayload = vchPayload; break;
    case TRANSACTION_HOUSE_VERSION: mtx.nHouseOp = nOp; mtx.vchHousePayload = vchPayload; break;
    case TRANSACTION_NOTE_VERSION: mtx.nNoteOp = nOp; mtx.vchNotePayload = vchPayload; break;
    case TRANSACTION_DEPOSIT_VERSION: mtx.nDepositOp = nOp; mtx.vchDepositPayload = vchPayload; break;
    case TRANSACTION_POOL_VERSION: mtx.nPoolOp = nOp; mtx.vchPoolPayload = vchPayload; break;
    case TRANSACTION_SETTLE_VERSION: mtx.nSettleOp = nOp; mtx.vchSettlePayload = vchPayload; break;
    case TRANSACTION_TOKEN_VERSION: mtx.nIssuedOp = nOp; mtx.vchIssuedPayload = vchPayload; break;
    }
    return CTransaction(mtx);
}

void BbPutLE32(std::vector<unsigned char>& v, size_t nPos, uint32_t n)
{
    if (v.size() < nPos + 4)
        v.resize(nPos + 4);
    for (int i = 0; i < 4; i++)
        v[nPos + i] = (unsigned char)(n >> (8 * i));
}

/** The figures a class gives the column: its writer, its bytes per 1,000 units (or weight), the kinds it writes. */
struct BbClass {
    std::string strWriter;
    double dPerK;
    bool fWeight;
    std::set<std::pair<char, unsigned char>> setKind;
    uint64_t nWorstBytes;   // the bytes and the walk units (or weight) of the case that gave dPerK
    uint64_t nWorstUnits;
};

/** Counts a case of nBytes for nUnits walk units (or weight) in c's figure. */
void BbNote(BbClass& c, uint64_t nBytes, uint64_t nUnits)
{
    const double dPerK = nBytes == 0 ? 0.0 : nUnits == 0 ? 1e18 : 1000.0 * nBytes / nUnits;
    if (dPerK > c.dPerK) {
        c.dPerK = dPerK;
        c.nWorstBytes = nBytes;
        c.nWorstUnits = nUnits;
    }
}

/** A class of one case. */
BbClass BbOne(const std::string& strWriter, uint64_t nBytes, uint64_t nUnits, bool fWeight,
              const std::set<std::pair<char, unsigned char>>& setKind)
{
    BbClass c{strWriter, 0, fWeight, setKind, 0, 0};
    BbNote(c, nBytes, nUnits);
    return c;
}

/** A store at one size: the bytes of a block's one write of the record over its value before the block, and the walk
 *  units the meter charges for it, once a house or bill a block. */
struct BbStore {
    uint64_t nBytes;
    uint64_t nUnits;
};

/** An op's figure: its own bytes (nBytes) over its units as a later op in the block, its houses, bill and ledger
 *  charged already (nUnits); and with each store whose charges may fall on it (one of vStores each, at every size)
 *  added where that raises the figure. A store's charge falls on one op a block, and the store's bytes count there
 *  alone. The meter adds the charges, so a pass over each store in turn, until none changes, finds the most. */
void BbAscend(BbClass& c, uint64_t nBytes, uint64_t nUnits, const std::vector<const std::vector<BbStore>*>& vStores)
{
    std::vector<int> vPick(vStores.size(), -1);   // -1: charged to an earlier op in the block
    const auto fnPerK = [](uint64_t nB, uint64_t nU) { return nB == 0 ? 0.0 : nU == 0 ? 1e18 : 1000.0 * nB / nU; };
    for (bool fChanged = true; fChanged;) {
        fChanged = false;
        for (size_t s = 0; s < vStores.size(); s++) {
            uint64_t nB = nBytes, nU = nUnits;
            for (size_t r = 0; r < vStores.size(); r++) {
                if (r != s && vPick[r] >= 0) {
                    nB += (*vStores[r])[vPick[r]].nBytes;
                    nU += (*vStores[r])[vPick[r]].nUnits;
                }
            }
            int nBest = -1;
            double dBest = fnPerK(nB, nU);
            for (size_t i = 0; i < vStores[s]->size(); i++) {
                const double d = fnPerK(nB + (*vStores[s])[i].nBytes, nU + (*vStores[s])[i].nUnits);
                if (d > dBest) {
                    dBest = d;
                    nBest = (int)i;
                }
            }
            if (nBest != vPick[s] && dBest > fnPerK(nB + (vPick[s] < 0 ? 0 : (*vStores[s])[vPick[s]].nBytes),
                                                    nU + (vPick[s] < 0 ? 0 : (*vStores[s])[vPick[s]].nUnits))) {
                vPick[s] = nBest;
                fChanged = true;
            }
        }
    }
    for (size_t s = 0; s < vStores.size(); s++) {
        if (vPick[s] >= 0) {
            nBytes += (*vStores[s])[vPick[s]].nBytes;
            nUnits += (*vStores[s])[vPick[s]].nUnits;
        }
    }
    BbNote(c, nBytes, nUnits);
}

/** The most items an op's payload holds: its rule's cap, and at most what a payload of MAX_STANDARD_TX_WEIGHT holds. */
size_t BbMostItems(const std::string& strName, uint32_t nItemBytes)
{
    size_t n = MAX_STANDARD_TX_WEIGHT / WITNESS_SCALE_FACTOR / nItemBytes;
    if (strName == "house REGISTER" || strName == "house REGISTER_MO")
        n = std::min(n, MAX_HOUSE_PARTNERS);
    else if (strName == "house MEMBER_ADD" || strName == "house MEMBER_REMOVE" || strName == "house MEMBER_PURGE")
        n = std::min(n, MAX_HOUSE_MEMBER_BATCH);
    else if (strName == "note TOKEN_POST")
        n = std::min(n, MAX_TOKEN_POST_ENTRIES);
    else if (strName == "note TOKEN_CLAIM")
        n = std::min(n, MAX_TOKEN_CLAIM_ENTRIES);
    else if (strName == "note TOKEN_COLLECT")
        n = std::min(n, MAX_TOKEN_COLLECT_ENTRIES);
    else if (strName == "note CLAIM_COLLECT")
        n = std::min(n, MAX_FAILED_CLAIM_COLLECT_ENTRIES);
    else if (strName == "token FREEZE" || strName == "token UNFREEZE")
        n = std::min(n, MAX_ISSUED_FREEZE_OUTPOINTS);
    return n;
}

/** The block height every rule is on at (the family rules' switch and every later one). */
const int BB_HEIGHT = 2000000;

/** A house as the meter finds it at the block's start: nPartners partners, each with nPledges pledge outpoints, and
 *  nTranches tranches. */
CHouse BbHouse(uint32_t nHouseID, size_t nPartners, size_t nPledges, size_t nTranches)
{
    CHouse house;
    house.nHouseID = nHouseID;
    for (size_t i = 0; i < nPartners; i++) {
        HousePartner p;
        p.vchPubKey.assign(33, 0x02);
        p.vchPubKey[1] = (unsigned char)i;
        for (size_t j = 0; j < nPledges; j++)
            p.vOutPledge.emplace_back(uint256S(strprintf("%064x", i * 1000 + j + 1)), (uint32_t)j);
        house.vPartner.Add(p);
    }
    for (size_t i = 0; i < nTranches; i++) {
        CEscrowTranche t;
        t.nPartner = 0;
        t.amount = 1;
        t.nStartHeight = (uint32_t)i;
        house.vEscrowTranche.Edit().push_back(t);
    }
    return house;
}

/** The batch bytes of a partner record's rewrite: each chunk over its value before the block (fNew: each chunk a new
 *  key). */
uint64_t BbPartnersRewriteBytes(const std::string& strRecord, bool fNew = false)
{
    const size_t nFirst = SIDEDB_CHUNK_BYTES - SIDEDB_CHUNK_HEAD_BYTES;
    uint64_t n = 0;
    size_t nPos = 0;
    for (uint32_t i = 0; i < SideDBChunkCount(strRecord.size()); i++) {
        const size_t nChunk = i == 0 ? SIDEDB_CHUNK_HEAD_BYTES + std::min(nFirst, strRecord.size())
                                     : std::min<size_t>(SIDEDB_CHUNK_BYTES, strRecord.size() - nPos);
        nPos = i == 0 ? std::min(nFirst, strRecord.size()) : nPos + nChunk;
        n += BbWrite(1 + 1 + 4 + 4, nChunk, fNew ? -1 : (int64_t)nChunk);   // house prefix, chunk index
    }
    return n;
}

/** Each class's figure: the stores swept at every size with the real meter on callbacks, each live op's own records,
 *  and the weight-paid writers. */
std::vector<BbClass> BbClasses()
{
    std::vector<BbClass> v;
    CHouse houseMin = BbHouse(1, 1, 0, 0);
    uint64_t nEntries = 0;
    CBill billAtStart;
    const auto fnHouse = [&](uint32_t n, CHouse& h) { h = houseMin; h.nHouseID = n; return true; };
    const auto fnEntries = [&](uint32_t) { return nEntries; };
    const auto fnBill = [&](uint32_t, CBill& b) { b = billAtStart; return true; };
    const auto fnNoFrozen = [](const COutPoint&) { return false; };

    // The stores by size, counted in the ops their charges fall on (BbAscend), never alone. The partner record: every
    // size up to its largest, read and rewritten (HousePartnersReadUnits, HousePartnersWriteUnits). Its read falls on
    // the first op naming the house, which may be an earlier one; its units are the block's all the same, and no other
    // record's bytes count them.
    std::vector<BbStore> vPartners;
    for (size_t nPartners = 1; nPartners <= MAX_HOUSE_PARTNERS; nPartners++) {
        for (size_t nPledges = 0; nPledges <= MAX_HOUSE_PLEDGE_OUTPOINTS; nPledges += (nPartners < 4 ? 1 : 8)) {
            const CHouse house = BbHouse(1, nPartners, nPledges, nPartners < 4 ? nPledges : 0);
            vPartners.push_back({BbPartnersRewriteBytes(SerializeHousePartners(house)),
                                 HousePartnersReadUnits(&house) + HousePartnersWriteUnits(&house)});
        }
    }
    {
        // The meter charges what those functions give: one TOPUP at a house of the largest record, past its row and
        // its house's header group (HOUSE_HEADER_WRITE_UNITS)
        const CHouse houseBig = BbHouse(1, MAX_HOUSE_PARTNERS, MAX_HOUSE_PLEDGE_OUTPOINTS, 0);
        std::vector<unsigned char> vchTopup;
        BbPutLE32(vchTopup, 0, 1);
        vchTopup.resize(GetOpRule(TRANSACTION_HOUSE_VERSION, HOUSE_OP_TOPUP).nFixedBytes, 0);
        const CTransaction txTopup = BbTx(TRANSACTION_HOUSE_VERSION, HOUSE_OP_TOPUP, vchTopup);
        const OpRule& ruleTopup = GetOpRule(txTopup);
        BlockWalkMeter meter(BB_HEIGHT, [&](uint32_t, CHouse& h) { h = houseBig; return true; }, fnEntries, fnBill,
                             true, fnNoFrozen);
        BOOST_CHECK_EQUAL(meter.Add(txTopup) - ruleTopup.nBaseWalkUnits - TxKiBWalkUnits(ruleTopup, txTopup),
                          HousePartnersReadUnits(&houseBig) + HousePartnersWriteUnits(&houseBig) +
                              HOUSE_HEADER_WRITE_UNITS);
    }
    // A bill's record: every size up to its largest, read and rewritten (BillRecordUnits), with its hash index
    // (BillDB::StageBlockEffects writes both)
    std::vector<BbStore> vBills;
    {
        CBill bill;
        bill.vchDrawerPubKey.assign(33, 0x02);
        bill.vchAcceptorPubKey.assign(33, 0x02);
        bill.vchHolderPubKey.assign(33, 0x02);
        BillEndorsement link;
        link.vchFrom.assign(33, 0x02);
        link.vchTo.assign(33, 0x03);
        link.vchSig.assign(71, 0x30);
        while (BillRecordBytes(bill) <= BbKind(NS_B, 'B').nMaxBytes) {
            for (size_t nBody = 0; nBody <= MAX_BILL_BODY_BYTES; nBody += 16) {
                bill.vchEncryptedBody.assign(nBody, 0x55);
                const uint64_t nRecord = BillRecordBytes(bill);
                if (nRecord > BbKind(NS_B, 'B').nMaxBytes)
                    break;
                vBills.push_back({BbWrite(K_ID, nRecord, nRecord) + BbWrite(K_HASH, 4, 4),
                                  BillRecordUnits(&bill)});
            }
            bill.vEndorsement.push_back(link);
        }
    }
    // ISSUE: the new bill's record (a new key) and its index, paid by its row and its write charge
    // (BillIssueWriteUnits), at every body size
    {
        BbClass c{"bill ISSUE (its row and its new record's write charge)", 0, false, {{NS_B, 'B'}, {NS_B, 'H'},
                                                                                       {NS_B, 'J'}}, 0, 0};
        BillIssue issue;
        issue.vchDrawerPubKey.assign(33, 0x02);
        issue.vchAcceptorPubKey.assign(33, 0x02);
        issue.vchHolderPubKey.assign(33, 0x02);
        issue.nRefHouseID = 1;
        for (size_t nBody = 1; nBody <= MAX_BILL_BODY_BYTES; nBody += 8) {
            issue.vchEncryptedBody.assign(nBody, 0x55);
            CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
            ss << issue;
            const CTransaction tx = BbTx(TRANSACTION_BILL_VERSION, BILL_OP_ISSUE,
                                         std::vector<unsigned char>(ss.begin(), ss.end()));
            BOOST_REQUIRE(BillIssueWriteUnits(tx) > 0);
            BlockWalkMeter meter(BB_HEIGHT, fnHouse, fnEntries, fnBill, true, fnNoFrozen);
            const uint64_t nUnits = meter.Add(tx);
            const uint64_t nBytes = BbWrite(K_ID, BillIssueRecordBytes(issue), -1) +
                                    BbWrite(K_HASH, 4, -1) + BbWrite(K_PREFIX, 4, 4);
            BbNote(c, nBytes, nUnits);
        }
        v.push_back(c);
    }
    // Each live op: its own records (BbOps) over its units as a later op in the block, with each store its charges may
    // pay (BbAscend): its houses' header groups (the first op to change a house may follow one that named it and paid
    // its read), the partner record, the bill's record, the shortfall ledger. An op with items: at every count from one
    // to the most its payload holds.
    {
        const std::vector<BbOp> vOps = BbOps();
        std::set<std::string> setListed;
        for (const OpFamilyRule& f : GetOpFamilies()) {
            for (unsigned i = 0; i < f.nRows; i++) {
                const OpRule& rule = f.pRows[i];
                if (rule.status != OpStatus::LIVE)
                    continue;
                const std::string strName = strprintf("%s %s", f.pszName, rule.pszName);
                if (strName == "bill ISSUE")
                    continue;   // above
                auto it = std::find_if(vOps.begin(), vOps.end(), [&](const BbOp& o) {
                    return f.pszName == std::string(o.pszFamily) && rule.pszName == std::string(o.pszOp);
                });
                if (it == vOps.end()) {
                    BOOST_ERROR(strName + ": a live op the batch bytes' writer table doesn't list");
                    continue;
                }
                setListed.insert(strName);
                BbClass c{strName, 0, false, {}, 0, 0};
                std::vector<BbRec> vRec = it->vRec;
                for (const BbRec& r : BbRowRecs(rule))
                    vRec.push_back(r);
                uint32_t nItemBytes = 0;
                for (const BbRec& r : vRec) {
                    c.setKind.insert(std::make_pair(r.chNS, r.chPrefix));
                    nItemBytes = std::max(nItemBytes, r.nItemBytes);
                }
                const bool fHeader = (rule.apply & (APPLY_HOUSE_SET | APPLY_HOUSE_NEW)) != 0 ||
                                     f.nVersion == TRANSACTION_SETTLE_VERSION;
                if (fHeader)
                    for (const BbRec& r : BB_HEADER)
                        c.setKind.insert(std::make_pair(r.chNS, r.chPrefix));
                const bool fRegister = f.nVersion == TRANSACTION_HOUSE_VERSION && IsHouseRegisterOp(rule.nOp);
                // Every count of items from one to the most its payload holds
                const size_t nMostItems = nItemBytes ? BbMostItems(strName, nItemBytes) : 1;
                for (size_t nItems = 1; nItems <= nMostItems; nItems++) {
                    std::vector<unsigned char> vchPayload;
                    if (f.nVersion == TRANSACTION_SETTLE_VERSION && rule.nOp == SETTLE_OP_NET) {
                        vchPayload.push_back(3);   // a compact size: three houses
                        BbPutLE32(vchPayload, 1, 1);
                        BbPutLE32(vchPayload, 5, 2);
                        BbPutLE32(vchPayload, 9, 3);
                    } else if (f.nVersion == TRANSACTION_SETTLE_VERSION) {
                        BbPutLE32(vchPayload, 0, 1);
                        BbPutLE32(vchPayload, 4, 2);
                    } else if (fRegister) {
                        // A REGISTER of nItems founding partners, at its smallest: 33-byte keys, no class id and no
                        // signatures (the meter's new partner record charge counts the partners it decodes)
                        HouseRegister reg;
                        for (size_t n = 0; n < nItems; n++) {
                            reg.vPartnerPubKey.emplace_back(33, 0x02);
                            reg.vPledgeAmount.push_back(COIN);
                        }
                        CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
                        if (rule.nOp == HOUSE_OP_REGISTER_MO) {
                            HouseRegisterMO mo;
                            mo.reg = reg;
                            ss << mo;
                        } else {
                            ss << reg;
                        }
                        vchPayload.assign(ss.begin(), ss.end());
                    } else {
                        BbPutLE32(vchPayload, 0, 1);   // the house (or bill) it names leads, and a second id after
                        BbPutLE32(vchPayload, 4, 1);
                    }
                    if (!fRegister)
                        vchPayload.resize(std::max<size_t>(vchPayload.size(), rule.nFixedBytes + nItems * nItemBytes),
                                          0);
                    const CTransaction tx = BbTx(f.nVersion, rule.nOp, vchPayload);
                    BOOST_REQUIRE_MESSAGE(&GetOpRule(tx) == &rule, strName);
                    nEntries = 0;
                    BlockWalkMeter meter(BB_HEIGHT, fnHouse, fnEntries, fnBill, true, fnNoFrozen);
                    const uint64_t nFirst = meter.Add(tx);
                    BlockWalkMeter::Pending pending;
                    const uint64_t nLater = meter.Units(tx, pending);
                    // The stores' charges in the first: each named house's partner read (and its rewrite where the op
                    // rewrites the record), the bill's read and rewrite
                    uint64_t nStores = 0;
                    const std::vector<uint32_t> vNamed = HousesNamedByTx(tx);
                    for (size_t h = 0; h < vNamed.size(); h++)
                        nStores += HousePartnersReadUnits(&houseMin);
                    const uint32_t nRead = PartnersReadByTx(tx);
                    if (nRead != 0 && !std::count(vNamed.begin(), vNamed.end(), nRead))
                        nStores += HousePartnersReadUnits(&houseMin);
                    bool fSnapshot = false;
                    const bool fPartners = PartnersRewrittenByTx(tx, fSnapshot) != 0;
                    if (fPartners && !fSnapshot)
                        nStores += HousePartnersWriteUnits(&houseMin);
                    const bool fBill = BillReadByTx(tx) != 0;
                    if (fBill)
                        nStores += BillRecordUnits(&billAtStart);
                    BOOST_REQUIRE(nFirst >= nStores + nLater);
                    uint64_t nOwn = 0;
                    uint64_t nHeaderBytes = 0;
                    for (const BbRec& r : vRec) {
                        // An issued token's record rewritten: the units view keeps one write a key until the block's
                        // commit, so the block writes it once a token, with the header groups below
                        if (r.chNS == NS_U && r.chPrefix == UNITS_ISSUED_TOKEN && r.how == BbHow::REWRITE) {
                            nHeaderBytes += BbRecBytes(r);
                            continue;
                        }
                        // A REGISTER's new partner record: each founding partner with its pledge and its tranche, each
                        // chunk a new key
                        if (fRegister && r.chNS == NS_H && r.chPrefix == 'P') {
                            nOwn += BbPartnersRewriteBytes(SerializeHousePartners(BbHouse(1, nItems, 1, nItems)), true);
                            continue;
                        }
                        const uint64_t nRecs = r.nItemBytes ? nItems * r.nCount : r.nCount;   // nCount 0: listed
                        nOwn += BbRecBytes(r) * nRecs;
                        // A chunked record's growth may start new chunks: a key each (and its undo entry)
                        if (r.how == BbHow::GROW && BbKind(r.chNS, r.chPrefix).fChunked)
                            nOwn += (r.nValue * nRecs + SIDEDB_CHUNK_BYTES - 1) / SIDEDB_CHUNK_BYTES *
                                    BbWrite(1 + 1 + 4 + 4, 0, -1);
                    }
                    if (fHeader)
                        for (const BbRec& r : BB_HEADER)
                            nHeaderBytes += BbRecBytes(r) * std::max<size_t>(vNamed.size(), 1);
                    // The stores its charges pay: the header groups of the houses it may change (and the issued token
                    // it rewrites), with what the first op at a house (or token) pays past a later one besides the
                    // stores below (nFirstOnly: a header or token write charge where the meter has one); the partner
                    // record where it may rewrite it (a snapshot op where the house is insolvent and not yet
                    // materialized); the bill's record where it reads one; and the shortfall ledger where it may
                    // rewrite it (its later units grow with the ledger's entries: each rewrite's charge). The ledger at
                    // e entries at the block's start: e + 1 written over e, with the charges the first rewrite at the
                    // house pays past a later one's, less nFirstOnly (counted with neither: the header groups then go
                    // uncharged).
                    const uint64_t nFirstOnly = nFirst - nStores - nLater;
                    std::vector<const std::vector<BbStore>*> vStores;
                    if (fPartners) {
                        vStores.push_back(&vPartners);
                        c.setKind.insert(std::make_pair(NS_H, (unsigned char)'P'));
                    }
                    if (fBill) {
                        vStores.push_back(&vBills);
                        c.setKind.insert(std::make_pair(NS_B, (unsigned char)'B'));
                        c.setKind.insert(std::make_pair(NS_B, (unsigned char)'H'));
                    }
                    std::vector<BbStore> vLedger;
                    std::vector<BbStore> vHeader;
                    nEntries = SHORTFALL_LEDGER_MAX_ENTRIES;
                    {
                        BlockWalkMeter meterBig(BB_HEIGHT, fnHouse, fnEntries, fnBill, true, fnNoFrozen);
                        meterBig.Add(tx);
                        BlockWalkMeter::Pending pendingBig;
                        const bool fLedger = meterBig.Units(tx, pendingBig) != nLater;
                        vHeader.push_back({nHeaderBytes, fLedger ? 0 : nFirstOnly});
                        vStores.push_back(&vHeader);
                        if (fLedger) {
                            for (uint64_t e = 0; e <= SHORTFALL_LEDGER_MAX_ENTRIES; e++) {
                                nEntries = e;
                                BlockWalkMeter meterAt(BB_HEIGHT, fnHouse, fnEntries, fnBill, true, fnNoFrozen);
                                const uint64_t nAt = meterAt.Add(tx);
                                BOOST_REQUIRE(nAt >= nStores + nLater + nFirstOnly);
                                const auto fnStored = [](uint64_t n) {
                                    const uint64_t nRecord = GetSizeOfCompactSize(n) + n * SHORTFALL_LEDGER_ENTRY_BYTES;
                                    return (int64_t)(GetSizeOfCompactSize(nRecord) + nRecord);   // a byte vector
                                };
                                vLedger.push_back({BbWrite(K_ID, fnStored(e + 1), e ? fnStored(e) : -1),
                                                   nAt - nStores - nLater - nFirstOnly});
                            }
                            vStores.push_back(&vLedger);
                            c.setKind.insert(std::make_pair(NS_U, (unsigned char)UNITS_SHORTFALL));
                        }
                    }
                    nEntries = 0;
                    BbAscend(c, nOwn, nLater, vStores);
                }
                v.push_back(c);
            }
        }
        for (const BbOp& o : vOps)
            BOOST_CHECK_MESSAGE(setListed.count(strprintf("%s %s", o.pszFamily, o.pszOp)) ||
                                    strprintf("%s %s", o.pszFamily, o.pszOp) == "bill ISSUE",
                                strprintf("%s %s: no live op", o.pszFamily, o.pszOp));
    }
    // A spend of an issued coin with a frozen-units record erases the record (FROZEN_ERASE_UNITS an input)
    v.push_back(BbOne("a frozen-units record a spend erases", BbWrite(38, -1, 9), FROZEN_ERASE_UNITS,
                      false, {{NS_U, UNITS_ISSUED_FROZEN}}));
    // Weight only: a deposit in the coinbase (the record rides whole in a coinbase output: its value, the script's
    // length, OP_RETURN and the push, then the record), written under its two keys with its outpoint index; at the
    // smallest record (an L1 transaction of one input and one output, an empty destination) and the largest
    {
        BbClass c{"a deposit in the coinbase", 0, true, {{NS_S, 'D'}, {NS_S, 'o'}}, 0, 0};
        SidechainDeposit d;
        d.dtx.vin.resize(1);
        d.dtx.vout.resize(1);
        for (size_t nDest = 0; nDest <= 4096; nDest += 4096) {
            d.strDest.assign(nDest, 'x');
            const uint64_t nRecord = ::GetSerializeSize(d, SER_DISK, CLIENT_VERSION);
            const uint64_t nPush = nRecord < OP_PUSHDATA1 ? 1 : nRecord <= 0xff ? 2 : nRecord <= 0xffff ? 3 : 5;
            const uint64_t nScript = 1 + nPush + nRecord;
            const uint64_t nWeight = WITNESS_SCALE_FACTOR * (8 + GetSizeOfCompactSize(nScript) + nScript);
            const uint64_t nBytes = 2 * BbWrite(K_HASH, nRecord, -1) + BbWrite(38, 32, -1);
            BbNote(c, nBytes, nWeight);
        }
        v.push_back(c);
    }
    // Weight only: a deposit FreeBank doesn't credit, in the coinbase, with the refund row MakeDepositRefund adds (a
    // new withdrawal row and its unspent index): at the smallest records that get one, an L1 transaction of one input
    // with the burn and one other output, or the burn alone and a destination naming an L1 script, each script type
    {
        BbClass c{"a deposit refund in the coinbase", 0, true, {{NS_S, 'D'}, {NS_S, 'o'}, {NS_S, 'W'}, {NS_S, 'X'}},
                  0, 0};
        const std::vector<unsigned char> vch20(20, 0x11), vch32(32, 0x11);
        const std::vector<CScript> vScript{CScript() << OP_DUP << OP_HASH160 << vch20 << OP_EQUALVERIFY << OP_CHECKSIG,
                                           CScript() << OP_HASH160 << vch20 << OP_EQUAL, CScript() << OP_0 << vch20,
                                           CScript() << OP_0 << vch32, CScript() << OP_1 << vch32};
        int nShapes = 0;
        for (const CScript& spk : vScript) {
            for (int nForm = 0; nForm < 2; nForm++) {
                SidechainDeposit d;
                d.amtUserPayout = COIN;
                d.nBurnIndex = 0;
                d.dtx.vin.resize(1);
                d.dtx.vout.resize(1);
                if (nForm == 0)
                    d.dtx.vout.push_back(CTxOut(0, spk));
                else
                    d.strDest = EncodeMainchainAddress(spk);
                SidechainWithdrawal refund;
                if (!MakeDepositRefund(d, 0, 0, 0, refund))
                    continue;
                nShapes++;
                const uint64_t nRecord = ::GetSerializeSize(d, SER_DISK, CLIENT_VERSION);
                const uint64_t nPush = nRecord < OP_PUSHDATA1 ? 1 : nRecord <= 0xff ? 2 : nRecord <= 0xffff ? 3 : 5;
                const uint64_t nScript = 1 + nPush + nRecord;
                const uint64_t nWeight = WITNESS_SCALE_FACTOR * (8 + GetSizeOfCompactSize(nScript) + nScript);
                const uint64_t nRow = ::GetSerializeSize(refund, SER_DISK, CLIENT_VERSION);
                const uint64_t nBytes = 2 * BbWrite(K_HASH, nRecord, -1) +
                                        BbWrite(38, 32, -1) + BbWrite(K_HASH, nRow, -1) +
                                        BbWrite(K_UNSPENT_REFUND, 1, -1);
                BbNote(c, nBytes, nWeight);
                BOOST_TEST_MESSAGE(strprintf("batch bytes: a deposit refund: %s, script %s: record %u, refund row %u, "
                                             "%u bytes for %u weight", nForm == 0 ? "the other output" : "the address",
                                             HexStr(spk), nRecord, nRow, nBytes, nWeight));
            }
        }
        BOOST_TEST_MESSAGE(strprintf("batch bytes: a deposit refund: %d shapes", nShapes));
        BOOST_CHECK_MESSAGE(nShapes > 0, "no deposit shape gets a refund row");
        v.push_back(c);
    }
    // Weight only: a withdrawal refund request (an output of 102 script bytes) and the P2PKH coinbase output that pays
    // it: the withdrawal row rewritten (WITHDRAWAL_SPENT) at its largest, and its unspent index erased
    {
        const int64_t nRow = BbKind(NS_S, 'W').nMaxBytes;
        v.push_back(BbOne("a withdrawal refund request",
                          BbWrite(K_HASH, nRow, nRow) + BbWrite(K_UNSPENT_USER, -1, 1),
                          WITNESS_SCALE_FACTOR * ((8 + 1 + 102) + (8 + 1 + 25)), true, {{NS_S, 'W'}, {NS_S, 'X'}}));
    }
    // Weight only: a spent note coin a demand queue counts (UnitsQueueSpend): its counter over its value before
    v.push_back(BbOne("a demanded note coin spent", BbWrite(K_SEQ, 9, 9), WITNESS_SCALE_FACTOR * 41, true,
                      {{NS_U, UNITS_DEMANDED}}));
    // Weight only: a withdrawal's bundle shortfall the coinbase carries (its id, its L1 block and its amount), and the
    // running total
    v.push_back(BbOne("a shortfall the coinbase carries",
                      BbWrite(66, 8, -1) + BbWrite(K_PREFIX, 16, 16),
                      WITNESS_SCALE_FACTOR * (8 + 1 + 2 + 32 + 32 + 8), true, {{NS_S, 'k'}, {NS_S, 'y'}}));
    // Weight only: an asset op's record, carried whole by its transaction
    v.push_back(BbOne("an asset op", BbWrite(K_HASH, 343, 343), WITNESS_SCALE_FACTOR * 343, true,
                      {{SIDEDB_NS_ASSET, 'G'}}));
    return v;
}

bool BbOneABlock(const SideDBRecordKind& k)
{
    return std::string(k.pszCharge) == "none: one a block, with the block's commit";
}

/** The records every block writes whatever it holds (SIDEDB_BLOCK_FIXED_BATCH_BYTES). */
uint64_t BbFixedBytes()
{
    uint64_t n = 0;
    for (const SideDBRecordKind& k : SideDBRecordKinds())   // the markers: past the undo record, no before-image
        if (BbOneABlock(k))
            n += BbOthers(3 + (k.chNamespace ? 1 : 0) + 1 + k.nMaxBytes, 1);
    const int64_t nClock = BbKind(NS_U, UNITS_CHAIN_CLOCK).nMaxBytes;
    n += BbWrite(K_PREFIX, nClock, nClock);
    n += BbWrite(K_ID, BbKind(NS_U, UNITS_CLOCK_AT).nMaxBytes, -1);
    // The undo record past its entries: its count, its first chunk's head, a chunk's keys rounded up
    n += BbOthers(9 + SIDEDB_CHUNK_HEAD_BYTES + (3 + 1 + 1 + 32 + 4 + 1) + (2 + 1 + 32 + 4), 2);
    // One withdrawal bundle event a block (a new bundle or a mark, never both, at most one of either): the bundle under
    // its id and its transaction's hash with the last-bundle pointer and where the L1 paid it, every withdrawal row it
    // lists (MAX: the bundle's caps) and their unspent index, and the deposit refunds it adds
    const uint64_t nRows = 955 + RESERVED_REFUND_PLACES;
    const int64_t nBundle = BbKind(NS_S, 'P').nMaxBytes;
    const int64_t nRow = BbKind(NS_S, 'W').nMaxBytes;
    const uint64_t nEvent = 2 * BbWrite(K_HASH, nBundle, nBundle) +
                            BbWrite(K_PREFIX, 32, 32) + BbWrite(K_HASH, 32, -1) +
                            nRows * (BbWrite(K_HASH, nRow, nRow) + BbWrite(K_UNSPENT_REFUND, 1, 1));
    n += nEvent;
    n += BbWrite(K_PREFIX, 32, 32);   // the last deposit pointer
    return n;
}

} // namespace

// The bytes column (SideDBRecordKind nBatchBytesPerKUnits / nBatchBytesPerKWeight): each written kind's figure covers
// every class that writes it, measured here with the walk meter on callbacks (the stores at every size, each live op
// at its fewest and most items, first in its block and later), and no kind a block writes is left without one.
BOOST_AUTO_TEST_CASE(record_kinds_batch_bytes_column)
{
    const std::vector<BbClass> vClass = BbClasses();
    std::map<std::pair<char, unsigned char>, std::pair<double, double>> mapNeed;   // the most per K units, per K weight
    for (const BbClass& c : vClass) {
        BOOST_TEST_MESSAGE(strprintf("batch bytes: %s: %.1f a thousand %s (%u bytes for %u)", c.strWriter, c.dPerK,
                                     c.fWeight ? "weight units" : "walk units", c.nWorstBytes, c.nWorstUnits));
        for (const auto& kind : c.setKind) {
            std::pair<double, double>& need = mapNeed[kind];
            (c.fWeight ? need.second : need.first) = std::max(c.fWeight ? need.second : need.first, c.dPerK);
        }
    }
    for (const SideDBRecordKind& k : SideDBRecordKinds()) {
        const std::string strName = k.pszName;
        const auto it = mapNeed.find(std::make_pair(k.chNamespace, k.chPrefix));
        const bool fFixed = k.nMaxBytes == 0 || BbOneABlock(k) ||
                            std::string(k.pszCharge) == "none: written at start-up" ||
                            (k.chNamespace == 0 && k.chPrefix == 'u') ||
                            (k.chNamespace == SIDEDB_NS_SIDECHAIN && (k.chPrefix == 'P' || k.chPrefix == 'w' ||
                                                                     k.chPrefix == 'p' || k.chPrefix == 'x')) ||
                            (k.chNamespace == SIDEDB_NS_UNITS && (k.chPrefix == UNITS_CHAIN_CLOCK ||
                                                                 k.chPrefix == UNITS_CLOCK_AT));
        const double dUnits = it == mapNeed.end() ? 0.0 : it->second.first;
        const double dWeight = it == mapNeed.end() ? 0.0 : it->second.second;
        BOOST_TEST_MESSAGE(strprintf("batch bytes: %s: needs %.1f a thousand walk units, %.1f a thousand weight "
                                     "(whole: %u, %u); the column %u, %u", strName, dUnits, dWeight,
                                     (uint64_t)std::ceil(dUnits), (uint64_t)std::ceil(dWeight),
                                     k.nBatchBytesPerKUnits, k.nBatchBytesPerKWeight));
        if (it == mapNeed.end()) {
            BOOST_CHECK_MESSAGE(fFixed, strName + ": a kind a block writes that no class covers");
            BOOST_CHECK_MESSAGE(k.nBatchBytesPerKUnits == 0 && k.nBatchBytesPerKWeight == 0,
                                strName + ": a figure for a kind no class writes");
            continue;
        }
        BOOST_CHECK_MESSAGE(k.nBatchBytesPerKUnits >= it->second.first,
                            strprintf("%s: the column's %u bytes a thousand walk units is under its writers' %.1f",
                                      strName, k.nBatchBytesPerKUnits, it->second.first));
        BOOST_CHECK_MESSAGE(k.nBatchBytesPerKWeight >= it->second.second,
                            strprintf("%s: the column's %u bytes a thousand weight units is under its writers' %.1f",
                                      strName, k.nBatchBytesPerKWeight, it->second.second));
    }
    BOOST_CHECK_EQUAL(SIDEDB_BLOCK_FIXED_BATCH_BYTES, BbFixedBytes());
}

// A block at the walk budget and the weight budget writes at most SIDEDB_BLOCK_BATCH_MAX_BYTES to the side DB in its batch: its
// walk units times the dearest walk-paid class's bytes, its weight times the dearest weight-paid class's, and the
// records every block writes (each class measured with the meter's charges as they stand, not the registry's column).
BOOST_AUTO_TEST_CASE(block_batch_bytes_bound)
{
    double dWalk = 0, dWeight = 0;
    std::string strWalk, strWeight;
    for (const BbClass& c : BbClasses()) {
        double& d = c.fWeight ? dWeight : dWalk;
        if (c.dPerK > d) {
            d = c.dPerK;
            (c.fWeight ? strWeight : strWalk) = c.strWriter;
        }
    }
    const uint64_t nWalkBytes = (uint64_t)std::ceil(dWalk * MAX_BLOCK_WALK_UNITS / 1000);
    const uint64_t nWeightBytes = (uint64_t)std::ceil(dWeight * MAX_BLOCK_WEIGHT / 1000);
    const uint64_t nBound = nWalkBytes + nWeightBytes + BbFixedBytes();
    const std::string strBound = strprintf("a block at %u walk units and %u weight: at most %u bytes (walk %u: %s; "
                                           "weight %u: %s; every block %u); the registry's column gives %u",
                                           MAX_BLOCK_WALK_UNITS, MAX_BLOCK_WEIGHT, nBound, nWalkBytes, strWalk,
                                           nWeightBytes, strWeight, BbFixedBytes(),
                                           SideDBBlockBatchBytesBound(MAX_BLOCK_WALK_UNITS, MAX_BLOCK_WEIGHT));
    BOOST_TEST_MESSAGE("batch bytes: " + strBound);
    BOOST_CHECK_MESSAGE(nBound <= SIDEDB_BLOCK_BATCH_MAX_BYTES, strBound + strprintf(", over %u", SIDEDB_BLOCK_BATCH_MAX_BYTES));
}

// The most a block's side-DB batch grows LevelDB's memtable: the bytes column's classes with SIDEDB_MEMTABLE_ENTRY_BYTES
// for each entry they make (BbCount::BOUND), the worst a walk unit and a weight unit hold at the block's budgets, the
// fixed part, and a third more for the arena (SideDBMemtableGrowthBound). SIDEDB_BLOCK_MEMTABLE_MAX_BYTES (txdb.h), the
// write buffer's burst bound, covers it.
BOOST_AUTO_TEST_CASE(block_memtable_growth_bound)
{
    double dWalk = 0, dWeight = 0, dWalkEntries = 0, dWeightEntries = 0;
    std::string strWalk, strWeight, strWalkEntries, strWeightEntries;
    uint64_t nFixed = 0, nFixedMilliEntries = 0;
    {
        BbCountScope scope(BbCount::BOUND);
        for (const BbClass& c : BbClasses()) {
            double& d = c.fWeight ? dWeight : dWalk;
            if (c.dPerK > d) {
                d = c.dPerK;
                (c.fWeight ? strWeight : strWalk) = c.strWriter;
            }
        }
        nFixed = BbFixedBytes();
    }
    {
        BbCountScope scope(BbCount::MILLI_ENTRIES);
        for (const BbClass& c : BbClasses()) {
            double& d = c.fWeight ? dWeightEntries : dWalkEntries;
            if (c.dPerK > d) {
                d = c.dPerK;
                (c.fWeight ? strWeightEntries : strWalkEntries) = c.strWriter;
            }
        }
        nFixedMilliEntries = BbFixedBytes();
    }
    const uint64_t nWalk = (uint64_t)std::ceil(dWalk * MAX_BLOCK_WALK_UNITS / 1000);
    const uint64_t nWeight = (uint64_t)std::ceil(dWeight * MAX_BLOCK_WEIGHT / 1000);
    const uint64_t nGrowth = SideDBMemtableGrowthBound(nWalk + nWeight + nFixed, 0);
    const std::string strBound =
        strprintf("a block at %u walk units and %u weight: its batch's bytes and %u a memtable entry at most %u (walk "
                  "%u: %s; weight %u: %s; every block %u), the memtable's growth at most %u; the most entries %u (walk), "
                  "%u (weight), %u (every block)", MAX_BLOCK_WALK_UNITS, MAX_BLOCK_WEIGHT, SIDEDB_MEMTABLE_ENTRY_BYTES,
                  nWalk + nWeight + nFixed, nWalk, strWalk, nWeight, strWeight, nFixed, nGrowth,
                  (uint64_t)std::ceil(dWalkEntries * MAX_BLOCK_WALK_UNITS / 1000 / 1000),
                  (uint64_t)std::ceil(dWeightEntries * MAX_BLOCK_WEIGHT / 1000 / 1000), nFixedMilliEntries / 1000) +
        strprintf(" (walk: %s; weight: %s)", strWalkEntries, strWeightEntries);
    BOOST_TEST_MESSAGE("memtable growth: " + strBound);
    BOOST_CHECK_MESSAGE(nGrowth <= SIDEDB_BLOCK_MEMTABLE_MAX_BYTES,
                        strBound + strprintf(", over SIDEDB_BLOCK_MEMTABLE_MAX_BYTES %u", SIDEDB_BLOCK_MEMTABLE_MAX_BYTES));
}

BOOST_AUTO_TEST_SUITE_END()
