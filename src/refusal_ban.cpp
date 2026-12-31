// Copyright (c) 2026 The FreeBank developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <refusal_ban.h>

#include <consensus/validation.h>
#include <util.h>

#include <atomic>
#include <cstring>
#include <unordered_map>

// The ban column: every reason the wallet's table holds (src/wallet/wallet.cpp, LASTING_REFUSALS
// and CURABLE_REFUSALS), each in exactly one list here. test/refactor/refusal_table_check.py keeps the two tables the
// same set and checks rules R1-R7 against the sources; ScoreRefusal (validation.cpp) reads the class.

namespace {

// BYTES: decided by the tx's or block's own bytes, plus records no reorg of 6 or fewer blocks can change. Keeps its
// score on the mempool path.
static const char* const BAN_BYTES[] = {
    // Issued via DoSStateIndependent (R2), each pure in the tx's own bytes:
    "bad-house-admit-pubkey",               // the key ADMIT's payload carries is a real point
    "bad-house-attest-proof-pubkey",        // each reserve proof's key in ATTEST's payload is a real point
    "bad-house-rate-setkey",                // the rate key SETKEY's payload carries is a real point
    "bad-house-register-pubkey",            // each partner key in REGISTER's payload is a real point
    "bad-house-register-redemptionpk",      // a key REGISTER's payload carries is a real point
    "bad-house-register-sig",               // a partner's signature over the declaration and its own pledge
    "bad-token-claim-proof",                // the claim's points B and C are real points
    "bad-token-claim-sig",                  // the holder's signature under B - Y, both from the claim's bytes
    "bad-token-claim-dleq",                 // the mint's proof against the keyset record the claim names by txid
                                            // (the family rules; below the switch, on no running chain, an
                                            // id-named record can differ by branch)
    "bad-token-keyset-key",                 // each mint key in KEYSET's payload is a real point
    "bad-token-post-issued",                // each issued point in POST's payload is a real point
    // CheckTxInputs reads a coin stamp, but the verdict is the same on every branch (the check's RAB6 table):
    "bad-bill-hretirenotes-demanded",       // demanded or not: a connected DEMAND's tag is never 0
    "bad-bill-inputs-mixed",                // bill ids: one per bill on a branch, carried unchanged
    "bad-note-demand-already-demanded",     // demanded or not: a connected DEMAND's tag is never 0
    "bad-note-demand-prior-unexpected",     // the pre-auth or protested bit (the DEMAND's, PROTEST's payload)
    "bad-note-demand-upgrade-height",       // a connected demand's height is never 0
    "bad-note-demand-upgrade-mode",         // the pre-auth or protested bit (the DEMAND's, PROTEST's payload)
    "bad-note-input-not-holder",            // the pre-auth or protested bit (the DEMAND's, PROTEST's payload)
    "bad-note-lock-demanded",               // demanded or not: a connected DEMAND's tag is never 0
    "bad-note-protest-already",             // the pre-auth or protested bit (the DEMAND's, PROTEST's payload)
    "bad-note-protest-not-preauth",         // the pre-auth or protested bit (the DEMAND's, PROTEST's payload)
    "bad-note-redeem-discharge-not-preauth", // the pre-auth or protested bit (the DEMAND's, PROTEST's payload)
    "bad-note-swap-demanded",               // demanded or not: a connected DEMAND's tag is never 0
    "bad-note-transfer-preauth",            // the pre-auth or protested bit (the DEMAND's, PROTEST's payload)
    "bad-pool-demanded-note",               // demanded or not: a connected DEMAND's tag is never 0
    "bad-settle-demanded-note",             // demanded or not: a connected DEMAND's tag is never 0
    // CheckTransaction, the families' shape checks, CheckTxInputs' tag, payload and value rules, Core's value and
    // script rules, and relay policy:
    "bad-asset-control-dest", "bad-asset-control-multiple", "bad-asset-genesis-coinbase",
    "bad-asset-genesis-coloured-input", "bad-asset-genesis-control-dest", "bad-asset-genesis-decimals",
    "bad-asset-genesis-headline", "bad-asset-genesis-supply", "bad-asset-genesis-supply-dest",
    "bad-asset-genesis-ticker", "bad-asset-genesis-vout-count", "bad-asset-input-op", "bad-asset-input-tag",
    "bad-asset-input-withdrawal", "bad-asset-inputs-mixed", "bad-asset-internal-inputs",
    "bad-asset-units-not-conserved", "bad-asset-units-range", "bad-asset-units-zero-output", "bad-bill-asset-input",
    "bad-bill-claim-inputs", "bad-bill-claim-payload", "bad-bill-coinbase", "bad-bill-discount-approver-shape",
    "bad-bill-discount-custody-shape", "bad-bill-discount-ids", "bad-bill-discount-inputs",
    "bad-bill-discount-link-shape", "bad-bill-discount-maturity", "bad-bill-discount-no-expiry",
    "bad-bill-discount-note-out", "bad-bill-discount-payload", "bad-bill-discount-price-range",
    "bad-bill-discount-proofs-shape", "bad-bill-discount-self-purchase", "bad-bill-discount-sig-encoding",
    "bad-bill-discount-title-out", "bad-bill-discount-units", "bad-bill-discount-vout-size", "bad-bill-endorse-inputs",
    "bad-bill-endorse-payload", "bad-bill-endorse-pubkey", "bad-bill-endorse-title", "bad-bill-endorse-vout-size",
    "bad-bill-hclaim-approver-shape", "bad-bill-hclaim-fields", "bad-bill-hclaim-inputs", "bad-bill-hclaim-payload",
    "bad-bill-hclaim-sig-encoding", "bad-bill-hclaimescrow-fields", "bad-bill-hclaimescrow-inputs",
    "bad-bill-hclaimescrow-payload", "bad-bill-hclaimescrow-vout", "bad-bill-hretire-fields", "bad-bill-hretire-inputs",
    "bad-bill-hretire-payload", "bad-bill-hretire-sig-encoding", "bad-bill-hretireescrow-burn-mismatch",
    "bad-bill-hretireescrow-fields", "bad-bill-hretireescrow-inputs", "bad-bill-hretireescrow-payload",
    "bad-bill-hretireescrow-sig-encoding", "bad-bill-hretireescrow-units", "bad-bill-hretireescrow-vout",
    "bad-bill-hretirenotes-burn-mismatch", "bad-bill-hretirenotes-fields", "bad-bill-hretirenotes-inputs",
    "bad-bill-hretirenotes-issuer", "bad-bill-hretirenotes-payload", "bad-bill-hretirenotes-sig-encoding",
    "bad-bill-hretirenotes-tagged-input", "bad-bill-hretirenotes-units", "bad-bill-hretirenotes-units-overflow",
    "bad-bill-issue-amount", "bad-bill-issue-body", "bad-bill-issue-escrow", "bad-bill-issue-grace",
    "bad-bill-issue-inputs", "bad-bill-issue-maturity", "bad-bill-issue-payload", "bad-bill-issue-pubkey",
    "bad-bill-issue-title", "bad-bill-issue-vout-size", "bad-bill-op", "bad-bill-payload-oversize",
    "bad-bill-recourse-fields", "bad-bill-recourse-inputs", "bad-bill-recourse-payload", "bad-bill-recourse-self",
    "bad-bill-recourse-sig-encoding", "bad-bill-retire-inputs", "bad-bill-retire-payload",
    "bad-bill-titlerelease-inputs", "bad-bill-titlerelease-payload", "bad-bill-titlerelease-stray-escrow",
    "bad-bill-titlerelease-vout", "bad-cb-length", "bad-deposit-claim-inputs", "bad-deposit-claim-payload",
    "bad-deposit-claim-sig-shape", "bad-deposit-claim-vout", "bad-deposit-coinbase", "bad-deposit-colored-input",
    "bad-deposit-demand-choice", "bad-deposit-demand-choice-small", "bad-deposit-demand-fields",
    "bad-deposit-demand-inputs", "bad-deposit-demand-payload", "bad-deposit-demand-sig-shape",
    "bad-deposit-demand-vout", "bad-deposit-discharge-brassage-flag", "bad-deposit-discharge-choice",
    "bad-deposit-discharge-count", "bad-deposit-discharge-fields", "bad-deposit-discharge-house-auth",
    "bad-deposit-discharge-payload", "bad-deposit-discharge-vout", "bad-deposit-input-house-mismatch",
    "bad-deposit-inputs-mixed-house", "bad-deposit-op", "bad-deposit-op-spends-escrow",
    "bad-deposit-originate-approvers", "bad-deposit-originate-arrays", "bad-deposit-originate-payload",
    "bad-deposit-originate-principal", "bad-deposit-originate-rate", "bad-deposit-originate-spends-receipt",
    "bad-deposit-output-script", "bad-deposit-output-value", "bad-deposit-payload", "bad-deposit-payload-oversize",
    "bad-deposit-protest-choice", "bad-deposit-protest-fields", "bad-deposit-protest-payload",
    "bad-deposit-receipt-count", "bad-deposit-transfer-inputs", "bad-deposit-transfer-payload",
    "bad-deposit-transfer-principal", "bad-deposit-transfer-sig-shape", "bad-deposit-vout-size",
    "bad-deposit-withdraw-inputs", "bad-deposit-withdraw-payload", "bad-deposit-withdraw-sig-shape",
    "bad-deposit-withdraw-vout", "bad-house-admit-approvers", "bad-house-admit-payload", "bad-house-admit-vout",
    "bad-house-attest-amount", "bad-house-attest-approvers", "bad-house-attest-dup-outpoint",
    "bad-house-attest-outpoint", "bad-house-attest-payload", "bad-house-attest-proof-count",
    "bad-house-attest-proof-sig", "bad-house-attest-schema", "bad-house-charter-add", "bad-house-charter-approvers",
    "bad-house-charter-index-op", "bad-house-charter-kind", "bad-house-charter-payload", "bad-house-charter-units",
    "bad-house-close-payload", "bad-house-coinbase", "bad-house-colored-input", "bad-house-defer-approvers",
    "bad-house-defer-payload", "bad-house-defer-vout", "bad-house-exit-approvers", "bad-house-exit-noauth",
    "bad-house-exit-payload", "bad-house-exit-twoauth", "bad-house-member-approvers", "bad-house-member-count",
    "bad-house-member-dup-key", "bad-house-member-house", "bad-house-member-payload", "bad-house-member-prior",
    "bad-house-merge-annex", "bad-house-merge-inputs", "bad-house-merge-payload", "bad-house-merge-stray-escrow",
    "bad-house-merge-vout", "bad-house-op", "bad-house-op-retired", "bad-house-op-spends-escrow",
    "bad-house-payload-oversize", "bad-house-rate-approvers", "bad-house-rate-kind", "bad-house-rate-payload",
    "bad-house-rate-post", "bad-house-rate-units", "bad-house-reclaim-inputs", "bad-house-reclaim-payload",
    "bad-house-reclaim-sig", "bad-house-register-classid", "bad-house-register-denom", "bad-house-register-dup-key",
    "bad-house-register-escrow", "bad-house-register-flags", "bad-house-register-multi-size",
    "bad-house-register-multi-threshold", "bad-house-register-parallel-arrays", "bad-house-register-partner-count",
    "bad-house-register-payload", "bad-house-register-pledge", "bad-house-register-solo-shape",
    "bad-house-register-threshold", "bad-house-register-threshold-too-high", "bad-house-register-tier",
    "bad-house-register-vout-size", "bad-house-release-approvers", "bad-house-release-inputs",
    "bad-house-release-payload", "bad-house-renew-retired", "bad-house-topup-merge-prior", "bad-house-topup-payload",
    "bad-house-topup-vout", "bad-house-vault-add", "bad-house-vault-approvers", "bad-house-vault-kind",
    "bad-house-vault-payload", "bad-house-vault-remove", "bad-house-vault-units", "bad-house-winddown-approvers",
    "bad-house-winddown-payload", "bad-issued-annex-frozen", "bad-issued-annex-op", "bad-issued-annex-order",
    "bad-issued-annex-out", "bad-issued-annex-size", "bad-issued-annex-tagged-output", "bad-issued-annex-tokens",
    "bad-issued-annex-units", "bad-issued-annex-unspendable", "bad-issued-burn-dest", "bad-issued-burn-dest-zero",
    "bad-issued-burn-flow", "bad-issued-burn-form", "bad-issued-burn-payload", "bad-issued-burn-small",
    "bad-issued-burn-units", "bad-issued-coinbase", "bad-issued-create-backing", "bad-issued-create-backing-form",
    "bad-issued-create-burn-forms", "bad-issued-create-burn-min", "bad-issued-create-freeze-key",
    "bad-issued-create-freeze-sig", "bad-issued-create-house", "bad-issued-create-issuer-key", "bad-issued-create-kind",
    "bad-issued-create-payload", "bad-issued-create-ticker", "bad-issued-create-unit", "bad-issued-create-upstream",
    "bad-issued-create-version", "bad-issued-flow", "bad-issued-freeze-duplicate", "bad-issued-freeze-payload",
    "bad-issued-freeze-shape", "bad-issued-input-op", "bad-issued-input-units", "bad-issued-internal-inputs",
    "bad-issued-mint-flow", "bad-issued-mint-payload", "bad-issued-mint-units", "bad-issued-op",
    "bad-issued-payload-size", "bad-issued-pool-amounts", "bad-issued-pool-custody", "bad-issued-pool-custody-amount",
    "bad-issued-pool-custody-position", "bad-issued-pool-lp-out", "bad-issued-pool-payload", "bad-issued-pool-stray",
    "bad-issued-rotate-key", "bad-issued-rotate-new-sig", "bad-issued-rotate-payload", "bad-issued-rotate-token",
    "bad-issued-transfer-empty", "bad-issued-transfer-payload", "bad-note-claim-auth", "bad-note-claim-flag",
    "bad-note-claim-inputs", "bad-note-claim-payload", "bad-note-claim-vout", "bad-note-coinbase",
    "bad-note-colored-input", "bad-note-demand-auth", "bad-note-demand-choice", "bad-note-demand-choice-small",
    "bad-note-demand-conservation", "bad-note-demand-flag", "bad-note-demand-inputs", "bad-note-demand-payload",
    "bad-note-demand-preauth-script", "bad-note-demand-preauth-sig", "bad-note-demand-preauth-unexpected",
    "bad-note-demand-units", "bad-note-input-house-mismatch", "bad-note-inputs-mixed-house", "bad-note-lock-approvers",
    "bad-note-lock-auth", "bad-note-lock-change-not-holder", "bad-note-lock-change-units", "bad-note-lock-conservation",
    "bad-note-lock-inputs", "bad-note-lock-payload", "bad-note-lock-units", "bad-note-mint-approvers",
    "bad-note-mint-payload", "bad-note-mint-reserve-count", "bad-note-mint-reserve-dup", "bad-note-mint-reserve-pubkey",
    "bad-note-mint-reserve-sig", "bad-note-mint-spends-note", "bad-note-mint-units", "bad-note-op",
    "bad-note-op-spends-escrow", "bad-note-output-script", "bad-note-output-value", "bad-note-payload-oversize",
    "bad-note-protest-auth", "bad-note-protest-conservation", "bad-note-protest-inputs", "bad-note-protest-payload",
    "bad-note-protest-units", "bad-note-redeem-auth", "bad-note-redeem-discharge-choice",
    "bad-note-redeem-discharge-count", "bad-note-redeem-discharge-custody", "bad-note-redeem-discharge-entry-unused",
    "bad-note-redeem-discharge-flag", "bad-note-redeem-discharge-house-auth", "bad-note-redeem-discharge-order",
    "bad-note-redeem-discharge-script", "bad-note-redeem-discharge-sig", "bad-note-redeem-discharge-unexpected",
    "bad-note-redeem-discharge-units", "bad-note-redeem-flag", "bad-note-redeem-inputs", "bad-note-redeem-payload",
    "bad-note-redeem-spends-escrow", "bad-note-redeem-vout", "bad-note-swap-claim-payload",
    "bad-note-swap-done-payload", "bad-note-swap-expire-payload", "bad-note-swap-inputs", "bad-note-swap-pay-payload",
    "bad-note-swap-protest-payload", "bad-note-swap-spends-escrow", "bad-note-swap-stray-escrow", "bad-note-swap-units",
    "bad-note-transfer-auth", "bad-note-transfer-conservation", "bad-note-transfer-inputs", "bad-note-transfer-payload",
    "bad-note-transfer-units", "bad-note-units-count", "bad-note-units-overflow", "bad-note-unlock-approvers",
    "bad-note-unlock-payload", "bad-note-unlock-spends-note", "bad-note-unlock-units", "bad-note-vout-size",
    "bad-pool-add-amounts", "bad-pool-add-conservation", "bad-pool-add-payload", "bad-pool-add-sig-shape",
    "bad-pool-add-spends-lp", "bad-pool-btx-escrow-output", "bad-pool-btx-payout", "bad-pool-coinbase",
    "bad-pool-colored-input", "bad-pool-create-approvers", "bad-pool-create-conservation", "bad-pool-create-fee",
    "bad-pool-create-payload", "bad-pool-create-seed", "bad-pool-create-sig-shape", "bad-pool-create-spends-escrow",
    "bad-pool-create-spends-lp", "bad-pool-escrow-inputs", "bad-pool-escrow-position", "bad-pool-escrow-value",
    "bad-pool-id", "bad-pool-input-id-mismatch", "bad-pool-inputs-mixed", "bad-pool-lp-change",
    "bad-pool-lp-change-output", "bad-pool-lp-id-mismatch", "bad-pool-lp-input-not-provider",
    "bad-pool-lp-inputs-count", "bad-pool-lp-inputs-mixed", "bad-pool-lp-output", "bad-pool-lp-units-overflow",
    "bad-pool-note-change", "bad-pool-note-change-output", "bad-pool-note-escrow-output",
    "bad-pool-note-house-mismatch", "bad-pool-note-input-not-owner", "bad-pool-note-payout", "bad-pool-op",
    "bad-pool-payload-oversize", "bad-pool-prior-mismatch", "bad-pool-remove-amounts",
    "bad-pool-remove-lp-conservation", "bad-pool-remove-lp-inputs", "bad-pool-remove-note-inputs",
    "bad-pool-remove-payload", "bad-pool-remove-sig-shape", "bad-pool-retire-amounts", "bad-pool-retire-approvers",
    "bad-pool-retire-auth-shape", "bad-pool-retire-fee", "bad-pool-retire-not-floor", "bad-pool-retire-note-inputs",
    "bad-pool-retire-payload", "bad-pool-retire-payout", "bad-pool-retire-spends-lp", "bad-pool-retire-stray-escrow",
    "bad-pool-swap-amounts", "bad-pool-swap-change", "bad-pool-swap-conservation", "bad-pool-swap-direction",
    "bad-pool-swap-min-out", "bad-pool-swap-note-inputs", "bad-pool-swap-payload", "bad-pool-swap-sig-shape",
    "bad-pool-swap-spends-lp", "bad-pool-vin-size", "bad-pool-vout-size", "bad-settle-approvers",
    "bad-settle-bundle-count", "bad-settle-bundle-issuer", "bad-settle-bundle-sum", "bad-settle-house-order",
    "bad-settle-input-not-presenter", "bad-settle-mode", "bad-settle-net-bundle-order", "bad-settle-net-bundles",
    "bad-settle-net-houses", "bad-settle-net-idle-house", "bad-settle-net-receive", "bad-settle-net-shape",
    "bad-settle-op", "bad-settle-payload", "bad-settle-payload-size", "bad-settle-presenter-key",
    "bad-settle-presenter-sig", "bad-settle-residual-out", "bad-settle-tagged-input", "bad-settle-units-overflow",
    "bad-settle-units-range", "bad-settle-vin-size", "bad-token-claim-fee", "bad-token-claim-payout",
    "bad-token-claim-relayer-script", "bad-token-claim-secret", "bad-token-claim-size", "bad-token-collect-payload",
    "bad-token-collect-shape", "bad-token-keyset-amounts", "bad-token-keyset-approvers", "bad-token-keyset-payload",
    "bad-token-keyset-posting-key", "bad-token-keyset-size", "bad-token-op-spends-note", "bad-token-post-payload",
    "bad-token-post-sig", "bad-token-post-size", "bad-token-post-spent", "bad-txns-fee-outofrange",
    "bad-txns-in-belowout", "bad-txns-inputs-duplicate", "bad-txns-inputvalues-outofrange", "bad-txns-oversize",
    "bad-txns-prevout-null", "bad-txns-spend-bill-coin", "bad-txns-spend-custody", "bad-txns-spend-deposit-coin",
    "bad-txns-spend-lp-coin", "bad-txns-spend-mutual-fund", "bad-txns-spend-note-coin",
    "bad-txns-spend-pool-coin", "bad-txns-spend-pool-custody", "bad-txns-txouttotal-toolarge",
    "bad-txns-version-retired", "bad-txns-vin-empty", "bad-txns-vout-empty", "bad-txns-vout-negative",
    "bad-txns-vout-toolarge", "bare-multisig", "dust", "freebank-too-many-outputs", "freebank-untagged-family-output",
    "multi-op-return", "scriptpubkey", "scriptsig-not-pushonly", "scriptsig-size", "sidechain-object", "version",
    // AcceptToMemoryPool's own, from the tx's bytes and the node's settings:
    "absurdly-high-fee", "bad-note-swap-payload", "bad-token-claim-payload", "bad-txns-nonstandard-inputs",
    "bad-txns-nonstandard-too-many-sigops", "bad-txns-spends-conflicting-tx", "bad-txns-too-many-sigops",
    "bad-txns-too-many-sigchecks",          // GetTxCheckUnits: the tx's bytes and the coins it spends
    "bad-withdrawal-refund-sentinel", "bad-witness-nonstandard", "coinbase",
    "early-input-no-signature",             // a SCRIPT op's spent scripts (fixed by their outpoints) check no signature
    "invalid-sidechain-obj-script", "invalid-withdrawal-burn-already-claimed",
    "invalid-withdrawal-missing-or-invalid-burn", "min relay fee not met",
    "settle-net-too-many-houses", "sidechain-obj-coinbase-only", "token-claim-too-many-entries",
    "token-claim-try-budget", "tx-size", "verify-withdrawal-refund-no-script", "withdrawal-multiple",
    "withdrawal-refund-multiple", "withdrawal-refund-not-plain",
    // The two-step failed-house claims (D-2026-12-24-4): the registration's shape and CheckTxInputs' pins on what it
    // burns, its signature (via DoSStateIndependent, over the tx's own bytes) and its units (the burned coins' own),
    // and the COLLECT's payload and shape:
    "bad-claim-register-auth", "bad-claim-register-burn", "bad-claim-register-fee", "bad-claim-register-fee-floor",
    "bad-claim-register-inputs", "bad-claim-register-output", "bad-claim-register-payload",
    "bad-claim-register-payout", "bad-claim-register-relayer-script", "bad-claim-register-sig",
    "bad-claim-register-units", "bad-deposit-claim-register-auth", "bad-deposit-claim-register-burn",
    "bad-deposit-claim-register-fee", "bad-deposit-claim-register-fee-floor", "bad-deposit-claim-register-inputs",
    "bad-deposit-claim-register-output", "bad-deposit-claim-register-payload", "bad-deposit-claim-register-payout",
    "bad-deposit-claim-register-relayer-script", "bad-deposit-claim-register-sig", "bad-deposit-claim-register-units",
    "bad-note-collect-duplicate", "bad-note-collect-payload", "bad-note-collect-shape", "bad-note-collect-spends-note",
    // Block-only: the block's own bytes and the values its parent chain fixes:
    "bad-blk-bill-slot", "bad-blk-freeze-spend", "bad-blk-length", "bad-blk-sigops", "bad-blk-swap-lock-slot",
    "bad-blk-token-lp-slot", "bad-blk-token-slot", "bad-blk-weight", "bad-cb-amount", "bad-cb-height", "bad-cb-missing",
    "bad-cb-multiple", "bad-deposit-amount-range", "bad-fork-prior-to-checkpoint", "bad-house-member-multiple-ops",
    "bad-house-multiple-ops", "bad-house-rate-multiple-ops", "bad-mc-order", "bad-mc-prev", "bad-pool-multiple-ops",
    "bad-prevblk", "bad-sc-prev", "bad-sidechain-obj-not-coinbase", "bad-txnmrklroot",
    "bad-txns-accumulated-fee-outofrange", "bad-txns-asset-colour", "bad-txns-duplicate", "bad-txns-nonfinal",
    "bad-version-commit", "bad-withdrawal-burn", "bad-witness-merkle-match", "bad-witness-nonce-size",
    "block-validation-failed", "no-prev-commit", "no-version-commit", "time-too-old", "unexpected-witness",
};

// STATE: reads a record, a connect-time coin stamp that can differ by branch, the tip (a switch), the clock or the
// pool. 0 on the mempool path; on the block path, 100 once the block rule is wired.
static const char* const BAN_STATE[] = {
    // CheckTxInputs or a term pin it calls reads a coin stamp that can differ by branch (the check's RAB6 table):
    "bad-bill-input-id-mismatch",           // the bill coin's dense id (its issue's connect) vs the payload's
    "bad-deposit-claim-escrow-mismatch",    // the escrow's house id vs the payload's
    "bad-deposit-demand-terms-mismatch",    // the receipt's origination height vs the payload's
    "bad-deposit-demanded",                 // whether the receipt is demanded
    "bad-deposit-input-not-holder",         // the script form the receipt's demand selects
    "bad-deposit-not-demanded",             // whether the receipt is demanded
    "bad-deposit-protest-terms-mismatch",   // origination and demand heights vs the payload's
    "bad-house-input-id-mismatch",          // the escrow's house id vs the payload's
    "bad-house-inputs-mixed",               // two escrow coins' house ids: a house op's dense id, or a payload's
    "bad-note-claim-escrow-mismatch",       // the escrow's house id vs the payload's
    "bad-note-collect-escrow-mismatch",     // the escrow's house id vs the payload's
    "bad-note-demand-upgrade-prior",        // the payload's prior demand height vs the coin's
    "bad-note-inputs-mixed-demand",         // two coins' demand heights (their DEMANDs' connect heights)
    "bad-note-protest-tag-mismatch",        // the payload's demand tag vs the coin's
    "bad-note-swap-claim-inputs",           // the escrow's house id vs the payload's (its other site: bytes)
    "bad-note-transfer-demand-mismatch",    // the payload's demand height vs the coin's
    "bad-token-collect-escrow-mismatch",    // the escrow's house id vs the payload's
    "bad-txns-coin-form",                   // the coin's form (a later release may open forms)
    "bad-txns-inputs-missingorspent",       // the UTXO set (ATMP answers missing inputs first)
    "bad-txns-premature-spend-of-coinbase", // the coin's height (Invalid: 0 already)
    // Behind a release switch (R6):
    "bad-deposit-demand-choice-not-yet", "bad-deposit-discharge-choice-not-yet", "bad-deposit-protest-choice-not-yet",
    "bad-house-charter-not-yet", "bad-house-rate-not-yet", "bad-house-vault-not-yet", "bad-issued-op-not-yet",
    "bad-issued-op-replaced", "bad-issued-pool-kind", "bad-note-demand-choice-not-yet",
    "bad-note-redeem-discharge-choice-not-yet", "bad-pool-closed",
    // The family rules' switch (FamilyRulesOn; regtest only): new refusals from it, none below it
    "bad-asset-genesis-headline-table",     // a code point of asset_headline_table.h
    "bad-withdrawal-address-encoding",      // a withdrawal address string not in its own base58check or bech32 encoding
    "bad-bill-discount-own-acceptance",     // the house's custody key or a partner's in its record accepted the bill
    "bad-deposit-claim-flag",               // the escrow-change byte above 1
    "bad-issued-pool-custody-value",        // the token custody's sats other than the coin value
    "bad-txns-spend-house-coin",            // WINDDOWN may spend the lists from the family rules' switch (its row's
                                            // ESC_FROM_SWITCH, read through OpMaySpendHouseEscrow)
    // Inside a checker's MempoolRefusalScoresZero scope (0 on the mempool path already):
    "bad-bill-claim-early", "bad-bill-claim-house-held", "bad-bill-claim-inactive", "bad-bill-claim-sig",
    "bad-bill-discount-already-held", "bad-bill-discount-approvers", "bad-bill-discount-bill-mismatch",
    "bad-bill-discount-book-overflow", "bad-bill-discount-capital-cap", "bad-bill-discount-custody-key",
    "bad-bill-discount-expired", "bad-bill-discount-expiry-far", "bad-bill-discount-fee", "bad-bill-discount-height",
    "bad-bill-discount-house-status", "bad-bill-discount-inactive", "bad-bill-discount-link-sig",
    "bad-bill-discount-match-funding", "bad-bill-discount-matured", "bad-bill-discount-no-house",
    "bad-bill-discount-not-holder", "bad-bill-discount-payment", "bad-bill-discount-priors",
    "bad-bill-discount-rate-stale", "bad-bill-discount-reserve-cap", "bad-bill-discount-seller-side-payment",
    "bad-bill-discount-seller-sig", "bad-bill-discount-tenor", "bad-bill-duplicate", "bad-bill-endorse-fee",
    "bad-bill-endorse-height", "bad-bill-endorse-house-held", "bad-bill-endorse-inactive",
    "bad-bill-endorse-not-holder", "bad-bill-endorse-sig", "bad-bill-hclaim-approvers", "bad-bill-hclaim-bill-mismatch",
    "bad-bill-hclaim-book-underflow", "bad-bill-hclaim-early", "bad-bill-hclaim-house-failed",
    "bad-bill-hclaim-inactive", "bad-bill-hclaim-no-house", "bad-bill-hclaim-priors", "bad-bill-hclaimescrow-early",
    "bad-bill-hretire-bill-mismatch", "bad-bill-hretire-book-underflow", "bad-bill-hretire-house-failed",
    "bad-bill-hretire-inactive", "bad-bill-hretire-no-house", "bad-bill-hretire-payment", "bad-bill-hretire-priors",
    "bad-bill-hretire-sig", "bad-bill-hretireescrow-notes-insolvent", "bad-bill-hretireescrow-sig",
    "bad-bill-hretireescrow-units-exceed-minted", "bad-bill-hretirenotes-bill-mismatch",
    "bad-bill-hretirenotes-book-underflow", "bad-bill-hretirenotes-house-failed", "bad-bill-hretirenotes-inactive",
    "bad-bill-hretirenotes-no-house", "bad-bill-hretirenotes-payment", "bad-bill-hretirenotes-priors",
    "bad-bill-hretirenotes-sig", "bad-bill-hretirenotes-units-exceed-minted", "bad-bill-issue-acceptor-sig",
    "bad-bill-issue-drawer-sig", "bad-bill-issue-maturity-past", "bad-bill-issue-ref-house",
    "bad-bill-issue-ref-no-rate", "bad-bill-issue-tenor", "bad-bill-recourse-early", "bad-bill-recourse-escrow-house",
    "bad-bill-recourse-escrow-payment", "bad-bill-recourse-escrowed", "bad-bill-recourse-house-closed",
    "bad-bill-recourse-house-held", "bad-bill-recourse-no-deficiency", "bad-bill-recourse-not-liable",
    "bad-bill-recourse-payer-sig", "bad-bill-recourse-payment", "bad-bill-recourse-priors", "bad-bill-recourse-status",
    "bad-bill-recourse-stray-escrow", "bad-bill-retire-house-held", "bad-bill-retire-inactive",
    "bad-bill-retire-payment", "bad-bill-retire-sig", "bad-bill-titlerelease-active", "bad-bill-titlerelease-escrowed",
    "bad-bill-titlerelease-house", "bad-bill-titlerelease-house-failed", "bad-bill-unknown",
    "bad-deposit-claim-collecting", "bad-deposit-claim-escrow-inflation", "bad-deposit-claim-escrow-script",
    "bad-deposit-claim-house-closed", "bad-deposit-claim-no-price", "bad-deposit-claim-no-receipt",
    "bad-deposit-claim-not-insolvent", "bad-deposit-claim-over-entitlement", "bad-deposit-claim-sig",
    "bad-deposit-claim-stray-escrow", "bad-deposit-claim-swaps-pending", "bad-deposit-claim-underflow",
    "bad-deposit-demand-custody-script", "bad-deposit-demand-early", "bad-deposit-demand-house-status",
    "bad-deposit-demand-no-receipt", "bad-deposit-demand-payout-script", "bad-deposit-demand-preauth-sig",
    "bad-deposit-discharge-accounting", "bad-deposit-discharge-brassage-missing",
    "bad-deposit-discharge-brassage-script", "bad-deposit-discharge-brassage-short",
    "bad-deposit-discharge-brassage-unexpected", "bad-deposit-discharge-custody", "bad-deposit-discharge-house-key",
    "bad-deposit-discharge-house-status", "bad-deposit-discharge-no-receipt", "bad-deposit-discharge-payout-script",
    "bad-deposit-discharge-preauth-sig", "bad-deposit-discharge-prior", "bad-deposit-discharge-stray-escrow",
    "bad-deposit-discharge-token-frozen", "bad-deposit-discharge-underpaid", "bad-deposit-not-matured",
    "bad-deposit-originate-approver", "bad-deposit-originate-house-not-open", "bad-deposit-originate-match-funding",
    "bad-deposit-originate-not-future", "bad-deposit-originate-over-cap", "bad-deposit-originate-rate-stale",
    "bad-deposit-originate-term-too-long", "bad-deposit-protest-custody", "bad-deposit-protest-custody-script",
    "bad-deposit-protest-early", "bad-deposit-protest-house-status", "bad-deposit-protest-no-demand-height",
    "bad-deposit-protest-payout-script", "bad-deposit-protest-preauth-sig", "bad-deposit-protest-prior",
    "bad-deposit-protest-sig", "bad-deposit-transfer-no-receipt", "bad-deposit-transfer-sig",
    "bad-deposit-transfer-terms-mismatch", "bad-deposit-unknown-house", "bad-deposit-withdraw-accounting",
    "bad-deposit-withdraw-house-not-open", "bad-deposit-withdraw-no-receipt", "bad-deposit-withdraw-sig",
    "bad-deposit-withdraw-underpaid", "bad-escrow-change-zero", "bad-escrow-list-full", "bad-escrow-reserve-zero",
    "bad-house-admit-already-partner",
    "bad-house-admit-approver", "bad-house-admit-closed", "bad-house-admit-escrow", "bad-house-admit-expired",
    "bad-house-admit-expiry-far", "bad-house-admit-full", "bad-house-admit-new-sig", "bad-house-admit-tier",
    "bad-house-attest-approver", "bad-house-attest-closed", "bad-house-attest-future", "bad-house-attest-monotone",
    "bad-house-attest-priors", "bad-house-attest-stale", "bad-house-attest-sum", "bad-house-attest-token-proofs-not-active", "bad-house-charter-approver",
    "bad-house-charter-closed", "bad-house-charter-duplicate", "bad-house-charter-full", "bad-house-charter-house",
    "bad-house-charter-index", "bad-house-charter-last", "bad-house-charter-mismatch",
    "bad-house-charter-native-burnmin", "bad-house-charter-native-kind", "bad-house-charter-native-token",
    "bad-house-charter-removing", "bad-house-classid-taken", "bad-house-close-book-open", "bad-house-close-closed",
    "bad-house-close-collecting", "bad-house-close-fund", "bad-house-close-no-price", "bad-house-close-not-insolvent",
    "bad-house-close-payout", "bad-house-close-stray", "bad-house-close-swaps-pending", "bad-house-close-underfunded",
    "bad-house-close-vout", "bad-house-close-window-open", "bad-house-defer-approver", "bad-house-defer-attest-stale",
    "bad-house-defer-episode-cap", "bad-house-defer-lock-script", "bad-house-defer-lock-short",
    "bad-house-defer-not-stressed", "bad-house-defer-priors", "bad-house-defer-stray-escrow", "bad-house-duplicate",
    "bad-house-exit-approver", "bad-house-exit-below-threshold", "bad-house-exit-cap", "bad-house-exit-closed",
    "bad-house-exit-partner", "bad-house-exit-partner-tail", "bad-house-exit-sig", "bad-house-exit-tier",
    "bad-house-member-already", "bad-house-member-approver", "bad-house-member-cap", "bad-house-member-not-active",
    "bad-house-member-not-final", "bad-house-member-op", "bad-house-member-op-route", "bad-house-member-open-house",
    "bad-house-member-own-key", "bad-house-member-prior-count", "bad-house-members-only-script",
    "bad-house-merge-input-unseen", "bad-house-merge-not-listed", "bad-house-merge-output",
    "bad-house-merge-parts-full", "bad-house-merge-pledge-left", "bad-house-merge-pledge-not-yet", "bad-house-merge-sum",
    "bad-house-merge-tagged-input", "bad-house-not-member", "bad-house-rate-approver", "bad-house-rate-closed",
    "bad-house-rate-house", "bad-house-reclaim-cap", "bad-house-reclaim-early", "bad-house-reclaim-not-own-pledge",
    "bad-house-reclaim-not-tail", "bad-house-reclaim-partner", "bad-house-reclaim-stressed",
    "bad-house-reclaim-wrong-partner", "bad-house-redeem-only", "bad-house-release-approver",
    "bad-house-release-not-open", "bad-house-release-nothing-locked", "bad-house-release-stray-escrow",
    "bad-house-release-wrong-escrow", "bad-house-settle-already", "bad-house-settle-book-open",
    "bad-house-settle-collecting", "bad-house-settle-fund", "bad-house-settle-no-price", "bad-house-settle-no-residual",
    "bad-house-settle-notes-outstanding", "bad-house-settle-payout", "bad-house-settle-stray-escrow",
    "bad-house-settle-swaps-outstanding", "bad-house-settle-swaps-pending", "bad-house-settle-underfunded",
    "bad-house-settle-vout", "bad-house-topup-closed", "bad-house-topup-escrow", "bad-house-topup-merge-not-young",
    "bad-house-topup-merge-required", "bad-house-topup-outpoint-cap", "bad-house-topup-partner",
    "bad-house-topup-partner-tail", "bad-house-topup-sig", "bad-house-unknown", "bad-house-vault-approver",
    "bad-house-vault-closed", "bad-house-vault-duplicate", "bad-house-vault-full", "bad-house-vault-house",
    "bad-house-vault-index", "bad-house-vault-mismatch", "bad-house-winddown-approver", "bad-house-winddown-book-open",
    "bad-house-winddown-change-payout", "bad-house-winddown-closed", "bad-house-winddown-escrow-input",
    "bad-house-winddown-liabilities", "bad-house-winddown-pledge", "bad-house-winddown-shortfall",
    "bad-issued-burn-form-refused", "bad-issued-burn-lp", "bad-issued-burn-supply", "bad-issued-burn-token",
    "bad-issued-create-exists", "bad-issued-create-fee", "bad-issued-create-sidechain-obj", "bad-issued-create-sig",
    "bad-issued-freeze-coin", "bad-issued-freeze-direction", "bad-issued-freeze-no-key", "bad-issued-freeze-sig",
    "bad-issued-freeze-spent", "bad-issued-freeze-token", "bad-issued-freeze-total", "bad-issued-freeze-units",
    "bad-issued-frozen-flow", "bad-issued-mint-sig", "bad-issued-mint-supply", "bad-issued-mint-token",
    "bad-issued-pool-custody-in", "bad-issued-pool-exists", "bad-issued-pool-freeze-key", "bad-issued-pool-lp-amount",
    "bad-issued-pool-lp-prior", "bad-issued-pool-reserves", "bad-issued-pool-swap-amount", "bad-issued-pool-token",
    "bad-issued-pool-unknown", "bad-issued-rotate-freeze-sig", "bad-issued-rotate-frozen", "bad-issued-rotate-lp",
    "bad-issued-rotate-no-freeze-key", "bad-issued-rotate-same", "bad-issued-rotate-sig", "bad-note-claim-collecting",
    "bad-note-claim-escrow-inflation", "bad-note-claim-escrow-script", "bad-note-claim-house-closed",
    "bad-note-claim-no-price", "bad-note-claim-not-insolvent", "bad-note-claim-over-entitlement", "bad-note-claim-sig",
    "bad-note-claim-stray-escrow", "bad-note-claim-swaps-pending", "bad-note-claim-underflow",
    "bad-note-demand-custody-script", "bad-note-demand-house-closed", "bad-note-demand-preauth-queue-required",
    "bad-note-demand-preauth-required", "bad-note-demand-preauth-script-escrow",
    "bad-note-demand-preauth-script-unpayable", "bad-note-demand-preauth-sig-invalid",
    "bad-note-demand-queue-not-deferred", "bad-note-demand-sig", "bad-note-lock-approver", "bad-note-lock-house-status",
    "bad-note-lock-members-only", "bad-note-lock-over-outstanding", "bad-note-lock-sig", "bad-note-mint-approver",
    "bad-note-mint-house-not-open", "bad-note-mint-over-cap", "bad-note-mint-rate-stale",
    "bad-note-mint-under-reserved", "bad-note-protest-custody-script",
    "bad-note-protest-early", "bad-note-protest-mixed-demand", "bad-note-protest-prior", "bad-note-protest-sig",
    "bad-note-protest-status", "bad-note-protest-tag", "bad-note-redeem-brassage-missing",
    "bad-note-redeem-brassage-no-price", "bad-note-redeem-brassage-script", "bad-note-redeem-brassage-short",
    "bad-note-redeem-brassage-unexpected", "bad-note-redeem-deferred", "bad-note-redeem-discharge-house-key",
    "bad-note-redeem-discharge-mixed-demand", "bad-note-redeem-discharge-payout-script",
    "bad-note-redeem-discharge-sig-invalid", "bad-note-redeem-discharge-sum", "bad-note-redeem-discharge-token-frozen",
    "bad-note-redeem-house-closed", "bad-note-redeem-interest-short", "bad-note-redeem-sig",
    "bad-note-redeem-stray-escrow", "bad-note-redeem-underflow", "bad-note-swap-claim-amount",
    "bad-note-swap-claim-collecting", "bad-note-swap-claim-early", "bad-note-swap-claim-escrow-script",
    "bad-note-swap-claim-house-closed", "bad-note-swap-claim-lapsed", "bad-note-swap-claim-no-price",
    "bad-note-swap-claim-not-insolvent", "bad-note-swap-claim-payout", "bad-note-swap-claim-settled",
    "bad-note-swap-claim-stray-escrow", "bad-note-swap-claim-swaps-pending", "bad-note-swap-expire-early",
    "bad-note-swap-expired", "bad-note-swap-hash-used", "bad-note-swap-house-closed", "bad-note-swap-late",
    "bad-note-swap-no-rate", "bad-note-swap-not-pending", "bad-note-swap-pay-amount", "bad-note-swap-pay-house",
    "bad-note-swap-pay-insolvent", "bad-note-swap-pay-protest-flag", "bad-note-swap-payout-script",
    "bad-note-swap-preimage", "bad-note-swap-protest-early", "bad-note-swap-protest-priors",
    "bad-note-swap-protest-status", "bad-note-swap-settled", "bad-note-swap-sig", "bad-note-swap-spread-owed",
    "bad-note-swap-token", "bad-note-swap-unknown", "bad-note-transfer-sig", "bad-note-unlock-approver",
    "bad-note-unlock-house-status", "bad-note-unlock-over-locked", "bad-pool-add-sig", "bad-pool-already-exists",
    "bad-pool-create-approver", "bad-pool-create-creator-sig", "bad-pool-create-house-not-open",
    "bad-pool-members-only-house", "bad-pool-priors-mismatch", "bad-pool-remove-sig", "bad-pool-retire-approver",
    "bad-pool-retire-no-dest", "bad-pool-retire-priors-mismatch", "bad-pool-retire-trigger-not-insolvent",
    "bad-pool-retire-trigger-partner", "bad-pool-retire-trigger-settled", "bad-pool-retire-trigger-sig",
    "bad-pool-retire-underflow", "bad-pool-swap-formula", "bad-pool-swap-sig", "bad-pool-unknown-house",
    "bad-pool-unknown-pool", "bad-pool-wrong-escrow-outpoint", "bad-settle-approver", "bad-settle-band-too-wide",
    "bad-settle-cadence", "bad-settle-expired", "bad-settle-house-ineligible", "bad-settle-net-band-too-wide",
    "bad-settle-net-no-rate", "bad-settle-net-not-attested", "bad-settle-no-rate", "bad-settle-presenter-sig-invalid",
    "bad-settle-priors-mismatch", "bad-settle-residual-dest", "bad-settle-units-exceed-minted",
    "bad-settle-unknown-house", "bad-token-claim-amount", "bad-token-claim-claimed", "bad-token-claim-condition",
    "bad-token-claim-keyset", "bad-token-claim-not-issued", "bad-token-claim-spent", "bad-token-claim-total",
    "bad-token-collect-collected", "bad-token-collect-collecting", "bad-token-collect-duplicate",
    "bad-token-collect-empty", "bad-token-collect-escrow-inflation", "bad-token-collect-escrow-script",
    "bad-token-collect-fee", "bad-token-collect-house-closed", "bad-token-collect-no-price",
    "bad-token-collect-not-insolvent", "bad-token-collect-other-escrow", "bad-token-collect-over-entitlement",
    "bad-token-collect-payout", "bad-token-collect-stray-escrow", "bad-token-collect-swaps-pending",
    "bad-token-collect-underflow", "bad-token-collect-unknown", "bad-token-collect-window-open",
    "bad-token-keyset-approver", "bad-token-keyset-exists", "bad-token-keyset-house-status",
    "bad-token-keyset-members-only", "bad-token-op", "bad-token-post-amount", "bad-token-post-house-status",
    "bad-token-post-keyset",
    // Composed by the checkers' helpers (COMPOSITION in the check; 0 on the mempool path already):
    "bad-bill-discount-reserve-asof-unknown", "bad-bill-discount-reserve-coin-fresh",
    "bad-bill-discount-reserve-coin-immature", "bad-bill-discount-reserve-coin-missing",
    "bad-bill-discount-reserve-coin-script", "bad-bill-discount-reserve-coin-tagged",
    "bad-bill-discount-reserve-coin-token-charter", "bad-bill-discount-reserve-coin-token-kind",
    "bad-bill-discount-reserve-dup-outpoint", "bad-bill-discount-reserve-proof-sig",
    "bad-bill-discount-reserve-spends-reserve", "bad-bill-discount-reserve-stale",
    "bad-bill-discount-reserve-token-count", "bad-bill-hclaimescrow-bill-mismatch",
    "bad-bill-hclaimescrow-book-underflow", "bad-bill-hclaimescrow-house-closed",
    "bad-bill-hclaimescrow-house-not-failed", "bad-bill-hclaimescrow-inactive", "bad-bill-hclaimescrow-no-house",
    "bad-bill-hclaimescrow-payment", "bad-bill-hclaimescrow-priors", "bad-bill-hclaimescrow-stray-escrow",
    "bad-bill-hretire-no-rate", "bad-bill-hretire-rate", "bad-bill-hretireescrow-bill-mismatch",
    "bad-bill-hretireescrow-book-underflow", "bad-bill-hretireescrow-house-closed",
    "bad-bill-hretireescrow-house-not-failed", "bad-bill-hretireescrow-inactive", "bad-bill-hretireescrow-no-house",
    "bad-bill-hretireescrow-no-rate", "bad-bill-hretireescrow-payment", "bad-bill-hretireescrow-priors",
    "bad-bill-hretireescrow-rate", "bad-bill-hretireescrow-stray-escrow", "bad-bill-hretirenotes-no-rate",
    "bad-bill-hretirenotes-rate", "bad-bill-recourse-no-rate", "bad-bill-recourse-rate", "bad-bill-retire-no-rate",
    "bad-bill-retire-rate", "bad-deposit-demand-bid-height", "bad-deposit-demand-bid-height-not-yet",
    "bad-deposit-demand-choice-no-usd-rate", "bad-deposit-demand-choice-token", "bad-deposit-demand-choice-young",
    "bad-deposit-demand-expired", "bad-deposit-demand-no-bid-height", "bad-deposit-discharge-no-rate",
    "bad-deposit-discharge-rate", "bad-deposit-discharge-token-late", "bad-deposit-discharge-token-not-chosen",
    "bad-deposit-discharge-token-own", "bad-deposit-withdraw-no-rate", "bad-deposit-withdraw-rate",
    "bad-house-attest-asof-unknown", "bad-house-attest-coin-fresh", "bad-house-attest-coin-immature",
    "bad-house-attest-coin-missing", "bad-house-attest-coin-script", "bad-house-attest-coin-tagged",
    "bad-house-attest-coin-token-charter", "bad-house-attest-coin-token-kind", "bad-house-attest-spends-reserve",
    "bad-house-attest-token-count", "bad-house-close-incomplete", "bad-house-close-unlisted-escrow",
    "bad-house-rate-usd-rise", "bad-house-rate-usd-same-block", "bad-house-rate-usd-spread",
    "bad-house-settle-incomplete", "bad-house-settle-unlisted-escrow", "bad-house-winddown-incomplete",
    "bad-house-winddown-unlisted-escrow", "bad-note-demand-bid-height",
    "bad-note-demand-bid-height-not-yet", "bad-note-demand-choice-no-usd-rate", "bad-note-demand-choice-token",
    "bad-note-demand-choice-young", "bad-note-demand-expired", "bad-note-demand-no-bid-height",
    "bad-note-mint-reserve-asof-unknown", "bad-note-mint-reserve-coin-fresh", "bad-note-mint-reserve-coin-immature",
    "bad-note-mint-reserve-coin-missing", "bad-note-mint-reserve-coin-script", "bad-note-mint-reserve-coin-tagged",
    "bad-note-mint-reserve-coin-token-charter", "bad-note-mint-reserve-coin-token-kind",
    "bad-note-mint-reserve-dup-outpoint", "bad-note-mint-reserve-proof-sig", "bad-note-mint-reserve-spends-reserve",
    "bad-note-mint-reserve-stale", "bad-note-mint-reserve-token-count", "bad-note-redeem-discharge-token-late",
    "bad-note-redeem-discharge-token-not-chosen", "bad-note-redeem-discharge-token-own", "bad-note-redeem-no-rate",
    "bad-note-redeem-rate", "bad-note-swap-expire-no-rate", "bad-note-swap-expire-rate", "bad-note-swap-pay-no-rate",
    "bad-note-swap-pay-rate", "bad-note-swap-rate",
    // AcceptToMemoryPool's own, and the stale sweep's: the pool, the tip, the clock, fees or a record:
    "asset-unconfirmed-parent", "bad-house-charter-ahead", "bad-house-charter-stale", "bad-house-rate-ahead",
    "bad-house-rate-nokey", "bad-house-rate-rise", "bad-house-rate-same-block", "bad-house-rate-sig",
    "bad-house-rate-spread", "bad-house-rate-stale", "bad-house-vault-ahead", "bad-house-vault-stale",
    "bad-note-unknown-house", "bad-token-claim-duplicate", "bad-token-claim-not-insolvent",
    "bad-token-claim-window-closed", "bill-op-in-mempool", "credit-binding-not-active",
    "free-yield-incomer-replaceable", "freeze-target-pending", "freeze-target-spent-in-mempool",
    "house-member-op-in-mempool", "house-op-in-mempool", "house-op-settle-in-mempool", "house-rate-op-in-mempool",
    "house-rate-setkey-in-mempool", "house-slot-op-in-mempool", "insufficient fee", "invalid-withdrawal-unpayable",
    "issued-mint-supply-pending", "issued-pool-lp-op-pending", "mempool full", "mempool min fee not met",
    "no-witness-yet", "non-BIP68-final", "non-final", "pool-op-in-mempool", "refund-already-in-mempool",
    "replacement-adds-unconfirmed", "settle-house-op-in-mempool", "spends-coin-pending-freeze", "swap-op-pending",
    "token-claim-pending", "token-slot-pending", "too many potential replacements", "too-long-mempool-chain",
    "txn-already-in-mempool", "txn-already-known", "txn-mempool-conflict", "txn-mempool-conflict-merge-yields",
    "unconfirmed-credit-parent", "unconfirmed-stamp-parent", "verify-withdrawal-refund-invalid", "withdrawal-not-new",
    // Block-only, reading a side record (bundles, deposits, withdrawals, shortfalls) or the UTXO set:
    "bad-bundle-block-mark", "bad-bundle-block-refund", "bad-bundle-invalid", "bad-bundle-mark-duplicate",
    "bad-bundle-mark-not-pending", "bad-bundle-not-new", "bad-bundle-still-pending", "bad-deposit-duplicate",
    "bad-header-withdrawal-bundle-commit", "bad-header-withdrawal-bundle-nonnull", "bad-shortfall-duplicate",
    "bad-shortfall-expected", "bad-txns-BIP30", "bad-withdrawal-bundle-commit", "bad-withdrawal-not-new",
    "bad-withdrawal-unpayable", "invalid-deposit-missing-output", "no-withdrawal-bundle-commit",
    "verify-withdrawal-refund-duplicate", "verify-withdrawal-refund-missing-payout",
    // The family switch's byte rules (CheckSwitchByteRules): pure in the tx's bytes, but on only from the switch
    // height, so they read the tip; their callers already give 0 in the mempool and 100 in a block:
    "bad-txns-family-output-fund",          // a fund output from an op that doesn't pay the fund
    "bad-txns-family-output-untagged",      // a family script the tx's own coin tags don't record
    "bad-txns-optrue-scriptsig",            // a scriptSig on a family OP_TRUE input (reads the spent coins' scripts)
    // Refactor pkg 1's BINDING, ARITH and RULE-A steps (B1 to A3, S10): each behind the family rules' switch (R6), the
    // clock or a record, issued inside its checker's MempoolRefusalScoresZero scope, so 0 in the mempool already:
    "bad-bill-discount-chain-full",         // from the switch: a bill chain's link past BILL_ENDORSE_MAX_LINKS
    "bad-bill-endorse-chain-full",          // the same, by ENDORSE
    "bad-bill-issue-expired", "bad-bill-issue-expiry-far", "bad-bill-issue-no-expiry",      // ISSUE's acceptance
    "bad-bill-issue-trailer-early",                                                         // (ApprovalExpiryRefusal)
    "bad-house-defer-expired", "bad-house-defer-expiry-far", "bad-house-defer-no-expiry",   // a house approval's
    "bad-house-defer-trailer-early", "bad-house-exit-expired", "bad-house-exit-expiry-far", // expiry: the clock, and
    "bad-house-exit-no-expiry", "bad-house-exit-trailer-early", "bad-house-release-expired", // the switch for the
    "bad-house-release-expiry-far", "bad-house-release-no-expiry",                          // field and the trailer
    "bad-house-release-trailer-early", "bad-house-winddown-expired", "bad-house-winddown-expiry-far",
    "bad-house-winddown-no-expiry", "bad-house-winddown-trailer-early",
    "bad-house-exit-self-approver",         // from the switch: the expelled partner among its approvers
    "bad-deposit-claim-book-underflow",     // the house record's deposit book (DepositBookExit)
    "bad-deposit-discharge-book-underflow", // the same
    "bad-deposit-withdraw-book-underflow",  // the same
    "bad-note-demand-preauth-coins",        // from the switch: a pre-authorised demand under 1 g in more than one coin
    "bad-token-claim-keyset-txids",         // from the switch: the keyset records' txids, required
    "bad-token-claim-tries",                // from the switch: the claim's hash-to-curve tries within its budget
    "bad-token-claim-trailer-early",        // below a configured switch: the trailer refused
    // The two-step failed-house claims (D-2026-12-24-4): the switch (-not-active, the one-step claims' -two-step),
    // the house record, its clock and the claim records, each issued inside its checker's MempoolRefusalScoresZero
    // scope (0 on the mempool path already):
    "bad-claim-register-house-closed", "bad-claim-register-not-active", "bad-claim-register-not-insolvent",
    "bad-claim-register-total", "bad-claim-register-window-closed", "bad-deposit-claim-register-house-closed",
    "bad-deposit-claim-register-not-active", "bad-deposit-claim-register-not-insolvent",
    "bad-deposit-claim-register-total", "bad-deposit-claim-register-window-closed", "bad-deposit-claim-two-step",
    "bad-house-close-claims-unpaid", "bad-house-close-token-claims-unpaid", "bad-house-settle-claims-unpaid",
    "bad-house-settle-token-claims-unpaid", "bad-note-claim-two-step", "bad-note-collect-book-underflow",
    "bad-note-collect-collected", "bad-note-collect-collecting", "bad-note-collect-escrow-inflation",
    "bad-note-collect-escrow-script", "bad-note-collect-fee", "bad-note-collect-house-closed",
    "bad-note-collect-no-price", "bad-note-collect-not-active", "bad-note-collect-not-insolvent",
    "bad-note-collect-other-escrow", "bad-note-collect-over-entitlement", "bad-note-collect-payout",
    "bad-note-collect-stray-escrow", "bad-note-collect-swaps-pending", "bad-note-collect-underflow",
    "bad-note-collect-unknown",
    // Moved from BYTES: the residual band reads the houses' rates (0 in the mempool already) and, from A3, the switch.
    // Its two shape sites (the floor alone) now give 0 in the mempool instead of 100; 100 in a block as before.
    "bad-settle-band",
    // Block-only, from the family rules' switch (R6): the per-block budgets of legacy signature operations, counted
    // over the coins each tx spends (ConnectBlock):
    "bad-blk-legacy-sigops",                // the block's sum past MAX_BLOCK_LEGACY_SIGOPS
    "bad-txns-legacy-sigops",               // one tx past MAX_TX_LEGACY_SIGOPS
    "bad-blk-sigchecks",                    // the block's signature checks (GetTxCheckUnits) and UNITS_WALK a walk unit
                                            // past MAX_BLOCK_CHECK_UNITS
    "bad-txns-sigchecks",                   // one tx past MAX_TX_CHECK_UNITS
    "bad-blk-walk-units",                   // block-only, from the switch: the per-block budget reads the house records
};

// L1: a block refused on a definite L1 answer about a fixed L1 block: 10 on the block path.
static const char* const BAN_L1[] = {
    "bad-bmm", "bad-bmm-time", "bad-bundle-mark-l1", "bad-deposit-l1", "bad-shortfall-below-start", "bad-shortfall-l1",
    "bad-shortfall-l1-order", "bad-shortfall-l1-unlisted", "invalid-deposit-amount",
};

// CORE10: Core's own 10 for a block or header batch whose parent we don't have.
static const char* const BAN_CORE10[] = {
    "prev-blk-not-found",
};

// ZERO: the closed block-path-0 list (R7), each with its tag: L1-REORG (the L1 reorg that reverses it), RELAY or
// SELF (the postcondition our own code failed).
static const char* const BAN_ZERO[] = {
    "bad-mc-prev-orphaned",    /* L1-REORG: the anchor left the L1 main chain; the flip-back clears it (import only) */
    "duplicate",               /* RELAY: a header we hold, marked invalid; honest relays repeat it */
    "bad-op-table-apply",      /* SELF: the op table and the code disagree on an op (refused on regtest only) */
    "bad-house-stale-base",    /* SELF: a house staged from a stale copy */
    "bad-bundle-hash-null",    /* SELF: a null bundle hash after a passing VerifyWithdrawalBundles */
    "bad-prevblk-selfcheck",   /* SELF: the parent failed only one of our own self-checks (its child entry) */
    "bad-prevblk-l1-orphaned", /* L1-REORG: the parent's L1 anchor left the L1 main chain; the flip-back clears it */
};

// NODE: can't tell (a missing record, the node's own release switch or clock). state.Error or a damaged read (the
// open DamageScope), never scored (R4).
static const char* const BAN_NODE[] = {
    "bad-clock-record-missing", "bad-house-charter-noclock", "bad-house-merge-parts-damaged", "bad-house-rate-noclock",
    "bad-note-swap-noclock", "bad-note-swap-protest-clock", "chain-dormant", "time-too-new",
};

// HELD (keeps today's score though it reads state, until the row the check names is decided, R5): none now. Add a
// BAN_HELD list, and its line in BAN_ALL, for the next one.

struct BanList {
    const char* const* begin;
    const char* const* end;
    BanClass c;
};

#define BAN_LIST(a, c) {std::begin(a), std::end(a), c}
static const BanList BAN_ALL[] = {
    BAN_LIST(BAN_BYTES, BanClass::BYTES), BAN_LIST(BAN_STATE, BanClass::STATE), BAN_LIST(BAN_L1, BanClass::L1),
    BAN_LIST(BAN_CORE10, BanClass::CORE10), BAN_LIST(BAN_ZERO, BanClass::ZERO), BAN_LIST(BAN_NODE, BanClass::NODE),
};
#undef BAN_LIST

} // namespace

std::vector<std::pair<const char*, BanClass>> RefusalBanEntries()
{
    std::vector<std::pair<const char*, BanClass>> v;
    for (const BanList& l : BAN_ALL)
        for (const char* const* p = l.begin; p != l.end; ++p)
            v.emplace_back(*p, l.c);
    return v;
}

BanClass RefusalBanClass(const std::string& strReason, bool& fKnown)
{
    static const std::unordered_map<std::string, BanClass> mapClass = [] {
        std::unordered_map<std::string, BanClass> m;
        for (const auto& e : RefusalBanEntries())
            m.emplace(e.first, e.second);   // each reason is in one list (R1; ban_score_tests)
        return m;
    }();
    std::string strKey = strReason.substr(0, strReason.find('('));   // a strprintf'd reason: its head
    while (!strKey.empty() && strKey.back() == ' ')
        strKey.pop_back();
    const auto it = mapClass.find(strKey);
    fKnown = it != mapClass.end();
    return fKnown ? it->second : BanClass::BYTES;
}

// The three self-check reasons (BAN_ZERO's SELF entries but their child): only these mark BLOCK_FAILED_SELF.
static const char* const SELF_CHECK_REASONS[] = {"bad-op-table-apply", "bad-house-stale-base", "bad-bundle-hash-null"};

bool IsSelfCheckReason(const std::string& strReason)
{
    for (const char* psz : SELF_CHECK_REASONS)
        if (strReason == psz)
            return true;
    return false;
}

// The noclock reasons (BAN_NODE): the rate, swap and charter checks' read of the chain clock.
static const char* const NO_CLOCK_REASONS[] = {"bad-house-rate-noclock", "bad-note-swap-noclock", "bad-house-charter-noclock"};

bool IsNoClockReason(const std::string& strReason)
{
    for (const char* psz : NO_CLOCK_REASONS)
        if (strReason == psz)
            return true;
    return false;
}

static std::atomic<uint64_t> g_nSelfCheckLines{0};

std::string SelfCheckLine(const std::string& strReason, const std::string& strDetail)
{
    return strprintf("%s %s: %s", SELF_CHECK_TAG, strReason, strDetail);
}

uint64_t SelfCheckLinesForTest() { return g_nSelfCheckLines.load(); }

void LogSelfCheck(const std::string& strReason, const std::string& strDetail)
{
    LogPrintf("%s\n", SelfCheckLine(strReason, strDetail));
    g_nSelfCheckLines++;
}

bool RefuseSelfCheck(CValidationState& state, const std::string& strReason, const std::string& strDetail)
{
    LogSelfCheck(strReason, strDetail);
    return state.DoS(0, false, REJECT_INVALID, strReason);
}

static std::atomic<const char*> g_pszSelfCheckFault{nullptr};

bool SelfCheckFaultForTest(const char* pszReason)
{
    const char* const psz = g_pszSelfCheckFault.load(std::memory_order_relaxed);
    return psz != nullptr && std::strcmp(psz, pszReason) == 0;
}

void SetSelfCheckFaultForTest(const char* pszReason)
{
    g_pszSelfCheckFault.store(pszReason, std::memory_order_relaxed);
}
