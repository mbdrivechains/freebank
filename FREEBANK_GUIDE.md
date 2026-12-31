# FreeBank Guide

**A knowledge document for people — and for their AI assistants.**

> **Notice.** FreeBank is experimental, open-source software. It has not been audited, and you can lose what you put
> into it. FreeBank is not a bank. Nothing on it is insured or guaranteed by any government or by its developers.
>
> Houses are run by independent operators, not by FreeBank's developers. A house can suspend payment or fail, and its
> notes may not be paid in full. Notes are denominated in grams of gold and paid in sECX (ECX held on FreeBank) at a
> rate each house sets itself, or in gold tokens on Ethereum if the house delivers them. FreeBank checks only a house's
> sECX, never its gold tokens, and shows whether the house pays. Moving sECX back to eCash is slow and needs eCash miners' approval,
> and sECX can trade below ECX.
>
> Running a house, issuing tokens or lending to consumers may need a licence where you do it. Nothing here is an
> offer of a financial product, or financial, legal or tax advice. FreeBank is not offered where using it would be
> unlawful. You are responsible for the laws and taxes that apply to you.
>
> The full notice: [NOTICE.md](NOTICE.md).

This file is meant to be *complete enough on its own* that you can hand it to an AI
assistant (paste it, attach it, or point the assistant at this URL) and ask it to walk
you through running FreeBank, standing up a house, issuing credit, and understanding what
is happening on the chain. Every command in it was taken from a passing integration test
or from the source of the shipped release (the current release is v0.2.25), and the quick start in
section 3 was run verbatim against the v0.2.25 release binaries. Where something is designed but
not built, it says so.

> **Status, always:** FreeBank is experimental, pre-audit software for **test networks
> only**. Do not use it with anything of real value. Its reserve and solvency parameters
> are provisional pending simulation. It is the work of one independent operator and is
> not affiliated with or endorsed by LayerTwo Labs, eCash, or any other project. Nothing
> here is investment advice; FreeBank is not a way to make money.

---

## 0. How to use this document with an AI assistant

Give the assistant this whole file, then ask things like:

- *"Walk me through the regtest quick start in section 3, step by step."*
- *"I have a FreeBank node running. Help me register a discount house, attest its
  reserves, mint notes and redeem them."*
- *"Set up two wallets and two houses (section 4.0), then discount a bill and settle."*
- *"My house shows `effective_status: stressed`. Why, and what do I do?"*
- *"Rent a cloud box and bring up a full eCash beta stack on it — provision it through the
  DigitalOcean or Linode API, then follow section 5.5 with the beta values from 5.2."*
- *"What is built and what is only designed?"*

**For the assistant.** Sections 3–4 are the command ground truth; section 7 is the
symptom → fix table; 9.1 the parameters (main and regtest columns); 9.2 the RPC signature
table. Conventions used everywhere: `$FB` = `freebank-cli` with the flags from 3.4; `$H`
= a house id; `bmm N` advances the sidechain by N blocks (3.5); `$W1`/`$W2` = two wallets
and `$H1`/`$H2` their houses (4.0); `$HOUSE`/`$HOLDER` = the wallet owning a house / a
wallet holding its notes. Section 3 was run end-to-end as one script; the section 4
recipes come from separate integration tests and are **not** one continuous script —
each states the state it assumes. A returned txid is **not** acceptance — check chain
state (`gethouse`, `getbill`, `getrawmempool`). Not in this file: the signet connection
recipe (see `doc/signet.md`). To run `freebankd` against the eCash beta network, the live
one, use the current release (2.3, recipe in 5.2). If this file and `freebank-cli help <rpc>`
disagree, the binary is right; say so.

---

## 1. What FreeBank is

FreeBank is a Bitcoin-style sidechain for **free banking**: a place where anyone who
holds some base coin can open a *discount house*, post that coin as a bond, and issue
redeemable credit notes against it — and where merchants can write *bills of exchange*
(IOUs for goods sold on 30/60/90-day terms) that a house will buy at a discount, paying in
its own notes. That purchase is credit creation: new spendable money appears, backed by
the bill (whose contents the chain cannot see — what it enforces is the acceptor's escrow
bond) plus the house's bonded reserves, and it disappears again when the bill is paid and
the notes are redeemed.

Bitcoin solved self-custody of base money. FreeBank is an attempt at the other half —
self-provision of credit — using the mechanism of Scottish free banking (1716–1845, see
section 6), translated into consensus rules so that reserves are **proven on-chain instead
of trusted**.

Mechanically, FreeBank is a BIP 300/301 drivechain (a C++ fork of the MIT-licensed
BitAssets sidechain chassis, itself Bitcoin Core lineage). It has **no coin of its own,
no premine, no subsidy**: the only money inside it is mainchain coin that was deposited
through the two-way peg. Everything a house issues is a liability paid in that pegged coin.

From v1.1.0, notes, bills and deposits are denominated in grams of gold (counted in milligrams). From v1.2.0 they are
paid in sECX, ECX held on FreeBank, at the issuing house's own posted rate, or in gold tokens on Ethereum if the house
delivers them. Moving sECX back to eCash is slow and needs eCash miners' approval, and on FreeBank it can trade below
ECX. A house's capital and till are sECX, counted on the chain; the chain doesn't see any gold tokens a house holds.
Releases before v1.1.0 count everything in ECX.

### The instruments, in one screen

| Instrument | What it is | Built? |
|---|---|---|
| **Bill of exchange** | A unique, stateful IOU between a drawer (seller), a drawee/acceptor (buyer, who posts an escrow bond) and a holder (current owner). Matures at a block height; endorsable; defaulted bills pay the bond to the holder; liable parties can be pursued by recourse. | Yes |
| **Discount house** | A registered, escrow-bonded, M-of-N-governed issuer of notes and term deposits. From v1.2.0 the chain counts its capital and till in sECX at its own posted rate (from v1.1.0 to v1.2.0, in gold tokens); it still attests on-chain to suspend, to reopen, and before netting again after a settlement (before v1.1.0 it proved its liquid reserves every ~144 blocks). Lifecycle: Open → Stressed → Suspended (`deferred` in the RPCs) → Insolvent / Wound-down. Open to anyone, or (v0.2.19) members-only or redeem-only, for co-ops. | Yes |
| **Notes** | Per-house credit claims, transferred bearer-style. From v1.1.0, denominated in grams of gold (1 unit = 1 mg); from v1.2.0 paid in sECX at the house's own bid; before v1.1.0, in ECX (1 unit = 1 sat). Holders can formally demand payment; houses discharge demands unilaterally; a lapsed demand can be protested. | Yes |
| **Discounting** | A house buys a bill from its holder, paying with notes minted in the same operation — the act of credit creation. Books the bill as a loan asset under a match-funding rule. | Yes |
| **Term deposits** | Time-locked loans to a house at a per-receipt rate; transferable whole; junior to notes. | Yes |
| **Clearing pool** | One constant-product AMM per house between its notes and the base coin — the secondary market that prices stressed paper. House note pools are closed until 31 October 2027 (16 November 2026 on easynet), as are dollar-token pools (`note_pools_open`, `dollar_pools_open`). | Yes |
| **Settlement between houses** | Houses present each other's notes, the notes are burned, and only the net is paid, in sECX, at a rate between the two houses' rates. Two houses settle bilaterally (±0.5%); from v0.2.22 any number net in one round (the Edinburgh exchange). Every house signs. | Yes |
| **Token records** | A house may run a Chaumian mint (Cashu-style bearer tokens, off-chain). The chain records each mint (notes locked as backing) and each burn (backing released as notes), and from v0.2.21 token holders can claim at a failed house without its partners. The mint and the token wallet are separate software. | Yes (the on-chain records) |
| **Assets** | Anyone can create a fixed batch of units, 1 unit = 1 sat of ECX locked in the coins that carry it (v0.2.18). A token is only as good as its issuer; tickers are not unique. | Yes |
| **House rate** | Each house posts its own bid and ask in sats per gram (v1.2.0); every payment names it. The gold oracle is removed. | Yes |
| Two-wallet bill issuance tooling, automatic clearing sweeps, cash-credit lines | — | **Not built** (section 8 says which are designed) |

### Before you take on a role

**Roles that may need a licence.** In many countries:
- issuing notes payable on demand and lending them out may be banking or deposit-taking;
- gram notes may be financial products, such as derivatives;
- lending to consumers needs a licence, buy-now-pay-later-style credit included;
- holding tokens for others, or issuing your own against them, is custody and token issuance;
- paying out sECX or gold tokens for notes may count as a crypto-asset service;
- customer-check, sanctions and reporting laws apply to anyone serving the public.

If you take on any of these roles, the law where you do it is your responsibility, not the developers'.

At the point where you take on each role:

- **Running a house** (charter a house, mint notes, take term deposits, discount a bill): Running a house for others
  (issuing notes, lending them out, taking deposits or discounting bills) may be banking, deposit-taking or a
  financial service where you do it, and need a licence. Gram notes may count as financial products, such as
  derivatives, and paying out sECX or gold tokens for notes may count as a crypto-asset service. That is your
  responsibility, not FreeBank's developers'.
- **Issuing tokens** (create a token, mint, burn): Issuing tokens against dollar tokens you hold for others is custody
  and token issuance, which needs a licence in most countries.
- **Pools** (add to a pool, create a pool): Pool shares can lose value against what you put in. A token is only as
  good as its issuer.
- **Bills** (issue a bill, sell it to a house): Bills are for trade between businesses. Credit to consumers,
  buy-now-pay-later-style credit included, needs a licence in many countries.

The full notice is [NOTICE.md](NOTICE.md).

---

## 2. Where FreeBank runs today

FreeBank runs on a **live network you can join today** — the eCash **beta** chain (2.3), with
mainnet to follow (FreeBank ran on the eCash alpha before it). That is the front door: a real BIP
300/301 chain in slot 130, producing FreeBank blocks continuously. There is also a self-contained
**regtest** you drive yourself (2.1) — the fast lane, where the whole instrument lifecycle runs in
minutes because you mint blocks on demand. Start with the live network to join what is actually
running; reach for regtest when you want the complete bank → loan → redeem loop instantly, offline,
and repeatable. Pick by what you want:

### 2.1 Your own regtest (the fast lane — full lifecycle, instant, offline)

A self-contained stack on your machine: a regtest Bitcoin node, the CUSF enforcer, and
`freebankd`. Nothing external, resets whenever you like, every instrument available. Because you
produce blocks on demand, the whole section-4 lifecycle — register a house, issue and discount a
bill, redeem a note — runs in minutes. **Section 3 is this.**

### 2.2 The public daily-reset signet (retired)

Until the end of August 2026 the project ran a public BIP 300/301 signet with FreeBank in slot
130, a block explorer, a faucet and a live board at https://ecxfreebank.com, reset every day at
09:00 UTC. **It has been retired**; https://ecxfreebank.com is now the project's landing page (it
still describes the alpha and is being updated). The live network is the eCash beta (2.3). [`doc/signet.md`](doc/signet.md) in this repository
still describes the shape of a signet stack (signet challenge, seed node, enforcer and `freebankd`
flags), which is useful if you run a signet of your own.

### 2.3 The eCash beta network — FreeBank's live home, slot 130

**This is the front door: a live, public BIP 300/301 chain you can sync and take part in today.**

FreeBank is **slot 130 on the eCash beta network**. The slot was proposed at beta block 968,020
and activated at block 969,029 with 1,009 ACKs (more than the 1,008 needed within 2,016 blocks) in
September 2026. To follow it you need:

- **The L1:** eCash's own beta build (it reports itself as *Bitcoin Core (eCash betanet)
  v31.1.0*), run unpruned with `txindex=1`, `rest=1` and a `zmqpubsequence` endpoint, and the CUSF
  enforcer started with `--network-preset=betanet`. A BitWindow set to the eCash network runs both
  for you (5.3).
- **The fork pin:** `-mainchainblockpin=967680:00000000000000030101ba5cfea54b22becc79f95dc6040beb76e01dd9d04042`.
  The beta is byte-identical to Bitcoin below its fork block, so this pin is how `freebankd` knows it
  is on the beta; a wrong hash refuses to start.
- **The seed:** `seed.ecxfreebank.com` (`163.47.9.132:8455`) is baked into `freebankd`, so a node
  finds a peer with no `-addnode`.
- **The release:** the current release (2.4); it is what the project's seed runs. The beta
  proposal's hash ids name an earlier, retired FreeBank build; consensus never checks hash ids,
  so they do not affect which software follows slot 130.

Be precise about what that means:

- **Blocks appear only when someone produces them.** A FreeBank block on the beta needs a
  `freebankd` posting BMM requests through an enforcer whose wallet holds beta coins (the
  request is a paid mainchain transaction), and a miner running enforcer templates to
  include it. To see whether slot 130 is being mined, scan recent coinbases for M7
  commitments with the slot byte `0x82` (section 9.4), or open the
  [FreeBank explorer](https://explorer.ecxfreebank.com). **As of September 2026 the network is producing FreeBank blocks continuously** — a followed node syncs a live chain; 5.3 is the fastest way to watch it happen.
- **Deposit only once you can see FreeBank blocks being produced.** A deposit is a
  mainchain transaction into the slot's escrow; it is credited by the sidechain, so with
  no blocks there is nothing to credit it — and it would be lost at the next reset
  regardless.
- **Deposit only to an address from this release's `freebankd`.** An address from the earlier,
  retired build is not valid on this chain: the deposit is recorded but paid to no one, and the
  coins stay locked in the slot's escrow on eCash.
- **The enforcer's self-mining and self-acking are regtest/signet-only** — on the beta,
  blocks come from real hash. Obtain beta coins by mining or from other participants.
- **The beta is disposable.** eCash has said the beta will be followed by mainnet, a fresh
  fork (see eCash's own announcements for dates). Everything on the beta — the activation,
  deposits, any chain state — is expected to vanish then. The project will propose slot 130
  again on mainnet with the hash ids of the then-current release.

Explorers: the beta L1 at https://explorer.beta.ecash.ninja/ (a mempool.space-style explorer
with no sidechain view — sidechain state comes from a synced enforcer or a coinbase scan), and
the FreeBank chain itself at https://explorer.ecxfreebank.com.

**Before the beta: the eCash alpha (history).** On **2026-08-27** FreeBank was proposed and
activated as slot 130 on the eCash alpha network (M1 in block 996,454, 30 of 30 acks,
activated at block 996,485); another sidechain, in slot 24, activated in the same window. That
M1 declaration carries the v0.2.8 hash ids (section 2.4). v0.2.9 was the first release that
could follow it: v0.2.8's startup identity pin assumed the mainchain was a *signet* and demanded
a signet challenge, which a `chain=main` forknet does not have, and it decoded withdrawal
destinations with the signet/testnet address prefix. v0.2.9 added `-mainchainblockpin` (pin the
fork block) and derived the address prefix from the L1 family, and v0.2.10 added the baked DNS seed.
FreeBank moved to the beta in September 2026, and the project no longer runs an alpha node. The
alpha passages in 5.2, 5.4, 5.5 and 5.6 are kept as a record of how it was done. Explorer for the
alpha L1: https://explorer.alpha.ecash.ninja/.

### 2.4 Verifying what you download

Releases: https://github.com/mbdrivechains/freebank/releases — a Linux x86-64 tarball, macOS
tarballs for Apple Silicon and Intel, and `SHA256SUMS`. **Current release: v0.2.25** (a faster
first start, light mode and a working `-assumevalid`, with no consensus change; see 5.2, 5.3 and 8.
What each release since v0.2.16 changed is in the README's Robustness section and the release
notes): `freebank-0.2.25-x86_64-linux-gnu.tar.gz`, sha256
`e7470085270772991eb2aac59c77168fdf16cdb5323636e8c784a67fca2859a3`. Its source is the commit the
public tag `v0.2.25` points at (`git rev-parse 'v0.2.25^{commit}'`, `14acea2`), and the binaries
report it: `v0.2.25.0-g14acea2…`. From v0.2.18 the Linux tarball is a reproducible Guix build of
that tag, matched byte for byte by the maintainer's own build, and needs glibc 2.27 or later; the
macOS builds need macOS 15 or later. The commands below check the alpha proposal's v0.2.8 card
(history); substitute `0.2.25` to verify the current binaries the same way.

From v0.2.16, `SHA256SUMS` is also signed with the FreeBank release key (`SHA256SUMS.sig`; key
fingerprint `SHA256:1d0zm9Qb9ZtzDnQHH593fgjAkk7nPqMDG79XyWlyeeY`), and the macOS tarballs (and,
from v0.2.18, the Linux one) carry GitHub build attestations. The key and the commands that check
them are in the README's [Verify your download](README.md#verify-your-download) section.

The sidechain proposal (M1) that activated slot 130 on the **beta** (block 968,020) carries the
hash ids of an earlier, retired FreeBank build. No software checks them, and they do not change which
software follows slot 130: verify the current release against `SHA256SUMS` and its signature, as
above.

The M1 that activated slot 130 on **alpha** (history) commits to v0.2.8:

| Alpha M1 field | value |
|---|---|
| slot | `130` |
| title | `FreeBank` |
| hash_id_1 | `34bee27a48d6d82135f1f477a2524abf7843bf86903f24ffdfd4e6a1ec487831` — sha256 of `freebank-0.2.8-x86_64-linux-gnu.tar.gz` |
| hash_id_2 | `c67a3ad94b6f8491d131681a0f21df3e2d5517ea` — the commit the public tag `v0.2.8` points at |

```bash
curl -LO https://github.com/mbdrivechains/freebank/releases/download/v0.2.8/freebank-0.2.8-x86_64-linux-gnu.tar.gz
curl -LO https://github.com/mbdrivechains/freebank/releases/download/v0.2.8/SHA256SUMS
sha256sum -c SHA256SUMS --ignore-missing            # OK
sha256sum freebank-0.2.8-x86_64-linux-gnu.tar.gz    # 34bee27a…  = hash_id_1
tar -xzf freebank-0.2.8-x86_64-linux-gnu.tar.gz -C ~   # creates ~/freebank/bin/{freebankd,freebank-cli,freebank-tx}
git clone https://github.com/mbdrivechains/freebank freebank-src
git -C freebank-src rev-parse 'v0.2.8^{commit}'     # c67a3ad9… = hash_id_2
```

The hash ids are proposer-chosen commitments; consensus never checks them. They exist so
that you can confirm the software you run is the software the proposal named (v0.2.8 on alpha).
Each M1 commits only to the Linux tarball; macOS users
verify their tarball against `SHA256SUMS` and the source against hash_id_2. To read the
commitment from the chain itself, decode the coinbase of beta block 968,020 (or alpha block
996,454) with the snippet in 9.4. On macOS, fetch with `curl`,
not a browser, so Gatekeeper's quarantine flag never attaches to the unsigned binary.

---

## 3. Quick start on regtest (the reproducible path)

> **This is the fast lane (2.1), not the destination.** You drive block production yourself, so the
> whole instrument lifecycle in section 4 runs in minutes and repeats exactly. To do the same things
> on the **live** network, see section 5 — the commands are identical, but each operation advances
> only as your BMM blocks land, and live state is wiped at each network reset.

Three processes, all local: a regtest **mainchain node** (eCash's beta build, *Bitcoin Core
(eCash betanet) v31.1.0*, started with `-regtest`; another recent BIP 300/301 Core build with `-rest -txindex
-zmqpubsequence` works too, given the enforcer flag for its drivechain opcode (3.2), which is why
the enforcer is started with `--bitcoin-core-skip-version-check`), the **CUSF enforcer** (`bip300301-enforcer`), and
**`freebankd`**. `freebankd` talks to the enforcer directly (from v0.2.17; older releases called
`grpcurl`) and reads the node's REST interface. You use `grpcurl` yourself below, to drive the
enforcer.

The whole quick start takes a minute or two of wall-clock (78 s on its last run). It was last run verbatim
on 2026-10-11 against the v0.2.25 release binaries, eCash's betanet v31.1.0 build and LayerTwo
Labs' enforcer (master `6e5f79f` with two local changes: a patched `cusf-enforcer-mempool` and a
longer node RPC timeout). All snippets assume **bash**; `python3` and `xxd` are also used.

> **The one debugging fact to know before you start:** a wallet RPC that returns a txid
> has *built* a transaction, not necessarily had it *accepted* — a mempool rejection is
> logged and the txid is still returned. Check state (`gethouse`, `getbill`,
> `getrawmempool`) rather than exit status. A refused transaction leaves a phantom that
> pins its inputs; release it with `abandontransaction <txid>`.

### 3.1 Get the pieces

1. **FreeBank** — the release tarball (section 2.4). It unpacks to `freebank/bin/`.
2. **The mainchain node and the enforcer.** The simplest source is a stock
   **BitWindow** install (LayerTwo Labs' drivechain wallet, https://layertwolabs.com/download):
   it bundles both binaries. On Linux they land in
   `~/.local/share/bitwindow/assets/bin/` (`bitcoind`, `bitcoin-cli`,
   `bip300301-enforcer`). You never need to open BitWindow itself. If you cannot find
   them, download eCash's beta build from https://releases.ecash.com/L1-ecash-bitcoin/betanet/
   and the enforcer from https://github.com/LayerTwo-Labs/bip300301_enforcer.
3. **`grpcurl`** on your `PATH` (https://github.com/fullstorydev/grpcurl/releases). The
   enforcer serves gRPC reflection, so no `.proto` files are needed.
4. **bash, python3, xxd.**

Set three variables for the rest of this section (adjust the paths to yours):

```bash
BIN=~/.local/share/bitwindow/assets/bin      # bitcoind / bitcoin-cli / bip300301-enforcer
FBBIN=~/freebank/bin                          # freebankd / freebank-cli from the tarball
W=~/fb-regtest && mkdir -p "$W/btc" "$W/enf" "$W/fb"
```

Ports used below (arbitrary, chosen not to collide with defaults): node RPC/REST
**19443**, node P2P **19444**, ZMQ **29332**, enforcer gRPC **50151**. `freebankd` itself
uses its regtest defaults, RPC **18457** and P2P **18456** — if anything else on the
machine uses them, pass `-rpcport`/`-port` to `freebankd` and `-rpcport` to
`freebank-cli`.

### 3.2 Start the mainchain node and the enforcer

```bash
"$BIN/bitcoind" -regtest -daemon -datadir="$W/btc" -server \
  -rpcuser=bench -rpcpassword=bench -rpcport=19443 -port=19444 \
  -zmqpubsequence=tcp://127.0.0.1:29332 -fallbackfee=0.0001 -rest -txindex

BC="$BIN/bitcoin-cli -regtest -datadir=$W/btc -rpcuser=bench -rpcpassword=bench -rpcport=19443"
until $BC getblockcount >/dev/null 2>&1; do sleep 1; done

"$BIN/bip300301-enforcer" --data-dir "$W/enf" \
  --node-rpc-addr=127.0.0.1:19443 --node-rpc-user=bench --node-rpc-pass=bench \
  --node-zmq-addr-sequence=tcp://127.0.0.1:29332 --serve-grpc-addr=127.0.0.1:50151 \
  --bitcoin-core-skip-version-check --op-drivechain=nop8 \
  --enable-wallet --wallet-sync-source=disabled --wallet-auto-create \
  > "$W/enf/enf.log" 2>&1 &

EA=127.0.0.1:50151
until grpcurl -plaintext -d '{}' $EA cusf.mainchain.v1.ValidatorService/GetChainTip >/dev/null 2>&1; do sleep 1; done
```

The enforcer needs the node's `-txindex`, `-rest` and a live `-zmqpubsequence`; it exits
if any is missing. `--wallet-sync-source=disabled` is fine on regtest because the enforcer
mines to its own wallet. `--op-drivechain=nop8` (a flag the enforcer's `--help` does not list)
is there because eCash's beta build moved the drivechain opcode from `OP_NOP5` to `OP_NOP8`, and on
regtest no network preset tells the enforcer so. Without it the deposit in 3.6 is refused
(`failed to broadcast tx: … scriptpubkey`). Leave it out only with an L1 build that keeps `OP_NOP5`.
The flag is in LayerTwo Labs' enforcer from 2026-09-16 (commit `7abe92c`); an older build refuses
to start with it, so take a current enforcer.

### 3.3 Mine, propose slot 130, activate

On regtest the enforcer can mine and ack for you:

```bash
# the enforcer mines to an explicit address; take one from its own wallet
MADDR=$(grpcurl -plaintext -d '{}' $EA cusf.mainchain.v1.WalletService/CreateNewAddress | python3 -c "import json,sys; print(json.load(sys.stdin)['address'])")
gen() { grpcurl -plaintext -d "{\"blocks\":$1,\"address\":\"$MADDR\"}" $EA cusf.mainchain.v1.MiningService/GenerateToAddress >/dev/null 2>&1; }

gen 101      # mature a coinbase

# the ack policy is persisted in the block producer, not passed per call
grpcurl -plaintext -d '{"ack_all":true}' $EA cusf.mainchain.v1.BlockProducerService/SetAckAllProposals >/dev/null 2>&1

HID1=$(printf 'a%.0s' {1..64}); HID2=$(printf 'b%.0s' {1..40})     # any 32 + 20 bytes will do on regtest
grpcurl -plaintext -d "{\"sidechain_id\":130,\"declaration\":{\"v0\":{\"title\":\"FreeBank\",\"description\":\"regtest\",\"hash_id_1\":{\"hex\":\"$HID1\"},\"hash_id_2\":{\"hex\":\"$HID2\"}}}}" \
  $EA cusf.mainchain.v1.BlockProducerService/SubmitSidechainProposal >/dev/null 2>&1
gen 12       # regtest activation window

grpcurl -plaintext -d '{}' $EA cusf.mainchain.v1.ValidatorService/GetSidechains | grep -q '"sidechainNumber": 130' \
  && echo "slot 130 active" || echo "slot 130 NOT active - rerun the two grpcurl calls above without >/dev/null to see the error"
```

A different enforcer build may expose these under other service names —
`grpcurl -plaintext $EA list` shows what yours serves.

### 3.4 Start freebankd

```bash
"$FBBIN/freebankd" -regtest -daemon -datadir="$W/fb" -server -rpcuser=t -rpcpassword=t \
  -mainchaintransport=enforcer -enforceraddr=$EA -mainchainrest=127.0.0.1:19443 \
  -cusfbundleformat=1 -minwithdrawal=1

FB="$FBBIN/freebank-cli -regtest -datadir=$W/fb -rpcuser=t -rpcpassword=t"
until $FB getblockcount >/dev/null 2>&1; do sleep 1; done
$FB getmainchainblockcount      # {"blockcount": 113} - the node's height after the steps above
```

Flags: `-mainchaintransport=enforcer` reaches the mainchain through the enforcer's gRPC —
it must be given explicitly on regtest, whose default transport is the legacy `jsonrpc`
mode; `-enforceraddr` is that gRPC address (default `127.0.0.1:50051`); `-mainchainrest`
is the node's REST endpoint (default `127.0.0.1:38332`; used to credit deposits);
`-cusfbundleformat=1` builds withdrawal bundles in the enforcer's layout (regtest-only
flag); `-minwithdrawal=1` lets a single withdrawal form a bundle (default 10). On regtest no
L1 identity pin is required.

### 3.5 Advancing the sidechain: the `bmm` helper

FreeBank has no miners and no `generate`. A sidechain block exists only when a mainchain
block commits to it (blind merged mining): `refreshbmm` posts a request paying a small bid;
the next mainchain block carries the commitment and the sidechain block connects. One tick
does not always land a block, and a tick that lands nothing still spends the bid — so
**always advance to a target height, never loop a fixed count**:

```bash
bmm() {   # advance the sidechain by at least $1 blocks (it can overshoot by one)
    local target=$(( $($FB getblockcount) + $1 )) tries=0
    while [ "$($FB getblockcount)" -lt "$target" ]; do
        $FB refreshbmm 0.001 >/dev/null 2>&1 || true
        gen 1; sleep 1
        tries=$((tries + 1))
        [ "$tries" -gt $(( $1 * 20 + 60 )) ] && { echo "BMM not advancing"; return 1; }
    done
    $FB refreshbmm 0.001 >/dev/null 2>&1 || true    # template a candidate for the next tick
}
```

`refreshbmm` returns non-zero on a tick with nothing to do — that is normal, hence
`|| true`.

### 3.6 Fund the sidechain (peg-in)

A deposit is a mainchain transaction into the sidechain's escrow output, built by the
enforcer's wallet. Give it a **plain** FreeBank address from `getnewaddress`:

```bash
grpcurl -plaintext -d "{\"sidechain_id\":130,\"address\":\"$($FB getnewaddress '' legacy)\",\"value_sats\":500000000,\"fee_sats\":1000000}" \
  $EA cusf.mainchain.v1.WalletService/CreateDepositTransaction     # prints {"txid": {"hex": "..."}}
gen 1        # the deposit lands on the mainchain
bmm 3        # the sidechain credits it, in its block's coinbase
bmm 6        # a coinbase output is spendable 6 blocks after its block (v1.2.11; it was 1)
$FB getbalance     # 5.00 (the 0.01 fee_sats is paid by the enforcer's wallet, not deducted from the deposit)
```

Then split the balance into several coins. This matters: a house proves its reserves
coin-by-coin, and the proving coins cannot also pay the fee, so a wallet whose only
spendable coin is one big one would attest *nothing*. From v0.2.23 the wallet refuses such an
attestation when the house last proved more (pass `allowzero=true` to mean it); before, it
succeeded and **replaced** the previous good one (`reservecapunits` dropped to 0). Check
`gethouse` after every attest:

```bash
for i in 1 2 3 4 5 6; do $FB sendtoaddress "$($FB getnewaddress '' legacy)" 0.5 >/dev/null; done
bmm 3
$FB listunspent 1 | grep -c '"amount"'    # several confirmed coins
```

### 3.7 Your first house: register → rate → attest → mint → redeem

From v1.2.0 a house posts its own rate for the gram before it issues (4.13). Amounts of notes are milligrams of gold
(mg); the house pays them in sECX at its bid.

```bash
# registerhouse <tier 0-3> <threshold M> "<classid, 1-16 chars [a-z0-9], unique>" <denommg> "<pledges, coin amounts>" <fee> [type]
#   the pledges are the partners' sECX escrow (here one partner, 1 ECX); denommg is a recorded number, must be >0
$FB registerhouse 0 1 "mybank" 1000 "[1.0]" 0.001      # prints {"txid": "..."}
bmm 6
H=$($FB listhouses | python3 -c "import json,sys; print([h['id'] for h in json.load(sys.stdin) if h['classid']=='mybank'][0])")

$FB sethouseratekey $H         # a key that can post the house's rate and nothing else (approved by the house's M-of-N)
bmm 2
$FB posthouserate $H 1000 1020 # bid 1,000 and ask 1,020 sats per gram (an example: 1 mg pays 1 sat), from the next block
bmm 2
$FB attesthouse $H 0.001       # prove this wallet's coins as the house's till (sECX it controls)
bmm 4
$FB gethousecapital $H         # bid, ask, rate_fresh: true, escrow_sats 100000000, till_attested_sats, capital_cap_mg, till_cap_mg

$FB mintnote $H 40000000 0.001 # 40,000,000 mg = 40 g of notes, within both caps; prints {"txid": "..."}
bmm 6
$FB listmynotes                # your notes, per house: units 40000000
$FB gethouse $H                # mintedunits: 40000000

$FB transfernote $H 10000000 0.001 "$($FB getnewaddress '' legacy)"   # bearer transfer (here to yourself)
bmm 6
$FB redeemnote $H 10000000 0.001                                        # paid at the house's bid: 10 g x 1,000 sats/g = 0.1 ECX
bmm 6
$FB gethouse $H                # mintedunits: 30000000
```

You have registered a house, given it a rate, proven its till, issued notes, moved them, and redeemed them. Every
step is a consensus-validated transaction on your sidechain. (The maintainers' integration suite runs exactly these
steps before each release.)

*On v1.0.x a note unit was a sat and there was no rate; on v1.1.0 the house needed gold tokens (both gone in v1.2.0).*

### 3.8 Peg out (optional)

```bash
$BC createwallet wd >/dev/null 2>&1 || $BC loadwallet wd >/dev/null 2>&1
DEST=$($BC -rpcwallet=wd getnewaddress '' legacy)        # any P2PKH, P2SH, P2WPKH, P2WSH or P2TR mainchain address works
$FB createwithdrawal "$DEST" "$($FB getnewaddress '' legacy)" 1 0.01 0.01   # <mainchain dest> <sidechain refund addr> <amount> <sidechain fee> <mainchain fee>
bmm 4
# each round: 2 mainchain blocks (the enforcer votes on the bundle by itself) + 2 sidechain blocks;
# regtest payout needs 5 acks within 10 blocks, so 8 rounds is comfortable (it usually lands after 1-2)
for r in 1 2 3 4 5 6 7 8; do gen 2; bmm 2; done
$BC -rpcwallet=wd getreceivedbyaddress "$DEST" 0        # 1.00000000
```

### 3.9 Stop and reset

```bash
$FB stop; $BC stop; pkill -f "bip300301-enforcer.*$W/enf"
rm -rf "$W"        # start over from 3.1 whenever you like
```

---

## 4. Instrument cookbook

Every command below is exercised by the integration suite. Conventions: `$FB` is your
`freebank-cli` (section 3.4); `$H` is a house id; `bmm N` advances N sidechain blocks;
the trailing fee argument is optional on every wallet RPC that takes one (default 0.001
coin) — the examples pass it explicitly. Amounts are **coins** (decimal, e.g. `0.5`) for
pledges, escrow, bill face, discount price and fees, and **units/sats** (integers) for
notes, deposits and pool reserves.

**Two rules that apply to everything:**

1. **One state-changing operation per house per block.** A second op on the same house
   while one is pooled is refused with *"...already in the mempool - retry next block"*.
   Mine a block between operations on the same house, bill, pool or oracle submitter. One
   exception (v1.2.1): a pooled rate post gives way to any other op on its house (4.13).
2. **A returned txid does not mean acceptance** (the callout in section 3). Assert on
   `getrawmempool` or on chain state, never on exit status.

### 4.0 Two wallets, two houses (the state the two-party recipes assume)

The recipes in 4.3, 4.4 and 4.7 need a second wallet and a second house. `freebankd` has
no `createwallet` RPC (the chassis predates it): wallets are created by restarting with
`-wallet=<name>` flags, and only the wallets you list are loaded — so list the default one
too, to keep section 3's bank:

```bash
$FB stop; sleep 2
"$FBBIN/freebankd" -regtest -daemon -datadir="$W/fb" -server -rpcuser=t -rpcpassword=t \
  -mainchaintransport=enforcer -enforceraddr=$EA -mainchainrest=127.0.0.1:19443 \
  -cusfbundleformat=1 -minwithdrawal=1 -wallet=wallet.dat -wallet=b
until $FB -rpcwallet=wallet.dat getblockcount >/dev/null 2>&1; do sleep 1; done
W1="$FB -rpcwallet=wallet.dat"    # section 3's wallet: owns house "mybank" ($H1)
W2="$FB -rpcwallet=b"             # new, empty
H1=$H

# fund the second wallet with a fresh peg-in (not from W1: draining mybank's till would shrink its reserve cap)
grpcurl -plaintext -d "{\"sidechain_id\":130,\"address\":\"$($W2 getnewaddress '' legacy)\",\"value_sats\":300000000,\"fee_sats\":1000000}" \
  $EA cusf.mainchain.v1.WalletService/CreateDepositTransaction
gen 1; bmm 9                                                       # credited, then 6 blocks to mature; $W2 getbalance -> 2.99999 (a 1,000-sat sidechain deposit fee goes to the block producer's coinbase - wallet.dat here; in 3.6 that was the same wallet, which is why it read 5.00)
for i in 1 2 3; do $W2 sendtoaddress "$($W2 getnewaddress '' legacy)" 0.4 >/dev/null; done; bmm 3   # its float
$W2 registerhouse 0 1 "otherbank" 1000 "[1.0]" 0.001; bmm 6
H2=$($FB listhouses | python3 -c "import json,sys; print([h['id'] for h in json.load(sys.stdin) if h['classid']=='otherbank'][0])")
$W2 attesthouse $H2 0.001; bmm 4
$W2 mintnote $H2 20000000 0.001; bmm 6

# cross-holdings: each wallet now holds some of the OTHER house's notes
$W1 transfernote $H1 5000000 0.001 "$($W2 getnewaddress '' legacy)"; bmm 6
$W2 transfernote $H2 3000000 0.001 "$($W1 getnewaddress '' legacy)"; bmm 6
$W2 listmynotes    # 17,000,000 of otherbank (20,000,000 minted - 3,000,000 sent) + 5,000,000 of mybank
$W1 listmynotes    # 25,000,000 of mybank + 3,000,000 of otherbank
# from here on, wallet RPCs need -rpcwallet: use $W1/$W2 wherever later sections show a bare $FB
```

In what follows `$HOUSE` means the wallet that owns the house in question and `$HOLDER` a
wallet holding its notes — here `$W1` is `mybank`'s house wallet and `$W2` holds 5,000,000
of `mybank`'s notes. Once two wallets are loaded, a bare `$FB` only works for node RPCs
(`listhouses`, `getbill`, `getpool`, `refreshbmm`…); run the single-wallet recipes in
4.1, 4.2, 4.4, 4.6, 4.7 and 4.9 as `$W1`, or redefine `FB="$FB -rpcwallet=wallet.dat"`
(node RPCs accept the selector too).

### 4.1 Discount houses

```bash
$FB registerhouse 0 1 "solo"    1000 "[0.5]"          0.001   # tier 0: solo (tier 1 is the same today)
$FB registerhouse 2 2 "fixed"   1000 "[0.3,0.3]"      0.001   # tier 2: fixed partnership, M-of-N, the set never changes
$FB registerhouse 3 2 "club"    1000 "[0.3,0.3,0.3]"  0.001   # tier 3: open partnership, partners can join and leave
```

- The tier says how the house is owned, not how much it may issue (since v1.2.0 the cap is the escrow ramp and the
  till, 4.13). Solo: one partner, threshold 1, and the pledge frees at wind-down. Partnerships: 2 or more partners,
  threshold at least 2, and each pledge waits the ~3-year tail after wind-down. Minimum
  pledge 0.1 coin; up to 64 partners. Duplicate `classid` is refused. The fourth argument
  (`denommg`) is a recorded number only; nothing in consensus reads it.
- **Members-only houses (v0.2.19)**, for co-ops: an optional seventh argument to
  `registerhouse` sets the type for the life of the house: `"open"` (default), `"members"`
  (notes and term-deposit receipts go only to members' keys) or `"redeem"` (members-only, and
  notes pass only between the house and the holder, never member to member). The partners
  approve `addhousemembers` / `removehousemembers` / `purgehousemembers <id> '["<address>",...]'`;
  `listhousemembers <id>` shows the list, which is public on-chain, so use keys dedicated to the
  house. An added member counts from the next block; a removal takes effect three blocks after
  it confirms. A holder's exits are never gated: a removed member can still redeem, demand,
  protest, claim and pass notes to a member. `mintnote`, `originatedeposit` and
  `transferdeposit` take an optional address (a member's) as their last argument. Such houses
  have no pool and cannot run a token mint (4.11).
- **Attestation.** `attesthouse <id> <fee>` publishes this wallet's confirmed coins as the
  till. An attestation proves the till *as of* a recent block (its as-of height); it must
  land within 72 blocks of that height and later than the previous attestation.
  `attestedratiobps` = attested till ÷ (`mintedunits` + `depositunits`), in basis points:
  the house is Open while ≥ 1000 bps (10%) and needs ≥ 1500 bps (15%) to recover from
  Stressed. One attestation every 144 blocks keeps a house Open; every ~72 leaves margin.
  A house that has never attested has `reservecapunits = 0` and cannot mint.
- `topuphouse <id> <partner index> <amount> <fee>` — add escrow (allowed while Stressed or
  suspended: it is recovery capital).
- `admitpartner <id> <pledge> <fee>` (tier 3), `exitpartner <id> <partner index> <fee>`
  (tier 3; a leaving partner's pledge is tail-locked ~3 years), `winddownhouse <id> <fee>`
  (effective-Open only; refused while `mintedunits + depositunits > 0` — a chartered
  pool's note reserve still counts, so `retirepool` first), then
  `reclaimpledge <id> <partner index> <fee>`.
- Read: `listhouses`, `gethouse <id>`. `status` holds only what is stored (`open`,
  `wounddown`); **read `effective_status`**, which derives Stressed, Deferred (suspended, 4.5) and
  Insolvent at the tip. Other useful fields: `activeescrow`, `mintedunits`,
  `depositunits`, `mintcapunits`, `reservecapunits`, `attestedratiobps`, `brassagebps`,
  `lastattestheight`, `stress_since`, `partners[]`.

### 4.2 Bills of exchange

```bash
BODY=$(head -c 64 /dev/urandom | xxd -p -c 256)     # the (encrypted) commercial body; bill id = hash of it
NOW=$($FB getblockcount)
$FB issuebill "$BODY" 100000000 0.75 $((NOW + 200)) 5 0.001  # <body hex> <face, whole mg (here 100 kg)> <escrow bond, sECX> <maturity height> [grace blocks=1008] [fee]; prints {"txid","bill_id"}
                                                    # (the issuing wallet must hold the bond + fees spendable: ~0.76 coin here; section 3 leaves ~2.99)
bmm 6
ID=$($FB listbills | python3 -c "import json,sys; print(json.load(sys.stdin)[-1]['id'])")
TO=$($FB getnewbillpubkey | python3 -c "import json,sys; print(json.load(sys.stdin)['pubkey'])")   # the recipient mints a fresh 33-byte pubkey
$FB endorsebill "$ID" "$TO" 0.001; bmm 6            # title moves; getbill shows endorsements[{from,to,at_height}]
$FB retirebill "$ID" 0.001; bmm 6                   # drawee pays face to the holder; bond returns; status "r"

# default path: a second bill with a short maturity, left unpaid (the issuing wallet needs ~0.76 coin spendable: bond + fees)
BODY2=$(head -c 64 /dev/urandom | xxd -p -c 256); NOW=$($FB getblockcount)
$FB issuebill "$BODY2" 100000000 0.75 $((NOW + 20)) 5 0.001; bmm 6
ID2=$($FB listbills | python3 -c "import json,sys; print(json.load(sys.stdin)[-1]['id'])")
bmm 30                                              # past maturity (20) + grace (5)
$FB claimbillescrow "$ID2" 0.001; bmm 6             # the holder takes the bond; status "d"
# dishonour: a liable party (drawer or a prior endorser) pays the holder and steps into the position
$FB recoursebill "$ID2" 0.001; bmm 6
```

**Units from v1.1.0.** A bill's face and a discount's price are whole mg of gold, as notes are: `issuebill` and
`proposediscount` take them that way, and `getbill`, `listbills`, `listmybills` and `listloanbook` show `face_mg`.
The escrow bond is sECX. `signdiscount` shows `face_mg`, `price_mg`, the bond, and `max_deficiency` / `max_loss` in
sECX at the rate the bill repays at (`repay_rate`: the reference house's 30-day highest ask, from v1.2.0). (Before
v1.1.0 these were 8-decimal coin amounts.)

Bill status letters: `a` active, `r` retired, `d` defaulted. `issuebill` is still a
*single-wallet handshake* (v0.2.25): the issuing wallet plays drawer, acceptor and initial holder
with fresh keys (so above, the same wallet later claims the bond). Consensus already
requires two distinct signatures (drawer and acceptor); the tooling for two independent
wallets to draw and accept is not built yet.

### 4.3 Discounting a bill to a house (credit creation)

Two wallets from 4.0: the house (`$W1`, owning `$H1` — effectively Open, attested within
the last 144 blocks, and holding at least two confirmed coins, because `signdiscount`
proves live reserves and pays its fee from a coin outside the proof set) and the merchant
(`$W2`). The merchant draws a bill, then three messages:

```bash
$W1 attesthouse $H1 0.001; bmm 4                                    # signdiscount (like mintnote) needs an attestation <= 144 blocks old
BODY=$(head -c 64 /dev/urandom | xxd -p -c 256); NOW=$($FB getblockcount)
$W2 issuebill "$BODY" 50000000 0.4 $((NOW + 400)) 5 0.001; bmm 6    # face 50,000,000 mg (50 kg), bond 0.4 sECX
ID=$($W2 listmybills | python3 -c "import json,sys; print(json.load(sys.stdin)[-1]['id'])")

PROP=$($W2 proposediscount $ID $H1 47500000 200 | python3 -c "import json,sys; print(json.load(sys.stdin)['proposal'])")   # seller: <bill> <house> <price, whole mg of notes, <= face> [expiry blocks, default 252, max 1008]; 5% discount
HEX=$($W1 signdiscount "$PROP" 0.001 | python3 -c "import json,sys; print(json.load(sys.stdin)['hex'])")            # house: mints the note leg, proves reserves, signs; pays the fee
$W2 completediscount "$HEX"                                                                                       # seller: re-verifies terms, signs title, broadcasts; prints {"txid": "..."}
bmm 6
$FB getbill $ID          # owner_house_id == $H1
$FB listloanbook $H1     # the bill is now a loan asset; face_matches true
$W2 listmynotes          # the seller holds 47,500,000 more of mybank's notes
```

The house must have room: `mintedunits + depositunits + price` must stay within
`mintcapunits` — which `gethouse` reports as a *total* (min of the capital cap λ·E and the
reserve cap R/ρ), not as remaining room — here 30,000,000 + 47,500,000 = 77,500,000
against a 100,000,000 capital cap — and the house re-proves live reserves for the new
total. If `signdiscount` says *"Attestation is stale"*, re-attest (7.1). Title transfer and
payment are bound in one transaction: the house cannot take the bill without paying, and the seller cannot take the
notes without conveying title. A house-held bill is retired by the drawee as usual
(`retirebill` routes to the house-side twin), or claimed by the **house** wallet after
maturity + grace; recourse is refused on house-held paper.

### 4.4 Notes: transfer, redeem, demand, protest

Signatures, not steps (section 3.7 already ran them):

```bash
$HOUSE mintnote $H 40000000 0.001                      # reserve- and capital-capped
$HOUSE transfernote $H 10000000 0.001 "<P2PKH address>" # bearer transfer; omit the address to split to yourself
$HOUSE redeemnote $H 30000000 0.001                    # the ISSUING house burns its own notes and pays par from reserves
```

- **Only the issuing house can `redeemnote`** its own notes (a house wallet holding its
  own paper uses it). A bearer in another wallet gets par by `demandnote` (below) or sells
  into the house's pool (4.6). `redeemnote`/`demandnote`/`claimnote` units must equal one
  holder-key's coins exactly — split first with a self `transfernote` if needed.
- **A bearer must not run `redeemnote` on v0.2.25 or earlier.** It pays from the calling
  wallet's own coins, and consensus checks the payout, not who funds it. From a wallet
  without the house's keys it burns the notes and pays you out of your own coins, so the
  notes are lost. v0.2.26 refuses it, and `listmynotes` gains `house_keys`.
- **Formal demand (bearer redemption at par)** — with 4.0's state, `$HOLDER` = `$W2`
  holding `mybank` notes and `$HOUSE` = `$W1`:

```bash
$W2 transfernote $H1 1000000 0.001; bmm 6 # split off exactly the units to demand (the exact-match rule above)
$W2 demandnote $H1 1000000 0.001          # notes move into consensus custody with a standing payout authorisation
bmm 2
$W1 dischargedemands $H1 0.001            # the house pays the oldest demands (up to 400 a tx): par exactly inside the window; {"txid","discharged","remaining","protective"}
bmm 2
$FB gethouse $H1                          # mintedunits down by 1,000,000; $W2 now holds 4,000,000 of mybank (+ whatever 4.3 added)
```

  If the house lets a demand lapse past the demand window (1008 blocks on main, 12 on
  regtest), the holder **protests**: `$W2 protestnote $H1 0.001`. A live protest makes
  the house Stressed (`protest_open` in `gethouse`); attesting does not clear it — only
  discharging does. A lapsed demand earns 10% a year from the lapse (from v0.2.18; 5%
  before). Pre-authorised (demanded) notes cannot be transferred.
- **Insolvency claim:** once a house is effectively Insolvent, each bearer claims pro-rata
  from the escrow pot: `claimnote $H <units> 0.001`. The first claim materialises the
  snapshot (`insolventpot`, `insolventunits`). Partners recover any residual afterwards
  with `reclaimpledge`.
- **Two-step claims under the family rules** (on easynet from v1.2.13; `getblockchaininfo` shows
  `familyruleheight`, null where they are not on): `claimnote $H <units> 0.001` only *registers* the
  claim. It burns the notes, names a payout address (its 5th argument, default a new address of
  this wallet) and returns the claim's key, `"claim": "txid:n"`. `collectclaims $H` then pays up to
  100 registered claims, oldest first, each at the snapshot's fixed amount. Anyone may send it, and
  its sender pays the fee, so a relayer can collect for you: `claimnote`'s 6th and 7th arguments give
  its share in basis points and its address. `getfailedclaims $H` lists the registered claims, which
  are paid, and when registrations end (`windowcloses`). A registration after that is refused. The
  house can't close while a claim registered in time is unpaid.
- Read: `listmynotes` → per house `units`, `demanded_units`, `redeemable`, `demandable`,
  `house_status` (a single letter here — `o/s/d/i/w`; `gethouse` gives the full word).
  In v0.2.25 `redeemable` says only that the house is redeeming, not that this wallet can.
  From v0.2.26 it is true only when the wallet holds the house's keys (`house_keys`).

### 4.5 The option clause (suspension)

A **Stressed** house may suspend redemption rather than fail. From v0.2.18 a suspension has
no end date: it lasts until the house reopens or its silence makes it insolvent.

```bash
$HOUSE deferhouse $H 0.001          # Stressed only (refused at Open and at Insolvent); needs an attestation <= 144 blocks old and locks at least the attested till into the claim pot; effective_status: deferred
$HOLDER demandnote $H <units> 0.001             # join the queue; pre-authorised by default, so the house can pay it alone
$HOLDER demandnote $H <units> 0.001 "" true     # or a plain demand: the notes stay on your key and stay transferable
$HOLDER upgradedemand $H <units> 0.001          # turn a plain demand into a pre-authorised one; its interest clock keeps running
$HOUSE dischargedemands $H 0.001                # the house pays the oldest pre-authorised demands (up to 400 a tx): principal + interest, less the spread
# ...recover: add capital (topuphouse / a deposit from the mainchain), then
$HOUSE attesthouse $H 0.001; bmm 4  # at >= 15% the house reopens: effective_status: open
$HOUSE releasereserves $H 0.001     # unlocks the till again (refused while suspended)
```

While suspended: `mintnote`, `reclaimpledge` and the redemption of undemanded notes are
refused, and `topuphouse` is accepted. Demanded notes earn 10% a year from the demand
(`defer_interest_bps` in `gethouse`) and can be paid while the house is suspended
(`dischargedemands`, or `redeemnote` on demanded notes: at least principal plus interest, less
the normal spread). A suspension ends one of two ways:

- **Reopen:** an attestation at ≥ 15% lifts it. A demand made while suspended then earns
  interest up to the reopen if it is paid within a week, and never past that week; after the
  week a pre-authorised holder may protest (4.4).
- **Silence:** a suspended house that misses two attestation cadences and then stays silent
  until `defer_silence_insolvent_height` (shown while suspended; 4,032 blocks, about four
  weeks, on main) derives Insolvent.

Suspending does not reset `stress_since` (only a ≥ 15% attestation does), and an open protest
is not cleared by it. A house that became Stressed by *missing* its cadence must re-attest
(truthfully, below the floor) before it can suspend. A house may suspend again;
`defer_activations` in `gethouse` counts every suspension. `renewdeferral` is retired (it
always returns an error) and `-deferwindow` is refused at startup. To try it on regtest,
advance ~290 blocks without attesting (7.1) or restart `freebankd` with `-attestcadence=4`.

*From v1.1.0 a house is stressed only by a protested, unpaid demand (4.4), and only paying it clears that. The
attestation that reopens a suspended house is one with its counted gold till back at 2% of its notes, not 15%. To try
it on regtest, let a pre-authorised demand lapse and protest it; missing attestations no longer stresses a house.*

### 4.6 Term deposits

```bash
MAT=$(( $($FB getblockcount) + 80 ))
$FB originatedeposit $H 40000000 500 $MAT 0.001    # <house> <principal sats> <rate bps/yr> <absolute maturity> <fee>
$FB transferdeposit  $H 40000000 0.001              # whole receipt to a fresh key
$FB withdrawdeposit  $H 40000000 0.001              # refused before maturity; after it pays principal + accrued
$FB claimdeposit     $H 40000000 0.001              # in insolvency: after noteholders, capped at principal
```

Under the family rules (on easynet from v1.2.13) `claimdeposit` registers the claim, as
`claimnote` does (4.4), with the same payout and relayer arguments, and `collectclaims $H` pays it.

Notes and deposits share one cap: N + D ≤ λ·E. Deposits are never redeemable early (early
liquidity means selling the receipt) and are junior to notes in the waterfall.

`withdrawdeposit` pays from the calling wallet's coins, like `redeemnote`. Run it only in
the house's wallet. On v0.2.25 and earlier, a saver whose receipt sits in another wallet
loses the receipt and is paid from their own coins. v0.2.26 refuses it there. Such a saver
cashes out through the house (`transferdeposit` the receipt to it) or by selling the receipt.

### 4.7 Clearing pool (AMM)

*From v1.1.0 house note pools are closed on every network until a later release opens them, once a second, unconnected
block producer appears (`getblockchaininfo` shows `note_pools_open`). Gold-token pools are open: see 4.13. The commands
below are for that later release, or for regtest with `-housepoolheight=0`.*

```bash
$FB createpool $H 20000000 20000000 30 0.001        # <house = pool id> <note units> <base sats> [fee bps 1..100, default 30] [fee]; one pool per house, forever
$FB getpool $H                                        # note_reserve, btx_reserve, lp_supply, fee_bps
read X Y < <($FB getpool $H | python3 -c "import json,sys; p=json.load(sys.stdin); print(p['note_reserve'], p['btx_reserve'])"); IN=1000000
OUT=$(python3 -c "x=$X; y=$Y; f=$IN*9970; print(f*y//(x*10000+f))")   # exact x·y=k quote after the 30 bps fee
$FB swapnote $H "noteforbtx" $IN $OUT 0.001          # or "btxfornote"; refused if minout exceeds the executable quote
$FB addpoolliquidity    $H 1000000 1000000 0.001
$FB removepoolliquidity $H 500000 0.001
$FB listmylp                                          # your LP position per pool
$FB retirepool $H 0.001                               # only once lp_supply is down to the 1000-unit floor
```

Every pool op except creation is ungated by house status — selling at a discount is the
legitimate exit from a stressed house. Pools never mint or burn units except at retire.
(`btx` in these field names is the base coin — the same thing the rest of this document
calls ECX or sats.)

### 4.8 Bilateral settlement-to-par

Two houses holding each other's notes — both effectively Open and attested within one
cadence (144 blocks), i.e. *par-eligible* — settle the net at par. With 4.0's state alone,
`$W2` (`otherbank`) holds 5,000,000 of `mybank`'s notes and `$W1` holds 3,000,000 of
`otherbank`'s, so `otherbank` is the net **creditor** and initiates (the responder must
itself hold presentable notes of the initiator's house, or `signsettle` refuses with
"nothing to exchange"):

```bash
$W1 attesthouse $H1 0.001; $W2 attesthouse $H2 0.001; bmm 4   # both par-eligible: Open, above the floor, attested within 144 blocks
$W2 listpresentable $H1                                   # what otherbank could present to mybank
PROP=$($W2 proposesettle $H2 $H1 | python3 -c "import json,sys; print(json.load(sys.stdin)['proposal'])")   # <own house> <counterparty> [max units] [expiry blocks]
HEX=$($W1 signsettle "$PROP"     | python3 -c "import json,sys; print(json.load(sys.stdin)['hex'])")        # debtor responds
$W2 completesettle "$HEX"                                 # initiator counter-signs and broadcasts
bmm 6
$W2 listsettlements    # (a wallet RPC) both houses' mintedunits fall by the presented units; the 2,000,000-sat net is paid to otherbank's wallet at par
# With 4.0's state alone these three calls net 2,000,000 (5,000,000 vs 3,000,000). If you ran 4.3 and
# 4.4 first, otherbank holds two coins of mybank's notes (47,500,000 + 4,000,000) and a settlement presents
# whole coins: as written it presents 47,500,000 against 3,000,000 - residual 44,500,000. Capping the
# proposal ($W2 proposesettle $H2 $H1 5000000) presents the 4,000,000 coin instead - net 1,000,000 - but
# run it INSTEAD of the uncapped proposal: once a settlement has consumed W1's otherbank notes there is
# nothing left to exchange, and a house cannot settle again for 12 blocks anyway.
```

The debtor house's wallet must hold the residual in spendable coin (here `mybank`'s
wallet pays it).

**Netting among any number of houses (v0.2.22), the Edinburgh exchange.** Every house in a
round hands in the other houses' notes it holds, all of them are burned, and only each house's
net position is paid, in ECX at par, to each net creditor's redemption key. If A holds B's
notes, B holds C's and C holds A's, one round clears all three where no pair could settle. Each
house must be able to settle bilaterally and must have attested since its last settlement. The
round is a hex string the houses' wallets pass along; every house signs, so nothing is
compulsory:

```bash
# three houses, $H1..$H3 in wallets $W1..$W3 (4.0's pattern with a third wallet), each holding another's notes
rnd() { python3 -c "import json,sys; print(json.load(sys.stdin)['round'])"; }
R=$($W1 createnetting $H1 "[$H2,$H3]" | rnd)    # [expiryblocks, default 72, max 144] [fee]; this house pays the fee
R=$($W2 joinnetting $H2 "$R" | rnd)             # each other house adds the notes it presents
R=$($W3 joinnetting $H3 "$R" | rnd)
$FB decodenetting "$R"                          # houses, bundles, nets, payments, who has funded and signed
R=$($W1 fundnetting $H1 "$R" | rnd)             # once all have joined, every house funds (one that owes nothing too)
R=$($W2 fundnetting $H2 "$R" | rnd); R=$($W3 fundnetting $H3 "$R" | rnd)
R=$($W1 signnetting $H1 "$R" | rnd)             # once all have funded, every house signs
R=$($W2 signnetting $H2 "$R" | rnd); $W3 signnetting $H3 "$R"   # the last signature sends it: {"txid", "net", "pays", ...}
```

`createnetting` and `joinnetting` may answer `"status": "consolidating"` (notes moved onto one
key): run the call again once those transfers confirm. Check the round with `decodenetting` before signing: a signature agrees to every
bundle, net and payment in it. Nodes relay a round up to 100,000 bytes, about 24 houses that
all hold each other's notes. `listsettlements` shows rounds too. (Signatures as in `help`; the
`settle_net_roundtrip` integration gate runs a three-house round.)

If `proposesettle` answers `"status": "consolidating"`, wait for that txid to confirm and
re-run. One settlement per **house** per cadence window (144 blocks on main, 12 on
regtest) — the stamp lives on each house record, so a house that just settled with B
cannot settle with C until its window passes; an `attesthouse` on either house displaces
a pooled settlement.

### 4.9 Gold oracle (removed in v1.2.0)

v1.2.0 removed the gold oracle, its reporters and the chain-wide price: each house posts its own rate (4.13). The
v1.0.x and v1.1.0 commands (`bondoraclesubmitter`, `submitoracleprice`, `submitoracleobs`, `getgoldfix`) are gone.

### 4.10 Withdrawal (peg-out)

See 3.8. `createwithdrawal <mainchain address> <sidechain refund address> <amount> <sidechain fee> <mainchain fee>`;
`listmywithdrawals`; `getwithdrawal <id>` (status walks `Unspent` → `Pending - in WithdrawalBundle` → `Spent`);
`createwithdrawalrefundrequest <id>` to cancel a still-Unspent withdrawal;
`refundallwithdrawals` for all of them. The mainchain destination can be P2PKH, P2SH, P2WPKH, P2WSH or P2TR;
only the refund address (on FreeBank) must be a legacy P2PKH address.

### 4.11 Token records: a house's Chaumian mint (v0.2.20, v0.2.21)

A house may run a Chaumian mint: Cashu-style bearer tokens, blind-signed and held off-chain.
The mint and the token wallet are separate software, not part of `freebankd`. What the chain
keeps is the public record, so the tokens stay the house's liability in every cap and in the
payout if it fails:

```bash
$HOUSE locknotes $H 1000000 0.001               # a mint: lock 1,000,000 units of undemanded notes as token backing; the notes' holder and the partners sign
$HOUSE unlocknotes $H 400000 0.001 "<address>"  # a burn: release backing as ordinary notes to whoever redeemed tokens; never more than is locked
$FB gethouse $H                                 # tokenunits: the backing outstanding (600,000 here)
# the one-step lock from two wallets (v0.2.21): the customer builds and signs, the house approves and sends
HEX=$($HOLDER createnotelock $H 500000 0.001 | python3 -c "import json,sys; print(json.load(sys.stdin)['hex'])")
$HOUSE sendrawtransaction "$($HOUSE approvenotelock "$HEX" | python3 -c "import json,sys; print(json.load(sys.stdin)['hex'])")"
```

No new tokens while a house is suspended or has failed, and from v0.2.21 no burns from
suspension on, so the partners cannot turn the backing into their own notes before a failure.
(v0.2.25's `help unlocknotes` still says burns are allowed in every status; consensus refuses them
from suspension on, `bad-note-unlock-house-status`. Here the help is wrong.)
Members-only houses cannot run a mint (tokens are bearer). `listnotecoins` lists the wallet's note
coins one by one, and `transfernote`, `locknotes` and `createnotelock` take an optional
`fromaddress` to spend only one holder's notes.

**The token holders' claim at a failed house (v0.2.21).** The partners record the mint's keysets
(`registertokenkeyset`), and the mint posts what it issues and what it marks spent (`posttokens`,
signed with the keyset's posting key). For four weeks from insolvency any holder can claim with
their tokens (`claimtokens`), with no partner signature: each token is checked against the
recorded keys, must have been posted as issued before the failure and not posted as spent, and the
claim is signed with the token's own blinding factor. A phone can sign offline
(`signtokenclaims`) and any node can relay the claim and pay its fee (`relaytokenclaims`). After
the window anyone collects (`collecttokens`): claims are paid in ECX from the escrow at a note's
share, never more than the token backing, so note holders' share is untouched.
`gettokenclaims <id>` shows the window, keysets, claims and totals. Signatures are in 9.2 and
`help`; the integration gates `token_records_roundtrip`, `token_lock_two_party` and
`token_claim_roundtrip` run them.

### 4.12 Assets (v0.2.18)

Anyone can create a fixed batch of units, 1 unit = 1 sat of ECX locked in the coins that carry
it, for example a token for goods a custodian holds. The asset's id is the txid that created it;
**tickers are not unique**, and a token is only as good as its issuer.

```bash
$FB createasset "WHEAT" "1 unit = 1 kg in <custodian>'s store" 100000 "<32-byte hash hex of the custodian's attestation>"   # [decimals] [fee] [controladdress] [supplyaddress]; prints {"txid", "asset_id"} (the same)
$FB transferasset <asset_id> "<address>" 2500 0.001
$FB listmyassets                                # this wallet's assets and units
$FB listassets                                  # every asset on the chain
```

Units can't be created after the genesis, only burned (sent to `OP_RETURN`), and two assets can't
be mixed in one transaction. Balances and coin selection never spend asset coins as ECX.
`transferassetcontrol <asset_id> <address>` moves the control coin.

### 4.13 Gold B: each house's own rate (v1.2.0)

From v1.2.0 each house posts its own rate for the gram and there is no chain-wide price. Notes, bills and deposits
count mg of gold (since v1.1.0); a house pays them in sECX at its own bid, or in gold tokens on Ethereum if it delivers.
The rules apply from genesis. The earlier recipes still work with every amount in mg, once the house has posted a rate.

**1. The rate.** The house registers a rate key, then posts a bid and an ask in sats per gram.

```bash
$W sethouseratekey $H                 # [pubkey] [fee]; default a fresh key of this wallet; approved by the M-of-N
$W posthouserate $H <bid> <ask>       # ask <= bid x 1.02; the bid may rise at most 25% in 24 h, and fall any amount
$FB gethousecapital $H                # bid, ask (in effect for the next block), ask_30d_high, bid_90d_high,
                                      # rate_fresh / rate_posted_time / rate_fresh_until (issuing needs a post within 24 h)
```

- Every payment names the rate it accepts and is invalid on a mismatch; the wallet fills it in from the chain. A
  payment built just before the house posts a new rate can be refused: build it again.
- A rate post takes the house's one op in a block, so since v1.2.1 a pooled post gives way: the node drops it for any
  other op on the house (a redemption, a demand, an attestation, a new rate key), and a post sent while another op on
  the house is pooled is refused. The house's own wallet waits a block after its own post. Re-post after the next
  block if your post was dropped.
- A holder who redeems is paid at the bid. A formal demand (`demandnote`, `demanddeposit`) is paid at no less than the
  bid when it was made, whatever the house posts afterwards.
- A bill repays in the house's notes at par, or in sECX at its highest ask of the last 30 days. A bill held outside a
  house names a reference house at issue (`issuebill`'s 7th argument, `ref_house_id` in the listings), and repays at
  that house's ask.

**2. Capital in sECX.** The escrow is the partners' pledges; the till is sECX the house proves it controls
(`attesthouse`). Both count in grams at the house's 30-day highest ask.

- Issuing needs escrow of at least 10% of notes plus deposits, and a till of at least 2% of notes. Notes owed by open
  swaps count as notes. Below a floor the house only stops issuing; a floor never closes it.
- The ramp: each escrow tranche counts 1x at first and doubles after each 180 clean days (no protest, no cure), up to
  10x. A protest resets every tranche to 1x. New escrow starts at 1x.
- `gethousecapital $H` shows `escrow_sats`/`escrow_mg`, `till_attested_sats`/`till_mg`, `capital_cap_mg` (on the
  ramp), `capital_cap_at_full_ramp_mg`, `till_cap_mg`, `pending_swaps_mg`, `notes_mg`, `deposits_mg` and
  `overdue_bill_ids`. The overdue list is never complete: a house can repay a bill for its borrower.

**3. The charter: the gold tokens a house pays in kind.** FreeBank checks nothing on Ethereum; the charter is the
house's statement, and the holder's app checks the token.

```bash
$W addchartertoken $H 1 <token contract> 18 311034768 10000000 undeclared
                                      # chain id 1 (Ethereum); e.g. a token worth one troy ounce, 18 decimals: one token
                                      # = 311034768/10000000 g; the partners' related-issuer declaration
$W setcharterrelated $H 0 no          # the partners' declaration: yes, no or undeclared (the chain doesn't check it)
$W removechartertoken $H 0            # takes effect 30 days after it is posted; a gold-note house keeps one entry
$FB gethousecharter $H
```

**4. Gold tokens in kind: the swap.** A holder of at least 10 g demands tokens by a hash lock H = sha256(s). The house
locks the tokens on Ethereum for the holder; the holder claims them there, which reveals s; anyone posts s on
FreeBank to settle the swap.

```bash
$W swapnotes $H 20000 1 <contract> <holder's eth address> <hash lock H> "<payout address>"   # notes leave circulation
$FB getswap <H>                       # status, units_mg, bid_at_demand, deadline_active, active_now, bid_at_deadline, shortfall_mg
$W swapdone <H> <s>                   # within 72 h of active time: the swap is done (normally the house posts s)
$W swappay <H>                        # the house pays sECX instead: before the deadline at the demand's bid
$W swapexpire <H>                     # anyone, after the deadline: fixes the bid the failed swap pays at
$W swapprotest <H>                    # anyone, a day after the deadline if still unpaid: a protest (5, below)
```

- Unsettled at the deadline, it is a failed swap: the house owes sECX at the lower of the demand's bid and its highest
  bid in the day before the deadline. A failed swap is not a protest and doesn't count against the ramp.
- If that pays less than the demand's bid, the difference is kept as a claim in grams against the house. It counts
  only if the house fails within 90 days of paying the swap (`swapclaim`, below).
- Active time is the sum of the gaps between FreeBank blocks in eCash block time, each counted up to an hour, so a
  stalled chain doesn't run the deadline out.
- From a holder's own wallet (one that owns the swap's payout address and holds none of the house's partner keys),
  `swappay` is refused: it would pay you with your own coins and close the swap. `swapdone` is refused there too unless
  you add `claimed` = true (`swapdone <H> <s> 0.001 true`) once you have claimed the tokens on Ethereum (v1.2.1).

**5. Protest, cure and failure.** A house closes only when it doesn't pay a demand.

- An unpaid demand past its window can be protested (`protestnote`, `protestdeposit`, `swapprotest`). The house is
  Stressed for a 7-day cure and Insolvent at its end unless it pays or suspends payment (`deferhouse`, 4.5); a
  suspended house is Insolvent after 12 months, or sooner if it stops attesting.
- One cure per 180 days, counted from the end of the last episode: a protest within that finds no cure, and the house
  is Insolvent at once. A suspension's recovery that finds the protest still unpaid continues the same cure with the
  time it had left, at least a day.
- `gethouse $H` shows `cure_window` (clock blocks of 10 minutes), `cure_insolvent_height`, `cure_left`,
  `no_cure_height` and `next_cure_height`. Heights not reached yet are estimates.
- At a failed house the escrow and sECX go pro rata by grams to the most senior rank with open claims, each claim
  reduced at the house's highest bid in the 90 days before it failed. Notes first (`claimnote`), with pending swaps
  and live shortfalls (`swapclaim <H>`); deposits after. The partners get nothing while any gram claim is open.
- Under the family rules (on easynet from v1.2.13) note and deposit claims are paid in two steps: `claimnote` or
  `claimdeposit` registers, `collectclaims` pays (4.4).

**What v1.2.0 removed:** the price feed and reporters, gold tokens on FreeBank (issuer bonds, gold vaults, backing
reports, `movetill`, `pledgegold`, `gethousegold`), equity proofs (`proveequity`) and the dormant exit to ECX reserves.
Issued tokens stay for other assets, and pools stay as markets, never as a price.

---

## 5. Running against a live network

This is where you **join what is actually running** — the front door of section 2. The stack is the
same shape as section 3; what changes is that you no longer own the block clock. Two consequences
to internalise before you start:

- **Operating, not just watching.** Everything in the section-4 cookbook works here — you point the
  same `freebank-cli` RPCs at a `freebankd` on the live network. But a FreeBank block only appears
  when a BMM request wins inclusion in a mainchain block, so an operation that needs *N* sidechain
  blocks takes *N* block intervals (minutes to hours), not seconds. To *write* at all you need the
  **write path**: your own `freebankd` plus an enforcer whose wallet holds live coins, posting
  `refreshbmm` on a timer (5.2). A BitWindow-only setup (5.3) *follows* the chain — released
  BitWindow versions do not fund and post your BMM requests (v0.2.16 adds the RPCs BitWindow's BMM
  engine needs to bid; see section 8).
- **It is disposable.** The beta — like alpha before it — is a test network, and mainnet will be a
  fresh fork; any house you register or bill you issue on a live *test* network is expected to
  vanish at the next reset (2.3). Keep nothing there you are not willing to lose.

### 5.1 The public daily-reset signet (retired)

The project's public signet was retired at the end of August 2026 (2.2). To run a signet of your
own, follow [`doc/signet.md`](doc/signet.md). The shape is the same as section 3 with a signet
node instead of regtest, a signet challenge and seed node, and one extra
**mandatory** flag: `-mainchainchallenge=<the signet's challenge hex>`. That is FreeBank's
L1 identity pin — two custom signets share a chain name *and* a genesis hash, so the
challenge is the only thing that tells them apart. After a signet reset, give the enforcer and
`freebankd` fresh datadirs and delete `peers.dat`.

### 5.2 The eCash beta network (and the alpha recipe it grew from)

The live network (2.3). Your own stack is the section-3 shape on the live chain:

- **Node:** eCash's beta L1 build, run as `chain=main`, **unpruned**, with `txindex=1`, `rest=1`, a
  `zmqpubsequence` endpoint and enough `dbcache` for your RAM, **fully synced** before you rely on
  FreeBank for anything. eCash publishes it as `L1-ecash-bitcoin-<triplet>.zip` under
  https://releases.ecash.com/L1-ecash-bitcoin/betanet/ (sha256s in
  https://releases.ecash.com/index.json; source: https://github.com/ecash-com/bitcoin, branch
  `betanet`). It reports itself as *Bitcoin Core (eCash betanet) v31.1.0*. Its defaults are the
  alpha build's: P2P 8533, RPC 8532 (REST is served on the RPC port, so `<REST_PORT>` below is 8532
  unless you change `rpcport`), config file **`ecash.conf`** (a `bitcoin.conf` is ignored) and
  datadir `~/.ecash`. Fork height 967,680; network magic `eca5b104`. This guide knows of no
  published beta assumeutxo snapshot: plan for a full sync from genesis (days), and read the alpha
  notes below on RAM and `dbcache`.
- **Enforcer:** `--network-preset=betanet`, pointed at the node's RPC and ZMQ, gRPC on
  `127.0.0.1:50051`. `grpcurl -plaintext 127.0.0.1:50051 cusf.mainchain.v1.ValidatorService/GetSidechains`
  lists slot 130 once the validator is past 969,029. To bid (below) the enforcer also needs its
  wallet: add `--enable-wallet` (and `--wallet-auto-create` on the first run), plus
  `--wallet-sync-source=disabled` unless you point it at a beta Esplora server with
  `--wallet-esplora-url` (see the alpha notes below on what `disabled` means for funding). The
  wallet also lets the enforcer accept v0.2.16's withdrawal bundles (section 8).
- **`freebankd` (the current release)** on its default network (no `-regtest`; `beta` from v0.2.19), pinned to the beta
  fork block — the flags the project's seed runs with; substitute your node's REST port and your
  credentials:

  ```bash
  freebankd -daemon -server -rpcuser=user -rpcpassword=pass \
    -mainchaintransport=enforcer -enforceraddr=127.0.0.1:50051 -mainchainrest=127.0.0.1:<REST_PORT> \
    -mainchainchain=main \
    -mainchainblockpin=967680:00000000000000030101ba5cfea54b22becc79f95dc6040beb76e01dd9d04042
  freebank-cli -rpcuser=user -rpcpassword=pass getmainchainblockcount   # the beta tip
  ```

  Then bid with `refreshbmm 0.001` on a timer, funded by the enforcer's wallet, and name your blocks
  with `coinbasetag=` (both below).

  **The first start (v0.2.25).** A new node has its first block within about a minute. Its list of
  eCash block hashes starts at the pinned block (about 3,900 hashes, a second's work, where earlier
  releases fetched 971,000), and it asks the enforcer about BMM 1,000 eCash blocks per call.
  Signature checks are skipped for blocks at or below beta block 992 (`a939cbd9…`) when that block is
  on the chain the node follows (`-assumevalid`; `-assumevalid=0` checks every signature); every
  other check still runs. The rest of a fresh sync is the download from the seed: on 2026-10-10 a new
  light-mode node took the beta's ~1,000 blocks (about 1.4 GB, much of it test load) from the
  Singapore seed to Australia in 6.3 minutes, once the seed ran BBR congestion control (28.7 minutes
  without it).

**The alpha recipe (history, August–September 2026).** The rest of this section is how the alpha
stack was run, kept as a record. What carries over to the beta unchanged: the full-node rule
(unpruned, `txindex=1`, fully synced), the `refreshbmm` timer funded by the enforcer's wallet, the
first-run costs in kind (the numbers are alpha's), the node's default ports, config file and
datadir, and `coinbasetag=`. What does not: the alphanet L1 build and its snapshots, fork block
963,648, its magic, and the pinned command.

Followable by `freebankd` from v0.2.9 (section 2.3). The L1 side first, then the node:

- **Node:** the alphanet build of the LayerTwo Labs L1 (`L1-ecash-bitcoin-alphanet-<triplet>.zip`
  from https://releases.drivechain.info/), run as `chain=main` with
  `txindex=1`, `rest=1`, a `zmqpubsequence` endpoint, and enough `dbcache` for your RAM
  (the build reports itself as *Bitcoin Core (eCash alphanet) v31.1.0*; its defaults are P2P
  8533, RPC 8532, config file **`ecash.conf`** and datadir `~/.ecash` — a `bitcoin.conf` is
  silently ignored and the node starts on defaults, so name the file `ecash.conf` or pass
  `-conf=`; there is no `drivechain=` option — the fork parameters are compiled in).
  Fork height 963,648; network magic `eca5a104`. Sync: a full IBD from genesis takes
  days. Two assumeutxo snapshots are published under `https://data.drivechain.dev/alphanet/`:
  `utxo-935000.dat` (base = Bitcoin block 935,000, 9.4 GB) and `utxo-963648.dat` (base = the
  fork block itself). **Use the 935,000 file.** A node bootstrapped from the fork-height file has
  no body for block 963,648, and the current enforcer (2026-09-04 master, assumeutxo-aware)
  fetches its first block body *at* the activation height and decides purely from
  `getchainstates` — so it sits at 963,647 "waiting for the node's background sync" until the
  genesis-up validation reaches the fork, i.e. days; fetching the block by hand does not unstick
  it. Any base below the fork never waits. The 935,000 file has a wrinkle of its own: as of
  September 2026 it carries the **drynet4** network magic (`ec a5 d4 04` at bytes 7–10 of the
  snapshot header) and an alphanet node refuses it as an "unrecognized network". The two magics
  differ in exactly one byte, so the fix is one byte — offset **9**, `d4` → `a1`:
  ```bash
  xxd -s 7 -l 4 utxo-935000.dat                                   # eca5 d404 before
  printf '\241' | dd of=utxo-935000.dat bs=1 seek=9 count=1 conv=notrunc   # octal 241 = 0xa1; POSIX-safe
  xxd -s 7 -l 4 utxo-935000.dat                                   # eca5 a104 after
  ```
  (verify the bytes against the current file first — a re-published corrected file needs no
  patch), then `loadtxoutset` accepts it: ~25 min, one load at a time, and only once the headers
  chain contains the base (it refuses until then — let headers pass 935,000 first). After
  loading, sync forward and pin the tip with `-assumevalid=<known-good tip hash>` — the alphanet
  build's stock `assumevalid` is a Bitcoin block at height 938,343 (February 2026), so without
  your own pin every script from there to the tip is verified; snapshot-plus-sync-forward is ~4.5 h versus days for a full IBD
  (measured 2026-09-05 on a 4-core cloud box: 25 min load, 3 h 50 to the fork, 20 min to the
  tip — 5.5). (The pre-fork UTXO set is real Bitcoin's, so a `dumptxoutset` from a Bitcoin node at
  a height the alphanet build lists is an alternative — but it carries Bitcoin's magic `f9beb4d9`,
  so patch all four bytes 7–10 to `eca5a104`, not just offset 9.) One caveat if you take the
  snapshot path: such a node runs two chainstates and its `txindex` only covers the
  still-validating *background* (genesis-up) range until that finishes. The node follows the
  chain fine meanwhile, but **peg-in deposits silently fail to credit until `txindex` passes
  the deposit's block** (7.3) — run the mainchain node from a full `txindex` (no snapshot) if
  you need deposits before the background sync completes. How long that background sync
  takes is set by **RAM, not CPU**: the 2024-era UTXO set overflows a small `dbcache`, so
  validation stalls on chainstate reads and periodic multi-minute UTXO flushes — on an 8 GB
  box with `dbcache=2800` it crawls at ~2,000 blocks/h through the 860k–935k range, with
  idle CPU and network (the disk is the bottleneck, so that is *normal* there, not a stall).
  Budget **16 GB+ RAM and `dbcache=8000` or more** (and NVMe over SATA SSD) if you take the
  snapshot path and want the background validation to finish sooner — it took about four days on
  our 8 GB box, and no 16 GB run has been timed yet (5.5). Check
  progress with `getchainstates` (the background chainstate's `blocks`), not the log: Core
  logs `[background validation] UpdateTip` only every 2,000 blocks.
  Which node *configuration* you run comes down to one rule: **a full node — unpruned, `txindex=1` —
  fully synced before you rely on FreeBank for anything.** A **full node from scratch** is the
  maximum-assurance path. An **assumeutxo start** (unpruned, `txindex=1`) is the practical one: it
  follows the chain within hours, but deposits credit only once the background validation — and with
  it `txindex` — has passed the deposit's block (caveat above); treat it as *synced* only when
  `getchainstates` shows a single chainstate. A **pruned** node is not an option: `freebankd` needs
  `txindex` to credit deposits, Core refuses `txindex` on a pruned node, and the enforcer itself now
  refuses a pruned bitcoind at startup (its 2026-09-04 master: *"Bitcoin Core node has pruning
  enabled"*). And "validated" has a precise meaning: an assumeutxo node trusts the snapshot's UTXO hash until its
  background sync from genesis completes — `getchainstates` then drops to a single chainstate (the
  snapshot one, still showing `snapshot_blockhash`, now `validated: true`); the next restart only
  cleans the background chainstate off the disk. For
  anything you would call real money, run your own node and wait for that state.
- **Enforcer:** a recent build with `--network-preset=alphanet` (the preset landed on
  2026-08-17; every build reports version `0.3.4`, so go by the commit `--version` prints),
  pointed at the node's RPC and ZMQ, default gRPC on `127.0.0.1:50051` (section
  3 used 50151 only to avoid collisions). Builds from 2026-08-26 on fetch only headers
  below the activation height, which lets an enforcer on an assumeutxo node reach the tip
  in minutes, and from 2026-09-04 they understand an assumeutxo node's block-data gap (and
  refuse a pruned one); older builds scan every block from genesis —
  stalling at the assumeutxo gap unless the full history is present, and growing RSS with
  the backlog until a low-memory box runs out of RAM. Then
  `grpcurl -plaintext 127.0.0.1:50051 cusf.mainchain.v1.ValidatorService/GetSidechains`
  lists slot 130 once the validator is past 996,485.
- **`freebankd` (v0.2.9 or later)** — on its `main` network (no `-regtest`), pinned to
  the alphanet fork block. This is the exact command that followed the alphanet tip on
  2026-08-28; substitute your node's RPC port and credentials:

  ```bash
  freebankd -daemon -server -rpcuser=user -rpcpassword=pass \
    -mainchaintransport=enforcer -enforceraddr=127.0.0.1:50051 -mainchainrest=127.0.0.1:18303 \
    -mainchainchain=main \
    -mainchainblockpin=963648:0000000000b360c17636b7a6c366e3effbe91a847eb5d61b7a7b29476439e924
  freebank-cli -rpcuser=user -rpcpassword=pass getmainchainblockcount   # the alpha tip
  ```

  A wrong pin hash is refused at startup with an identity-mismatch error; that is the
  point of the pin — alphanet, real Bitcoin and the next forknet are byte-identical below
  the fork height. Then run `refreshbmm 0.001` on a timer (every couple of minutes). The
  BMM request is a mainchain transaction funded by the **enforcer's wallet**, so it must
  hold alpha coins (`WalletService/CreateNewAddress` gives you an address to fund); with
  `--wallet-sync-source=disabled` the wallet only learns of coins that arrive while it is
  running. Alpha has no faucet: coins come from mining (5.4) or from another participant (2.3) —
  settle that before enabling the wallet. Whether your requests get mined depends on miners running enforcer templates
  — the same pools that mine the other sidechains' BMM commitments.
  Two first-run costs to expect. On its very first start `freebankd` builds a **mainchain block-hash
  cache** from the fork height to the tip with one enforcer call per L1 block — tens of thousands of
  calls: hours with the enforcer reached across a network, about 4 minutes on localhost (5.5) —
  during which it logs `Updating mainchain block cache...` and has not yet opened
  its P2P port. A `mainblockhash.dat` copied from a node you trust (or from your own earlier run) into
  the datadir before the first start cuts that to seconds; the node only extends it to the tip. And the
  initial sidechain sync verifies every block's BMM commitment through the enforcer — roughly 7 s per
  header plus ~15 s per block with the enforcer reached across a network, faster on localhost — so a
  few hundred blocks is minutes (measured 2026-09-29: about 400 blocks took 17.5 minutes from one peer), and RPC calls
  block while it runs. v0.2.25 removes most of both costs (the beta's first start, above).
- **Name your blocks (`coinbasetag=`, v0.2.14 or later).** When your `refreshbmm` bid wins, the
  FreeBank block is yours: your `freebankd` built it and earns its fees. Add one line to
  `freebank.conf` (or pass `-coinbasetag=` on the command line) and restart, so explorers can credit
  your FreeBank blocks to you:
  ```
  coinbasetag=YourPoolName
  ```
  Put your own name in place of `YourPoolName`; the public seed's tag is `ecxfreebank.com`, and
  another node that copies it has its blocks credited to the seed. The node writes the name into the
  coinbase of every block it produces, after the height and the extra nonce, where eCash pools put
  theirs. It is a config line, not a build option: everyone runs the same downloaded binary. Use 1 to
  64 printable ASCII characters (letters, digits, punctuation, spaces); anything else stops
  `freebankd` at startup with a message saying why. Write the name bare, without quotes (quotes
  become part of the tag). No slashes are needed, and keep `#` out of it (in `freebank.conf` a `#`
  starts a comment). To stop tagging, delete the line; do not use `nocoinbasetag`, which tags every
  block `0`. Without a tag, the [FreeBank explorer](https://explorer.ecxfreebank.com) shows your blocks as "unknown producer"; v0.2.13
  and earlier cannot set one. An eCash pool can reuse the tag it already has on eCash, and the
  FreeBank explorer recognises it with its existing logo; anyone else gets a name and a logo through
  a PR to the eCash pool list,
  [github.com/LayerTwo-Labs/mining-pools](https://github.com/LayerTwo-Labs/mining-pools), and until
  then the FreeBank explorer shows the tag as written. The tag is self-declared (anyone can claim any
  name) and is not consensus: nodes without it, older ones included, accept tagged blocks.
- **Coinbase scan:** the on-chain footprint needs no enforcer at all — see 9.4.

### 5.3 The fast path: download a release and watch it sync (via BitWindow)

Sections 5.1–5.2 build the L1 and enforcer yourself. If you already run **BitWindow** — which,
set to the eCash network, bundles an eCash beta L1 node and an enforcer — the quickest way to see
FreeBank live is to drop a downloaded `freebankd` on top of it and let it find the network on its
own. As of **September 2026 the beta network is producing FreeBank blocks continuously**, so there is
a live chain to sync.

From **v0.2.10**, `freebankd` ships a DNS seed (`seed.ecxfreebank.com`) baked into its default chain
params (`beta` from v0.2.19, `main` before), so it discovers a peer with **no `-addnode`** — that is the whole point of this test. (Verified
end-to-end on alpha, on an Apple-Silicon Mac against a BitWindow stack and from a fresh US cloud box,
on 2026-09-04.)

How that discovery works — worth knowing if you run your own seed or are reading the log: a node does
not look up the bare seed name. It asks for the name with a service-bit prefix, **`x9.seed.ecxfreebank.com`**
(`x9` = NETWORK|WITNESS), so a DNS seed must answer the `x9.` name — a wildcard `*.seed…` record covers it.
If that lookup returns nothing the node logs `0 addresses found from DNS seeds`, then falls back to a
**one-shot connection to the bare seed name**; because the seed advertises its own address, the node
still comes away with a persistent peer. So that log line followed by `New outbound peer connected` is
the fallback working, not a failure. Two more things the fresh-box run confirmed: the release tarball
verifies against `SHA256SUMS`, and **`freebankd` will not run without an L1** — with no enforcer/REST
reachable it exits after 60 s with an explicit `mainchain REST endpoint … did not answer` error.

**Light mode (v0.2.25).** `-mainchainrest=` (empty) runs `freebankd` with an enforcer and no eCash node
REST endpoint. At start it checks the enforcer's network, `-mainchainchain` and the pinned block through
the enforcer, and stops if no enforcer answers within 60 s. It checks deposits exactly as a full node
does (against the enforcer's peg events, since v0.2.19), but it adds no deposits to blocks it builds.
Light mode removes the REST endpoint, not the trust question below: the enforcer is the node's only
source of eCash facts, so an enforcer you do not run is a party you trust.

On alpha, the same fresh cloud box, given a private network route to a *remote* L1 (an enforcer and REST endpoint
on another machine) and a pre-built `mainblockhash.dat`, then did the whole thing: `1 addresses found
from DNS seeds` → outbound connection to the seed → 58 blocks synced in about 20 minutes, with every
checked block hash matching the seed's, including the block that credited a live peg-in. That is the
strongest statement we can make about the seed path today. It also shows the L1 can be remote — read
that with care. A node that takes its view of eCash from someone else's enforcer is trusting that
provider with consensus input; a dishonest L1 could invent a deposit. Acceptable for alpha and beta
testing, nothing more. For real money, run your own validated stack (5.2).

1. **Download and verify.** On macOS use `curl`, not a browser, so Gatekeeper's quarantine flag never
   attaches to the unsigned binary:
   ```bash
   # Linux:
   curl -LO https://github.com/mbdrivechains/freebank/releases/download/v0.2.25/freebank-0.2.25-x86_64-linux-gnu.tar.gz
   # macOS (Apple Silicon; for Intel, x86_64-apple-darwin):
   curl -LO https://github.com/mbdrivechains/freebank/releases/download/v0.2.25/freebank-0.2.25-arm64-apple-darwin.tar.gz

   curl -LO https://github.com/mbdrivechains/freebank/releases/download/v0.2.25/SHA256SUMS
   sha256sum -c SHA256SUMS --ignore-missing        # macOS: shasum -a 256 -c  -> OK
   tar -xzf freebank-0.2.25-*.tar.gz               # -> freebank/bin/{freebankd,freebank-cli,freebank-tx}
   xattr -dr com.apple.quarantine freebank 2>/dev/null   # macOS only: clear quarantine if present
   ```
   To also check the signature on `SHA256SUMS` (and the build attestations), follow the README's
   [Verify your download](README.md#verify-your-download) section.
   From v0.2.17 `freebankd` talks to the enforcer itself; it needs no `grpcurl`.

2. **Point it at BitWindow's beta stack.** Find BitWindow's enforcer gRPC (usually `127.0.0.1:50051`)
   and its mainchain bitcoind's **REST** port (the README's example uses `18302`). The node must have
   been started with `-rest` (BitWindow's default config includes `rest=1`) and must be on the eCash
   beta (`chain=main`, tip near the current beta height), fully synced, with its enforcer synced too.
   The node must be unpruned (the enforcer refuses pruned nodes); a sync test alone never
   exercises `txindex`, but run the full configuration anyway — every later step needs it.

3. **Run `freebankd` with no `-addnode`** (create the datadir first — it refuses a missing one; replace
   `<REST_PORT>`):
   ```bash
   mkdir -p $HOME/freebank-beta/data
   freebank/bin/freebankd -datadir=$HOME/freebank-beta/data -server -rpcuser=fb -rpcpassword=test \
     -mainchaintransport=enforcer -enforceraddr=127.0.0.1:50051 \
     -mainchainrest=127.0.0.1:<REST_PORT> -mainchainchain=main \
     -mainchainblockpin=967680:00000000000000030101ba5cfea54b22becc79f95dc6040beb76e01dd9d04042 \
     -daemon
   ```
   With no REST port at hand, `-mainchainrest=` (empty) runs the same node in light mode (above). Don't
   also start FreeBank from BitWindow's Sidechains tab: released BitWindow versions (0.2.231 and
   earlier, the current release as of 2026-09-26) launch it with the command line of an earlier,
   retired FreeBank build, and this node will not start that way.

4. **Confirm it synced:**
   ```bash
   CLI="freebank/bin/freebank-cli -datadir=$HOME/freebank-beta/data -rpcuser=fb -rpcpassword=test"
   $CLI getpeerinfo | grep addr     # a peer at 163.47.9.132:8455 (= seed.ecxfreebank.com), found with zero config
   $CLI getblockcount               # climbs to the live FreeBank tip
   $CLI getmainchainblockcount      # matches BitWindow's beta tip
   ```
   Success is a peer appearing on its own **plus** `getblockcount` reaching the network height — proof of
   download → seed discovery → P2P sync → L1 validation, on a machine that built none of it. If `freebankd`
   refuses to start with an identity-mismatch error, BitWindow's node is not on the eCash beta. This path only
   *follows* the chain; to produce blocks yourself, bid via `refreshbmm` (5.2) or mine them (5.4).
### 5.4 Producing blocks yourself

**Block production until 31 October 2027 (v1.1.0).** Until 31 October 2027 Michael Blowes bids to produce FreeBank blocks on eCash, so that blocks keep coming while few
others bid. Anyone may bid, and the highest bid wins. For that period:

- His bid is a fixed **2,000 sats (0.00002 ECX) per eCash block**, paid as the fee of the bid transaction, published
  here, and is never raised to beat another bidder. The bidding stops on 31 October 2027.
- His block producer includes every valid transaction it receives, house rate posts and pool swaps included, and
  publishes an inclusion log (`getinclusionlog`, and `inclusion.log` in the node's data folder).
- He, any entity he controls, and anyone acting for him hold no gram notes, dollar tokens, pool shares or stake in any
  house.

These limits do not end with that period: he, any entity he controls, and anyone acting for him put no liquidity in any
pool; don't lend to, fund, guarantee or arrange for any issuer or house; and buy nothing to
support a price and rescue no house.

The full policy: [doc/PRODUCER_POLICY.md](doc/PRODUCER_POLICY.md).

*Written on alpha (September 2026). The pieces below carry over to the beta; the difficulty and
block-cost figures are alpha's, so check the beta's current difficulty before you rent hash.*

§5.2 makes you a *follower* — you `refreshbmm` and bid for whoever is mining to include your
request. This makes you a *producer*: you run the mining, your coinbase carries the M7 that connects
the sidechain block, and there is no bidding war. On a network as small as alpha, a few hours of
rented SHA-256 makes you the dominant producer — the most direct way to keep slot 130 advancing (or to
watch your own `freebankd`'s blocks land).

**Block-cost math.** Alpha's difficulty is pinned at the floor (`4,294,967,296` = 2³², bits
`1900ffff`): honest hash on alpha is far below what that difficulty implies for 10-minute blocks, so
blocks arrive *slower* than ten minutes and difficulty cannot retarget any lower. Work per block is
`difficulty × 2³² = 2⁶⁴ ≈ 1.845×10¹⁹` hashes, so for a hashrate *H*:

```
expected_seconds_per_block  ≈  2^64 / H      (a Poisson mean — any single block can be much faster or slower)
```

Roughly: **~1.5 PH/s → ~3.4 h/block · ~10 PH/s → ~31 min · ~30 PH/s → ~10 min** (nominal block time,
single-handed).

**The pieces:**

1. **An enforcer configured to mine** — §5.2's flags plus:
   ```
   --enable-mempool --enable-block-template-server \
   --coinbase-recipient=<your bech32 payout address> \
   --serve-rpc-addr=<ip>:<port>         # the getblocktemplate/submitblock endpoint the pool calls
   --serve-grpc-addr=0.0.0.0:50051
   ```
   The enforcer builds the coinbase for you — your payout output **plus** the BIP300 M1/M2/M4/M7
   commitments — inside the template's `coinbasetxn`; you never construct the drivechain commitments
   yourself. (The enforcer's *self*-mine and *self*-ack are regtest/signet-only — `verify_can_mine`
   errors on a `chain=main` forknet — so on alpha the blocks come from real hash even when you are the
   producer.)

2. **A solo pool** in front of `getblocktemplate` — **simplepool**
   (`github.com/LayerTwo-Labs/simplepool`; build `master`, the Aug-2026 stratum fixes matter). Its GBT
   client must request `capabilities:["coinbasetxn"]` so the enforcer supplies the ready-made coinbase.
   Payout routing: the reward follows the **worker's stratum username** (the part before the first `.`)
   — set that to your payout address.

3. **Hashpower** pointed at the pool's stratum port. NiceHash's SHA-256 market is usually supply-starved
   (orders sit unfilled); **MiningRigRentals** is the reliable source (whole rigs, per-rig minimum
   length, priced BTC/PH/day). Two gotchas no AI's training will know: MRR shows **0 hashrate for a
   custom/solo pool** (it infers the rate from a report a solo pool never sends — trust your own
   `pool.log`, not the dashboard), and set the pool's `initial_diff` **inside the rig's advertised
   optimal range**, because vardiff only retargets on an *accepted* share — set it too high and a miner
   never lands one and appears to hang.

> **The rule that makes or breaks solo mining:** the pool passes the enforcer's `coinbasetxn` through
> **verbatim**, substituting only the reward key. **Do not strip or reorder the template's
> transactions.** The coinbase carries a witness commitment computed over the template's exact tx set —
> drop a tx and you break `bad-witness-merkle-match` *and* over-claim fees (`bad-cb-amount`); the
> network silently rejects the block **after** you have paid for the hash. Mine the template as given.

**Two tags, two chains.** Your pool's coinbase tag names the eCash block. The FreeBank block that it
commits to is named by `coinbasetag=` in the `freebank.conf` of the `freebankd` whose bid won (5.2),
which is yours only if you also bid. Use the same text for both and explorers credit both blocks to you.

### 5.5 Renting the stack: the same thing on a VPS

*History: this walkthrough was run on alpha on 2026-09-05 and is kept as a record. The provider API
calls and the order of the bring-up carry over to the beta; the costs, disk sizes and timings are
alpha's on that date, and the L1 build, snapshot, fork block, ports and pin below are alpha's — take
the beta values from 5.2.*

Everything in 5.2 runs on a rented Linux box, and that is the quickest way to have a full alpha stack
without touching your own hardware: nothing to download to your desk, no disk to buy, gone when you
delete it. Any AI assistant already knows the DigitalOcean and Linode APIs from training; what it does
not know is this chain — so hand it this section together with 5.2 and 5.3 and let it drive the
provider's API and the bring-up below. The honest part first: below the fork the alpha chain **is**
Bitcoin's history, a full node is ~900 GB today, and the enforcer refuses pruned nodes (5.2) — so the
**disk, not the CPU, sets the price**, and it is a real monthly cost, not pocket change.

**What it costs.** List prices fetched 2026-09-05 (USD; both providers bill hourly against a monthly cap,
bill a powered-off box, and charge nothing for inbound transfer). Disk today at height 996,840: blocks
811 GB + `txindex` 69 GB + chainstate 11 GB, plus the 9.4 GB snapshot file — budget a **1–1.2 TB
volume** ($0.10 per GB-month on both providers; pre-fork history is fixed and post-fork alpha blocks are
small, so it lasts). Plans with 1.2 TB+ of *local* disk exist (DigitalOcean `so-8vcpu-64gb` $524,
Linode 64GB $384) but cost 2–3× plan-plus-volume; only worth it for a short validation burst.

| Configuration | DigitalOcean | Linode (Akamai) |
|---|---|---|
| **Follow within a day** — snapshot path, 4 vCPU / 8 GB, + 1.2 TB volume | `s-4vcpu-8gb-240gb-intel` $64 + $120 = **$184/mo** (~$6.6/day) — the box we measured on | Linode 8GB $48 + $120 = **$168/mo** (~$6.0/day) |
| **Validate the history faster** — 16 GB RAM, `dbcache=8000`+, same volume (not yet measured on a rented box; see below) | `s-4vcpu-16gb-amd` $84 + $120 = **$204/mo** (~$7.3/day) | Linode 16GB $96 + $120 = **$216/mo** (~$7.8/day) |
| **`freebankd` only** — L1 and enforcer elsewhere (read 5.3's trust caveat); follow-only, and the first start is hours without a pre-seeded `mainblockhash.dat` (5.2) | `s-2vcpu-2gb` $18/mo (`-intel`/`-amd` $21); datadir is ~50 MB | Linode 4GB (2 vCPU) $24/mo, Linode 2GB (1 vCPU) $12/mo |
| The ~5 h bring-up below, by itself | ~$0.50 (plan) to ~$1.40 (plan + volume) | ~$0.40 to ~$1.30 |
| Parking the just-bootstrapped stack (~110 GB used) | volume snapshot at $0.06/GB-month ≈ **$6.60/mo** (droplet snapshots exclude volumes — take both) | no cheap form: a clone is a full-size volume ($120/mo); or stop the daemons and tar the datadir to object storage ($0.02/GB) |
| Parking a validated node (~900 GB used) | volume snapshot ≈ **$54–72/mo** depending on whether it bills used or allocated space | clone = $120/mo, the same as keeping the volume |

So: the sync itself is almost free; keeping a full node is **$150–220 a month**, $100–120 of it the
volume (once the data is on the volume, DigitalOcean's `s-4vcpu-8gb` — $48 with a 160 GB SSD — does
the same job as the $64 box for $168/mo; the 240 GB plan disk only matters if you skip the volume). A
box without the volume can still do the snapshot path (the measured run used ~110 GB of a 240 GB plan
disk), but as soon as it reaches the tip the background validation starts pulling the ~750 GB history,
and `bitcoind` shuts itself down when the disk fills (*"Disk space is too low!"*) — within a day on a
240 GB disk. Use that only for a short look, never for anything you would deposit to.

**The bring-up, in order.** Timings are from a DigitalOcean 4 vCPU / 8 GB / 240 GB NVMe box on
2026-09-05, enforcer on the same machine.

1. **Provision.** Ubuntu 24.04, SSH key only (no root password), the volume attached, formatted ext4
   and mounted with `nofail` — say `/mnt/vol`. DigitalOcean does the formatting and mounting for you
   when the volume is created with `filesystem_type: "ext4"`: Ubuntu mounts it at `/mnt/<volume-name>`
   with `defaults,nofail,discard,noatime`, so name the volume `vol`. Linode hands you a raw device at
   `/dev/disk/by-id/scsi-0Linode_Volume_<label>` — `mkfs.ext4` it, `mkdir /mnt/vol`, mount it, and add
   an `fstab` line with `nofail` yourself. Firewall: allow 22, the L1 P2P port (8533 below) and
   `freebankd`'s **8455**; **never** expose RPC, REST, gRPC or ZMQ — keep them on `127.0.0.1`. (The one
   exception is a private-network route to your own second box for the `freebankd`-only row: bind the
   L1's `rpcbind`/`rpcallowip` *and* the enforcer's `--serve-grpc-addr` to that private address, keep
   that enforcer walletless — its gRPC port carries an unauthenticated wallet service — and still put
   nothing on a public interface.) Then
   `apt update && apt install -y curl unzip xxd jq`, put `grpcurl` on `PATH` (its GitHub release), and **switch
   unattended upgrades off for the load and the sync** — an apt-triggered restart killed a snapshot load
   half-way on our box (`apt upgrade` by hand first, then re-enable them once the node is synced):
   ```bash
   systemctl disable --now unattended-upgrades apt-daily.timer apt-daily-upgrade.timer
   ```
   Every datadir goes on the volume, so one volume snapshot captures the whole stack.
2. **Binaries** (2.4 for the FreeBank checksum; the L2L server publishes no checksums — record the
   `sha256sum` of what you got):
   ```bash
   curl -LO https://releases.drivechain.info/L1-ecash-bitcoin-alphanet-x86_64-unknown-linux-gnu.zip   # ~278 MB
   curl -LO https://releases.drivechain.info/bip300301-enforcer-latest-x86_64-unknown-linux-gnu.zip  # 'latest' moves; you want 2026-09-04 or newer
   curl -LO https://github.com/mbdrivechains/freebank/releases/download/v0.2.12/freebank-0.2.12-x86_64-linux-gnu.tar.gz
   curl -LO https://github.com/mbdrivechains/freebank/releases/download/v0.2.12/SHA256SUMS
   sha256sum -c SHA256SUMS --ignore-missing && tar -xzf freebank-0.2.12-*.tar.gz
   unzip -qj L1-ecash-*.zip -d l1 -x '*/qt/*'       # -> l1/bitcoind, l1/bitcoin-cli (skip the 388 MB Qt build)
   unzip -qj bip300301-enforcer-*.zip -d enf && mv enf/bip300301-enforcer-* enf/bip300301-enforcer
   chmod +x l1/* enf/*
   nohup curl -C - -LO https://data.drivechain.dev/alphanet/utxo-935000.dat > snapshot-dl.log 2>&1 &   # 9.4 GB, overlaps the header sync; -C - resumes a dropped transfer
   ```
   Both zips wrap their files in a directory named like the zip, mode 0644 — the enforcer's single file
   even *is* named like the zip — hence `-j`, the rename and the `chmod`. What we got on 2026-09-05: L1
   zip sha256 `d415a7dd…b039f4a` (bitcoind *v31.1.0*-based), enforcer zip `3babbc19…f729866`
   (commit `c188a38`, 2026-09-04). The steps below assume you stay in this directory.
3. **`ecash.conf`** — 5.2's flags, on the volume, RPC on the loopback with cookie auth. The file is
   `ecash.conf`, not `bitcoin.conf`: the alphanet build is eCash-branded (default config `ecash.conf`,
   default datadir `~/.ecash`), and a missing default config is not an error — the node would silently
   start on defaults, without `txindex`, `rest` or ZMQ — which is why step 4 also passes `-conf=`
   explicitly: a wrong path is then a hard error instead of a silent default start. Create the
   datadir (`mkdir -p /mnt/vol/ecash`), then write:
   ```ini
   # /mnt/vol/ecash/ecash.conf
   server=1
   listen=1
   chain=main
   txindex=1
   rest=1
   zmqpubsequence=tcp://127.0.0.1:29000
   zmqpubsequencehwm=100000
   dbcache=2000                       # 8 GB box; 8000 or more on 16 GB
   [main]
   port=8533                          # P2P (the build's default) — open this one in the firewall
   rpcport=18302                      # RPC and REST share it; loopback only
   rpcbind=127.0.0.1
   rpcallowip=127.0.0.1
   addnode=seed.alpha.ecash.ninja:8533
   assumevalid=<a recent alpha block hash you trust>   # the build's stock pin is at height 938,343: without yours, every script after it is verified
   ```
   Take the `assumevalid` hash from a node you already trust (`getbestblockhash`) or, if you accept
   that trust, from the alpha explorer: `curl -s https://explorer.alpha.ecash.ninja/api/blocks/tip/hash`
   (2.3). A hash that is not in the chain simply disables the shortcut; a non-hex placeholder stops
   `bitcoind` at startup — if you have no hash yet, leave the line out.
4. **Start the node, check the config took, and let the headers pass the snapshot base** —
   `loadtxoutset` refuses until the base header is in the headers chain (not timed on a fresh datadir;
   expect minutes, not hours):
   ```bash
   l1/bitcoind -datadir=/mnt/vol/ecash -conf=/mnt/vol/ecash/ecash.conf -daemon
   BC="l1/bitcoin-cli -datadir=/mnt/vol/ecash -conf=/mnt/vol/ecash/ecash.conf"
   until $BC getblockcount >/dev/null 2>&1; do sleep 2; done      # not done within a minute? bitcoind refused to start: read /mnt/vol/ecash/debug.log
   $BC getzmqnotifications | grep -q pubsequence && $BC getindexinfo | grep -q txindex && echo "config OK"   # else the conf was not read
   until [ "$($BC getblockchaininfo 2>/dev/null | jq .headers)" -ge 935000 ] 2>/dev/null; do sleep 15; done
   ```
5. **Snapshot: download, patch one byte, load** (5.2 explains the patch; ~25 min to load; run exactly
   one `loadtxoutset` — a second one racing it kills both on `chainstate_snapshot/LOCK`; and if a load
   was killed hard and `chainstate_snapshot/` is still there, the next start boots "@ height -1" and
   never answers RPC — kill `bitcoind`, `rm -rf /mnt/vol/ecash/chainstate_snapshot`, restart, retry):
   ```bash
   wait; ls -l utxo-935000.dat                                         # step 2's download: 9,387,990,306 bytes (NOT utxo-963648.dat, 5.2)
   xxd -s 7 -l 4 utxo-935000.dat                                       # eca5 d404 = drynet4 magic
   printf '\241' | dd of=utxo-935000.dat bs=1 seek=9 count=1 conv=notrunc   # offset 9: d4 -> a1 (octal is POSIX; count=1 caps it at one byte)
   xxd -s 7 -l 4 utxo-935000.dat                                       # must read eca5 a104
   sha256sum utxo-935000.dat                                           # patched file: 4c569766d896a8f10fb74c579bd7cca596c1ae1570207a3dc7948a6862f9bfb4
   nohup $BC -rpcclienttimeout=0 loadtxoutset "$PWD/utxo-935000.dat" > load.log 2>&1 &   # ~25 min; detached so a dropped session cannot hurt it
   until [ "$($BC getchainstates 2>/dev/null | jq '.chainstates | length')" = 2 ] 2>/dev/null; do sleep 60; done   # progress: grep 'coins loaded' /mnt/vol/ecash/debug.log
   ```
   If the client side dies, the load carries on inside `bitcoind` — do not run it again; watch
   `debug.log` and the loop above.
6. **Sync forward to the tip** — 935,000 → 963,648 in ~3 h 50 on this box (≈125 blocks a minute on
   average, slower through the last few thousand pre-fork blocks: those are full Bitcoin blocks), then
   the post-fork alpha blocks to the tip in ~20 min. Watch the active chainstate's `blocks` in
   `getchainstates`.
7. **Enforcer — start it only once the node is at the tip.** It does not wait out a node's IBD: in our
   run an enforcer started alongside the node sat at a reported height of 96,295 for 3.5 h and then
   exited with status 1; restarted against the idle, synced node it reached the tip in ~7 min (a cold
   start was not timed — allow half an hour). Run it as a transient systemd unit so it survives a
   dropped session and restarts on failure, and restart it (then `freebankd`) after any `bitcoind`
   restart — the RPC cookie is read once at enforcer start:
   ```bash
   systemd-run --unit=enforcer --same-dir -p Restart=on-failure \
     enf/bip300301-enforcer --data-dir /mnt/vol/enforcer --network-preset=alphanet \
     --node-rpc-addr=127.0.0.1:18302 --node-rpc-cookie-path=/mnt/vol/ecash/.cookie \
     --node-zmq-addr-sequence=tcp://127.0.0.1:29000 --serve-grpc-addr=127.0.0.1:50051
     # add 3.2's wallet flags (--enable-wallet --wallet-sync-source=disabled --wallet-auto-create) only if this
     # enforcer will fund BMM bids (5.2: alpha has no faucet); with a wallet it waits at startup for txindex to report synced
   journalctl -u enforcer -f                                                              # its log
   grpcurl -plaintext 127.0.0.1:50051 cusf.mainchain.v1.ValidatorService/GetSidechains   # slot 130, once synced
   ```
8. **`freebankd`** — 5.3's command with the datadir on the volume (it refuses a missing one). Drop a
   trusted `mainblockhash.dat` into the datadir first if you have one (5.2); without it the first start
   spends ~4 min building the cache against the local enforcer, then syncs the sidechain (71 blocks
   on our run) in a minute or two:
   ```bash
   mkdir -p /mnt/vol/freebank
   freebank/bin/freebankd -datadir=/mnt/vol/freebank -server -rpcuser=fb -rpcpassword=<choose one> \
     -mainchaintransport=enforcer -enforceraddr=127.0.0.1:50051 \
     -mainchainrest=127.0.0.1:18302 -mainchainchain=main \
     -mainchainblockpin=963648:0000000000b360c17636b7a6c366e3effbe91a847eb5d61b7a7b29476439e924 \
     -grpcurlbin=$(which grpcurl) -daemon
   ```
   Then 5.3's three checks: a peer at the seed, `getblockcount` at the network height,
   `getmainchainblockcount` equal to the L1 tip.

From `bitcoind` start to `freebankd` at the network tip the measured total was **4 h 37 min** — with
the enforcer already running alongside, the snapshot file already downloaded and headers cached. In
the order above, add the 9.4 GB download and step 7: call it 5 h, which is what the cost row uses.

What you have at that point is a node at the tip that is not yet *validated*: the background
validation from genesis is now running on its own, pulling roughly 750 GB of pre-snapshot blocks
(most of today's 811 GB) onto the volume. That took about four days on our 8 GB reference box
(chainstate on a local SATA SSD, `dbcache=2800`, ~2,000 blocks an hour, I/O-bound); 16 GB with
`dbcache=8000`+ should be much faster but has not been measured on a rented box, and a network
volume's IOPS ceiling is exactly the resource that bounded our run. `getchainstates` drops to a
single chainstate with `validated: true` when it finishes; the next restart cleans the background
chainstate off the disk. Until then `txindex` covers only the validated range, so **deposits do not
credit** (7.3) — which is why the guide's one rule stands here too: fully synced first, then FreeBank.
Snapshot the volume once it is validated (~$54–72 a month on DigitalOcean, see the table) and you
never pay for the sync again.

**Driving it from the API** (what an assistant needs; both APIs are `Authorization: Bearer <token>`,
JSON, with an action or event object to poll):

- *DigitalOcean* (`https://api.digitalocean.com/v2`). Token scopes: `droplet:create/read/update/delete`,
  `block_storage:create/read/delete`, `block_storage_action:create`, `block_storage_snapshot:create`,
  `image:create` + `image:read` (a droplet snapshot needs `image:create` — a token without it gets the
  call refused, as ours did), `snapshot:read`, `ssh_key:read`, `sizes:read`, `regions:read`,
  `actions:read`. Calls: `POST /v2/volumes` `{name: "vol", size_gigabytes, region, filesystem_type:
  "ext4"}` (Ubuntu then auto-mounts it at `/mnt/vol`); `POST /v2/droplets` `{name, region, size, image:
  "ubuntu-24-04-x64", ssh_keys: [id], volumes: [volume_id]}`; `GET /v2/droplets/{id}` until `status:
  active` (public IP in `networks.v4`); `POST /v2/droplets/{id}/actions` `{"type": "shutdown"}`, then
  `{"type": "snapshot", "name": …}`; `POST /v2/volumes/{id}/snapshots` `{name}`; `DELETE
  /v2/droplets/{id}` — which leaves the volume behind, so `DELETE /v2/volumes/{id}` too.
- *Linode* (`https://api.linode.com/v4`). Token scopes: `linodes:read_write volumes:read_write
  events:read_only` (add `firewall:read_write` only for a Cloud Firewall), with an expiry. Calls:
  `POST /v4/linode/instances` `{type: "g6-standard-4", region, image: "linode/ubuntu24.04", label,
  authorized_keys: [...]}` (omit `root_pass`); `POST /v4/volumes` `{label, size, linode_id}` — created
  attached, device `/dev/disk/by-id/scsi-0Linode_Volume_<label>`, then `mkfs.ext4`, mount, `fstab` with
  `nofail`; `GET /v4/linode/instances/{id}` until `status: running`; images are capped at 6 GB and
  backups skip volumes, so the copy of a node is `POST /v4/volumes/{id}/clone` `{label}` with the
  daemons stopped; `DELETE /v4/linode/instances/{id}` detaches but does not delete the volume —
  `DELETE /v4/volumes/{id}`.

Two closing cautions. A rented box is still *your* node — everything 5.3 says about trusting someone
else's L1 applies the moment you point `freebankd` at an enforcer you did not run. And mind what each
snapshot holds: the volume snapshot carries the wallets (`freebankd`'s `wallet.dat` in its datadir,
and the enforcer's seed under `/mnt/vol/enforcer/wallet/` if you enabled its wallet) — fine while it
stays in your own account, never something to hand to anyone; and keep the provider token off the box
altogether.

### 5.6 The first house and loan on alpha, as it happened (2026-09-05)

*History: alpha has since been replaced by the beta (2.3), and the project no longer runs an alpha
node, so 5.3 will not reach this chain; the table and txids below are a record.*

Sections 3.7 and 4.3 are the regtest recipes. This is the same sequence run once on the live alpha
chain, by a script in one day with one manual intervention (below) — every transaction went into the
public alpha FreeBank chain, where a synced node could check the end state with `gethouse 1`, `getbill 1`
and `listloanbook 1`, and the txids listed after the table. `listhouses` at block 68 returned exactly
one house and ids are sequential, so house 1 and bill 1 were the first on the alpha FreeBank chain,
which had run unbroken since its first block on 2026-08-29. It is here because it is the one *timed*
transcript of the live path: what each step costs in blocks and hours when you do not own the block
clock.

**Setup.** The public seed's `freebankd` (v0.2.10, swapped to v0.2.11 at 07:48 UTC between steps 3
and 4 — a robustness-only release, no consensus change; 5.2's stack, enforcer on another machine)
with two wallets — `wallet=wallet.dat` and `wallet=w2.dat` lines in `freebank.conf` and a restart
(4.0's `-wallet=` flags, as conf lines). `$W1` (the treasury: 2.95 alpha coins from a peg-in made the
4.0 way — the enforcer's `CreateDepositTransaction` to a plain `getnewaddress` address, 7.3 — credited
in FreeBank block 55 and spendable at 56) plays the house; `$W2` the merchant. Every house and bill
operation passed `0.001` as its fee (the funding sends used the wallet's default rate). The seed's
BMM ticker bids 0.00002 alpha coins **once per alpha block**, from the enforcer's own wallet, never
from `$W1`/`$W2` — a different regime from 5.2's every-couple-of-minutes timer, and it matters below.

| # | Command (wallet) | Sent (UTC) | Confirmed in FreeBank block (alpha) | What it established |
|---|---|---|---|---|
| 1 | `$W1 sendtoaddress <new legacy> 0.15` × 6 and `$W1 sendtoaddress <W2 legacy> 0.5` | 01:21 | 66 (996,831) | the merchant's float. The six self-sends were meant to leave several coins for `signdiscount` (which pays its fee from a coin outside the proof set) but, sent back to back, each spent the previous one's change: the house wallet ended with two confirmed coins, 2.3498 and 0.0997 — enough. Send one, wait a block, send the next if you want distinct floats |
| 2 | `$W1 registerhouse 0 1 e7bank 1000 "[1.0]" 0.001` | 03:27 | 68 (996,833) | house **id 1**, pledge 1.0 ⇒ capital cap 100,000,000 units |
| 3 | `$W1 attesthouse 1 0.001` | refused at 68; sent at 69 (07:00) | 70 (996,836) | till 1.4485 coins ⇒ reserve cap 14.5 coins; `mintcapunits` 100,000,000 |
| 4 | `$W1 mintnote 1 40000000 0.001` | 10:22 | 72 (996,838) | 40,000,000 units of e7bank notes |
| 5 | `$W1 transfernote 1 10000000 0.001 <W1 legacy>` | 12:05 | 74 (996,840) | bearer transfer (to itself) |
| 6 | `$W1 redeemnote 1 10000000 0.001` | 13:01 | 76 (996,842) | redeemed at par; `mintedunits` 30,000,000 |
| 7 | `$W2 issuebill <64-byte hex body> 0.5 0.4 476 5 0.001` | 13:47 | 78 (996,844) | **bill id 1**: face 0.5, bond 0.4 locked, maturity 476 (= 76 + 400), grace 5; the body is 64 random bytes as hex, made as in 4.3 |
| 8 | `$W2 proposediscount 1 1 0.475 200` → `$W1 signdiscount <proposal> 0.001` → `$W2 completediscount <hex>` | 14:50 (all three within five seconds; only the last is a transaction) | **80** (996,846) | the loan: house 1 buys the bill at a 5% discount with newly minted notes |

Txids, rows 2–8 (row 1 was seven funding sends):

```
5127ea686285d2465bb751a7ee9b6c2ae0cf1c163436a977359f72d3aa5eb815   registerhouse   block 68
d9dec345147e55befcf8f5ae81faedbb3a4bf17d477e542c5d08524e76e69e1e   attesthouse     block 70
aada9d627ab8e8552d72ac730624c25abab27ed09fad3843d7c22c85d08c6856   mintnote        block 72
baad83553ae2dd1a180dbd5298f0bb50537c6e425fc8927b12b04f3c2ba44992   transfernote    block 74
fc8699f3acdb873ce8bdc43a3caaeb03835b1aaa91ed22cbc32ab9421e9d7aa9   redeemnote      block 76
384eca13d570d1b0161b01d613731b1f9f713d6105f643a2b477c7d6fb84a01c   issuebill       block 78
90a8fbf67b64388cde4a4109e78b0b001afe6cee6761b178683767afef64e2f3   completediscount block 80
```

**End state at block 80.** `gethouse 1`: `effective_status: open`, `mintedunits` 77,500,000 of
`mintcapunits` 100,000,000, `loanbookface` 50,000,000, `lastattestheight` 70, `attest_deadline` 358.
`listloanbook 1`: one bill, `face_matches: true`, weighted maturity 476. `getbill 1`: `owner_house_id`
1, one endorsement from the merchant's key to the house's with `at_height` 78 (the tip when the
discount was signed; inclusion was block 80), title outpoint in the discount transaction. `$W2
listmynotes`: 47,500,000 units of e7bank; `$W1 listmynotes`: 30,000,000. Balances: `$W1` 1.45009 (the
1.0 pledge sits in house escrow), `$W2` 0.09891 (the 0.4 bond sits in bill escrow until the bill is
retired — or, unpaid, until the house claims it after maturity plus grace).

**What the clock did.** Fifteen FreeBank blocks (66–80) across seventeen alpha blocks
(996,830–996,846) in 22 h 38 min from the first send to the last confirmation, with gaps from under
half an hour to about eight hours — alpha is mined when someone mines it (5.4). Two of those alpha
blocks (996,830 and 996,835) carried no FreeBank block at all. And **every step took two alpha
blocks**, never one: six of the eight also took two FreeBank blocks, and the mechanism is the ticker.
It bids once per alpha block, the moment the new alpha block appears — which is exactly when the
previous FreeBank block (and your confirmation) landed. A transaction sent seconds later is not in
that bid's template; the next FreeBank block carries the stale template, and yours rides the one after
(66→68, 70→72, 72→74, 74→76, 76→78, 78→80). The other two steps — the split (65→66) and the attest
(69→70) — confirmed in the very next FreeBank block because the intervening alpha block carried no
FreeBank block at all (the first of them right after a `freebankd` restart, 7.4's own case). Budget
two alpha blocks per step, or roughly a day for this whole sequence at alpha's cadence. A ticker that
re-bids every couple of minutes — 5.2's recipe — re-templates in time and would not show this; on a
bid-per-block ticker, sending and then calling `refreshbmm` yourself is the equivalent shortcut (a
second bid; not tried here).

**What differed from the regtest recipes.**

- **Attest one block after registering.** Registration counts as the house's attestation at its own
  height, so `attesthouse` in the block that confirmed `registerhouse` is refused with *"Already
  attested at this chain height - wait for the next block!"*. The regtest recipe's `bmm 6` hides this;
  here it stopped the script at block 68 (the one manual intervention: resume once block 69 existed).
- **The attestation clocks are the same as regtest's, but alpha's blocks are hours apart.**
  `attest_deadline` in `gethouse` (last attestation + 288, 7.1) is the last height at which the house
  is still Open without a new attestation; it derives Stressed from the block after. `signdiscount`
  wants an attestation at most 144 blocks old. Only ten blocks separated the attest at 70 from the
  discount's block at 80, so 4.3's re-attest was not needed — but a house left alone for 288 FreeBank
  blocks is Stressed, and at the cadence seen here (~80 min per alpha block, and not every alpha block
  carries a FreeBank block) that is one to two weeks, not the two days of 7.1's ten-minute arithmetic.
- **Fees:** 0.001 per operation was plenty. Gross fees were about 0.0075 alpha coins — seven house and
  bill operations at 0.001 plus roughly 0.0005 on the seven funding sends. The two wallets nonetheless
  moved by only about 0.001 net (`$W1` +0.00009, `$W2` −0.00109), because `wallet.dat` is also the
  seed's block-producer key: this chain has no subsidy, a block's coinbase is its fees, and with a
  one-block maturity every fee paid into blocks 66–78 was back in `$W1` a block later. A participant
  who is not producing the blocks pays the gross figure. The ticker's bids — one 0.00002 per alpha
  block, about 17 for the run, 15 of which bought a FreeBank block — came to roughly 0.0003 from the
  enforcer wallet.

---

## 6. Why it is built this way: the Scottish lineage

Everything in this section is the project's reading of the standard accounts (Checkland,
White, Dowd and their critics); historians disagree on parts of it, and FreeBank's design
does not depend on any one of them being right.

"Free banking" has two histories. The antebellum United States — where the word
*wildcat* comes from — was a half-free system: notes had to be backed by state-approved
bonds, and — so the story goes — redemption offices were sometimes placed where holders
could not reach them. Scotland, 1716–1845, was the other kind: multiple competing
note-issuing banks, redeemable in specie, no central bank, no regulator. On the project's
reading it ran for 130 years, survived the crises that wiped out dozens of English country
banks, produced tiny public losses over the whole era, and was ended by Parliament rather
than by failure — while Scotland industrialised alongside it. FreeBank inherits the
Scottish pattern deliberately: its issuers are called *discount houses* (the project's
term for a note-issuing bank whose core business is discounting bills), not *mints*.

Each mechanism in FreeBank is a translation of a Scottish one into something a chain can
enforce:

- **Multi-issuer notes.** Bank of Scotland and Royal Bank notes circulated side by side,
  separately credible, mutually redeemable. FreeBank's per-house notes work the same way;
  on-chain reserve attestation replaces "trust the bank".
- **Settlement-to-par.** From 1771 the Scottish banks met regularly, presented each
  other's notes and settled the difference. Adverse clearings punished over-issue
  automatically, and a stressed bank's notes were still accepted — at a visible discount.
  FreeBank's principle is the same: *the discount is information, not friction.* The pools
  show a house's discount in real time; the settlement op lets two houses present and net
  at par, and a netting round (v0.2.22) lets any number do it at once, as at the Edinburgh
  exchange. (Automatic clearing sweeps are designed, not yet built.)
- **The option clause.** Scottish notes of 1730–1765 promised payment on demand *or, at
  the directors' option, six months later with 5% interest* — turning a run into an
  orderly adjustment. FreeBank builds the analogue as consensus (4.5): from v0.2.18 a
  suspension has no end date, demanded notes earn 10% a year from the demand, a suspended
  house that stops attesting becomes insolvent, and every suspension is counted on-chain.
  The historical verdict on the clause is contested (Adam Smith supported its ban) and the
  market is expected to price it visibly.
- **Unlimited liability, translated into bonds.** Partners in the provincial and private
  Scottish banks were liable to the last penny (only the three chartered banks had limited
  liability). A chain cannot reach a personal estate, so FreeBank substitutes what it can
  enforce: pre-funded partner pledges as the sole basis of the issuance cap, more leverage
  only with more partners and more co-signing, a ~3-year tail lock on any partner who
  leaves, and full public transparency of reserves — which Scotland did not have. The
  escrow bond on every bill plays the same role for the acceptor.
- **Real bills and match-funding.** Much Scottish lending was short-dated bills tied to
  goods in transit (the other staple, the cash account, is on FreeBank's not-yet-built
  list). On the project's reading the Ayr Bank died lending long against demand notes.
  FreeBank's match-funding rule encodes the lesson: long assets cannot be funded with short
  money.

Base money stays permissionless bearer money with no identity. Credit is structurally not
permissionless — you cannot lend to someone you know nothing about — so the sidechain
layers the discipline in for those who opt in. A user who never wants credit never
touches it.

---

## 7. Gotchas — symptom, cause, fix

### 7.1 Houses and attestation

*From v1.1.0 an open house that stops attesting is not stressed, and minting and discounting need no attestation
(4.13). The cadence still binds a suspended house: one that goes silent turns Insolvent (4.5). The bullets below are
the v1.0.x rules.*

- **A house attests zero reserves from a single-coin wallet.** Symptom: from v0.2.23
  `attesthouse` refuses because the attestation would prove zero while the house last proved
  more (before v0.2.23 it returned a txid, then `reservecapunits = 0` and `mintnote` refused).
  Cause: an attest may not spend its own proven coins, so the fee is taken from coins *outside*
  the proof set, and with one coin everything is released. (`attesthouse <id> <fee> true`
  attests zero on purpose.) Fix: keep at least two confirmed
  spendable coins in the house wallet (`sendtoaddress <own address> 0.05`, wait a block,
  check with `listunspent 1`), then run `attesthouse` again — the new attestation lands at
  a later height, which is fine; attestations only need to be monotone.
- **A house that stops attesting becomes Stressed, then Insolvent — and Insolvent cannot
  be recovered.** Cadence 144 blocks; missing two (288 blocks, ~48 h at 10-minute blocks)
  derives Stressed; 1008 blocks later (~7 days) it derives Insolvent, and from there every
  attestation is rejected (`bad-house-attest-closed`) — insolvency is absorbing by design.
  Fix: run a re-attest loop (every ~72 blocks is comfortable) and alarm on
  `effective_status != open`. The only paths out of Insolvent are the noteholder claim
  waterfall (then `claimdeposit`, then partners' `reclaimpledge`) or a new house. **On
  regtest this bites too:** any session that advances more than 288 blocks without
  re-attesting (waiting out a bill's maturity, say) derives the house Stressed — re-attest
  before continuing.
- **Attestations must be fresh and monotone.** As-of height at most 72 blocks old
  (`bad-house-attest-stale`) and strictly after the last accepted one; each attempt lands at
  a new height, so a retry costs a block.
- **"Attestation is stale - attest the house's reserves before discounting!"** (also
  refuses `deferhouse`, and `proposesettle` reports the house not par-eligible): the
  house's last attestation is more than 144 blocks old. `attesthouse`, wait a block,
  retry.
- **10% floor, 15% recovery.** A truthful below-floor attest flips the house Stressed;
  12% does not restore Open. Top up the till and re-attest at ≥15%.
- **"…already in the mempool - retry next block!"** — the one-op-per-house rule (4). Wait
  a block. A settlement takes both houses' slots; an attest is deliberately *not* guarded
  and displaces a pooled settle or discount.
- **Each house needs its own wallet** (`-wallet=<name>` on `freebankd`,
  `-rpcwallet=<name>` on the CLI), otherwise two houses would attest the same coins.
- **`getbalance` can mislead funding decisions**: unconfirmed change is not spendable. Use
  `listunspent 1`.
- **Budget in blocks, not seconds.** A house needs ~5 block-slots to stand up (register,
  attest, mint, seed a pool, create the pool); on a 10-minute chain that is a multi-hour
  job.
- **Attest one block *after* registering.** Registration counts as the house's attestation
  at its own height, so `attesthouse` in the block that confirmed `registerhouse` is refused:
  *"Already attested at this chain height - wait for the next block!"*. Regtest recipes with
  a `bmm` between the two never see it; on a live chain (5.6) you will.

### 7.2 Notes and redemption

- Demanded (pre-authorised) notes cannot be transferred, and only a pre-authorised demand
  can be protested.
- `dischargedemands` pays up to 400 of a house's oldest demands in one transaction (its 4th argument, `max`, pays
  fewer), and `dischargedeposit` up to 400 demanded deposit receipts (v1.2.11). A house changes state once a block, so
  call again next block while `remaining` > 0. A discharge is *protective* (`"protective": true`) only from a wallet
  holding the house's rate key, which signs the house's authorisation: it then holds the house's slot. Anyone else's
  discharge is valid but meets the house's other operations by fee.
- At a stressed house whose till is below the floor, a deposit discharge pays the same spread a note pays there: it
  comes out of each payout and goes into the house's escrow pot (`"spread"` in `dischargedeposit`'s result).
- The redemption spread (*brassage*) is exactly 0 while the house is Open and rises
  quadratically to 4% as the attested ratio falls toward 2.5% once impaired — a run-tax
  paid into the pot the stayers will claim from.
- Suspension (the option clause): see 4.5.

### 7.3 The peg

- **Give the enforcer a plain `getnewaddress` address for deposits.** From v0.2.17 a deposit made
  out to the full `getdepositaddress` string (`s130_<address>_<checksum>`) is paid too, but a
  wrong slot or checksum in that form is recorded and paid to no one, so the bare address is the
  safest thing to give the enforcer. (v0.2.16 and earlier paid only the bare address.)
- A deposit needs a mainchain block *and then* a sidechain block to credit.
- **A deposit is only what eCash recorded** (v0.2.17): every node checks each deposit against
  eCash (the same transaction, address, amount and running number; from v0.2.19 through the
  enforcer's peg events alone), and refuses a block whose deposit eCash does not list
  (`bad-deposit-l1`). "Can't tell yet" (the enforcer
  behind or unreachable) makes the node wait; it never rejects a block for that.
- **The node that builds a block reads each new deposit from its own eCash block** over REST
  (`/rest/block/<hash>`, from v0.2.17), so it needs `-mainchainrest`; a light-mode node (5.3)
  adds no deposits to the blocks it builds. If a read fails, the whole batch waits (`treasury
  change … could not read it from its L1 block … (batch failed closed)` in `debug.log`) and the
  block is built without them. (v0.2.16 and earlier fetched the deposit with
  `getrawtransaction`, which on an assumeutxo mainchain node found nothing until its background
  `txindex` passed the deposit's block; 5.2's alpha notes describe that.)
- A lone withdrawal never bundles unless `-minwithdrawal=1` (default 10).
- Withdrawal destinations (v0.2.13 and later): P2PKH, P2SH, P2WPKH, P2WSH or P2TR (taproot)
  addresses of the L1 the node follows. Other witness versions and payouts below the L1 dust limit
  are refused, and the refund address must be a legacy (P2PKH) FreeBank address of the same wallet.
  (v0.2.12 and earlier took legacy P2PKH only, which is why 3.8's v0.2.8 recipe uses one.)
- Payout timing is the enforcer's ack threshold (5 acks / 10 blocks on regtest), not
  FreeBank's.

### 7.4 BMM and node lifecycle

- No `generate`, `getblocktemplate` or `submitblock`; a block comes only from a winning BMM bid
  plus the mainchain block that commits it. Either `refreshbmm` templates, bids and connects the
  block, or (v0.2.16 and later) an outside BMM engine such as BitWindow's takes a template from
  `get_block_template`, bids itself and connects the win with `connect_block`; `-bmmbidder=engine`
  makes the engine the node's only bidder. `refreshbmm` returns non-zero on an empty tick — normal.
- Poll to a target height; a bid can be spent on a mainchain block that carries no
  commitment.
- **The [FreeBank explorer](https://explorer.ecxfreebank.com) shows your blocks as "unknown producer":** set `coinbasetag=<name>` in
  `freebank.conf` (5.2) and restart `freebankd`. It is read at startup and names the blocks
  templated after that; blocks already made keep no tag. From v0.2.16, `setcoinbasetag <name>`
  changes it without a restart, until the next restart (`freebank.conf` stays the source).
- After a daemon restart the first BMM request may miss the first mainchain block; the tip
  rides the second.
- **If your ticker bids once per mainchain block (as the public seed's does), budget *two*
  mainchain blocks per operation.** The ticker bids the moment a new mainchain block appears
  — which is when your previous confirmation landed — so anything you send after that is not
  in the template the next block carries; it rides the block after. All eight steps in 5.6
  confirmed exactly two alpha blocks after they were sent; six of them took two FreeBank
  blocks, and the other two took one only because the intervening alpha block carried no
  FreeBank block at all. 5.2's every-couple-of-minutes `refreshbmm` timer re-templates in
  time and does not show this; on a bid-per-block ticker, sending and then calling
  `refreshbmm` yourself is the equivalent (a second bid; untested).
- If `$FB` answers with a chain you do not recognise, another `freebankd` owns the RPC
  port: `freebankd -daemon` still returns 0, but `debug.log` says `Unable to bind any
  endpoint for RPC server`. Pick other ports (3.1).
- Operations invalidated by height alone are swept from the mempool, so a pooled op may
  not be valid next block.
- On a signet, `-mainchainchallenge` is mandatory and an identity mismatch halts the node
  with exit status 66. After a signet reset, wipe all datadirs (enforcer included) and
  `peers.dat`.
- **If you run an enforcer to *mine* (5.4)** and its `getblocktemplate` never leaves `still
  syncing`, the enforcer's mempool init-sync has wedged on a dropped ZMQ sequence message
  (the L1 node's `pubsequence` queue overran its high-water mark and the arming message was
  lost). Set `zmqpubsequencehwm=100000` on the L1 node and restart the enforcer; run it
  unattended only behind a watchdog that relaunches it when it fails to serve within a few
  minutes — a *hang* (process alive, stuck) is not cleared by a plain restart-on-exit loop.
- **Boot persistence:** if `@reboot` cron (or any `user@` systemd unit) keeps the stack up,
  run `loginctl enable-linger <user>` once — without it systemd tears the user slice down a
  few minutes after an unattended reboot and takes the node, enforcer and pool with it.
  (Testing reboot-resilience over an *open* SSH session hides this: the session keeps the
  slice alive. Test with nothing attached.)
- **Power-cut durability:** bitcoind's LevelDB is fsync'd and comes back clean from a hard
  power loss (no reindex); un-fsync'd files you write yourself (helper-script state) can
  return NUL-zeroed. fsync anything you cannot afford to lose.

### 7.5 Build and upgrade

- **Which upgrades need what.** v0.2.23, v0.2.24 and v0.2.25 have no consensus change: a binary
  swap. v0.2.19 to v0.2.22 are consensus changes on the beta (every node must upgrade; a binary
  swap, no `-reindex`). v0.2.17 and v0.2.18 are consensus changes that also need one restart with
  `-reindex`. A node on an older release does not know a newer rule: it stops at the first block
  that uses a new operation, and where a release only made a rule stricter (v0.2.19) it would
  accept blocks the network refuses. Upgrade every node you rely on. The README's Robustness
  section lists each release.
- **v1.2.13 writes disk format 8.** A data directory written by an earlier build is refused at start-up
  with a message naming `-reindex` (or a fresh start); it isn't converted. On easynet v1.2.13 starts a new
  chain anyway: start from an empty `easynet` data directory. Allow 60 GB or more of headroom for the
  ledger's undo data.
- **Restarts:** from v0.2.17 a hard stop (a crash, `kill -9`) needs no `-reindex`, and from
  v0.2.23 neither does a power cut after new blocks or right after a reorg: the node replays what it
  had not saved.
- **v0.2.8 is a consensus change** (rejects transaction version 10; enforces
  one-payout-per-burn on withdrawals). No disk format change — a binary swap. (v0.2.7 *did*
  change the disk format: a datadir written by ≤ v0.2.6 needs a one-time `-reindex`.)
- Native builds are not portable; use the static release tarball or a `depends` static
  build. For **v0.2.8**, build the static path from `master`, not the `v0.2.8` tag: that tag is missing
  `depends/Makefile` (a gitignore accident fixed right after the release; the tag was left as-is
  so `hash_id_2` stays valid). **v0.2.9 and later tags carry the full `depends` tree** — build
  those directly.
- Re-running `./configure` can leave stale archives (`undefined reference to
  boost::system::generic_category()`): remove `src/libbitcoin_util.a` and rebuild.
- **`freebankd` runs one public network per build:** `regtest` (with `-regtest`, follows a
  regtest L1) or, with no flag, the build's public network, `beta` from v0.2.19 (`main` before),
  which follows any non-regtest L1: a signet pinned by `-mainchainchallenge`, or, from v0.2.9, a
  mainnet-family forknet such as the eCash beta, or alpha before it, pinned by
  `-mainchainblockpin`. FreeBank mainnet is in the code, dormant; no flag selects it, and a separate
  mainnet release will run it. There is no separate testnet or signet mode. Address prefix `X…`; bech32 HRP `fbk` (`fbkrt`
  on regtest).

---

## 8. Built vs designed — as of v0.2.25

| Area | Status |
|---|---|
| Two-way peg (deposits, withdrawal bundles, payout) | Built; verified end-to-end against the enforcer on an eCash betanet regtest (deposit and withdrawal also exercised on the project's signet) |
| Every peg step checked against eCash (deposits, BMM commitments, bundle status, bundle contents) | Built (v0.2.17); deposits through the enforcer's peg events alone from v0.2.19 |
| Bills: issue / endorse / retire / default claim / recourse | Built |
| Bill discounting to a house, house-side retire/claim, match-funding rule | Built |
| Independent two-wallet issuance tooling (A draws on B who accepts) | **Not built** — consensus already requires two keys; the RPC plays all roles |
| Houses: register / topup / admit / exit / wind-down / reclaim, tiers 0–3 | Built |
| Members-only and redeem-only houses, for co-ops | Built (v0.2.19) |
| Reserve attestation; Open → Stressed → Insolvent machine; claim waterfall | Built; insolvency absorbing |
| Option clause: suspend with no end date, reopen, release; brassage | Built (no end date from v0.2.18); dials provisional |
| Notes: mint / transfer / redeem at par | Built |
| Bearer redemption: pre-authorised demand, unilateral discharge, protest | Built |
| Term deposits | Built |
| Clearing pools (AMM) | Built |
| Bilateral settlement-to-par | Built |
| Multilateral netting (any number of houses in one round) | Built (v0.2.22) |
| Automatic clearing sweeps / par-attractor | **Not built** (designed) |
| Token records for a house's Chaumian mint (mint and burn records) | Built (v0.2.20); the mint and the token wallet are separate software, not in this release |
| Token holders' claim at a failed house, without its partners | Built (v0.2.21) |
| Assets (fixed batches of units, 1 unit = 1 sat of ECX) | Built (v0.2.18) |
| Gold oracle | Built, **consensus-inert** |
| Gold notes (grams of gold, backed by wrapped gold, kept apart from ECX notes) | **Planned** for a later release; they open only once ECX markets are deep enough. Today notes redeem 1:1 for ECX |
| Cash-credit lines | **Not built** (designed) |
| Strict-DER / low-S payload signatures; L1 identity pin | Built |
| Forknet (alpha/beta/mainnet-style L1) support in `freebankd` | Built (v0.2.9): `-mainchainblockpin` + address prefix from the L1 family; verified live on alpha and on the eCash beta |
| Withdrawals to P2SH, bech32 and taproot L1 addresses | Built (v0.2.13) |
| Explorer RPCs (`getblockstats`, `getindexinfo`, per-transaction weight) | Built (v0.2.13) |
| Block-producer name in the coinbase (`coinbasetag=`) | Built (v0.2.14); self-declared, not consensus |
| BMM bidding from BitWindow's engine (`get_block_template`, `connect_block`, `get_bmm_inclusions`; `-bmmbidder=engine`, `-bmmblockmaxweight`, `setcoinbasetag`) | Built in `freebankd` (v0.2.16); BitWindow's side is under review upstream ([LayerTwo Labs drivechain-frontends PR #2402](https://github.com/LayerTwo-Labs/drivechain-frontends/pull/2402)), not yet in a BitWindow release |
| Withdrawal bundles proposed with no enforcer wallet (`BlockProducerService/ProposeWithdrawalBundle`) | Built (v0.2.16); the enforcer must serve `BlockProducerService`: `--enable-wallet`, or without a wallet `--enable-mempool --enable-block-template-server --coinbase-recipient=<address>`; falls back to the wallet call when the enforcer answers Unimplemented. A pending bundle is proposed again until eCash has it (v0.2.23) |
| `-reindex` that fills the eCash block cache before replaying and waits for a lagging enforcer (`-replaycachewait`) | Built (v0.2.16) |
| The enforcer reached directly (the Connect protocol), no `grpcurl` | Built (v0.2.17); `-enforcertransport=grpcurl` keeps the old way |
| Restart with no `-reindex` after a hard stop (v0.2.17) or a power cut (v0.2.23) | Built |
| Fast first start (hash list from the pinned block, BMM answers in batches), working `-assumevalid`, light mode (`-mainchainrest=` empty) | Built (v0.2.25) |
| Reproducible Linux build (Guix) | Built (v0.2.18) |
| Third-party audit | **Not done** |

Test posture (v0.2.25, run 2026-10-10 on the release commit): the unit suite (647 cases; it needs
no L1) and 68 end-to-end integration gates on an eCash betanet v31.1.0 regtest L1 with LayerTwo
Labs' bip300301_enforcer master `6e5f79f` with our local fixes (`73d239a`) and
`-mainchaintransport=enforcer` all pass. The 3 legacy gates for the older `jsonrpc` transport on a
legacy BIP 300/301 L1 were not run for this release. The suite includes two-node byte-compare
convergence against a never-connected control node, reorg coverage across every operation family,
crash and power-cut restarts, `-reindex` reproduction, and a property harness for bills. The Linux
and macOS build workflows run `make check` on the public tree. Three inherited consensus-critical
defects (from the chassis) were found and fixed in v0.2.8; more inherited issues may exist.

**Producer caveat (the enforcer, not FreeBank; seen on alpha, not yet re-checked on the beta):**
*self-mining* a busy chain (5.4) needs a watchdog around the enforcer. Under sustained mempool
churn and long uptime it can emit a topologically-invalid block template, and a block mined from
it is rejected `bad-txns-inputs-missingorspent` — you pay for the hash and lose the block, silently. A fix
is in progress upstream; until then, cross-check `getblocktemplate` against the node's
mempool and restart the enforcer on a bad read. *Following* the chain (5.2/5.3) is unaffected.

---

## 9. Reference

### 9.1 Parameters (all PROVISIONAL pending simulation)

| Parameter | main | regtest |
|---|---|---|
| Attestation cadence | 144 blocks; missed attestations don't stress an Open house (from v1.1.0), they count only while it is suspended | 144 (override with `-attestcadence=<n>`, regtest only) |
| Attestation max age (as-of height) | 72 blocks | 72 |
| Reserve floor / recovery | 10% / 15% | same |
| Stressed → Insolvent window | 1008 blocks | 1008 (override `-stressedwindow=<n>`) |
| Suspension | At most 12 months (52,560 blocks), then Insolvent; ends earlier at a reopen (an attestation proving a till of 2% of notes) or by silence: 2 missed cadences, then 4,032 blocks (~4 weeks) | silence 40 blocks |
| Suspension and lapsed-demand interest | 10% per year from the demand (a lapsed demand: from the lapse); a height schedule, `defer_interest_bps` in `gethouse` | same |
| Demand window | 1008 blocks | 12 |
| Brassage | 0 while Open; up to 4% at a 2.5% attested ratio once impaired | same |
| Issuing floors (v1.2.0) | escrow ≥ 10% of notes + deposits; attested till ≥ 2% of notes (sECX, in grams at the 30-day highest ask) | same |
| The ramp (v1.2.0) | each escrow tranche 1x, doubling per 180 clean days, up to 10x | doubles every block |
| House rate (v1.2.0) | ask ≤ bid + 2%; bid rise ≤ 25% per 24 h; post within 24 h to issue | same |
| Swap (v1.2.0) | at least 10 g; deadline 72 h of active time; protestable 24 h after; bid at the deadline = highest in the day before | deadline 120 s, protestable 60 s after, bid window 30 s |
| Cure (v1.2.0) | 7 days (1,008 clock blocks of 10 min); one per 180 days from the end of the last episode | `-stressedwindow`; clock = height |
| Min pledge / max partners | 0.1 coin / 64 | same |
| Partner tail lock after exit | 157,680 blocks (~3 years) | same |
| Bill grace default / cap | 1008 / 52,560 blocks | same |
| Settlement cadence per house | 144 blocks; residual band ±0.5% | 12 |
| Pool fee | 1–100 bps, default 30; 1000 LP units locked | same |
| Token holders' claim window | 4,032 blocks (~4 weeks) from insolvency | 20 |
| Netting round expiry | default 72 blocks, at most 144 | same |
| Withdrawal bundle minimum | 10 (`-minwithdrawal`) | same |

### 9.2 RPC reference

`freebank-cli help <rpc>` is authoritative for each one. Fees are optional trailing
arguments (default 0.001 coin). "Wallet" RPCs run in a wallet (`-rpcwallet=<name>`);
"node" RPCs read chain state.

| RPC | side | arguments | see |
|---|---|---|---|
| `getdepositaddress` | wallet | `[verbose]` (`true` also returns the bare address) | 7.3 |
| `formatdepositaddress` | node | `address` | 7.3 |
| `createwithdrawal` | wallet | `address refundaddress amount fee mainchainfee` | 3.8, 4.10 |
| `createwithdrawalrefundrequest` | wallet | `id` | 4.10 |
| `refundallwithdrawals` | wallet | — | 4.10 |
| `listmywithdrawals` · `getwithdrawal` · `getwithdrawalbundle` · `rebroadcastwithdrawalbundle` | node | `getwithdrawal id` | 4.10 |
| `refreshbmm` | node | `amount [createnew] [prevblock]` | 3.5 |
| `getmainchainblockcount` · `getmainchainblockhash` | node | `getmainchainblockhash height` | 3.4 |
| `issuebill` | wallet | `bodyhex face_mg escrow maturityheight [graceblocks] [fee]` | 4.2 |
| `endorsebill` | wallet | `id topubkey [fee]` | 4.2 |
| `retirebill` · `claimbillescrow` · `recoursebill` | wallet | `id [fee]` | 4.2 |
| `getnewbillpubkey` | wallet | — | 4.2 |
| `listbills` · `getbill` | node | `getbill id` | 4.2 |
| `listmybills` | wallet | — (adds `roles`) | 4.3 |
| `proposediscount` | wallet | `billid houseid price_mg [expiryblocks]` | 4.3 |
| `signdiscount` | wallet | `proposalhex [fee]` | 4.3 |
| `completediscount` | wallet | `signedhex` | 4.3 |
| `listloanbook` | node | `houseid` | 4.3 |
| `registerhouse` | wallet | `tier threshold classid denommg pledgesjson [fee] [type]` | 3.7, 4.1 |
| `addhousemembers` · `removehousemembers` · `purgehousemembers` | wallet | `id ["address",...] [fee]` | 4.1 |
| `listhousemembers` | node | `id [start] [count]` | 4.1 |
| `topuphouse` | wallet | `id partnerindex amount [fee]` | 4.1 |
| `admitpartner` | wallet | `id pledge [fee]` | 4.1 |
| `exitpartner` · `reclaimpledge` | wallet | `id partnerindex [fee]` | 4.1 |
| `winddownhouse` · `deferhouse` · `releasereserves` | wallet | `id [fee]` | 4.1, 4.5 |
| `attesthouse` | wallet | `id [fee] [allowzero]` | 4.1, 7.1 |
| `listhouses` · `gethouse` | node | `gethouse id` | 4.1 |
| `mintnote` | wallet | `houseid units [fee] [address]` | 4.4 |
| `redeemnote` | wallet | `houseid units [fee]` | 4.4 |
| `claimnote` | wallet | `houseid units [fee] [clearbills] [payoutaddress] [feebps] [relayeraddress] [fromaddress]` | 4.4 |
| `collectclaims` | wallet | `houseid [["txid:n",...]] [fee] [clearbills]` | 4.4 |
| `getfailedclaims` | node | `houseid ["txid:n" start] [count]` | 4.4 |
| `transfernote` | wallet | `houseid units [fee] [toaddress] [fromaddress]` | 4.4 |
| `demandnote` | wallet | `houseid units [fee] [payoutaddress] [plain]` | 4.4, 4.5 |
| `upgradedemand` | wallet | `houseid units [fee] [payoutaddress]` | 4.5 |
| `listnotecoins` | wallet | `[houseid]` | 4.11 |
| `protestnote` | wallet | `houseid [fee]` | 4.4 |
| `dischargedemands` | wallet | `houseid [fee] [fromcapital=false] [max]` | 4.4, 7.2 |
| `listmynotes` | wallet | — | 4.4 |
| `originatedeposit` | wallet | `houseid principal ratebps maturityheight [fee] [address]` | 4.6 |
| `transferdeposit` | wallet | `houseid principal [fee] [address]` | 4.6 |
| `withdrawdeposit` | wallet | `houseid principal [fee]` | 4.6 |
| `claimdeposit` | wallet | `houseid principal [fee] [clearbills] [payoutaddress] [feebps] [relayeraddress] [fromaddress]` | 4.6 |
| `dischargedeposit` | wallet | `txid` or `["txid",...] [fee]` | 7.2 |
| `createpool` | wallet | `houseid noteunits btxsats [feebps] [fee]` | 4.7 |
| `swapnote` | wallet | `poolid direction amountin minout [fee]` | 4.7 |
| `addpoolliquidity` | wallet | `poolid noteunits btxsats [fee]` | 4.7 |
| `removepoolliquidity` | wallet | `poolid lpunits [fee]` | 4.7 |
| `retirepool` | wallet | `poolid [fee]` | 4.7 |
| `listmylp` | wallet | — | 4.7 |
| `listpools` · `getpool` | node | `getpool id` | 4.7 |
| `proposesettle` | wallet | `ownhouseid counterpartyid [maxunits] [expiryblocks] [fee]` | 4.8 |
| `signsettle` | wallet | `proposalhex [fee]` | 4.8 |
| `completesettle` | wallet | `signedhex` | 4.8 |
| `listpresentable` | wallet | `houseid` | 4.8 |
| `listsettlements` | wallet | — | 4.8 |
| `createnetting` | wallet | `ownid [houses,...] [expiryblocks] [fee]` | 4.8 |
| `joinnetting` | wallet | `ownid round [fee]` | 4.8 |
| `fundnetting` | wallet | `ownid round` | 4.8 |
| `signnetting` | wallet | `ownid round [send]` | 4.8 |
| `decodenetting` | node | `round` | 4.8 |
| `locknotes` · `createnotelock` | wallet | `houseid units [fee] [fromaddress]` | 4.11 |
| `approvenotelock` | wallet | `hex` | 4.11 |
| `unlocknotes` | wallet | `houseid units [fee] [address]` | 4.11 |
| `registertokenkeyset` | wallet | `houseid [{amount,pubkey},...] postingpubkey [fee]` | 4.11 |
| `posttokens` | wallet | `houseid keysetid [{B_,amount},...] ["Y",...] [fee]` | 4.11 |
| `claimtokens` | wallet | `houseid [proofs] payoutaddress [feebps] [relayeraddress] [fee]` | 4.11 |
| `signtokenclaims` | wallet | `houseid [proofs] payoutaddress [feebps] [relayeraddress]` | 4.11 |
| `relaytokenclaims` | wallet | `houseid ["entry",...] [fee]` | 4.11 |
| `collecttokens` | wallet | `houseid [["Y",...]] [fee]` | 4.11 |
| `gettokenclaims` | node | `houseid [start] [count]` | 4.11 |
| `createasset` | wallet | `ticker headline supply [payload] [decimals] [fee] [controladdress] [supplyaddress]` | 4.12 |
| `transferasset` | wallet | `asset_id address units [fee]` | 4.12 |
| `transferassetcontrol` | wallet | `asset_id address [fee]` | 4.12 |
| `listmyassets` | wallet | `[asset_id]` | 4.12 |
| `listassets` | node | `[from_asset_id] [count]` | 4.12 |
| `sethouseratekey` | wallet | `houseid [pubkey] [fee]` | 4.13 |
| `posthouserate` | wallet | `houseid bid ask [fee]` | 4.13 |
| `gethousecapital` | wallet | `houseid` | 4.13 |
| `addchartertoken` | wallet | `houseid chain_id contract decimals grams_num grams_den related [fee]` | 4.13 |
| `removechartertoken` · `setcharterrelated` | wallet | `houseid index [related] [fee]` | 4.13 |
| `gethousecharter` | wallet | `houseid` | 4.13 |
| `swapnotes` | wallet | `houseid units chain_id contract eth_address hash_lock payout_address [fee]` | 4.13 |
| `swapdone` | wallet | `hash_lock preimage [fee] [claimed]` | 4.13 |
| `swappay` · `swapexpire` · `swapprotest` · `swapclaim` | wallet | `hash_lock [fee]` | 4.13 |
| `getswap` | wallet | `hash_lock` | 4.13 |
| `get_block_template` · `connect_block` · `get_bmm_inclusions` · `setcoinbasetag` | node | `connect_block block main_block_hash`; `get_bmm_inclusions critical_hash`; `setcoinbasetag name` | 7.4, 8 |
| `getmainchaininfo` · `verifymainblockcache` · `updatemainblockcache` | node | — | — |

Retired: `renewdeferral` (v0.2.18; a suspension has no end date, so it always returns an error)
and `getgramrate` (v0.2.17, with the `*_grams` fields). The asset RPCs, retired in v0.2.8 with the
chassis's colored-coin subsystem, came back in v0.2.18 rebuilt under new rules (4.12).

### 9.3 Glossary

| Term | Meaning |
|---|---|
| **ECX** | The base coin as it exists inside the sidechain — mainchain coin deposited through the peg. 1 ECX = 10⁸ sats. Not a new token. Appears as `btx` in some RPC field names (`btx_reserve`, `btxfornote`) — same thing. |
| **unit / sat** | A note unit is a claim on exactly 1 sat of ECX at par. |
| **BIP 300 / 301** | The drivechain proposals: 300 = sidechain escrow, deposits and withdrawal voting on the mainchain; 301 = blind merged mining. |
| **CUSF / enforcer** | The drivechain rules running as a separate process (`bip300301_enforcer`) beside a Bitcoin node. FreeBank drives it over gRPC. |
| **BMM** | Blind merged mining: a mainchain miner commits the next sidechain block's hash in a coinbase for a fee. `refreshbmm` posts the request. |
| **CTIP** | The single mainchain UTXO holding all coins escrowed to a sidechain; every deposit and withdrawal spends and recreates it. |
| **M1–M8** | BIP 300/301 message types: M1 propose a sidechain, M2 ack it, M3 propose a withdrawal bundle, M4 ack/nack bundles, M5 deposit, M6 payout, M7 the BMM commitment (the miner's accept, in the coinbase), M8 the BMM request (the sidechain's bid transaction). |
| **slot 130** | FreeBank's sidechain number. |
| **house / partner / pledge / tier** | A discount house is a registered issuer; partners are its co-owner keys; a pledge is a partner's locked coin; the tier fixes how the house is owned (solo, fixed or open partnership). |
| **till** | A house's liquid reserve — the specific coins it attests. Distinct from pledged escrow (capital). |
| **attestation** | `attesthouse`: proving the till coin-by-coin against the UTXO set. |
| **Stressed / Deferred (suspended) / Insolvent / Wound-down** | House statuses; the first three are derived at the tip. |
| **option clause / defer / suspension** | A Stressed house suspends redemption (`deferhouse`, status `deferred`) with no end date; demanded notes earn interest until it pays, reopens or fails. |
| **brassage** | The consensus redemption spread — historically the mint's coining fee. |
| **discount** | A house buying a bill below face with its own freshly minted notes. |
| **endorsement** | Transferring a bill by a signed link; each endorser becomes liable. |
| **retire / claim / recourse** | Drawee pays (bond returns) / holder takes the bond after default / a liable party pays the holder and is subrogated. |
| **demand / discharge / protest** | Formal pre-authorised request for par / the house paying it / the holder marking a lapsed demand. |
| **waterfall** | Insolvency loss order: noteholders, then term depositors, then partners' residual. |
| **presentable / settle** | Notes a house could present to their issuer; the bilateral par exchange. |
| **netting round** | The multilateral par exchange (v0.2.22): any number of houses burn each other's notes and pay only net positions. |
| **token / mint record / burn record** | A house's Chaumian bearer token, held off-chain; the chain records each mint (`locknotes`, notes locked as backing) and burn (`unlocknotes`). |
| **asset** | A fixed batch of units, 1 unit = 1 sat of ECX locked in its coins; identified by the txid that created it. |
| **members-only / redeem-only house** | A house whose notes and deposit receipts go only to its members' keys; redeem-only also stops notes passing between members. |
| **light mode** | `freebankd` with an enforcer and no eCash node REST endpoint (`-mainchainrest=` empty, v0.2.25). |
| **ρ, θ** | 10% liquid-reserve floor; 2.5%, the far end of the brassage ramp. (λ, the old leverage multiplier by tier, went with v1.2.0: the cap is the escrow ramp.) |

### 9.4 Reading a drivechain's footprint from coinbases

No sidechain API is needed to see what a drivechain-enabled mainchain has done: the
messages live in coinbase `OP_RETURN` outputs, tagged by four bytes, with the slot byte
next (`0x82` = 130):

| Message | Tag | After the slot byte |
|---|---|---|
| M1 propose sidechain | `D5E0C4AF` | the declaration blob (below) |
| M2 ack proposal | `D6E1C5DF` | the 32-byte `sha256d` of the declaration blob |
| M4 withdrawal-bundle votes | `D77D1776` | a vote vector (see the enforcer's `messages.rs`) |
| M7 BMM commitment | `D1617368` | the 32-byte sidechain block hash |

An M1's declaration blob is: version byte `0x00`, one length byte, the title, the
description, then 32 bytes `hash_id_1` and 20 bytes `hash_id_2`. Acks refer to the
proposal by `sha256d` of that blob (displayed byte-reversed, like a txid).

```bash
# list every drivechain message in one block's coinbase (any Core with the block)
BLOCKCLI="bitcoin-cli"   # with your -conf/-datadir flags
# 968020 = the beta's slot-130 M1 (996454 on alpha)
$BLOCKCLI getblock "$($BLOCKCLI getblockhash 968020)" 2 | python3 -c '
import sys, json
tags = {"d5e0c4af": "M1", "d6e1c5df": "M2", "d77d1776": "M4", "d1617368": "M7"}
cb = json.load(sys.stdin)["tx"][0]
for v in cb["vout"]:
    h = v["scriptPubKey"]["hex"]
    if not h.startswith("6a"): continue
    for tag, name in tags.items():
        i = h.find(tag)
        if i < 0: continue
        payload = bytes.fromhex(h[i + 8:])
        print(name, "slot", payload[0], "payload", payload[1:].hex())
        if name == "M1":
            blob = payload[1:]; tl = blob[1]
            print("  title", blob[2:2 + tl].decode(), "| description", blob[2 + tl:-52].decode())
            print("  hash_id_1", blob[-52:-20].hex(), "| hash_id_2", blob[-20:].hex())
'
```

---

## 10. Links, feedback, licence

- Source and releases: https://github.com/mbdrivechains/freebank
- Project site (being updated; it still describes the alpha): https://ecxfreebank.com; FreeBank
  explorer (eCash beta): https://explorer.ecxfreebank.com
- Signet stack (the public signet is retired): [`doc/signet.md`](doc/signet.md); wallet preview:
  https://github.com/mbdrivechains/freebank-gui
- Drivechain stack: https://github.com/LayerTwo-Labs/bip300301_enforcer,
  https://github.com/LayerTwo-Labs/bitcoin-patched, https://layertwolabs.com/download
- MIT licensed — see `COPYING`.

### 10.1 Reporting a problem or giving feedback

Pick the channel by what you have:

- **A concrete bug → a GitHub issue** (https://github.com/mbdrivechains/freebank/issues). A
  useful report — and enough for an AI assistant to file a complete one unaided — carries all of:
  - **Version + platform:** the full `freebankd --version` string (`vX.Y.Z-<commit>`) and
    OS/arch (Linux x86-64 or macOS arm64).
  - **Network:** regtest, a signet, or the eCash beta — and for the beta, the L1 you
    follow and the exact `-mainchainblockpin` you started with.
  - **Repro:** the smallest ordered sequence of `freebank-cli` / `grpcurl` commands that
    triggers it, copied verbatim.
  - **Expected vs actual:** the exact error text or wrong output — copied, not paraphrased.
  - **Logs:** the relevant tail of `<datadir>/debug.log` around the failure (and the
    enforcer's stderr if it is in the path). **Redact `rpcpassword` and any keys first.**
  - **If it is a transaction:** the txid and the height it landed at (or that it never confirmed).
- **A question, an idea, or "is the network up?" → the community.** The wider BIP 300/301
  discussion — FreeBank included — happens in the **Drivechain Talk** group on Telegram: the
  fastest place for network status, design questions, and informal reports that are not yet a
  formal bug. Ideas can also go to GitHub Discussions.
- **A security vulnerability → privately, never a public issue.** Follow `SECURITY.md`, and
  describe the *class* of problem rather than a working exploit.
