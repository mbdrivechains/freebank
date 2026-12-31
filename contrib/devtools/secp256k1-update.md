# The bundled libsecp256k1: how it is pinned, checked and updated

`src/secp256k1` is a copy of an upstream libsecp256k1 tree. Consensus runs through it: ECDSA verification
(`CPubKey::Verify`, `VerifyStrict`, `FbVerifyStrict`), public key parsing (`IsFullyValid`), key recovery
(`RecoverCompact`, for withdrawal refund requests), key decompression in the coins compressor, and the point arithmetic
of Cashu token claims (`cashu.cpp`). This file is the procedure for every change to it.

## What pins it

- **`src/secp256k1.pin`**, key=value lines, outside the subtree so the tree id does not cover it:
  - `upstream_tag` and `upstream_commit`: what the subtree is;
  - `tree`: `git rev-parse HEAD:src/secp256k1`;
  - `configure_args`: the exact `ac_configure_args=...` line in `configure.ac`;
  - `golden_sha256`: the SHA-256 of `src/test/data/secp_equiv.json`;
  - `second_source`: how the upstream commit was checked, besides fetching it from GitHub.
- **`contrib/devtools/secp256k1-pin-check.sh`**, run by local CI (`contrib/ci/local-ci.sh`) on every master:
  - FAIL if the tree, the configure line or the golden file's SHA-256 differs from the pin;
  - WARN for each commit since the last full CI PASS that touches `src/secp256k1`, the pin or the golden file. A commit
    that changes the pin together with what it pins passes the FAIL checks, but not unseen.
- **The library's own tests:** local CI runs `make -j2 -C src/secp256k1 check` in every full (nightly) run, and in
  incremental runs whose range touches the subtree or the pin. A failure fails the run. `make check` in `src` runs
  them too (`check-local`), so the GitHub workflows run them at each release snapshot.

## Rules

1. A change to `src/secp256k1`, to the pin or to `secp_equiv.json` is reviewed as a consensus change: security's
   review, then the equivalence test and the replay at that commit against its parent (below).
2. `secp_equiv.json` is regenerated only with the library it was made with (the pin's `tree` at that time), in a commit
   of its own that changes nothing else except the pin's `golden_sha256`. A step that rightly changes a result of the
   code that calls the library follows the same rule. Never regenerate it to make a failure go away.
3. The commit that changes the library changes none of `src/test/secp_equiv_tests.cpp`, `secp_equiv.json` and the
   Wycheproof file.

## The equivalence test

`src/test/secp_equiv_tests.cpp`, built into every `test_bitcoin`:

- **`secp_equiv_tests/golden`** reads each case's inputs from `secp_equiv.json`, computes the results with the library
  in this build, and compares them with the file. Each case records the raw library API's results and those of the
  code that calls it. The corpus:
  - keys and signatures: the classes K1-K13 and S1-S12, x, r and s at their edges, every first byte at each key length;
  - recovery: every header byte, high S, r and s at zero and at overflow, a wrong hash;
  - the Cashu NUT-00 and NUT-12 vectors with changes, and tokens from a mint inside the test;
  - edge cases of the point arithmetic;
  - `CKey` signing and DER export and import, and the BIP32 vectors;
  - all 463 cases of upstream's Wycheproof ECDSA file, `src/test/data/wycheproof_ecdsa_secp256k1_sha256_bitcoin_test.json`,
    copied verbatim (Apache-2.0, `src/test/data/WYCHEPROOF_COPYING`);
  - the expected sighashes of `sighash.json` as messages;
  - 10,000 seeded cases in each of the groups G1-G7 (keys, verify, recover, point operations, hash to curve, tokens,
    signing), one SHA-256 per group.
- **`secp_equiv_tests/bulk`** runs only when `FB_SECP_EQUIV_N=<n>` is set: n cases per group, written as one SHA-256
  line per 100,000 cases to `FB_SECP_EQUIV_OUT=<file>` (default stdout). `FB_SECP_EQUIV_SHARD=i/K` runs every K-th
  chunk from i. `FB_SECP_EQUIV_DUMP=1` writes one line per case instead, narrowed by `FB_SECP_EQUIV_GROUP=<1-7>` and
  `FB_SECP_EQUIV_CHUNK=<c>`. It prints its rate on stderr.
- **`FB_SECP_EQUIV_WRITE=<path>`** makes the golden test write a new file instead of comparing (rule 2).

## Updating to a new upstream release

1. **Fetch and check the release**, in a fresh worktree (build files of the old library survive in a built tree):

   ```
   git fetch --no-tags https://github.com/bitcoin-core/secp256k1 refs/tags/<tag>:refs/secp-upstream/<tag>
   test "$(git rev-parse refs/secp-upstream/<tag>^{commit})" = <commit id from the release notes>
   ```

   Check the commit id against a second source and record which in the pin's `second_source`: the tag's signature,
   checked against an upstream maintainer key obtained separately, or the release's signed tarball, whose unpacked
   files must equal the tag's tree. If neither verifies, stop and ask security. `refs/secp-upstream/*` stays local.
2. **Replace the subtree in one commit**, by tree, not by `git subtree` (it needs a removal commit that does not build,
   and its merge commit does not survive a rebase landing):

   ```
   git rm -r -q src/secp256k1
   git read-tree --prefix=src/secp256k1/ -u refs/secp-upstream/<tag>^{tree}
   ```

   Then the glue (the configure line and any API the release renamed), and the pin: `upstream_tag`,
   `upstream_commit`, `tree`, `configure_args`, `second_source`. `golden_sha256` does not change. Then:

   ```
   test "$(git rev-parse HEAD:src/secp256k1)" = "$(git rev-parse refs/secp-upstream/<tag>^{tree})"
   ```

3. **Review:**
   - the subtree by tree id: the reviewer fetches the tag again and compares;
   - the glue: `git show <commit> -- . ':(exclude)src/secp256k1'`;
   - the test did not move: `git diff <commit>^ <commit> -- src/test/secp_equiv_tests.cpp src/test/data/secp_equiv.json
     src/test/data/wycheproof_ecdsa_secp256k1_sha256_bitcoin_test.json` is empty.
4. **Build trees configure from scratch.** Local CI configures only when `Makefile` is missing, so `local-ci.sh`
   cleans `src/secp256k1` (`git clean -xfdq src/secp256k1`) and removes `Makefile` whenever the `src/secp256k1` tree
   differs from the one the CI worktree last built (its state file `secp_tree`). Any other build tree does the same
   by hand (clean `src/secp256k1`, `./autogen.sh`, `./configure`), or uses a fresh worktree.
5. **Checks at the update commit, all against its parent, never against an older commit:**
   - the diff above is empty;
   - local CI: the golden test passes with the file unchanged, the pin check passes, and `make check` passes on our
     configure flags;
   - bulk: `test_bitcoin --run_test=secp_equiv_tests/bulk` from the parent's build and from the update's build, with
     the same `FB_SECP_EQUIV_N` and shards, then `cmp`. N = 10^7 per side, in 2 shards. Any difference stops the
     update; find it with `FB_SECP_EQUIV_DUMP=1` on the chunk that differs;
   - the replay: zero differences in verdicts, reject reasons, DoS scores and `getsidedbhashes` against the parent. Its
     corpus includes withdrawal refund requests in both header forms (compressed and uncompressed) and token claims.
     lcov skips `src/secp256k1`, so coverage is read on the callers: `CPubKey::Verify`, `RecoverCompact`,
     `IsFullyValid`, `Decompress` and the Cashu functions;
   - release builds: Guix with `security-check.py` and `symbol-check.py`, and `release-linux.sh`'s ldd gate. If the
     shipped Linux binary is Guix-built, the golden test once on a Guix-toolchain build configured with tests;
   - `cashu_tests/mul_secret_memory_check` under valgrind. A normal build checks only the products (it prints "built
     without valgrind/memcheck.h"). Recompile its object with valgrind's headers on the include path,
     `make -C src test/test_bitcoin-cashu_tests.o CPPFLAGS="<the configured CPPFLAGS> -isystem <the directory holding
     valgrind/>"`, then `make -C src test/test_bitcoin`, and run
     `valgrind src/test/test_bitcoin --run_test=cashu_tests/mul_secret_memory_check --log_level=message`: it must print
     "under valgrind yes" and "memcheck errors added 0" for each k. With `FB_MEMCHECK_CONTROL=1` it also prints
     "tweak_mul added N memcheck errors", and N must be above 0. Then rebuild the object as configured.
6. Tools that walk `src/` (`test/refactor/refactor_checks.py`, `split_validation.py`) do not skip `src/secp256k1`: run
   them on ranges that do not span the update.

## The glue for v0.8.0

- `configure.ac`:

  ```
  ac_configure_args="${ac_configure_args} --disable-shared --with-pic --enable-benchmark=no --enable-module-recovery --enable-module-ecdh --disable-module-extrakeys --disable-module-schnorrsig --disable-module-musig --disable-module-ellswift --disable-module-silentpayments --disable-examples"
  ```

  The modules are recovery and ecdh (`cashu.cpp`'s `CashuMulSecret` calls `secp256k1_ecdh`). `--with-bignum` and
  `--disable-jni` are gone. Tests stay enabled for local CI; Guix passes `--disable-tests`, which reaches the
  library's configure.
- v0.7.0 removed `secp256k1_ec_privkey_tweak_add` and `_tweak_mul`: `CKey::Derive` (`key.cpp`) calls
  `secp256k1_ec_seckey_tweak_add`, and `test/token_tests.cpp`'s mint calls `secp256k1_ec_seckey_tweak_mul` and
  `_tweak_add`.
- The pin: `upstream_tag=v0.8.0`, `upstream_commit=6e2c8bc4ecdc6e71dbe7a368f360d8d453ce435d`,
  `tree=ad8f91b605a0bc4ad4df97059c4131792abca5ed`, the new `configure_args`, and `second_source`.
- `contrib/ci/local-ci.sh`: the reconfigure of step 4 (in local CI before this update, so it runs at the swap).
- No change: `src/Makefile.am` (the target is still `libsecp256k1.la`), the Guix build script, `pubkey.cpp`,
  `cashu.cpp`, Core's lax DER parser, `ECCVerifyHandle`.
