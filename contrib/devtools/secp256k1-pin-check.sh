#!/usr/bin/env bash
# Copyright (c) 2026 The FreeBank developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
#
# Checks src/secp256k1.pin against the repo (procedure: contrib/devtools/secp256k1-update.md). Run from the top of the
# repo; local CI (contrib/ci/local-ci.sh) runs it on every master.
#
#   secp256k1-pin-check.sh [<since>]
#
# FAIL (exit 1) if HEAD's src/secp256k1 tree, the configure line in configure.ac, or the SHA-256 of
# src/test/data/secp_equiv.json differs from the pin.
# WARN (one line each; exit status unchanged) for every commit in <since>..HEAD that touches src/secp256k1, the pin or
# secp_equiv.json: such a commit can pass the FAIL checks, by changing the pin with what it pins, but not unseen.
set -euo pipefail

PIN=src/secp256k1.pin
GOLDEN=src/test/data/secp_equiv.json
[ -f "$PIN" ] || { echo "FAIL: $PIN is missing"; exit 1; }
pinned() { sed -n "s/^$1=//p" "$PIN" | head -n 1; }

rc=0
tree=$(git rev-parse HEAD:src/secp256k1)
if [ "$tree" != "$(pinned tree)" ]; then
    echo "FAIL: src/secp256k1 at HEAD is tree $tree; $PIN says $(pinned tree)"
    rc=1
fi
args=$(pinned configure_args)
if [ -z "$args" ] || ! grep -qxF -- "$args" configure.ac; then
    echo "FAIL: configure.ac has no line equal to $PIN's configure_args: $args"
    rc=1
fi
sum=$(sha256sum "$GOLDEN" | cut -d' ' -f1)
if [ "$sum" != "$(pinned golden_sha256)" ]; then
    echo "FAIL: $GOLDEN has SHA-256 $sum; $PIN says $(pinned golden_sha256)"
    rc=1
fi

since=${1:-none}
if [ "$since" != none ]; then
    git log --format='%h %s' "$since..HEAD" -- src/secp256k1 "$PIN" "$GOLDEN" | while read -r line; do
        echo "WARN: $line (touches the bundled libsecp256k1, its pin or its golden file: review it as a consensus change)"
    done
fi
[ "$rc" = 0 ] && echo "OK: src/secp256k1 tree $tree, the configure line and $GOLDEN match $PIN"
exit "$rc"
