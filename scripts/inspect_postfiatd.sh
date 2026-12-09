#!/bin/sh
# Inspection transcript generator for the postfiatd findings (report Sec. 7,
# findings G1-G5) in this assessment.
#
# Usage: sh scripts/inspect_postfiatd.sh /path/to/postfiatd-checkout
#   The checkout must be at pin 24c5487d9bfc99171380960e4eeb1543a724cfae;
#   the script refuses to run against any other commit.
#   Prints a labelled transcript (grep -n / sed excerpts) to stdout.
#   Exit 0 iff the pin matches and every expected pattern is found
#   (and every expected-empty grep is empty).
#   NOT part of run_all.sh / CI: a fresh clone has no postfiatd checkout.
#   The shipped transcript (scripts/outputs/inspection-transcript.log)
#   was generated with this script against the pinned checkout.
#
# All paths below are relative to the checkout root (src/xrpld/...).
set -u
PIN="24c5487d9bfc99171380960e4eeb1543a724cfae"
if [ $# -ne 1 ]; then
    echo "usage: sh inspect_postfiatd.sh /path/to/postfiatd-checkout" >&2
    exit 2
fi
CHECKOUT="$1"
echo "inspection-transcript: postfiatd checkout $CHECKOUT"
echo "inspection-transcript: expected pin $PIN"
HEAD=$(git -C "$CHECKOUT" rev-parse HEAD 2>/dev/null) || {
    echo "FAIL: not a git checkout: $CHECKOUT" >&2; exit 1; }
echo "inspection-transcript: actual HEAD $HEAD"
if [ "$HEAD" != "$PIN" ]; then
    echo "FAIL: HEAD $HEAD != pin $PIN" >&2
    exit 1
fi
echo "inspection-transcript: pin OK"
fail=0
expect_found() { # $1 = label, $2... = command (must print >= 1 line)
    label="$1"; shift
    echo "== $label =="
    out=$("$@" 2>&1)
    rc=$?
    if [ "$rc" -gt 1 ]; then
        echo "FAIL: $label: command error (exit $rc):"
        printf '%s\n' "$out"
        fail=1
    elif [ -z "$out" ]; then
        echo "FAIL: $label: no output (expected a match)"
        fail=1
    else
        printf '%s\n' "$out"
    fi
}
expect_empty() { # $1 = label, $2... = command (must print nothing)
    label="$1"; shift
    echo "== $label =="
    out=$("$@" 2>&1)
    rc=$?
    if [ "$rc" -gt 1 ]; then
        echo "FAIL: $label: command error (exit $rc):"
        printf '%s\n' "$out"
        fail=1
    elif [ -n "$out" ]; then
        echo "FAIL: $label: unexpected output:"
        printf '%s\n' "$out"
        fail=1
    else
        echo "(no hits, as expected)"
    fi
}
cd "$CHECKOUT" || exit 1
expect_found "G1: validator_token / validation_seed config paths" \
    grep -n "SECTION_VALIDATOR_TOKEN\|SECTION_VALIDATION_SEED" \
    src/xrpld/app/misc/detail/ValidatorKeys.cpp
expect_found "G1: token path keeps manifest master key, secret is the signing key" \
    sed -n '40,62p' src/xrpld/app/misc/detail/ValidatorKeys.cpp
expect_found "G1: seed path sets master == ephemeral, sequence 0" \
    sed -n '84,89p' src/xrpld/app/misc/detail/ValidatorKeys.cpp
expect_found "G2: permission-check TODO in the config loader" \
    grep -n "TODO: Check permissions on config file" \
    src/xrpld/core/detail/Config.cpp
expect_empty "G2: no 0600/chmod enforcement in the config load paths" \
    grep -rn "0600\|chmod\|fchmod" \
    src/xrpld/core/detail/Config.cpp src/xrpld/app/main/*.cpp
expect_found "G3: seed-configured validator has sequence 0, no manifest" \
    grep -n "sequence = 0" src/xrpld/app/misc/detail/ValidatorKeys.cpp
expect_found "G4: revocation is sequence 0xFFFFFFFF (Manifest.h design comment)" \
    grep -n "0xFFFFFFFF" src/xrpld/app/misc/Manifest.h
expect_found "G4: revoked() is sequence == uint32 max (Manifest.cpp)" \
    sed -n '236,240p' src/xrpld/app/misc/detail/Manifest.cpp
expect_found "G4: untrusted entries are evicted (revocation retention)" \
    sed -n '596,619p' src/xrpld/app/misc/detail/Manifest.cpp
expect_found "G4: flood test accepts then evicts an unlisted revocation" \
    sed -n '349,358p' src/test/overlay/manifest_flood_test.cpp
expect_found "G5: applyManifest dispositions (Manifest.cpp)" \
    sed -n '393,395p' src/xrpld/app/misc/detail/Manifest.cpp
expect_found "G5: trust is the validator LIST, not manifest admission" \
    sed -n '1471,1476p' src/xrpld/app/misc/detail/ValidatorList.cpp
expect_found "manifest version: only version 0 understood" \
    sed -n '91,93p' src/xrpld/app/misc/detail/Manifest.cpp
expect_found "manifest structural rules: revocation carries no ephemeral key/sig" \
    sed -n '117,149p' src/xrpld/app/misc/detail/Manifest.cpp
expect_found "manifest verify: ephemeral signature + master signature" \
    sed -n '207,213p' src/xrpld/app/misc/detail/Manifest.cpp
expect_found "manifest verify: generic verify dispatches secp256k1 + Ed25519 (no ML-DSA branch)" \
    sed -n '288,316p' src/libxrpl/protocol/PublicKey.cpp
expect_found "manifest verify: verifyDigest is secp256k1-specific (throws otherwise)" \
    sed -n '238,246p' src/libxrpl/protocol/PublicKey.cpp
expect_found "revocation loads from [validator_key_revocation] config + gossip" \
    sed -n '691,696p' src/xrpld/app/misc/detail/Manifest.cpp
expect_found "manifest size cap: 512 bytes (ManifestMessages.h)" \
    sed -n '18,24p' src/xrpld/overlay/detail/ManifestMessages.h
expect_found "manifest size cap: initial sync omits unlisted revocations" \
    sed -n '43,47p' src/xrpld/overlay/detail/ManifestMessages.h
expect_found "key parsing: only 33-byte secp256k1/Ed25519 keys" \
    sed -n '223,235p' src/libxrpl/protocol/PublicKey.cpp
expect_found "node identity: [node_seed] is a section name, not a derivation" \
    grep -n "SECTION_NODE_SEED" src/xrpld/core/ConfigSections.h
expect_found "node identity: CLI seed, [node_seed] config, or wallet DB" \
    sed -n '36,57p' src/xrpld/app/main/NodeIdentity.cpp
expect_empty "no ML-KEM / Kyber code anywhere in src/" \
    grep -rInE "ML-KEM|Kyber" src/
expect_empty "no KEM code anywhere in src/" \
    grep -rIn "KEM" src/
echo "inspection-transcript: $([ "$fail" -eq 0 ] && echo PASS || echo FAIL)"
exit "$fail"
