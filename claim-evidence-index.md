# Claim-to-Evidence Index

Every claim in `assessment-report.md` maps to one row below: the script
that produced it and the unedited log (or the pinned primary source) that
backs it. **Every row has one direct permalink**: a link to the exact log
file at the exact line, so each row is independently clickable.

## Permalink template (substitute at publish)

The repository does not exist yet, so the links below use two placeholders
the publisher replaces mechanically at publish time — nothing else in the
links changes:

- `REPO` → the new repository name (suggested:
  `pftl-validator-keystore-pq-lifecycle`)
- `COMMIT` → the pinned commit hash of the published pack

Base: `https://github.com/araupooo/pftl-validator-keystore-pq-lifecycle/blob/89996ba931cde650dd6ce7a117de83c8b5e13872/`

Example (illustrative — `<commit>` below is still a placeholder for the
pinned commit hash, not a real commit):
`https://github.com/araupooo/pftl-validator-keystore-pq-lifecycle/blob/89996ba931cde650dd6ce7a117de83c8b5e13872/scripts/outputs/a_keygen_audit.log#L11`
becomes, after substitution,
`https://github.com/araupooo/pftl-validator-keystore-pq-lifecycle/blob/<commit>/scripts/outputs/a_keygen_audit.log#L11`.

Quoted log strings are the check-name portion of the log line (the text
after the `PASS  ` prefix), quoted exactly as printed — verify any of them
with `grep -F "<string>" scripts/outputs/<log>`. Line numbers are the
lines in the SHIPPED logs (hashes below); re-running regenerates the logs
with identical counts, but line numbers can shift if a script changes —
the shipped hashes pin the exact files these lines refer to.

Leak-scan note: the only handle-like string in the pack is the public
GitHub owner identifier in the template URLs above and the public
prior-assessment URL in §6 — a public source URL by design, not a
credential, Task Node token, or task ID. The broader public-source-URL
exception (the owner identifier is permitted inside public GitHub repo
URLs — both the `REPO`/`COMMIT` template URLs above and the concrete
prior-assessment repo URL
`https://github.com/araupooo/pftl-mlkem-implicit-rejection-delta`) was
explicitly ACCEPTED by the parent (task owner) in fix round 4, because
the repo is public by design, the owner name is inherent to the
citation, and it is not a credential, token, or handle disclosure.

Log files (unedited, in `scripts/outputs/`):

| Log | SHA-256 |
|---|---|
| `a_keygen_audit.log` | 077cc797a649f19ac3ec4c7f9864058f30b26a3d8a4184547e3d9e3c00cbb449 |
| `b_rotation_drill.log` | 22d7b8eccbe07131ce56d6cf1d7a61513964ffe3a817c449d84ceffdf8875970 |
| `c_compromise_sim.log` | 25068983c995da4fc137ab09e8d334fb501bb22c4e2f3d771746346724400cfd |
| `d_keystore_checker.log` | 07d91a0827386add7f5e8b0b32f15c6707432f03afc8d3c661aae70a748530c3 |
| `inspection-transcript.log` | 403b78c75dd72ce16f5b919afe95b734067a1c60dff38db8b30b0dc9d81a0556 |
| `run_all.log` | 906b039b4e32497cacba259842f2b276431e7432fc0c6afc26fc3197aa2c0ac7 |

## 1. Key generation (script a)

| Claim (report §) | Evidence |
|---|---|
| ML-KEM dk layout `dkPKE \|\| ek \|\| H(ek) \|\| z`, lengths 1632/2400/3168 (§1.1, §4) | [a_keygen_audit.log:L11](https://github.com/araupooo/pftl-validator-keystore-pq-lifecycle/blob/89996ba931cde650dd6ce7a117de83c8b5e13872/scripts/outputs/a_keygen_audit.log#L11) `ML-KEM-512 dk length 1632 == 1632`; L34 `ML-KEM-768 dk length 2400 == 2400`; L57 `ML-KEM-1024 dk length 3168 == 3168`; L12/L35/L58 `ML-KEM-512/768/1024 dk embeds ek dk[384k:768k+32] == ek`; L13 `ML-KEM-512 dk stores H(ek)` (full 64-hex hashes); L14 `ML-KEM-512 dk stores z stored z == input z` (3 sets each) |
| ML-KEM seed determinism; distinct seeds give distinct keys (§4) | [a_keygen_audit.log:L15](https://github.com/araupooo/pftl-validator-keystore-pq-lifecycle/blob/89996ba931cde650dd6ce7a117de83c8b5e13872/scripts/outputs/a_keygen_audit.log#L15) `ML-KEM-512 seed determinism sha256(ek) 0037920b7953a99294a12b02b23988ba6cd03d00423482fe64cefb3852a43026`; L16 `ML-KEM-512 distinct seeds distinct keys ek differs` (3 sets each) |
| FIPS 203 §7.2 ek modulus check, via the `check_encaps_key` interface (§1.2, §4) | [a_keygen_audit.log:L27](https://github.com/araupooo/pftl-validator-keystore-pq-lifecycle/blob/89996ba931cde650dd6ce7a117de83c8b5e13872/scripts/outputs/a_keygen_audit.log#L27) `ML-KEM-512 sec7.2 interface accepts valid ek check_encaps_key`; L28 `ML-KEM-512 sec7.2 interface rejects tampered ek modulus check: ByteEncode12(ByteDecode12(ek)) != ek` (3 sets each; independent-arithmetic re-derivations at L19–L20) |
| FIPS 203 §7.3 dk hash check, via the `check_decaps_key` interface (§1.2, §4) | [a_keygen_audit.log:L29](https://github.com/araupooo/pftl-validator-keystore-pq-lifecycle/blob/89996ba931cde650dd6ce7a117de83c8b5e13872/scripts/outputs/a_keygen_audit.log#L29) `ML-KEM-512 sec7.3 interface accepts valid dk check_decaps_key`; L30 `ML-KEM-512 sec7.3 interface rejects tampered dk hash check: H(dk[384k:768k+32]) != stored H(ek)` (3 sets each) |
| Ciphertext length rule, via the `check_decaps_inputs` interface (§4) | [a_keygen_audit.log:L31](https://github.com/araupooo/pftl-validator-keystore-pq-lifecycle/blob/89996ba931cde650dd6ce7a117de83c8b5e13872/scripts/outputs/a_keygen_audit.log#L31) `ML-KEM-512 sec7.3 interface accepts valid inputs check_decaps_inputs`; L32 `ML-KEM-512 sec7.3 interface rejects short ct ct type check: length 767 != 768` (3 sets each; ct lengths L23/L46/L69) |
| ML-KEM encap/decap round-trip K == K' (§4) | [a_keygen_audit.log:L26](https://github.com/araupooo/pftl-validator-keystore-pq-lifecycle/blob/89996ba931cde650dd6ce7a117de83c8b5e13872/scripts/outputs/a_keygen_audit.log#L26) `ML-KEM-512 encap/decap round-trip K == K'` (3 sets each) |
| ML-DSA sizes pk 1312/1952/2592, sk 2560/4032/4896, sig 2420/3309/4627 (§1.3, §4) | [a_keygen_audit.log:L80](https://github.com/araupooo/pftl-validator-keystore-pq-lifecycle/blob/89996ba931cde650dd6ce7a117de83c8b5e13872/scripts/outputs/a_keygen_audit.log#L80) `ML-DSA-44 pk size 1312 == 1312`; L94 `ML-DSA-65 pk size 1952 == 1952`; L95 `ML-DSA-65 sk size 4032 == 4032`; L102 `ML-DSA-65 sig size 3309 == 3309`; L116 `ML-DSA-87 sig size 4627 == 4627` (all 9 size checks) |
| ML-DSA seed determinism; seed rebuilds full sk (§1.3, §4) | [a_keygen_audit.log:L96](https://github.com/araupooo/pftl-validator-keystore-pq-lifecycle/blob/89996ba931cde650dd6ce7a117de83c8b5e13872/scripts/outputs/a_keygen_audit.log#L96) `ML-DSA-65 seed determinism sha256(pk) 1d98e5736299eaf993a8f1008f0c2f5e7f063c395642462fdfc4a8bdb3c1edff`; L98 `ML-DSA-65 seed rebuilds sk sk identical from seed alone` (3 sets each) |
| Hedged signing: two signatures of one message differ (§1.4, §4) | [a_keygen_audit.log:L105](https://github.com/araupooo/pftl-validator-keystore-pq-lifecycle/blob/89996ba931cde650dd6ce7a117de83c8b5e13872/scripts/outputs/a_keygen_audit.log#L105) `ML-DSA-65 hedged signing (fresh randomness) two signatures differ -> hedged, not deterministic` (3 sets each) |
| Truncated pk / wrong-length sig refused (§1.3, §4) | [a_keygen_audit.log:L106](https://github.com/araupooo/pftl-validator-keystore-pq-lifecycle/blob/89996ba931cde650dd6ce7a117de83c8b5e13872/scripts/outputs/a_keygen_audit.log#L106) `ML-DSA-65 truncated pk refused ValueError`; L107 `ML-DSA-65 wrong-length sig refused ValueError` (3 sets each) |
| liboqs cross-check: same sizes + round-trips (§4) | [a_keygen_audit.log:L131](https://github.com/araupooo/pftl-validator-keystore-pq-lifecycle/blob/89996ba931cde650dd6ce7a117de83c8b5e13872/scripts/outputs/a_keygen_audit.log#L131) `liboqs ML-KEM-768 encap/decap round-trip shared secrets equal`; L143 `liboqs ML-DSA-65 sign/verify round-trip verify returned True` (24 checks) |
| Entropy interface: 16 distinct 32-byte draws (§4) | [a_keygen_audit.log:L4](https://github.com/araupooo/pftl-validator-keystore-pq-lifecycle/blob/89996ba931cde650dd6ce7a117de83c8b5e13872/scripts/outputs/a_keygen_audit.log#L4) `urandom-16-distinct 16 draws, 16 distinct`; L6 `secrets-16-distinct 16 draws, 16 distinct` |
| Script (a) totals | [a_keygen_audit.log:L148](https://github.com/araupooo/pftl-validator-keystore-pq-lifecycle/blob/89996ba931cde650dd6ce7a117de83c8b5e13872/scripts/outputs/a_keygen_audit.log#L148) `a_keygen_audit: 123 passed, 0 failed` / `RESULT: PASS` |

## 2. Rotation drill (script b)

| Claim (report §) | Evidence |
|---|---|
| Convergence 3 gossip rounds / 15 s for 5 peers; delivery schedule +1/+2/+1 exercised round by round (§1.5, §5) | [b_rotation_drill.log:L33](https://github.com/araupooo/pftl-validator-keystore-pq-lifecycle/blob/89996ba931cde650dd6ce7a117de83c8b5e13872/scripts/outputs/b_rotation_drill.log#L33) `gossip convergence rounds 3 rounds to inform 5 peers`; L34 `gossip delivery schedule round 1: +1 peer, round 2: +2, round 3: +1`; L35 `convergence time T+120s + 3 rounds x 5s = T+135s` |
| New manifest accepted 5/5; old key discarded (§5) | [b_rotation_drill.log:L39](https://github.com/araupooo/pftl-validator-keystore-pq-lifecycle/blob/89996ba931cde650dd6ce7a117de83c8b5e13872/scripts/outputs/b_rotation_drill.log#L39) `new manifest accepted by all peers 5/5 accepted`; L42 `old key retired on all peers after convergence 5/5 hold V3-eph-2` |
| Mixed-version window 75 s, 18 generated old-key validations, 82/90 accepted, 8 rejected (§1.5, §5) | [b_rotation_drill.log:L36](https://github.com/araupooo/pftl-validator-keystore-pq-lifecycle/blob/89996ba931cde650dd6ce7a117de83c8b5e13872/scripts/outputs/b_rotation_drill.log#L36) `mixed-version window length T+60s .. T+135s = 75 s`; L37 `old-key validations generated in window one per 4 s interval, T+64..T+132 = 18 messages`; L40 `old-key validations accepted before convergence 82/90 peer-verifications accepted (peers still on V3-eph-1)`; L41 `old-key validations rejected once a peer holds seq 2 8/90 peer-verifications rejected (peer already held seq 2)` |
| Replayed old manifest is stale 5/5 (§5) | [b_rotation_drill.log:L46](https://github.com/araupooo/pftl-validator-keystore-pq-lifecycle/blob/89996ba931cde650dd6ce7a117de83c8b5e13872/scripts/outputs/b_rotation_drill.log#L46) `replayed seq-1 manifest is stale on all peers 5/5 stale` |
| Forged manifest invalid 5/5; forged key installed nowhere (§1.5, §5) | [b_rotation_drill.log:L48](https://github.com/araupooo/pftl-validator-keystore-pq-lifecycle/blob/89996ba931cde650dd6ce7a117de83c8b5e13872/scripts/outputs/b_rotation_drill.log#L48) `forged manifest is invalid on all peers 5/5 invalid`; L49 `forged key not installed anywhere 5/5 still hold V3-eph-2` |
| Revocation manifest accepted 5/5; ephemeral key discarded (§1.6, §5) | [b_rotation_drill.log:L51](https://github.com/araupooo/pftl-validator-keystore-pq-lifecycle/blob/89996ba931cde650dd6ce7a117de83c8b5e13872/scripts/outputs/b_rotation_drill.log#L51) `revocation manifest accepted by all peers 5/5 accepted`; L53 `V2 signing key no longer in signing map 0/5 map entries` |
| Nothing supersedes a revocation (for a listed validator) (§5) | [b_rotation_drill.log:L54](https://github.com/araupooo/pftl-validator-keystore-pq-lifecycle/blob/89996ba931cde650dd6ce7a117de83c8b5e13872/scripts/outputs/b_rotation_drill.log#L54) `post-revocation manifest is stale (no higher sequence exists) 5/5 stale`; L55 `replayed revocation is stale (equal sequence) 5/5 stale`; L79 `revoked identity stays revoked (no higher sequence exists) 5/5 still hold revoked V2` |
| Seed-configured rotation: 5 manual peer updates vs 0 (§1.5, §5) | [b_rotation_drill.log:L63](https://github.com/araupooo/pftl-validator-keystore-pq-lifecycle/blob/89996ba931cde650dd6ce7a117de83c8b5e13872/scripts/outputs/b_rotation_drill.log#L63) `seed-configured rotation needs manual peer updates 5 peer config updates (keygen is operator work, not peer work)`; L64 `manifest rotation needs no manual peer updates 0 manual peer steps (gossip only)` |
| Key-reuse guards badMasterKey / badEphemeralKey (§5) | [b_rotation_drill.log:L68](https://github.com/araupooo/pftl-validator-keystore-pq-lifecycle/blob/89996ba931cde650dd6ce7a117de83c8b5e13872/scripts/outputs/b_rotation_drill.log#L68) `master key reused as ephemeral -> badMasterKey 5/5 badMasterKey`; L69 `ephemeral key reused -> badEphemeralKey 5/5 badEphemeralKey` |
| Structural admission: uint32 sequences; ephemeral proof of possession (§5) | [b_rotation_drill.log:L71](https://github.com/araupooo/pftl-validator-keystore-pq-lifecycle/blob/89996ba931cde650dd6ce7a117de83c8b5e13872/scripts/outputs/b_rotation_drill.log#L71) `sequence above uint32 rejected ValueError for seq 0x100000000`; L72 `negative sequence rejected ValueError for seq -1`; L73 `ephemeral key equal to master key -> invalid 5/5 invalid`; L74 `revocation carrying an ephemeral key -> invalid 5/5 invalid`; L75 `revocation carrying an ephemeral signature -> invalid 5/5 invalid`; L76 `regular manifest without ephemeral key -> invalid 5/5 invalid`; L77 `regular manifest without ephemeral signature -> invalid 5/5 invalid`; L78 `regular manifest with bad ephemeral signature -> invalid 5/5 invalid` |
| Script (b) totals | [b_rotation_drill.log:L80](https://github.com/araupooo/pftl-validator-keystore-pq-lifecycle/blob/89996ba931cde650dd6ce7a117de83c8b5e13872/scripts/outputs/b_rotation_drill.log#L80) `b_rotation_drill: 55 passed, 0 failed` / `RESULT: PASS` |

## 3. Compromise simulation (script c)

| Claim (report §) | Evidence |
|---|---|
| Leaked ML-KEM dk recovers 10/10 shared secrets (§1.7, §6) | [c_compromise_sim.log:L5](https://github.com/araupooo/pftl-validator-keystore-pq-lifecycle/blob/89996ba931cde650dd6ce7a117de83c8b5e13872/scripts/outputs/c_compromise_sim.log#L5) `leaked dk recovers shared secrets 10/10 recovered` |
| Unrelated-key decapsulation recovers 0/10 — the control for the public-key-only attacker (§1.7, §6) | [c_compromise_sim.log:L6](https://github.com/araupooo/pftl-validator-keystore-pq-lifecycle/blob/89996ba931cde650dd6ce7a117de83c8b5e13872/scripts/outputs/c_compromise_sim.log#L6) `wrong-key decapsulation recovers nothing 0/10 recovered` |
| Leaked `d` alone recovers 10/10 for valid ciphertexts (§1.7, §6) | [c_compromise_sim.log:L7](https://github.com/araupooo/pftl-validator-keystore-pq-lifecycle/blob/89996ba931cde650dd6ce7a117de83c8b5e13872/scripts/outputs/c_compromise_sim.log#L7) `leaked d alone recovers valid-ciphertext secrets 10/10 recovered (z is not on the success path)`; L8 `attacker dkPKE from leaked d matches victim dkPKE identical` |
| Leaked ML-DSA seed rebuilds sk; 5/5 forged signatures verify (§1.7, §6) | [c_compromise_sim.log:L13](https://github.com/araupooo/pftl-validator-keystore-pq-lifecycle/blob/89996ba931cde650dd6ce7a117de83c8b5e13872/scripts/outputs/c_compromise_sim.log#L13) `leaked seed rebuilds identical sk sk identical`; L14 `leaked seed forges verifiable signatures 5/5 forged signatures verify against the victim pk` |
| Public-only key cannot sign — API refusal, not a general impossibility proof (§6) | [c_compromise_sim.log:L15](https://github.com/araupooo/pftl-validator-keystore-pq-lifecycle/blob/89996ba931cde650dd6ce7a117de83c8b5e13872/scripts/outputs/c_compromise_sim.log#L15) `public-only key cannot sign (API refusal) API refused (no private key)` |
| Re-keying sub-millisecond (§1.9, §6) | [c_compromise_sim.log:L20](https://github.com/araupooo/pftl-validator-keystore-pq-lifecycle/blob/89996ba931cde650dd6ce7a117de83c8b5e13872/scripts/outputs/c_compromise_sim.log#L20) `INFO  liboqs ML-KEM-768 keygen mean` (0.25 ms in the shipped log); L21 `INFO  liboqs ML-DSA-65 keygen mean` (0.08 ms in the shipped log) — informational; values vary with machine load, never gated |
| Propagation model: N=100 → 7 rounds / 35 s at fanout 2 (§6) | [c_compromise_sim.log:L35](https://github.com/araupooo/pftl-validator-keystore-pq-lifecycle/blob/89996ba931cde650dd6ce7a117de83c8b5e13872/scripts/outputs/c_compromise_sim.log#L35) `model arithmetic N=100 fanout 2 7 rounds = 35 s` (+ N=5/21/200 rows at L33–L37) |
| Script (c) totals | [c_compromise_sim.log:L41](https://github.com/araupooo/pftl-validator-keystore-pq-lifecycle/blob/89996ba931cde650dd6ce7a117de83c8b5e13872/scripts/outputs/c_compromise_sim.log#L41) `c_compromise_sim: 13 passed, 0 failed` / `RESULT: PASS` |

## 4. Keystore checker (script d)

| Claim (report §) | Evidence |
|---|---|
| Dirty fixture: exactly 7 defects, all kinds present (§1.8, §7) | [d_keystore_checker.log:L11](https://github.com/araupooo/pftl-validator-keystore-pq-lifecycle/blob/89996ba931cde650dd6ce7a117de83c8b5e13872/scripts/outputs/d_keystore_checker.log#L11) `dirty fixture defect count 7 defects (want 7)`; L12–L16 `dirty fixture contains secret-too-open` / `secret-backup-copy` / `secret-in-nonsecret-file` / `symlink-to-secret` / `world-writable-dir`; the 7 `DEFECT` lines are at L4–L10 |
| 3 over-permissive secret files (§7) | [d_keystore_checker.log:L17](https://github.com/araupooo/pftl-validator-keystore-pq-lifecycle/blob/89996ba931cde650dd6ce7a117de83c8b5e13872/scripts/outputs/d_keystore_checker.log#L17) `dirty fixture flags 3 too-open secrets node.key 0644, shared.key 0660, world.key 0666` |
| Clean fixture: 0 defects (§1.8, §7) | [d_keystore_checker.log:L20](https://github.com/araupooo/pftl-validator-keystore-pq-lifecycle/blob/89996ba931cde650dd6ce7a117de83c8b5e13872/scripts/outputs/d_keystore_checker.log#L20) `clean fixture has 0 defects 0 defects` |
| Regression cases: 6/6 pass (§1.8, §7) | [d_keystore_checker.log:L22](https://github.com/araupooo/pftl-validator-keystore-pq-lifecycle/blob/89996ba931cde650dd6ce7a117de83c8b5e13872/scripts/outputs/d_keystore_checker.log#L22) `regression: scan root 0777 is flagged 1 defects`; L23 `regression: postfiatd.cfg [validation_seed] 0644 is flagged 1 defects`; L24 `regression: directory symlink to secret dir is followed 1 defects`; L25 `regression: nonexistent root is a finding 1 defects`; L26 `regression: public-only .pub file is not flagged 0 defects`; L27 `regression: secret file 0700 is flagged 1 defects` |
| Script (d) totals | [d_keystore_checker.log:L28](https://github.com/araupooo/pftl-validator-keystore-pq-lifecycle/blob/89996ba931cde650dd6ce7a117de83c8b5e13872/scripts/outputs/d_keystore_checker.log#L28) `d_keystore_checker: 15 passed, 0 failed` / `RESULT: PASS` |

## 5. postfiatd checkout findings (inspection, §7)

Inspection transcript: `scripts/outputs/inspection-transcript.log`
(SHA-256 in the table above), generated by
`scripts/inspect_postfiatd.sh` against the pinned checkout
`24c5487d9bfc99171380960e4eeb1543a724cfae`. Reproduce it with
`sh scripts/inspect_postfiatd.sh /path/to/postfiatd-checkout` (it refuses
any other commit). Transcript links below are permalinks of the same
`REPO`/`COMMIT` template form.

| Claim | Evidence (pinned checkout 24c5487) |
|---|---|
| G1: validator secrets are plaintext in the config file | [inspection-transcript.log:L5](https://github.com/araupooo/pftl-validator-keystore-pq-lifecycle/blob/89996ba931cde650dd6ce7a117de83c8b5e13872/scripts/outputs/inspection-transcript.log#L5) (`[validator_token]` / `[validation_seed]` config paths); L17–L40 (token path: manifest supplies the master key, the token secret is the signing key); L41–L46 (seed path sets master == ephemeral, sequence 0) |
| G2: no config-file permission check on load | [inspection-transcript.log:L48](https://github.com/araupooo/pftl-validator-keystore-pq-lifecycle/blob/89996ba931cde650dd6ce7a117de83c8b5e13872/scripts/outputs/inspection-transcript.log#L48) (`// TODO: Check permissions on config file before using it.` at `src/xrpld/core/detail/Config.cpp:155`); L50–L51 (grep for `0600`/`chmod` in `src/xrpld/core/detail/Config.cpp` and `src/xrpld/app/main/*.cpp`: no hits) |
| G3: seed-configured validators have sequence 0, no manifest; migration keeps the same master key | [inspection-transcript.log:L52](https://github.com/araupooo/pftl-validator-keystore-pq-lifecycle/blob/89996ba931cde650dd6ce7a117de83c8b5e13872/scripts/outputs/inspection-transcript.log#L52) (`sequence = 0` in `ValidatorKeys.cpp`); L17–L40 (token path: master key from the manifest, signing key from the token secret — a new manifest can retain the existing master key) |
| G4: revocation (seq 0xFFFFFFFF) is permanent for a LISTED validator; unlisted revocations can be evicted | [inspection-transcript.log:L54](https://github.com/araupooo/pftl-validator-keystore-pq-lifecycle/blob/89996ba931cde650dd6ce7a117de83c8b5e13872/scripts/outputs/inspection-transcript.log#L54) (`Manifest.h` design comment); L56–L61 (`revoked()` = sequence == uint32 max, `Manifest.cpp:236-240`); L62–L86 (`evictUntrustedOverflow`, `Manifest.cpp:596-619`); L87–L97 (flood test accepts then evicts an unlisted revocation, `manifest_flood_test.cpp:349-358`); L210–L215 (initial sync omits unlisted revocations, `ManifestMessages.h:43-47`); drill 4 in `b_rotation_drill.log` (L51–L55, L79) |
| G5: manifest admission is not validator trust | [inspection-transcript.log:L98](https://github.com/araupooo/pftl-validator-keystore-pq-lifecycle/blob/89996ba931cde650dd6ce7a117de83c8b5e13872/scripts/outputs/inspection-transcript.log#L98) (`applyManifest`, `Manifest.cpp:393`); L102–L108 (trust = the validator list: `ValidatorList.cpp:1471-1476,1498-1505`) |
| Structural admission: revocations carry no ephemeral key/signature; regular manifests need both | [inspection-transcript.log:L113](https://github.com/araupooo/pftl-validator-keystore-pq-lifecycle/blob/89996ba931cde650dd6ce7a117de83c8b5e13872/scripts/outputs/inspection-transcript.log#L113) (`Manifest.cpp:117-149`); L147–L154 (ephemeral + master signature verification, `Manifest.cpp:207-213`) |
| Revocation loads from `[validator_key_revocation]` config + gossip — transport only, not authorization | [inspection-transcript.log:L195](https://github.com/araupooo/pftl-validator-keystore-pq-lifecycle/blob/89996ba931cde650dd6ce7a117de83c8b5e13872/scripts/outputs/inspection-transcript.log#L195) (`Manifest.cpp:691-696`) |
| PQ blockers: 33-byte-only key parsing; version-0-only admission; 512-byte manifest cap | [inspection-transcript.log:L202](https://github.com/araupooo/pftl-validator-keystore-pq-lifecycle/blob/89996ba931cde650dd6ce7a117de83c8b5e13872/scripts/outputs/inspection-transcript.log#L202) (`maxManifestBytes = 512`, `ManifestMessages.h:24`); L216–L229 (only 33-byte secp256k1/Ed25519 keys, `PublicKey.cpp:223-235`); L109–L112 (version-0-only, `Manifest.cpp:91-93`) |
| Node identity secp256k1 from `[node_seed]`; CLI/DB alternatives | [inspection-transcript.log:L230](https://github.com/araupooo/pftl-validator-keystore-pq-lifecycle/blob/89996ba931cde650dd6ce7a117de83c8b5e13872/scripts/outputs/inspection-transcript.log#L230) (`ConfigSections.h:63` defines the section name string only); L232–L254 (`NodeIdentity.cpp:36-57`: `--nodeid` command-line seed, `[node_seed]` config, secp256k1 derivation — the wallet-database alternative is asserted in the report but not shown in this shipped excerpt) |
| No ML-KEM/Kyber code in `src/` | [inspection-transcript.log:L255](https://github.com/araupooo/pftl-validator-keystore-pq-lifecycle/blob/89996ba931cde650dd6ce7a117de83c8b5e13872/scripts/outputs/inspection-transcript.log#L255) (grep for ML-KEM/Kyber in `src/`: no hits); L257–L258 (grep for KEM: no hits) |

## 6. Primary sources

| Claim | Source |
|---|---|
| FIPS 203 keygen §6.1 Alg. 16; §7.2/§7.3 input checks; §3.3 RBG | FIPS 203 (13 Aug 2024), local copy SHA-256 `fe1f12f32a7e44ec9fdebbf400cda843a40b506dee676725234dc6f7923b6cac` |
| FIPS 204 §6.1 KeyGen_internal; §3.4 hedged signing; §3.5 key management; §3.6.1 RBG; §3.6.2 length checks; §3.6.3 intermediate values / seed sensitivity; §3.6.4 no floating-point | FIPS 204 (13 Aug 2024, minor corrections 22 Aug 2024), fetched 9 Dec 2026, SHA-256 `57239b9f84c03227eda3ca0991204dc7764c79af9ce2e6824eda774918d46b6b` |
| ML-DSA sizes (pk/sk/sig per set) | FIPS 204 Table 2 / §4; confirmed by script (a) measurements above |
| wolfSSL static-key oracle / KyberSlash / RUSTSEC-2026-0585 | Cited from the prior ML-KEM implicit-rejection assessment: https://github.com/araupooo/pftl-mlkem-implicit-rejection-delta, pinned commit `c91d76381734eb1f9c4c9c049715d8fe1dbdb168`, `assessment-report.md` §5 and `scripts/outputs/b_tail_mutation_sweep.log`, `scripts/outputs/d_timing.log`, `scripts/outputs/c_input_check_battery.log` — NOT re-measured here (report §10.6) |

## 7. Not verified (report §10)

| Item | Status |
|---|---|
| 10.1 RBG certification | Not verified — entropy check covers freshness/distinctness only |
| 10.2 Live-network propagation and gossip schedule | Model only (script (c) §4; drill 1 schedule is exercised under stated 5 s / 1-per-4 s / lowest-index-first assumptions); no live network measured |
| 10.3 Operator file-permission practice | Not asserted — code does not enforce it (G2) |
| 10.4 SP 800-57 specifics | Not fetched; only the FIPS 204 §3.5 pointer is cited |
| 10.5 liboqs internals | Public API only; not audited |
| 10.6 Cited compromise cases | Cited from the prior assessment (see §6 above); not re-measured |

## 8. Combined run

| Claim | Evidence |
|---|---|
| All four scripts pass in one run: 206 checks, 0 failures | [run_all.log:L310](https://github.com/araupooo/pftl-validator-keystore-pq-lifecycle/blob/89996ba931cde650dd6ce7a117de83c8b5e13872/scripts/outputs/run_all.log#L310) `run_all: 4 passed, 0 failed`; section `RESULT: PASS` × 4 (L150, L233, L277, L308); `grep -c ^PASS run_all.log` = 206 |
