
## Fix round 2 (Hermes round-2 re-review, 2026-12-09 ~10:29 WIB) — 1 blocker + 1 should-fix + 1 note, all fixed

Hermes R2 verdict: NOT READY. Parent verified the blocker true against the
pinned checkout before fixing (Manifest.cpp:207-213 calls generic
ripple::verify; PublicKey.cpp:288-316 dispatches secp256k1 via verifyDigest
and Ed25519 via ed25519_sign_open; verifyDigest 238-246 is secp256k1-specific
but the manifest path never calls it for an Ed25519 key).

1. BLOCKER — "secp256k1-only signature verification" was wrong. Fixed in
   three places: assessment-report.md §8(d) rewritten (generic verify
   supports secp256k1 + Ed25519; no ML-DSA branch, so verify returns false
   for an ML-DSA key; verifyDigest's LogicError noted as not on the
   manifest path for Ed25519), §9 decision memo, index.html headline.
   No remaining "secp256k1-only" claim in the pack except the "NOT
   secp256k1-only" correction sentence itself (grep-verified).
2. SHOULD-FIX — inspect_postfiatd.sh expect_found/expect_empty ignored
   command exit status. Fixed: rc > 1 now FAILs with the exit code and
   output (grep rc 2 = error; rc 1 = no match, still handled by the
   empty/non-empty check). Added two evidence checks: generic verify
   dispatch (PublicKey.cpp:288-316) and verifyDigest secp256k1-specificity
   (238-246). Transcript regenerated: exit 0, PASS, 259 lines; diff vs the
   old transcript is ONLY the two new sections (old content byte-identical).
3. NOTE — mixed-version transition/downgrade behavior unspecified. Added
   a paragraph to §8.1: downgrade handling of a cached PQ manifest and
   pre-activation revocation are NOT specified here; upgraded peers may
   admit/cache a PQ manifest (not trust it pre-activation) while legacy
   peers reject the unknown version and retain their last understood
   classical manifest.

Re-verification after round 2: run_all.sh re-run with the venv python
(4/4 PASS, 206/206: 123/55/13/15 — identical counts). NOTE: a first
re-run with system python3 failed a/c with ModuleNotFoundError 'Crypto'
(system python lacks PyCryptodome; the venv at the work-dir root has
4.3.0) — environment error, not a pack defect; per-script logs were
regenerated cleanly by the venv re-run, and the index anchors spot-checked
(a:L28, b:L40/L71, c:L5, d:L22, 82/90) still match the regenerated logs.

## Fix round 3 (independent re-review, 2026-12-09) — 3 high + 2 low findings, all fixed

Re-review verdict: NOT READY. 20/21 round-1 items verified; the remaining
item (inspection evidence links) was not verified, plus three new high
findings and two low findings — all confirmed true against the files
before fixing.

1. HIGH — Four shipped log hashes did not match the declared hashes.
   Cause: the round-2 re-run regenerated the logs (timings and temporary
   paths changed; the transcript grew 219 → 259 lines) without updating
   the declared hashes. Fix: the logs were regenerated ONCE with the venv
   python (`PYTHONDONTWRITEBYTECODE=1`, `sh run_all.sh --require-liboqs`,
   4/4 PASS, 206/206: 123/55/13/15), SHA-256 values were computed from the
   exact final bytes, and the declared hashes were updated in
   `claim-evidence-index.md` and the readiness doc. New hashes: (a)
   077cc797… (unchanged), (b) 22d7b8ec… (changed by the check-name fix in
   item 7 below), (c) 25068983…, (d) 07d91a08…, inspection transcript
   403b78c7… (file unchanged; the declared hash was wrong), run_all
   906b039b…. Nothing was re-run after the hash update. All 38 primary
   index quotations were re-verified mechanically against the regenerated
   logs (100 checks, 0 failures, including hash-table agreement).
2. HIGH — Inspection evidence anchors were stale after the transcript
   expanded to 259 lines. All `claim-evidence-index.md` §5 transcript
   anchors were rebased and re-checked line by line against the
   transcript: generic verification L155–184; digest-specific verification
   L185–194; revocation config loading L195–201; 512-byte cap L202–209;
   initial-sync retention rule L210–215; 33-byte parsing L216–229; node
   section constant + derivation L230–254; no-PQ grep L255–258.
3. HIGH — A Python bytecode file remained in the pack
   (`scripts/__pycache__/mlkem.cpython-312.pyc`, pre-existing) whose
   `co_filename` embedded the absolute local work-directory path. The
   directory was removed; a recursive text-and-binary leak scan over the
   pack afterwards found no task identifiers, reward values, tokens, or
   credentials; all pack files are text; no `__pycache__`/`*.pyc` remains.
   Prevention: all python in the final run used
   `PYTHONDONTWRITEBYTECODE=1` (verified: no bytecode recreated), and
   `.gitignore` covers `__pycache__/` and `*.pyc`.
4. LOW — Stale timing annotations: the shipped (c) log lines 20–21 now
   read 0.25/0.08 ms; the index and readiness doc were updated to those
   shipped values (still sub-millisecond, never gated).
5. LOW — The literal "no handles anywhere" claim conflicted with the
   public GitHub owner identifier in the required template URLs. The
   public-source-URL exception is now stated explicitly in the readiness
   doc, the index template section, and report §11.
6. Wording — Report §6.1 table: an existing signed revocation is
   published, not used as a signing key ("publish the PRE-GENERATED
   signed revocation").
7. Label — The (b) check name "old-key validations rejected after
   convergence" was imprecise (the 8 rejections occur after individual
   peer updates, before global T+135 convergence); renamed to "old-key
   validations rejected once a peer holds seq 2" before the single
   re-run, and the index quote updated to match.
8. Citation — The wallet-database node-identity alternative is asserted
   but not shown in the shipped excerpt; the report and index now say so
   (transcript L232–254 covers the CLI seed, the `[node_seed]` config
   seed, and the secp256k1 derivation only).
9. Provisioning — The `fresh-clone-repro.md` §4 search-order description
   was simplified; corrected against the installed wrapper source
   (`_load_shared_obj` / `_load_liboqs`): system `find_library` results
   are tried before the install prefix's lib/lib64 dirs, and an explicit
   `OQS_INSTALL_PATH` replaces the `$HOME/_oqs` default rather than
   falling through to it.

Re-verification after round 3: single re-run with the venv python (4/4
PASS, 206/206: 123/55/13/15); combined log contains each section log
byte-identically; no bytecode recreated; all index quotations and all
inspection anchors verified mechanically (100 checks, 0 failures).

## Fix round 4 (Hermes round-3 review, 2026-12-09 ~22:00 WIB) — 3 small items, all fixed

Hermes R3 verdict: NOT READY. All six hashes, 38 primary quotations,
bytecode removal, leak scan, timings, and the shipped 4/4 PASS 206 checks
were VERIFIED. Three small items remained; the parent verified all three
TRUE against the files before fixing.

1. G1 secondary range — the index G1 row cited transcript L17–L40 for both
   the token path and the seed path, but the seed-path passage is at
   L41–L46 (heading at L41, `sequence = 0` at L46). Citation split:
   "L17–L40 (token path: manifest supplies the master key, the token
   secret is the signing key); L41–L46 (seed path sets master ==
   ephemeral, sequence 0)".
2. False secp256k1-only claim — the readiness summary named
   "secp256k1-only verification" as a PQ blocker. Wrong: generic
   `ripple::verify` supports secp256k1 AND Ed25519 (transcript L155–184);
   the real fourth blocker is the ABSENT ML-DSA verification branch
   (report §8(d)). Sentence rewritten to name the absent ML-DSA branch.
   Whole-pack + work-dir grep found no other live stale claim: only the
   correct "NOT secp256k1-only" sentence (report:382), the round-2
   correction narrative, and the round-1 historical record (corrected by
   an explicit note, not rewritten).
3. Public-owner exception scope — the concrete prior-assessment repo URL
   `https://github.com/araupooo/pftl-mlkem-implicit-rejection-delta`
   contains the owner identifier outside a REPO/COMMIT template. PARENT
   DECISION (explicit): the broader public-source-URL exception is
   ACCEPTED — the owner identifier is permitted inside public GitHub repo
   URLs, both template URLs and this concrete prior-assessment repo
   citation, because the repo is public by design, the owner name is
   inherent to the citation, and it is not a credential, token, or handle
   disclosure. Documented explicitly in the readiness doc (leak-grep
   bullet), the index (leak-scan note), and report §11. The index:22
   illustrative substituted URL is now explicitly labelled as an example
   whose `<commit>` is still a placeholder, not a real commit.

Re-verification after round 4: doc-only fixes — no logs regenerated, no
`run_all` re-run. All six shipped log hashes recomputed with `sha256sum`
after the fixes and identical to the declared values (a) 077cc797…,
(b) 22d7b8ec…, (c) 25068983…, (d) 07d91a08…, transcript 403b78c7…,
run_all 906b039b…; log mtimes unchanged. No `__pycache__`/`*.pyc`
created.
