# Validator Keystore Post-Quantum Lifecycle Assessment

How ML-KEM and ML-DSA validator keys are generated, stored, used, rotated,
and revoked — measured against FIPS 203 / FIPS 204 and a pinned postfiatd
checkout (`24c5487d9bfc99171380960e4eeb1543a724cfae`).

## Headline results

- **206 checks, 0 failures** — `sh scripts/run_all.sh --require-liboqs`
- **Key generation (a, 123 checks):** ML-KEM dk layout `dkPKE || ek ||
  H(ek) || z` verified for all 3 sets; FIPS 203 §7.2/§7.3 input checks
  exercised through the actual `check_encaps_key` / `check_decaps_key` /
  `check_decaps_inputs` interfaces (valid inputs accepted, tampered inputs
  rejected); ML-DSA sizes exact for all 3 sets; seed rebuilds the
  full private key; hedged (not deterministic) signing confirmed;
  truncated keys / wrong-length signatures refused.
- **Rotation drill (b, 55 checks):** ephemeral-key compromise converges
  in 3 gossip rounds (15 s); mixed-version window 75 s / 18 generated
  validations (82/90 peer-verifications accepted before convergence);
  forged manifest rejected 5/5; master-key revocation (seq 0xFFFFFFFF)
  accepted 5/5 and is permanent for a listed validator; structural
  admission rules (uint32 sequences, ephemeral proof of possession)
  enforced.
- **Compromise simulation (c, 13 checks):** leaked ML-KEM key recovers
  10/10 shared secrets; leaked keygen randomness `d` alone also recovers
  10/10; an unrelated key recovers 0/10 (the executable control for the
  public-key-only attacker); leaked ML-DSA seed forges 5/5
  signatures. Re-keying is sub-millisecond — propagation, not crypto, is
  the bottleneck.
- **Keystore checker (d, 15 checks):** 7/7 planted defects found in a
  synthetic dirty keystore; 0 defects on the clean fixture; 6/6 regression
  cases pass (scan-root permissions, section-based config secrets,
  directory symlinks, missing scan root, public-key false positive, 0700
  secret files).
- **postfiatd findings:** no post-quantum key usage in `src/`; validator
  secrets are plaintext in the config file with no permission check on
  load; seed-configured validators cannot rotate (5 manual peer updates
  vs 0 for manifest validators).

## Contents

- `assessment-report.md` — the full assessment (lifecycle model, timed
  compromise-response playbook, mixed-version validator-set design,
  decision memo, not-verified section).
- `claim-evidence-index.md` — every claim mapped to a script + unedited
  log line (or pinned primary source), with one direct permalink per row.
- `fresh-clone-repro.md` — exact commands to reproduce all 206 checks
  from a clean checkout, no credentials.
- `scripts/` — (a) `a_keygen_audit.py`, (b) `b_rotation_drill.py`,
  (c) `c_compromise_sim.py`, (d) `d_keystore_checker.py`, plus
  `mlkem.py` (clean-room FIPS 203, stdlib only), `inspect_postfiatd.sh`
  (reproduces the §7 inspection transcript against a pinned checkout),
  and `run_all.sh`.
  Unedited logs in `scripts/outputs/` (the per-script logs are regenerated
  fresh by every `run_all.sh` run; the shipped copies are reference
  outputs from the last full run).
- `index.html` — the headline numbers as a static page.

## Reproduce

```sh
python3 -m pip install pycryptodome==4.3.0 liboqs-python==0.16.0.2
python3 -c "import oqs; print('liboqs', oqs.oqs_version())"
cd scripts
sh run_all.sh --require-liboqs
```

`pip install liboqs-python` installs only the Python wrapper — the native
liboqs 0.16.0 is resolved at the first `import oqs` (see
`fresh-clone-repro.md` §4 for the provisioning details).

All keys in the scripts are TEST keys from fixed, published seeds — never
real validator keys. No credentials, no network, no live node needed.
