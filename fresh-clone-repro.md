# Fresh-Clone Reproduction

Reproduce every result in this repository from a clean checkout, with no
credentials. Check OUTCOMES are deterministic (fixed seeds, exact counts,
never gated on timings); the VALUES vary run to run where they must: the
entropy draws in script (a) §1 are fresh OS randomness, the hedged
signatures in (a) §3 differ by design, the two informational
key-generation timings in script (c) vary with machine load, and the
temp-dir paths in script (d) are random per run.

## 1. Environment

- Ubuntu 24.04 (the CI runner) with Python 3.12. Other Linux/macOS
  machines with Python 3.12 work if native liboqs 0.16.0 can be
  provisioned (see §4).
- Network access IS needed twice: once for `pip install`, and once at the
  first `import oqs` — unless native liboqs is already provisioned (see
  §4). After that, no network is needed.
- No credentials, no accounts, no announcements.

## 2. Exact commands

```sh
git clone <repo-url>
cd <repo-dir>
python3 -m pip install pycryptodome==4.3.0 liboqs-python==0.16.0.2
python3 -c "import oqs; print('liboqs', oqs.oqs_version())"
cd scripts
sh run_all.sh --require-liboqs 2>&1 | tee outputs/run_all.log
```

The `import oqs` line is the native-liboqs warm-up: it resolves (or
auto-installs) the native library before the suite runs, so a
provisioning failure is diagnosed as its own step (see §4). It prints
`liboqs 0.16.0`.

Expected output (tail):

```
run_all: a_keygen_audit PASS
run_all: b_rotation_drill PASS
run_all: c_compromise_sim PASS
run_all: d_keystore_checker PASS
run_all: 4 passed, 0 failed
```

Expected per-section counts (from the shipped logs):

| Script | Checks passed | Checks failed |
|---|---|---|
| a_keygen_audit | 123 | 0 |
| b_rotation_drill | 55 | 0 |
| c_compromise_sim | 13 | 0 |
| d_keystore_checker | 15 | 0 |
| **Total** | **206** | **0** |

Verify the combined log directly:

```sh
grep -c '^PASS' outputs/run_all.log   # 206
grep -c '^FAIL' outputs/run_all.log   # 0
grep 'RESULT:' outputs/run_all.log    # RESULT: PASS (x4)
```

## 3. Running the scripts individually

```sh
cd scripts
python3 a_keygen_audit.py --require-liboqs   # 123 passed, 0 failed
python3 b_rotation_drill.py                  # 55 passed, 0 failed
python3 c_compromise_sim.py --require-liboqs # 13 passed, 0 failed
python3 d_keystore_checker.py                # 15 passed, 0 failed
```

Each script prints its unedited log to stdout; `run_all.sh` captures each
section's stdout FRESH into `scripts/outputs/<name>.log` (and prints it,
so the combined log holds everything). Running a script directly does NOT
write its log file — redirect stdout yourself if you want a copy. The
logs shipped in this repo are the reference outputs from the last full
run; re-running regenerates them with identical PASS/FAIL counts, except
the two informational timings in `c_compromise_sim.log` and the random
temp-dir paths in `d_keystore_checker.log`, which vary run to run and are
never gated. Never hand-edit a log: re-run instead.

## 4. What the scripts need

- `mlkem.py` — clean-room FIPS 203 implementation, standard library only
  (hashlib). No third-party code. SHA-256:
  `e84270ecd0cf04afbd2c2616a1720bbf022b7e0b52484b71e2b883cfe275571e`.
- PyCryptodome 4.3.0 — ML-DSA key generation, signing, verification.
- liboqs-python 0.16.0.2 — cross-check backend for script (a) and the
  re-keying timing in script (c). With `--require-liboqs`, a missing
  liboqs fails the run instead of skipping; without the flag, the
  liboqs sections are skipped with a `SKIP` line and the rest still runs.
- Native liboqs 0.16.0 — REQUIRED by the first `import oqs`, and NOT
  provided by `pip install liboqs-python`: the wheel on PyPI
  (`liboqs_python-0.16.0.2-py3-none-any.whl`) is pure Python. At import
  time liboqs-python loads the native library via `_load_shared_obj`,
  which tries, in order: (1) system library locations found by
  `ctypes.util.find_library("oqs")` / `find_library("liboqs")`; (2) the
  install prefix's `lib` / `lib64` directories. The install prefix is
  `OQS_INSTALL_PATH` when set — an explicit value REPLACES the
  `$HOME/_oqs` default, it does not fall through to it — otherwise
  `$HOME/_oqs`. If no loadable library is found, liboqs-python
  AUTO-INSTALLS liboqs 0.16.0 from source: `git clone
  --depth 1 --branch=0.16.0 https://github.com/open-quantum-safe/liboqs`
  + CMake build + install into that same prefix. That takes several
  minutes and needs network access, git, cmake, and a compiler — the CI
  runner (ubuntu-24.04) has all of them, which is why CI works; a minimal
  machine without them will fail at the first `import oqs`.
  To pre-provision instead of auto-installing, build liboqs 0.16.0 from
  its release tarball and set `OQS_INSTALL_PATH` to the install prefix
  before running anything. (This repository itself never clones a
  third-party repo; the auto-install above is liboqs-python's own
  first-import behaviour, documented here so it is not a surprise.)
- No network, no credentials, no live postfiatd node after provisioning.
  The postfiatd findings (report §7, findings G1–G5) are source-code
  inspections of the pinned checkout
  `24c5487d9bfc99171380960e4eeb1543a724cfae`; re-verify them with
  `sh scripts/inspect_postfiatd.sh /path/to/postfiatd-checkout` (it
  refuses any other commit) — the committed output is
  `scripts/outputs/inspection-transcript.log`, and the file:line
  citations are in `claim-evidence-index.md` §5.
- CI path note: the commands above were verified in a neutral local copy
  (fresh venv + fresh `pip install`, 4/4 PASS, 206 checks) against a
  pre-built `$HOME/_oqs`. CI for THIS repository has not run yet (the
  repository does not exist until publish); the CI workflow
  (`.github/workflows/ci.yml`) runs the same commands on ubuntu-24.04
  with the same warm-up step, where the auto-install provisions liboqs.

## 5. The keystore checker on a real keystore

```sh
cd scripts
python3 d_keystore_checker.py --scan /path/to/keystore
```

This prints the defect list for that directory (report only; it never
gates the audit). Run it against a COPY first: the checker only reads,
but a keystore directory is exactly the place where a mistake hurts.
Never point it at a directory holding real secrets you are not authorised
to inspect.

## 6. Pinned primary sources

- FIPS 203 (ML-KEM, 13 Aug 2024):
  SHA-256 `fe1f12f32a7e44ec9fdebbf400cda843a40b506dee676725234dc6f7923b6cac`
- FIPS 204 (ML-DSA, 13 Aug 2024, minor corrections 22 Aug 2024):
  SHA-256 `57239b9f84c03227eda3ca0991204dc7764c79af9ce2e6824eda774918d46b6b`
  (fetched from https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf,
  9 Dec 2026, HTTP 200, 3,291,746 bytes; title verified in the PDF
  metadata as "Module-Lattice-Based Digital Signature Standard", NIST).
