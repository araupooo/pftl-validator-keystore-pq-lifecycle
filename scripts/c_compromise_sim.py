#!/usr/bin/env python3
"""(c) Compromise simulation — leaked-key blast radius, re-keying, revocation
propagation. All keys are TEST keys from fixed, published seeds.

What this measures [FAKTA: counts in this log]:
  1. ML-KEM-768 (clean-room mlkem.py, FIPS 203): with a LEAKED decapsulation
     key, 10/10 fresh ciphertexts' shared secrets are recovered; with an
     UNRELATED decapsulation key (the executable control for the
     public-key-only attacker, who has no dk to run at all), 0/10 are
     recovered (implicit rejection returns a different K'); with only the
     leaked key-generation randomness d, the attacker regenerates the key
     pair and recovers 10/10 shared secrets for valid ciphertexts (z is
     not on the success path of decapsulation).
  2. ML-DSA-65 (PyCryptodome 4.3.0, FIPS 204): with a LEAKED seed, the
     attacker rebuilds the full private key and 5/5 forged signatures
     verify against the original public key; with only the public key,
     this API refuses to sign (no private key) — an API refusal, not a
     general impossibility proof.
  3. Re-keying wall-clock (informational only, never gated): local key
     generation times for ML-KEM-768 and ML-DSA-65.
  4. Revocation-propagation MODEL [ESTIMASI]: deterministic gossip-doubling
     table (rounds to inform N peers at fanout f, round = 5 s). A model,
     not a live-network measurement.

Cited, not re-measured: the delta pack's Sec. 5 compromise cases
(wolfSSL static-key oracle, KyberSlash timing recovery,
RUSTSEC-2026-0585 missing input checks) — see the report for the
numbers; this script measures only the lab blast radius above.

Usage: python3 c_compromise_sim.py [--require-liboqs]
Exit 0 iff every simulation check passes. Deterministic counts; timings
are reported, never gated.
"""
import hashlib
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

REQUIRE_LIBOQS = "--require-liboqs" in sys.argv
PASS = 0
FAIL = 0


def check(name, ok, detail=""):
    global PASS, FAIL
    if ok:
        PASS += 1
        print("PASS  %s %s" % (name, detail))
    else:
        FAIL += 1
        print("FAIL  %s %s" % (name, detail))
    return ok


def sha(b):
    return hashlib.sha256(b).hexdigest()


def test_seed(label):
    return hashlib.sha256(("keystore-audit:" + label).encode()).digest()


print("c_compromise_sim: leaked-key blast radius + re-keying + revocation model")
print("test keys only: all seeds are SHA-256 of fixed public labels")

# ------------------------------------------------- 1. ML-KEM blast radius
print("== 1. ML-KEM-768 blast radius (FIPS 203, clean-room mlkem.py) ==")
from mlkem import MLKEM  # noqa: E402

kem = MLKEM(768)
d = test_seed("compromise-mlkem-d")
z = test_seed("compromise-mlkem-z")
ek, dk = kem.keygen_internal(d, z)
print("INFO  victim test ek sha256 %s" % sha(ek))
cts, keys = [], []
for i in range(10):
    m = test_seed("compromise-mlkem-m:%d" % i)
    K, c = kem.encaps_internal(ek, m)
    cts.append(c)
    keys.append(K)

# Attacker A: full leaked dk.
rec_a = sum(1 for c, K in zip(cts, keys) if kem.decaps_internal(dk, c) == K)
check("leaked dk recovers shared secrets", rec_a == 10, "%d/10 recovered" % rec_a)
# Attacker B: an UNRELATED decapsulation key (the executable control for
# "public key only"). An attacker with only the public key has no dk at
# all and cannot run decapsulation; the wrong-key test is stronger in one
# direction: even WITH a validly-formed but unrelated dk, implicit
# rejection must return a different K' for every ciphertext.
d_wrong = test_seed("compromise-mlkem-d-wrong")
_, dk_wrong = kem.keygen_internal(d_wrong, z)
rec_b = sum(1 for c, K in zip(cts, keys) if kem.decaps_internal(dk_wrong, c) == K)
check("wrong-key decapsulation recovers nothing", rec_b == 0, "%d/10 recovered" % rec_b)
# Attacker C: only the leaked key-generation randomness d. d regenerates
# dkPKE and ek; H(ek) is recomputable from the public ek; z is NOT on the
# decapsulation success path, so valid ciphertexts still yield K.
ek_c, dk_pke_c = kem._kpke_keygen(d)
from mlkem import H  # noqa: E402
dk_c = dk_pke_c + ek + H(ek) + test_seed("compromise-mlkem-z-attacker-guess")
rec_c = sum(1 for c, K in zip(cts, keys) if kem.decaps_internal(dk_c, c) == K)
check("leaked d alone recovers valid-ciphertext secrets", rec_c == 10,
      "%d/10 recovered (z is not on the success path)" % rec_c)
check("attacker dkPKE from leaked d matches victim", dk_pke_c == dk[:384 * 3],
      "dkPKE identical")
print("INFO  blast radius of a leaked ML-KEM static key: EVERY shared secret")
print("INFO  ever encapsulated under it (past and future), until re-keying")

# ------------------------------------------------- 2. ML-DSA blast radius
print("== 2. ML-DSA-65 blast radius (FIPS 204, PyCryptodome 4.3.0) ==")
from Crypto.PublicKey import MLDSA  # noqa: E402
from Crypto.Signature import mldsa  # noqa: E402

seed = test_seed("compromise-mldsa-seed")
key = MLDSA.construct(param_set=MLDSA.ML_DSA_65, seed=seed)
print("INFO  victim test pk sha256 %s" % sha(key.pk))
# Attacker with the leaked seed rebuilds the full private key (FIPS 204
# Sec. 3.6.3: the seed shall be treated with the same safeguards as a
# private key).
attacker = MLDSA.construct(param_set=MLDSA.ML_DSA_65, seed=seed)
check("leaked seed rebuilds identical sk", attacker.sk == key.sk, "sk identical")
forged_ok = 0
for i in range(5):
    msg = b"forged validation %d" % i
    sig = mldsa.new(attacker).sign(msg)
    try:
        mldsa.new(key.public_key()).verify(msg, sig)
        forged_ok += 1
    except ValueError:
        pass
check("leaked seed forges verifiable signatures", forged_ok == 5,
      "%d/5 forged signatures verify against the victim pk" % forged_ok)
# Attacker with only the public key cannot sign through this API: the
# library refuses a public-only key. That is an API refusal, not a
# general impossibility proof — it shows this implementation has no
# signing path without the private key.
pub_only = MLDSA.construct(param_set=MLDSA.ML_DSA_65, pk=key.pk)
try:
    mldsa.new(pub_only).sign(b"attempt")
    check("public-only key cannot sign (API refusal)", False, "signing succeeded?!")
except (ValueError, AttributeError, TypeError):
    check("public-only key cannot sign (API refusal)", True, "API refused (no private key)")
print("INFO  blast radius of a leaked ML-DSA seed: the attacker IS the validator")
print("INFO  until the manifest sequence moves (see script (b), drill 4)")

# ------------------------------------------------- 3. re-keying wall-clock
print("== 3. re-keying wall-clock (informational, never gated) ==")
try:
    import oqs  # noqa: E402
    have_oqs = True
except ImportError:
    have_oqs = False
if not have_oqs and REQUIRE_LIBOQS:
    check("liboqs available for re-keying timing", False, "not importable")
if have_oqs:
    t0 = time.perf_counter()
    for _ in range(5):
        with oqs.KeyEncapsulation("ML-KEM-768") as k:
            k.generate_keypair()
    dt_kem = (time.perf_counter() - t0) / 5 * 1000
    t0 = time.perf_counter()
    for _ in range(5):
        with oqs.Signature("ML-DSA-65") as s:
            s.generate_keypair()
    dt_dsa = (time.perf_counter() - t0) / 5 * 1000
    print("INFO  liboqs ML-KEM-768 keygen mean %.2f ms (n=5)" % dt_kem)
    print("INFO  liboqs ML-DSA-65 keygen mean %.2f ms (n=5)" % dt_dsa)
    check("re-keying keygen completes", dt_kem > 0 and dt_dsa > 0,
          "both keygens returned in finite time")
else:
    t0 = time.perf_counter()
    kem2 = MLKEM(768)
    kem2.keygen_internal(test_seed("timing-d"), test_seed("timing-z"))
    dt_kem = (time.perf_counter() - t0) * 1000
    t0 = time.perf_counter()
    for _ in range(5):
        MLDSA.generate(param_set=MLDSA.ML_DSA_65)
    dt_dsa = (time.perf_counter() - t0) / 5 * 1000
    print("INFO  clean-room ML-KEM-768 keygen %.2f ms (n=1, pure Python)" % dt_kem)
    print("INFO  PyCryptodome ML-DSA-65 keygen mean %.2f ms (n=5)" % dt_dsa)
    check("re-keying keygen completes", dt_kem > 0 and dt_dsa > 0,
          "both keygens returned in finite time")
print("NOTE  local keygen is milliseconds; the compromise-response bottleneck")
print("NOTE  is gossip propagation + operator action, not cryptography (see Sec. 4)")

# --------------------------------------- 4. revocation-propagation model
print("== 4. revocation-propagation model [ESTIMASI] ==")


def rounds_to_inform(n, fanout):
    informed, rounds = 1, 0
    while informed < n:
        informed = min(n, informed * fanout)
        rounds += 1
    return rounds


print("INFO  model: deterministic doubling, round = 5 s, one originator")
print("INFO  peers | fanout 2 rounds | fanout 2 seconds | fanout 3 rounds | fanout 3 seconds")
for n in (5, 21, 50, 100, 200):
    r2, r3 = rounds_to_inform(n, 2), rounds_to_inform(n, 3)
    print("INFO  %5d | %15d | %16d | %15d | %16d" % (n, r2, r2 * 5, r3, r3 * 5))
check("model arithmetic N=5 fanout 2", rounds_to_inform(5, 2) == 3, "3 rounds = 15 s")
check("model arithmetic N=21 fanout 2", rounds_to_inform(21, 2) == 5, "5 rounds = 25 s")
check("model arithmetic N=100 fanout 2", rounds_to_inform(100, 2) == 7, "7 rounds = 35 s")
check("model arithmetic N=100 fanout 3", rounds_to_inform(100, 3) == 5, "5 rounds = 25 s")
check("model arithmetic N=200 fanout 2", rounds_to_inform(200, 2) == 8, "8 rounds = 40 s")
print("NOTE  this is a MODEL of gossip propagation, not a live-network")
print("NOTE  measurement; a real network adds churn, partitions, and the")
print("NOTE  untrusted-capacity rule (see report Sec. 10.2)")

print("c_compromise_sim: %d passed, %d failed" % (PASS, FAIL))
print("RESULT: %s" % ("PASS" if FAIL == 0 else "FAIL"))
sys.exit(0 if FAIL == 0 else 1)
