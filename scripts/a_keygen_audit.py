#!/usr/bin/env python3
"""(a) Key-generation audit — ML-KEM (FIPS 203) and ML-DSA (FIPS 204).

What this measures [FAKTA where a log line backs it, ANALISIS where labelled]:
  1. Entropy interface: the OS CSPRNG yields fresh, distinct 32-byte values.
  2. ML-KEM keygen (clean-room mlkem.py, FIPS 203 Alg. 16): dk layout
     dkPKE || ek || H(ek) || z, exact lengths, H(ek) stored correctly,
     determinism from fixed test seeds, and the FIPS 203 Sec. 7.2 / 7.3
     input checks (ek modulus check, dk hash check, ct length check).
  3. ML-DSA keygen (PyCryptodome 4.3.0, FIPS 204 Alg. 6): exact pk/sk/sig
     sizes, seed determinism, seed -> key reconstruction, and the
     Sec. 3.6.2 length checks (truncated pk / wrong-length sig refused).
  4. liboqs cross-check (optional unless --require-liboqs): same sizes and
     encap/decap + sign/verify round-trips through liboqs 0.16.0.

All keys here are TEST keys from FIXED, published test seeds (SHA-256 of
fixed labels). They are not real validator keys and must never be used as
such. The audit checks the key-generation INTERFACE (freshness,
determinism, layout, input checks) — it cannot certify that a given
deployment's RBG is an approved RBG; that is a deployment claim, recorded
in the report's not-verified section.

Usage: python3 a_keygen_audit.py [--require-liboqs]
Exit 0 iff every check passes. Check OUTCOMES are deterministic: fixed
test seeds, exact counts, no timing gates. The VALUES vary run to run
where they must: the entropy draws in Sec. 1 are fresh OS randomness
(the check asserts distinctness, not values), and the hedged signatures
in Sec. 3 differ by design (the check asserts they differ).
"""
import hashlib
import os
import secrets
import sys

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
    """Fixed, published test seed — reproducible, never a real key."""
    return hashlib.sha256(("keystore-audit:" + label).encode()).digest()


print("a_keygen_audit: ML-KEM (FIPS 203) + ML-DSA (FIPS 204) key-generation audit")
print("test keys only: all seeds are SHA-256 of fixed public labels")

# ---------------------------------------------------------------- section 1
print("== 1. entropy interface ==")
draws = [os.urandom(32) for _ in range(16)]
check("urandom-16-distinct", len(set(draws)) == 16, "16 draws, %d distinct" % len(set(draws)))
check("urandom-32-bytes", all(len(d) == 32 for d in draws), "every draw 32 bytes")
sdraws = [secrets.token_bytes(32) for _ in range(16)]
check("secrets-16-distinct", len(set(sdraws)) == 16, "16 draws, %d distinct" % len(set(sdraws)))
print("NOTE  RBG certification (approved RBG, FIPS 203 Sec. 3.3 / FIPS 204 Sec. 3.6.1)")
print("NOTE  is a deployment claim and is NOT verified by this script (see report Sec. 10).")

# ---------------------------------------------------------------- section 2
print("== 2. ML-KEM keygen (FIPS 203 Alg. 16, clean-room mlkem.py) ==")
from mlkem import MLKEM, H, G, Q, byte_decode, byte_encode  # noqa: E402

KEM_SIZES = {512: (800, 1632, 768), 768: (1184, 2400, 1088),
             1024: (1568, 3168, 1568)}
for param, (ek_len, dk_len, ct_len) in KEM_SIZES.items():
    name = "ML-KEM-%d" % param
    kem = MLKEM(param)
    d = test_seed("mlkem-d:" + name)
    z = test_seed("mlkem-z:" + name)
    ek, dk = kem.keygen_internal(d, z)
    k = kem.k
    check("%s ek length" % name, len(ek) == ek_len, "%d == %d" % (len(ek), ek_len))
    check("%s dk length" % name, len(dk) == dk_len, "%d == %d" % (len(dk), dk_len))
    # dk layout: dkPKE (384k) || ek (384k+32) || H(ek) (32) || z (32)
    dk_pke, ek_in_dk, h_in_dk, z_in_dk = (
        dk[:384 * k], dk[384 * k:768 * k + 32],
        dk[768 * k + 32:768 * k + 64], dk[768 * k + 64:768 * k + 96])
    check("%s dk embeds ek" % name, ek_in_dk == ek, "dk[384k:768k+32] == ek")
    check("%s dk stores H(ek)" % name, h_in_dk == H(ek),
          "stored %s == computed %s" % (sha(h_in_dk), sha(H(ek))))
    check("%s dk stores z" % name, z_in_dk == z, "stored z == input z")
    # determinism from the same fixed seeds
    ek2, dk2 = kem.keygen_internal(d, z)
    check("%s seed determinism" % name, ek2 == ek and dk2 == dk,
          "sha256(ek) %s" % sha(ek))
    d_other = test_seed("mlkem-d-other:" + name)
    ek3, _ = kem.keygen_internal(d_other, z)
    check("%s distinct seeds distinct keys" % name, ek3 != ek, "ek differs")
    print("INFO  %s test ek sha256 %s" % (name, sha(ek)))
    print("INFO  %s test dk sha256 %s" % (name, sha(dk)))
    # FIPS 203 Sec. 7.2: ek modulus check — re-encode must reproduce the key.
    t_hat = [byte_decode(12, ek[i * 384:(i + 1) * 384]) for i in range(k)]
    reenc = b"".join(byte_encode(12, t) for t in t_hat)
    check("%s sec7.2 ek modulus check passes" % name, reenc == ek[:384 * k],
          "re-encoded t_hat == ek t-part")
    # Tampered ek: one coefficient set to q (3329, unreduced) must FAIL the check.
    bad = bytearray(ek)
    bad_t = byte_decode(12, bytes(bad[:384]))
    bad_t[0] = Q  # q is not a valid 12-bit coefficient value
    bad[:384] = byte_encode(12, bad_t)
    reenc_bad = b"".join(
        byte_encode(12, byte_decode(12, bytes(bad[i * 384:(i + 1) * 384])))
        for i in range(k))
    check("%s sec7.2 tampered ek detected" % name, reenc_bad != bytes(bad[:384 * k]),
          "unreduced coefficient q=3329 does not survive re-encode")
    # FIPS 203 Sec. 7.3: dk hash check.
    check("%s sec7.3 dk hash check passes" % name,
          H(dk[384 * k:768 * k + 32]) == h_in_dk, "H(ek-in-dk) == stored hash")
    dk_bad = bytearray(dk)
    dk_bad[768 * k + 32] ^= 0x01  # flip one bit of the stored H(ek)
    check("%s sec7.3 tampered dk hash detected" % name,
          H(bytes(dk_bad[384 * k:768 * k + 32])) != bytes(dk_bad[768 * k + 32:768 * k + 64]),
          "stored hash no longer matches H(ek)")
    # ct length check (Sec. 7.3): exact ct length only.
    m = test_seed("mlkem-m:" + name)
    K, c = kem.encaps_internal(ek, m)
    check("%s ct length" % name, len(c) == ct_len, "%d == %d" % (len(c), ct_len))
    check("%s ct length rule accepts valid ct" % name, len(c) == kem.ct_len, "len == ct_len")
    check("%s ct length rule rejects short ct" % name, len(c[:-1]) != kem.ct_len,
          "len %d != ct_len %d" % (len(c[:-1]), kem.ct_len))
    K2 = kem.decaps_internal(dk, c)
    check("%s encap/decap round-trip" % name, K == K2, "K == K'")
    # FIPS 203 Sec. 7.2/7.3 through the ACTUAL interfaces (mlkem.py).
    # The arithmetic checks above are independent re-derivations; the
    # headline claims rest on these interface calls. A build in which the
    # check functions always accept MUST fail here (tampered inputs).
    ok, _ = kem.check_encaps_key(ek)
    check("%s sec7.2 interface accepts valid ek" % name, ok, "check_encaps_key")
    ok, reason = kem.check_encaps_key(bytes(bad))
    check("%s sec7.2 interface rejects tampered ek" % name, not ok, reason)
    ok, _ = kem.check_decaps_key(dk)
    check("%s sec7.3 interface accepts valid dk" % name, ok, "check_decaps_key")
    ok, reason = kem.check_decaps_key(bytes(dk_bad))
    check("%s sec7.3 interface rejects tampered dk" % name, not ok, reason)
    ok, _ = kem.check_decaps_inputs(dk, c)
    check("%s sec7.3 interface accepts valid inputs" % name, ok,
          "check_decaps_inputs")
    ok, reason = kem.check_decaps_inputs(dk, c[:-1])
    check("%s sec7.3 interface rejects short ct" % name, not ok, reason)

# ---------------------------------------------------------------- section 3
print("== 3. ML-DSA keygen (FIPS 204 Alg. 6, PyCryptodome 4.3.0) ==")
from Crypto.PublicKey import MLDSA  # noqa: E402
from Crypto.Signature import mldsa  # noqa: E402

DSA_SIZES = {MLDSA.ML_DSA_44: (1312, 2560, 2420), MLDSA.ML_DSA_65: (1952, 4032, 3309),
             MLDSA.ML_DSA_87: (2592, 4896, 4627)}
for param, (pk_len, sk_len, sig_len) in DSA_SIZES.items():
    pname = param.value
    seed = test_seed("mldsa-seed:" + pname)
    key = MLDSA.construct(param_set=param, seed=seed)
    check("%s pk size" % pname, len(key.pk) == pk_len, "%d == %d" % (len(key.pk), pk_len))
    check("%s sk size" % pname, len(key.sk) == sk_len, "%d == %d" % (len(key.sk), sk_len))
    key2 = MLDSA.construct(param_set=param, seed=seed)
    check("%s seed determinism" % pname, key2.pk == key.pk and key2.sk == key.sk,
          "sha256(pk) %s" % sha(key.pk))
    seed_other = test_seed("mldsa-seed-other:" + pname)
    key3 = MLDSA.construct(param_set=param, seed=seed_other)
    check("%s distinct seeds distinct keys" % pname, key3.pk != key.pk, "pk differs")
    # seed -> sk reconstruction: the seed alone rebuilds the full private key
    # (FIPS 204 Sec. 3.6.3: the seed IS as sensitive as the private key).
    check("%s seed rebuilds sk" % pname, key2.sk == key.sk, "sk identical from seed alone")
    pub = MLDSA.construct(param_set=param, pk=key.pk)
    check("%s pk rebuilds public key" % pname, pub.pk == key.pk, "pk identical")
    print("INFO  %s test pk sha256 %s" % (pname, sha(key.pk)))
    print("INFO  %s test sk sha256 %s" % (pname, sha(key.sk)))
    msg = b"validator-keystore-audit: " + pname.encode()
    sig = mldsa.new(key).sign(msg)
    check("%s sig size" % pname, len(sig) == sig_len, "%d == %d" % (len(sig), sig_len))
    try:
        mldsa.new(pub).verify(msg, sig)
        check("%s sign/verify round-trip" % pname, True, "verify accepted")
    except ValueError as e:
        check("%s sign/verify round-trip" % pname, False, str(e)[:60])
    # Hedged vs deterministic (FIPS 204 Sec. 3.4): sign twice, compare.
    sig_b = mldsa.new(key).sign(msg)
    print("INFO  %s two signatures of one message identical: %s" % (pname, sig == sig_b))
    check("%s hedged signing (fresh randomness)" % pname, sig != sig_b,
          "two signatures differ -> hedged, not deterministic")
    # FIPS 204 Sec. 3.6.2 length checks.
    try:
        MLDSA.construct(param_set=param, pk=key.pk[:-1])
        check("%s truncated pk refused" % pname, False, "accepted a 1-byte-short pk")
    except ValueError:
        check("%s truncated pk refused" % pname, True, "ValueError")
    try:
        mldsa.new(pub).verify(msg, sig[:-1])
        check("%s wrong-length sig refused" % pname, False, "accepted a short signature")
    except ValueError:
        check("%s wrong-length sig refused" % pname, True, "ValueError")

# ---------------------------------------------------------------- section 4
print("== 4. liboqs cross-check ==")
try:
    import oqs  # noqa: E402
    have_oqs = True
except ImportError:
    have_oqs = False
if not have_oqs:
    if REQUIRE_LIBOQS:
        check("liboqs available", False, "liboqs-python not importable but --require-liboqs given")
    else:
        print("SKIP  liboqs cross-check (liboqs-python not installed)")
else:
    for name in ("ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"):
        with oqs.KeyEncapsulation(name) as kem:
            pk = kem.generate_keypair()
            ek_len, dk_len, ct_len = {"ML-KEM-%d" % p: v for p, v in KEM_SIZES.items()}[name]
            check("liboqs %s pk size" % name, len(pk) == ek_len, "%d == %d" % (len(pk), ek_len))
            check("liboqs %s secret-key size" % name,
                  len(kem.export_secret_key()) == dk_len,
                  "%d == %d" % (len(kem.export_secret_key()), dk_len))
            ct, ss = kem.encap_secret(pk)
            check("liboqs %s ct size" % name, len(ct) == ct_len, "%d == %d" % (len(ct), ct_len))
            ss2 = kem.decap_secret(ct)
            check("liboqs %s encap/decap round-trip" % name, ss == ss2, "shared secrets equal")
    for name, (pk_len, sk_len, sig_len) in (
            ("ML-DSA-44", DSA_SIZES[MLDSA.ML_DSA_44]),
            ("ML-DSA-65", DSA_SIZES[MLDSA.ML_DSA_65]),
            ("ML-DSA-87", DSA_SIZES[MLDSA.ML_DSA_87])):
        with oqs.Signature(name) as sig:
            pk = sig.generate_keypair()
            check("liboqs %s pk size" % name, len(pk) == pk_len, "%d == %d" % (len(pk), pk_len))
            check("liboqs %s secret-key size" % name,
                  len(sig.export_secret_key()) == sk_len,
                  "%d == %d" % (len(sig.export_secret_key()), sk_len))
            s = sig.sign(b"validator-keystore-audit: " + name.encode())
            check("liboqs %s sig size" % name, len(s) == sig_len, "%d == %d" % (len(s), sig_len))
            check("liboqs %s sign/verify round-trip" % name,
                  sig.verify(b"validator-keystore-audit: " + name.encode(), s, pk),
                  "verify returned True")

print("a_keygen_audit: %d passed, %d failed" % (PASS, FAIL))
print("RESULT: %s" % ("PASS" if FAIL == 0 else "FAIL"))
sys.exit(0 if FAIL == 0 else 1)
