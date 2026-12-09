#!/usr/bin/env python3
"""Clean-room ML-KEM implementation from FIPS 203 (NIST, 13 Aug 2024).

Written directly from the algorithm pseudocode in FIPS 203:
  - Aux functions: FIPS 203 section 4.1, eq. 4.3-4.5
    PRF_eta(s,b) := SHAKE256(s||b, 8*64*eta); H := SHA3-256;
    J := SHAKE256(., 8*32); G := SHA3-512; XOF := SHAKE128.
  - ByteEncode / ByteDecode: Algorithm 5 / Algorithm 6.
  - Compress / Decompress: section 4.2.1, eq. 4.7 / 4.8 (exact integer rounding,
    no floating point).
  - SampleNTT: Algorithm 7.  SamplePolyCBD: Algorithm 8.
  - NTT / NTT^-1: Algorithm 9 / Algorithm 10 (zeta = 17^BitRev7(i) mod q).
  - MultiplyNTTs / BaseCaseMultiply: Algorithm 11 / Algorithm 12.
  - K-PKE.KeyGen / Encrypt / Decrypt: Algorithms 13 / 14 / 15.
  - ML-KEM.KeyGen_internal / Encaps_internal / Decaps_internal:
    Algorithms 16 / 17 / 18.
  - Input checks: FIPS 203 section 7.2 (encapsulation key) and 7.3
    (decapsulation key and ciphertext).

Standard library only (hashlib). No third-party code, no copied
implementation: every step follows the FIPS 203 pseudocode above.

Parameter sets (FIPS 203 section 8, Table 2): n = 256, q = 3329 for all.
  ML-KEM-512:  k=2, eta1=3, eta2=2, du=10, dv=4
  ML-KEM-768:  k=3, eta1=2, eta2=2, du=10, dv=4
  ML-KEM-1024: k=4, eta1=2, eta2=2, du=11, dv=5
Sizes (FIPS 203 section 8, Table 3):
  ek = 384k+32, dk = 768k+96, ct = 32(du*k+dv), K = 32 bytes.

Usage as a library: import mlkem; MLKEM(768).keygen_internal(d, z),
.encaps_internal(ek, m), .decaps_internal(dk, c).
"""
import hashlib

Q = 3329
N = 256
ZETA = 17  # primitive 256th root of unity mod q (FIPS 203 section 4.3)

PARAMS = {
    512: {"k": 2, "eta1": 3, "eta2": 2, "du": 10, "dv": 4},
    768: {"k": 3, "eta1": 2, "eta2": 2, "du": 10, "dv": 4},
    1024: {"k": 4, "eta1": 2, "eta2": 2, "du": 11, "dv": 5},
}


def bitrev7(i):
    """Bit reversal of a seven-bit integer (FIPS 203 section 2.4.8)."""
    r = 0
    for _ in range(7):
        r = (r << 1) | (i & 1)
        i >>= 1
    return r


# zeta[i] = 17^BitRev7(i) mod q, i = 0..127 (FIPS 203 Appendix A;
# the errata spreadsheet notes the table also includes the i=0 value 1).
ZETAS = [pow(ZETA, bitrev7(i), Q) for i in range(128)]
# gamma[i] = 17^(2*BitRev7(i)+1) mod q, used by MultiplyNTTs (Alg. 11).
GAMMAS = [pow(ZETA, 2 * bitrev7(i) + 1, Q) for i in range(128)]


# ---------------------------------------------------------------------------
# Auxiliary functions (FIPS 203 section 4.1)
# ---------------------------------------------------------------------------

def _shake128(data, nbytes):
    return hashlib.shake_128(data).digest(nbytes)


def _shake256(data, nbytes):
    return hashlib.shake_256(data).digest(nbytes)


def G(data):
    """G(c) := SHA3-512(c), 64 bytes (FIPS 203 eq. 4.5)."""
    return hashlib.sha3_512(data).digest()


def H(data):
    """H(s) := SHA3-256(s) (FIPS 203 eq. 4.4)."""
    return hashlib.sha3_256(data).digest()


def J(data):
    """J(s) := SHAKE256(s, 8*32), 32 bytes (FIPS 203 eq. 4.4)."""
    return _shake256(data, 32)


def PRF(eta, s, b):
    """PRF_eta(s, b) := SHAKE256(s||b, 8*64*eta) (FIPS 203 eq. 4.3)."""
    return _shake256(s + bytes([b]), 64 * eta)


# ---------------------------------------------------------------------------
# Conversion and compression (FIPS 203 section 4.2.1)
# ---------------------------------------------------------------------------

def bits_to_bytes(bits):
    out = bytearray(len(bits) // 8)
    for i, bit in enumerate(bits):
        out[i // 8] |= bit << (i % 8)
    return bytes(out)


def bytes_to_bits(data):
    bits = []
    for byte in data:
        for j in range(8):
            bits.append((byte >> j) & 1)
    return bits


def byte_encode(d, f):
    """Algorithm 5. f: 256 integers mod 2^d (d < 12) or mod q (d == 12)."""
    bits = [0] * (256 * d)
    for i, a in enumerate(f):
        for j in range(d):
            bits[i * d + j] = a & 1
            a >>= 1
    return bits_to_bytes(bits)


def byte_decode(d, data):
    """Algorithm 6. Returns 256 integers mod 2^d (d < 12) or mod q (d == 12)."""
    m = Q if d == 12 else (1 << d)
    bits = bytes_to_bits(data)
    f = []
    for i in range(256):
        v = 0
        for j in range(d):
            v |= bits[i * d + j] << j
        f.append(v % m)
    return f


def compress(d, x):
    """Compress_d(x) = round((2^d / q) * x) mod 2^d (eq. 4.7), exact integers."""
    return ((x << (d + 1)) + Q) // (2 * Q) % (1 << d)


def decompress(d, y):
    """Decompress_d(y) = round((q / 2^d) * y) (eq. 4.8), exact integers."""
    return (Q * y + (1 << (d - 1))) >> d


# ---------------------------------------------------------------------------
# Sampling (FIPS 203 section 4.2.2)
# ---------------------------------------------------------------------------

def sample_ntt(seed34):
    """Algorithm 7. seed34: 34 bytes (32-byte seed + two index bytes).

    NOTE: hashlib SHAKE digest(n) always returns the stream from the
    start, so the whole squeeze must be one digest() call, sliced below.
    """
    # Expected consumption: 3 bytes per ~1.63 accepted coefficients
    # (acceptance 3329/4096 each); 2048 bytes is ample for 256 outputs.
    stream = hashlib.shake_128(seed34).digest(2048)
    a = []
    pos = 0
    while len(a) < 256:
        c = stream[pos:pos + 3]
        pos += 3
        d1 = c[0] + 256 * (c[1] % 16)
        d2 = (c[1] // 16) + 16 * c[2]
        if d1 < Q:
            a.append(d1)
        if d2 < Q and len(a) < 256:
            a.append(d2)
    return a


def sample_poly_cbd(eta, data):
    """Algorithm 8. data: 64*eta bytes."""
    bits = bytes_to_bits(data)
    f = []
    for i in range(256):
        x = sum(bits[2 * i * eta + j] for j in range(eta))
        y = sum(bits[2 * i * eta + eta + j] for j in range(eta))
        f.append((x - y) % Q)
    return f


# ---------------------------------------------------------------------------
# NTT (FIPS 203 section 4.3, Algorithms 9-12)
# ---------------------------------------------------------------------------

def ntt(f):
    """Algorithm 9."""
    f = list(f)
    i = 1
    length = 128
    while length >= 2:
        for start in range(0, 256, 2 * length):
            zeta = pow(ZETA, bitrev7(i), Q)
            i += 1
            for j in range(start, start + length):
                t = zeta * f[j + length] % Q
                f[j + length] = (f[j] - t) % Q
                f[j] = (f[j] + t) % Q
        length //= 2
    return f


def ntt_inv(f):
    """Algorithm 10."""
    f = list(f)
    i = 127
    length = 2
    while length <= 128:
        for start in range(0, 256, 2 * length):
            zeta = pow(ZETA, bitrev7(i), Q)
            i -= 1
            for j in range(start, start + length):
                t = f[j]
                f[j] = (t + f[j + length]) % Q
                f[j + length] = zeta * (f[j + length] - t) % Q
        length *= 2
    inv128 = 3303  # 128^-1 mod q
    return [x * inv128 % Q for x in f]


def base_case_multiply(a0, a1, b0, b1, gamma):
    """Algorithm 12."""
    c0 = (a0 * b0 + a1 * b1 * gamma) % Q
    c1 = (a0 * b1 + a1 * b0) % Q
    return c0, c1


def multiply_ntts(f, g):
    """Algorithm 11."""
    h = [0] * 256
    for i in range(128):
        h[2 * i], h[2 * i + 1] = base_case_multiply(
            f[2 * i], f[2 * i + 1], g[2 * i], g[2 * i + 1], GAMMAS[i])
    return h


def _mat_vec_mul_ntt(A, v):
    """Matrix-vector product in the NTT domain: (A o v)[i] = sum_j A[i][j] * v[j]."""
    out = []
    for i in range(len(A)):
        acc = [0] * 256
        for j in range(len(v)):
            prod = multiply_ntts(A[i][j], v[j])
            acc = [(a + b) % Q for a, b in zip(acc, prod)]
        out.append(acc)
    return out


def _vec_dot_ntt(a, b):
    """Dot product in the NTT domain: sum_i a[i] * b[i]."""
    acc = [0] * 256
    for i in range(len(a)):
        prod = multiply_ntts(a[i], b[i])
        acc = [(x + y) % Q for x, y in zip(acc, prod)]
    return acc


# ---------------------------------------------------------------------------
# K-PKE (FIPS 203 section 5, Algorithms 13-15)
# ---------------------------------------------------------------------------

class MLKEM:
    def __init__(self, param):
        assert param in PARAMS
        self.param = param
        self.p = PARAMS[param]
        self.k = self.p["k"]
        self.eta1 = self.p["eta1"]
        self.eta2 = self.p["eta2"]
        self.du = self.p["du"]
        self.dv = self.p["dv"]
        self.ek_len = 384 * self.k + 32
        self.dk_len = 768 * self.k + 96
        self.ct_len = 32 * (self.du * self.k + self.dv)

    # -- K-PKE.KeyGen (Algorithm 13) -------------------------------------
    def _kpke_keygen(self, d):
        g = G(d + bytes([self.k]))
        rho, sigma = g[:32], g[32:]
        A = [[sample_ntt(rho + bytes([j, i]))
              for j in range(self.k)] for i in range(self.k)]
        n_ctr = 0
        s = []
        for _ in range(self.k):
            s.append(sample_poly_cbd(self.eta1, PRF(self.eta1, sigma, n_ctr)))
            n_ctr += 1
        e = []
        for _ in range(self.k):
            e.append(sample_poly_cbd(self.eta1, PRF(self.eta1, sigma, n_ctr)))
            n_ctr += 1
        s_hat = [ntt(poly) for poly in s]
        e_hat = [ntt(poly) for poly in e]
        t_hat = _mat_vec_mul_ntt(A, s_hat)
        t_hat = [[(a + b) % Q for a, b in zip(t, eh)]
                 for t, eh in zip(t_hat, e_hat)]
        ek_pke = b"".join(byte_encode(12, t) for t in t_hat) + rho
        dk_pke = b"".join(byte_encode(12, s) for s in s_hat)
        return ek_pke, dk_pke

    # -- K-PKE.Encrypt (Algorithm 14) ------------------------------------
    def _kpke_encrypt(self, ek_pke, m, r):
        t_hat = [byte_decode(12, ek_pke[i * 384:(i + 1) * 384])
                 for i in range(self.k)]
        rho = ek_pke[384 * self.k:384 * self.k + 32]
        A = [[sample_ntt(rho + bytes([j, i]))
              for j in range(self.k)] for i in range(self.k)]
        n_ctr = 0
        y = []
        for _ in range(self.k):
            y.append(sample_poly_cbd(self.eta1, PRF(self.eta1, r, n_ctr)))
            n_ctr += 1
        e1 = []
        for _ in range(self.k):
            e1.append(sample_poly_cbd(self.eta2, PRF(self.eta2, r, n_ctr)))
            n_ctr += 1
        e2 = sample_poly_cbd(self.eta2, PRF(self.eta2, r, n_ctr))
        y_hat = [ntt(poly) for poly in y]
        # u = NTT^-1(A^T o y_hat) + e1
        At = [[A[j][i] for j in range(self.k)] for i in range(self.k)]
        u = [ntt_inv(poly) for poly in _mat_vec_mul_ntt(At, y_hat)]
        u = [[(a + b) % Q for a, b in zip(uu, ee)] for uu, ee in zip(u, e1)]
        # mu = Decompress_1(ByteDecode_1(m)); v = NTT^-1(t_hat^T o y_hat)+e2+mu
        mu = [decompress(1, x) for x in byte_decode(1, m)]
        v = ntt_inv(_vec_dot_ntt(t_hat, y_hat))
        v = [(a + b + c) % Q for a, b, c in zip(v, e2, mu)]
        c1 = b"".join(byte_encode(self.du, [compress(self.du, x) for x in poly])
                      for poly in u)
        c2 = byte_encode(self.dv, [compress(self.dv, x) for x in v])
        return c1 + c2

    # -- K-PKE.Decrypt (Algorithm 15) ------------------------------------
    def _kpke_decrypt(self, dk_pke, c):
        c1 = c[:32 * self.du * self.k]
        c2 = c[32 * self.du * self.k:]
        u = [[decompress(self.du, x) for x in
              byte_decode(self.du, c1[i * 32 * self.du:(i + 1) * 32 * self.du])]
             for i in range(self.k)]
        v = [decompress(self.dv, x) for x in byte_decode(self.dv, c2)]
        s_hat = [byte_decode(12, dk_pke[i * 384:(i + 1) * 384])
                 for i in range(self.k)]
        u_hat = [ntt(poly) for poly in u]
        w = ntt_inv(_vec_dot_ntt(s_hat, u_hat))
        w = [(a - b) % Q for a, b in zip(v, w)]
        # NOTE (FIPS 203 errata, Planning Note 17 Nov 2025): Alg. 15 line 7
        # comment reads "decode plaintext m from polynomial v" but v is not
        # used; the plaintext is decoded from w. The computation is unchanged.
        return byte_encode(1, [compress(1, x) for x in w])

    # -- ML-KEM internal algorithms (FIPS 203 section 6) ------------------
    def keygen_internal(self, d, z):
        """Algorithm 16. d, z: 32 bytes each. Returns (ek, dk)."""
        ek_pke, dk_pke = self._kpke_keygen(d)
        ek = ek_pke
        dk = dk_pke + ek + H(ek) + z
        return ek, dk

    def encaps_internal(self, ek, m):
        """Algorithm 17. ek: encapsulation key; m: 32 bytes. Returns (K, c)."""
        g = G(m + H(ek))
        K, r = g[:32], g[32:]
        c = self._kpke_encrypt(ek, m, r)
        return K, c

    def decaps_internal(self, dk, c):
        """Algorithm 18. Returns K' (32 bytes)."""
        k = self.k
        dk_pke = dk[:384 * k]
        ek_pke = dk[384 * k:768 * k + 32]
        h = dk[768 * k + 32:768 * k + 64]
        z = dk[768 * k + 64:768 * k + 96]
        m_prime = self._kpke_decrypt(dk_pke, c)
        g = G(m_prime + h)
        K_prime, r_prime = g[:32], g[32:]
        K_bar = J(z + c)
        c_prime = self._kpke_encrypt(ek_pke, m_prime, r_prime)
        if c != c_prime:
            K_prime = K_bar
        return K_prime

    def rejection_key(self, dk, c):
        """K-bar = J(z||c) for a given dk and ciphertext (test-only helper)."""
        z = dk[768 * self.k + 64:768 * self.k + 96]
        return J(z + c)

    # -- Input checks (FIPS 203 sections 7.2 and 7.3) ---------------------
    def check_encaps_key(self, ek):
        """Section 7.2: type check + modulus check. Returns (ok, reason)."""
        if len(ek) != self.ek_len:
            return False, "type check: ek length %d != %d" % (len(ek), self.ek_len)
        test = b"".join(byte_encode(12, byte_decode(12, ek[i * 384:(i + 1) * 384]))
                       for i in range(self.k))
        if test != ek[:384 * self.k]:
            return False, "modulus check: ByteEncode12(ByteDecode12(ek)) != ek"
        return True, "ok"

    def check_decaps_key(self, dk):
        """Section 7.3 decapsulation-key part only: type check + hash check."""
        if len(dk) != self.dk_len:
            return False, "dk type check: length %d != %d" % (len(dk), self.dk_len)
        test = H(dk[384 * self.k:768 * self.k + 32])
        if test != dk[768 * self.k + 32:768 * self.k + 64]:
            return False, "hash check: H(dk[384k:768k+32]) != stored H(ek)"
        return True, "ok"

    def check_decaps_inputs(self, dk, c):
        """Section 7.3: ct type check, dk type check, dk hash check."""
        if len(c) != self.ct_len:
            return False, "ct type check: length %d != %d" % (len(c), self.ct_len)
        if len(dk) != self.dk_len:
            return False, "dk type check: length %d != %d" % (len(dk), self.dk_len)
        test = H(dk[384 * self.k:768 * self.k + 32])
        if test != dk[768 * self.k + 32:768 * self.k + 64]:
            return False, "hash check: H(dk[384k:768k+32]) != stored H(ek)"
        return True, "ok"
