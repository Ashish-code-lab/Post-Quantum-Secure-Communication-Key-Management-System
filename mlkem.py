"""
mlkem.py - Pure-Python ML-KEM (FIPS 203), written for clarity, not speed.

Follows the FIPS 203 algorithms step by step, so it is easy to read next to
the standard. It is NOT constant-time and NOT side-channel protected; use it
for learning and prototyping. For real deployments use mlkem-native
(e.g. through liboqs-python, see kem.py).

Parameter sets: ML_KEM_512, ML_KEM_768 (default), ML_KEM_1024.
"""

import hashlib
import hmac
import os

Q = 3329
N = 256

# name: (k, eta1, eta2, du, dv)
PARAMS = {
    "ML-KEM-512": (2, 3, 2, 10, 4),
    "ML-KEM-768": (3, 2, 2, 10, 4),
    "ML-KEM-1024": (4, 2, 2, 11, 5),
}


# ---------------------------------------------------------------------------
# Hash functions (FIPS 203, section 4.1)
# ---------------------------------------------------------------------------
def H(s: bytes) -> bytes:
    return hashlib.sha3_256(s).digest()


def J(s: bytes) -> bytes:
    return hashlib.shake_256(s).digest(32)


def G(s: bytes):
    out = hashlib.sha3_512(s).digest()
    return out[:32], out[32:]


def PRF(eta: int, s: bytes, b: int) -> bytes:
    return hashlib.shake_256(s + bytes([b])).digest(64 * eta)


# ---------------------------------------------------------------------------
# Encoding / compression (section 4.2.1)
# ---------------------------------------------------------------------------
def byte_encode(f, d: int) -> bytes:
    bits = 0
    nbits = 0
    out = bytearray()
    for a in f:
        bits |= (a & ((1 << d) - 1)) << nbits
        nbits += d
        while nbits >= 8:
            out.append(bits & 0xFF)
            bits >>= 8
            nbits -= 8
    return bytes(out)


def byte_decode(b: bytes, d: int):
    m = Q if d == 12 else (1 << d)
    x = int.from_bytes(b, "little")
    mask = (1 << d) - 1
    return [((x >> (d * i)) & mask) % m for i in range(N)]


def compress(x: int, d: int) -> int:
    return (((x << d) + Q // 2) // Q) & ((1 << d) - 1)


def decompress(y: int, d: int) -> int:
    return (y * Q + (1 << (d - 1))) >> d


# ---------------------------------------------------------------------------
# Sampling (section 4.2.2)
# ---------------------------------------------------------------------------
def sample_ntt(seed: bytes):
    """Algorithm 7: rejection-sample a polynomial in the NTT domain."""
    a = []
    nbytes = 840
    while True:
        stream = hashlib.shake_128(seed).digest(nbytes)
        a = []
        for i in range(0, nbytes - 2, 3):
            c0, c1, c2 = stream[i], stream[i + 1], stream[i + 2]
            d1 = c0 + 256 * (c1 % 16)
            d2 = (c1 // 16) + 16 * c2
            if d1 < Q:
                a.append(d1)
                if len(a) == N:
                    return a
            if d2 < Q:
                a.append(d2)
                if len(a) == N:
                    return a
        nbytes *= 2  # extremely rare: need more XOF output


def sample_cbd(b: bytes, eta: int):
    """Algorithm 8: centred binomial distribution."""
    x = int.from_bytes(b, "little")
    f = []
    for i in range(N):
        base = 2 * i * eta
        s1 = bin((x >> base) & ((1 << eta) - 1)).count("1")
        s2 = bin((x >> (base + eta)) & ((1 << eta) - 1)).count("1")
        f.append((s1 - s2) % Q)
    return f


# ---------------------------------------------------------------------------
# NTT (section 4.3)
# ---------------------------------------------------------------------------
def _bitrev7(i: int) -> int:
    return int(f"{i:07b}"[::-1], 2)


ZETAS = [pow(17, _bitrev7(i), Q) for i in range(128)]
GAMMAS = [pow(17, 2 * _bitrev7(i) + 1, Q) for i in range(128)]


def ntt(f):
    f = list(f)
    i = 1
    length = 128
    while length >= 2:
        for start in range(0, N, 2 * length):
            zeta = ZETAS[i]
            i += 1
            for j in range(start, start + length):
                t = zeta * f[j + length] % Q
                f[j + length] = (f[j] - t) % Q
                f[j] = (f[j] + t) % Q
        length //= 2
    return f


def ntt_inv(f):
    f = list(f)
    i = 127
    length = 2
    while length <= 128:
        for start in range(0, N, 2 * length):
            zeta = ZETAS[i]
            i -= 1
            for j in range(start, start + length):
                t = f[j]
                f[j] = (t + f[j + length]) % Q
                f[j + length] = zeta * (f[j + length] - t) % Q
        length *= 2
    return [x * 3303 % Q for x in f]  # 3303 = 128^-1 mod q


def multiply_ntts(a, b):
    c = [0] * N
    for i in range(128):
        a0, a1 = a[2 * i], a[2 * i + 1]
        b0, b1 = b[2 * i], b[2 * i + 1]
        c[2 * i] = (a0 * b0 + a1 * b1 * GAMMAS[i]) % Q
        c[2 * i + 1] = (a0 * b1 + a1 * b0) % Q
    return c


def poly_add(a, b):
    return [(x + y) % Q for x, y in zip(a, b)]


def poly_sub(a, b):
    return [(x - y) % Q for x, y in zip(a, b)]


# ---------------------------------------------------------------------------
# ML-KEM class
# ---------------------------------------------------------------------------
class MLKEM:
    def __init__(self, name: str = "ML-KEM-768"):
        if name not in PARAMS:
            raise ValueError(f"unknown parameter set {name}")
        self.name = name
        self.k, self.eta1, self.eta2, self.du, self.dv = PARAMS[name]
        k = self.k
        self.ek_len = 384 * k + 32
        self.dk_len = 768 * k + 96
        self.ct_len = 32 * (self.du * k + self.dv)
        self.ss_len = 32

    # -- K-PKE (section 5) --------------------------------------------------
    def _matrix(self, rho: bytes):
        k = self.k
        return [[sample_ntt(rho + bytes([j, i])) for j in range(k)] for i in range(k)]

    def _kpke_keygen(self, d: bytes):
        k = self.k
        rho, sigma = G(d + bytes([k]))
        A = self._matrix(rho)
        n = 0
        s = []
        for _ in range(k):
            s.append(sample_cbd(PRF(self.eta1, sigma, n), self.eta1))
            n += 1
        e = []
        for _ in range(k):
            e.append(sample_cbd(PRF(self.eta1, sigma, n), self.eta1))
            n += 1
        s_hat = [ntt(p) for p in s]
        e_hat = [ntt(p) for p in e]
        t_hat = []
        for i in range(k):
            acc = [0] * N
            for j in range(k):
                acc = poly_add(acc, multiply_ntts(A[i][j], s_hat[j]))
            t_hat.append(poly_add(acc, e_hat[i]))
        ek = b"".join(byte_encode(p, 12) for p in t_hat) + rho
        dk = b"".join(byte_encode(p, 12) for p in s_hat)
        return ek, dk

    def _kpke_encrypt(self, ek: bytes, m: bytes, r: bytes) -> bytes:
        k = self.k
        t_hat = [byte_decode(ek[384 * i: 384 * (i + 1)], 12) for i in range(k)]
        rho = ek[384 * k:]
        A = self._matrix(rho)
        n = 0
        y = []
        for _ in range(k):
            y.append(sample_cbd(PRF(self.eta1, r, n), self.eta1))
            n += 1
        e1 = []
        for _ in range(k):
            e1.append(sample_cbd(PRF(self.eta2, r, n), self.eta2))
            n += 1
        e2 = sample_cbd(PRF(self.eta2, r, n), self.eta2)
        y_hat = [ntt(p) for p in y]

        u = []
        for i in range(k):
            acc = [0] * N
            for j in range(k):
                acc = poly_add(acc, multiply_ntts(A[j][i], y_hat[j]))  # A transpose
            u.append(poly_add(ntt_inv(acc), e1[i]))

        mu = [decompress(b, 1) for b in byte_decode(m, 1)]
        acc = [0] * N
        for j in range(k):
            acc = poly_add(acc, multiply_ntts(t_hat[j], y_hat[j]))
        v = poly_add(poly_add(ntt_inv(acc), e2), mu)

        c1 = b"".join(byte_encode([compress(x, self.du) for x in p], self.du) for p in u)
        c2 = byte_encode([compress(x, self.dv) for x in v], self.dv)
        return c1 + c2

    def _kpke_decrypt(self, dk: bytes, c: bytes) -> bytes:
        k, du, dv = self.k, self.du, self.dv
        c1, c2 = c[: 32 * du * k], c[32 * du * k:]
        u = [
            [decompress(x, du) for x in byte_decode(c1[32 * du * i: 32 * du * (i + 1)], du)]
            for i in range(k)
        ]
        v = [decompress(x, dv) for x in byte_decode(c2, dv)]
        s_hat = [byte_decode(dk[384 * i: 384 * (i + 1)], 12) for i in range(k)]
        acc = [0] * N
        for i in range(k):
            acc = poly_add(acc, multiply_ntts(s_hat[i], ntt(u[i])))
        w = poly_sub(v, ntt_inv(acc))
        return byte_encode([compress(x, 1) for x in w], 1)

    # -- ML-KEM (sections 6 and 7) ------------------------------------------
    def keygen(self, d: bytes = None, z: bytes = None):
        """Returns (ek, dk): encapsulation (public) and decapsulation (private) keys."""
        d = d if d is not None else os.urandom(32)
        z = z if z is not None else os.urandom(32)
        ek, dk_pke = self._kpke_keygen(d)
        dk = dk_pke + ek + H(ek) + z
        return ek, dk

    def encaps(self, ek: bytes, m: bytes = None):
        """Returns (shared_secret, ciphertext)."""
        self._check_ek(ek)
        m = m if m is not None else os.urandom(32)
        K, r = G(m + H(ek))
        c = self._kpke_encrypt(ek, m, r)
        return K, c

    def decaps(self, dk: bytes, c: bytes) -> bytes:
        """Returns shared_secret. Uses implicit rejection on a bad ciphertext."""
        k = self.k
        if len(c) != self.ct_len:
            raise ValueError("ciphertext has wrong length")
        if len(dk) != self.dk_len:
            raise ValueError("decapsulation key has wrong length")
        dk_pke = dk[: 384 * k]
        ek = dk[384 * k: 768 * k + 32]
        h = dk[768 * k + 32: 768 * k + 64]
        z = dk[768 * k + 64:]
        if H(ek) != h:
            raise ValueError("decapsulation key failed hash check")
        m2 = self._kpke_decrypt(dk_pke, c)
        K2, r2 = G(m2 + h)
        K_bar = J(z + c)
        c2 = self._kpke_encrypt(ek, m2, r2)
        return K2 if hmac.compare_digest(c, c2) else K_bar

    def _check_ek(self, ek: bytes):
        k = self.k
        if len(ek) != self.ek_len:
            raise ValueError("encapsulation key has wrong length")
        for i in range(k):
            chunk = ek[384 * i: 384 * (i + 1)]
            if byte_encode(byte_decode(chunk, 12), 12) != chunk:
                raise ValueError("encapsulation key failed modulus check")
