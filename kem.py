"""
kem.py - picks the ML-KEM backend and holds the shared network helpers.

Backend order (first one available wins):
  1. native : mlkem-native compiled as a shared library (build_native.sh),
              called through ctypes. Looks for ./libmlkem<L>.so or $MLKEM_LIB_DIR.
  2. oqs    : liboqs-python. Since liboqs 0.13.0 its ML-KEM is mlkem-native.
              Install: pip install liboqs-python
  3. python : pure-Python mlkem.py (readable, slow, not constant-time).

Force one with KEM_BACKEND=native|oqs|python.
Pick the parameter set with KEM_ALG=ML-KEM-512|ML-KEM-768|ML-KEM-1024 (Bob decides;
Alice follows whatever Bob announces).
"""

import ctypes
import os
import struct
import sys

ALG = os.environ.get("KEM_ALG", "ML-KEM-768")
_HERE = os.path.dirname(os.path.abspath(__file__))

# ML-KEM sizes: level -> (public key, secret key, ciphertext)
SIZES = {512: (800, 1632, 768), 768: (1184, 2400, 1088), 1024: (1568, 3168, 1568)}


def _level(alg: str) -> int:
    return int(alg.rsplit("-", 1)[1])


# ---------------------------------------------------------------------------
# Native mlkem-native via ctypes
# ---------------------------------------------------------------------------
_native_libs = {}


def _native_lib(alg: str):
    L = _level(alg)
    if L not in _native_libs:
        d = os.environ.get("MLKEM_LIB_DIR", _HERE)
        if sys.platform.startswith("win"):
            filename = f"mlkem{L}.dll"
        else:
            filename = f"libmlkem{L}.so"
        _native_libs[L] = ctypes.CDLL(os.path.join(d, filename))
    return _native_libs[L], L


def _native_call(alg: str, name: str, *args):
    lib, L = _native_lib(alg)
    rc = getattr(lib, f"mlk{L}_{name}")(*args)
    if rc != 0:
        raise ValueError(f"mlkem-native {name} failed (rc={rc})")


def _load_backend():
    choice = os.environ.get("KEM_BACKEND", "auto").lower()
    if choice in ("auto", "native"):
        try:
            _native_lib(ALG)
            return "native"
        except OSError:
            if choice == "native":
                raise
    if choice in ("auto", "oqs"):
        try:
            import oqs  # noqa: F401
            return "oqs"
        except ImportError:
            if choice == "oqs":
                raise
    if choice == "python":
        raise RuntimeError(
            "Pure-Python ML-KEM is not enabled for production. "
            "Install liboqs-python or use KEM_BACKEND=native."
        )
    raise RuntimeError(
        "No production ML-KEM backend is available. "
        "Install liboqs-python or provide native ML-KEM libraries."
    )


BACKEND = _load_backend()


# ---------------------------------------------------------------------------
# Public API used by alice.py / bob.py
# ---------------------------------------------------------------------------
class Receiver:
    """Bob's side: owns the key pair and decapsulates."""

    def __init__(self, alg: str = ALG):
        self.alg = alg
        if BACKEND == "native":
            pk_len, sk_len, _ = SIZES[_level(alg)]
            pk = ctypes.create_string_buffer(pk_len)
            sk = ctypes.create_string_buffer(sk_len)
            _native_call(alg, "keypair_derand", pk, sk, os.urandom(64))
            self.public_key, self._secret_key = pk.raw, sk.raw
        elif BACKEND == "oqs":
            import oqs
            self._kem = oqs.KeyEncapsulation(alg)
            self.public_key = self._kem.generate_keypair()
        else:
            from mlkem import MLKEM
            self._kem = MLKEM(alg)
            self.public_key, self._secret_key = self._kem.keygen()

    def decapsulate(self, ciphertext: bytes) -> bytes:
        if BACKEND == "native":
            if len(ciphertext) != SIZES[_level(self.alg)][2]:
                raise ValueError("ciphertext has wrong length")
            ss = ctypes.create_string_buffer(32)
            _native_call(self.alg, "dec", ss, ciphertext, self._secret_key)
            return ss.raw
        if BACKEND == "oqs":
            return self._kem.decap_secret(ciphertext)
        return self._kem.decaps(self._secret_key, ciphertext)


def encapsulate(public_key: bytes, alg: str = ALG):
    """Alice's side: returns (ciphertext, shared_secret)."""
    if BACKEND == "native":
        pk_len, _, ct_len = SIZES[_level(alg)]
        if len(public_key) != pk_len:
            raise ValueError("public key has wrong length")
        ct = ctypes.create_string_buffer(ct_len)
        ss = ctypes.create_string_buffer(32)
        _native_call(alg, "enc_derand", ct, ss, public_key, os.urandom(32))
        return ct.raw, ss.raw
    if BACKEND == "oqs":
        import oqs
        with oqs.KeyEncapsulation(alg) as kem:
            return kem.encap_secret(public_key)
    from mlkem import MLKEM
    ss, ct = MLKEM(alg).encaps(public_key)
    return ct, ss


# ---------------------------------------------------------------------------
# Length-prefixed framing over a TCP socket
# ---------------------------------------------------------------------------
def send_msg(sock, data: bytes):
    sock.sendall(struct.pack(">I", len(data)) + data)


def recv_msg(sock) -> bytes:
    (length,) = struct.unpack(">I", _recv_exact(sock, 4))
    if length > 1 << 20:
        raise ValueError("message too large")
    return _recv_exact(sock, length)


def _recv_exact(sock, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("peer closed connection")
        buf.extend(chunk)
    return bytes(buf)
