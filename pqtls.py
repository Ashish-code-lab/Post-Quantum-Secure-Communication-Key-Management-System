"""
pqtls.py - post-quantum TLS 1.3 transport for every connection in this project:
application <-> KME (kme_client.py, secure_file.py), KME <-> KME (kme.py), and the
alice.py / bob.py demo.

  Key exchange   : ML-KEM (FIPS 203) TLS groups only. Default is the hybrid
                   X25519MLKEM768 (ML-KEM-768 + X25519), the group browsers and
                   the IETF draft-ietf-tls-ecdhe-mlkem use. Pure ML-KEM-1024
                   (CNSA 2.0) is available with PQTLS_GROUPS=MLKEM1024.
  Authentication : X.509 certificates. make_certs.py issues ML-DSA (FIPS 204) ones.
  Record cipher  : AES-256-GCM or ChaCha20-Poly1305.

The ML-KEM policy is enforced twice:
  1. openssl-pqc.cnf restricts what OpenSSL offers and accepts, so a peer that
     only speaks classical key exchange fails the handshake.
  2. After every handshake the negotiated group, protocol and cipher are checked
     against the allowlists below before any application data is exchanged.

OpenSSL comes from the `cryptography` / `pyOpenSSL` wheels (OpenSSL 3.5+ has
ML-KEM built in). Python's own `ssl` module is not used: on most Python builds
it is linked against an older OpenSSL without ML-KEM.
"""

import io
import ipaddress
import logging
import os
import select
import socket
import struct
import time

_HERE = os.path.dirname(os.path.abspath(__file__))

# ML-KEM TLS group names as OpenSSL spells them.
ML_KEM_GROUPS = (
    "X25519MLKEM768",
    "SecP256r1MLKEM768",
    "SecP384r1MLKEM1024",
    "MLKEM512",
    "MLKEM768",
    "MLKEM1024",
)
DEFAULT_GROUPS = "X25519MLKEM768:SecP384r1MLKEM1024:MLKEM1024:MLKEM768"
ALLOWED_CIPHERS = ("TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256")
MAX_MESSAGE = 1 << 20  # default cap for one application message (1 MiB)


def _parse_groups(spec: str) -> tuple:
    groups = tuple(g.strip() for g in spec.split(":") if g.strip())
    if not groups:
        raise ValueError("PQTLS_GROUPS is empty")
    bad = [g for g in groups if g not in ML_KEM_GROUPS]
    if bad:
        raise ValueError(
            f"PQTLS_GROUPS contains non-ML-KEM groups: {', '.join(bad)}. "
            f"Allowed: {', '.join(ML_KEM_GROUPS)}"
        )
    return groups


GROUPS = _parse_groups(os.environ.get("PQTLS_GROUPS", DEFAULT_GROUPS))


def _init_openssl():
    """Load openssl-pqc.cnf into the OpenSSL that pyOpenSSL uses, then restore
    the environment so child processes and other libraries are unaffected."""
    saved = {k: os.environ.get(k) for k in ("OPENSSL_CONF", "PQTLS_GROUPS")}
    os.environ["OPENSSL_CONF"] = os.path.join(_HERE, "openssl-pqc.cnf")
    os.environ["PQTLS_GROUPS"] = ":".join(GROUPS)
    try:
        from OpenSSL import SSL

        SSL.Context(SSL.TLS_METHOD)  # forces OpenSSL to read the config now
        return SSL
    finally:
        for k, v in saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v


SSL = _init_openssl()

from service_identity import VerificationError  # noqa: E402
from service_identity.pyopenssl import verify_hostname, verify_ip_address  # noqa: E402

log = logging.getLogger("pqtls")


class PQTLSError(Exception):
    """Handshake failure or a security-policy violation."""


class ProtocolError(Exception):
    """The peer sent something the application protocol does not allow."""


# ---------------------------------------------------------------------------
# Contexts
# ---------------------------------------------------------------------------
def _base_context(cert=None, key=None):
    ctx = SSL.Context(SSL.TLS_METHOD)
    ctx.set_min_proto_version(SSL.TLS1_3_VERSION)
    ctx.set_max_proto_version(SSL.TLS1_3_VERSION)
    ctx.set_options(SSL.OP_NO_TICKET)
    ctx.set_session_cache_mode(SSL.SESS_CACHE_OFF)
    if cert:
        if not key:
            raise ValueError("a certificate needs its private key")
        ctx.use_certificate_chain_file(cert)
        ctx.use_privatekey_file(key)
        ctx.check_privatekey()
    return ctx


def server_context(cert: str, key: str, client_ca: str = None):
    """Bob's context. With client_ca, clients must present a cert from that CA."""
    ctx = _base_context(cert, key)
    if client_ca:
        ctx.load_verify_locations(client_ca)
        ctx.set_verify(SSL.VERIFY_PEER | SSL.VERIFY_FAIL_IF_NO_PEER_CERT)
    return ctx


def client_context(ca: str, cert: str = None, key: str = None):
    """Alice's context. Trusts only `ca` (never the system store)."""
    ctx = _base_context(cert, key)
    ctx.load_verify_locations(ca)
    ctx.set_verify(SSL.VERIFY_PEER)
    return ctx


# ---------------------------------------------------------------------------
# Connection
# ---------------------------------------------------------------------------
class Channel:
    """A TLS connection with per-operation and whole-session deadlines and
    length-prefixed messages."""

    def __init__(self, conn, sock: socket.socket, timeout: float,
                 session_timeout: float = None):
        self._conn = conn
        self._sock = sock
        self._timeout = timeout
        self._session_deadline = (
            time.monotonic() + session_timeout if session_timeout else None
        )
        self.group = self.cipher = None

    # -- low-level I/O on a non-blocking socket --------------------------------
    def _io(self, fn, *args):
        deadline = time.monotonic() + self._timeout
        if self._session_deadline is not None:
            deadline = min(deadline, self._session_deadline)
        while True:
            try:
                return fn(*args)
            except SSL.WantReadError:
                rlist, wlist = [self._conn], []
            except SSL.WantWriteError:
                rlist, wlist = [], [self._conn]
            except SSL.ZeroReturnError:
                raise ConnectionError("peer closed the TLS session") from None
            except SSL.SysCallError as e:
                raise ConnectionError(f"connection lost: {e}") from None
            except SSL.Error as e:  # TLS alert or protocol failure
                raise PQTLSError(_reason(e)) from None
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("peer timed out")
            r, w, _ = select.select(rlist, wlist, [], remaining)
            if not r and not w:
                raise TimeoutError("peer timed out")

    def handshake(self):
        try:
            self._io(self._conn.do_handshake)
        except PQTLSError as e:
            raise PQTLSError(f"TLS handshake failed: {e}") from None
        version = self._conn.get_protocol_version_name()
        group = self._conn.get_group_name()
        cipher = self._conn.get_cipher_name()
        if version != "TLSv1.3":
            raise PQTLSError(f"negotiated {version}, TLS 1.3 is required")
        if group not in GROUPS:
            raise PQTLSError(f"negotiated key exchange {group!r} is not an allowed ML-KEM group")
        if cipher not in ALLOWED_CIPHERS:
            raise PQTLSError(f"negotiated cipher {cipher!r} is not allowed")
        self.group, self.cipher = group, cipher

    def peer_common_name(self):
        from cryptography.x509.oid import NameOID

        cert = self._conn.get_peer_certificate(as_cryptography=True)
        if cert is None:
            return None
        cns = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
        return cns[0].value if cns else None

    # -- raw byte stream (used by the HTTP layer) ------------------------------
    def sendall(self, data: bytes):
        view = bytes(data)
        while view:
            n = self._io(self._conn.send, view)  # retried with the same buffer
            view = view[n:]

    def recv_some(self, n: int) -> bytes:
        """Return 1..n bytes, or b'' when the peer closed the session cleanly."""
        try:
            return self._io(self._conn.recv, n)
        except ConnectionError:
            return b""

    # -- length-prefixed messages (used by alice/bob) --------------------------
    def send_msg(self, data: bytes):
        if len(data) > 0xFFFFFFFF:
            raise ValueError("message too large")
        self.sendall(struct.pack(">I", len(data)) + data)

    def recv_msg(self, max_size: int = MAX_MESSAGE) -> bytes:
        (length,) = struct.unpack(">I", self._recv_exact(4))
        if length > max_size:
            raise ProtocolError(f"message of {length} bytes exceeds limit of {max_size}")
        return self._recv_exact(length)

    def _recv_exact(self, n: int) -> bytes:
        buf = bytearray()
        while len(buf) < n:
            buf += self._io(self._conn.recv, min(n - len(buf), 65536))
        return bytes(buf)

    def close(self):
        try:
            self._conn.shutdown()  # best-effort close_notify, never blocks
        except (SSL.Error, OSError):
            pass
        try:
            self._sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        self._sock.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


class ChannelReader(io.RawIOBase):
    """Read side of a Channel as a raw stream (wrap in io.BufferedReader)."""

    def __init__(self, channel: Channel):
        self._ch = channel

    def readable(self):
        return True

    def readinto(self, b):
        data = self._ch.recv_some(len(b))
        b[: len(data)] = data
        return len(data)


class ChannelWriter:
    """Write side of a Channel with the file methods http.server expects."""

    def __init__(self, channel: Channel):
        self._ch = channel

    def write(self, data):
        self._ch.sendall(data)
        return len(data)

    def flush(self):
        pass


def _reason(e: SSL.Error) -> str:
    try:
        return "; ".join(err[2] for err in e.args[0]) or str(e)
    except (IndexError, TypeError):
        return str(e)


def _is_ip(name: str) -> bool:
    try:
        ipaddress.ip_address(name)
        return True
    except ValueError:
        return False


def connect(ctx, host: str, port: int, *, server_name: str = None,
            timeout: float = 10.0) -> Channel:
    """Connect, handshake, and verify the server certificate matches server_name
    (defaults to host). Raises PQTLSError on any policy or identity failure."""
    name = server_name or host
    sock = socket.create_connection((host, port), timeout=timeout)
    sock.setblocking(False)
    conn = SSL.Connection(ctx, sock)
    if not _is_ip(name):
        conn.set_tlsext_host_name(name.encode("idna"))
    conn.set_connect_state()
    ch = Channel(conn, sock, timeout)
    try:
        ch.handshake()
        try:
            if _is_ip(name):
                verify_ip_address(conn, name)
            else:
                verify_hostname(conn, name)
        except VerificationError as e:
            raise PQTLSError(f"server certificate does not match {name!r}: {e}") from None
    except BaseException:
        ch.close()
        raise
    return ch


def serve_forever(listener: socket.socket, on_connection, *, max_connections: int = 64,
                  stop=None):
    """Accept loop shared by bob.py and kme.py. Runs on_connection(sock, addr)
    in a thread per connection, at most max_connections at a time, until the
    threading.Event `stop` is set."""
    import threading

    stop = stop or threading.Event()
    slots = threading.BoundedSemaphore(max_connections)
    listener.settimeout(0.5)  # wake up regularly so Ctrl+C / stop works on Windows

    def run(sock, addr):
        try:
            on_connection(sock, addr)
        except Exception:
            log.exception("%s:%s unhandled error", *addr[:2])
        finally:
            slots.release()

    while not stop.is_set():
        try:
            sock, addr = listener.accept()
        except socket.timeout:
            continue
        if not slots.acquire(blocking=False):
            log.warning("%s:%s refused: too many connections", *addr[:2])
            sock.close()
            continue
        threading.Thread(target=run, args=(sock, addr), daemon=True).start()


def accept(ctx, sock: socket.socket, *, timeout: float = 10.0,
           session_timeout: float = 30.0) -> Channel:
    """Server side: wrap an accepted socket and run the handshake."""
    sock.setblocking(False)
    conn = SSL.Connection(ctx, sock)
    conn.set_accept_state()
    ch = Channel(conn, sock, timeout, session_timeout)
    try:
        ch.handshake()
    except BaseException:
        ch.close()
        raise
    return ch
