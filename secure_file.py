#!/usr/bin/env python3
"""
secure_file.py - encrypt and send files with keys from the KME (ETSI GS QKD 014).

How it works
  Sender (master SAE)                               Receiver (slave SAE)
  1. enc_keys -> its own KME: new 256-bit key + key_ID
  2. encrypts the file (AES-256-GCM, chunked)
  3. sends  [header with key_ID] + [ciphertext]  --->  4. reads key_ID from the header
                                                       5. dec_keys -> its own KME: same key
                                                       6. decrypts and verifies every chunk
  The key itself never travels with the file; only its key_ID does. Each key is used for
  exactly one file, because the KME hands every key out only once.

Commands (run in the project folder; --node defaults to "node"):
  Live transfer over the network
    PC02:  python secure_file.py receive --out received              (waits for files)
    PC01:  python secure_file.py send report.pdf --to SAE_PC02 --peer 169.254.38.194

  Offline (encrypted file carried by USB, shared folder, e-mail, ...)
    PC01:  python secure_file.py encrypt report.pdf --to SAE_PC02    -> report.pdf.pqenc
    PC02:  python secure_file.py decrypt report.pdf.pqenc --out received

Library use from your own Python code:
    import secure_file
    kme = secure_file.open_kme("node")                 # this PC's KME + SAE certificate
    with open("report.pdf", "rb") as src, open("report.pdf.pqenc", "wb") as dst:
        secure_file.encrypt_stream(kme, "SAE_PC02", src, dst, name="report.pdf")
    with open("report.pdf.pqenc", "rb") as src:
        path, digest = secure_file.decrypt_stream(kme, src, out_dir="received")

File format (version 1)
  b"PQFILE1\\n" | uint32 header length | header JSON | chunks...
  chunk = uint32 (bit 31 = last chunk, bits 0-30 = ciphertext length) | AES-256-GCM ciphertext+tag
  file key = HKDF-SHA256(KME key, info = "PQFILE1" | key_ID | master SAE | slave SAE)
  nonce    = 11-byte chunk counter | 1-byte last-chunk flag
  AAD      = SHA-256(magic | header)   -> header, order, truncation and length are all authenticated
"""

import pqtls  # must be imported before anything else loads OpenSSL

import argparse
import base64
import hashlib
import json
import os
import re
import socket
import struct
import sys
import tempfile
import threading

from cryptography import x509
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.x509.oid import NameOID

from kme_client import KMEClient, KMEError

MAGIC = b"PQFILE1\n"
VERSION = 1
CHUNK_SIZE = 1 << 20          # 1 MiB of plaintext per chunk
MAX_CHUNK_SIZE = 16 << 20
MAX_HEADER = 64 << 10
TAG = 16
LAST = 0x80000000
DEFAULT_PORT = 9443


class SecureFileError(Exception):
    """The encrypted file is malformed, tampered with, or not meant for this SAE."""


# ---------------------------------------------------------------------------
class KME:
    """This PC's KME plus the SAE identity used to call it."""

    def __init__(self, client: KMEClient, sae_id: str):
        self.client, self.sae_id = client, sae_id


def _cert_cn(path):
    with open(path, "rb") as f:
        cert = x509.load_pem_x509_certificate(f.read())
    return cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value


def open_kme(node="node", sae=None, host="127.0.0.1", port=8443, server_name=None):
    """Connect to this PC's KME using the node folder made by make_network.py.
    sae: certificate stem (e.g. "sae_pc01"); needed only if the folder holds several."""
    if sae is None:
        found = sorted(f[:-4] for f in os.listdir(node)
                       if f.startswith("sae_") and f.endswith(".pem"))
        if len(found) != 1:
            raise ValueError(f"{node} has {len(found)} SAE certificates; choose one with --sae")
        sae = found[0]
    cert, key = os.path.join(node, f"{sae}.pem"), os.path.join(node, f"{sae}.key")
    client = KMEClient(host, port, ca=os.path.join(node, "ca.pem"), cert=cert, key=key,
                       server_name=server_name)
    return KME(client, _cert_cn(cert))


# ---------------------------------------------------------------------------
def _file_key(kme_key: bytes, key_id: str, master: str, slave: str) -> bytes:
    info = b"\0".join([b"PQFILE1", key_id.encode(), master.encode(), slave.encode()])
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=info).derive(kme_key)


def _nonce(index: int, last: bool) -> bytes:
    if index >= 1 << 88:
        raise SecureFileError("too many chunks")
    return index.to_bytes(11, "big") + (b"\x01" if last else b"\x00")


def _read_exact(f, n):
    buf = bytearray()
    while len(buf) < n:
        part = f.read(n - len(buf))
        if not part:
            raise SecureFileError("file is truncated")
        buf += part
    return bytes(buf)


def _read_full(f, n):
    """Read n bytes, or fewer only at end of input (pipes and sockets may return less)."""
    buf = bytearray()
    while len(buf) < n:
        part = f.read(n - len(buf))
        if not part:
            break
        buf += part
    return bytes(buf)


def _safe_name(name: str) -> str:
    name = os.path.basename(name.replace("\\", "/")).strip()
    name = re.sub(r'[<>:"/\\|?*\x00-\x1f]', "_", name).strip(" .")
    return name[:200] or "received_file"


def _unique_path(out_dir, name):
    base, ext = os.path.splitext(name)
    path, n = os.path.join(out_dir, name), 1
    while os.path.exists(path):
        path = os.path.join(out_dir, f"{base} ({n}){ext}")
        n += 1
    return path


# ---------------------------------------------------------------------------
def encrypt_stream(kme: KME, to_sae: str, src, dst, *, name: str, size: int = None,
                   chunk_size: int = CHUNK_SIZE):
    """Encrypt everything read from src for the application to_sae and write it to dst.
    Gets a fresh key from this PC's KME. Returns (key_ID, sha256 hex of the plaintext)."""
    if to_sae == kme.sae_id:
        raise ValueError("cannot send a file to yourself: --to must be the OTHER PC's SAE")
    if not 1 <= chunk_size <= MAX_CHUNK_SIZE:
        raise ValueError("bad chunk size")
    k = kme.client.get_key(to_sae, number=1, size=256)[0]
    key_id = k["key_ID"]
    aead = AESGCM(_file_key(base64.b64decode(k["key"]), key_id, kme.sae_id, to_sae))

    header = {"v": VERSION, "alg": "AES-256-GCM", "kdf": "HKDF-SHA256",
              "master_SAE_ID": kme.sae_id, "slave_SAE_ID": to_sae, "key_ID": key_id,
              "name": _safe_name(name), "chunk_size": chunk_size}
    if size is not None:
        header["size"] = size
    hdr = json.dumps(header, separators=(",", ":")).encode()
    aad = hashlib.sha256(MAGIC + hdr).digest()
    dst.write(MAGIC + struct.pack(">I", len(hdr)) + hdr)

    digest, index, total = hashlib.sha256(), 0, 0
    cur = _read_full(src, chunk_size)
    while True:
        nxt = _read_full(src, chunk_size)
        last = not nxt
        digest.update(cur)
        total += len(cur)
        ct = aead.encrypt(_nonce(index, last), cur, aad)
        dst.write(struct.pack(">I", len(ct) | (LAST if last else 0)) + ct)
        if last:
            break
        cur, index = nxt, index + 1
    if size is not None and total != size:
        raise SecureFileError(f"file changed while reading ({total} bytes, expected {size})")
    dst.flush()
    return key_id, digest.hexdigest()


def read_header(src) -> dict:
    """Read and check the header only (no key needed). Returns the header dict."""
    if _read_exact(src, len(MAGIC)) != MAGIC:
        raise SecureFileError("not an encrypted file from secure_file.py")
    (n,) = struct.unpack(">I", _read_exact(src, 4))
    if n > MAX_HEADER:
        raise SecureFileError("header too large")
    raw = _read_exact(src, n)
    try:
        h = json.loads(raw)
    except ValueError:
        raise SecureFileError("header is not valid JSON") from None
    if not isinstance(h, dict) or h.get("v") != VERSION or h.get("alg") != "AES-256-GCM":
        raise SecureFileError("unsupported file version or algorithm")
    for field in ("master_SAE_ID", "slave_SAE_ID", "key_ID", "name"):
        if not isinstance(h.get(field), str) or not h[field]:
            raise SecureFileError(f"header field {field} missing")
    cs = h.get("chunk_size")
    if not isinstance(cs, int) or not 1 <= cs <= MAX_CHUNK_SIZE:
        raise SecureFileError("bad chunk size")
    h["_raw"] = raw
    return h


def decrypt_stream(kme: KME, src, out_dir=None, dst=None):
    """Decrypt a stream made by encrypt_stream. Fetches the key from this PC's KME.
    Writes to dst (a binary file object) or to a new file in out_dir, created only after
    every chunk has been verified. Returns (path or None, sha256 hex, header)."""
    h = read_header(src)
    if h["slave_SAE_ID"] != kme.sae_id:
        raise SecureFileError(f"this file is for {h['slave_SAE_ID']}, not for {kme.sae_id}")
    if h["master_SAE_ID"] == kme.sae_id:
        raise SecureFileError("this file was made by this SAE itself")
    try:
        k = kme.client.get_key_with_ids(h["master_SAE_ID"], [h["key_ID"]])[0]
    except KMEError as e:
        raise SecureFileError(
            f"the KME has no key {h['key_ID']} from {h['master_SAE_ID']} "
            f"(already used, expired, or the KME restarted): {e}") from None
    aead = AESGCM(_file_key(base64.b64decode(k["key"]), h["key_ID"],
                            h["master_SAE_ID"], h["slave_SAE_ID"]))
    aad = hashlib.sha256(MAGIC + h["_raw"]).digest()
    max_ct = h["chunk_size"] + TAG

    tmp_path = None
    if dst is None:
        out_dir = out_dir or "."
        os.makedirs(out_dir, exist_ok=True)
        fd, tmp_path = tempfile.mkstemp(prefix=".incoming-", dir=out_dir)
        out = os.fdopen(fd, "wb")
    else:
        out = dst
    try:
        digest, index, total = hashlib.sha256(), 0, 0
        while True:
            (word,) = struct.unpack(">I", _read_exact(src, 4))
            last, n = bool(word & LAST), word & ~LAST
            if not TAG <= n <= max_ct:
                raise SecureFileError("bad chunk length")
            try:
                pt = aead.decrypt(_nonce(index, last), _read_exact(src, n), aad)
            except InvalidTag:
                raise SecureFileError(
                    f"chunk {index} failed authentication: file damaged or tampered with") from None
            out.write(pt)
            digest.update(pt)
            total += len(pt)
            if last:
                break
            if len(pt) != h["chunk_size"]:
                raise SecureFileError("bad chunk size")
            index += 1
        if "size" in h and total != h["size"]:
            raise SecureFileError(f"size mismatch: {total} bytes, header says {h['size']}")
        if dst is None:
            out.close()
            path = _unique_path(out_dir, _safe_name(h["name"]))
            os.replace(tmp_path, path)
            tmp_path = None
            return path, digest.hexdigest(), h
        return None, digest.hexdigest(), h
    finally:
        if tmp_path is not None:
            out.close()
            try:
                os.remove(tmp_path)
            except OSError:
                pass


# ---------------------------------------------------------------------------
def send_file(kme: KME, path: str, to_sae: str, peer_host: str, peer_port=DEFAULT_PORT,
              timeout=60):
    """Encrypt path and stream it to a receiver on peer_host. Returns (key_ID, sha256, reply)."""
    size = os.path.getsize(path)
    with open(path, "rb") as src, socket.create_connection((peer_host, peer_port),
                                                           timeout=timeout) as s:
        with s.makefile("wb") as w:
            key_id, digest = encrypt_stream(kme, to_sae, src, w,
                                            name=os.path.basename(path), size=size)
        s.shutdown(socket.SHUT_WR)
        reply = s.makefile("rb").readline(4096).decode("utf-8", "replace").strip()
    if not reply.startswith("OK"):
        raise SecureFileError(f"receiver reported: {reply or 'no answer'}")
    return key_id, digest, reply


def serve(kme: KME, out_dir: str, host="0.0.0.0", port=DEFAULT_PORT, once=False,
          on_file=None, timeout=60, ready=None):
    """Receive files until stopped (or one file if once=True). on_file(path, sha256, header)."""
    os.makedirs(out_dir, exist_ok=True)
    with socket.create_server((host, port)) as srv:
        if ready:
            ready(srv.getsockname()[1])

        def handle(conn, addr):
            with conn:
                conn.settimeout(timeout)
                try:
                    with conn.makefile("rb") as r:
                        path, digest, h = decrypt_stream(kme, r, out_dir=out_dir)
                    conn.sendall(f"OK {os.path.basename(path)} sha256={digest}\n".encode())
                    if on_file:
                        on_file(path, digest, h, addr)
                except (SecureFileError, OSError, pqtls.PQTLSError) as e:
                    print(f"[{addr[0]}] rejected: {e}", file=sys.stderr)
                    try:
                        conn.sendall(f"ERROR {e}\n".encode()[:4000])
                    except OSError:
                        pass

        while True:
            conn, addr = srv.accept()
            if once:
                handle(conn, addr)
                return
            threading.Thread(target=handle, args=(conn, addr), daemon=True).start()


# ---------------------------------------------------------------------------
def main(argv=None):
    ap = argparse.ArgumentParser(description="Encrypt and transfer files with KME keys")
    ap.add_argument("--node", default="node", help="node folder (default: node)")
    ap.add_argument("--sae", help="SAE certificate stem if the node folder has several")
    ap.add_argument("--kme-host", default="127.0.0.1")
    ap.add_argument("--kme-port", type=int, default=8443)
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("send", help="encrypt a file and send it to a receiver")
    p.add_argument("file")
    p.add_argument("--to", required=True, help="receiver's SAE_ID, e.g. SAE_PC02")
    p.add_argument("--peer", required=True, help="receiver PC's IP address or name")
    p.add_argument("--peer-port", type=int, default=DEFAULT_PORT)
    p = sub.add_parser("receive", help="wait for files and decrypt them")
    p.add_argument("--out", default="received")
    p.add_argument("--listen", default="0.0.0.0")
    p.add_argument("--port", type=int, default=DEFAULT_PORT)
    p.add_argument("--once", action="store_true", help="exit after one file")
    p = sub.add_parser("encrypt", help="encrypt a file to a .pqenc file")
    p.add_argument("file")
    p.add_argument("--to", required=True, help="receiver's SAE_ID, e.g. SAE_PC02")
    p.add_argument("-o", "--output")
    p = sub.add_parser("decrypt", help="decrypt a .pqenc file")
    p.add_argument("file")
    p.add_argument("--out", default="received")
    a = ap.parse_args(argv)

    try:
        kme = open_kme(a.node, a.sae, a.kme_host, a.kme_port,
                       server_name="localhost" if a.kme_host in ("127.0.0.1", "localhost") else None)
        if a.cmd == "send":
            key_id, digest, reply = send_file(kme, a.file, a.to, a.peer, a.peer_port)
            print(f"sent {a.file} to {a.to} at {a.peer}:{a.peer_port}")
            print(f"  key_ID {key_id}\n  sha256 {digest}\n  receiver: {reply}")
        elif a.cmd == "receive":
            print(f"{kme.sae_id}: waiting for files on {a.listen}:{a.port}, saving to {a.out}\\ "
                  "(Ctrl+C to stop)")

            def show(path, digest, h, addr):
                print(f"received {path} from {h['master_SAE_ID']} ({addr[0]})\n  sha256 {digest}")
            serve(kme, a.out, a.listen, a.port, once=a.once, on_file=show)
        elif a.cmd == "encrypt":
            out = a.output or a.file + ".pqenc"
            with open(a.file, "rb") as src, open(out, "wb") as dst:
                key_id, digest = encrypt_stream(kme, a.to, src, dst, name=os.path.basename(a.file),
                                                size=os.path.getsize(a.file))
            print(f"encrypted {a.file} -> {out} for {a.to}\n  key_ID {key_id}\n  sha256 {digest}")
        else:
            with open(a.file, "rb") as src:
                path, digest, h = decrypt_stream(kme, src, out_dir=a.out)
            print(f"decrypted {a.file} -> {path} (from {h['master_SAE_ID']})\n  sha256 {digest}")
    except KeyboardInterrupt:
        return 130
    except KMEError as e:
        print(f"KME error: {e}", file=sys.stderr)
        return 1
    except (SecureFileError, ValueError, OSError, pqtls.PQTLSError, pqtls.ProtocolError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
