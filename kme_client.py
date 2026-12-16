#!/usr/bin/env python3
"""
kme_client.py - client for the ETSI GS QKD 014 key-delivery API served by kme.py.

Every request runs over post-quantum TLS 1.3 (ML-KEM key exchange, pqtls.py)
with mutual authentication: the client certificate's CN is the caller's SAE_ID.

Library use:
    c = KMEClient("127.0.0.1", 8443, ca="certs/ca.pem",
                  cert="certs/sae_alice.pem", key="certs/sae_alice.key")
    c.status("SAE_BOB")                       # live link / key availability
    keys = c.get_key("SAE_BOB", number=2, size=256)          # master side
    same = c.get_key_with_ids("SAE_ALICE", [k["key_ID"] for k in keys])  # slave side

Command line (prints JSON):
    python kme_client.py --sae sae_alice status SAE_BOB
    python kme_client.py --sae sae_alice enc SAE_BOB -n 2 -s 256
    python kme_client.py --sae sae_bob --port 8444 dec SAE_ALICE <key_ID> [...]
    python kme_client.py --sae sae_alice health
"""

import argparse
import http.client
import io
import json
import os
import sys
import urllib.parse

import pqtls

MAX_RESPONSE = 4 << 20  # 4 MiB is far above the largest legal key container


class KMEError(Exception):
    """The KME answered with an error status (ETSI 014 Error object in .body)."""

    def __init__(self, status: int, body):
        self.status, self.body = status, body
        msg = body.get("message") if isinstance(body, dict) else body
        super().__init__(f"HTTP {status}: {msg}")


class _SockAdapter:
    """Lets http.client.HTTPResponse read from a pqtls.Channel."""

    def __init__(self, channel):
        self._channel = channel

    def makefile(self, *_args, **_kwargs):
        return io.BufferedReader(pqtls.ChannelReader(self._channel), 65536)


def https_request(ctx, host, port, method, path, body=None, *, server_name=None,
                  expected_cn=None, timeout=10.0):
    """One HTTP/1.1 request over pqtls. Returns (status, parsed JSON body, tls_group).
    If expected_cn is given the server certificate's CN must equal it."""
    payload = b"" if body is None else json.dumps(body).encode()
    name = server_name or host
    with pqtls.connect(ctx, host, port, server_name=name, timeout=timeout) as ch:
        if expected_cn is not None and ch.peer_common_name() != expected_cn:
            raise pqtls.PQTLSError(
                f"server identity is {ch.peer_common_name()!r}, expected {expected_cn!r}")
        head = (
            f"{method} {path} HTTP/1.1\r\n"
            f"Host: {name}:{port}\r\n"
            "Accept: application/json\r\n"
            "Connection: close\r\n"
        )
        if body is not None:
            head += f"Content-Type: application/json\r\nContent-Length: {len(payload)}\r\n"
        ch.sendall(head.encode("ascii") + b"\r\n" + payload)

        resp = http.client.HTTPResponse(_SockAdapter(ch), method=method)
        resp.begin()
        data = resp.read(MAX_RESPONSE + 1)
        if len(data) > MAX_RESPONSE:
            raise pqtls.ProtocolError("response too large")
        try:
            parsed = json.loads(data) if data else None
        except ValueError:
            raise pqtls.ProtocolError(f"non-JSON response (HTTP {resp.status})") from None
        return resp.status, parsed, ch.group


class KMEClient:
    def __init__(self, host, port, *, ca, cert, key, server_name=None, expected_kme_id=None,
                 timeout=10.0):
        self.host, self.port = host, port
        self.server_name, self.expected_kme_id, self.timeout = server_name, expected_kme_id, timeout
        self._ctx = pqtls.client_context(ca, cert, key)
        self.last_tls_group = None

    def _call(self, method, path, body=None):
        status, data, group = https_request(
            self._ctx, self.host, self.port, method, path, body, server_name=self.server_name,
            expected_cn=self.expected_kme_id, timeout=self.timeout)
        self.last_tls_group = group
        if status != 200:
            raise KMEError(status, data)
        return data

    @staticmethod
    def _q(sae_id):
        return urllib.parse.quote(sae_id, safe="")

    # -- ETSI GS QKD 014 ----------------------------------------------------------
    def status(self, slave_sae_id: str) -> dict:
        """Get status (ETSI 014 5.1)."""
        return self._call("GET", f"/api/v1/keys/{self._q(slave_sae_id)}/status")

    def get_key(self, slave_sae_id: str, number: int = 1, size: int = None) -> list:
        """Get key (ETSI 014 5.2), called by the master SAE. Returns [{key_ID, key}]."""
        req = {"number": number}
        if size is not None:
            req["size"] = size
        data = self._call("POST", f"/api/v1/keys/{self._q(slave_sae_id)}/enc_keys", req)
        return data["keys"]

    def get_key_with_ids(self, master_sae_id: str, key_ids) -> list:
        """Get key with key IDs (ETSI 014 5.3), called by the slave SAE."""
        req = {"key_IDs": [{"key_ID": k} for k in key_ids]}
        data = self._call("POST", f"/api/v1/keys/{self._q(master_sae_id)}/dec_keys", req)
        return data["keys"]

    # -- extensions -----------------------------------------------------------------
    def health(self) -> dict:
        return self._call("GET", "/health")


def main():
    ap = argparse.ArgumentParser(description="ETSI GS QKD 014 client (post-quantum TLS)")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8443)
    ap.add_argument("--server-name", help="name in the KME certificate (default: --host)")
    ap.add_argument("--node", help="node folder from make_network.py (e.g. node): uses its "
                                   "ca.pem and the certificate of --sae, or of its only SAE")
    ap.add_argument("--ca", default=None, help="default certs/ca.pem")
    ap.add_argument("--sae", help="certificate stem, e.g. sae_alice or sae_pc01")
    ap.add_argument("--cert")
    ap.add_argument("--key")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("status")
    p.add_argument("slave_sae_id")
    p = sub.add_parser("enc", help="get new keys (master SAE)")
    p.add_argument("slave_sae_id")
    p.add_argument("-n", "--number", type=int, default=1)
    p.add_argument("-s", "--size", type=int, help="key size in bits")
    p = sub.add_parser("dec", help="get keys by key_ID (slave SAE)")
    p.add_argument("master_sae_id")
    p.add_argument("key_ids", nargs="+")
    sub.add_parser("health")
    args = ap.parse_args()

    folder, sae = args.node or "certs", args.sae
    if args.node and not sae:
        found = [f[:-4] for f in os.listdir(folder) if f.startswith("sae_") and f.endswith(".pem")]
        if len(found) != 1:
            ap.error(f"{folder} has {len(found)} SAE certificates; choose one with --sae")
        sae = found[0]
    ca = args.ca or os.path.join(folder, "ca.pem")
    cert = args.cert or (os.path.join(folder, f"{sae}.pem") if sae else None)
    key = args.key or (os.path.join(folder, f"{sae}.key") if sae else None)
    if not cert or not key:
        ap.error("give --node DIR, --sae NAME or --cert/--key")
    try:
        c = KMEClient(args.host, args.port, ca=ca, cert=cert, key=key,
                      server_name=args.server_name)
        if args.cmd == "status":
            out = c.status(args.slave_sae_id)
        elif args.cmd == "enc":
            out = {"keys": c.get_key(args.slave_sae_id, args.number, args.size)}
        elif args.cmd == "dec":
            out = {"keys": c.get_key_with_ids(args.master_sae_id, args.key_ids)}
        else:
            out = c.health()
    except KMEError as e:
        print(json.dumps(e.body, indent=2), file=sys.stderr)
        return 1
    except (pqtls.PQTLSError, pqtls.ProtocolError, ConnectionError, TimeoutError, OSError,
            pqtls.SSL.Error) as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    print(json.dumps(out, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
