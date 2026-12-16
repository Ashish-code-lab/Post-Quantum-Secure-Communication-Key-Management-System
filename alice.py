#!/usr/bin/env python3
"""
alice.py - sender over post-quantum TLS 1.3 (ML-KEM key exchange, see pqtls.py).

Alice connects to Bob, requires an ML-KEM key exchange, verifies Bob's
certificate against the CA and the expected server name, sends one message and
waits for Bob's "OK".

    python alice.py --host 127.0.0.1 --port 5000 -m "hello Bob"
    python alice.py --host 10.0.0.5 --server-name bob.example.com -m "hi"

Exit code: 0 delivered, 1 failed, 2 bad configuration.
"""

import argparse
import logging
import sys

import pqtls

log = logging.getLogger("alice")


def send_message(ctx, host, port, message: bytes, server_name=None, timeout=10.0):
    """Deliver one message; returns (group, cipher) on success, raises otherwise."""
    with pqtls.connect(ctx, host, port, server_name=server_name, timeout=timeout) as ch:
        log.info("connected to %s:%d: %s, %s, server=%s", host, port, ch.group, ch.cipher,
                 ch.peer_common_name())
        ch.send_msg(message)
        reply = ch.recv_msg(64)
        if reply != b"OK":
            raise pqtls.ProtocolError(f"unexpected reply from server: {reply!r}")
        return ch.group, ch.cipher


def main():
    ap = argparse.ArgumentParser(description="Alice: post-quantum TLS 1.3 sender")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=5000)
    ap.add_argument("--server-name", help="name in Bob's certificate (default: --host)")
    ap.add_argument("--ca", default="certs/ca.pem", help="CA that issued Bob's certificate")
    ap.add_argument("--cert", help="client certificate (if Bob requires mutual TLS)")
    ap.add_argument("--key", help="client private key")
    ap.add_argument("--timeout", type=float, default=10.0)
    ap.add_argument("-m", "--message", default="Hello Bob, this is a post-quantum secured message.")
    ap.add_argument("--log-level", default="INFO")
    args = ap.parse_args()
    logging.basicConfig(level=args.log_level.upper(),
                        format="%(asctime)s %(levelname)s %(name)s: %(message)s")

    try:
        ctx = pqtls.client_context(args.ca, args.cert, args.key)
    except (pqtls.SSL.Error, OSError, ValueError) as e:
        log.error("cannot load CA/certificate/key: %s", e)
        return 2

    try:
        send_message(ctx, args.host, args.port, args.message.encode(),
                     server_name=args.server_name, timeout=args.timeout)
    except (pqtls.PQTLSError, pqtls.ProtocolError, ConnectionError, TimeoutError, OSError) as e:
        log.error("delivery failed: %s", e)
        return 1
    log.info("message delivered")
    return 0


if __name__ == "__main__":
    sys.exit(main())
