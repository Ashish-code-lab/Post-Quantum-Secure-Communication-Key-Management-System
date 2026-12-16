#!/usr/bin/env python3
"""
bob.py - receiver over post-quantum TLS 1.3 (ML-KEM key exchange, see pqtls.py).

Bob listens, completes a TLS 1.3 handshake whose key exchange must be an ML-KEM
group, reads one message from each client and replies "OK".

    python make_certs.py                     # once
    python bob.py --port 5000
    python bob.py --port 5000 --client-ca certs/ca.pem   # require client certs (mTLS)
"""

import argparse
import logging
import socket
import sys
import threading

import pqtls

log = logging.getLogger("bob")


def handle(ctx, sock, addr, args):
    peer = f"{addr[0]}:{addr[1]}"
    ch = None
    try:
        ch = pqtls.accept(ctx, sock, timeout=args.timeout, session_timeout=args.session_timeout)
        log.info("%s handshake ok: %s, %s, client=%s", peer, ch.group, ch.cipher,
                 ch.peer_common_name() or "anonymous")
        msg = ch.recv_msg(args.max_message)
        log.info("%s received %d bytes", peer, len(msg))
        text = msg.decode("utf-8", errors="replace")
        shown = text if len(text) <= 1000 else text[:1000] + f"... (+{len(text) - 1000} chars)"
        print(f"[{peer}] {shown!r}", flush=True)  # repr() keeps control chars harmless
        ch.send_msg(b"OK")
    except (pqtls.PQTLSError, pqtls.ProtocolError, ConnectionError, TimeoutError) as e:
        log.warning("%s rejected: %s", peer, e)
    except Exception:
        log.exception("%s unexpected error", peer)
    finally:
        if ch is not None:
            ch.close()
        else:
            sock.close()


def serve(ctx, listener, args, stop: threading.Event = None):
    """Accept connections until `stop` is set (or forever)."""
    pqtls.serve_forever(listener, lambda sock, addr: handle(ctx, sock, addr, args),
                        max_connections=args.max_connections, stop=stop)


def build_parser():
    ap = argparse.ArgumentParser(description="Bob: post-quantum TLS 1.3 receiver")
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=5000)
    ap.add_argument("--cert", default="certs/bob.pem")
    ap.add_argument("--key", default="certs/bob.key")
    ap.add_argument("--client-ca", help="require client certificates issued by this CA")
    ap.add_argument("--timeout", type=float, default=10.0, help="per-read/write timeout (s)")
    ap.add_argument("--session-timeout", type=float, default=30.0, help="max connection life (s)")
    ap.add_argument("--max-connections", type=int, default=64)
    ap.add_argument("--max-message", type=int, default=pqtls.MAX_MESSAGE)
    ap.add_argument("--log-level", default="INFO")
    return ap


def main():
    args = build_parser().parse_args()
    logging.basicConfig(level=args.log_level.upper(),
                        format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    try:
        ctx = pqtls.server_context(args.cert, args.key, args.client_ca)
    except (pqtls.SSL.Error, OSError, ValueError) as e:
        log.error("cannot load certificate/key: %s", e)
        return 2

    with socket.create_server((args.host, args.port)) as listener:
        log.info("listening on %s:%d (key exchange groups: %s; client certs %s)",
                 args.host, args.port, ", ".join(pqtls.GROUPS),
                 "required" if args.client_ca else "not required")
        try:
            serve(ctx, listener, args)
        except KeyboardInterrupt:
            log.info("shutting down")
    return 0


if __name__ == "__main__":
    sys.exit(main())
