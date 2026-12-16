#!/usr/bin/env python3
"""
kme.py - Key Management Entity serving the ETSI GS QKD 014 V1.1.1 REST API
over post-quantum TLS 1.3 (ML-KEM key exchange, ML-DSA certificates).

Standard API (ETSI GS QKD 014, clause 5):
    GET       /api/v1/keys/{slave_SAE_ID}/status     Get status
    GET|POST  /api/v1/keys/{slave_SAE_ID}/enc_keys   Get key            (master SAE)
    GET|POST  /api/v1/keys/{master_SAE_ID}/dec_keys  Get key with IDs   (slave SAE)
Extensions (not part of ETSI 014):
    GET       /health                                live KME status
    GET       /internal/v1/ping                      peer KME liveness
    POST      /internal/v1/keys                      peer KME key relay

Callers are authenticated by mutual TLS; the client certificate CN is the
SAE_ID (or KME_ID for peer KMEs). Key material comes from the OS CSPRNG and,
when the slave SAE belongs to another KME, is relayed to that KME over the
same ML-KEM TLS before it is handed to the master SAE.

    python kme.py --config config/kme_a.json
"""

import argparse
import base64
import datetime
import io
import json
import logging
import os
import re
import secrets
import socket
import sys
import threading
import time
import urllib.parse
import uuid
from http.server import BaseHTTPRequestHandler

import pqtls  # must be imported before anything else that loads OpenSSL
from kme_client import https_request

VERSION = "1.0.0"
log = logging.getLogger("kme")
audit = logging.getLogger("kme.audit")

ID_RE = re.compile(r"^[A-Za-z0-9_.\-]{1,64}$")
MAX_BODY = 64 * 1024
MAX_REQUESTS_PER_CONNECTION = 100

DEFAULT_KEYS = {
    "default_size": 256,       # bits
    "min_size": 64,
    "max_size": 1024,
    "max_per_request": 128,
    "max_stored": 100000,      # keys waiting for their slave SAE
    "ttl_seconds": 3600,       # unclaimed keys are destroyed after this
}


class APIError(Exception):
    def __init__(self, status, message, details=None):
        super().__init__(message)
        self.status, self.message, self.details = status, message, details


def _now_iso():
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------
def load_config(path):
    with open(path, encoding="utf-8-sig") as f:  # tolerate a BOM (Notepad / PowerShell)
        cfg = json.load(f)
    base = os.path.dirname(os.path.abspath(path))

    def rel(p):  # paths in the config are relative to the config file
        return p if os.path.isabs(p) else os.path.normpath(os.path.join(base, p))

    def need(d, k, where):
        if k not in d:
            raise ValueError(f"config: missing {where}{k}")
        return d[k]

    def check_id(v, what):
        if not isinstance(v, str) or not ID_RE.match(v):
            raise ValueError(f"config: invalid {what} {v!r}")
        return v

    kme_id = check_id(need(cfg, "kme_id", ""), "kme_id")
    listen = need(cfg, "listen", "")
    tls = need(cfg, "tls", "")
    out = {
        "kme_id": kme_id,
        "host": listen.get("host", "0.0.0.0"),
        "port": int(need(listen, "port", "listen.")),
        "cert": rel(need(tls, "cert", "tls.")),
        "key": rel(need(tls, "key", "tls.")),
        "ca": rel(need(tls, "ca", "tls.")),
        "local_saes": [check_id(s, "SAE_ID") for s in need(cfg, "local_saes", "")],
        "peers": [],
        "keys": dict(DEFAULT_KEYS, **cfg.get("keys", {})),
        "timeout": float(cfg.get("timeout", 10)),
        "session_timeout": float(cfg.get("session_timeout", 120)),
        "max_connections": int(cfg.get("max_connections", 128)),
        "peer_check_interval": float(cfg.get("peer_check_interval", 10)),
    }
    seen = {kme_id}
    all_saes = set(out["local_saes"])
    if not out["local_saes"]:
        raise ValueError("config: local_saes must not be empty")
    for p in cfg.get("peers", []):
        peer = {
            "kme_id": check_id(need(p, "kme_id", "peers[]."), "peer kme_id"),
            "host": need(p, "host", "peers[]."),
            "port": int(need(p, "port", "peers[].")),
            "server_name": p.get("server_name"),
            "saes": [check_id(s, "SAE_ID") for s in need(p, "saes", "peers[].")],
        }
        if peer["kme_id"] in seen:
            raise ValueError(f"config: duplicate KME_ID {peer['kme_id']}")
        seen.add(peer["kme_id"])
        for s in peer["saes"]:
            if s in all_saes:
                raise ValueError(f"config: SAE_ID {s} is assigned to more than one KME")
            all_saes.add(s)
        out["peers"].append(peer)
    if len(set(out["local_saes"])) != len(out["local_saes"]):
        raise ValueError("config: duplicate SAE_ID in local_saes")
    if all_saes & seen:
        raise ValueError("config: an SAE_ID equals a KME_ID; identities must be distinct")

    k = out["keys"]
    for name in ("default_size", "min_size", "max_size"):
        if k[name] % 8 or k[name] <= 0:
            raise ValueError(f"config: keys.{name} must be a positive multiple of 8")
    if not k["min_size"] <= k["default_size"] <= k["max_size"]:
        raise ValueError("config: keys.min_size <= default_size <= max_size required")
    return out


# ---------------------------------------------------------------------------
# Key store: keys waiting for their slave SAE (memory only, never on disk)
# ---------------------------------------------------------------------------
class KeyStore:
    def __init__(self, max_stored, ttl):
        self._keys = {}  # key_ID -> (master, slave, bytearray, expires_at)
        self._lock = threading.Lock()
        self.max_stored, self.ttl = max_stored, ttl

    def _purge(self):
        now = time.monotonic()
        for kid in [k for k, v in self._keys.items() if v[3] < now]:
            _wipe(self._keys.pop(kid)[2])

    def free(self):
        with self._lock:
            self._purge()
            return self.max_stored - len(self._keys)

    def count(self, master=None, slave=None):
        with self._lock:
            self._purge()
            return sum(1 for m, s, _, _ in self._keys.values()
                       if (master is None or m == master) and (slave is None or s == slave))

    def add(self, master, slave, keys):
        """keys: [(key_ID, bytes)]. All or nothing."""
        with self._lock:
            self._purge()
            if len(self._keys) + len(keys) > self.max_stored:
                raise APIError(503, "key store is full")
            dup = [kid for kid, _ in keys if kid in self._keys]
            if dup:
                raise APIError(400, "duplicate key_ID", [{"key_ID": d} for d in dup])
            exp = time.monotonic() + self.ttl
            for kid, material in keys:
                self._keys[kid] = (master, slave, bytearray(material), exp)

    def take(self, master, slave, key_ids):
        """Remove and return keys issued for (master -> slave). All or nothing."""
        with self._lock:
            self._purge()
            bad = [kid for kid in key_ids
                   if kid not in self._keys or self._keys[kid][:2] != (master, slave)]
            if bad:
                # Same answer for "unknown" and "belongs to someone else" (no oracle).
                raise APIError(400, "key_ID not found for this SAE pair",
                               [{"key_ID": kid} for kid in bad])
            out = []
            for kid in key_ids:
                material = self._keys.pop(kid)[2]
                out.append((kid, base64.b64encode(material).decode()))
                _wipe(material)
            return out


def _wipe(buf: bytearray):
    for i in range(len(buf)):
        buf[i] = 0


# ---------------------------------------------------------------------------
# Peer KME link
# ---------------------------------------------------------------------------
class Peer:
    def __init__(self, cfg, ctx, timeout):
        self.kme_id, self.host, self.port = cfg["kme_id"], cfg["host"], cfg["port"]
        self.server_name, self.saes = cfg["server_name"], set(cfg["saes"])
        self._ctx, self._timeout = ctx, timeout
        self.state, self.last_contact, self.last_error = "unknown", None, None
        self.free_capacity, self.tls_group = 0, None

    def _call(self, method, path, body=None):
        try:
            status, data, group = https_request(
                self._ctx, self.host, self.port, method, path, body,
                server_name=self.server_name, expected_cn=self.kme_id, timeout=self._timeout)
        except (pqtls.PQTLSError, pqtls.ProtocolError, ConnectionError, TimeoutError,
                OSError) as e:
            self._down(str(e))
            raise APIError(503, f"peer KME {self.kme_id} unreachable") from None
        if status != 200:
            msg = data.get("message") if isinstance(data, dict) else str(data)
            self._down(f"HTTP {status}: {msg}")
            raise APIError(503, f"peer KME {self.kme_id} refused the request",
                           [{"peer_status": status, "peer_message": msg}])
        self.state, self.last_contact, self.last_error, self.tls_group = (
            "up", _now_iso(), None, group)
        return data

    def _down(self, err):
        if self.state != "down":
            log.warning("peer %s is down: %s", self.kme_id, err)
        self.state, self.last_error = "down", err

    def ping(self):
        data = self._call("GET", "/internal/v1/ping")
        self.free_capacity = int(data.get("free_capacity", 0))

    def relay(self, master, slave, keys):
        body = {
            "master_SAE_ID": master,
            "slave_SAE_ID": slave,
            "keys": [{"key_ID": kid, "key": base64.b64encode(m).decode()} for kid, m in keys],
        }
        data = self._call("POST", "/internal/v1/keys", body)
        self.free_capacity = int(data.get("free_capacity", self.free_capacity))

    def describe(self):
        return {"peer_KME_ID": self.kme_id, "state": self.state,
                "last_contact": self.last_contact, "last_error": self.last_error,
                "free_capacity": self.free_capacity, "tls_group": self.tls_group}


# ---------------------------------------------------------------------------
# KME core
# ---------------------------------------------------------------------------
class KME:
    def __init__(self, cfg):
        self.cfg = cfg
        self.kme_id = cfg["kme_id"]
        self.k = cfg["keys"]
        self.local_saes = set(cfg["local_saes"])
        self.store = KeyStore(self.k["max_stored"], self.k["ttl_seconds"])
        self.server_ctx = pqtls.server_context(cfg["cert"], cfg["key"], client_ca=cfg["ca"])
        client_ctx = pqtls.client_context(cfg["ca"], cfg["cert"], cfg["key"])
        self.peers = {p["kme_id"]: Peer(p, client_ctx, cfg["timeout"]) for p in cfg["peers"]}
        self.sae_home = {s: p for p in self.peers.values() for s in p.saes}
        self.started = time.time()
        self.counters = {"enc_keys_delivered": 0, "dec_keys_delivered": 0,
                         "keys_relayed_in": 0, "requests": 0, "errors": 0}
        self._clock = threading.Lock()

    def count(self, name, n=1):
        with self._clock:
            self.counters[name] += n

    # -- helpers -------------------------------------------------------------
    def _require_local_sae(self, caller):
        if caller not in self.local_saes:
            raise APIError(401, "client certificate is not a registered SAE of this KME")

    def _target_kme(self, sae_id):
        if sae_id in self.local_saes:
            return self.kme_id
        if sae_id in self.sae_home:
            return self.sae_home[sae_id].kme_id
        raise APIError(400, f"unknown SAE_ID {sae_id}")

    def _size(self, size):
        if size is None:
            return self.k["default_size"]
        if not isinstance(size, int) or isinstance(size, bool):
            raise APIError(400, "size must be an integer")
        if size % 8 or not self.k["min_size"] <= size <= self.k["max_size"]:
            raise APIError(400, f"size must be a multiple of 8 between "
                                f"{self.k['min_size']} and {self.k['max_size']}")
        return size

    def _number(self, number):
        if number is None:
            return 1
        if not isinstance(number, int) or isinstance(number, bool):
            raise APIError(400, "number must be an integer")
        if not 1 <= number <= self.k["max_per_request"]:
            raise APIError(400, f"number must be between 1 and {self.k['max_per_request']}")
        return number

    # -- ETSI 014 5.1 Get status ----------------------------------------------
    def status(self, caller, slave):
        self._require_local_sae(caller)
        target = self._target_kme(slave)
        if target == self.kme_id:
            available, link = self.store.free(), {"state": "local"}
        else:
            peer = self.peers[target]
            available = peer.free_capacity if peer.state == "up" else 0
            link = peer.describe()
        return {
            "source_KME_ID": self.kme_id,
            "target_KME_ID": target,
            "master_SAE_ID": caller,
            "slave_SAE_ID": slave,
            "key_size": self.k["default_size"],
            "stored_key_count": max(0, available),
            "max_key_count": self.k["max_stored"],
            "max_key_per_request": self.k["max_per_request"],
            "max_key_size": self.k["max_size"],
            "min_key_size": self.k["min_size"],
            "max_SAE_ID_count": 0,
            "status_extension": {"link": link, "tls_groups": list(pqtls.GROUPS)},
        }

    # -- ETSI 014 5.2 Get key ----------------------------------------------------
    def enc_keys(self, caller, slave, req):
        self._require_local_sae(caller)
        if slave == caller:
            raise APIError(400, "slave_SAE_ID must differ from the master SAE")
        target = self._target_kme(slave)
        if req.get("additional_slave_SAE_IDs"):
            raise APIError(400, "additional_slave_SAE_IDs is not supported (max_SAE_ID_count=0)")
        if req.get("extension_mandatory"):
            raise APIError(400, "unsupported mandatory extension",
                           [{"extension_mandatory_unsupported": req["extension_mandatory"]}])
        number, size = self._number(req.get("number")), self._size(req.get("size"))

        keys = [(str(uuid.uuid4()), secrets.token_bytes(size // 8)) for _ in range(number)]
        if target == self.kme_id:
            self.store.add(caller, slave, keys)
        else:
            self.peers[target].relay(caller, slave, keys)
        self.count("enc_keys_delivered", number)
        audit.info("enc_keys master=%s slave=%s via=%s size=%d key_IDs=%s",
                   caller, slave, target, size, ",".join(k for k, _ in keys))
        return {"keys": [{"key_ID": kid, "key": base64.b64encode(m).decode()}
                         for kid, m in keys]}

    # -- ETSI 014 5.3 Get key with key IDs ---------------------------------------
    def dec_keys(self, caller, master, key_ids):
        self._require_local_sae(caller)
        self._target_kme(master)  # must be a known SAE
        if not key_ids:
            raise APIError(400, "key_IDs must not be empty")
        if len(key_ids) > self.k["max_per_request"]:
            raise APIError(400, f"at most {self.k['max_per_request']} key_IDs per request")
        if len(set(key_ids)) != len(key_ids):
            raise APIError(400, "duplicate key_ID in request")
        for kid in key_ids:
            if not isinstance(kid, str) or not _is_uuid(kid):
                raise APIError(400, "key_ID must be a UUID string", [{"key_ID": kid}])
        keys = self.store.take(master, caller, key_ids)
        self.count("dec_keys_delivered", len(keys))
        audit.info("dec_keys master=%s slave=%s key_IDs=%s", master, caller, ",".join(key_ids))
        return {"keys": [{"key_ID": kid, "key": k} for kid, k in keys]}

    # -- peer endpoints --------------------------------------------------------
    def _require_peer(self, caller):
        if caller not in self.peers:
            raise APIError(401, "client certificate is not a configured peer KME")
        return self.peers[caller]

    def peer_ping(self, caller):
        self._require_peer(caller)
        return {"kme_id": self.kme_id, "free_capacity": self.store.free(), "time": _now_iso()}

    def peer_relay(self, caller, req):
        peer = self._require_peer(caller)
        master, slave, items = req.get("master_SAE_ID"), req.get("slave_SAE_ID"), req.get("keys")
        if master not in peer.saes:
            raise APIError(400, f"{master!r} is not an SAE of peer {peer.kme_id}")
        if slave not in self.local_saes:
            raise APIError(400, f"{slave!r} is not an SAE of this KME")
        if not isinstance(items, list) or not 1 <= len(items) <= self.k["max_per_request"]:
            raise APIError(400, "keys must be a non-empty list within max_per_request")
        keys = []
        for it in items:
            try:
                kid = it["key_ID"]
                material = base64.b64decode(it["key"], validate=True)
            except (KeyError, TypeError, ValueError):
                raise APIError(400, "malformed key entry") from None
            if not isinstance(kid, str) or not _is_uuid(kid):
                raise APIError(400, "key_ID must be a UUID string")
            self._size(len(material) * 8)
            keys.append((kid, material))
        self.store.add(master, slave, keys)
        self.count("keys_relayed_in", len(keys))
        audit.info("relay_in from=%s master=%s slave=%s key_IDs=%s", peer.kme_id, master, slave,
                   ",".join(k for k, _ in keys))
        return {"stored": len(keys), "free_capacity": self.store.free()}

    # -- extension: live health ----------------------------------------------------
    def health(self, caller):
        if caller not in self.local_saes and caller not in self.peers:
            raise APIError(401, "unknown client")
        peers = [p.describe() for p in self.peers.values()]
        degraded = any(p["state"] != "up" for p in peers)
        with self._clock:
            counters = dict(self.counters)
        return {
            "status": "degraded" if degraded else "ok",
            "kme_id": self.kme_id,
            "version": VERSION,
            "time": _now_iso(),
            "uptime_seconds": int(time.time() - self.started),
            "tls": {"protocol": "TLSv1.3", "key_exchange_groups": list(pqtls.GROUPS),
                    "ciphers": list(pqtls.ALLOWED_CIPHERS)},
            "local_saes": sorted(self.local_saes),
            "key_store": {"stored": self.store.count(), "free": self.store.free(),
                          "max": self.k["max_stored"], "ttl_seconds": self.k["ttl_seconds"]},
            "peers": peers,
            "counters": counters,
        }

    # -- background peer monitor -------------------------------------------------
    def monitor(self, stop):
        """Ping all peers in parallel, so one dead PC cannot delay the others."""
        from concurrent.futures import ThreadPoolExecutor

        def ping(p):
            try:
                p.ping()
            except APIError:
                pass  # state already recorded

        with ThreadPoolExecutor(max_workers=min(32, max(1, len(self.peers)))) as pool:
            while not stop.is_set():
                list(pool.map(ping, self.peers.values()))
                interval = self.cfg["peer_check_interval"]
                if any(p.state != "up" for p in self.peers.values()):
                    interval = min(interval, 5.0)  # notice recovered peers quickly
                stop.wait(interval)


def _is_uuid(s):
    try:
        uuid.UUID(s)
        return True
    except ValueError:
        return False


# ---------------------------------------------------------------------------
# HTTP layer
# ---------------------------------------------------------------------------
_ROUTE = re.compile(r"^/api/v1/keys/([^/]+)/(status|enc_keys|dec_keys)$")


class KMEHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = f"PQC-KME/{VERSION}"
    sys_version = ""

    def __init__(self, channel, client_address, kme, caller):
        self.channel, self.kme, self.caller = channel, kme, caller
        super().__init__(channel, client_address, None)

    # wire http.server to the TLS channel
    def setup(self):
        self.connection = self.request
        self.rfile = io.BufferedReader(pqtls.ChannelReader(self.channel), 65536)
        self.wfile = pqtls.ChannelWriter(self.channel)

    def finish(self):
        pass

    def handle(self):
        self.close_connection = True
        self.handle_one_request()
        served = 1
        while not self.close_connection and served < MAX_REQUESTS_PER_CONNECTION:
            self.handle_one_request()
            served += 1

    def log_message(self, fmt, *args):
        log.debug("%s %s: " + fmt, self.client_address[0], self.caller, *args)

    def log_request(self, code="-", size="-"):
        log.info("%s %s \"%s\" %s", self.client_address[0], self.caller, self.requestline, code)

    # JSON error body (ETSI 014 Error object) for everything, including parse errors
    def send_error(self, code, message=None, explain=None):
        self.close_connection = True
        self._json(code, {"message": message or self.responses.get(code, ("Error",))[0]})

    def _json(self, code, obj):
        body = json.dumps(obj, separators=(",", ":")).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        if self.close_connection:
            self.send_header("Connection", "close")
        self.end_headers()
        if getattr(self, "command", None) != "HEAD":
            self.wfile.write(body)

    def _body(self):
        if self.headers.get("Transfer-Encoding"):
            raise APIError(400, "Transfer-Encoding is not supported; send Content-Length")
        try:
            length = int(self.headers.get("Content-Length", ""))
        except ValueError:
            raise APIError(400, "Content-Length required") from None
        if length < 0 or length > MAX_BODY:
            raise APIError(413, "request body too large")
        raw = self.rfile.read(length)
        if len(raw) != length:
            raise APIError(400, "truncated request body")
        try:
            data = json.loads(raw)
        except ValueError:
            raise APIError(400, "request body is not valid JSON") from None
        if not isinstance(data, dict):
            raise APIError(400, "request body must be a JSON object")
        return data

    def do_GET(self):
        self._dispatch("GET")

    def do_POST(self):
        self._dispatch("POST")

    def _dispatch(self, method):
        self.kme.count("requests")
        try:
            self._json(200, self._route(method))
        except APIError as e:
            self.kme.count("errors")
            self.close_connection = True  # unread body / bad client: start clean
            if e.status >= 500:
                log.warning("%s %s -> %d %s", self.caller, self.path, e.status, e.message)
            body = {"message": e.message}
            if e.details:
                body["details"] = e.details
            self._json(e.status, body)
        except (ConnectionError, TimeoutError, pqtls.PQTLSError):
            self.close_connection = True
            raise
        except Exception:
            self.kme.count("errors")
            log.exception("internal error on %s", self.path)
            self.close_connection = True
            self._json(503, {"message": "internal server error"})

    def _route(self, method):
        url = urllib.parse.urlsplit(self.path)
        query = urllib.parse.parse_qs(url.query, keep_blank_values=True)
        kme, caller = self.kme, self.caller

        if url.path == "/health" and method == "GET":
            return kme.health(caller)
        if url.path == "/internal/v1/ping" and method == "GET":
            return kme.peer_ping(caller)
        if url.path == "/internal/v1/keys" and method == "POST":
            return kme.peer_relay(caller, self._body())

        m = _ROUTE.match(url.path)
        if not m:
            if url.path in ("/health", "/internal/v1/ping", "/internal/v1/keys"):
                raise APIError(405, "method not allowed")
            raise APIError(404, "not found")
        sae_id, op = urllib.parse.unquote(m.group(1)), m.group(2)
        if not ID_RE.match(sae_id):
            raise APIError(400, "invalid SAE_ID")

        if op == "status":
            if method != "GET":
                raise APIError(405, "method not allowed")
            return kme.status(caller, sae_id)
        if op == "enc_keys":
            if method == "POST":
                req = self._body()
            else:
                req = {}
                for name in ("number", "size"):
                    if name in query:
                        try:
                            req[name] = int(query[name][-1])
                        except ValueError:
                            raise APIError(400, f"{name} must be an integer") from None
            return kme.enc_keys(caller, sae_id, req)
        # dec_keys
        if method == "POST":
            body = self._body()
            ids = body.get("key_IDs")
            if not isinstance(ids, list) or not all(isinstance(i, dict) for i in ids):
                raise APIError(400, "key_IDs must be a list of {\"key_ID\": ...} objects")
            key_ids = [i.get("key_ID") for i in ids]
        else:
            key_ids = query.get("key_ID", [])
        return kme.dec_keys(caller, sae_id, key_ids)


def handle_connection(kme, sock, addr):
    peer = f"{addr[0]}:{addr[1]}"
    ch = None
    try:
        ch = pqtls.accept(kme.server_ctx, sock, timeout=kme.cfg["timeout"],
                          session_timeout=kme.cfg["session_timeout"])
        caller = ch.peer_common_name()
        log.debug("%s handshake ok: %s %s caller=%s", peer, ch.group, ch.cipher, caller)
        KMEHandler(ch, addr, kme, caller)
    except (pqtls.PQTLSError, pqtls.ProtocolError, ConnectionError, TimeoutError) as e:
        log.info("%s connection closed: %s", peer, e)
    finally:
        if ch is not None:
            ch.close()
        else:
            sock.close()


def run(kme, listener, stop):
    monitor = threading.Thread(target=kme.monitor, args=(stop,), daemon=True)
    monitor.start()
    pqtls.serve_forever(listener, lambda s, a: handle_connection(kme, s, a),
                        max_connections=kme.cfg["max_connections"], stop=stop)


def main():
    ap = argparse.ArgumentParser(description="ETSI GS QKD 014 KME over post-quantum TLS")
    ap.add_argument("--config", required=True)
    ap.add_argument("--log-level", default="INFO")
    ap.add_argument("--log-file", help="write logs here (rotated at 10 MB, 5 files kept)")
    ap.add_argument("--check", action="store_true",
                    help="validate config and certificates, print a summary, exit")
    args = ap.parse_args()
    handlers = None
    if args.log_file:
        from logging.handlers import RotatingFileHandler

        os.makedirs(os.path.dirname(os.path.abspath(args.log_file)), exist_ok=True)
        handlers = [RotatingFileHandler(args.log_file, maxBytes=10 << 20, backupCount=5,
                                        encoding="utf-8")]
    logging.basicConfig(level=args.log_level.upper(), handlers=handlers,
                        format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    try:
        cfg = load_config(args.config)
        kme = KME(cfg)
    except (ValueError, OSError, pqtls.SSL.Error) as e:
        log.error("startup failed: %s", e)
        if args.check:
            print(f"CONFIG ERROR: {e}", file=sys.stderr)
        return 2
    if args.check:
        print(f"OK {cfg['kme_id']} port={cfg['port']} local_saes={','.join(cfg['local_saes'])} "
              f"peers={len(cfg['peers'])}")
        print("PEER_HOSTS " + " ".join(sorted({p["host"] for p in cfg["peers"]})))
        return 0

    with socket.create_server((cfg["host"], cfg["port"])) as listener:
        log.info("%s listening on %s:%d; local SAEs: %s; peers: %s; TLS groups: %s",
                 cfg["kme_id"], cfg["host"], cfg["port"], ", ".join(cfg["local_saes"]),
                 ", ".join(f"{p['kme_id']}@{p['host']}:{p['port']}" for p in cfg["peers"])
                 or "none", ", ".join(pqtls.GROUPS))
        stop = threading.Event()
        try:
            run(kme, listener, stop)
        except KeyboardInterrupt:
            log.info("shutting down")
            stop.set()
    return 0


if __name__ == "__main__":
    sys.exit(main())
