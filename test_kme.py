"""
Tests for the ETSI GS QKD 014 KME service.  Run:  python -m unittest -v test_kme
"""

import base64
import json
import os
import socket
import tempfile
import threading
import time
import unittest
import uuid

import pqtls  # must be imported before anything else loads OpenSSL
import kme
import make_certs
from kme_client import KMEClient, KMEError, https_request

STATUS_FIELDS = {
    "source_KME_ID", "target_KME_ID", "master_SAE_ID", "slave_SAE_ID", "key_size",
    "stored_key_count", "max_key_count", "max_key_per_request", "max_key_size",
    "min_key_size", "max_SAE_ID_count",
}


class Node:
    """One KME running in a background thread."""

    def __init__(self, tmp, name, listener, cfg):
        path = os.path.join(tmp, f"{name}.json")
        with open(path, "w") as f:
            json.dump(cfg, f)
        self.kme = kme.KME(kme.load_config(path))
        self.listener, self.stop = listener, threading.Event()
        self.port = listener.getsockname()[1]
        self.thread = threading.Thread(target=kme.run, args=(self.kme, listener, self.stop),
                                       daemon=True)
        self.thread.start()

    def shutdown(self):
        self.stop.set()
        self.thread.join(5)
        self.listener.close()


def _cfg(certs, kme_id, stem, port, local, peers):
    return {
        "kme_id": kme_id,
        "listen": {"host": "127.0.0.1", "port": port},
        "tls": {"cert": f"{certs}/{stem}.pem", "key": f"{certs}/{stem}.key",
                "ca": f"{certs}/ca.pem"},
        "local_saes": local,
        "peers": peers,
        "keys": {"default_size": 256, "min_size": 64, "max_size": 1024,
                 "max_per_request": 16, "max_stored": 1000, "ttl_seconds": 60},
        "timeout": 5,
        "peer_check_interval": 0.2,
    }


class KMETest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory()
        tmp = cls._tmp.name
        cls.certs = certs = os.path.join(tmp, "certs")
        make_certs.generate(certs)
        ca_cert, ca_key = make_certs._load_ca(certs)
        for stem, cn in (("sae_eve", "SAE_EVE"), ("sae_mallory", "SAE_MALLORY")):
            make_certs._save(certs, stem, *make_certs.make_leaf(ca_cert, ca_key, cn, "sae"))

        la, lb, ls = (socket.create_server(("127.0.0.1", 0)) for _ in range(3))
        pa, pb = la.getsockname()[1], lb.getsockname()[1]
        cls.a = Node(tmp, "a", la, _cfg(certs, "KME_A", "kme_a", pa, ["SAE_ALICE"], [
            {"kme_id": "KME_B", "host": "127.0.0.1", "port": pb, "server_name": "localhost",
             "saes": ["SAE_BOB", "SAE_EVE"]}]))
        cls.b = Node(tmp, "b", lb, _cfg(certs, "KME_B", "kme_b", pb, ["SAE_BOB", "SAE_EVE"], [
            {"kme_id": "KME_A", "host": "127.0.0.1", "port": pa, "server_name": "localhost",
             "saes": ["SAE_ALICE"]}]))
        # a single-site KME where both SAEs are local
        cls.s = Node(tmp, "s", ls, _cfg(certs, "KME_A", "kme_a", ls.getsockname()[1],
                                        ["SAE_ALICE", "SAE_BOB"], []))
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline and any(
                p.state != "up" for n in (cls.a, cls.b) for p in n.kme.peers.values()):
            time.sleep(0.1)

    @classmethod
    def tearDownClass(cls):
        for n in (cls.a, cls.b, cls.s):
            n.shutdown()
        cls._tmp.cleanup()

    def client(self, node, stem):
        return KMEClient("127.0.0.1", node.port, ca=f"{self.certs}/ca.pem",
                         cert=f"{self.certs}/{stem}.pem", key=f"{self.certs}/{stem}.key",
                         server_name="localhost", timeout=5)

    def raw(self, node, stem, method, path, body=None):
        ctx = pqtls.client_context(f"{self.certs}/ca.pem", f"{self.certs}/{stem}.pem",
                                   f"{self.certs}/{stem}.key")
        status, data, _ = https_request(ctx, "127.0.0.1", node.port, method, path, body,
                                        server_name="localhost", timeout=5)
        return status, data

    def assertError(self, status, fn, *args):
        with self.assertRaises(KMEError) as cm:
            fn(*args)
        self.assertEqual(cm.exception.status, status, cm.exception.body)
        self.assertIsInstance(cm.exception.body.get("message"), str)
        return cm.exception.body

    # -- ETSI 014 5.1 -----------------------------------------------------------
    def test_status_fields_and_live_link(self):
        alice = self.client(self.a, "sae_alice")
        st = alice.status("SAE_BOB")
        self.assertTrue(STATUS_FIELDS <= st.keys())
        self.assertEqual((st["source_KME_ID"], st["target_KME_ID"]), ("KME_A", "KME_B"))
        self.assertEqual((st["master_SAE_ID"], st["slave_SAE_ID"]), ("SAE_ALICE", "SAE_BOB"))
        self.assertGreater(st["stored_key_count"], 0)
        self.assertEqual(st["status_extension"]["link"]["state"], "up")
        self.assertIn(st["status_extension"]["link"]["tls_group"], pqtls.ML_KEM_GROUPS)
        self.assertIn(alice.last_tls_group, pqtls.ML_KEM_GROUPS)

    # -- ETSI 014 5.2 + 5.3 across two KMEs -----------------------------------------
    def test_keys_match_across_kmes_and_are_single_use(self):
        keys = self.client(self.a, "sae_alice").get_key("SAE_BOB", number=3, size=512)
        self.assertEqual(len(keys), 3)
        for k in keys:
            uuid.UUID(k["key_ID"])
            self.assertEqual(len(base64.b64decode(k["key"])), 64)
        bob = self.client(self.b, "sae_bob")
        got = bob.get_key_with_ids("SAE_ALICE", [k["key_ID"] for k in keys])
        self.assertEqual(got, keys)
        self.assertError(400, bob.get_key_with_ids, "SAE_ALICE", [keys[0]["key_ID"]])

    def test_get_method_variants(self):
        st, data = self.raw(self.a, "sae_alice", "GET",
                            "/api/v1/keys/SAE_BOB/enc_keys?number=2&size=128")
        self.assertEqual(st, 200, data)
        self.assertEqual(len(data["keys"]), 2)
        kid = data["keys"][0]["key_ID"]
        st, got = self.raw(self.b, "sae_bob", "GET", f"/api/v1/keys/SAE_ALICE/dec_keys?key_ID={kid}")
        self.assertEqual(st, 200, got)
        self.assertEqual(got["keys"], data["keys"][:1])

    def test_default_size(self):
        k = self.client(self.a, "sae_alice").get_key("SAE_BOB")[0]
        self.assertEqual(len(base64.b64decode(k["key"])), 32)

    def test_single_kme_mode(self):
        keys = self.client(self.s, "sae_alice").get_key("SAE_BOB", 2)
        got = self.client(self.s, "sae_bob").get_key_with_ids("SAE_ALICE",
                                                              [k["key_ID"] for k in keys])
        self.assertEqual(got, keys)

    # -- authorisation ------------------------------------------------------------
    def test_other_sae_cannot_take_keys(self):
        keys = self.client(self.a, "sae_alice").get_key("SAE_BOB")
        eve = self.client(self.b, "sae_eve")
        self.assertError(400, eve.get_key_with_ids, "SAE_ALICE", [keys[0]["key_ID"]])
        # still available to the right slave
        self.client(self.b, "sae_bob").get_key_with_ids("SAE_ALICE", [keys[0]["key_ID"]])

    def test_unregistered_sae_rejected(self):
        self.assertError(401, self.client(self.a, "sae_mallory").status, "SAE_BOB")

    def test_sae_must_use_its_own_kme(self):
        self.assertError(401, self.client(self.b, "sae_alice").get_key, "SAE_BOB")

    def test_sae_cannot_call_peer_endpoints(self):
        st, data = self.raw(self.b, "sae_bob", "POST", "/internal/v1/keys", {"keys": []})
        self.assertEqual(st, 401, data)

    # -- validation ---------------------------------------------------------------
    def test_request_validation(self):
        alice = self.client(self.a, "sae_alice")
        self.assertError(400, alice.get_key, "SAE_BOB", 1, 100)       # not multiple of 8
        self.assertError(400, alice.get_key, "SAE_BOB", 1, 4096)      # above max_key_size
        self.assertError(400, alice.get_key, "SAE_BOB", 17)           # above max_key_per_request
        self.assertError(400, alice.get_key, "SAE_NOBODY")            # unknown SAE
        self.assertError(400, alice.get_key, "SAE_ALICE")             # to itself
        st, data = self.raw(self.a, "sae_alice", "POST", "/api/v1/keys/SAE_BOB/enc_keys",
                            {"number": 1, "additional_slave_SAE_IDs": ["SAE_EVE"]})
        self.assertEqual(st, 400, data)
        st, data = self.raw(self.a, "sae_alice", "POST", "/api/v1/keys/SAE_BOB/enc_keys",
                            {"extension_mandatory": [{"x": 1}]})
        self.assertEqual(st, 400, data)
        bob = self.client(self.b, "sae_bob")
        self.assertError(400, bob.get_key_with_ids, "SAE_ALICE", ["not-a-uuid"])
        self.assertError(400, bob.get_key_with_ids, "SAE_ALICE", [str(uuid.uuid4())])

    def test_unknown_path_and_method(self):
        st, data = self.raw(self.a, "sae_alice", "GET", "/api/v1/nothing")
        self.assertEqual(st, 404)
        self.assertIn("message", data)
        st, data = self.raw(self.a, "sae_alice", "POST", "/api/v1/keys/SAE_BOB/status", {})
        self.assertEqual(st, 405)

    # -- live status ------------------------------------------------------------------
    def test_health(self):
        h = self.client(self.a, "sae_alice").health()
        self.assertEqual(h["kme_id"], "KME_A")
        self.assertEqual(h["status"], "ok")
        self.assertEqual(h["peers"][0]["state"], "up")
        self.assertEqual(h["tls"]["key_exchange_groups"], list(pqtls.GROUPS))


class PeerDownTest(unittest.TestCase):
    def test_peer_down_reports_and_fails_safely(self):
        with tempfile.TemporaryDirectory() as tmp:
            certs = os.path.join(tmp, "certs")
            make_certs.generate(certs)
            dead = socket.create_server(("127.0.0.1", 0))
            dead_port = dead.getsockname()[1]
            dead.close()  # nothing listens here
            la = socket.create_server(("127.0.0.1", 0))
            a = Node(tmp, "a", la, _cfg(certs, "KME_A", "kme_a", 0, ["SAE_ALICE"], [
                {"kme_id": "KME_B", "host": "127.0.0.1", "port": dead_port,
                 "server_name": "localhost", "saes": ["SAE_BOB"]}]))
            try:
                peer = a.kme.peers["KME_B"]
                deadline = time.monotonic() + 15  # Windows takes ~2 s to refuse a connect
                while peer.state == "unknown" and time.monotonic() < deadline:
                    time.sleep(0.1)
                alice = KMEClient("127.0.0.1", a.port, ca=f"{certs}/ca.pem",
                                  cert=f"{certs}/sae_alice.pem", key=f"{certs}/sae_alice.key",
                                  server_name="localhost", timeout=5)
                st = alice.status("SAE_BOB")
                self.assertEqual(st["stored_key_count"], 0)
                self.assertEqual(st["status_extension"]["link"]["state"], "down")
                self.assertEqual(alice.health()["status"], "degraded")
                with self.assertRaises(KMEError) as cm:
                    alice.get_key("SAE_BOB")
                self.assertEqual(cm.exception.status, 503)
            finally:
                a.shutdown()


class NetworkTest(unittest.TestCase):
    """make_network.py mesh: every ordered pair of PCs can share keys."""

    def test_full_mesh_any_pair(self):
        import make_network

        with tempfile.TemporaryDirectory() as tmp:
            listeners = [socket.create_server(("127.0.0.1", 0)) for _ in range(5)]
            names = [f"PC{i:02d}" for i in range(1, 6)]
            inv = {"listen_host": "127.0.0.1", "peer_check_interval": 0.5, "timeout": 5,
                   "nodes": [{"name": n, "address": "127.0.0.1",
                              "port": l.getsockname()[1]} for n, l in zip(names, listeners)]}
            inv_path = os.path.join(tmp, "network.json")
            with open(inv_path, "w") as f:
                json.dump(inv, f)
            out = os.path.join(tmp, "deploy")
            make_network.build(inv_path, out)
            _, again = make_network.build(inv_path, out)  # re-run keeps existing certs
            self.assertEqual(again, 0)

            nodes = {}
            try:
                for n, l in zip(names, listeners):
                    with open(os.path.join(out, n, "kme.json")) as f:
                        cfg = json.load(f)
                    # Node saves the config elsewhere, so make its file paths absolute
                    cfg["tls"] = {k: os.path.join(out, n, v) for k, v in cfg["tls"].items()}
                    nodes[n] = Node(tmp, n, l, cfg)
                for n in names:
                    self.assertEqual(len(nodes[n].kme.peers), 4)

                def client(n):
                    d = os.path.join(out, n)
                    return KMEClient("127.0.0.1", nodes[n].port, ca=f"{d}/ca.pem",
                                     cert=f"{d}/sae_{n.lower()}.pem",
                                     key=f"{d}/sae_{n.lower()}.key",
                                     server_name="localhost", timeout=5)

                for m in names:
                    for s in names:
                        if m == s:
                            continue
                        keys = client(m).get_key(f"SAE_{s}", number=1)
                        got = client(s).get_key_with_ids(f"SAE_{m}", [keys[0]["key_ID"]])
                        self.assertEqual(got, keys, f"{m} -> {s}")
            finally:
                for node in nodes.values():
                    node.shutdown()


class ConfigTest(unittest.TestCase):
    def _load(self, cfg):
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
            json.dump(cfg, f)
        try:
            return kme.load_config(f.name)
        finally:
            os.unlink(f.name)

    def base(self):
        return {"kme_id": "KME_A", "listen": {"port": 1},
                "tls": {"cert": "c", "key": "k", "ca": "a"}, "local_saes": ["S1"]}

    def test_valid_minimal(self):
        self.assertEqual(self._load(self.base())["keys"]["default_size"], 256)

    def test_rejects_bad_configs(self):
        bad = [
            dict(self.base(), local_saes=[]),
            dict(self.base(), local_saes=["bad id!"]),
            dict(self.base(), keys={"default_size": 100}),
            dict(self.base(), peers=[{"kme_id": "KME_B", "host": "h", "port": 1,
                                      "saes": ["S1"]}]),
            dict(self.base(), local_saes=["KME_A"]),
        ]
        for cfg in bad:
            with self.assertRaises(ValueError, msg=cfg):
                self._load(cfg)


if __name__ == "__main__":
    unittest.main()
