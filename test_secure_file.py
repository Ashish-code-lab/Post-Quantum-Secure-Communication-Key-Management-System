"""
Tests for secure_file.py against two real KMEs.  Run:  python -m unittest -v test_secure_file
"""

import io
import os
import socket
import tempfile
import threading
import unittest

import pqtls  # must be imported before anything else loads OpenSSL
import make_certs
import secure_file
from secure_file import SecureFileError
from test_kme import Node, _cfg


class SecureFileTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory()
        tmp = cls._tmp.name
        certs = os.path.join(tmp, "certs")
        make_certs.generate(certs)
        ca_cert, ca_key = make_certs._load_ca(certs)
        make_certs._save(certs, "sae_eve", *make_certs.make_leaf(ca_cert, ca_key, "SAE_EVE", "sae"))
        la, lb = (socket.create_server(("127.0.0.1", 0)) for _ in range(2))
        pa, pb = la.getsockname()[1], lb.getsockname()[1]
        cls.a = Node(tmp, "a", la, _cfg(certs, "KME_A", "kme_a", pa, ["SAE_ALICE"], [
            {"kme_id": "KME_B", "host": "127.0.0.1", "port": pb, "server_name": "localhost",
             "saes": ["SAE_BOB", "SAE_EVE"]}]))
        cls.b = Node(tmp, "b", lb, _cfg(certs, "KME_B", "kme_b", pb, ["SAE_BOB", "SAE_EVE"], [
            {"kme_id": "KME_A", "host": "127.0.0.1", "port": pa, "server_name": "localhost",
             "saes": ["SAE_ALICE"]}]))
        kw = dict(host="127.0.0.1", server_name="localhost")
        cls.alice = secure_file.open_kme(certs, "sae_alice", port=pa, **kw)
        cls.bob = secure_file.open_kme(certs, "sae_bob", port=pb, **kw)
        cls.eve = secure_file.open_kme(certs, "sae_eve", port=pb, **kw)

    @classmethod
    def tearDownClass(cls):
        cls.a.shutdown()
        cls.b.shutdown()
        cls._tmp.cleanup()

    def setUp(self):
        self.out = tempfile.mkdtemp(dir=self._tmp.name)

    def _encrypt(self, data, name="data.bin", chunk=1000):
        dst = io.BytesIO()
        key_id, digest = secure_file.encrypt_stream(self.alice, "SAE_BOB", io.BytesIO(data), dst,
                                                    name=name, size=len(data), chunk_size=chunk)
        return dst.getvalue(), key_id, digest

    def _listing(self):
        return sorted(os.listdir(self.out))

    def test_roundtrip_sizes(self):
        for size in (0, 1, 999, 1000, 1001, 2000, 4321):
            data = os.urandom(size)
            blob, _, digest = self._encrypt(data, name=f"f{size}.bin")
            path, digest2, h = secure_file.decrypt_stream(self.bob, io.BytesIO(blob), self.out)
            with open(path, "rb") as f:
                self.assertEqual(f.read(), data, size)
            self.assertEqual(digest, digest2)
            self.assertEqual(h["master_SAE_ID"], "SAE_ALICE")

    def test_key_is_single_use(self):
        blob, _, _ = self._encrypt(b"secret")
        secure_file.decrypt_stream(self.bob, io.BytesIO(blob), self.out)
        with self.assertRaises(SecureFileError):
            secure_file.decrypt_stream(self.bob, io.BytesIO(blob), self.out)

    def test_tampering_detected_and_nothing_written(self):
        blob, _, _ = self._encrypt(os.urandom(3000))
        bad = bytearray(blob)
        bad[-20] ^= 1
        with self.assertRaisesRegex(SecureFileError, "authentication"):
            secure_file.decrypt_stream(self.bob, io.BytesIO(bytes(bad)), self.out)
        self.assertEqual(self._listing(), [])

    def test_truncation_detected(self):
        blob, _, _ = self._encrypt(os.urandom(3000))
        last_chunk = 4 + (3000 % 1000 or 1000) + 16
        with self.assertRaises(SecureFileError):
            secure_file.decrypt_stream(self.bob, io.BytesIO(blob[:-last_chunk]), self.out)
        self.assertEqual(self._listing(), [])

    def test_header_tampering_detected(self):
        blob, _, _ = self._encrypt(b"x" * 10, name="a.txt")
        bad = blob.replace(b'"name":"a.txt"', b'"name":"b.txt"')
        with self.assertRaises(SecureFileError):
            secure_file.decrypt_stream(self.bob, io.BytesIO(bad), self.out)

    def test_other_sae_cannot_decrypt(self):
        blob, _, _ = self._encrypt(b"for bob only")
        with self.assertRaisesRegex(SecureFileError, "for SAE_BOB"):
            secure_file.decrypt_stream(self.eve, io.BytesIO(blob), self.out)

    def test_cannot_send_to_self(self):
        with self.assertRaises(ValueError):
            secure_file.encrypt_stream(self.alice, "SAE_ALICE", io.BytesIO(b"x"), io.BytesIO(),
                                       name="x")

    def test_unsafe_name_is_sanitized(self):
        blob, _, _ = self._encrypt(b"x", name="..\\..\\evil.txt")
        path, _, _ = secure_file.decrypt_stream(self.bob, io.BytesIO(blob), self.out)
        self.assertEqual(os.path.dirname(os.path.abspath(path)), os.path.abspath(self.out))
        self.assertEqual(os.path.basename(path), "evil.txt")

    def test_network_send_receive(self):
        src = os.path.join(self._tmp.name, "report.pdf")
        data = os.urandom(2_500_000)
        with open(src, "wb") as f:
            f.write(data)
        ready, got = threading.Event(), {}

        def on_ready(port):
            got["port"] = port
            ready.set()

        t = threading.Thread(target=secure_file.serve, daemon=True, kwargs=dict(
            kme=self.bob, out_dir=self.out, host="127.0.0.1", port=0, once=True,
            on_file=lambda p, d, h, a: got.update(path=p), ready=on_ready))
        t.start()
        self.assertTrue(ready.wait(5))
        _, digest, reply = secure_file.send_file(self.alice, src, "SAE_BOB", "127.0.0.1",
                                                 got["port"])
        t.join(10)
        self.assertTrue(reply.startswith("OK report.pdf"))
        self.assertIn(digest, reply)
        with open(got["path"], "rb") as f:
            self.assertEqual(f.read(), data)


if __name__ == "__main__":
    unittest.main()
