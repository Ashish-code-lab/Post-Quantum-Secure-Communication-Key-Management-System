"""
Tests for the post-quantum TLS transport.  Run:  python -m unittest -v
"""

import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest

import pqtls  # must be imported before anything else loads OpenSSL
import alice
import bob
import make_certs

HERE = os.path.dirname(os.path.abspath(__file__))


def _clean_env(**extra):
    env = {k: v for k, v in os.environ.items() if k not in ("OPENSSL_CONF", "PQTLS_GROUPS")}
    env.update(extra)
    return env


class Server:
    """Runs bob.serve() on an ephemeral port in a background thread."""

    def __init__(self, certs, client_ca=None, timeout=5.0, max_message=pqtls.MAX_MESSAGE):
        self.args = bob.build_parser().parse_args([])
        self.args.timeout = timeout
        self.args.session_timeout = 10.0
        self.args.max_message = max_message
        ctx = pqtls.server_context(os.path.join(certs, "bob.pem"),
                                   os.path.join(certs, "bob.key"), client_ca)
        self.listener = socket.create_server(("127.0.0.1", 0))
        self.port = self.listener.getsockname()[1]
        self.stop = threading.Event()
        self.thread = threading.Thread(target=bob.serve,
                                       args=(ctx, self.listener, self.args, self.stop),
                                       daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.stop.set()
        self.thread.join(5)
        self.listener.close()


class PQTLSTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory()
        cls.certs = os.path.join(cls._tmp.name, "certs")
        cls.other = os.path.join(cls._tmp.name, "other")
        make_certs.generate(cls.certs)
        make_certs.generate(cls.other)  # an unrelated CA
        cls.ca = os.path.join(cls.certs, "ca.pem")

    @classmethod
    def tearDownClass(cls):
        cls._tmp.cleanup()

    def client(self, ca=None, cert=None, key=None):
        return pqtls.client_context(ca or self.ca, cert, key)

    # -- happy paths ----------------------------------------------------------
    def test_default_is_hybrid_mlkem768(self):
        with Server(self.certs) as s:
            group, cipher = alice.send_message(self.client(), "127.0.0.1", s.port, b"hi",
                                               server_name="localhost")
        self.assertEqual(group, "X25519MLKEM768")
        self.assertIn(cipher, pqtls.ALLOWED_CIPHERS)

    def test_ip_address_identity(self):
        with Server(self.certs) as s:
            group, _ = alice.send_message(self.client(), "127.0.0.1", s.port, b"hi")
        self.assertIn(group, pqtls.ML_KEM_GROUPS)

    def test_pure_mlkem1024_via_cli(self):
        with Server(self.certs) as s:
            r = subprocess.run(
                [sys.executable, os.path.join(HERE, "alice.py"), "--port", str(s.port),
                 "--ca", self.ca, "-m", "cnsa"],
                env=_clean_env(PQTLS_GROUPS="MLKEM1024"), capture_output=True, text=True,
                timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("MLKEM1024", r.stderr)

    def test_large_message(self):
        with Server(self.certs) as s:
            alice.send_message(self.client(), "127.0.0.1", s.port,
                               os.urandom(pqtls.MAX_MESSAGE // 2).hex().encode())

    def test_mutual_tls(self):
        with Server(self.certs, client_ca=self.ca) as s:
            ctx = self.client(cert=os.path.join(self.certs, "alice.pem"),
                              key=os.path.join(self.certs, "alice.key"))
            alice.send_message(ctx, "127.0.0.1", s.port, b"hi")
            with self.assertRaises((pqtls.PQTLSError, ConnectionError)):
                alice.send_message(self.client(), "127.0.0.1", s.port, b"no cert")

    # -- rejections -----------------------------------------------------------
    def test_wrong_server_name_rejected(self):
        with Server(self.certs) as s:
            with self.assertRaisesRegex(pqtls.PQTLSError, "does not match"):
                alice.send_message(self.client(), "127.0.0.1", s.port, b"x",
                                   server_name="evil.example")

    def test_untrusted_ca_rejected(self):
        with Server(self.certs) as s:
            ctx = self.client(ca=os.path.join(self.other, "ca.pem"))
            with self.assertRaisesRegex(pqtls.PQTLSError, "handshake failed"):
                alice.send_message(ctx, "127.0.0.1", s.port, b"x")

    def test_classical_only_client_rejected(self):
        """A TLS 1.3 client offering only classical ECDHE must not get in."""
        script = (
            "import socket, ssl, sys\n"
            "ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)\n"
            "ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE\n"
            "ctx.minimum_version = ssl.TLSVersion.TLSv1_3\n"
            "ctx.set_ecdh_curve('prime256v1')\n"
            "try:\n"
            "    s = ctx.wrap_socket(socket.create_connection(('127.0.0.1', int(sys.argv[1]))))\n"
            "    s.sendall(b'\\0\\0\\0\\1x'); s.recv(10)\n"
            "except (ssl.SSLError, OSError) as e:\n"
            "    print('rejected', e); sys.exit(3)\n"
            "print('CONNECTED'); sys.exit(0)\n"
        )
        with Server(self.certs) as s:
            r = subprocess.run([sys.executable, "-c", script, str(s.port)], env=_clean_env(),
                               capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 3, r.stdout + r.stderr)

    def test_non_mlkem_group_config_refused(self):
        r = subprocess.run([sys.executable, "-c", "import pqtls"], cwd=HERE,
                           env=_clean_env(PQTLS_GROUPS="X25519:MLKEM768"),
                           capture_output=True, text=True, timeout=60)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("non-ML-KEM", r.stderr)

    def test_oversized_message_rejected(self):
        with Server(self.certs, max_message=100) as s:
            with self.assertRaises((ConnectionError, TimeoutError)):
                alice.send_message(self.client(), "127.0.0.1", s.port, b"x" * 1000, timeout=5)

    def test_idle_client_is_dropped(self):
        with Server(self.certs, timeout=0.5) as s:
            raw = socket.create_connection(("127.0.0.1", s.port))
            raw.settimeout(10)
            start = time.monotonic()
            try:
                data = raw.recv(1)  # server should give up and close
            except ConnectionResetError:
                data = b""
            raw.close()
        self.assertEqual(data, b"")
        self.assertLess(time.monotonic() - start, 5)


if __name__ == "__main__":
    unittest.main()
