#!/usr/bin/env python3
"""
chat.py - two-way encrypted chat between two PCs, using keys from the KME.

Both PCs run the same command, each pointing at the OTHER PC:
  PC01:  .venv\\Scripts\\python.exe chat.py 169.254.38.194 SAE_PC02
  PC02:  .venv\\Scripts\\python.exe chat.py <PC01 IP>      SAE_PC01

Type a message and press Enter to send it. Type /quit to leave.

For every message:
  sender:   gets a NEW key from its own KME (enc_keys), encrypts with AES-256-GCM,
            sends  key_ID + nonce + ciphertext  (never the key)
  receiver: gets the same key from its own KME by key_ID (dec_keys), decrypts
Each key is used for one message only.

Needs only pqtls.py, kme_client.py and the node folder. Port 9500 must be open
in the firewall on both PCs.
"""

import pqtls  # must be imported first (loads the post-quantum OpenSSL)

import base64
import glob
import json
import os
import socket
import sys
import threading
from datetime import datetime

from cryptography import x509
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.x509.oid import NameOID

from kme_client import KMEClient

NODE = "node"      # folder made by make_network.py
PORT = 9500        # both PCs listen on this port
MAX_LINE = 1 << 20

print_lock = threading.Lock()


def say(text):
    """Print without mixing up lines from the two threads."""
    with print_lock:
        print(f"\r{text}\n> ", end="", flush=True)


def sae_cert():
    found = glob.glob(os.path.join(NODE, "sae_*.pem"))
    if len(found) != 1:
        sys.exit(f"expected one sae_*.pem in {NODE}\\, found {len(found)}. "
                 "Run this from the project folder.")
    return found[0]


def my_kme():
    """A connection to this PC's own KME, using this PC's SAE certificate."""
    cert = sae_cert()
    return KMEClient("127.0.0.1", 8443, server_name="localhost",
                     ca=os.path.join(NODE, "ca.pem"), cert=cert, key=cert[:-4] + ".key")


def my_sae_id():
    with open(sae_cert(), "rb") as f:
        cert = x509.load_pem_x509_certificate(f.read())
    return cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value


# ---------------------------------------------------------------- sending
def send(me, peer_ip, peer_sae, text):
    k = my_kme().get_key(peer_sae, number=1, size=256)[0]          # new key from our KME
    key, key_id = base64.b64decode(k["key"]), k["key_ID"]
    nonce = os.urandom(12)
    header = json.dumps({"from": me, "to": peer_sae, "key_ID": key_id}).encode()
    ct = AESGCM(key).encrypt(nonce, text.encode(), header)          # header is authenticated too
    msg = {"header": base64.b64encode(header).decode(),
           "nonce": base64.b64encode(nonce).decode(),
           "ciphertext": base64.b64encode(ct).decode()}
    with socket.create_connection((peer_ip, PORT), timeout=15) as s:
        s.sendall(json.dumps(msg).encode() + b"\n")
        reply = s.makefile("rb").readline(4096).decode(errors="replace").strip()
    if reply != "OK":
        raise RuntimeError(f"the other side said: {reply or 'nothing'}")
    return key_id


# ---------------------------------------------------------------- receiving
def receive_one(me, conn):
    line = conn.makefile("rb").readline(MAX_LINE)
    msg = json.loads(line)
    header_raw = base64.b64decode(msg["header"])
    header = json.loads(header_raw)
    if header["to"] != me:
        raise ValueError(f"message is for {header['to']}, not for {me}")
    k = my_kme().get_key_with_ids(header["from"], [header["key_ID"]])[0]  # same key, by key_ID
    text = AESGCM(base64.b64decode(k["key"])).decrypt(
        base64.b64decode(msg["nonce"]), base64.b64decode(msg["ciphertext"]), header_raw)
    return header["from"], text.decode(errors="replace")


def listen(me):
    with socket.create_server(("0.0.0.0", PORT)) as server:
        while True:
            conn, addr = server.accept()
            with conn:
                conn.settimeout(15)
                try:
                    sender, text = receive_one(me, conn)
                    conn.sendall(b"OK\n")
                    say(f"[{datetime.now():%H:%M:%S}] {sender}: {text}")
                except Exception as e:
                    say(f"(could not read a message from {addr[0]}: {e})")
                    try:
                        conn.sendall(f"ERROR {e}\n".encode()[:4000])
                    except OSError:
                        pass


# ---------------------------------------------------------------- main
def main():
    if len(sys.argv) != 3:
        print(__doc__)
        return 1
    peer_ip, peer_sae = sys.argv[1], sys.argv[2]
    me = my_sae_id()
    if peer_sae == me:
        print(f"{peer_sae} is this PC. Give the OTHER PC's SAE_ID.")
        return 1

    try:
        my_kme().status(peer_sae)
    except Exception as e:
        print(f"warning: this PC's KME has no working link to {peer_sae} yet: {e}")

    threading.Thread(target=listen, args=(me,), daemon=True).start()
    print(f"You are {me}. Chatting with {peer_sae} at {peer_ip}:{PORT}. Type /quit to leave.")
    print("> ", end="", flush=True)
    while True:
        try:
            text = input()
        except (EOFError, KeyboardInterrupt):
            break
        if text.strip() == "/quit":
            break
        if not text.strip():
            print("> ", end="", flush=True)
            continue
        try:
            key_id = send(me, peer_ip, peer_sae, text)
            say(f"[{datetime.now():%H:%M:%S}] me: {text}   (key {key_id[:8]}...)")
        except Exception as e:
            say(f"(not sent: {e})")
    print("\nbye")
    return 0


if __name__ == "__main__":
    sys.exit(main())
