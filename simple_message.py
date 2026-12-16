#!/usr/bin/env python3
"""
simple_message.py - the smallest example of using the KME API.

  Sender                                        Receiver
  1. asks its own KME for a key  (enc_keys)
  2. encrypts the message with AES-256-GCM
  3. sends  key_ID + nonce + ciphertext  ---->  4. asks its own KME for the key with that key_ID (dec_keys)
                                                5. decrypts the message
  The key itself never goes over the network. Only its key_ID does.

Run in the project folder, using the project's Python:
  PC02 (receiver, start first):  .venv\\Scripts\\python.exe simple_message.py receive
  PC01 (sender):                 .venv\\Scripts\\python.exe simple_message.py send 169.254.38.194 SAE_PC02 "Hello PC02"
"""

import pqtls  # must be imported first (loads the post-quantum OpenSSL)

import base64
import glob
import json
import os
import socket
import sys

from cryptography import x509
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.x509.oid import NameOID

from kme_client import KMEClient

NODE = "node"   # folder made by make_network.py
PORT = 9500     # port the receiver listens on


def my_kme():
    """Connect to this PC's own KME using the SAE certificate in the node folder."""
    cert = glob.glob(os.path.join(NODE, "sae_*.pem"))[0]
    return KMEClient("127.0.0.1", 8443, server_name="localhost",
                     ca=os.path.join(NODE, "ca.pem"), cert=cert, key=cert[:-4] + ".key")


def my_sae_id():
    """This PC's SAE_ID, e.g. SAE_PC01 (the name inside its SAE certificate)."""
    with open(glob.glob(os.path.join(NODE, "sae_*.pem"))[0], "rb") as f:
        cert = x509.load_pem_x509_certificate(f.read())
    return cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value


def send(peer_ip, to_sae, text):
    # 1. Get a fresh 256-bit key from our own KME
    k = my_kme().get_key(to_sae, number=1, size=256)[0]
    key, key_id = base64.b64decode(k["key"]), k["key_ID"]
    print("got key_ID", key_id)

    # 2. Encrypt
    nonce = os.urandom(12)
    ciphertext = AESGCM(key).encrypt(nonce, text.encode(), None)

    # 3. Send key_ID + nonce + ciphertext (NOT the key)
    msg = {"from": my_sae_id(), "key_ID": key_id,
           "nonce": base64.b64encode(nonce).decode(),
           "ciphertext": base64.b64encode(ciphertext).decode()}
    with socket.create_connection((peer_ip, PORT), timeout=30) as s:
        s.sendall(json.dumps(msg).encode() + b"\n")
        print("receiver says:", s.makefile().readline().strip())


def receive():
    print(f"{my_sae_id()} waiting for messages on port {PORT} (Ctrl+C to stop)")
    with socket.create_server(("0.0.0.0", PORT)) as server:
        while True:
            conn, addr = server.accept()
            with conn:
                msg = json.loads(conn.makefile().readline())
                print(f"\nfrom {msg['from']} ({addr[0]}), key_ID {msg['key_ID']}")
                try:
                    # 4. Get the same key from our own KME, using the key_ID
                    k = my_kme().get_key_with_ids(msg["from"], [msg["key_ID"]])[0]
                    key = base64.b64decode(k["key"])
                    # 5. Decrypt
                    text = AESGCM(key).decrypt(base64.b64decode(msg["nonce"]),
                                               base64.b64decode(msg["ciphertext"]), None)
                    print("message:", text.decode())
                    conn.sendall(b"OK, decrypted\n")
                except Exception as e:
                    print("failed:", e)
                    conn.sendall(f"ERROR {e}\n".encode())


if __name__ == "__main__":
    if len(sys.argv) == 2 and sys.argv[1] == "receive":
        receive()
    elif len(sys.argv) == 5 and sys.argv[1] == "send":
        send(sys.argv[2], sys.argv[3], sys.argv[4])
    else:
        print(__doc__)
