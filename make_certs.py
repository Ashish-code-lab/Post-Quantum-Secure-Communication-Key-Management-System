#!/usr/bin/env python3
"""
make_certs.py - private ML-DSA (FIPS 204) PKI for pqtls, the KME service and the demo apps.

    python make_certs.py demo                 # CA + every certificate the demo needs
    python make_certs.py ca                   # only a new CA
    python make_certs.py issue --role sae --cn SAE_CAROL
    python make_certs.py issue --role kme --cn KME_C --names kme-c.example.com 10.0.0.7

Roles:
    kme     KME node: server + client auth (serves SAEs, talks to peer KMEs).
    sae     Secure Application Entity: client auth only. CN = SAE_ID.
    server  plain TLS server (bob.py).        client  plain TLS client (alice.py).

The certificate Common Name is the identity the KME uses for authorisation
(SAE_ID / KME_ID), so issue each CN only once.

Files (in --out, default certs/): ca.pem (trust anchor, distribute), ca.key
(keep OFFLINE), and <name>.pem / <name>.key per certificate.
"""

import argparse
import datetime
import ipaddress
import os
import sys

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import mldsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

ALGS = {
    "ml-dsa-44": mldsa.MLDSA44PrivateKey,
    "ml-dsa-65": mldsa.MLDSA65PrivateKey,
    "ml-dsa-87": mldsa.MLDSA87PrivateKey,
}
ROLES = {
    "kme": [ExtendedKeyUsageOID.SERVER_AUTH, ExtendedKeyUsageOID.CLIENT_AUTH],
    "sae": [ExtendedKeyUsageOID.CLIENT_AUTH],
    "server": [ExtendedKeyUsageOID.SERVER_AUTH],
    "client": [ExtendedKeyUsageOID.CLIENT_AUTH],
}
LOCAL_NAMES = ["localhost", "127.0.0.1"]


def _name(cn: str) -> x509.Name:
    return x509.Name([
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "PQC"),
        x509.NameAttribute(NameOID.COMMON_NAME, cn),
    ])


def _san(names):
    out = []
    for n in names:
        try:
            out.append(x509.IPAddress(ipaddress.ip_address(n)))
        except ValueError:
            out.append(x509.DNSName(n))
    return out


def _builder(subject, issuer, pub, days):
    now = datetime.datetime.now(datetime.timezone.utc)
    return (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(pub)
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=days))
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(pub), critical=False)
    )


def _key_usage(**on):
    flags = dict(digital_signature=False, content_commitment=False, key_encipherment=False,
                 data_encipherment=False, key_agreement=False, key_cert_sign=False,
                 crl_sign=False, encipher_only=False, decipher_only=False)
    flags.update(on)
    return x509.KeyUsage(**flags)


def make_ca(alg="ml-dsa-65", days=3650):
    key = ALGS[alg].generate()
    name = _name("PQC Root CA")
    cert = (
        _builder(name, name, key.public_key(), days)
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(_key_usage(key_cert_sign=True, crl_sign=True), critical=True)
        .sign(key, None)
    )
    return cert, key


def make_leaf(ca_cert, ca_key, cn, role, names=(), alg="ml-dsa-65", days=365):
    key = ALGS[alg].generate()
    builder = (
        _builder(_name(cn), ca_cert.subject, key.public_key(), days)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(_key_usage(digital_signature=True), critical=True)
        .add_extension(x509.ExtendedKeyUsage(ROLES[role]), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
                       critical=False)
    )
    if names:
        builder = builder.add_extension(x509.SubjectAlternativeName(_san(names)), critical=False)
    return builder.sign(ca_key, None), key


# -- files --------------------------------------------------------------------
def _write_cert(path, cert):
    with open(path, "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))


def _write_key(path, key):
    data = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                             serialization.NoEncryption())
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)


def _save(out, stem, cert, key):
    _write_cert(os.path.join(out, f"{stem}.pem"), cert)
    _write_key(os.path.join(out, f"{stem}.key"), key)


def _load_ca(out):
    with open(os.path.join(out, "ca.pem"), "rb") as f:
        cert = x509.load_pem_x509_certificate(f.read())
    with open(os.path.join(out, "ca.key"), "rb") as f:
        key = serialization.load_pem_private_key(f.read(), None)
    return cert, key


# Demo identities: (file stem, CN, role, SAN names)
DEMO = [
    ("bob", "localhost", "server", LOCAL_NAMES),
    ("alice", "alice", "client", ["alice"]),
    ("kme_a", "KME_A", "kme", LOCAL_NAMES),
    ("kme_b", "KME_B", "kme", LOCAL_NAMES),
    ("sae_alice", "SAE_ALICE", "sae", []),
    ("sae_bob", "SAE_BOB", "sae", []),
]


def generate(out, alg="ml-dsa-65", days=365):
    """Create a fresh CA plus every demo certificate in `out`."""
    os.makedirs(out, exist_ok=True)
    ca_cert, ca_key = make_ca(alg)
    _save(out, "ca", ca_cert, ca_key)
    for stem, cn, role, names in DEMO:
        _save(out, stem, *make_leaf(ca_cert, ca_key, cn, role, names, alg, days))


def main():
    ap = argparse.ArgumentParser(description="Issue ML-DSA certificates")
    ap.add_argument("--out", default="certs")
    ap.add_argument("--alg", choices=sorted(ALGS), default="ml-dsa-65")
    ap.add_argument("--days", type=int, default=365, help="leaf certificate lifetime")
    ap.add_argument("--force", action="store_true", help="overwrite existing files")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("demo", help="new CA + all demo certificates")
    sub.add_parser("ca", help="new CA only")
    iss = sub.add_parser("issue", help="issue one certificate from the existing CA")
    iss.add_argument("--cn", required=True, help="SAE_ID / KME_ID / server name")
    iss.add_argument("--role", choices=sorted(ROLES), required=True)
    iss.add_argument("--names", nargs="*", default=None,
                     help="DNS names / IPs clients use to reach it (kme/server roles)")
    iss.add_argument("--file", help="output file stem (default: lower-case CN)")
    args = ap.parse_args()

    ca_key_path = os.path.join(args.out, "ca.key")
    if args.cmd in ("demo", "ca"):
        if os.path.exists(ca_key_path) and not args.force:
            sys.exit(f"{ca_key_path} already exists; use --force to replace the CA")
        if args.cmd == "demo":
            generate(args.out, args.alg, args.days)
            print(f"Wrote {args.alg} CA and demo certificates to {args.out}/: "
                  + ", ".join(stem for stem, *_ in DEMO))
        else:
            os.makedirs(args.out, exist_ok=True)
            _save(args.out, "ca", *make_ca(args.alg))
            print(f"Wrote {args.alg} CA to {args.out}/ca.pem")
        print("Keep ca.key offline; distribute only ca.pem.")
        return

    stem = args.file or args.cn.lower()
    if os.path.exists(os.path.join(args.out, f"{stem}.pem")) and not args.force:
        sys.exit(f"{args.out}/{stem}.pem already exists; use --force to replace it")
    names = args.names
    if names is None:
        names = LOCAL_NAMES if args.role in ("kme", "server") else []
    ca_cert, ca_key = _load_ca(args.out)
    _save(args.out, stem, *make_leaf(ca_cert, ca_key, args.cn, args.role, names,
                                     args.alg, args.days))
    print(f"Wrote {args.out}/{stem}.pem and {stem}.key (CN={args.cn}, role={args.role})")


if __name__ == "__main__":
    main()
