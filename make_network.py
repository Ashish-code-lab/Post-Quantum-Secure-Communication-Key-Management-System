#!/usr/bin/env python3
"""
make_network.py - build a full-mesh key network: one KME per PC, any pair of
PCs can share keys through the ETSI GS QKD 014 API.

Input: an inventory file (see network.example.json):
    {
      "port": 8443,
      "nodes": [
        {"name": "PC01", "address": "192.168.1.11"},
        {"name": "PC02", "address": "192.168.1.12", "saes": ["SAE_PC02", "SAE_PC02_DB"]},
        ...
      ]
    }
  name     short unique name (letters, digits, _ . -)
  address  IP or DNS name the OTHER PCs use to reach this PC
  saes     optional; applications on this PC (default: ["SAE_<name>"])
  port     optional per-node override of the KME port

Output (in --out, default deploy/):
    _ca/ca.pem, _ca/ca.key      the network CA - keep ca.key OFFLINE
    <name>/kme.json             KME config: listens on 0.0.0.0:<port>, all other PCs as peers
    <name>/ca.pem               trust anchor
    <name>/kme.pem, kme.key     this PC's KME certificate (CN=KME_<name>)
    <name>/<sae>.pem, .key      one client certificate per application (CN=SAE_ID)

Copy deploy/<name>/ to that PC as  PQC/node/  and run:
    python kme.py --config node/kme.json

Re-running keeps the CA and existing certificates (re-issuing any whose name or
address changed) and rewrites every kme.json,
so to add or remove a PC: edit the inventory, re-run, copy the new kme.json
files to all PCs and restart their KMEs.

    python make_network.py network.json
"""

import argparse
import json
import os
import sys

import make_certs

ID_CHARS = set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_.-")


def _check_id(value, what):
    if not isinstance(value, str) or not value or len(value) > 60 or set(value) - ID_CHARS:
        sys.exit(f"inventory: invalid {what} {value!r} (use letters, digits, _ . -)")
    return value


def load_inventory(path):
    with open(path, encoding="utf-8-sig") as f:  # tolerate a BOM (Notepad / PowerShell)
        inv = json.load(f)
    port = int(inv.get("port", 8443))
    nodes, names, saes = [], set(), set()
    for n in inv.get("nodes", []):
        name = _check_id(n.get("name"), "node name")
        if name in names:
            sys.exit(f"inventory: duplicate node name {name}")
        names.add(name)
        address = n.get("address")
        if not address:
            sys.exit(f"inventory: node {name} has no address")
        node_saes = [_check_id(s, "SAE_ID") for s in n.get("saes", [f"SAE_{name}"])]
        for s in node_saes:
            if s in saes:
                sys.exit(f"inventory: SAE_ID {s} appears on more than one node")
            saes.add(s)
        nodes.append({"name": name, "address": address, "port": int(n.get("port", port)),
                      "kme_id": f"KME_{name}", "saes": node_saes})
    if len(nodes) < 2:
        sys.exit("inventory: need at least two nodes")
    clash = saes & {n["kme_id"] for n in nodes}
    if clash:
        sys.exit(f"inventory: SAE_ID equals a KME_ID: {', '.join(sorted(clash))}")
    return inv, nodes


def _cert_is_current(path, ca_cert, cn, names):
    """True if the existing certificate has this CN, these SAN entries and this CA."""
    import ipaddress
    from cryptography import x509
    from cryptography.x509.oid import NameOID
    try:
        with open(path, "rb") as f:
            cert = x509.load_pem_x509_certificate(f.read())
    except (OSError, ValueError):
        return False
    if cert.issuer != ca_cert.subject:
        return False
    cns = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    if not cns or cns[0].value != cn:
        return False
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        have = {str(v) for v in san.get_values_for_type(x509.IPAddress)}
        have |= set(san.get_values_for_type(x509.DNSName))
    except x509.ExtensionNotFound:
        have = set()
    want = set()
    for n in names:
        try:
            want.add(str(ipaddress.ip_address(n)))
        except ValueError:
            want.add(n)
    return have == want


def _issue_if_missing(folder, stem, ca_cert, ca_key, cn, role, names):
    """Issue the certificate if it is missing or no longer matches (e.g. the PC's address
    changed in the inventory). Returns True if a certificate was (re)issued."""
    path = os.path.join(folder, f"{stem}.pem")
    if os.path.exists(path):
        if _cert_is_current(path, ca_cert, cn, names):
            return False
        print(f"  re-issuing {path}: name/address changed")
    make_certs._save(folder, stem, *make_certs.make_leaf(ca_cert, ca_key, cn, role, names))
    return True


def build(inventory_path, out):
    inv, nodes = load_inventory(inventory_path)
    keys_cfg = inv.get("keys", {})
    ca_dir = os.path.join(out, "_ca")
    os.makedirs(ca_dir, exist_ok=True)
    if os.path.exists(os.path.join(ca_dir, "ca.key")):
        ca_cert, ca_key = make_certs._load_ca(ca_dir)
    else:
        ca_cert, ca_key = make_certs.make_ca()
        make_certs._save(ca_dir, "ca", ca_cert, ca_key)
    with open(os.path.join(ca_dir, "ca.pem"), "rb") as f:
        ca_pem = f.read()

    issued = 0
    for node in nodes:
        folder = os.path.join(out, node["name"])
        os.makedirs(folder, exist_ok=True)
        with open(os.path.join(folder, "ca.pem"), "wb") as f:
            f.write(ca_pem)
        # The KME cert must match the name peers dial AND localhost for local apps.
        names = list(dict.fromkeys([node["address"], "localhost", "127.0.0.1"]))
        issued += _issue_if_missing(folder, "kme", ca_cert, ca_key, node["kme_id"], "kme", names)
        for sae in node["saes"]:
            issued += _issue_if_missing(folder, sae.lower(), ca_cert, ca_key, sae, "sae", [])

        cfg = {
            "kme_id": node["kme_id"],
            "listen": {"host": inv.get("listen_host", "0.0.0.0"), "port": node["port"]},
            "tls": {"cert": "kme.pem", "key": "kme.key", "ca": "ca.pem"},
            "local_saes": node["saes"],
            "peers": [
                {"kme_id": p["kme_id"], "host": p["address"], "port": p["port"],
                 "server_name": p["address"], "saes": p["saes"]}
                for p in nodes if p is not node
            ],
            "keys": keys_cfg,
            "timeout": inv.get("timeout", 10),
            "session_timeout": inv.get("session_timeout", 120),
            "max_connections": inv.get("max_connections", 256),
            "peer_check_interval": inv.get("peer_check_interval", 30),
        }
        with open(os.path.join(folder, "kme.json"), "w", encoding="utf-8") as f:
            json.dump(cfg, f, indent=2)
    return nodes, issued


def main():
    ap = argparse.ArgumentParser(description="Generate a full-mesh PQC key network")
    ap.add_argument("inventory", help="inventory JSON (see network.example.json)")
    ap.add_argument("--out", default="deploy")
    args = ap.parse_args()
    nodes, issued = build(args.inventory, args.out)
    pairs = len(nodes) * (len(nodes) - 1) // 2
    print(f"{len(nodes)} nodes, {pairs} PC pairs, {issued} new certificates -> {args.out}/")
    print(f"Keep {args.out}/_ca/ca.key offline. Copy {args.out}/<name>/ to each PC as PQC/node/")
    for n in nodes:
        print(f"  {n['name']:<12} {n['address']}:{n['port']}  KME_ID={n['kme_id']}  "
              f"SAEs={', '.join(n['saes'])}")


if __name__ == "__main__":
    main()
