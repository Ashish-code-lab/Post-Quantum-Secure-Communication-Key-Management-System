# PQC Key Delivery

A post-quantum key delivery service. Applications ask their local **Key Management Entity (KME)** for
symmetric keys using the standard **ETSI GS QKD 014** REST API. Every connection, from application
to KME and from KME to KME, runs over **TLS 1.3 with ML-KEM key exchange (FIPS 203)** and
**ML-DSA certificates (FIPS 204)**.

| Piece | Standard |
|---|---|
| Key delivery API (status, get key, get key with IDs) | ETSI GS QKD 014 V1.1.1 |
| Key exchange | ML-KEM, FIPS 203, as TLS groups `X25519MLKEM768` (default), `MLKEM1024`, `SecP384r1MLKEM1024`, `MLKEM768` |
| Certificates / signatures | ML-DSA-65, FIPS 204 (X.509) |
| Transport | TLS 1.3 only, AES-256-GCM or ChaCha20-Poly1305, mutual TLS |

Related documents:
- [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md): **run it across many PCs** (for example 40 PCs, keys between any pair)
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md): what each file does and how a request flows through the code
- [docs/API.md](docs/API.md): endpoints, request and response formats, error codes, examples
- [docs/FILE_TRANSFER.md](docs/FILE_TRANSFER.md): **use the keys to encrypt and send files** (`secure_file.py`), and from your own code
- [docs/TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md): errors seen during deployment, their causes and fixes

---

## 1. Requirements

- Python **3.10 or newer** (tested with 3.12)
- Internet access for `pip` during installation
- Windows 10/11, Linux or macOS

You do **not** need a system OpenSSL with ML-KEM. The pinned `cryptography` wheel ships its own
OpenSSL 4.0, which includes ML-KEM and ML-DSA.

## 2. Install with the setup script (recommended)

The setup script does every installation step:

1. checks the Python version
2. creates the virtual environment `.venv`
3. installs the pinned dependencies from `requirements.txt`
4. runs the self-tests: ML-KEM handshake, certificate checks, rejection of classical clients, and the ETSI 014 API
5. creates the demo certificates in `certs/` (if they do not exist yet)

**Windows (PowerShell)**

```powershell
cd D:\QuntrolSphere\PQC
powershell -ExecutionPolicy Bypass -File .\setup.ps1
```

**Linux / macOS**

```bash
cd PQC
chmod +x setup.sh
./setup.sh
```

The script finishes with `Setup complete.` and prints the commands to start the service. If a step
fails, the script stops and shows the error.

**For a real multi-PC network**, run it as Administrator with the PC's folder from
`make_network.py`. It then also installs the certificates, opens the firewall for the peer PCs, and
registers an auto-start service:
`.\setup.ps1 -NodeDir E:\deploy\PC07`. See [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md).

## 3. Manual installation (step by step)

Use this if you cannot run the script, or want to see each step.

```bash
# 1. virtual environment
python -m venv .venv
#    Windows:  .venv\Scripts\activate        Linux/macOS:  source .venv/bin/activate

# 2. dependencies (exact pinned versions)
python -m pip install --upgrade pip
python -m pip install -r requirements.txt

# 3. self-test (must end with "OK")
python -m unittest -v test_pqtls test_kme

# 4. certificates: a private ML-DSA CA plus certificates for the demo KMEs and SAEs
python make_certs.py demo
```

## 4. Run the key delivery service

The demo uses two KMEs on one machine. `KME_A` serves the application `SAE_ALICE`, and `KME_B`
serves `SAE_BOB`.

```bash
# terminal 1
python kme.py --config config/kme_a.json        # listens on 127.0.0.1:8443
# terminal 2
python kme.py --config config/kme_b.json        # listens on 127.0.0.1:8444
```

Then, from a third terminal:

```bash
# live status of the KME_A -> KME_B link for SAE_ALICE -> SAE_BOB
python kme_client.py --sae sae_alice status SAE_BOB

# SAE_ALICE (master) gets 2 new 256-bit keys for SAE_BOB
python kme_client.py --sae sae_alice enc SAE_BOB -n 2 -s 256

# SAE_BOB (slave) fetches the same keys from its own KME using the key_IDs
python kme_client.py --sae sae_bob --port 8444 dec SAE_ALICE <key_ID> <key_ID>

# overall KME health
python kme_client.py --sae sae_alice health
```

Each key can be fetched by the slave SAE exactly once. After that the KME deletes it.

### Message demo (optional)

`bob.py` and `alice.py` send one message over the same post-quantum TLS transport:

```bash
python bob.py --port 5000
python alice.py --host 127.0.0.1 --port 5000 -m "hello Bob"
```

## 5. Going to production

1. **Create the CA on a protected machine:** `python make_certs.py ca`. Keep `certs/ca.key` offline.
   Copy only `ca.pem` to the servers and applications.
2. **Issue one certificate per KME**, using the DNS names or IP addresses clients will use to reach it:
   `python make_certs.py issue --role kme --cn KME_A --names kme-a.example.com 10.0.0.5`
3. **Issue one certificate per application.** The CN is the SAE_ID:
   `python make_certs.py issue --role sae --cn SAE_PAYMENTS`
4. **Write one config per KME** (copy `config/kme_a.json`):
   - `listen.host`: set to `0.0.0.0` or a specific interface
   - `local_saes`: the applications this KME serves
   - `peers`: the other KMEs, their address, their `server_name` (a name in their certificate)
     and the SAEs they serve
5. **Run each KME as a service** (systemd, a Windows service, or a container), restart it on
   failure, and collect the logs. The `kme.audit` logger records every key ID that is issued or
   delivered. Key material is never logged.
6. **Open the firewall** for the KME port only to the applications and peer KMEs that need it.
7. **Monitor** with `GET /health` (`"status": "ok"` or `"degraded"`) and the
   `status_extension.link.state` field of the ETSI status call.

Settings that are easy to miss:
- **Pure post-quantum key exchange (CNSA 2.0):** set the environment variable
  `PQTLS_GROUPS=MLKEM1024` for the KME and its clients. Only ML-KEM group names are accepted.
- **Keys live only in memory.** Keys that no slave SAE has collected are lost when the KME restarts,
  and are destroyed after `keys.ttl_seconds`.
- **Private key files are not encrypted.** Restrict them to the service account (on Linux,
  `chmod 600 certs/*.key`; on Windows, folder ACLs).

## 6. Troubleshooting

| Symptom | Cause / fix |
|---|---|
| `TLS handshake failed: no suitable key share` | The client offers no ML-KEM group. Use `kme_client.py`, or a client built on OpenSSL 3.5 or newer with `-groups X25519MLKEM768`. |
| `tlsv13 alert certificate required` | The client sent no certificate. Every API call needs an SAE certificate. |
| `HTTP 401 ... not a registered SAE of this KME` | The certificate CN is not in `local_saes` of the KME you called. Each SAE must use its own KME. |
| `server certificate does not match 'x'` | Use `--server-name` with a name that is in the KME certificate, or reissue the certificate with `--names`. |
| `HTTP 503 peer KME ... unreachable` | The peer KME is down, or its address or `server_name` is wrong. Check `GET /health`. |
| `HTTP 400 key_ID not found for this SAE pair` | The key was already fetched, has expired, or belongs to a different SAE pair. |

## 7. Tests

```bash
python -m unittest -v test_pqtls test_kme
```

26 tests cover the ML-KEM handshake, pure ML-KEM-1024, rejection of classical-only clients, wrong
CA, wrong hostname, mutual TLS, timeouts, size limits, the ETSI 014 fields and flows, single-use
keys, authorisation between SAEs, a peer KME going down, and config validation.

## Legacy files

`kem.py`, `mlkem.py` and `build_native.sh` are from the earlier raw-socket ML-KEM prototype. No other
file uses them; they can be deleted.
