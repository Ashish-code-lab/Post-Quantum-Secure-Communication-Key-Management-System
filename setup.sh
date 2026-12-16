#!/usr/bin/env bash
# Linux / macOS setup: virtualenv, pinned dependencies, self-tests, demo certificates.
set -euo pipefail
cd "$(dirname "$0")"

PY="${PYTHON:-python3}"
"$PY" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)' \
  || { echo "Python 3.10 or newer is required" >&2; exit 1; }

"$PY" -m venv .venv
.venv/bin/python -m pip install --upgrade pip
.venv/bin/python -m pip install -r requirements.txt

# ML-KEM handshake, identity checks, rejection of classical peers, ETSI 014 API.
.venv/bin/python -m unittest test_pqtls test_kme

if [ ! -f certs/kme_a.pem ]; then
  .venv/bin/python make_certs.py --out certs --force demo
fi

cat <<'EOF'

Setup complete.
Key delivery API (two terminals):
  .venv/bin/python kme.py --config config/kme_a.json
  .venv/bin/python kme.py --config config/kme_b.json
  .venv/bin/python kme_client.py --sae sae_alice status SAE_BOB
Message demo:
  .venv/bin/python bob.py --port 5000
  .venv/bin/python alice.py --host 127.0.0.1 --port 5000 -m "hello Bob"
EOF
