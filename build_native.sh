#!/usr/bin/env bash
# Build mlkem-native as three shared libraries (libmlkem512/768/1024.so)
# next to this script, so kem.py can use the real verified C code.
#
# Usage: ./build_native.sh [path/to/mlkem-native]
# (clones the repo into ./mlkem-native if no path is given)
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
SRC="${1:-$HERE/mlkem-native}"

if [ ! -d "$SRC/mlkem" ]; then
  git clone --depth 1 https://github.com/pq-code-package/mlkem-native "$SRC"
fi

# The library calls randombytes() for its randomised API; we use the *_derand
# API from Python (passing os.urandom), but the symbol must still exist.
cat > "$HERE/randombytes.c" <<'EOF'
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
int randombytes(uint8_t *out, size_t n) {
  FILE *f = fopen("/dev/urandom", "rb");
  if (!f) return -1;
  size_t r = fread(out, 1, n, f);
  fclose(f);
  return r == n ? 0 : -1;
}
EOF

for L in 512 768 1024; do
  gcc -O3 -fPIC -shared -I"$SRC/mlkem" \
      -DMLK_CONFIG_PARAMETER_SET=$L -DMLK_CONFIG_NAMESPACE_PREFIX=mlk$L \
      "$SRC/mlkem/mlkem_native.c" "$HERE/randombytes.c" \
      -o "$HERE/libmlkem$L.so"
  echo "built libmlkem$L.so"
done
