#!/bin/sh
set -eu

ROOT=$(cd "$(dirname "$0")/.." && pwd)
GRACE_BIN=${GRACE_BIN:-"$ROOT/../grace/build/grace"}
if [ ! -x "$GRACE_BIN" ]; then
    echo "error: Grace compiler not found at $GRACE_BIN (set GRACE_BIN)" >&2
    exit 1
fi
cd "$ROOT"

echo "== check sources =="
for f in src/core/*.grace src/api/*.grace src/data/*.grace src/runtime/*.grace src/ai/*.grace src/cli/*.grace examples/*.grace; do
    "$GRACE_BIN" check "$f" > /dev/null
done

echo "== unit tests =="
for f in tests/*.grace; do
    "$GRACE_BIN" test "$f" | tail -1
done

echo "== gmodu ci (doctor + harden + selftest) =="
"$GRACE_BIN" run src/cli/gmodu.grace -- ci .

echo "== shop_api end-to-end HTTP self-test =="
"$GRACE_BIN" run examples/shop_api.grace -- --self-test

echo "== build CLI binary =="
mkdir -p build
"$GRACE_BIN" build src/cli/gmodu.grace -o build/gmodu

echo "ALL CHECKS PASSED"
