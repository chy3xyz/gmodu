#!/bin/sh
set -eu

export NO_COLOR=1
ROOT=$(cd "$(dirname "$0")/.." && pwd)
GRACE_BIN=${GRACE_BIN:-"$ROOT/../grace/build/grace"}
export GRACE_BIN
if [ ! -x "$GRACE_BIN" ]; then
    echo "error: Grace compiler not found at $GRACE_BIN (set GRACE_BIN)" >&2
    exit 1
fi
cd "$ROOT"

echo "== compiler hardening gate (latest upstream Grace master) =="
if ! "$GRACE_BIN" --help | grep -q -- '--checked-arith'; then
    echo "error: $GRACE_BIN lacks --checked-arith (use latest upstream Grace master)" >&2
    exit 1
fi
if ! "$GRACE_BIN" --help | grep -q -- '--strict-ffi'; then
    echo "error: $GRACE_BIN lacks --strict-ffi (use latest upstream Grace master)" >&2
    exit 1
fi

echo "== compiler race-freedom gate =="
probe=$(mktemp /tmp/gmodu_race_probe_XXXXXX.grace)
trap 'rm -f "$probe"' EXIT
cat > "$probe" <<'EOF'
use std.thread
static mut g_x: i64 = 0
fn child() -> i64 { g_x = 1; 0 }
fn main() -> i64 {
    var t = thread.spawn(child)
    let _ = t.join()
    0
}
EOF
if ! "$GRACE_BIN" check "$probe" 2>&1 | grep -q 'static_mut_data_race'; then
    echo "error: $GRACE_BIN lacks static_mut_data_race (use latest upstream Grace master)" >&2
    exit 1
fi

echo "== check sources =="
for f in src/core/*.grace src/api/*.grace src/data/*.grace src/runtime/*.grace src/ai/*.grace src/cli/*.grace examples/*.grace; do
    "$GRACE_BIN" check "$f" > /dev/null
done

echo "== capability & FFI audit (strict) =="
"$GRACE_BIN" audit src/cli/gmodu.grace --strict-ffi

echo "== unit tests (--checked-arith) =="
for f in tests/*.grace; do
    "$GRACE_BIN" test --checked-arith "$f" | tail -1
done

echo "== gmodu ci (doctor + harden + selftest) =="
"$GRACE_BIN" run --checked-arith src/cli/gmodu.grace -- ci .

echo "== gmodu ci --json contract =="
"$GRACE_BIN" run --checked-arith src/cli/gmodu.grace -- ci . --json | tail -1 | grep -q '"ok":true'

echo "== shop_api end-to-end HTTP self-test (--checked-arith) =="
"$GRACE_BIN" run --checked-arith examples/shop_api.grace -- --self-test

echo "== full_matrix 17-domain capability self-test (--checked-arith) =="
"$GRACE_BIN" run --checked-arith examples/full_matrix.grace -- --self-test

echo "== pg_ws_matrix PostgreSQL + WebSocket self-test (--checked-arith, offline) =="
"$GRACE_BIN" run --checked-arith examples/pg_ws_matrix.grace -- --self-test

echo "== healing_mvp single-pack MVP self-test (--checked-arith, offline) =="
"$GRACE_BIN" run --checked-arith examples/healing_mvp.grace -- --self-test

echo "== build CLI binary (--checked-arith) =="
mkdir -p build
"$GRACE_BIN" build --checked-arith src/cli/gmodu.grace -o build/gmodu

echo "ALL CHECKS PASSED"
