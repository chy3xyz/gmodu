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

echo "== gmodu ci (11 gates incl. compliance-policy) =="
"$GRACE_BIN" run --checked-arith src/cli/gmodu.grace -- ci .

echo "== gmodu ci --json contract =="
ci_json=$("$GRACE_BIN" run --checked-arith src/cli/gmodu.grace -- ci . --json | tail -1)
printf '%s\n' "$ci_json" | grep -q '"ok":true'
printf '%s\n' "$ci_json" | grep -q '"name":"contract-annotations","ok":true'
printf '%s\n' "$ci_json" | grep -q '"name":"resource-budget","ok":true'
printf '%s\n' "$ci_json" | grep -q '"name":"golden-patterns","ok":true'
printf '%s\n' "$ci_json" | grep -q '"name":"compliance-policy","ok":true'

echo "== gmodu ai-bundle contract completeness =="
bundle_json=$("$GRACE_BIN" run --checked-arith src/cli/gmodu.grace -- ai-bundle . --format json)
printf '%s\n' "$bundle_json" | grep -q '"digest":"v1:'
printf '%s\n' "$bundle_json" | grep -q '"forbidden"'
printf '%s\n' "$bundle_json" | grep -q '/life/contracts'

echo "== gmodu errors catalog =="
errors_json=$("$GRACE_BIN" run --checked-arith src/cli/gmodu.grace -- errors --format json)
printf '%s\n' "$errors_json" | grep -q '"errors"'
printf '%s\n' "$errors_json" | grep -q '"tenant_mismatch"'

echo "== gmodu verify targeted diagnostics loop =="
"$GRACE_BIN" run --checked-arith src/cli/gmodu.grace -- verify . --changed \
  src/cli/ai_bundle.grace,src/core/error_codes.grace,src/cli/diagnostics.grace,src/cli/contract_check.grace \
  --format json | tail -1 | grep -q '"ok":true'

echo "== gmodu budget catalog and resource scan =="
"$GRACE_BIN" run --checked-arith src/cli/gmodu.grace -- budget --catalog --format json | grep -q '"STATIC_SLOTS"'
"$GRACE_BIN" run --checked-arith src/cli/gmodu.grace -- budget . --format json | grep -q '"blockers":0'

echo "== gmodu patterns catalog and anti-pattern scan =="
patterns_json=$("$GRACE_BIN" run --checked-arith src/cli/gmodu.grace -- patterns --catalog --format json)
printf '%s\n' "$patterns_json" | grep -q '"P-01"'
printf '%s\n' "$patterns_json" | grep -q '07afa74'
"$GRACE_BIN" run --checked-arith src/cli/gmodu.grace -- patterns . --format json | grep -q '^\[\]'

echo "== gmodu contract-hash version lock =="
"$GRACE_BIN" run --checked-arith src/cli/gmodu.grace -- contract-hash . --format json | grep -q '"compatible":true'
"$GRACE_BIN" run --checked-arith src/cli/gmodu.grace -- contract-hash . \
  --expect 'v1:6:584:160:46:103:0.8.0:0.5.7' --format json | grep -q '"compatible":true'

echo "== unified data layer & doctor no-src-tests-import gate =="
for mod in dialect query_ir model model_types; do
    test -f "src/data/${mod}.grace"
done
if "$GRACE_BIN" run --checked-arith src/cli/gmodu.grace -- doctor . | grep -q 'src_imports_tests'; then
    echo "error: production source must not import tests" >&2
    exit 1
fi

echo "== gmodu P2 scaffold-spec / property-tests / compliance gates =="
scaffold_json=$("$GRACE_BIN" run --checked-arith src/cli/gmodu.grace -- scaffold-spec \
  examples/healing_mvp/schema.sql --manifest examples/healing_mvp/pack_healing.json --name probe)
printf '%s\n' "$scaffold_json" | grep -q '"tables":20'
printf '%s\n' "$scaffold_json" | grep -q '"routes":32'
printf '%s\n' "$scaffold_json" | grep -q '"finding_count":0'
"$GRACE_BIN" run --checked-arith src/cli/gmodu.grace -- property-tests . --changed \
  src/data/sqlx.grace,src/cli/healing_app.grace --format json | grep -q '"files":2'
"$GRACE_BIN" run --checked-arith src/cli/gmodu.grace -- compliance \
  examples/healing_mvp/pack_healing.json --format json | grep -q '"blockers":0'
if "$GRACE_BIN" run --checked-arith src/cli/gmodu.grace -- compliance \
  examples/healing_mvp/pack_healing.json --role guest --action approval > /dev/null 2>&1; then
    echo "error: compliance policy failed to reject unauthorized approval" >&2
    exit 1
fi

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
