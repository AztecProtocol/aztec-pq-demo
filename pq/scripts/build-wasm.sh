#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PQ_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
DEMO_ROOT="$(cd "$PQ_ROOT/.." && pwd)"
WASM_CRATE="$PQ_ROOT/crates/pq-demo-wasm"
OUT_DIR="$DEMO_ROOT/web/public/pq-wasm"
WASM_BINDGEN="${WASM_BINDGEN:-/mnt/user-data/zac/aztec-bakeoff/tools/bin/wasm-bindgen}"

export PATH="$HOME/.cargo/bin:$PATH"

if [ ! -x "$WASM_BINDGEN" ]; then
  echo "error: wasm-bindgen 0.2.130 not found at $WASM_BINDGEN" >&2
  exit 1
fi

echo "==> Building pq-demo-wasm (release, wasm32-unknown-unknown)..."
(cd "$WASM_CRATE" && cargo build --release --target wasm32-unknown-unknown)

echo "==> Running wasm-bindgen -> $OUT_DIR..."
mkdir -p "$OUT_DIR"
"$WASM_BINDGEN" \
  --target web \
  --out-dir "$OUT_DIR" \
  "$WASM_CRATE/target/wasm32-unknown-unknown/release/pq_demo_wasm.wasm"

echo "==> Patching wasm-bindgen-rayon workerHelpers.js import for static/Vite serving..."
python3 - "$OUT_DIR" <<'PY'
import glob, os, sys
out_dir = sys.argv[1]
matches = glob.glob(os.path.join(out_dir, "snippets", "wasm-bindgen-rayon-*", "src", "workerHelpers.js"))
if not matches:
    raise SystemExit(f"No workerHelpers.js found under {out_dir}/snippets/")
for path in matches:
    with open(path, "r", encoding="utf-8") as f:
        src = f.read()
    old = "await import('../../..')"
    new = "await import('../../../pq_demo_wasm.js')"
    if old in src:
        src = src.replace(old, new)
        with open(path, "w", encoding="utf-8") as f:
            f.write(src)
        print(f"    patched {path}")
    elif new in src:
        print(f"    already patched {path}")
    else:
        raise SystemExit(f"Unexpected import line in {path}")
PY

echo "==> Done: $OUT_DIR"
ls -lh "$OUT_DIR/pq_demo_wasm_bg.wasm" "$OUT_DIR/pq_demo_wasm.js"
