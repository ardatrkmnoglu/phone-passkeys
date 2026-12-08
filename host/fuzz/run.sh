#!/usr/bin/env bash
# Runs the host fuzz targets. Needs cargo-fuzz (cargo install cargo-fuzz).
# Works with a nightly toolchain, or with stable via RUSTC_BOOTSTRAP=1.
#
# Usage: host/fuzz/run.sh [seconds-per-target] [target...]
#   targets: framing request_prepare ctap_response (default: all three)
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
SECS="${1:-300}"; shift || true
TARGETS=("${@:-framing request_prepare ctap_response}")
# shellcheck disable=SC2206
TARGETS=(${TARGETS[*]})

TOOLCHAIN="+nightly"
if ! rustup run nightly rustc --version >/dev/null 2>&1; then
  TOOLCHAIN="+stable"
  export RUSTC_BOOTSTRAP=1
fi

python3 seeds/make_seeds.py >/dev/null 2>&1 || echo "(cbor2 missing: pip install cbor2 for CTAP seeds)"
for t in "${TARGETS[@]}"; do
  echo "==> $t for ${SECS}s"
  cargo "$TOOLCHAIN" fuzz run -O "$t" "corpus/$t" -- \
    -max_total_time="$SECS" -max_len=4096 -rss_limit_mb=2048 -print_final_stats=1
done
echo "No crashes. Findings would be in host/fuzz/artifacts/<target>/."
