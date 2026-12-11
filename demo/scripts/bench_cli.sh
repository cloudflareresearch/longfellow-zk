#!/usr/bin/env bash

# Copyright (c) 2026 Cloudflare, Inc.
# Licensed under the Apache 2.0 license found in the LICENSE file or at:
#     https://opensource.org/licenses/Apache-2.0

#
# Single-run cold and warm timings for `prove` and `verify`.
# Includes process startup and file I/O. Output goes to .bench-cli/.
#
# Usage: scripts/bench_cli.sh

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
BENCH_DIR="$ROOT_DIR/.bench-cli"

echo "bench_cli: building prove/verify/credential-tool in release..."
cargo build --release --manifest-path "$ROOT_DIR/Cargo.toml"

BIN_DIR="$ROOT_DIR/target/release"
CT="$BIN_DIR/credential-tool"
PROVE="$BIN_DIR/prove"
VERIFY="$BIN_DIR/verify"

rm -rf "$BENCH_DIR"
mkdir -p "$BENCH_DIR/logs"
LOG_DIR="$BENCH_DIR/logs"

# Write command output to a log and print elapsed wall time. Show the log on
# failure instead of exiting silently under `set -e`.
run_timed() {
  local label="$1"
  shift
  local log="$LOG_DIR/$label.log"
  set +e
  /usr/bin/time -p "$@" >"$log" 2>&1
  local status=$?
  set -e
  if [ "$status" -ne 0 ]; then
    echo "bench_cli: $label failed (exit $status); see $log" >&2
    cat "$log" >&2
    exit 1
  fi
  awk '/^real/ {print $2}' "$log"
}

echo "bench_cli: generating a fresh test credential in $BENCH_DIR..."
"$CT" client-init \
  -request "$BENCH_DIR/client-request.json" \
  -opening "$BENCH_DIR/client-opening.json" \
  >"$LOG_DIR/client-init.log" 2>&1
"$CT" claims \
  -client-request "$BENCH_DIR/client-request.json" \
  -valid-for 24h \
  -out "$BENCH_DIR/claims.json" \
  >"$LOG_DIR/claims.log" 2>&1
"$CT" issue \
  -claims "$BENCH_DIR/claims.json" \
  -key "$BENCH_DIR/issuer-key.pem" -generate-key \
  -out-credential "$BENCH_DIR/credential.cbor" \
  -out-pubkey "$BENCH_DIR/issuer-pubkey.pem" \
  -out-metadata "$BENCH_DIR/credential-metadata.json" \
  >"$LOG_DIR/issue.log" 2>&1
cp "$BENCH_DIR/issuer-pubkey.pem" "$BENCH_DIR/anchor-set.pem"

REDEMPTION_CONTEXT="https://example.com"
REQUEST="bench_cli reference run"
CIRCUIT_ARTIFACT="$BENCH_DIR/mole_circuit.bin"

PROVE_ARGS=(
  --credential "$BENCH_DIR/credential.cbor"
  --client-opening "$BENCH_DIR/client-opening.json"
  --credential-issuer-pubkey "$BENCH_DIR/issuer-pubkey.pem"
  --anchor-set "$BENCH_DIR/anchor-set.pem"
  --redemption-context "$REDEMPTION_CONTEXT"
  --challenge "$REQUEST"
  --n 4
  --index 0
  --circuit-artifact "$CIRCUIT_ARTIFACT"
  --out-proof "$BENCH_DIR/proof.bin"
  --out-context "$BENCH_DIR/public-context.json"
  --force
)
VERIFY_ARGS=(
  --proof "$BENCH_DIR/proof.bin"
  --context "$BENCH_DIR/public-context.json"
  --anchor-set "$BENCH_DIR/anchor-set.pem"
  --redemption-context "$REDEMPTION_CONTEXT"
  --challenge "$REQUEST"
  --circuit-artifact "$CIRCUIT_ARTIFACT"
)

echo "bench_cli: cold prove (no circuit artifact)..."
rm -f "$CIRCUIT_ARTIFACT"
cold_prove_s=$(run_timed cold_prove "$PROVE" "${PROVE_ARGS[@]}")

echo "bench_cli: warm prove (circuit artifact built by the cold run)..."
warm_prove_s=$(run_timed warm_prove "$PROVE" "${PROVE_ARGS[@]}")

echo "bench_cli: cold verify (circuit artifact deleted again)..."
rm -f "$CIRCUIT_ARTIFACT"
cold_verify_s=$(run_timed cold_verify "$VERIFY" "${VERIFY_ARGS[@]}")

echo "bench_cli: warm verify (circuit artifact built by the cold run)..."
warm_verify_s=$(run_timed warm_verify "$VERIFY" "${VERIFY_ARGS[@]}")

proof_bytes=$(wc -c <"$BENCH_DIR/proof.bin" | tr -d ' ')

printf "\n=== longfellow-demo CLI single-shot reference (Release) ===\n"
printf "%-12s %8s s\n" "cold prove" "$cold_prove_s"
printf "%-12s %8s s\n" "warm prove" "$warm_prove_s"
printf "%-12s %8s s\n" "cold verify" "$cold_verify_s"
printf "%-12s %8s s\n" "warm verify" "$warm_verify_s"
printf "%-12s %8s bytes\n" "proof size" "$proof_bytes"
echo
echo "bench_cli: per-run logs in $LOG_DIR"
