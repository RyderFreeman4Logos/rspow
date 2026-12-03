#!/usr/bin/env bash
set -euo pipefail

while (($#)); do
    case "$1" in
        -o|--offline) export CARGO_NET_OFFLINE=1 ;;
        -h|--help) echo 'Usage: scripts/ci.sh [--offline] (format, clippy, native tests and wasm32 checks)'; exit 0 ;;
        *) echo "unknown option: $1" >&2; exit 2 ;;
    esac
    shift
done

bash scripts/test-admission.sh
cargo fmt -- --check
bash scripts/test-check-home.sh
cargo clippy --locked --all-features -- -D warnings
cargo test --locked --no-default-features
cargo test --locked --no-default-features --features equix
cargo test --locked --no-default-features --features equix,near-stateless
cargo test --locked --all-features
wasm=(--locked --target wasm32-unknown-unknown --no-default-features)
cargo check "${wasm[@]}"
cargo check "${wasm[@]}" --features equix
# The browser target does not support the near-stateless server cache.
if result=$(cargo check "${wasm[@]}" --features near-stateless 2>&1); then
    echo 'wasm32 near-stateless now compiles; update the documented support matrix' >&2
    exit 1
fi
if ! grep -Fq 'to use `uuid` on `wasm32-unknown-unknown`' <<<"$result"; then
    printf '%s\n' "$result" >&2
    exit 1
fi
