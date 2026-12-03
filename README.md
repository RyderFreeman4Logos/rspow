# rspow

> A proof-of-work toolbox for Rust with optional backends and a near-stateless protocol helper. **Enable `features = ["equix"]` to use the EquiX solver.** `wasm32-unknown-unknown` builds are supported on a best-effort basis; wasm32 EquiX solving is expected to be slower than native; see the `bench-wasm/` sub-crate for a timing harness.

## 0.5.0 at a glance (breaking)

- **Default features are now empty.** Opt in to algorithms and toolkits explicitly to keep compile size and transitive deps small.
- **EquiX backend is feature-gated** (`features = ["equix"]`). Other algorithms will be added behind their own features once the public API stabilizes.
- **Near-stateless PoW toolkit** (`features = ["near-stateless"]`) offers helper traits and types for the time-bound, replay-protected workflow described below (time windows must be whole seconds to avoid silent truncation). The verifier now owns the `server_secret`, so helpers (`issue_params`) require no extra secret arguments.
- **Progress reporting**: `EquixEngine` exposes an `Arc<AtomicU64>` counter you can wire into a progress bar during long searches.

## Feature flags

| Feature          | Default | What it enables                                         |
|------------------|:-------:|---------------------------------------------------------|
| `equix`          |   ❌    | EquiX engine, proofs, bundles, tests                    |
| `near-stateless` |   ❌    | Near-stateless server/client helpers (depends on equix) |

## Supported targets

| Target | Status | Notes |
|--------|--------|-------|
| `x86_64-unknown-linux-gnu` | Supported | The local gate runs formatting, Clippy and the three no-default feature sets plus all features. |
| `wasm32-unknown-unknown` | Best-effort build support | The local gate runs build-only `cargo check` coverage for selected feature sets. Useful for browser clients; see `bench-wasm/` for a timing harness that also builds under `wasm32-wasip1`. |

Other native `std` targets are likely to behave similarly, but that is an inference from the current code and dependencies and the release gate currently covers Linux.

## Feature x target compatibility

| Feature set | `x86_64-unknown-linux-gnu` | `wasm32-unknown-unknown` | Notes |
|-------------|-----------------------------|---------------------------|-------|
| `--no-default-features` | ✅ | ✅ | Baseline crate build passes on wasm32. |
| `equix` | ✅ | ✅ | `cargo check --target wasm32-unknown-unknown --no-default-features --features equix` passes today. Best suited to verification or light workloads in wasm because solving is expected to be slower than native and is not benchmarked here. |
| `near-stateless` | ✅ | ❌ | The native gate covers it via `--all-features`. On wasm32 it currently fails through `moka → uuid`; current verified snapshot (first compiler error): `error: to use 'uuid' on 'wasm32-unknown-unknown', specify a source of randomness using one of the 'js', 'rng-getrandom', or 'rng-rand' features` (`uuid/src/rng.rs`). |

Add the crate with the features you need:

```toml
rspow = { version = "0.6", features = ["equix"] }
# rspow = { version = "0.6", features = ["equix", "near-stateless"] }
```

## Why bundles instead of “more bits”?

Raising leading-zero difficulty increases expected attempts exponentially (`2^bits`) and also widens variance, so different clients see very different solve times. Bundling proofs scales linearly: requiring **N** independent proofs gives roughly **N×** work and shrinks relative variance, yielding steadier user experience. `ProofBundle` encodes the required proof count and the master challenge, letting servers verify each proof in O(1) time.

## Quick start (EquiX)

> Enable `features = ["equix"]`. Examples require explicit features.

Progress bars: read `progress.load(Ordering::Relaxed)` to track how many challenges have been attempted (when provided to `EquixEngine`).

## Near-stateless PoW toolkit (opt-in)

`features = ["near-stateless"]` exposes building blocks for a time-windowed, replay-protected flow where servers keep almost no issuance state:

- **Deterministic nonce provider** (`DeterministicNonceProvider`): default is keyed BLAKE3 with tag `"rspow:nonce:v1"`.
- **Replay cache** (`ReplayCache`): default in-memory `MokaReplayCache`; pluggable for Redis/Memcached. If the cache is capacity-bound, evictions can allow replays—size it for your load or provide your own implementation.
- **Time provider** (`TimeProvider`): injectable clock for tests.
- **Verifier configuration** (`VerifierConfig`): `time_window >= 1s` and an *integral* number of seconds, `min_difficulty`, `min_required_proofs`; hot-swappable at runtime via `set_config` (internally lock-free reads with left-right).
- **Submission**: `{ timestamp, client_nonce, ProofBundle }` from the client.

Protocol sketch (details in `docs/near_stateless_pow.md`):

1) Server computes `deterministic_nonce = F(secret, timestamp)` (keyed BLAKE3) for requested `timestamp` within `[now - time_window, now]`.
2) Client samples a random `client_nonce`, derives `master_challenge = BLAKE3("rspow:challenge:v1" || deterministic_nonce || client_nonce)`, solves for a `ProofBundle`.
3) Client submits `{timestamp, client_nonce, proof_bundle}`. Server recomputes the nonce/challenge, enforces time window, verifies proofs against policy, then records `client_nonce` in the replay cache until `timestamp + time_window`.

Server-side flow in brief: derive deterministic nonce with your secret, enforce the (integral-seconds) time window, check replay cache, recompute master challenge, and call `verify_submission`; see `docs/near_stateless_pow.md` for the full walk-through and helper APIs (including `issue_params`/`solve_submission_from_params`).

### Example: end-to-end demo

The `examples/near_stateless_demo.rs` program shows a minimal async client/server flow using the toolkit:

- Server issues deterministic nonce + config (`issue_params`), verifies submissions, and blocks replays.
- Client derives the master challenge, solves with EquiX, reports progress, and submits a proof bundle.
- Progress bar shows percentage, bar, proofs done, and attempts.
- Uses a single-thread Tokio runtime plus `spawn_blocking` for the CPU-heavy solve.

Run it (features must be enabled explicitly):

```bash
cargo r --release -F equix,near-stateless --example near_stateless_demo
```

You can reuse it as a reference when wiring rspow into your own service: copy the parameter issuance, solve, submit, and verify steps to fit your transport/protocol.

### Example

Run the async end-to-end demo (requires `--features "equix near-stateless"`):

```bash
cargo run --example near_stateless_demo --features "equix near-stateless"
```

## Benchmarks

`bench-wasm/` contains a standalone timing harness for `EquixEngine::solve_bundle` that compiles on both native and `wasm32-wasip1` (avoids the dev-dep chain that blocks wasm builds of the main crate).

```bash
# Native
BITS=7 THREADS=3 REQUIRED=30 SAMPLES=5 WARMUP=1 cargo run --release -p rspow-bench-wasm

# Wasm (requires wasmtime)
./scripts/bench-wasm.sh   # env vars: BITS, THREADS, REQUIRED, SAMPLES, WARMUP
```

## Testing & linting

Install the pinned Rust toolchain, the `wasm32-unknown-unknown` target, Just and
Lefthook. Run `lefthook install` once in a checkout and `just check` for the
native tests, Clippy, formatting and browser feature matrix. For a release
candidate, commit the changes and run `just gate`. An independent reviewer
checks `origin/main...HEAD` and saves a passing report with the header and path
from `just review-input`, followed by their written review. The pre-push hook checks both receipts.

## License

Apache-2.0 or MIT, at your option.
