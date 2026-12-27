# AGENTS.md

Guidance for AI coding agents working in this repository.

## What this is

A stateless, read-only HTTP oracle over Dash Platform. It verifies identities, public keys,
signing budgets, and DPNS names, and runs generic proof-enabled contract-document queries
through rust-dashcore trusted-quorum light clients (`dash-sdk` pinned to tag `v5.1.2`).

Do not downgrade the SDK pin: 5.0.3 cannot deserialize the `DataContractInSerializationFormat`
variant 2 that testnet emits, and reads fail with HTTP 422 `proof_verification_failed`.

## Commands

| Task | Command | Notes |
|---|---|---|
| Format gate | `cargo fmt --check` | CI runs this first |
| Lints | `cargo clippy --all-targets` | CI does not deny warnings; one known pre-existing enum-size lint in `src/sdk.rs` |
| Tests | `cargo test` | Offline mock-client tests only — no network or DAPI access needed |
| E2E fixtures | `cd registrar && cargo build` | Detached crate with its own lockfile; needs protoc >= 25; never part of the service build or image |
| E2E vs testnet | `./scripts/e2e-testnet.sh` | Never in CI — on-chain writes; headless auto-funding with manual fallback |
| Build | `cargo build --release` | Needs `protoc` >= 25 on PATH (distro 3.21.x breaks the tenderdash-proto parser); use upstream 25.3 as in the Dockerfile |
| Image | `docker build -t dash-identity-verifier:v1 .` | Builder needs `clang` (rs-x11-hash build script) — both are installed in the Dockerfile |

## Environment

`DASH_NETWORK` (default `testnet`), `DASH_DAPI_ENDPOINTS` (empty = SDK per-network defaults;
must be HTTPS for mainnet/testnet quorum trust), `LISTEN_ADDR` (default `0.0.0.0:8080`),
`DASH_REQUEST_TIMEOUT_SECS` (default 10), `RUST_LOG` (default `info`). Invalid configuration
exits with code 2 at startup.

## Where things live

- `src/api.rs` — routes and handlers (`/healthz`, identity/key/budget reads, DPNS name, document query)
- `src/read.rs` — platform reads, encoding rules, document-query construction
- `src/sdk.rs` — light-client wiring and trusted context provider
- `src/error.rs` — error envelope and reason codes
- `src/config.rs` — environment parsing and fail-fast validation
- `tests/mock_fetch.rs` — offline harness used by the suites
- `registrar/` — detached fixture tooling (gen-keys, derive-keys, fund-identity, register-identity, register-contract); derive-keys derives DIP-9-path keys from a BIP-39 seed (testnet or mainnet; seed via env/file, never argv);
  register-identity registers against an instant (faucet islock, expires with its
  signing quorum) or chain proof (`--proof-kind chain`, built from the mined,
  chain-locked funding tx — permanent, works for externally locked funds too);
  it writes to Platform and is deliberately never linked into the read-only service
- `scripts/e2e-testnet.sh` — end-to-end flow: throwaway fixtures on testnet + HTTP assertions

## Invariants — preserve these

- Fail closed everywhere: unmappable platform values are 500; gateway timeouts stay 504 (never
  collapse into 503); an empty document result is 200 with an empty list; only a missing contract
  or unknown document type is 404.
- Error envelope is `{"error":{"code","message"}}` with the documented reason codes; new codes are
  additive only.
- Response identifiers are lowercase hex; inputs accept hex, base58, or base64; byte arrays
  serialize as strict RFC 4648 base64. Encoding and `contract_bounds` shape are pinned by unit
  tests — change the tests deliberately alongside any contract change.
- Identity/key/budget reads are fresh on every call; only quorum keys are cached (inside the
  SDK's trusted context provider).
- Keep the surface generic: no app-specific or product-branded endpoints, system APIs, or
  per-app logic. Callers supply contract ids and document types.
- The service binary never links or ships registrar code; fixture registration lives in a detached
  crate with its own lockfile, and its scratch dir `.e2e/` (throwaway key material) is gitignored.
- The v1 trust boundary is network isolation: no inbound auth, no published ports, no volumes,
  no secrets in deployment examples. Revisit auth before any shared-network deployment.
- No cursor pagination in v1; document queries cap at `limit` <= 100 (default 20).

## Verification status

Verified against Dash testnet with live proof-enabled reads and a passing Docker healthcheck.
Mainnet endpoints were unreachable from the build environment — do not claim mainnet is verified.