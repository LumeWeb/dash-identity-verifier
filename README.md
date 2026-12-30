# dash-identity-verifier

Stateless REST facade that verifies Dash Platform identities, public keys, signing budgets and
DPNS names using the official Rust SDK (`dash-sdk`, pinned to tag `v5.1.2`) with a
proof-enabled trusted-quorum light client.

- No database, no persistent volumes, no secrets, no wallet keys.
- Outbound HTTPS/gRPC only — no public inbound port; intended to run inside an isolated internal
  network.
- Fails closed: if the Platform or quorum is unreachable, or a proof fails verification, the API
  returns an error with a stable machine-readable reason code. Unproved data is never served for
  authentication purposes.
- Identity/key/budget reads are fresh on every call (never cached). Only quorum keys are cached,
  inside the SDK's trusted context provider.

## Endpoints

| Method | Path | Purpose |
|---|---|---|
| GET | `/healthz` | Liveness probe (does not prove Platform reachability) |
| GET | `/v1/identities/{identity_id}?network=mainnet\|testnet` | Identity exists + revision |
| GET | `/v1/identities/{identity_id}/keys?network=...` | All public keys of the identity, ascending key id, disabled keys included; same per-key shape as the single-key fetch. Never paginated: Platform returns the full key set with the identity state, so this is a complete listing — match slot material against `public_key` (or its hash160) instead of guessing ids |
| GET | `/v1/identities/{identity_id}/keys/{key_id}?network=...` | Key purpose, security level, type, read-only, disabled/expires-at, total budget, contract bounds, public_key (hex of key material; for ECDSA_SECP256K1 the 33-byte compressed pubkey — compare against a recovered signer pubkey) |
| GET | `/v1/identities/{identity_id}/keys/{key_id}/budget?network=...` | Remaining signing budget (Drive proof query); `null` = no budget / unknown key |
| GET | `/v1/names/{name}?network=...` | DPNS name → owner identity id |
| GET | `/v1/contracts/{contract_id}/documents?document_type=...&filter=...&limit=...&network=...` | Generic proof-enabled document query against any contract (see below); empty list = proved absence |

`network` is optional (case-insensitive `mainnet` / `testnet`) and defaults to `DASH_NETWORK`. Identifier path params accept hex, base58 or base64 (`from_string_unknown_encoding`, hex tried first); **responses always use lowercase hex** — consumers normalize. There is no per-network allowlist beyond the configured endpoint list and HTTPS-enforced quorum URLs; invalid values → 400 `invalid_network`.

### `remaining_budget` null semantics

The underlying Drive query returns one entry per requested key: `Some(credits)` if budgeted, `None`
if unbudgeted **or** unknown — it cannot distinguish the two, so we do not fake a third state.
Rule for budgeted keys (e.g. AUTHENTICATION/HIGH v1 keys): if `KeyDto.total_budget` is present and
`BudgetDto.remaining_budget` is `null`, treat as unverifiable → **fail closed (reject)**. If
`total_budget` is absent, rule 8 does not apply (`null` is fine). `remaining_budget > 0` required
when budgeted.

### `contract_bounds` shape

Always present on every key response; `null` when the key is unbounded. Otherwise a **single object**
(a key carries at most one bound — never an array), with ids normalized to lowercase hex:

```json
{"$type": "singleContract", "id": "<32-byte id hex>"}
{"$type": "documentType",   "id": "<hex>", "documentTypeName": "<string>"}
{"$type": "contractGroup",  "id": "<hex>"}
```

(`$type` keeps Platform's own tag convention; the inner `id` is hex here, not the bs58 that
Platform serde would emit.) Pinned by unit test `contract_bounds_json_shape_is_pinned`.

### Timestamp units

`disabled_at` / `expires_at` are **Unix milliseconds** (Platform `TimestampMillis` convention).
`expires_at` is only non-null on protocol-v1 keys; v0 keys always return `null`. A non-null
`disabled_at` means the key is disabled — fail closed.

### Generic document queries

`GET /v1/contracts/{contract_id}/documents` — a proof-enabled document query against **any** data
contract. The caller supplies everything (contract id, document type, filters, limit); nothing
app-specific belongs here.

Query parameters:

| Param | Required | Meaning |
|---|---|---|
| `document_type` | yes | Document type name (e.g. `loginKeyResponse`). Unknown → 404 `not_found`. |
| `filter` | no | Flat JSON object of ANDed equality conditions. Values: strings → text, integers → i64/u64, floats, booleans, and `{"$base64": "..."}` → raw bytes (for byteArray schema fields, e.g. an App Connect request hash). Malformed → 400 `invalid_request`. |
| `limit` | no | 1..=100, default 20. Out of range / non-numeric → 400 `invalid_request`. |
| `network` | no | As elsewhere; defaults to `DASH_NETWORK`. |

Response:

```json
{
  "contract_id": "<hex>",
  "document_type": "loginKeyResponse",
  "documents": [
    {"id": "<hex>", "owner_id": "<hex>", "data": { "...properties verbatim..." }}
  ],
  "truncated": false
}
```

- `data` encoding (our rules, pinned by tests): byte arrays → standard base64 strings;
  identifiers → lowercase hex; everything else natural JSON. Unmappable values fail closed
  (500), never mangled.
- Sorted by `owner_id` ascending (hex compares in byte order) — deterministic across calls.
- Empty result = **200 with an empty list** (proved absence), never 404. Only a missing contract
  or unknown document type is 404.
- `truncated: true` means the result reached `limit` and more matches may exist — never treat it
  as complete. Cursor pagination is not in v1; realistic polling workloads fit one page.
- Without a filter, results are the first `limit` documents in Platform's natural order (fine for
  polling small contracts; not a stable full scan).

### Trust boundary (v1)

No inbound auth: the service listens only inside an isolated internal Docker network (no published
ports), and serves only public chain state with proof-enabled responses. Response authenticity
depends on that network boundary; if untrusted workloads ever share it, add a shared-secret header
or mTLS before v2.

## Error contract

Every non-success response body is `{ "error": { "code", "message } }` with codes:

- `invalid_identifier` / `invalid_network` → 400
- `invalid_request` → 400 (malformed query parameters)
- `not_found` → 404
- `platform_unreachable` → 503 (retry later; never treat as valid)
- `proof_verification_failed` → 422 (platform answered, but not trusted)
- `request_timeout` → 504
- `internal_error` → 500

## Configuration (environment)

| Variable | Default | Meaning |
|---|---|---|
| `DASH_NETWORK` | `testnet` | Network used when `?network=` is omitted (`mainnet` \| `testnet`) |
| `DASH_DAPI_ENDPOINTS` | *(empty)* | Comma-separated DAPI URIs; empty = SDK per-network defaults. Must be HTTPS for mainnet/testnet quorum trust |
| `LISTEN_ADDR` | `0.0.0.0:8080` | Bind address (internal network only) |
| `DASH_REQUEST_TIMEOUT_SECS` | `10` | Per-request bound on a single Platform read |
| `RUST_LOG` | `info` | Tracing filter |

Invalid configuration exits with code 2 at startup (fail fast).

## Build & run

```bash
cargo build --release          # needs protoc on PATH
cargo test                     # offline mock-client tests
LISTEN_ADDR=127.0.0.1:8080 DASH_NETWORK=testnet cargo run
```

Smoke test against a running instance:

```bash
./scripts/smoke.sh http://127.0.0.1:8080 <identity_hex> [key_id] [dpns_name]
```

## End-to-end test on testnet

`scripts/e2e-testnet.sh` runs the whole flow against Dash testnet: throwaway key material, a
faucet-funded identity registration, a minimal contract registration (both via the `registrar/`
tooling crate), then a local verifier instance and HTTP assertions on the read paths — 200 for
identity, key, budget and document queries on the fresh contract (a proved-empty list), 404 for a
missing contract, an unknown document type and a missing identity.

```bash
./scripts/e2e-testnet.sh                       # fresh throwaway identity
./scripts/e2e-testnet.sh --keys path/keys.env  # reuse an already-funded identity
```

Funding is attempted headlessly first: `registrar/fund-identity` solves the faucet's cap.js
proof-of-work captcha (a few seconds of hashing, no browser) and asks the faucet to lock credits
to our own asset-lock key, writing `.e2e/proof.json`. If auto-funding fails (faucet rate limit —
3 requests/hour per IP — or a backend without `/api/asset-lock-proof`), the script prints the
manual instructions and waits for the proof file; `--manual-fund` skips straight to that step and
`--faucet-url` points at another faucet. Reruns reuse `.e2e/keys.env`; when that file already
holds a registered identity, the faucet and registration steps are skipped and only the contract
plus assertions run again. Key material stays in `.e2e/` (gitignored, mode 700) — testnet
throwaways only; delete the directory when done. The script writes on-chain and needs outbound
testnet access, so it never runs in CI. Each full run registers one new throwaway contract;
fixtures are harmless on testnet and cannot be deleted.

Keys do not have to be throwaway. `registrar/derive-keys` derives the same env-file shape
deterministically from a Dash wallet seed (BIP-39), walking the DIP-9 identity-authentication
path that wallet clients follow, so a funded, backed-up wallet can own the registered identity
and contract on testnet or mainnet. The seed is read from an environment variable (default
`DASH_SEED`) or `--seed-file`, never from argv; stdout shows only derivation paths and public
keys, which you can compare against your wallet's derived keys to confirm compatibility.

```bash
DASH_SEED="<12-word phrase>" cargo run --manifest-path registrar/Cargo.toml --bin derive-keys -- \
  --out .e2e/keys.env --network testnet
```

A pre-seeded `keys.env` in the work dir is picked up by `scripts/e2e-testnet.sh` (it then funds
and registers from the derived keys); `--keys FILE` reuses an already-registered identity.

Both generators emit four identity key shapes, because the login policy and contract
signing require different security levels:

| Env slot | Purpose | Security level | Used for |
| --- | --- | --- | --- |
| 0 | AUTHENTICATION | MASTER | Identity maintenance (adding/disabling keys) |
| 1 | AUTHENTICATION | CRITICAL | Contract-create signatures (the only shape DPP accepts) |
| 2 | TRANSFER | CRITICAL | Moving funds off the identity |
| 3 | AUTHENTICATION | HIGH | Portal login: refuses MASTER/CRITICAL auth keys, requires HIGH |

Identity keys derive at path children matching their slots (0-3), the contiguous range
wallet clients scan when deriving registration keys from a seed. The asset-lock key sits
one child past that range (child 4, `ASSET_LOCK_*` in the env file) so scans never collide
with funding material. Registrations made before the HIGH slot derived the asset lock at
child 3; re-deriving those seeds now yields different funding material. One `keys.env`
satisfies both the portal login rule and DPP's contract-signing rule.

## Testnet operations

Operational notes from live testnet runs:

- **Commit liveness.** Sample `https://api.testnet.pe.dashhq.org/status` → `api.block.height`,
  twice ~60 s apart. An idle network can sit still for ~3 minutes, so one flat sample proves
  nothing. Do not use heights from `quorums.testnet.networks.dash.org/quorums`: those are quorum
  formation heights that move only every ~24 core blocks (~1 h). Height advancing while puts
  expire points at a put-specific server-side issue; height frozen for minutes on the dashhq
  endpoint is a commit stall.
- **Proof freshness.** Instant proofs verify for hours, not days (one observed pair: funded
  19:43 UTC, rejected as stale at 00:31 UTC). Fund and register back-to-back; never reuse a proof
  file from an earlier session. Chain proofs are permanent.
- **Unconfirmed puts.** After a deadline expiry the SDK may report `state transition outcome is
  unconfirmed`. Resubmission is duplicate-safe: the identity id derives deterministically from the
  asset-lock input, so it cannot create a second identity. Check whether the identity already
  exists before retrying, and never blind-retry the same key set: every re-fund burns faucet
  credit.
- **Faucet budget.** The cap is 3 requests/hour per IP with ~25 s of proof-of-work per attempt,
  so each retry cycle is a budget decision.
- **Health checks.** `/healthz` proves the verifier process is up but not Platform reachability;
  confirm reads with `/v1/identities/<known-id>` (see Endpoints above).

## Docker

CI publishes `ghcr.io/lumeweb/dash-identity-verifier`: pushes to `develop` get `latest` plus an
immutable `sha-<commit>` tag; `v*` tags publish the semver version and also move `latest`.

```bash
docker pull ghcr.io/lumeweb/dash-identity-verifier:latest
```

To build locally instead:

```bash
docker build -t dash-identity-verifier:v1 .
```

The image is multi-stage, runs as a non-root user, and exposes only the internal HTTP port.
Sizing target: 0.25–0.5 vCPU / 128–256 MB RAM / ~300–500 MB image. Example compose wiring lives
in `deploy/docker-compose.example.yaml` (no published ports, no volumes).

## Status

Verified on Dash testnet with live proof-enabled reads: identity lookups and contract document
queries returned 200, and unknown contracts and document types returned 404. Mainnet was
unreachable from the build environment and remains untested — verify connectivity and reads there
before deploying to it.