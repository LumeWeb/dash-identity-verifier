#!/usr/bin/env bash
# End-to-end check of dash-identity-verifier against Dash testnet.
#
# Flow: throwaway key material -> faucet-funded identity registration ->
# minimal contract registration -> local verifier instance -> HTTP assertions
# on the read paths (200 for identity/key/budget/documents, a proved-empty
# list on the fresh contract, 404 for missing contract, unknown document type
# and missing identity).
#
# Never run this in CI: it needs outbound testnet access and performs on-chain
# writes. Funding is attempted headlessly first — registrar/fund-identity
# solves the faucet's cap.js proof-of-work captcha in a few seconds of hashing
# and asks the faucet to lock credits to our own asset-lock key. If that fails
# (rate limit, backend without /api/asset-lock-proof), the script falls back to
# the manual step and waits for the proof file. Each full run registers one new
# throwaway contract on testnet (fixtures are harmless there, not deletable).
#
# Usage:
#   scripts/e2e-testnet.sh                        full flow, fresh keys
#   scripts/e2e-testnet.sh --keys FILE            reuse a funded keys.env
#   scripts/e2e-testnet.sh --base-url URL         assert against a running instance
#
# Options:
#   --work-dir DIR     scratch dir for keys/proofs (default .e2e, gitignored)
#   --contract-json    contract fixture (default registrar/fixtures/e2e-contract.json)
#   --doc-type NAME    document type to query (default e2eProbe)
#   --port N           local verifier port (default 18099)
#   --fund-timeout S   seconds to wait for the faucet proof (default 900)
#   --faucet-url URL   faucet base URL for headless auto-funding
#   --manual-fund      skip headless auto-funding; wait for a manual proof
#   --no-wait          don't wait for funding; print instructions and exit 3
#   --keep-running     leave the local verifier running after assertions
#
# Env:
#   REQUEST_TIMEOUT_SECS=N  per-request DAPI deadline (seconds) for the register
#                           tools; raise it when state-transition confirmation is
#                           slow on loaded networks (default: SDK behavior).
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK_DIR="$REPO_ROOT/.e2e"
KEYS_FILE=""
# Optional per-request DAPI deadline, passed through to the register tools.
# Expansion sites use the guarded form because an empty array under `set -u`
# is an unbound variable on bash < 4.4 (macOS ships 3.2).
REQ_TIMEOUT_ARGS=()
if [[ -n "${REQUEST_TIMEOUT_SECS:-}" ]]; then
  REQ_TIMEOUT_ARGS=(--request-timeout-secs "$REQUEST_TIMEOUT_SECS")
fi
BASE_URL=""
CONTRACT_JSON="$REPO_ROOT/registrar/fixtures/e2e-contract.json"
DOC_TYPE="e2eProbe"
PORT=18099
FUND_TIMEOUT=900
FAUCET_URL="https://faucet.testnet.networks.dash.org"
MANUAL_FUND=0
NO_WAIT=0
KEEP_RUNNING=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --keys) KEYS_FILE="${2:?--keys needs a path}"; shift 2 ;;
    --base-url) BASE_URL="${2:?--base-url needs a URL}"; shift 2 ;;
    --work-dir) WORK_DIR="$2"; shift 2 ;;
    --contract-json) CONTRACT_JSON="$2"; shift 2 ;;
    --doc-type) DOC_TYPE="$2"; shift 2 ;;
    --port) PORT="$2"; shift 2 ;;
    --fund-timeout) FUND_TIMEOUT="$2"; shift 2 ;;
    --faucet-url) FAUCET_URL="${2:?--faucet-url needs a URL}"; shift 2 ;;
    --manual-fund) MANUAL_FUND=1; shift ;;
    --no-wait) NO_WAIT=1; shift ;;
    --keep-running) KEEP_RUNNING=1; shift ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done

if [[ "$WORK_DIR" != /* ]]; then
  WORK_DIR="$REPO_ROOT/$WORK_DIR"
fi
mkdir -p "$WORK_DIR" && chmod 700 "$WORK_DIR"

for tool in cargo curl python3 protoc; do
  command -v "$tool" >/dev/null 2>&1 || { echo "missing prerequisite: $tool" >&2; exit 2; }
done
PROTOC_MAJOR="$(protoc --version | awk '{print $2}' | cut -d. -f1)"
if [[ "$PROTOC_MAJOR" -lt 25 ]]; then
  echo "protoc >= 25 required for the build (found: $(protoc --version))" >&2
  exit 2
fi

FAILURES=0
pass() { printf 'PASS  %s\n' "$1"; }
fail() { printf 'FAIL  %s\n' "$1"; FAILURES=$((FAILURES + 1)); }
check_status() {
  local url="$1" want="$2" label="$3" code
  code="$(curl -s --max-time 25 -o /dev/null -w '%{http_code}' "$url")" || true
  if [[ "$code" == "$want" ]]; then
    pass "$label (HTTP $code)"
  else
    fail "$label (expected HTTP $want, got $code)"
  fi
}

# A proof file only counts as ready once it parses as complete JSON — a
# half-written save would otherwise be consumed and fail registration.
proof_valid() {
  [[ -s "${1:-}" ]] && python3 -m json.tool "$1" >/dev/null 2>&1
}

echo "== building registrar tooling"
( cd "$REPO_ROOT/registrar" && CARGO_TARGET_DIR="$REPO_ROOT/target" cargo build --quiet )
BIN="$REPO_ROOT/target/debug"

FRESH=0
if [[ -n "$KEYS_FILE" ]]; then
  KEYFILE="$KEYS_FILE"
  IDENTITY_HEX="$(grep -E '^IDENTITY_ID_HEX=' "$KEYFILE" | cut -d= -f2 || true)"
  IDENTITY_B58="$(grep -E '^IDENTITY_ID_BASE58=' "$KEYFILE" | cut -d= -f2 || true)"
  if [[ -z "$IDENTITY_HEX" || -z "$IDENTITY_B58" ]]; then
    echo "$KEYFILE has no registered identity (run register-identity first)" >&2
    exit 2
  fi
  echo "== reusing funded identity $IDENTITY_B58"
else
  FRESH=1
  KEYFILE="$WORK_DIR/keys.env"
  PROOF_FILE="$WORK_DIR/proof.json"
  REGISTERED_HEX="$(grep -E '^IDENTITY_ID_HEX=' "$KEYFILE" 2>/dev/null | cut -d= -f2 || true)"
  if [[ -s "$KEYFILE" ]]; then
    echo "== reusing existing key material $KEYFILE"
  else
    if [[ -s "$PROOF_FILE" ]]; then
      rm -f "$PROOF_FILE"
      echo "== discarding stale faucet proof (no matching keys.env)"
    fi
    echo "== generating throwaway key material -> $KEYFILE"
    "$BIN/gen-keys" --out "$KEYFILE"
  fi
  ASSET_LOCK_PUB="$(grep -E '^ASSET_LOCK_PUBLIC_KEY_HEX=' "$KEYFILE" | cut -d= -f2)"
  if [[ -n "$REGISTERED_HEX" ]]; then
    IDENTITY_HEX="$REGISTERED_HEX"
    IDENTITY_B58="$(grep -E '^IDENTITY_ID_BASE58=' "$KEYFILE" | cut -d= -f2 || true)"
    if [[ -z "$IDENTITY_B58" ]]; then
      echo "$KEYFILE has no registered identity id (run register-identity first)" >&2
      exit 2
    fi
    echo "== identity already registered: $IDENTITY_B58 (skipping faucet + register-identity)"
  else
    if ! proof_valid "$PROOF_FILE"; then
      AUTO_FUNDED=0
      if [[ "$MANUAL_FUND" -eq 0 ]]; then
        echo "== attempting headless faucet funding (cap.js proof-of-work)"
        if "$BIN/fund-identity" --keys "$KEYFILE" --faucet-url "$FAUCET_URL" --out "$PROOF_FILE"; then
          AUTO_FUNDED=1
          echo "== faucet proof obtained automatically at $PROOF_FILE"
        else
          echo "auto-funding failed; falling back to the manual faucet step" >&2
        fi
      fi
      if [[ "$AUTO_FUNDED" -eq 0 ]]; then
        echo
        echo "== funding step (manual) =================================================="
        echo "Fund this asset-lock public key through a Dash testnet Platform faucet"
        echo "(the InstantSend asset-lock flow; e.g. $FAUCET_URL/,"
        echo "the same app is also served at https://faucet.dashhq.org/):"
        echo "  $ASSET_LOCK_PUB"
        echo "Save the faucet's JSON response — the object with keys \"assetLockProof\","
        echo "\"txid\" and \"creditsAmount\" — to:"
        echo "  $PROOF_FILE"
        echo "The script picks the file up automatically and continues."
        echo "=========================================================================="
        echo
        if [[ "$NO_WAIT" -eq 1 ]]; then
          echo "Not waiting for funding (--no-wait); rerun after the faucet step." >&2
          exit 3
        fi
        deadline=$((SECONDS + FUND_TIMEOUT))
        while ! proof_valid "$PROOF_FILE"; do
          if (( SECONDS >= deadline )); then
            echo "timed out waiting for a valid faucet proof at $PROOF_FILE" >&2
            exit 3
          fi
          sleep 5
        done
        echo "== faucet proof found and parseable at $PROOF_FILE"
      fi
    else
      echo "== using existing faucet proof $PROOF_FILE"
    fi
    echo "== registering identity from asset-lock proof"
    "$BIN/register-identity" --keys "$KEYFILE" --proof-file "$PROOF_FILE" "${REQ_TIMEOUT_ARGS[@]+"${REQ_TIMEOUT_ARGS[@]}"}"
    IDENTITY_HEX="$(grep -E '^IDENTITY_ID_HEX=' "$KEYFILE" | cut -d= -f2 || true)"
    IDENTITY_B58="$(grep -E '^IDENTITY_ID_BASE58=' "$KEYFILE" | cut -d= -f2 || true)"
    if [[ -z "$IDENTITY_HEX" || -z "$IDENTITY_B58" ]]; then
      echo "register-identity did not record the identity id in $KEYFILE" >&2
      exit 1
    fi
  fi
fi

echo "== registering contract fixture $CONTRACT_JSON"
SIGNING_WIF="$(grep -E '^IDENTITY_KEY_1_WIF=' "$KEYFILE" | cut -d= -f2 || true)"
if [[ -z "$SIGNING_WIF" ]]; then
  echo "$KEYFILE is missing IDENTITY_KEY_1_WIF (the CRITICAL auth key)" >&2
  exit 2
fi
CONTRACT_OUT="$WORK_DIR/contract.out"
# Signing key goes through the environment, not argv (argv is world-readable via ps / /proc).
CONTRACT_PRIVATE_KEY="$SIGNING_WIF" "$BIN/register-contract" --contract "$CONTRACT_JSON" --identity "$IDENTITY_B58" "${REQ_TIMEOUT_ARGS[@]+"${REQ_TIMEOUT_ARGS[@]}"}" | tee "$CONTRACT_OUT"
CONTRACT_HEX="$(sed -nE 's/^  contract_id_hex: (.*)$/\1/p' "$CONTRACT_OUT")"
CONTRACT_B58="$(sed -nE 's/^  contract_id: (.*)$/\1/p' "$CONTRACT_OUT")"
if [[ -z "$CONTRACT_HEX" || -z "$CONTRACT_B58" ]]; then
  echo "could not parse contract id from register-contract output" >&2
  exit 1
fi

SERVICE_PID=""
cleanup() {
  if [[ -n "$SERVICE_PID" && "$KEEP_RUNNING" -eq 0 ]]; then
    kill "$SERVICE_PID" 2>/dev/null || true
    wait "$SERVICE_PID" 2>/dev/null || true
  fi
}
trap cleanup EXIT
# Untrapped fatal signals skip the EXIT trap; route them through cleanup so an
# interrupted run cannot leave the verifier bound to the port.
trap 'cleanup; exit 130' INT TERM

if [[ -z "$BASE_URL" ]]; then
  echo "== building verifier"
  ( cd "$REPO_ROOT" && cargo build --quiet )
  echo "== starting local verifier on 127.0.0.1:$PORT"
  LISTEN_ADDR="127.0.0.1:$PORT" DASH_NETWORK=testnet RUST_LOG=warn \
    "$REPO_ROOT/target/debug/dash-identity-verifier" &
  SERVICE_PID=$!
  BASE_URL="http://127.0.0.1:$PORT"
  ready=0
  deadline=$((SECONDS + 60))
  while (( SECONDS < deadline )); do
    if curl -fsS --max-time 2 -o /dev/null "$BASE_URL/healthz" 2>/dev/null; then ready=1; break; fi
    if ! kill -0 "$SERVICE_PID" 2>/dev/null; then
      echo "verifier exited during startup" >&2
      exit 1
    fi
    sleep 1
  done
  if [[ "$ready" -ne 1 ]]; then
    echo "verifier did not become ready on $BASE_URL within 60s" >&2
    exit 1
  fi
else
  echo "== asserting against running instance at $BASE_URL"
fi

echo "== assertions"
check_status "$BASE_URL/healthz" 200 "healthz"
check_status "$BASE_URL/v1/identities/$IDENTITY_HEX" 200 "registered identity"
check_status "$BASE_URL/v1/identities/$IDENTITY_HEX/keys" 200 "key list of the identity"
check_status "$BASE_URL/v1/identities/$IDENTITY_HEX/keys/1" 200 "key 1 of the identity"
check_status "$BASE_URL/v1/identities/$IDENTITY_HEX/keys/1/budget" 200 "key 1 budget"

DOC_OUT="$WORK_DIR/documents.json"
DOC_CODE="$(curl -s --max-time 25 -o "$DOC_OUT" -w '%{http_code}' "$BASE_URL/v1/contracts/$CONTRACT_B58/documents?document_type=$DOC_TYPE")" || true
if [[ "$DOC_CODE" == "200" ]]; then
  if python3 - "$DOC_OUT" <<'PY'
import json, sys

with open(sys.argv[1]) as f:
    payload = json.load(f)
assert payload["documents"] == [], f"expected empty documents, got {len(payload['documents'])}"
assert payload["truncated"] is False, "expected truncated=false"
PY
  then
    pass "document query on the fresh contract (HTTP 200, proved-empty list)"
  else
    fail "document query payload shape (expected empty list, truncated=false)"
  fi
else
  fail "document query (expected HTTP 200, got $DOC_CODE)"
fi

check_status "$BASE_URL/v1/contracts/$CONTRACT_B58/documents?document_type=noSuchType" 404 "unknown document type"
check_status "$BASE_URL/v1/contracts/0000000000000000000000000000000000000000000000000000000000000000/documents?document_type=$DOC_TYPE" 404 "missing contract"
check_status "$BASE_URL/v1/identities/0000000000000000000000000000000000000000000000000000000000000000" 404 "missing identity"

echo
if (( FAILURES > 0 )); then
  echo "$FAILURES check(s) failed"
  exit 1
fi
echo "ALL CHECKS PASSED"
echo "identity: $IDENTITY_HEX"
echo "contract: $CONTRACT_HEX (document type: $DOC_TYPE)"
if (( FRESH == 1 )); then
  echo "throwaway key material: $KEYFILE — delete the work dir ($WORK_DIR) when done"
fi
if [[ -n "$SERVICE_PID" && "$KEEP_RUNNING" -eq 1 ]]; then
  echo "verifier left running (pid $SERVICE_PID) at $BASE_URL"
fi