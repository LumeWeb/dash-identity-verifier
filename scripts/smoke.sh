#!/usr/bin/env bash
# Smoke-test a running dash-identity-verifier instance.
# Usage: ./scripts/smoke.sh <base_url> [identity_hex] [key_id] [dpns_name] [contract,document_type[,limit]]
set -euo pipefail

BASE="${1:?usage: smoke.sh <base_url> [identity_hex] [key_id] [dpns_name] [contract,document_type[,limit]]}"
IDENTITY="${2:-}"
KEY_ID="${3:-0}"
NAME="${4:-}"

echo "== /healthz"
curl -fsS "$BASE/healthz" && echo

if [[ -n "$IDENTITY" ]]; then
  echo "== identity $IDENTITY"
  curl -fsS "$BASE/v1/identities/$IDENTITY" && echo
  echo "== key $KEY_ID of $IDENTITY"
  curl -fsS "$BASE/v1/identities/$IDENTITY/keys/$KEY_ID" && echo
  echo "== budget of key $KEY_ID"
  curl -fsS "$BASE/v1/identities/$IDENTITY/keys/$KEY_ID/budget" && echo
fi

if [[ -n "$NAME" ]]; then
  echo "== dpns name $NAME"
  curl -fsS "$BASE/v1/names/$NAME" && echo
fi

echo "== error shape: missing identity (expect 404 not_found)"
curl -s -o /dev/null -w "status=%{http_code}\n" "$BASE/v1/identities/0000000000000000000000000000000000000000000000000000000000000000" || true

# Optional 5th arg: a generic documents query "contract_id,document_type[,limit]"
# e.g. "H8F9mP1BM55TE1ShsxPZHzhyinaMdY9bMmP85mkDhcJJ,loginKeyResponse" (App Connect system contract).
CONTRACT_QUERY="${5:-}"
if [[ -n "$CONTRACT_QUERY" ]]; then
  IFS=',' read -r CID DTYPE CLIM <<< "$CONTRACT_QUERY"
  URL="$BASE/v1/contracts/$CID/documents?document_type=$DTYPE"
  if [[ -n "${CLIM:-}" ]]; then URL="$URL&limit=$CLIM"; fi
  echo "== documents $CID / $DTYPE (limit ${CLIM:-default})"
  CODE=$(curl -s -o /tmp/dash-verifier-documents.json -w "%{http_code}" "$URL") || true
  echo "status=$CODE"
  cat /tmp/dash-verifier-documents.json 2>/dev/null; echo
  # 404 is acceptable: the contract may not exist on this network / protocol version.
  if [[ "$CODE" != "200" && "$CODE" != "404" ]]; then
    echo "documents query failed unexpectedly"
    exit 1
  fi
fi