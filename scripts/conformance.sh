#!/usr/bin/env bash
# Run the official MCP conformance suite (modelcontextprotocol/conformance).
#
#   scripts/conformance.sh               test this checkout: reference server
#                                        behind a temporary gateway
#   scripts/conformance.sh --url URL     test any running MCP server
#                                        (it must accept requests without auth)
#
# Extra arguments after those go to `conformance server` (e.g. --scenario ping).
# Needs Docker. Publishes no ports and removes its containers on exit.
# Set GATEWAY_IMAGE to skip building the gateway image from this checkout.
set -euo pipefail

TOOL_VERSION=0.1.16
REPO_URL=https://github.com/modelcontextprotocol/conformance.git
REPO_REF=96a6f9478b7f2e125cf0360a213383cf57533893 # reference server
NODE_IMAGE=node:22-alpine

ROOT=$(cd "$(dirname "$0")/.." && pwd)
WORK=$ROOT/.conformance
BACKEND=conformance-backend-$$
GATEWAY=conformance-gateway-$$
BASELINE=tests/conformance/expected-failures.yml
AS_ME=(--user "$(id -u):$(id -g)" -e HOME=/tmp)

mkdir -p "$WORK/tool"
if [ ! -d "$WORK/tool/node_modules/@modelcontextprotocol/conformance" ]; then
  docker run --rm "${AS_ME[@]}" -v "$WORK/tool:/work" -w /work "$NODE_IMAGE" \
    npm install --silent --ignore-scripts --no-audit --no-fund \
    "@modelcontextprotocol/conformance@$TOOL_VERSION"
fi

suite() { # suite <network> <url> [args...]
  local network=$1 url=$2
  shift 2
  docker run --rm "${AS_ME[@]}" --network "$network" -v "$WORK/tool:/work" \
    -v "$ROOT:/project:ro" -w /work "$NODE_IMAGE" \
    npx --no-install conformance server --url "$url" "$@"
}

if [ "${1:-}" = "--url" ]; then
  url=${2:?--url needs a server URL}
  shift 2
  suite host "$url" "$@"
  exit
fi

if [ ! -d "$WORK/repo/.git" ]; then
  git init -q "$WORK/repo"
  git -C "$WORK/repo" remote add origin "$REPO_URL"
fi
if [ "$(git -C "$WORK/repo" rev-parse -q --verify HEAD || true)" != "$REPO_REF" ]; then
  git -C "$WORK/repo" fetch -q --depth 1 origin "$REPO_REF"
  git -C "$WORK/repo" checkout -q --force "$REPO_REF"
fi

if [ -z "${GATEWAY_IMAGE:-}" ]; then
  GATEWAY_IMAGE=authmcp-gateway:conformance
  docker build -q -t "$GATEWAY_IMAGE" "$ROOT" >/dev/null
fi

cleanup() { docker rm -f -v "$GATEWAY" "$BACKEND" >/dev/null 2>&1 || true; }
trap cleanup EXIT

wait_for() { # wait_for <what> <command...>
  local what=$1
  shift
  for _ in $(seq 1 90); do
    "$@" >/dev/null 2>&1 && return 0
    sleep 3
  done
  echo "conformance: $what did not start" >&2
  docker logs --tail 20 "$BACKEND" >&2 || true
  docker logs --tail 20 "$GATEWAY" >&2 || true
  exit 1
}

# The reference server only accepts localhost, so everything shares its network.
docker run -d --name "$BACKEND" "${AS_ME[@]}" \
  -v "$WORK/repo/examples/servers/typescript:/srv" -w /srv "$NODE_IMAGE" \
  sh -c 'npm ci --silent --no-audit --no-fund && npx tsx everything-server.ts' >/dev/null
wait_for "reference server" sh -c "docker logs $BACKEND 2>&1 | grep -q 'running on'"

# The suite cannot send a token, so this throwaway gateway runs without auth.
docker create --name "$GATEWAY" --network "container:$BACKEND" \
  -e JWT_SECRET_KEY=throwaway-conformance-key-not-a-real-secret \
  -e MCP_PUBLIC_URL=http://localhost:8000 \
  -e AUTH_SQLITE_PATH=/app/data/auth.db \
  -e RATE_LIMIT_ENABLED=false \
  "$GATEWAY_IMAGE" >/dev/null
printf '{"system": {"auth_required": false}}' >"$WORK/auth_settings.json"
docker cp "$WORK/auth_settings.json" "$GATEWAY:/app/data/auth_settings.json"
docker start "$GATEWAY" >/dev/null
wait_for "gateway" docker exec "$BACKEND" wget -qO- -T 3 http://127.0.0.1:8000/health

docker exec "$GATEWAY" python -c "
from authmcp_gateway.mcp import store
store.create_mcp_server('/app/data/auth.db', 'reference', 'http://localhost:3000/mcp')"

suite "container:$BACKEND" http://localhost:8000/mcp \
  --expected-failures "/project/$BASELINE" "$@"
