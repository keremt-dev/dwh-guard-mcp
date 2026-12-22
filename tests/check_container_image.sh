#!/usr/bin/env bash
# Üretim imajını derler ve gerçekten çalıştırır (#64). CI'da koşar; elle: bash tests/check_container_image.sh
# python:3.12-slim imajını çeker. Yalnızca sentetik veri ve geçici ad/klasör kullanır, bitince siler.
set -euo pipefail
cd "$(dirname "$0")/.."
D="${CONTAINER_CLI:-docker}"
IMG=dwh-guard-mcp:check; C="dwh-guard-check-$$"; TMP="$(mktemp -d)"
cleanup() { "$D" rm -f "$C" >/dev/null 2>&1 || true; "$D" volume rm "$C" >/dev/null 2>&1 || true; rm -rf "$TMP"; }
trap cleanup EXIT
fail() { echo "HATA: $1" >&2; "$D" logs "$C" 2>&1 | tail -30 >&2 || true; exit 1; }

"$D" build -t "$IMG" .
"$D" run --rm --entrypoint python "$IMG" -c "import psycopg, trino.sqlalchemy, oracledb; print('surucular tamam')"
if "$D" run --rm --entrypoint python "$IMG" -c "import pytest" 2>/dev/null; then fail "imajda pytest var"; fi
test "$("$D" run --rm --entrypoint id "$IMG" -u)" = 10001 || fail "uid 10001 degil"

# start <ek docker seçenekleri> -- <sunucu komutu>: README'deki sertleştirme seçenekleriyle başlatır, healthy bekler.
start() {
  local opts=(); while [ "$1" != -- ]; do opts+=("$1"); shift; done; shift
  "$D" run -d --name "$C" --read-only --cap-drop ALL --security-opt no-new-privileges --health-interval 2s \
    -p 127.0.0.1:18765:8765 -v "$C:/var/log/dwh-guard" -v "$PWD/config.example.yaml:/etc/dwh-guard/config.yaml:ro" \
    -e DWH_DB_URL=sqlite:////tmp/yok.db -e DWH_GUARD_TOKEN_1=ornek-token-0123456789 \
    -e DWH_GUARD_PANEL_TOKEN=ornek-panel-0123456789 -e HTTP_PROXY=http://127.0.0.1:9 \
    ${opts[@]+"${opts[@]}"} "$IMG" "$@" >/dev/null
  for _ in $(seq 1 30); do
    test "$("$D" inspect -f '{{.State.Health.Status}}' "$C")" = healthy && return
    test "$("$D" inspect -f '{{.State.Running}}' "$C")" = true || fail "container durdu"
    sleep 1
  done
  fail "healthy olmadi"
}

echo "== varsayilan komut, config.example.yaml"
start --
curl -fsS --noproxy '*' http://127.0.0.1:18765/health | grep -q '"ok"' || fail "/health"
test "$(curl -s --noproxy '*' -o /dev/null -w '%{http_code}' -X POST http://127.0.0.1:18765/mcp)" = 401 || fail "401 bekleniyordu"
"$D" exec "$C" grep -q auth_failed /var/log/dwh-guard/logs/audit.jsonl || fail "denetim kaydi beklenen klasorde degil"
if "$D" exec "$C" python -m dwh_guard.healthcheck 9; then fail "kapali portta saglikli dedi"; fi
"$D" rm -f "$C" >/dev/null

echo "== TLS"
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=dwh-guard.test -keyout "$TMP/tls.key" -out "$TMP/tls.crt" 2>/dev/null
chmod 755 "$TMP"; chmod 644 "$TMP/tls.key"
start -v "$TMP:/etc/dwh-guard/tls:ro" -- --config /etc/dwh-guard/config.yaml --transport http --host 0.0.0.0 --port 8765 \
  --ssl-certfile /etc/dwh-guard/tls/tls.crt --ssl-keyfile /etc/dwh-guard/tls/tls.key
curl -fsSk --noproxy '*' https://127.0.0.1:18765/health | grep -q '"ok"' || fail "TLS /health"
test "$("$D" exec "$C" grep -c auth_failed /var/log/dwh-guard/logs/audit.jsonl)" = 1 || fail "kayit container degisince kayboldu"
"$D" rm -f "$C" >/dev/null

echo "== demo (docker compose ile ayni giris noktasi)"
"$D" run --rm --entrypoint python "$IMG" -m dwh_guard.demo --dir /app/demo-run --no-serve --quiet >/dev/null
echo "imaj denemesi tamam"
