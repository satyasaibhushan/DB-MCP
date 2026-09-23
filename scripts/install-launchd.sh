#!/usr/bin/env bash
# Install (or --uninstall) the shared db-mcp HTTP server as a launchd agent.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
DB_MCP_BIN="$REPO_ROOT/.venv/bin/db-mcp"
PORT="${DB_MCP_HTTP_PORT:-7718}"
LABEL="com.db-mcp.http"
DOMAIN="gui/$(id -u)"
SERVICE_TARGET="$DOMAIN/$LABEL"
PLIST_DEST="$HOME/Library/LaunchAgents/$LABEL.plist"
LOG_DIR="$HOME/Library/Logs/db-mcp"

stop_service() {
  launchctl bootout "$SERVICE_TARGET" 2>/dev/null || true
  for ((attempt = 0; attempt < 50; attempt++)); do
    if ! launchctl print "$SERVICE_TARGET" >/dev/null 2>&1; then return 0; fi
    sleep 0.2
  done
  return 1
}

if [[ "${1:-}" == "--uninstall" ]]; then
  stop_service || { echo "error: $LABEL did not stop" >&2; exit 1; }
  rm -f "$PLIST_DEST"
  echo "$LABEL uninstalled"
  exit 0
fi

if [[ ! -x "$DB_MCP_BIN" ]]; then
  echo "error: $DB_MCP_BIN not found; create the venv and install the package first" >&2
  exit 1
fi

mkdir -p "$LOG_DIR" "$(dirname "$PLIST_DEST")"
PLIST_TMP="$(mktemp "$(dirname "$PLIST_DEST")/.db-mcp.plist.XXXXXX")"
PLIST_BACKUP=""
cleanup() {
  rm -f "$PLIST_TMP"
  if [[ -n "$PLIST_BACKUP" ]]; then rm -f "$PLIST_BACKUP"; fi
}
trap cleanup EXIT

sed -e "s|__DB_MCP__|$DB_MCP_BIN|g" \
    -e "s|__PORT__|$PORT|g" \
    -e "s|__HOME__|$HOME|g" \
    "$REPO_ROOT/launchd/$LABEL.plist" > "$PLIST_TMP"
plutil -lint "$PLIST_TMP" >/dev/null

if [[ -f "$PLIST_DEST" ]]; then
  PLIST_BACKUP="$(mktemp "$(dirname "$PLIST_DEST")/.db-mcp.backup.XXXXXX")"
  cp "$PLIST_DEST" "$PLIST_BACKUP"
fi

restore_previous() {
  stop_service || true
  if [[ -n "$PLIST_BACKUP" ]]; then
    cp "$PLIST_BACKUP" "$PLIST_DEST"
    launchctl bootstrap "$DOMAIN" "$PLIST_DEST" >/dev/null 2>&1 || true
  else
    rm -f "$PLIST_DEST"
  fi
}

if ! stop_service; then
  echo "error: $LABEL did not finish stopping; left the previous agent in place" >&2
  exit 1
fi
mv "$PLIST_TMP" "$PLIST_DEST"
if ! launchctl bootstrap "$DOMAIN" "$PLIST_DEST"; then
  restore_previous
  echo "error: could not bootstrap $LABEL; restored the previous agent" >&2
  exit 1
fi

# Prewarm runs in background threads, so /health answers before tunnels are up.
for ((attempt = 0; attempt < 100; attempt++)); do
  if curl -fsS --max-time 1 "http://127.0.0.1:$PORT/health" >/dev/null 2>&1; then
    echo "$LABEL installed -> $DB_MCP_BIN --http"
    echo "health: http://127.0.0.1:$PORT/health"
    echo "logs: $LOG_DIR/http.{out,err}.log"
    exit 0
  fi
  sleep 0.2
done

restore_previous
echo "error: $LABEL did not become healthy; restored the previous agent (see $LOG_DIR)" >&2
exit 1
