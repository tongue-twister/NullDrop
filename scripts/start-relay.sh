#!/bin/sh
DIR=$(cd "$(dirname "$0")" && pwd)
[ -x "$DIR/relay" ] || { echo 'relay missing' >&2; exit 1; }
export NULLDROP_WEB_DIR="$DIR/web"
export NULLDROP_BIND=127.0.0.1:8080
export NULLDROP_DATA_DIR="$DIR/data"
mkdir -p "$NULLDROP_DATA_DIR"
echo 'NullDrop relay on http://localhost:8080 ...'
(command -v xdg-open >/dev/null && xdg-open 'http://localhost:8080' &) ||
  (command -v open    >/dev/null && open    'http://localhost:8080' &) || true
exec "$DIR/relay" serve
