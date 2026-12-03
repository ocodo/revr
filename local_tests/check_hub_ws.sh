#!/usr/bin/env bash

set -euo pipefail

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
port="${PORT:-8765}"

printf 'Open http://localhost:%s/check_hub_ws.html locally, or replace localhost with this machine IP/hostname.\n' "$port"
printf 'Press Ctrl+C to stop the local test page server.\n'

exec python3 -m http.server "$port" --bind 0.0.0.0 --directory "$script_dir"
