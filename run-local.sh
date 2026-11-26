#!/usr/bin/env sh
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
printf '%s\n' 'ZTC is available at http://localhost:8080/ (press Ctrl+C to stop).'
exec python3 -m http.server 8080 --bind 127.0.0.1 --directory "$root/web/www"
