#!/usr/bin/env bash
# install.sh <dir>: test_stream_clients.sh's KafkaJS into <dir>/node_modules (KAFKAJS_DIR names <dir> for the test):
# exactly the version package-lock.json pins, its tarball checked against the lock's sha512 (npm ci), no scripts run.
set -euo pipefail
out=$(mkdir -p "$1" && cd "$1" && pwd)
here=$(cd "$(dirname "$0")" && pwd)
cp "$here/package.json" "$here/package-lock.json" "$out/"
(cd "$out" && npm ci --ignore-scripts --no-audit --no-fund)
echo "kafkajs $(node -p "require('$out/node_modules/kafkajs/package.json').version") in $out/node_modules"
