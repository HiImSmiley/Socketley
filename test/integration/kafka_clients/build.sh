#!/usr/bin/env bash
# build.sh <outdir>: test_stream_clients.sh's Go clients (franz-go, Sarama) built into <outdir> (the compat bin
# directory) with the go of PATH; the modules at the versions go.sum pins, checked against sum.golang.org.
set -euo pipefail
out=$(mkdir -p "$1" && cd "$1" && pwd)
here=$(cd "$(dirname "$0")" && pwd)
for c in franz sarama; do (cd "$here/$c" && CGO_ENABLED=0 go build -trimpath -o "$out/$c" .); done
echo "built franz and sarama into $out"
