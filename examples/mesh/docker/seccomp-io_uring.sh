#!/usr/bin/env bash
# Docker's own default seccomp profile with the three io_uring calls socketley's I/O is made of allowed again, written
# to the path given (/etc/socketley/seccomp-io_uring.json unless said). A container keeps Docker's sandbox this way,
# where `seccomp=unconfined` would give it none.
#
#   sudo bash seccomp-io_uring.sh [/etc/socketley/seccomp-io_uring.json] [moby tag, v27.5.1 unless said]
set -euo pipefail

out=${1:-/etc/socketley/seccomp-io_uring.json}
tag=${2:-v27.5.1}
url="https://raw.githubusercontent.com/moby/moby/$tag/profiles/seccomp/default.json"

tmp=$(mktemp)
trap 'rm -f "$tmp"' EXIT
curl -fsSL "$url" -o "$tmp"
mkdir -p "$(dirname "$out")"
python3 - "$tmp" "$out" <<'PY'
import json, sys
profile = json.load(open(sys.argv[1]))
calls = ["io_uring_setup", "io_uring_enter", "io_uring_register"]
# Docker leaves them out of every allow rule; one rule of their own allows them for every architecture.
for rule in profile["syscalls"]:
    rule["names"] = [n for n in rule["names"] if n not in calls]
profile["syscalls"].append({"names": calls, "action": "SCMP_ACT_ALLOW"})
json.dump(profile, open(sys.argv[2], "w"), indent=1)
print("wrote", sys.argv[2], "with", ", ".join(calls), "allowed")
PY
