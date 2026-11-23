#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Integration test: meilisearch-python v0.43.0's own test suite (Python) run against a search runtime, every failure
# held to search_sdk_known/python.txt (the same suite's failures against Meilisearch 1.56.2, and what differs on
# purpose). Skipped without SOCKETLEY_SEARCH_SDKS (see lib_search_sdk.sh).
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a route, field or error code the Python SDK reads that the runtime answers otherwise than Meilisearch
#   * a known failure that now passes, named so the list shrinks
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_search_sdk.sh"

sdk_main python v0.43.0
